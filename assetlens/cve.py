"""版本 -> CVE 情报关联：NVD + CISA KEV + EPSS。

边界说明：这里只做「公开情报 + 版本号区间」的静态比对，不去连目标、不发验证包、
不判断漏洞是否真的可利用。结论用于优先级排序和自查，落地前必须人工复核。

处理流程：
  1. 指纹库给出 product/version -> 解析成 CPE（vendor:product，可多命名空间）
  2. 按 CPE 前缀向 NVD 拉取该产品的全部 CVE（结果带区间信息）
  3. 用本地版本比较判断我们的版本是否落在 vulnerable 区间内
  4. 补漏：NVD 回填 CPE 常滞后数天，刚披露的 CVE 按 CPE 查不到；对这类漏洞用
     keywordSearch（按描述文本）发现，再从 CIRCL 拿厂商 CNA 原始版本区间来匹配
  5. 叠加 CISA KEV（在野利用）与 EPSS（利用概率）做优先级
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import aiohttp
import yaml

NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss"
GHSA_URL = "https://api.github.com/advisories"          # ?cve_id=CVE-xxxx
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"          # /{CVE-xxxx}
# 新 CVE 补漏：CIRCL 直接提供厂商 CNA 原始记录（CVE 5.x），带 version/lessThan 区间。
# NVD 分析员回填 CPE 通常滞后数天，刚披露的漏洞靠 keywordSearch + CNA 区间抢时间。
CIRCL_CVE_URL = "https://cve.circl.lu/api/cve"         # /CVE-xxxx

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
METRIC_ORDER = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")

ProgressCB = Callable[[dict], None]


# ---------- 版本号比较 ----------

_VER_TOKEN = re.compile(r"\d+|[a-zA-Z]+")


def norm_product(name: str) -> str:
    """产品名归一化：'Apache httpd' -> 'apache_httpd'。"""
    return re.sub(r"_+", "_", re.sub(r"[^a-z0-9]+", "_", (name or "").lower())).strip("_")


def _squash(name: str) -> str:
    """去掉所有分隔符：'django_project' 与 'djangoproject' 视为同一个。"""
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


# 自动映射表的规则版本：resolve_cpe 的打分逻辑一改就 +1，
# 旧的 cpe_map.auto.yaml 会被判为过期并重新生成，避免把旧误判一直固化下去。
# 同一个版本号也进 CPE 结果缓存的 key：否则旧规则缓存下来的候选（如旧规则给
# docmosis:tornado 打 100 分）会在 cpe_ttl 内被继续复用，规则改了等于没改。
AUTO_RULE_VERSION = 3
AUTO_MAP_NAME = "cpe_map.auto.yaml"


def parse_version(v: str) -> tuple:
    """把版本号拆成可比较的 token 序列。

    数字段按数值比较（1.10 > 1.9），字母段按字典序（1.0rc1 > 1.0），
    这样既处理得了 8.4.7 / 9.2p1，也不会把 2.4.7-0ubuntu1 判错。
    """
    v = (v or "").strip().lower()
    if v[:1] == "v" and v[1:2].isdigit():
        v = v[1:]
    tokens = []
    for tok in _VER_TOKEN.findall(v)[:16]:
        if tok.isdigit():
            tokens.append((0, int(tok), ""))
        else:
            tokens.append((1, 0, tok))
    return tuple(tokens)


def cmp_version(a: str, b: str) -> int:
    ta, tb = parse_version(a), parse_version(b)
    return (ta > tb) - (ta < tb)


def same_version(ours: str, cpe_version: str) -> bool:
    """CPE 写死版本时的比对：允许前缀匹配（8.4.7 命中 8.4.7-0ubuntu1）。"""
    ta, tb = parse_version(ours), parse_version(cpe_version)
    if not ta or not tb:
        return False
    if ta == tb:
        return True
    short, long_ = (ta, tb) if len(ta) <= len(tb) else (tb, ta)
    return long_[:len(short)] == short


def _cpe_field(criteria: str, index: int) -> str:
    parts = (criteria or "").split(":")
    return parts[index] if len(parts) > index else ""


def version_in_range(ours: str, cm: dict) -> tuple[bool, str]:
    """判断版本是否落在 NVD cpeMatch 区间内，同时返回匹配置信度。

    置信度：
      range   - 有明确的版本区间（最可靠，主流结论都是这种）
      version - CPE 写死了具体版本
      all     - 纯通配 `*`，NVD 表示「所有版本都受影响」，通常说明该条没回填版本，
                属于低置信度结论，默认不在看板上展示，避免把风险数拉虚
    """
    if not ours:
        return False, "none"
    start_inc = cm.get("versionStartIncluding")
    start_exc = cm.get("versionStartExcluding")
    end_inc = cm.get("versionEndIncluding")
    end_exc = cm.get("versionEndExcluding")
    if start_inc or start_exc or end_inc or end_exc:
        if start_inc and cmp_version(ours, start_inc) < 0:
            return False, "range"
        if start_exc and cmp_version(ours, start_exc) <= 0:
            return False, "range"
        if end_inc and cmp_version(ours, end_inc) > 0:
            return False, "range"
        if end_exc and cmp_version(ours, end_exc) >= 0:
            return False, "range"
        return True, "range"
    cpe_version = _cpe_field(cm.get("criteria", ""), 5)
    if cpe_version in ("", "*"):
        return True, "all"
    if cpe_version == "-":
        # CPE 里的 "-" 是「不适用」，不是通配；当成全版本匹配会造出一堆十年前的老 CVE
        return False, "none"
    return same_version(ours, cpe_version), "version"


def cna_version_affected(ours: str, groups: list[list[dict]]) -> bool:
    """用厂商 CNA 原始区间（CVE 5.x 的 affected[].versions）判断版本是否受影响。

    groups 是按 CNA affected 条目（即产品线）分组的区间列表，例如 nginx 的 CVE 会
    分成 NGINX Plus 组和 NGINX Open Source 组。必须分组判断：把所有区间拍平会让
    Plus 的开放区间 R33->* 泄漏到开源版判定，把 1.32 误报成受影响。

    单个组内的判定规则（区间形如 {start:1.31.0, end:1.31.9}）：
      1. 高于所有修复版本中的最大值 -> 安全
      2. 同分支已达/超过修复版本 -> 安全（如 1.30.7 是 1.30 分支的修复版）
      3. 否则不低于任一受影响起点 -> 受影响
    end='*'/None 是开放区间，只作起点、不当修复版本。
    任一产品组命中即判为受影响。
    """
    if not ours:
        return False

    def branch(v: str) -> str:
        return ".".join(str(v).split(".")[:2])

    for ranges in groups:
        ranges = [r for r in (ranges or []) if r.get("start")]
        if not ranges:
            continue
        # 精确版本区间（end='='）：写死版本，只有 same_version 才算命中
        exact = [r["start"] for r in ranges if r.get("end") == "="]
        if exact and any(same_version(ours, e) for e in exact):
            return True

        fixed = [r["end"] for r in ranges
                 if r.get("end") and r["end"] not in ("*", "-", "=")]
        starts = [r["start"] for r in ranges if r.get("end") != "="]
        affected = True
        if fixed:
            max_fixed = fixed[0]
            for f in fixed[1:]:
                if cmp_version(f, max_fixed) > 0:
                    max_fixed = f
            if cmp_version(ours, max_fixed) >= 0:
                affected = False
            if affected:
                for r in ranges:
                    end = r.get("end")
                    if end and end not in ("*", "-") and branch(end) == branch(ours):
                        if cmp_version(ours, end) >= 0:
                            affected = False
                            break
        if affected:
            for r in ranges:
                if r.get("end") == "=":
                    continue
                s = r["start"]
                # 开放区间若起点是非版本占位（如 "0"、"< 0.31.1"），不能拿来做
                # 「不低于起点即命中」的全覆盖判断——那会把所有资产都算进去。
                if r.get("end") in ("*", "", None) and not re.match(r"^\d", s):
                    continue
                if cmp_version(ours, s) >= 0:
                    return True
    return False


# ---------- CVSS 定级 ----------

def _sev_from_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"


def pick_severity(cve: dict) -> tuple[str, float | None]:
    metrics = cve.get("metrics") or {}
    for key in METRIC_ORDER:
        for item in metrics.get(key) or []:
            data = item.get("cvssData") or {}
            score = data.get("baseScore")
            if score is None:
                continue
            sev = (data.get("baseSeverity") or item.get("baseSeverity") or "").lower()
            score = float(score)
            return (sev or _sev_from_score(score)), score
    return "unknown", None


def _summary(cve: dict) -> str:
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en":
            return (d.get("value") or "").strip()
    return ""


def _slim_vuln(item: dict) -> dict | None:
    """只留匹配需要的字段，缓存体积能压掉一大半。"""
    cve = item.get("cve") or item
    cid = cve.get("id")
    if not cid:
        return None
    matches: list[dict] = []
    for cfg in cve.get("configurations") or []:
        for node in cfg.get("nodes") or []:
            for cm in node.get("cpeMatch") or []:
                if not cm.get("vulnerable", True):
                    continue
                criteria = cm.get("criteria") or ""
                if not criteria.startswith("cpe:2.3:a:"):
                    continue                # 只关心应用类 CPE，硬件/OS 组合不参与
                matches.append({
                    "vendor": _cpe_field(criteria, 3),
                    "product": _cpe_field(criteria, 4),
                    "criteria": criteria,
                    "versionStartIncluding": cm.get("versionStartIncluding"),
                    "versionStartExcluding": cm.get("versionStartExcluding"),
                    "versionEndIncluding": cm.get("versionEndIncluding"),
                    "versionEndExcluding": cm.get("versionEndExcluding"),
                })
    if not matches:
        return None
    sev, score = pick_severity(cve)
    # NVD reference 里带 Exploit 标签或指向 exploit-db 的链接，是零成本的 PoC 线索
    exploit = ""
    for ref in cve.get("references") or []:
        tags = [str(t).lower() for t in (ref.get("tags") or [])]
        url = str(ref.get("url") or "")
        if "exploit" in tags or "exploit-db.com" in url or "exploitdb" in url:
            exploit = url
            break
    return {
        "id": cid,
        "severity": sev,
        "cvss": score,
        "published": (cve.get("published") or "")[:10],
        "summary": _summary(cve)[:600],
        "matches": matches,
        "exploit_ref": exploit,
    }


# ---------- NVD / KEV / EPSS 客户端 ----------

class NvdClient:
    """带限速与重试的 NVD 客户端。

    NVD 2.0 无 API key 时限速 5 次 / 30 秒，加了 key 是 50 次 / 30 秒；
    所以这里所有请求串行排队，宁可慢一点也不要被 403 封掉。
    """

    def __init__(self, cfg: dict | None = None):
        cfg = cfg or {}
        self.api_key = str(cfg.get("nvd_api_key") or "")
        default_interval = 0.8 if self.api_key else 6.5
        try:
            self.interval = float(cfg.get("request_interval") or default_interval)
        except (TypeError, ValueError):
            self.interval = default_interval
        try:
            self.timeout = float(cfg.get("timeout") or 60)
        except (TypeError, ValueError):
            self.timeout = 60.0
        self.proxy = (str(cfg.get("proxy") or "") or os.environ.get("ASSETLENS_CVE_PROXY")
                      or os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or None)
        self._last = 0.0
        self._lock = asyncio.Lock()
        self._session: aiohttp.ClientSession | None = None
        self.requests = 0

    async def _get(self, url: str, params: dict) -> dict:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=self.timeout)
            )
        headers = {"User-Agent": "AssetLens asset-inventory (read-only)"}
        if self.api_key:
            headers["apiKey"] = self.api_key

        last_error: Exception | None = None
        async with self._lock:
            for attempt in range(3):
                wait = self.interval - (time.monotonic() - self._last)
                if wait > 0:
                    await asyncio.sleep(wait)
                self._last = time.monotonic()
                try:
                    self.requests += 1
                    async with self._session.get(url, params=params, headers=headers,
                                                 proxy=self.proxy) as resp:
                        if resp.status == 200:
                            return await resp.json(content_type=None)
                        if resp.status == 404:
                            return {}
                        if resp.status in (403, 429, 503):
                            last_error = RuntimeError(f"NVD 限速或拒绝访问 (HTTP {resp.status})")
                            await asyncio.sleep(5 * (attempt + 1))
                            continue
                        text = (await resp.text())[:200]
                        raise RuntimeError(f"NVD HTTP {resp.status}: {text}")
                except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                    last_error = exc
                    await asyncio.sleep(3 * (attempt + 1))
        raise RuntimeError(f"NVD 请求失败：{last_error}")

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()

    async def cpe_search(self, keyword: str) -> dict:
        return await self._get(NVD_CPE_URL, {"keywordSearch": keyword,
                                             "resultsPerPage": 10000})

    async def cve_by_cpe(self, variant: str, start: int = 0) -> dict:
        return await self._get(NVD_CVE_URL, {
            "virtualMatchString": f"cpe:2.3:a:{variant}",
            "resultsPerPage": 2000,
            "startIndex": start,
        })

    async def cve_by_keyword(self, keyword: str, days: int) -> dict:
        """按描述文本 + 发布日期窗口搜 CVE。

        不依赖 CPE 回填，因此能发现刚披露、NVD 还没分析出 CPE 的新漏洞。
        days 只作服务端的粗过滤，拿到结果后还会按 published 精确裁剪。
        """
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)
        fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")
        return await self._get(NVD_CVE_URL, {
            "keywordSearch": keyword,
            "pubStartDate": fmt(start),
            "pubEndDate": fmt(end),
            "resultsPerPage": 2000,
        })

    async def fetch_json(self, url: str, params: dict | None = None) -> dict:
        """通用 GET（复用 session / 代理 / 超时），给 CIRCL 等非 NVD 源用。

        CIRCL 无 NVD 那样的严格限速，但同样串行走 _lock 避免并发把连接打满。
        404 返回空 dict，让调用方按「无数据」处理而不是抛异常。
        """
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=self.timeout)
            )
        headers = {"User-Agent": "AssetLens asset-inventory (read-only)"}
        async with self._lock:
            try:
                async with self._session.get(
                    url, params=params or {}, headers=headers, proxy=self.proxy
                ) as resp:
                    if resp.status == 200:
                        return await resp.json(content_type=None)
                    if resp.status == 404:
                        return {}
            except (aiohttp.ClientError, asyncio.TimeoutError):
                return {}
        return {}


class CveIntel:
    def __init__(self, db, cfg: dict | None = None, mapping_path: Path | None = None):
        self.db = db
        cfg = cfg or {}
        self.cfg = cfg
        self.client = NvdClient(cfg)
        try:
            self.cve_ttl = float(cfg.get("cache_hours") or 24)
        except (TypeError, ValueError):
            self.cve_ttl = 24.0
        try:
            self.cpe_ttl = float(cfg.get("cpe_cache_days") or 30) * 24
        except (TypeError, ValueError):
            self.cpe_ttl = 720.0
        try:
            self.kev_ttl = float(cfg.get("kev_cache_days") or 7) * 24
        except (TypeError, ValueError):
            self.kev_ttl = 168.0
        self.min_severity = str(cfg.get("min_severity") or "low").lower()
        self.mapping_path = Path(mapping_path) if mapping_path else None
        self.mapping, self.mapping_src = self._load_mapping(self.mapping_path)
        # 本次刷新新推断出的自动映射（刷新结束写进 cpe_map.auto.yaml）
        self.auto_new: dict[str, list[str]] = {}
        # 没能确定映射的产品：产品名 -> {reason, candidates}，用于前端显形
        self.unmapped: dict[str, dict] = {}
        # 新 CVE 补漏开关（NVD CPE 回填有滞后，用 keywordSearch + CNA 区间抢时效）
        new_cfg = dict(cfg.get("new_cve") or {})
        self.new_enabled = bool(new_cfg.get("enabled", True))
        try:
            self.new_days = max(1, min(90, int(new_cfg.get("lookback_days", 7))))
        except (TypeError, ValueError):
            self.new_days = 7
        try:
            self.new_ttl = max(0.5, float(new_cfg.get("cache_hours", 6)))
        except (TypeError, ValueError):
            self.new_ttl = 6.0
        try:
            self.cna_ttl = max(24.0, float(new_cfg.get("cna_cache_hours", 24 * 30)))
        except (TypeError, ValueError):
            self.cna_ttl = 24.0 * 30

    @staticmethod
    def _read_map_file(path: Path | None) -> dict[str, list[str]]:
        if not path or not Path(path).exists():
            return {}
        try:
            data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        except (yaml.YAMLError, OSError):
            return {}
        raw = data.get("products") or {}
        out: dict[str, list[str]] = {}
        for key, val in raw.items():
            name = norm_product(str(key))
            if not name:
                continue
            out[name] = [str(v) for v in (val or []) if ":" in str(v)]
        return out

    @classmethod
    def _load_mapping(cls, path: Path | None
                      ) -> tuple[dict[str, list[str]], dict[str, str]]:
        """加载映射：手工表 cpe_map.yaml 优先，自动表 cpe_map.auto.yaml 兜底。

        自动表由上一轮刷新根据 NVD CPE 搜索结果生成，带 rule_version；
        打分规则升级（AUTO_RULE_VERSION +1）后旧表自动失效，重新生成，
        避免把旧的误判一直固化下去。

        返回 (映射, 来源)，来源取值 manual / auto，供 resolve_cpe 区分可信度。
        """
        if not path:
            return {}, {}
        manual = cls._read_map_file(path)
        auto: dict[str, list[str]] = {}
        auto_path = Path(path).with_name(AUTO_MAP_NAME)
        if auto_path.exists():
            try:
                meta = yaml.safe_load(auto_path.read_text(encoding="utf-8")) or {}
            except (yaml.YAMLError, OSError):
                meta = {}
            try:
                fresh = int(meta.get("rule_version") or 0) == AUTO_RULE_VERSION
            except (TypeError, ValueError):
                fresh = False
            if fresh:
                auto = cls._read_map_file(auto_path)
        merged = dict(auto)
        merged.update(manual)          # 手工表覆盖自动表，人工判断优先
        src = {k: ("manual" if k in manual else "auto") for k in merged}
        return merged, src

    # ----- CPE 解析 -----

    def _mapped(self, product: str) -> tuple[list[str], str] | None:
        """命中映射表返回 (候选, 来源)。候选为空列表表示「明确不关联」。"""
        n = norm_product(product)
        if not n:
            return None
        key: str | None = n if n in self.mapping else None
        if key is None:
            candidates = [k for k in self.mapping if k and (n.startswith(k + "_") or k in n)]
            if candidates:
                key = max(candidates, key=len)
        if key is None:
            return None
        return self.mapping[key], self.mapping_src.get(key, "manual")

    async def resolve_cpe(self, product: str) -> tuple[list[str], str]:
        mapped = self._mapped(product)
        if mapped is not None:
            variants, src = mapped
            # 手工表 = exact；自动表 = auto（推断过、但没经人工确认）
            return variants, ("exact" if src == "manual" else "auto")

        if not norm_product(product):
            # 「路由器管理页」这类纯中文/符号的识别结果，归一化后是空串：
            # 既没有产品身份，也没法拿去搜 NVD，跳过且不占未映射清单。
            return [], "none"

        key = f"cpe:v{AUTO_RULE_VERSION}:{norm_product(product)}"
        cached = self.db.cache_get(key, "cpe", self.cpe_ttl)
        if cached is not None:
            hit = cached.get("variants", [])
            if hit:
                self.auto_new[norm_product(product)] = hit
            else:
                self.unmapped.setdefault(product, {
                    "reason": "no-confident-cpe-match", "candidates": []})
            return hit, cached.get("confidence", "fuzzy")

        data = await self.client.cpe_search(product)
        counts: dict[str, int] = {}
        order: dict[str, int] = {}
        for item in data.get("products") or []:
            cpe = (item.get("cpe") or {}).get("cpeName", "")
            if not cpe.startswith("cpe:2.3:a:"):
                continue
            variant = f"{_cpe_field(cpe, 3)}:{_cpe_field(cpe, 4)}"
            if variant not in order:
                order[variant] = len(order)
            counts[variant] = counts.get(variant, 0) + 1

        n = norm_product(product)
        n_tokens = set(n.split("_"))
        n_squash = _squash(n)

        def vendor_trusted(vendor: str) -> bool:
            """vendor 是否与产品名同源。

            只看 product 名不够：NVD 里 'gofiber:django' 的 product 就叫 django，
            但那是 Go 的 Fiber 中间件，跟 Python Django 毫无关系。所以必须再校验
            vendor——要么是产品名本身/项目名（djangoproject、django_project），
            要么是产品名的前缀（elastic 之于 elasticsearch），要么词元有交集。
            """
            v_squash = _squash(vendor)
            if not v_squash:
                return False
            if v_squash in (n_squash, n_squash + "project", n_squash + "software",
                            n_squash + "foundation", "the" + n_squash + "project"):
                return True
            if len(v_squash) >= 4 and (n_squash.startswith(v_squash)
                                       or v_squash.startswith(n_squash)):
                return True
            v_tokens = {t for t in re.split(r"[-_]", vendor.lower()) if t}
            return bool(v_tokens & n_tokens)

        def score(variant: str) -> int:
            """按「整词」判断相似度。

            不能用子串包含：'samba' 会包含在 'sambar_server'（另一个厂商的产品）里，
            那样会把 Sambar Server 的 CVE 全算到 Samba 头上。
            """
            vendor, _, prod = variant.partition(":")
            p_tokens = prod.split("_")
            if prod == n:
                # 产品名完全一致但 vendor 对不上：60 分，被 80 的门槛挡掉。
                # 这类「同名不同物」正是误报的主要来源，宁可漏也不认。
                return 100 if vendor_trusted(vendor) else 60
            if prod.startswith(n + "_"):
                # 厂商名恰好就是产品名（nats:nats_server）＝同厂商的官方子产品，认；
                # 厂商是第三方（django-cms:django_cms、micropyramid:django_crm）
                # ＝生态包，降级到 70 被门槛挡掉，避免把 CMS/CRM 的漏洞算到框架头上。
                if _squash(vendor) == n_squash:
                    return 80
                return 70 if vendor_trusted(vendor) else 50
            if n.startswith(prod + "_"):
                return 80
            s = 20 * len(n_tokens & set(p_tokens))
            if vendor in n_tokens:
                s += 30
            return s

        ranked = sorted(counts, key=lambda v: (-score(v), order[v], -counts[v]))
        # 只有整词对得上才认，认不出来就宁可不关联，也不要造误报
        variants = [v for v in ranked if score(v) >= 80][:5]
        confidence = "fuzzy" if variants else "none"
        if variants:
            self.db.cache_put(key, "cpe", {"variants": variants, "confidence": confidence,
                                           "seen": list(counts)[:50]})
            # 记下来，刷新结束写进自动映射表，下次就不用再猜
            self.auto_new[n] = variants
        else:
            # 认不出来就显形：把 top 候选一起带出去，人工一眼能判断该不该认
            self.unmapped[product] = {
                "reason": "no-confident-cpe-match",
                "candidates": [[v, score(v), counts[v]] for v in ranked[:3]],
            }
        return variants, confidence

    def write_auto_map(self) -> int:
        """把本次刷新推断出的映射合并写入 cpe_map.auto.yaml。

        只写自动表，绝不碰手工表；手工表里已有的 key 直接跳过（人工判断优先）。
        返回写入后的自动映射条数。
        """
        if not self.mapping_path or not self.auto_new:
            return 0
        auto_path = self.mapping_path.with_name(AUTO_MAP_NAME)
        existing = self._read_map_file(auto_path) if auto_path.exists() else {}
        merged = dict(existing)
        merged.update(self.auto_new)
        # 手工表里有的一律不落进自动表，避免两份数据打架
        for k in [k for k in merged if self.mapping_src.get(k) == "manual"]:
            merged.pop(k, None)
        merged = {k: v for k, v in merged.items() if v}
        lines = [
            "# 自动生成的 CPE 映射（AssetLens 刷新时写入，请勿手工编辑）",
            "# 手工映射请写 cpe_map.yaml——那里优先级更高，会覆盖本文件的同名条目。",
            f"# rule_version 与打分逻辑绑定：代码升级后本文件自动失效并重新生成。",
            f'generated_at: "{datetime.now(timezone.utc).isoformat(timespec="seconds")}"',
            f"rule_version: {AUTO_RULE_VERSION}",
            "products:",
        ]
        for k in sorted(merged):
            vals = ", ".join(json.dumps(v) for v in merged[k])
            lines.append(f"  {k}: [{vals}]")
        try:
            auto_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        except OSError:
            return 0
        return len(merged)

    # ----- 漏洞拉取 -----

    async def fetch_vulns(self, variant: str) -> list[dict]:
        key = f"cve:{variant}"
        cached = self.db.cache_get(key, "nvd-cve", self.cve_ttl)
        if cached is not None:
            return cached
        raw: list[dict] = []
        start = 0
        for _ in range(10):                     # 每个 CPE 最多 2 万条，防死循环
            data = await self.client.cve_by_cpe(variant, start)
            items = data.get("vulnerabilities") or []
            raw.extend(items)
            total = int(data.get("totalResults") or 0)
            start += int(data.get("resultsPerPage") or 0) or 2000
            if not items or start >= total:
                break
        slim = [v for v in (_slim_vuln(i) for i in raw) if v]
        self.db.cache_put(key, "nvd-cve", slim)
        return slim

    # ----- 新 CVE 补漏：keywordSearch 发现 + CNA 原始区间 -----

    async def discover_keyword(self, keyword: str, existing_ids: set[str]) -> list[dict]:
        """按描述关键词 + 发布日期窗口发现近期 CVE，返回精简后的候选。

        - 只保留还没回填 CPE 的（configurations 为空）—— 有 CPE 的走主线更准
        - 过滤掉已经在 existing_ids 里的（主线 CPE 查询已覆盖）
        - 结果按产品名缓存，避免每轮都打 NVD
        """
        if not self.new_enabled or not keyword:
            return []
        key = f"kw:{norm_product(keyword)}:{self.new_days}"
        cached = self.db.cache_get(key, "nvd-kw", self.new_ttl)
        if cached is None:
            data = await self.client.cve_by_keyword(keyword, self.new_days)
            raw = data.get("vulnerabilities") or []
            cached = []
            for i in raw:
                cve = i.get("cve") or {}
                cid = cve.get("id")
                if not cid:
                    continue
                sev, score = pick_severity(cve)
                cached.append({
                    "id": cid,
                    "published": (cve.get("published") or "")[:10],
                    "has_cpe": bool(cve.get("configurations")),
                    "severity": sev,
                    "cvss": score,
                    "summary": _summary(cve)[:600],
                })
            self.db.cache_put(key, "nvd-kw", cached)
        fresh: list[dict] = []
        for c in cached:
            if c["id"] in existing_ids or c.get("has_cpe"):
                continue
            fresh.append(c)
        return fresh

    async def cna_ranges(self, cve_id: str, product: str = "") -> list[list[dict]]:
        """从 CIRCL 拉厂商 CNA 原始记录，按 affected 条目（产品线）分组提取区间。

        返回 [[{start, end}, ...], ...]，每组是一条产品线的区间；end='*' 表示无上限。
        按产品名过滤 affected 条目：keywordSearch 是按描述文本搜的，可能命中「描述里
        提到本产品、但实际受影响的是别的产品」的 CVE，用 CNA 的 product/vendor 名
        做整词相关性校验，避免张冠李戴。校验不出时保守返回全部组，交给版本比较把关。
        CIRCL 不可用返回空列表——补漏失败不影响主线。
        """
        key = f"cna:{cve_id}"
        cached = self.db.cache_get(key, "cna", self.cna_ttl)
        if cached is None:
            rec = await self.client.fetch_json(f"{CIRCL_CVE_URL}/{cve_id}")
            cna = ((rec.get("containers") or {}).get("cna") or {})
            groups: list[list[dict]] = []
            for affected in cna.get("affected") or []:
                group: list[dict] = []
                versions = affected.get("versions") or []
                for ver in versions:
                    status = str(ver.get("status") or "")
                    if status not in ("affected", ""):
                        continue
                    start = ver.get("version")
                    end = ver.get("lessThan")
                    if not start:
                        continue
                    start = str(start)
                    end = str(end) if end else ""
                    # 单个 version 无 lessThan：CNA 常见「写死版本」编码。
                    # 若只有一条且形如 "0"/"< x.y" 这种占位，不能当成开放区间，
                    # 否则 0->* 会把所有资产都圈进来（Vvveb/Linksys 误报的根源）。
                    if not end:
                        if len(versions) == 1 and not any(
                            ch.isdigit() for ch in start
                        ):
                            continue
                        end = "="  # 精确版本标记，下面按 same_version 处理
                    group.append({"start": start, "end": end})
                # 兼容 CVE 5.x 的 ranges 写法（versionType 区间）
                for rng in affected.get("ranges") or []:
                    start = rng.get("start"); end = rng.get("end")
                    if start:
                        group.append({"start": str(start),
                                      "end": str(end) if end else "*"})
                if group:
                    groups.append({"_name": str(affected.get("product") or ""),
                                   "vendor": str(affected.get("vendor") or ""),
                                   "ranges": group})
            cached = groups
            self.db.cache_put(key, "cna", cached)

        groups = cached or []
        if product:
            # 关键：按产品名/厂商整词匹配 affected 条目。keywordSearch 是描述文本搜索，
            # 会命中「描述里提到 nginx、实际受影响的是 Vvveb/Linksys」的 CVE——
            # 这类 CVE 的 affected 产品名不含我们的产品 token，必须整条跳过，
            # 绝不能 fallback 到全部组（那正是误报根源）。
            prod_norm = norm_product(product)
            prod_tokens = set(prod_norm.split("_"))
            relevant: list[list[dict]] = []
            for g in groups:
                name_tokens = set(norm_product(g.get("_name", "")).split("_"))
                vendor_tokens = set(norm_product(g.get("vendor", "")).split("_"))
                if prod_tokens & (name_tokens | vendor_tokens):
                    relevant.append(g["ranges"])
            return relevant  # 无相关组 -> 空列表 -> 该 CVE 被跳过
        return [g["ranges"] for g in groups]

    # ----- 匹配 -----

    def match_service(self, service: dict, vulns: list[dict], variants: list[str],
                      confidence: str) -> list[dict]:
        ours = (service.get("version") or "").strip()
        if not ours:
            return []
        variant_set = set(variants)
        out: list[dict] = []
        for vuln in vulns:
            hit = None
            match_type = "none"
            for m in vuln.get("matches") or []:
                if f"{m['vendor']}:{m['product']}" not in variant_set:
                    continue
                ok, kind = version_in_range(ours, m)
                if ok:
                    hit = m["criteria"]
                    match_type = kind
                    break
            if not hit:
                continue
            sev = vuln.get("severity") or "unknown"
            if self.min_severity in SEV_RANK and sev in SEV_RANK:
                if SEV_RANK[sev] < SEV_RANK[self.min_severity] or SEV_RANK[sev] == 0:
                    continue
            out.append({
                "service_id": service.get("id"),
                "ip": service.get("ip"),
                "port": service.get("port"),
                "product": service.get("product"),
                "version": ours,
                "cve_id": vuln["id"],
                "severity": sev,
                "cvss": vuln.get("cvss"),
                "summary": vuln.get("summary", ""),
                "published": vuln.get("published", ""),
                "matched_cpe": hit,
                "confidence": confidence,
                "match_type": match_type,
                "exploit_ref": vuln.get("exploit_ref", ""),
            })
        return out

    def match_service_new(self, service: dict, candidates: list[dict],
                          ranges_by_id: dict[str, list[list[dict]]]) -> list[dict]:
        """用 CNA 原始区间匹配新 CVE，产出与 match_service 同结构的 finding。

        candidates 是 discover_keyword 的结果，ranges_by_id 是对应 CNA 区间。
        严重度门限、来源标记都在这里统一处理。
        """
        ours = (service.get("version") or "").strip()
        if not ours:
            return []
        out: list[dict] = []
        for c in candidates:
            cid = c["id"]
            groups = ranges_by_id.get(cid) or []
            if not groups:
                continue
            # 找出实际命中的产品组，展示时只显示该组区间（不混入别的产品线）
            hit_group: list[dict] = []
            for g in groups:
                if cna_version_affected(ours, [g]):
                    hit_group = g
                    break
            if not hit_group:
                continue
            sev = c.get("severity") or "unknown"
            if self.min_severity in SEV_RANK and sev in SEV_RANK:
                if SEV_RANK[sev] < SEV_RANK[self.min_severity] or SEV_RANK[sev] == 0:
                    continue
            out.append({
                "service_id": service.get("id"),
                "ip": service.get("ip"),
                "port": service.get("port"),
                "product": service.get("product"),
                "version": ours,
                "cve_id": cid,
                "severity": sev,
                "cvss": c.get("cvss"),
                "summary": c.get("summary", ""),
                "published": c.get("published", ""),
                "matched_cpe": "cna:" + ";".join(
                    f"{r['start']}-{r['end']}" for r in hit_group[:4])[:180],
                "confidence": "cna",
                "match_type": "range",
                "exploit_ref": "",
            })
        return out

    # ----- KEV / EPSS -----

    async def refresh_kev(self) -> set[str]:
        cached = self.db.cache_get("kev:catalog", "kev", self.kev_ttl)
        if cached and cached.get("entries"):
            entries = cached["entries"]
        else:
            if self.client._session is None or self.client._session.closed:
                self.client._session = aiohttp.ClientSession(
                    timeout=aiohttp.ClientTimeout(total=self.client.timeout)
                )
            async with self.client._lock:
                self.client._last = time.monotonic()
                async with self.client._session.get(KEV_URL, proxy=self.client.proxy) as resp:
                    if resp.status != 200:
                        raise RuntimeError(f"KEV 下载失败 HTTP {resp.status}")
                    data = await resp.json(content_type=None)
            entries = []
            for v in data.get("vulnerabilities") or []:
                cid = v.get("cveID")
                if not cid:
                    continue
                entries.append({
                    "cve_id": cid,
                    "vendor": v.get("vendorProject", ""),
                    "product": v.get("product", ""),
                    "name": v.get("vulnerabilityName", ""),
                    "date_added": v.get("dateAdded", ""),
                    "due_date": v.get("dueDate", ""),
                    "ransomware": v.get("knownRansomwareCampaignUse", ""),
                })
            self.db.cache_put("kev:catalog", "kev",
                              {"entries": entries, "fetched_at": _ts()})
        self.db.kev_replace(entries)
        return {e["cve_id"] for e in entries}

    async def epss_scores(self, cve_ids: list[str]) -> dict[str, float]:
        scores: dict[str, float] = {}
        missing: list[str] = []
        for cid in cve_ids:
            cached = self.db.cache_get(f"epss:{cid}", "epss", 12)
            if cached is None:
                missing.append(cid)
            else:
                try:
                    scores[cid] = float(cached.get("score"))
                except (TypeError, ValueError, AttributeError):
                    pass
        if not missing:
            return scores
        if self.client._session is None or self.client._session.closed:
            self.client._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=self.client.timeout)
            )
        for i in range(0, len(missing), 100):
            batch = missing[i:i + 100]
            try:
                async with self.client._session.get(
                    EPSS_URL, params={"cve": ",".join(batch)}, proxy=self.client.proxy
                ) as resp:
                    if resp.status != 200:
                        break
                    data = await resp.json(content_type=None)
            except (aiohttp.ClientError, asyncio.TimeoutError):
                break
            for row in data.get("data") or []:
                cid = row.get("cve")
                try:
                    score = float(row.get("epss"))
                except (TypeError, ValueError):
                    continue
                scores[cid] = score
                self.db.cache_put(f"epss:{cid}", "epss", {"score": score})
        return scores

    # ----- 富化：GitHub Advisory / OSV（按 CVE 反查，带缓存与限流） -----

    def _enrich_cfg(self, name: str) -> dict:
        return dict((self.cfg.get("enrichment") or {}).get(name) or {})

    def _enabled(self, name: str, default: bool = True) -> bool:
        c = self._enrich_cfg(name)
        return bool(c.get("enabled", default))

    async def _ghsa_info(self, cve_id: str) -> dict:
        """查 GitHub Advisory，拿 GHSA 编号 / 修复版本 / 审核状态。带缓存。"""
        ttl = float(self._enrich_cfg("github_advisory").get("cache_days", 30)) * 24
        cached = self.db.cache_get(f"ghsa:{cve_id}", "ghsa", ttl)
        if cached is not None:
            return cached
        if self.client._session is None or self.client._session.closed:
            self.client._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=self.client.timeout))
        out: dict = {}
        # GitHub 匿名限 60 次/小时：这里单独限速，且失败就放弃、不重试
        async with self.client._lock:
            await asyncio.sleep(max(0.0, self.client.interval))
            self.client._last = time.monotonic()
            try:
                headers = {
                    "User-Agent": "AssetLens asset-inventory (read-only)",
                    "Accept": "application/vnd.github+json",
                }
                token = str(self._enrich_cfg("github_advisory").get("token") or "")
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                async with self.client._session.get(
                    GHSA_URL, params={"cve_id": cve_id}, headers=headers,
                    proxy=self.client.proxy,
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json(content_type=None)
                        if isinstance(data, list) and data:
                            item = data[0]
                            fix = ""
                            for v in item.get("vulnerabilities") or []:
                                pkg = (v.get("package") or {}).get("name", "")
                                fp = ((v.get("first_patched_version") or {}).get("identifier")
                                      if isinstance(v.get("first_patched_version"), dict)
                                      else v.get("first_patched_version"))
                                if fp:
                                    fix = f"{pkg} {fp}".strip() if pkg else str(fp)
                                    break
                            out = {
                                "ghsa_id": item.get("ghsa_id", ""),
                                "ghsa_url": item.get("html_url", ""),
                                "fix_version": str(fix)[:120],
                                "reviewed": bool(item.get("github_reviewed_at")),
                            }
                    elif resp.status in (403, 429):
                        # 配额耗尽：记一个特殊标记，后续 CVE 直接跳过 GitHub
                        out = {"_rate_limited": True}
            except (aiohttp.ClientError, asyncio.TimeoutError):
                out = {}
        # 没命中也缓存空值，避免反复查不存在的 CVE
        self.db.cache_put(f"ghsa:{cve_id}", "ghsa", out)
        return out

    async def _osv_info(self, cve_id: str) -> dict:
        """OSV 反查，拿 OSV/GHSA 别名与 CVSS 向量（交叉验证）。带缓存。"""
        ttl = float(self._enrich_cfg("osv").get("cache_days", 30)) * 24
        cached = self.db.cache_get(f"osv:{cve_id}", "osv", ttl)
        if cached is not None:
            return cached
        if self.client._session is None or self.client._session.closed:
            self.client._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=self.client.timeout))
        out: dict = {}
        try:
            async with self.client._session.get(
                f"{OSV_VULN_URL}/{cve_id}",
                headers={"User-Agent": "AssetLens asset-inventory (read-only)"},
                proxy=self.client.proxy,
            ) as resp:
                if resp.status == 200:
                    data = await resp.json(content_type=None)
                    aliases = [a for a in (data.get("aliases") or [])
                               if str(a).startswith("GHSA-")]
                    vectors = []
                    for s in data.get("severity") or []:
                        score = s.get("score") or ""
                        if score.startswith("CVSS:"):
                            vectors.append(score)
                    out = {
                        "osv_id": data.get("id", ""),
                        "ghsa_alias": aliases[0] if aliases else "",
                        "cvss_vector": vectors[0] if vectors else "",
                    }
        except (aiohttp.ClientError, asyncio.TimeoutError):
            out = {}
        self.db.cache_put(f"osv:{cve_id}", "osv", out)
        return out

    async def enrich_findings(self, cve_ids: list[str]) -> dict:
        """对命中的 CVE 批量富化，返回每个 CVE 的富化字段。

        ExploitDB 线索来自 NVD references（在匹配阶段已带出，无需网络）；
        GitHub Advisory 与 OSV 按 CVE 反查，各自带缓存，失败不影响主结论。
        """
        stats = {"github": 0, "osv": 0, "exploit": 0, "ghsa_limited": False}
        # 富化结果：cve_id -> 字段字典（exploit 从匹配先带出来）
        results: dict[str, dict] = {cid: {} for cid in cve_ids}
        ghsa_on = self._enabled("github_advisory")
        osv_on = self._enabled("osv")
        if not (ghsa_on or osv_on):
            return stats

        enrich_cfg = dict(self.cfg.get("enrichment") or {})
        try:
            max_items = int(enrich_cfg.get("max_cves", 200))
        except (TypeError, ValueError):
            max_items = 200
        target = cve_ids[:max_items] if max_items > 0 else cve_ids

        if ghsa_on:
            for cid in target:
                info = await self._ghsa_info(cid)
                if info.get("_rate_limited"):
                    stats["ghsa_limited"] = True
                    break
                if info.get("ghsa_id"):
                    stats["github"] += 1
                    results[cid].update({
                        "ghsa_id": info["ghsa_id"],
                        "ghsa_url": info.get("ghsa_url", ""),
                        "fix_version": info.get("fix_version", ""),
                    })
        if osv_on:
            for cid in target:
                info = await self._osv_info(cid)
                if info.get("osv_id"):
                    stats["osv"] += 1
                results[cid]["osv_id"] = info.get("osv_id", "")
                # GitHub 没查到 GHSA 时，用 OSV 的别名补上
                if not results[cid].get("ghsa_id") and info.get("ghsa_alias"):
                    results[cid]["ghsa_id"] = info["ghsa_alias"]
                    results[cid]["ghsa_url"] = (
                        f"https://osv.dev/vulnerability/{info['osv_id']}")

        rows = []
        for cid, fields in results.items():
            rows.append({"cve_id": cid, **fields})
        self.db.apply_enrichment(rows)
        return stats


def _ts() -> str:
    from datetime import datetime
    return datetime.now().isoformat(timespec="seconds")


# ---------- 对外入口 ----------

async def refresh(db, cfg: dict | None = None, mapping_path: Path | None = None,
                  progress: ProgressCB | None = None) -> dict:
    """对所有「有产品 + 有版本」的在线资产跑一轮 CVE 关联，结果整体替换。"""
    intel = CveIntel(db, cfg, mapping_path)

    def emit(pct: int, message: str, stage: str = "run") -> None:
        if progress:
            try:
                progress({"stage": stage, "pct": max(0, min(100, pct)),
                          "message": message})
            except Exception:
                pass

    services = db.cve_services()
    if not services:
        return {"ok": False, "message": "没有可关联的资产：需要同时有产品名和版本号",
                "findings": 0, "cves": 0}

    groups: dict[str, list[dict]] = {}
    for svc in services:
        groups.setdefault(norm_product(svc["product"]), []).append(svc)

    emit(2, f"共 {len(services)} 个已识别版本的服务，涉及 {len(groups)} 个产品")
    findings: list[dict] = []
    skipped: list[str] = []
    failed: list[str] = []
    used_variants: dict[str, list[str]] = {}
    new_hits = 0
    total = len(groups)

    try:
        for idx, (_, items) in enumerate(groups.items(), start=1):
            product = items[0]["product"]
            pct = 2 + int(idx / total * 74)
            emit(pct, f"[{idx}/{total}] 解析 CPE：{product}")
            try:
                variants, confidence = await intel.resolve_cpe(product)
                if not variants:
                    skipped.append(product)
                    continue
                used_variants[product] = variants
                vulns: list[dict] = []
                for variant in variants:
                    emit(pct, f"[{idx}/{total}] 拉取 CVE：{product} ({variant})")
                    vulns.extend(await intel.fetch_vulns(variant))
                # 多个命名空间会返回重复 CVE，按 id 去重
                uniq = {v["id"]: v for v in vulns}
                vuln_list = list(uniq.values())
                for svc in items:
                    findings.extend(intel.match_service(svc, vuln_list,
                                                        variants, confidence))

                # 新 CVE 补漏：NVD 还没回填 CPE 的近期漏洞，走 keywordSearch + CNA 区间
                if intel.new_enabled:
                    try:
                        candidates = await intel.discover_keyword(
                            product, set(uniq.keys()))
                        if candidates:
                            ranges_by_id: dict[str, list[list[dict]]] = {}
                            for c in candidates:
                                ranges_by_id[c["id"]] = await intel.cna_ranges(
                                    c["id"], product)
                            before = len(findings)
                            for svc in items:
                                findings.extend(intel.match_service_new(
                                    svc, candidates, ranges_by_id))
                            new_hits += len(findings) - before
                    except Exception as exc:
                        failed.append(f"{product} 新CVE补漏: {exc}")
            except Exception as exc:
                failed.append(f"{product}: {exc}")

        emit(80, "匹配 CISA KEV 已知被利用漏洞")
        kev_ids: set[str] = set()
        try:
            kev_ids = await intel.refresh_kev()
        except Exception as exc:
            failed.append(f"KEV: {exc}")

        emit(88, f"写入 {len(findings)} 条匹配结果")
        db.replace_findings(findings)
        kev_hits = db.apply_kev(kev_ids)

        emit(91, "补充 EPSS 利用概率")
        enrich_stats = {"github": 0, "osv": 0, "exploit": 0, "ghsa_limited": False}
        cve_ids: list[str] = []
        try:
            cve_ids = sorted({f["cve_id"] for f in findings})
            scores = await intel.epss_scores(cve_ids)
            db.apply_epss(scores)
        except Exception as exc:
            failed.append(f"EPSS: {exc}")

        # 三源富化：ExploitDB(来自 NVD refs) + GitHub Advisory + OSV
        emit(94, "富化 GitHub Advisory / OSV / 公开利用情报")
        try:
            enrich_stats = await intel.enrich_findings(cve_ids)
            if enrich_stats.get("ghsa_limited"):
                failed.append("GitHub Advisory 匿名配额用尽，已跳过（可配 token 提额）")
        except Exception as exc:
            failed.append(f"情报富化: {exc}")

        # ExploitDB 命中数（从 NVD references 带出，无需额外请求）
        enrich_stats["exploit"] = sum(1 for f in findings if f.get("exploit_ref"))

        # 把本轮推断出的映射固化到自动表：下次刷新直接命中，不再消耗 NVD 请求
        auto_count = intel.write_auto_map()
        unmapped = [{"product": k, **v} for k, v in intel.unmapped.items()]

        summary = db.findings_summary()
        emit(100, f"关联完成：{summary['cves']} 个 CVE 命中 {summary['assets']} 个服务",
             stage="done")
        return {
            "ok": True,
            "services": len(services),
            "products": len(used_variants),
            "skipped": skipped,
            "failed": failed,
            "kev": kev_hits,
            "new_cve_hits": new_hits,
            "nvd_requests": intel.client.requests,
            "enrichment": enrich_stats,
            "auto_mapped": auto_count,
            "unmapped": unmapped,
            **summary,
        }
    finally:
        await intel.client.close()
