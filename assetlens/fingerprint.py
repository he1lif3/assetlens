"""指纹规则加载与匹配：端口映射、服务 Banner、HTTP Web 应用。"""
from __future__ import annotations

import base64
import re
from pathlib import Path
from typing import Any

import yaml

try:
    import mmh3  # type: ignore
except ImportError:  # favicon hash 是可选能力
    mmh3 = None


class FingerprintLibrary:
    def __init__(self, directory: str | Path):
        self.dir = Path(directory)
        self.ports: dict[str, Any] = {}
        self.http: list[dict] = []
        self.services: list[dict] = []
        self._http_compiled: list[tuple[dict, list[re.Pattern]]] = []
        self._service_compiled: list[tuple[dict, re.Pattern | None]] = []
        self.load()

    def load(self) -> None:
        # 多文件可插拔：ports*.yaml 深度合并，http*.yaml / services*.yaml 列表合并后按 id 去重。
        # 文件名排序决定优先级（ports.yaml 先于 ports_extra.yaml），后者可覆盖同名规则。
        # 用户自定义内网规则建议放 ports_custom.yaml / http_custom.yaml / services_custom.yaml。
        self.ports = {}
        for path in sorted(self.dir.glob("ports*.yaml")):
            data = self._yaml(path, default={}) or {}
            if not isinstance(data, dict):
                continue
            ps = data.get("port_services") or {}
            if isinstance(ps, dict):
                self.ports.setdefault("port_services", {}).update(
                    {str(k): v for k, v in ps.items()})
            for key in ("web_ports", "common_ports"):
                vals = data.get(key) or []
                if not isinstance(vals, list):
                    continue
                cur = self.ports.setdefault(key, [])
                for v in vals:
                    try:
                        iv = int(v)
                    except (TypeError, ValueError):
                        continue
                    if iv not in cur:
                        cur.append(iv)

        self.http = self._dedupe(self._collect("http*.yaml"))
        self.services = self._dedupe(self._collect("services*.yaml"))
        self._compile()

    def apply_custom(self, http_rules: list[dict], service_rules: list[dict]) -> None:
        """把手动添加的规则并进内存库：同 id 覆盖内置，且排在前面优先命中。

        重新 load() 保证 YAML 改动后仍以文件为准，自定义规则永远叠在文件之上。
        """
        self.load()
        custom_http = [r for r in http_rules if isinstance(r, dict) and r.get("id")]
        if custom_http:
            ids = {str(r["id"]) for r in custom_http}
            self.http = custom_http + [r for r in self.http if str(r.get("id")) not in ids]
        custom_svc = [r for r in service_rules if isinstance(r, dict) and r.get("id")]
        if custom_svc:
            ids = {str(r["id"]) for r in custom_svc}
            self.services = custom_svc + [r for r in self.services
                                          if str(r.get("id")) not in ids]
        self._compile()

    def _compile(self) -> None:
        self._http_compiled = []
        for rule in self.http:
            vregex = rule.get("version_regex")
            try:
                compiled = re.compile(vregex, re.I) if vregex else None
            except re.error:
                compiled = None
            self._http_compiled.append((rule, compiled))

        self._service_compiled = []
        for rule in self.services:
            bregex = (rule.get("match") or {}).get("banner_regex")
            try:
                compiled = re.compile(bregex, re.I | re.S) if bregex else None
            except re.error:
                compiled = None
            self._service_compiled.append((rule, compiled))

    def _collect(self, pattern: str) -> list[dict]:
        rules: list[dict] = []
        for path in sorted(self.dir.glob(pattern)):
            data = self._yaml(path, default=[]) or []
            if isinstance(data, list):
                rules.extend(r for r in data if isinstance(r, dict) and r.get("id"))
        return rules

    @staticmethod
    def _dedupe(rules: list[dict]) -> list[dict]:
        """同名 id 以最后加载的文件为准（便于修正/覆盖内置规则）。"""
        merged: dict[str, dict] = {}
        for r in rules:
            merged[str(r["id"])] = r
        return list(merged.values())

    def _yaml(self, name: str | Path, default: Any) -> Any:
        path = Path(name) if isinstance(name, Path) else self.dir / str(name)
        if not path.exists():
            return default
        try:
            with path.open("r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
            return data if data is not None else default
        except (yaml.YAMLError, OSError):
            return default

    @property
    def common_ports(self) -> list[int]:
        return [int(p) for p in self.ports.get("common_ports", [])]

    @property
    def web_ports(self) -> list[int]:
        return [int(p) for p in self.ports.get("web_ports", [])]

    def port_info(self, port: int) -> dict:
        return self.ports.get("port_services", {}).get(str(port), {})

    # ---------- 服务 Banner ----------

    def match_service(self, banner: str, port: int | None = None) -> dict | None:
        if not banner:
            return None
        text = banner[:4096]
        for rule, regex in self._service_compiled:
            allowed = rule.get("ports")
            if allowed and port is not None and int(port) not in {int(p) for p in allowed}:
                continue
            match = rule.get("match") or {}
            version = ""
            hit = False

            if regex is not None:
                m = regex.search(text)
                if m:
                    hit = True
                    group = int(rule.get("version_group", 1) or 1)
                    if 0 < group <= m.re.groups:
                        version = (m.group(group) or "").strip()

            if not hit:
                contains = match.get("banner_contains") or []
                hit = any(str(s).lower() in text.lower() for s in contains if s)

            if not hit:
                continue

            return {
                "id": rule.get("id", ""),
                "name": rule.get("name", ""),
                "product": rule.get("product") or rule.get("name", ""),
                "version": version,
                "category": rule.get("category", ""),
                "severity": rule.get("severity", "info"),
                "matched_by": "banner",
                "evidence": text[:300],
            }
        return None

    # ---------- HTTP Web 应用 ----------

    @staticmethod
    def _needle_hit(needle: str, haystack_lower: str) -> bool:
        """短关键词必须按独立词命中，避免 "rap" 命中 "graph"、"waf" 命中 "software"。

        规则库里有 40 个长度 <=4 的纯字母/数字关键词，直接子串匹配在内网页面上
        误报率很高（JetBrains Mono 字体、Typography 之类都会中招）。
        """
        s = str(needle).lower()
        if not s:
            return False
        if re.fullmatch(r"[a-z0-9]{1,4}", s):
            return re.search(r"(?<![a-z0-9])" + re.escape(s) + r"(?![a-z0-9])",
                             haystack_lower) is not None
        return s in haystack_lower

    @staticmethod
    def favicon_hash(favicon_bytes: bytes) -> str | None:
        if not favicon_bytes or mmh3 is None:
            return None
        try:
            return str(mmh3.hash(base64.b64encode(favicon_bytes).decode("ascii")))
        except Exception:
            return None

    def match_http(self, resp: dict) -> list[dict]:
        body = (resp.get("body") or "")[:262144]
        body_lower = body.lower()
        title = (resp.get("title") or "").lower()
        headers = {str(k).lower(): str(v) for k, v in (resp.get("headers") or {}).items()}
        header_blob = "\n".join(f"{k}: {v}" for k, v in headers.items()).lower()
        cookie_blob = str(headers.get("set-cookie", "")).lower()
        favhash = str(resp.get("favicon_hash") or "")

        results: list[dict] = []
        for rule, vregex in self._http_compiled:
            m = rule.get("match") or {}
            score = 0
            evidence = ""

            for needle in m.get("body_any") or []:
                if needle and self._needle_hit(needle, body_lower):
                    score += 2
                    evidence = evidence or f"body: {needle}"
                    break
            if m.get("body_all"):
                needles = [str(n).lower() for n in m["body_all"] if n]
                if needles and all(self._needle_hit(n, body_lower) for n in needles):
                    score += 3
                    evidence = evidence or "body: all patterns"
            for needle in m.get("title_any") or []:
                if needle and self._needle_hit(needle, title):
                    score += 3
                    evidence = evidence or f"title: {needle}"
                    break
            for needle in m.get("header_any") or []:
                if needle and str(needle).lower() in header_blob:
                    score += 2
                    evidence = evidence or f"header: {needle}"
                    break
            for needle in m.get("cookie_any") or []:
                if needle and str(needle).lower() in cookie_blob:
                    score += 2
                    evidence = evidence or f"cookie: {needle}"
                    break
            for needle in m.get("favicon_hash_any") or []:
                if favhash and str(needle) == favhash:
                    score += 5
                    evidence = evidence or f"favicon: {favhash}"
                    break

            if score == 0:
                continue

            version = ""
            sources = body + "\n" + header_blob
            if vregex is not None:
                hit = vregex.search(body) or vregex.search(header_blob)
                if hit and hit.lastindex:
                    version = (hit.group(hit.lastindex) or "").strip()

            # 通用版本兜底：版本是漏洞自查的关键字段，不能只依赖规则自带正则
            if not version:
                rid = str(rule.get("id", "")).lower().replace("-", "")
                rname = str(rule.get("name", "")).lower().split()[0] if rule.get("name") else ""
                # 1) 产品专用响应头，如 X-Jenkins: 2.441
                for key, val in headers.items():
                    if rid and rid in key.lower().replace("-", ""):
                        m = re.match(r"^v?([0-9][0-9.]*)$", val.strip())
                        if m:
                            version = m.group(1)
                            break
                # 2) 产品名后跟版本号，如 nginx/1.24.0、Jenkins ver. 2.441
                if not version and rname:
                    m = re.search(
                        re.escape(rname) + r"[/ ]+(?:ver\.?\s*)?v?([0-9][0-9.]*)",
                        sources, re.I,
                    )
                    if m:
                        version = m.group(1)

            results.append({
                "id": rule.get("id", ""),
                "name": rule.get("name", ""),
                "product": rule.get("name", ""),
                "version": version,
                "category": rule.get("category", ""),
                "severity": rule.get("severity", "info"),
                "score": score,
                "matched_by": "http",
                "evidence": evidence,
            })

        results.sort(key=lambda r: (-r["score"], r["id"]))
        return results
