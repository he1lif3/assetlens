"""SQLite 持久化层：资产、服务、扫描任务、轮次快照、CVE 情报缓存。"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

from .x509 import days_left


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _ago(hours: float = 0, days: float = 0) -> str:
    return (datetime.now() - timedelta(hours=hours, days=days)).isoformat(timespec="seconds")


# 轮次之间比较这些字段，用于识别「同一个端口换了个版本/产品」
DIFF_FIELDS = ("service", "product", "version")

# Web 服务口径与 stats() 保持一致：常见 Web 端口，或指纹识别出的 http/https 服务
WEB_PORT_HINT = frozenset({80, 443, 808, 8080, 8443, 8000, 8001, 8008, 8081, 8082,
                           8090, 8098, 8888, 9000, 9001, 9060, 9080, 9090, 10000})


def _is_web(port: Any, service: Any) -> bool:
    return int(port) in WEB_PORT_HINT or "http" in str(service or "").lower()


# ---------- 版本号语义比较 ----------
# 不能按字符串比："1.9" 字符串上 > "1.31"，但语义上 1.9 < 1.31。
_PRE_RELEASE_RANK = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2,
                     "rc": 3, "c": 3, "pre": 4, "preview": 4}


def parse_version(value: Any) -> tuple[tuple[int, ...], int, int] | None:
    """把版本串解析为 (主版本数字段, 预发布序, 预发布号)，无法解析返回 None。

    - 前导 v/V 去掉；数字段补齐尾部的 0 由比较阶段处理
    - 预发布标记 dev<alpha<beta<rc<pre，无标记视为正式发布（序=5，最大）
    - 分隔点/连字符后的第一段字母若为已知预发布标记，则其后数字算预发布号
      （如 1.2.3-rc1 → 主版本(1,2,3)、序 rc、预发布号 1）
    - 发行版后缀（1.2.3-ubuntu、1.2.3+deb11）里的未知字母忽略，不并入主版本
    """
    s = str(value or "").strip().lower()
    if not s:
        return None
    if s.startswith("v"):
        s = s[1:]
    # 以预发布标记切分：标记前是主版本，标记后的数字是预发布号
    pre_rank, pre_num = 5, 0
    core = s
    m = re.search(r"[.\-_]?(dev|alpha|beta|rc|pre|preview)([.\-_]?\d+)?(?:[.\-_]|$)", s)
    if not m:
        m = re.search(r"[.\-_]?([abc])(\d+)?(?:[.\-_]|$)", s)  # a/b/c 简写
    if m:
        pre_rank = _PRE_RELEASE_RANK.get(m.group(1), 5)
        if m.group(2):
            d = re.search(r"\d+", m.group(2))
            if d:
                pre_num = int(d.group())
        core = s[:m.start()]
    # 主版本段：core 里所有独立数字块（处理 003.008 这种前导零写法）
    nums = tuple(int(x) for x in re.findall(r"\d+", core))
    if not nums:
        return None
    return (nums, pre_rank, pre_num)


def version_cmp(a: Any, b: Any) -> int | None:
    """语义比较版本 a 与 b：a<b 返回 -1，相等 0，a>b 返回 1；任一无法解析返回 None。"""
    pa, pb = parse_version(a), parse_version(b)
    if pa is None or pb is None:
        return None
    na, ra, sa = pa
    nb, rb, sb = pb
    n = max(len(na), len(nb))
    na = na + (0,) * (n - len(na))
    nb = nb + (0,) * (n - len(nb))
    if na != nb:
        return -1 if na < nb else 1
    if ra != rb:
        return -1 if ra < rb else 1
    if sa != sb:
        return -1 if sa < sb else 1
    return 0


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.Lock()
        self._init_schema()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        # 语义化版本比较注入 SQL 层；无法解析的版本比较返回 NULL（不满足任何条件）
        conn.create_function("vercmp", 2, version_cmp, deterministic=True)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as c:
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS hosts (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip          TEXT NOT NULL UNIQUE,
                    hostname    TEXT,
                    mac         TEXT,
                    os          TEXT,
                    first_seen  TEXT,
                    last_seen   TEXT,
                    last_scan   INTEGER
                );

                CREATE TABLE IF NOT EXISTS services (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    host_id      INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                    ip           TEXT NOT NULL,
                    port         INTEGER NOT NULL,
                    protocol     TEXT NOT NULL DEFAULT 'tcp',
                    state        TEXT NOT NULL DEFAULT 'open',
                    service      TEXT,
                    product      TEXT,
                    version      TEXT,
                    title        TEXT,
                    banner       TEXT,
                    tls_cn       TEXT,
                    tls_issuer   TEXT,
                    tls_detail   TEXT,
                    icon         TEXT,
                    fingerprints TEXT NOT NULL DEFAULT '[]',
                    evidence     TEXT NOT NULL DEFAULT '{}',
                    first_seen   TEXT,
                    last_seen    TEXT,
                    scan_id      INTEGER,
                    miss_count   INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(host_id, port, protocol)
                );

                CREATE TABLE IF NOT EXISTS scan_runs (
                    id             INTEGER PRIMARY KEY AUTOINCREMENT,
                    targets        TEXT,
                    port_spec      TEXT,
                    status         TEXT NOT NULL DEFAULT 'running',
                    started_at     TEXT,
                    finished_at    TEXT,
                    hosts_found    INTEGER DEFAULT 0,
                    services_found INTEGER DEFAULT 0,
                    message        TEXT,
                    scope_hosts    TEXT,
                    scope_ports    TEXT
                );

                -- 每一轮扫描的资产快照：仅作为「那一轮到底看到了什么」的留档
                CREATE TABLE IF NOT EXISTS service_snapshots (
                    scan_id    INTEGER NOT NULL,
                    ip         TEXT NOT NULL,
                    port       INTEGER NOT NULL,
                    protocol   TEXT NOT NULL DEFAULT 'tcp',
                    service    TEXT,
                    product    TEXT,
                    version    TEXT,
                    created_at TEXT,
                    PRIMARY KEY (scan_id, ip, port, protocol)
                );

                -- 手动添加的指纹规则：内置规则在 fingerprints/*.yaml，
                -- 这里只存用户补充/覆盖的，重启与重新构建镜像都不丢
                CREATE TABLE IF NOT EXISTS custom_fingerprints (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind       TEXT NOT NULL,
                    rule_id    TEXT NOT NULL,
                    name       TEXT NOT NULL,
                    category   TEXT,
                    payload    TEXT NOT NULL,
                    created_at TEXT,
                    updated_at TEXT,
                    UNIQUE(kind, rule_id)
                );

                -- 外部情报缓存（NVD CPE/漏洞、EPSS），避免重复消耗接口配额
                CREATE TABLE IF NOT EXISTS intel_cache (
                    key        TEXT PRIMARY KEY,
                    kind       TEXT NOT NULL,
                    payload    TEXT NOT NULL,
                    fetched_at TEXT NOT NULL
                );

                -- CISA KEV 已知被利用漏洞目录
                CREATE TABLE IF NOT EXISTS kev (
                    cve_id      TEXT PRIMARY KEY,
                    vendor      TEXT,
                    product     TEXT,
                    name        TEXT,
                    date_added  TEXT,
                    due_date    TEXT,
                    ransomware  TEXT
                );

                -- 版本 -> CVE 的匹配结果
                CREATE TABLE IF NOT EXISTS cve_findings (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    service_id    INTEGER,
                    ip            TEXT,
                    port          INTEGER,
                    product       TEXT,
                    version       TEXT,
                    cve_id        TEXT NOT NULL,
                    severity      TEXT,
                    cvss          REAL,
                    kev           INTEGER NOT NULL DEFAULT 0,
                    epss          REAL,
                    confidence    TEXT,
                    match_type    TEXT,
                    matched_cpe   TEXT,
                    summary       TEXT,
                    published     TEXT,
                    checked_at    TEXT,
                    UNIQUE(service_id, cve_id)
                );

                -- 定时扫描计划（同时也是「扫描模板」：目标 + 端口集 + 并发）
                CREATE TABLE IF NOT EXISTS scan_schedules (
                    id               INTEGER PRIMARY KEY AUTOINCREMENT,
                    name             TEXT NOT NULL,
                    targets          TEXT NOT NULL,
                    port_spec        TEXT NOT NULL DEFAULT 'common',
                    concurrency      INTEGER DEFAULT 250,
                    mode             TEXT NOT NULL DEFAULT 'daily',
                    at_time          TEXT DEFAULT '02:00',
                    weekdays         TEXT DEFAULT '1,2,3,4,5',
                    interval_minutes INTEGER DEFAULT 1440,
                    auto_cve         INTEGER NOT NULL DEFAULT 0,
                    enabled          INTEGER NOT NULL DEFAULT 1,
                    created_at       TEXT,
                    updated_at       TEXT,
                    next_run_at      TEXT,
                    last_run_at      TEXT,
                    last_scan_id     INTEGER,
                    last_status      TEXT,
                    last_message     TEXT,
                    run_count        INTEGER NOT NULL DEFAULT 0,
                    skip_count       INTEGER NOT NULL DEFAULT 0
                );

                -- 独立的 CVE 情报关联计划（与扫描计划解耦，只跑关联不扫描）
                CREATE TABLE IF NOT EXISTS cve_schedules (
                    id               INTEGER PRIMARY KEY AUTOINCREMENT,
                    name             TEXT NOT NULL,
                    mode             TEXT NOT NULL DEFAULT 'daily',
                    at_time          TEXT DEFAULT '03:30',
                    weekdays         TEXT DEFAULT '1,2,3,4,5',
                    interval_minutes INTEGER DEFAULT 1440,
                    enabled          INTEGER NOT NULL DEFAULT 1,
                    created_at       TEXT,
                    updated_at       TEXT,
                    next_run_at      TEXT,
                    last_run_at      TEXT,
                    last_status      TEXT,
                    last_message     TEXT,
                    run_count        INTEGER NOT NULL DEFAULT 0,
                    skip_count       INTEGER NOT NULL DEFAULT 0
                );

                -- 本地账号：口令只存 PBKDF2 哈希
                CREATE TABLE IF NOT EXISTS users (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    role          TEXT NOT NULL DEFAULT 'viewer',
                    enabled       INTEGER NOT NULL DEFAULT 1,
                    created_at    TEXT,
                    last_login_at TEXT,
                    last_login_ip TEXT
                );

                -- 登录会话：只存令牌的 sha256，泄库也换不出可用令牌
                CREATE TABLE IF NOT EXISTS sessions (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    token_hash TEXT NOT NULL UNIQUE,
                    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at TEXT,
                    last_seen  TEXT,
                    expires_at TEXT NOT NULL,
                    ip         TEXT,
                    ua         TEXT
                );

                -- 关键动作留痕：登录成败、账号增删改、清空数据
                CREATE TABLE IF NOT EXISTS audit_log (
                    id       INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts       TEXT,
                    username TEXT,
                    action   TEXT,
                    target   TEXT,
                    ip       TEXT,
                    result   TEXT
                );

                -- 消息推送渠道：企业微信/钉钉/飞书群机器人、通用 Webhook、邮件
                CREATE TABLE IF NOT EXISTS notify_channels (
                    id                INTEGER PRIMARY KEY AUTOINCREMENT,
                    name              TEXT NOT NULL,
                    type              TEXT NOT NULL DEFAULT 'webhook',
                    url               TEXT NOT NULL DEFAULT '',
                    secret            TEXT NOT NULL DEFAULT '',
                    recipients        TEXT NOT NULL DEFAULT '',
                    smtp_config       TEXT NOT NULL DEFAULT '{}',
                    enabled           INTEGER NOT NULL DEFAULT 1,
                    created_at        TEXT,
                    updated_at        TEXT,
                    last_test_at      TEXT,
                    last_test_status  TEXT,
                    last_test_message TEXT
                );

                -- 推送规则：asset（新发现资产）/ vuln（新发现漏洞），条件存 config JSON
                CREATE TABLE IF NOT EXISTS notify_rules (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    name          TEXT NOT NULL,
                    kind          TEXT NOT NULL,
                    channel_id    INTEGER REFERENCES notify_channels(id) ON DELETE SET NULL,
                    enabled       INTEGER NOT NULL DEFAULT 1,
                    config        TEXT NOT NULL DEFAULT '{}',
                    created_at    TEXT,
                    updated_at    TEXT,
                    last_fired_at TEXT,
                    fire_count    INTEGER NOT NULL DEFAULT 0
                );

                -- 推送历史：dedup_key 用于同一资产/漏洞只通知一次
                CREATE TABLE IF NOT EXISTS notify_history (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id      INTEGER,
                    rule_name    TEXT,
                    channel_id   INTEGER,
                    channel_name TEXT,
                    kind         TEXT,
                    title        TEXT,
                    content      TEXT,
                    dedup_key    TEXT NOT NULL DEFAULT '',
                    status       TEXT NOT NULL DEFAULT 'ok',
                    error        TEXT,
                    created_at   TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_services_ip      ON services(ip);
                CREATE INDEX IF NOT EXISTS idx_services_port    ON services(port);
                CREATE INDEX IF NOT EXISTS idx_services_product ON services(product);
                CREATE INDEX IF NOT EXISTS idx_services_host    ON services(host_id);
                CREATE INDEX IF NOT EXISTS idx_snap_key         ON service_snapshots(ip, port, protocol);
                CREATE INDEX IF NOT EXISTS idx_findings_cve     ON cve_findings(cve_id);
                CREATE INDEX IF NOT EXISTS idx_findings_service ON cve_findings(service_id);
                CREATE INDEX IF NOT EXISTS idx_sessions_user    ON sessions(user_id);
                CREATE INDEX IF NOT EXISTS idx_sessions_exp     ON sessions(expires_at);
                CREATE INDEX IF NOT EXISTS idx_audit_ts         ON audit_log(ts);
                CREATE INDEX IF NOT EXISTS idx_notify_hist_rule ON notify_history(rule_id, dedup_key);
                CREATE INDEX IF NOT EXISTS idx_notify_hist_ts   ON notify_history(created_at);
                """
            )
            # 老库轻量迁移：只加列，不动已有数据
            cols = {r["name"] for r in c.execute("PRAGMA table_info(services)")}
            if "miss_count" not in cols:
                c.execute("ALTER TABLE services ADD COLUMN miss_count INTEGER NOT NULL DEFAULT 0")
            for col in ("tls_detail", "icon"):
                if col not in cols:
                    c.execute(f"ALTER TABLE services ADD COLUMN {col} TEXT")
            run_cols = {r["name"] for r in c.execute("PRAGMA table_info(scan_runs)")}
            for col in ("scope_hosts", "scope_ports"):
                if col not in run_cols:
                    c.execute(f"ALTER TABLE scan_runs ADD COLUMN {col} TEXT")
            for col in ("scope_host_count", "scope_port_count"):
                if col not in run_cols:
                    c.execute(f"ALTER TABLE scan_runs ADD COLUMN {col} INTEGER DEFAULT 0")
            # 扫描来源：manual（手动）/ schedule（定时计划触发）
            for col, ddl in (("trigger_type", "TEXT DEFAULT 'manual'"),
                             ("schedule_id", "INTEGER"),
                             ("schedule_name", "TEXT")):
                if col not in run_cols:
                    c.execute(f"ALTER TABLE scan_runs ADD COLUMN {col} {ddl}")
            # CVE 情报富化：GitHub Advisory / ExploitDB / OSV 交叉验证
            finding_cols = {r["name"] for r in c.execute("PRAGMA table_info(cve_findings)")}
            for col, ddl in (("ghsa_id", "TEXT"), ("ghsa_url", "TEXT"),
                             ("exploit_ref", "TEXT"), ("osv_id", "TEXT"),
                             ("fix_version", "TEXT"), ("enriched_at", "TEXT")):
                if col not in finding_cols:
                    c.execute(f"ALTER TABLE cve_findings ADD COLUMN {col} {ddl}")
            # 首次发现时间：整表替换关联结果时沿用旧键的首次时间，
            # 用于「新发现漏洞」推送，避免每轮都把老漏洞当新的推一遍
            if "first_seen" not in finding_cols:
                c.execute("ALTER TABLE cve_findings ADD COLUMN first_seen TEXT")
            # 邮件渠道自带 SMTP 配置（JSON），每个邮箱可独立设置
            channel_cols = {r["name"] for r in c.execute("PRAGMA table_info(notify_channels)")}
            if "smtp_config" not in channel_cols:
                c.execute("ALTER TABLE notify_channels ADD COLUMN smtp_config TEXT NOT NULL DEFAULT '{}'")

    # ---------- 扫描任务 ----------

    def new_scan(self, targets: str, port_spec: str, trigger_type: str = "manual",
                 schedule_id: int | None = None, schedule_name: str = "") -> int:
        with self._write_lock, self._conn() as c:
            cur = c.execute(
                """INSERT INTO scan_runs(targets, port_spec, status, started_at,
                                         trigger_type, schedule_id, schedule_name)
                   VALUES(?,?,?,?,?,?,?)""",
                (targets[:2000], str(port_spec), "running", _now(),
                 trigger_type, schedule_id, (schedule_name or "")[:120]),
            )
            return int(cur.lastrowid)

    def set_scan_scope(self, scan_id: int, hosts: Iterable[str],
                       ports: Iterable[int]) -> None:
        """记录本轮扫描的实际范围（IP 列表 + 压缩端口表达式），离线判定要用。"""
        host_list = list(hosts)
        host_blob = json.dumps(host_list[:65536])
        port_list = list(ports)
        port_blob = compress_ports(port_list)
        with self._write_lock, self._conn() as c:
            c.execute("""UPDATE scan_runs SET scope_hosts=?, scope_ports=?,
                                scope_host_count=?, scope_port_count=? WHERE id=?""",
                      (host_blob, port_blob, len(host_list), len(port_list), scan_id))

    def finish_scan(self, scan_id: int, hosts: int, services: int,
                    status: str = "done", message: str = "") -> None:
        with self._write_lock, self._conn() as c:
            c.execute(
                """UPDATE scan_runs SET status=?, finished_at=?, hosts_found=?,
                   services_found=?, message=? WHERE id=?""",
                (status, _now(), hosts, services, message[:1000], scan_id),
            )

    def list_scans(self, limit: int = 20) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                """SELECT r.*, (SELECT COUNT(*) FROM service_snapshots s
                                WHERE s.scan_id=r.id) AS snapshot_count
                   FROM scan_runs r ORDER BY r.id DESC LIMIT ?""", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def get_scan(self, scan_id: int) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM scan_runs WHERE id=?", (scan_id,)).fetchone()
        return dict(row) if row else None

    # ---------- 资产写入 ----------

    def upsert_host(self, ip: str, scan_id: int | None = None, **fields: Any) -> int:
        ts = _now()
        with self._write_lock, self._conn() as c:
            row = c.execute("SELECT id FROM hosts WHERE ip=?", (ip,)).fetchone()
            if row is None:
                cur = c.execute(
                    """INSERT INTO hosts(ip, hostname, mac, os, first_seen, last_seen, last_scan)
                       VALUES(?,?,?,?,?,?,?)""",
                    (ip, fields.get("hostname"), fields.get("mac"), fields.get("os"),
                     ts, ts, scan_id),
                )
                return int(cur.lastrowid)
            hid = int(row["id"])
            updates, values = ["last_seen=?"], [ts]
            if scan_id is not None:
                updates.append("last_scan=?")
                values.append(scan_id)
            for key in ("hostname", "mac", "os"):
                if fields.get(key):
                    updates.append(f"{key}=?")
                    values.append(fields[key])
            values.append(hid)
            c.execute(f"UPDATE hosts SET {', '.join(updates)} WHERE id=?", values)
            return hid

    def upsert_service(self, host_id: int, ip: str, port: int, scan_id: int | None = None,
                       **fields: Any) -> int | None:
        ts = _now()
        with self._write_lock, self._conn() as c:
            row = c.execute(
                "SELECT id, product, version FROM services WHERE host_id=? AND port=? AND protocol=?",
                (host_id, port, fields.get("protocol", "tcp")),
            ).fetchone()

            fingerprints = fields.get("fingerprints") or []
            evidence = fields.get("evidence") or {}
            tls_detail = fields.get("tls_detail") or {}
            payload = (
                fields.get("service"),
                fields.get("product"),
                fields.get("version"),
                fields.get("title"),
                fields.get("banner"),
                fields.get("tls_cn"),
                fields.get("tls_issuer"),
                json.dumps(tls_detail, ensure_ascii=False) if tls_detail else "",
                fields.get("icon"),
                json.dumps(fingerprints, ensure_ascii=False),
                json.dumps(evidence, ensure_ascii=False),
            )

            if row is None:
                cur = c.execute(
                    """INSERT INTO services(
                        host_id, ip, port, protocol, state, service, product, version,
                        title, banner, tls_cn, tls_issuer, tls_detail, icon,
                        fingerprints, evidence,
                        first_seen, last_seen, scan_id, miss_count)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)""",
                    (host_id, ip, port, fields.get("protocol", "tcp"),
                     fields.get("state", "open"), *payload, ts, ts, scan_id),
                )
                return int(cur.lastrowid)

            # 已有记录：只覆盖本次探测拿到的非空值，保留历史中更丰富的信息
            # 本轮又看到了 -> 清掉连续未命中计数，从「离线」恢复为在线
            sets = ["last_seen=?", "state=?", "miss_count=0"]
            vals: list[Any] = [ts, fields.get("state", "open")]
            cols = ("service", "product", "version", "title", "banner",
                    "tls_cn", "tls_issuer", "tls_detail", "icon",
                    "fingerprints", "evidence")
            for col, val in zip(cols, payload):
                if val not in (None, "", "[]", "{}"):
                    sets.append(f"{col}=?")
                    vals.append(val)
            if scan_id is not None:
                sets.append("scan_id=?")
                vals.append(scan_id)
            vals.append(row["id"])

            # 产品/版本变了，旧的 CVE 结论就失效了：必须清掉，
            # 否则看板上会一直挂着「已经升级掉的版本」的漏洞数
            new_prod = (fields.get("product") or row["product"] or "").strip()
            new_ver = (fields.get("version") or row["version"] or "").strip()
            stale = (new_prod != (row["product"] or "").strip()
                     or new_ver != (row["version"] or "").strip())
            if stale and (new_prod or new_ver):
                c.execute("DELETE FROM cve_findings WHERE service_id=?", (row["id"],))

            c.execute(f"UPDATE services SET {', '.join(sets)} WHERE id=?", vals)
            return int(row["id"])

    # ---------- 轮次快照与趋势 ----------

    def snapshot_scan(self, scan_id: int) -> int:
        """把本轮扫描到的在线资产固化一份快照（对比的唯一数据源）。"""
        with self._write_lock, self._conn() as c:
            cur = c.execute(
                """INSERT OR IGNORE INTO service_snapshots(
                       scan_id, ip, port, protocol, service, product, version, created_at)
                   SELECT ?, ip, port, protocol, service, product, version, ?
                   FROM services WHERE scan_id=? AND state!='offline'""",
                (scan_id, _now(), scan_id),
            )
            return int(cur.rowcount or 0)

    def schedule_round_stats(self) -> dict[int, dict]:
        """每个定时计划「跑完且有快照」的轮次数与最近一轮时间。

        计划下拉框靠它标注轮次；没有轮次的计划也要能被选中（前端提示等下一轮）。
        """
        with self._conn() as c:
            rows = c.execute(
                """SELECT r.schedule_id AS sid, COUNT(*) AS rounds,
                          MAX(r.started_at) AS last_at, MAX(r.id) AS last_scan_id
                   FROM scan_runs r
                   WHERE r.schedule_id IS NOT NULL AND r.status='done'
                     AND EXISTS(SELECT 1 FROM service_snapshots s WHERE s.scan_id=r.id)
                   GROUP BY r.schedule_id"""
            ).fetchall()
        return {int(r["sid"]): dict(r) for r in rows}

    def trend(self, schedule_id: int, limit: int = 60) -> dict:
        """某个定时计划各轮的资产规模与结构变化（折线图数据源）。

        同一计划的 targets / port_spec 基本固定，轮次之间才连得成一条线。
        万一计划被改过范围，会在对应轮次标 scope_changed，前端据此提示折线断点。
        """
        with self._conn() as c:
            rows = c.execute(
                """SELECT r.id, r.started_at, r.finished_at, r.hosts_found,
                          r.services_found, r.scope_host_count, r.scope_port_count,
                          r.port_spec
                   FROM scan_runs r
                   WHERE r.schedule_id=? AND r.status='done'
                     AND EXISTS(SELECT 1 FROM service_snapshots s WHERE s.scan_id=r.id)
                   ORDER BY r.id DESC LIMIT ?""",
                (schedule_id, max(1, int(limit))),
            ).fetchall()
        rounds = [dict(r) for r in reversed(rows)]        # 折线从早到晚
        if not rounds:
            return {"schedule_id": schedule_id, "rounds": [], "service_top": [],
                    "message": "这个计划还没有跑完一轮，等第一轮结束后就有数据"}

        ids = [r["id"] for r in rounds]
        marks = ",".join("?" * len(ids))
        with self._conn() as c:
            snaps = c.execute(
                f"""SELECT scan_id, ip, port, protocol, service, product, version
                    FROM service_snapshots WHERE scan_id IN ({marks})""", ids
            ).fetchall()
            # CVE 无法按历史时点还原，统一按「当前情报口径」回溯计算每一轮
            cve_rows = c.execute(
                f"""SELECT s.scan_id AS scan_id, COUNT(DISTINCT f.cve_id) AS n
                    FROM service_snapshots s
                    JOIN services sv
                      ON sv.ip=s.ip AND sv.port=s.port AND sv.protocol=s.protocol
                    JOIN cve_findings f ON f.service_id=sv.id
                    WHERE s.scan_id IN ({marks})
                    GROUP BY s.scan_id""", ids
            ).fetchall()
        cve_map = {int(r["scan_id"]): int(r["n"] or 0) for r in cve_rows}
        by_scan: dict[int, list[sqlite3.Row]] = {}
        for row in snaps:
            by_scan.setdefault(int(row["scan_id"]), []).append(row)

        series: list[dict] = []
        prev: dict[str, sqlite3.Row] | None = None
        prev_scope: tuple[int, int] | None = None
        for r in rounds:
            rows = by_scan.get(r["id"], [])
            cur = {f"{x['ip']}:{x['port']}/{x['protocol']}": x for x in rows}
            new = gone = changed = 0
            if prev is not None:
                new = len(cur.keys() - prev.keys())
                gone = len(prev.keys() - cur.keys())
                changed = sum(1 for k in cur.keys() & prev.keys()
                              if any((cur[k][f] or "").strip() != (prev[k][f] or "").strip()
                                     for f in DIFF_FIELDS))
            scope = (int(r["scope_host_count"] or 0), int(r["scope_port_count"] or 0))
            series.append({
                "scan_id": r["id"],
                "at": r["started_at"],
                "hosts": len({x["ip"] for x in rows}),
                "services": len(rows),
                "web": sum(1 for x in rows if _is_web(x["port"], x["service"])),
                "cve": cve_map.get(r["id"], 0),
                "new": new,
                "gone": gone,
                "changed": changed,
                "scope_host_count": scope[0],
                "scope_port_count": scope[1],
                "port_spec": r["port_spec"] or "",
                "scope_changed": prev_scope is not None and scope != prev_scope,
            })
            prev, prev_scope = cur, scope

        latest = series[-1]
        return {
            "schedule_id": schedule_id,
            "rounds": series,
            "latest": latest,
            "service_top": self._service_top(
                by_scan.get(latest["scan_id"], []),
                by_scan.get(series[-2]["scan_id"], []) if len(series) > 1 else [],
            ),
            "scope_changes": [s["scan_id"] for s in series if s["scope_changed"]],
        }

    @staticmethod
    def _service_top(cur_rows: list[sqlite3.Row], prev_rows: list[sqlite3.Row],
                     limit: int = 10) -> list[dict]:
        """最新一轮的服务类型排行，并带出相对上一轮的增减。"""

        def agg(rows: list[sqlite3.Row]) -> dict[str, dict]:
            out: dict[str, dict] = {}
            for x in rows:
                name = (x["service"] or "").strip() or "未识别"
                item = out.setdefault(name, {"count": 0, "hosts": set()})
                item["count"] += 1
                item["hosts"].add(x["ip"])
            return out

        cur, prev = agg(cur_rows), agg(prev_rows)
        top = sorted(cur.items(), key=lambda kv: (-kv[1]["count"], kv[0]))[:limit]
        return [{"name": name, "count": v["count"], "hosts": len(v["hosts"]),
                 "delta": v["count"] - int((prev.get(name) or {}).get("count", 0))}
                for name, v in top]

    def mark_offline(self, scan_id: int, scope_hosts: set[str],
                     scope_ports: set[int], after: int = 2) -> dict:
        """本轮扫描范围内、本次却没探测到的服务：累计未命中，达到阈值标记离线。

        只在「IP 和端口都在本轮范围内」时才算未命中，否则缩小范围扫描会误杀资产。
        """
        after = max(1, int(after))
        with self._conn() as c:
            rows = c.execute(
                """SELECT id, ip, port, miss_count FROM services
                   WHERE state!='offline' AND (scan_id IS NULL OR scan_id < ?)""",
                (scan_id,),
            ).fetchall()
        hits = [(int(r["id"]), int(r["miss_count"] or 0) + 1)
                for r in rows if r["ip"] in scope_hosts and int(r["port"]) in scope_ports]
        if not hits:
            return {"missed": 0, "offline": 0}
        offline = 0
        with self._write_lock, self._conn() as c:
            for sid, miss in hits:
                state = "offline" if miss >= after else "open"
                offline += 1 if state == "offline" else 0
                c.execute("UPDATE services SET miss_count=?, state=? WHERE id=?",
                          (miss, state, sid))
        return {"missed": len(hits), "offline": offline}

    # ---------- 自定义指纹 ----------

    @property
    def icons_dir(self) -> Path:
        """站点图标目录：与数据库同卷，容器重建不丢。"""
        return self.path.parent / "icons"

    def list_custom_fingerprints(self) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM custom_fingerprints ORDER BY kind, rule_id").fetchall()
        out = []
        for r in rows:
            item = dict(r)
            try:
                item["payload"] = json.loads(item.get("payload") or "{}")
            except (ValueError, TypeError):
                item["payload"] = {}
            out.append(item)
        return out

    def save_custom_fingerprint(self, kind: str, rule_id: str, name: str,
                                category: str, payload: dict) -> int:
        """同 kind + rule_id 视为修改，便于先加错的规则直接覆盖。"""
        ts = _now()
        blob = json.dumps(payload, ensure_ascii=False)
        with self._write_lock, self._conn() as c:
            row = c.execute(
                "SELECT id FROM custom_fingerprints WHERE kind=? AND rule_id=?",
                (kind, rule_id)).fetchone()
            if row:
                c.execute(
                    """UPDATE custom_fingerprints
                       SET name=?, category=?, payload=?, updated_at=? WHERE id=?""",
                    (name, category, blob, ts, row["id"]))
                return int(row["id"])
            cur = c.execute(
                """INSERT INTO custom_fingerprints(kind, rule_id, name, category,
                                                   payload, created_at, updated_at)
                   VALUES(?,?,?,?,?,?,?)""",
                (kind, rule_id, name, category, blob, ts, ts))
            return int(cur.lastrowid)

    def delete_custom_fingerprint(self, fid: int) -> bool:
        with self._write_lock, self._conn() as c:
            cur = c.execute("DELETE FROM custom_fingerprints WHERE id=?", (fid,))
            return bool(cur.rowcount)

    # ---------- 账号 / 会话 / 审计 ----------

    @staticmethod
    def _user_dict(row: sqlite3.Row) -> dict:
        d = dict(row)
        d.pop("password_hash", None)
        d["enabled"] = bool(d.get("enabled"))
        return d

    def count_users(self) -> int:
        with self._conn() as c:
            return int(c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"])

    def list_users(self) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                """SELECT id, username, role, enabled, created_at,
                          last_login_at, last_login_ip
                   FROM users ORDER BY id""").fetchall()
        return [self._user_dict(r) for r in rows]

    def get_user(self, uid: int) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        return dict(row) if row else None

    def get_user_by_name(self, username: str) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM users WHERE username=?",
                            (str(username or "").strip(),)).fetchone()
        return dict(row) if row else None

    def create_user(self, username: str, password_hash: str, role: str) -> int:
        with self._write_lock, self._conn() as c:
            cur = c.execute(
                """INSERT INTO users(username, password_hash, role, enabled, created_at)
                   VALUES(?,?,?,1,?)""",
                (str(username).strip(), password_hash, role, _now()))
            return int(cur.lastrowid)

    def update_user(self, uid: int, *, role: str | None = None,
                    password_hash: str | None = None,
                    enabled: bool | None = None) -> bool:
        sets, args = [], []
        if role is not None:
            sets.append("role=?"); args.append(role)
        if password_hash is not None:
            sets.append("password_hash=?"); args.append(password_hash)
        if enabled is not None:
            sets.append("enabled=?"); args.append(1 if enabled else 0)
        if not sets:
            return False
        args.append(uid)
        with self._write_lock, self._conn() as c:
            cur = c.execute(f"UPDATE users SET {', '.join(sets)} WHERE id=?", args)
            return bool(cur.rowcount)

    def delete_user(self, uid: int) -> bool:
        with self._write_lock, self._conn() as c:
            cur = c.execute("DELETE FROM users WHERE id=?", (uid,))
            return bool(cur.rowcount)

    def count_admins(self, exclude_id: int | None = None) -> int:
        """数一数还有几个启用的管理员，用来拦住「删掉最后一个管理员」。"""
        sql = "SELECT COUNT(*) n FROM users WHERE role='admin' AND enabled=1"
        args: tuple = ()
        if exclude_id is not None:
            sql += " AND id<>?"
            args = (exclude_id,)
        with self._conn() as c:
            return int(c.execute(sql, args).fetchone()["n"])

    def mark_login(self, uid: int, ip: str) -> None:
        with self._write_lock, self._conn() as c:
            c.execute("UPDATE users SET last_login_at=?, last_login_ip=? WHERE id=?",
                      (_now(), ip, uid))

    def create_session(self, token_hash: str, uid: int, hours: float,
                       ip: str, ua: str) -> str:
        now = datetime.now()
        expires = (now + timedelta(hours=hours)).isoformat(timespec="seconds")
        with self._write_lock, self._conn() as c:
            c.execute(
                """INSERT INTO sessions(token_hash, user_id, created_at, last_seen,
                                        expires_at, ip, ua)
                   VALUES(?,?,?,?,?,?,?)""",
                (token_hash, uid, now.isoformat(timespec="seconds"),
                 now.isoformat(timespec="seconds"), expires, ip, (ua or "")[:200]))
        return expires

    def get_session(self, token_hash: str) -> dict | None:
        """返回会话 + 账号信息；过期或账号被禁用的会话顺手清掉。"""
        with self._conn() as c:
            row = c.execute(
                """SELECT s.id AS sid, s.token_hash, s.last_seen, s.expires_at,
                          s.ip AS session_ip, u.*
                   FROM sessions s JOIN users u ON u.id = s.user_id
                   WHERE s.token_hash=?""", (token_hash,)).fetchone()
        if not row:
            return None
        sess = dict(row)
        if sess["expires_at"] <= _now() or not sess.get("enabled"):
            self.delete_session(token_hash)
            return None
        sess["enabled"] = bool(sess.get("enabled"))
        sess.pop("password_hash", None)
        return sess

    def touch_session(self, token_hash: str, last_seen: str | None) -> None:
        """刷新最后活跃时间；前端轮询很频繁，5 分钟内不重复写库。"""
        now = datetime.now()
        if last_seen:
            try:
                prev = datetime.fromisoformat(last_seen)
                if (now - prev).total_seconds() < 300:
                    return
            except ValueError:
                pass
        with self._write_lock, self._conn() as c:
            c.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?",
                      (now.isoformat(timespec="seconds"), token_hash))

    def delete_session(self, token_hash: str) -> None:
        with self._write_lock, self._conn() as c:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))

    def delete_user_sessions(self, uid: int) -> int:
        """改口令 / 禁用 / 删除账号时，把该账号的会话一起踢掉。"""
        with self._write_lock, self._conn() as c:
            cur = c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
            return int(cur.rowcount)

    def purge_sessions(self) -> int:
        with self._write_lock, self._conn() as c:
            cur = c.execute("DELETE FROM sessions WHERE expires_at<=?", (_now(),))
            return int(cur.rowcount)

    def add_audit(self, username: str, action: str, target: str = "",
                  ip: str = "", result: str = "ok") -> None:
        with self._write_lock, self._conn() as c:
            c.execute(
                "INSERT INTO audit_log(ts, username, action, target, ip, result)"
                " VALUES(?,?,?,?,?,?)",
                (_now(), str(username or "-")[:64], str(action)[:40],
                 str(target or "")[:120], str(ip or "")[:64], str(result)[:20]))

    def list_audit(self, limit: int = 40) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ---------- 查询 ----------

    @staticmethod
    def _service_dict(row: sqlite3.Row) -> dict:
        d = dict(row)
        try:
            d["fingerprints"] = json.loads(d.get("fingerprints") or "[]")
        except (ValueError, TypeError):
            d["fingerprints"] = []
        try:
            d["evidence"] = json.loads(d.get("evidence") or "{}")
        except (ValueError, TypeError):
            d["evidence"] = {}
        try:
            d["tls_detail"] = json.loads(d.get("tls_detail") or "{}")
        except (ValueError, TypeError):
            d["tls_detail"] = {}
        d["tls_days_left"] = days_left(d["tls_detail"])
        return d

    # CVE 风险聚合：清单里直接看得到「这个服务有 3 个高危」，不用翻到漏洞页
    _RISK_JOIN = """
        LEFT JOIN (
            SELECT service_id, COUNT(*) AS cve_count, MAX(cvss) AS cve_max,
                   SUM(kev) AS cve_kev
            FROM cve_findings WHERE match_type!='all' GROUP BY service_id
        ) cf ON cf.service_id = s.id
    """

    @staticmethod
    def _asset_where(q: str = "", port: int | None = None, service: str = "",
                     product: str = "", category: str = "", state: str = "online",
                     ver_op: str = "", ver_ver: str = "") -> tuple[str, list]:
        """服务级筛选条件，供明细视图与 IP 聚合视图共用，保证两种视图筛选行为一致。"""
        where, args = [], []
        if q:
            like = f"%{q}%"
            where.append(
                "(s.ip LIKE ? OR h.hostname LIKE ? OR s.service LIKE ? OR s.product LIKE ? "
                "OR s.title LIKE ? OR s.banner LIKE ? OR s.fingerprints LIKE ?)"
            )
            args.extend([like] * 7)
        if port:
            where.append("s.port=?")
            args.append(port)
        if service:
            where.append("s.service LIKE ?")
            args.append(f"%{service}%")
        if product:
            where.append("s.product LIKE ?")
            args.append(f"%{product}%")
        # 版本比较：vercmp(资产版本, 目标版本) op 0。op 由 API 层白名单校验后传入
        if ver_op and ver_ver:
            sql_op = {"lt": "<", "le": "<=", "eq": "=", "ge": ">=", "gt": ">"}.get(ver_op)
            if sql_op:
                where.append(f"vercmp(s.version, ?) {sql_op} 0")
                args.append(ver_ver)
        if category:
            where.append("s.fingerprints LIKE ?")
            args.append(f'%"category": "{category}"%')
        if state == "online":
            where.append("s.state!='offline'")
        elif state == "offline":
            where.append("s.state='offline'")
        return ("WHERE " + " AND ".join(where) if where else ""), args

    def query_assets(self, q: str = "", port: int | None = None,
                     service: str = "", product: str = "",
                     category: str = "", state: str = "online",
                     ver_op: str = "", ver_ver: str = "",
                     limit: int = 100, offset: int = 0) -> tuple[list[dict], int]:
        clause, args = self._asset_where(q, port, service, product, category, state, ver_op, ver_ver)
        with self._conn() as c:
            total = c.execute(
                f"SELECT COUNT(*) AS n FROM services s LEFT JOIN hosts h ON h.id=s.host_id {clause}",
                args,
            ).fetchone()["n"]
            rows = c.execute(
                f"""SELECT s.*, h.hostname, h.os, h.mac,
                           COALESCE(cf.cve_count,0) AS cve_count,
                           COALESCE(cf.cve_max,0)   AS cve_max,
                           COALESCE(cf.cve_kev,0)   AS cve_kev
                    FROM services s
                    LEFT JOIN hosts h ON h.id=s.host_id
                    {self._RISK_JOIN}
                    {clause}
                    ORDER BY s.ip, s.port LIMIT ? OFFSET ?""",
                (*args, limit, offset),
            ).fetchall()
        return [self._service_dict(r) for r in rows], int(total)

    def query_assets_grouped(self, q: str = "", port: int | None = None,
                             service: str = "", product: str = "",
                             category: str = "", state: str = "online",
                             ver_op: str = "", ver_ver: str = "",
                             limit: int = 100, offset: int = 0) -> tuple[list[dict], int]:
        """按 IP 聚合：先按服务级条件筛选，再把同一 IP 的服务归到一行，分页按 IP 数计。

        每个分组含 host 信息、端口数、风险汇总，以及命中的服务明细（按端口排序）。
        版本筛选命中高亮由前端依据 ver_op/ver_ver 自行判断。
        """
        clause, args = self._asset_where(q, port, service, product, category, state, ver_op, ver_ver)
        with self._conn() as c:
            rows = c.execute(
                f"""SELECT s.*, h.hostname, h.os, h.mac,
                           COALESCE(cf.cve_count,0) AS cve_count,
                           COALESCE(cf.cve_max,0)   AS cve_max,
                           COALESCE(cf.cve_kev,0)   AS cve_kev
                    FROM services s
                    LEFT JOIN hosts h ON h.id=s.host_id
                    {self._RISK_JOIN}
                    {clause}
                    ORDER BY s.ip, s.port""",
                args,
            ).fetchall()

        groups: dict[str, dict] = {}
        for r in rows:
            ip = r["ip"]
            g = groups.get(ip)
            if g is None:
                g = {
                    "ip": ip, "hostname": r["hostname"], "os": r["os"], "mac": r["mac"],
                    "state": "online", "ports": [], "services": [],
                    "cve_count": 0, "cve_max": 0.0, "cve_kev": 0, "last_seen": "",
                    "first_seen": "",
                }
                groups[ip] = g
            svc = self._service_dict(r)
            g["services"].append(svc)
            g["ports"].append(svc["port"])
            g["cve_count"] += int(svc.get("cve_count") or 0)
            g["cve_max"] = max(g["cve_max"], float(svc.get("cve_max") or 0))
            g["cve_kev"] += int(svc.get("cve_kev") or 0)
            if r["state"] == "offline":
                g["state"] = "offline"
            for k in ("last_seen", "first_seen"):
                v = svc.get(k) or ""
                if k == "last_seen":
                    if v > g[k]: g[k] = v
                elif not g[k] or v < g[k]:
                    g[k] = v

        # IP 按数值排序（10.0.0.10 排在 .9 之后，而非字符串序）
        def ip_key(ip: str):
            import ipaddress
            try:
                return (0, int(ipaddress.ip_address(ip)))
            except ValueError:
                return (1, ip)

        ordered = sorted(groups.values(), key=lambda g: ip_key(g["ip"]))
        total = len(ordered)
        return ordered[offset:offset + limit], total

    def all_assets(self, state: str = "all") -> list[dict]:
        where = "WHERE s.state!='offline'" if state == "online" else ""
        with self._conn() as c:
            rows = c.execute(
                f"""SELECT s.*, h.hostname, h.os, h.mac,
                           (SELECT COUNT(*) FROM cve_findings f
                             WHERE f.service_id=s.id AND f.match_type!='all') AS cve_count,
                           (SELECT MAX(cvss) FROM cve_findings f
                             WHERE f.service_id=s.id AND f.match_type!='all') AS cve_max,
                           (SELECT MAX(kev) FROM cve_findings f
                             WHERE f.service_id=s.id AND f.match_type!='all') AS cve_kev
                    FROM services s
                    LEFT JOIN hosts h ON h.id=s.host_id {where} ORDER BY s.ip, s.port"""
            ).fetchall()
        return [self._service_dict(r) for r in rows]

    def stats(self) -> dict:
        with self._conn() as c:
            # 离线资产不计入总量，避免清单永远虚高
            hosts = c.execute("SELECT COUNT(DISTINCT host_id) AS n FROM services "
                              "WHERE state!='offline'").fetchone()["n"]
            services = c.execute("SELECT COUNT(*) AS n FROM services "
                                 "WHERE state!='offline'").fetchone()["n"]
            offline = c.execute("SELECT COUNT(*) AS n FROM services "
                                "WHERE state='offline'").fetchone()["n"]
            web = c.execute(
                """SELECT COUNT(*) AS n FROM services
                   WHERE state!='offline' AND (lower(service) LIKE '%http%'
                      OR port IN (80,443,8080,8443,8000,8001,8008,8081,8082,8090,
                                  8098,8888,9000,9001,9060,9080,9090,10000))"""
            ).fetchone()["n"]
            identified = c.execute(
                "SELECT COUNT(*) AS n FROM services WHERE state!='offline' "
                "AND product IS NOT NULL AND product!=''"
            ).fetchone()["n"]
            top_ports = c.execute(
                "SELECT port, COUNT(*) AS n FROM services WHERE state!='offline' "
                "GROUP BY port ORDER BY n DESC LIMIT 12"
            ).fetchall()
            top_products = c.execute(
                """SELECT product, COUNT(*) AS n FROM services
                   WHERE state!='offline' AND product IS NOT NULL AND product!=''
                   GROUP BY product ORDER BY n DESC LIMIT 12"""
            ).fetchall()
            latest = c.execute("SELECT MAX(last_seen) AS t FROM services WHERE state!='offline'"
                               ).fetchone()["t"]
            cve = c.execute(
                """SELECT COUNT(DISTINCT cve_id) AS cves, COUNT(DISTINCT service_id) AS assets,
                          SUM(CASE WHEN severity IN ('critical','high') THEN 1 ELSE 0 END) AS high,
                          SUM(CASE WHEN kev=1 THEN 1 ELSE 0 END) AS kev
                   FROM cve_findings WHERE match_type!='all'"""
            ).fetchone()
            drift = c.execute(
                """SELECT COUNT(*) AS n FROM service_snapshots WHERE scan_id=
                   (SELECT MAX(id) FROM scan_runs WHERE status='done')"""
            ).fetchone()["n"]
            sched = c.execute(
                """SELECT COUNT(*) AS total,
                          SUM(CASE WHEN enabled=1 THEN 1 ELSE 0 END) AS active,
                          MIN(CASE WHEN enabled=1 THEN next_run_at END) AS next_run
                   FROM scan_schedules"""
            ).fetchone()
        return {
            "hosts": int(hosts),
            "services": int(services),
            "offline": int(offline),
            "web_services": int(web),
            "identified": int(identified),
            "top_ports": [{"port": r["port"], "count": r["n"]} for r in top_ports],
            "top_products": [{"product": r["product"], "count": r["n"]} for r in top_products],
            "last_updated": latest,
            "snapshot_size": int(drift),
            "schedules": {
                "total": int(sched["total"] or 0),
                "active": int(sched["active"] or 0),
                "next_run": sched["next_run"],
            },
            "cve": {
                "cves": int(cve["cves"] or 0),
                "assets": int(cve["assets"] or 0),
                "high": int(cve["high"] or 0),
                "kev": int(cve["kev"] or 0),
            },
        }

    def facets(self) -> dict:
        with self._conn() as c:
            ports = c.execute("SELECT DISTINCT port FROM services ORDER BY port").fetchall()
            services = c.execute(
                """SELECT DISTINCT service FROM services
                   WHERE service IS NOT NULL AND service!='' ORDER BY service"""
            ).fetchall()
            products = c.execute(
                """SELECT DISTINCT product FROM services
                   WHERE product IS NOT NULL AND product!='' ORDER BY product"""
            ).fetchall()
        return {
            "ports": [r["port"] for r in ports],
            "services": [r["service"] for r in services],
            "products": [r["product"] for r in products],
        }

    def clear(self) -> dict:
        """清空资产，返回删除数量（scan_runs 扫描历史保留）。"""
        with self._write_lock, self._conn() as c:
            services = c.execute("SELECT COUNT(*) AS n FROM services").fetchone()["n"]
            hosts = c.execute("SELECT COUNT(*) AS n FROM hosts").fetchone()["n"]
            snaps = c.execute("SELECT COUNT(*) AS n FROM service_snapshots").fetchone()["n"]
            findings = c.execute("SELECT COUNT(*) AS n FROM cve_findings").fetchone()["n"]
            c.execute("DELETE FROM services")
            c.execute("DELETE FROM hosts")
            # 快照/漏洞结论都依附于资产行，不一起清会让视图出现幽灵记录
            c.execute("DELETE FROM service_snapshots")
            c.execute("DELETE FROM cve_findings")
        return {"services": int(services), "hosts": int(hosts),
                "snapshots": int(snaps), "findings": int(findings)}

    # ---------- 定时扫描计划 ----------

    SCHEDULE_COLS = ("name", "targets", "port_spec", "concurrency", "mode", "at_time",
                     "weekdays", "interval_minutes", "auto_cve", "enabled", "next_run_at")

    def list_schedules(self) -> list[dict]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM scan_schedules ORDER BY enabled DESC, id").fetchall()
        return [dict(r) for r in rows]

    def get_schedule(self, sid: int) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM scan_schedules WHERE id=?", (sid,)).fetchone()
        return dict(row) if row else None

    def create_schedule(self, payload: dict) -> int:
        cols = list(self.SCHEDULE_COLS)
        with self._write_lock, self._conn() as c:
            cur = c.execute(
                f"""INSERT INTO scan_schedules({', '.join(cols)}, created_at, updated_at)
                    VALUES({','.join('?' * len(cols))}, ?, ?)""",
                [payload.get(k) for k in cols] + [_now(), _now()],
            )
            return int(cur.lastrowid)

    def update_schedule(self, sid: int, payload: dict) -> bool:
        cols = [k for k in payload if k in self.SCHEDULE_COLS]
        if not cols:
            return False
        sets = ", ".join(f"{k}=?" for k in cols) + ", updated_at=?"
        values = [payload[k] for k in cols] + [_now(), sid]
        with self._write_lock, self._conn() as c:
            cur = c.execute(f"UPDATE scan_schedules SET {sets} WHERE id=?", values)
            return int(cur.rowcount or 0) > 0

    def delete_schedule(self, sid: int) -> bool:
        with self._write_lock, self._conn() as c:
            return int(c.execute("DELETE FROM scan_schedules WHERE id=?",
                                 (sid,)).rowcount or 0) > 0

    def due_schedules(self, now: str | None = None) -> list[dict]:
        """到期且启用的计划，按到期时间先后返回。"""
        now = now or _now()
        with self._conn() as c:
            rows = c.execute(
                """SELECT * FROM scan_schedules
                   WHERE enabled=1 AND next_run_at IS NOT NULL AND next_run_at <= ?
                   ORDER BY next_run_at, id""", (now,)
            ).fetchall()
        return [dict(r) for r in rows]

    def schedule_started(self, sid: int, next_run_at: str | None,
                         message: str = "") -> None:
        """标记本轮已触发：排期先推到下一轮，避免调度器 20 秒后重复触发。"""
        with self._write_lock, self._conn() as c:
            c.execute(
                """UPDATE scan_schedules
                   SET last_run_at=?, last_status='running', last_message=?,
                       next_run_at=?, run_count=run_count+1, updated_at=?
                   WHERE id=?""",
                (_now(), message[:300], next_run_at, _now(), sid),
            )

    def schedule_finished(self, sid: int, status: str, message: str = "",
                          scan_id: int | None = None) -> None:
        sets = ["last_status=?", "last_message=?", "updated_at=?"]
        values: list[Any] = [status, message[:400], _now()]
        if scan_id is not None:
            sets.insert(0, "last_scan_id=?")
            values.insert(0, scan_id)
        values.append(sid)
        with self._write_lock, self._conn() as c:
            c.execute(f"UPDATE scan_schedules SET {', '.join(sets)} WHERE id=?", values)

    def schedule_skipped(self, sid: int, next_run_at: str | None, message: str) -> None:
        with self._write_lock, self._conn() as c:
            c.execute(
                """UPDATE scan_schedules
                   SET last_status='skipped', last_message=?, next_run_at=?,
                       skip_count=skip_count+1, updated_at=?
                   WHERE id=?""",
                (message[:300], next_run_at, _now(), sid),
            )

    # ---------- CVE 关联计划（独立于扫描计划） ----------

    CVE_SCHEDULE_COLS = ("name", "mode", "at_time", "weekdays", "interval_minutes",
                         "enabled", "next_run_at")

    def list_cve_schedules(self) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM cve_schedules ORDER BY enabled DESC, id").fetchall()
        return [dict(r) for r in rows]

    def get_cve_schedule(self, sid: int) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM cve_schedules WHERE id=?", (sid,)).fetchone()
        return dict(row) if row else None

    def create_cve_schedule(self, payload: dict) -> int:
        cols = list(self.CVE_SCHEDULE_COLS)
        with self._write_lock, self._conn() as c:
            cur = c.execute(
                f"""INSERT INTO cve_schedules({', '.join(cols)}, created_at, updated_at)
                    VALUES({','.join('?' * len(cols))}, ?, ?)""",
                [payload.get(k) for k in cols] + [_now(), _now()],
            )
            return int(cur.lastrowid)

    def update_cve_schedule(self, sid: int, payload: dict) -> bool:
        cols = [k for k in payload if k in self.CVE_SCHEDULE_COLS]
        if not cols:
            return False
        sets = ", ".join(f"{k}=?" for k in cols) + ", updated_at=?"
        values = [payload[k] for k in cols] + [_now(), sid]
        with self._write_lock, self._conn() as c:
            cur = c.execute(f"UPDATE cve_schedules SET {sets} WHERE id=?", values)
            return int(cur.rowcount or 0) > 0

    def delete_cve_schedule(self, sid: int) -> bool:
        with self._write_lock, self._conn() as c:
            return int(c.execute("DELETE FROM cve_schedules WHERE id=?",
                                 (sid,)).rowcount or 0) > 0

    def due_cve_schedules(self, now: str | None = None) -> list[dict]:
        now = now or _now()
        with self._conn() as c:
            rows = c.execute(
                """SELECT * FROM cve_schedules
                   WHERE enabled=1 AND next_run_at IS NOT NULL AND next_run_at <= ?
                   ORDER BY next_run_at, id""", (now,)
            ).fetchall()
        return [dict(r) for r in rows]

    def cve_schedule_started(self, sid: int, next_run_at: str | None,
                             message: str = "") -> None:
        with self._write_lock, self._conn() as c:
            c.execute(
                """UPDATE cve_schedules
                   SET last_run_at=?, last_status='running', last_message=?,
                       next_run_at=?, run_count=run_count+1, updated_at=?
                   WHERE id=?""",
                (_now(), message[:300], next_run_at, _now(), sid),
            )

    def cve_schedule_finished(self, sid: int, status: str, message: str = "") -> None:
        with self._write_lock, self._conn() as c:
            c.execute(
                """UPDATE cve_schedules SET last_status=?, last_message=?, updated_at=?
                   WHERE id=?""", (status, message[:400], _now(), sid))

    def cve_schedule_skipped(self, sid: int, next_run_at: str | None,
                             message: str) -> None:
        with self._write_lock, self._conn() as c:
            c.execute(
                """UPDATE cve_schedules
                   SET last_status='skipped', last_message=?, next_run_at=?,
                       skip_count=skip_count+1, updated_at=?
                   WHERE id=?""",
                (message[:300], next_run_at, _now(), sid),
            )

    # ---------- 情报缓存 ----------

    def cache_get(self, key: str, kind: str, max_age_hours: float) -> Any | None:
        with self._conn() as c:
            row = c.execute(
                "SELECT payload, fetched_at FROM intel_cache WHERE key=? AND kind=?",
                (key, kind),
            ).fetchone()
        if not row:
            return None
        if max_age_hours > 0 and row["fetched_at"] < _ago(hours=max_age_hours):
            return None
        try:
            return json.loads(row["payload"])
        except (ValueError, TypeError):
            return None

    def cache_put(self, key: str, kind: str, payload: Any) -> None:
        with self._write_lock, self._conn() as c:
            c.execute(
                """INSERT INTO intel_cache(key, kind, payload, fetched_at) VALUES(?,?,?,?)
                   ON CONFLICT(key) DO UPDATE SET payload=excluded.payload,
                                                  fetched_at=excluded.fetched_at""",
                (key, kind, json.dumps(payload, ensure_ascii=False), _now()),
            )

    def cache_stats(self) -> dict:
        with self._conn() as c:
            rows = c.execute(
                "SELECT kind, COUNT(*) AS n, MAX(fetched_at) AS last FROM intel_cache GROUP BY kind"
            ).fetchall()
        return {r["kind"]: {"count": int(r["n"]), "last": r["last"]} for r in rows}

    # ---------- KEV ----------

    def kev_replace(self, entries: list[dict]) -> int:
        with self._write_lock, self._conn() as c:
            c.execute("DELETE FROM kev")
            c.executemany(
                """INSERT OR REPLACE INTO kev(cve_id, vendor, product, name, date_added,
                                              due_date, ransomware)
                   VALUES(?,?,?,?,?,?,?)""",
                [(e["cve_id"], e.get("vendor", ""), e.get("product", ""), e.get("name", ""),
                  e.get("date_added", ""), e.get("due_date", ""), e.get("ransomware", ""))
                 for e in entries],
            )
        return len(entries)

    def kev_ids(self) -> set[str]:
        with self._conn() as c:
            return {r["cve_id"] for r in c.execute("SELECT cve_id FROM kev")}

    def kev_meta(self) -> dict:
        with self._conn() as c:
            row = c.execute("SELECT COUNT(*) AS n, MAX(date_added) AS latest FROM kev").fetchone()
            cached = self.cache_get("kev:catalog", "kev", 0)
        return {"count": int(row["n"] or 0), "latest_added": row["latest"],
                "fetched_at": (cached or {}).get("fetched_at")}

    # ---------- CVE 结论 ----------

    def replace_findings(self, rows: list[dict]) -> int:
        ts = _now()
        with self._write_lock, self._conn() as c:
            before = c.execute("SELECT COUNT(*) AS n FROM cve_findings").fetchone()["n"]
            # 同一 (service_id, cve_id) 是同一个发现：首次时间必须跨轮保留，
            # 否则「新漏洞」通知每轮都会重复触发
            seen = {
                (r["service_id"], r["cve_id"]): r["first_seen"]
                for r in c.execute(
                    "SELECT service_id, cve_id, first_seen FROM cve_findings"
                ).fetchall()
                if r["first_seen"]
            }
            c.execute("DELETE FROM cve_findings")
            c.executemany(
                """INSERT OR REPLACE INTO cve_findings(
                       service_id, ip, port, product, version, cve_id, severity, cvss,
                       kev, epss, confidence, match_type, matched_cpe, summary, published,
                       checked_at, exploit_ref, first_seen)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                [(r.get("service_id"), r.get("ip"), r.get("port"), r.get("product"),
                  r.get("version"), r["cve_id"], r.get("severity"), r.get("cvss"),
                  int(r.get("kev") or 0), r.get("epss"), r.get("confidence"),
                  r.get("match_type"),
                  r.get("matched_cpe"), (r.get("summary") or "")[:600],
                  r.get("published"), ts, (r.get("exploit_ref") or "")[:500],
                  seen.get((r.get("service_id"), r["cve_id"]), ts)) for r in rows],
            )
        return int(before)

    def apply_kev(self, ids: set[str]) -> int:
        with self._write_lock, self._conn() as c:
            c.execute("UPDATE cve_findings SET kev=0")
            if not ids:
                return 0
            marks = ",".join("?" * len(ids))
            c.execute(f"UPDATE cve_findings SET kev=1 WHERE cve_id IN ({marks})",
                      tuple(ids))
            return int(c.execute("SELECT COUNT(*) AS n FROM cve_findings WHERE kev=1"
                                 ).fetchone()["n"])

    def apply_epss(self, scores: dict[str, float]) -> int:
        if not scores:
            return 0
        with self._write_lock, self._conn() as c:
            c.executemany("UPDATE cve_findings SET epss=? WHERE cve_id=?",
                          [(score, cve) for cve, score in scores.items()])
        return len(scores)

    def apply_enrichment(self, rows: list[dict]) -> int:
        """把 GitHub Advisory / ExploitDB / OSV 富化结果按 cve_id 写回。

        一个 CVE 可能对应多条 service 行，这里按 cve_id 批量更新，全部命中。
        """
        if not rows:
            return 0
        with self._write_lock, self._conn() as c:
            c.executemany(
                """UPDATE cve_findings
                   SET ghsa_id=?, ghsa_url=?, exploit_ref=?, osv_id=?, fix_version=?,
                       enriched_at=?
                   WHERE cve_id=?""",
                [(r.get("ghsa_id") or "", r.get("ghsa_url") or "",
                  r.get("exploit_ref") or "", r.get("osv_id") or "",
                  r.get("fix_version") or "", _now(), r["cve_id"]) for r in rows],
            )
        return len(rows)

    def enrichment_meta(self) -> dict:
        """富化覆盖情况：多少个 CVE 拿到了 GHSA / PoC / 修复版本。"""
        with self._conn() as c:
            def cnt(expr: str) -> int:
                return int(c.execute(
                    f"SELECT COUNT(DISTINCT cve_id) AS n FROM cve_findings WHERE {expr}"
                ).fetchone()["n"])
            return {
                "ghsa": cnt("ghsa_id!=''"),
                "exploit": cnt("exploit_ref!=''"),
                "osv": cnt("osv_id!=''"),
                "fix": cnt("fix_version!=''"),
                "enriched": cnt("enriched_at IS NOT NULL"),
            }

    def cve_services(self) -> list[dict]:
        """待关联 CVE 的资产：有产品且有版本号，离线资产跳过。"""
        with self._conn() as c:
            rows = c.execute(
                """SELECT id, ip, port, product, version FROM services
                   WHERE state!='offline' AND product IS NOT NULL AND product!=''
                     AND version IS NOT NULL AND version!=''"""
            ).fetchall()
        return [dict(r) for r in rows]

    def findings_summary(self, include_wild: bool = False) -> dict:
        cond = "" if include_wild else "WHERE match_type!='all'"
        with self._conn() as c:
            by_sev = c.execute(
                f"""SELECT severity, COUNT(*) AS n FROM cve_findings {cond}
                    GROUP BY severity""").fetchall()
            total = c.execute(f"SELECT COUNT(*) AS n FROM cve_findings {cond}").fetchone()["n"]
            cves = c.execute(f"SELECT COUNT(DISTINCT cve_id) AS n FROM cve_findings {cond}"
                             ).fetchone()["n"]
            assets = c.execute(f"SELECT COUNT(DISTINCT service_id) AS n FROM cve_findings {cond}"
                               ).fetchone()["n"]
            kev = c.execute(
                f"SELECT COUNT(DISTINCT cve_id) AS n FROM cve_findings {cond} "
                + ("AND" if cond else "WHERE") + " kev=1").fetchone()["n"]
            last = c.execute("SELECT MAX(checked_at) AS t FROM cve_findings").fetchone()["t"]
            wild = c.execute("SELECT COUNT(*) AS n FROM cve_findings WHERE match_type='all'"
                             ).fetchone()["n"]
            fuzzy = c.execute("SELECT COUNT(*) AS n FROM cve_findings WHERE confidence='fuzzy'"
                              ).fetchone()["n"]
        return {
            "findings": int(total),
            "cves": int(cves),
            "assets": int(assets),
            "kev": int(kev),
            "wildcard": int(wild),
            "fuzzy": int(fuzzy),
            "last_checked": last,
            "by_severity": {r["severity"] or "unknown": int(r["n"]) for r in by_sev},
        }

    def query_findings(self, severity: str = "", kev: bool | None = None,
                       q: str = "", include_wild: bool = False,
                       limit: int = 200, offset: int = 0
                       ) -> tuple[list[dict], int]:
        """按 CVE 聚合返回，每行带上受影响资产清单——自查时直接给到 IP:端口。"""
        where, args = ["1=1"], []
        if not include_wild:
            where.append("f.match_type!='all'")
        if severity:
            sevs = [s.strip().lower() for s in severity.split(",") if s.strip()]
            if sevs:
                where.append(f"f.severity IN ({','.join('?' * len(sevs))})")
                args.extend(sevs)
        if kev:
            where.append("f.kev=1")
        if q:
            like = f"%{q}%"
            where.append("(f.cve_id LIKE ? OR f.product LIKE ? OR f.summary LIKE ? "
                         "OR f.ip LIKE ? OR f.matched_cpe LIKE ? OR f.ghsa_id LIKE ?)")
            args.extend([like] * 6)
        clause = " AND ".join(where)

        sev_rank = ("CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
                    "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END")
        with self._conn() as c:
            total = c.execute(
                f"SELECT COUNT(DISTINCT f.cve_id) AS n FROM cve_findings f WHERE {clause}",
                args,
            ).fetchone()["n"]
            rows = c.execute(
                f"""SELECT f.cve_id, MAX(f.severity) AS severity, MAX(f.cvss) AS cvss,
                           MAX(f.kev) AS kev, MAX(f.epss) AS epss, MAX(f.summary) AS summary,
                           MAX(f.published) AS published, MAX(f.match_type) AS match_type,
                           MAX(f.confidence) AS confidence,
                           MAX(f.product) AS product, MAX(f.version) AS version,
                           MAX(f.ghsa_id) AS ghsa_id, MAX(f.ghsa_url) AS ghsa_url,
                           MAX(f.exploit_ref) AS exploit_ref, MAX(f.osv_id) AS osv_id,
                           MAX(f.fix_version) AS fix_version,
                           COUNT(DISTINCT f.service_id) AS assets,
                           GROUP_CONCAT(DISTINCT f.ip || ':' || f.port) AS targets
                    FROM cve_findings f
                    WHERE {clause}
                    GROUP BY f.cve_id
                    ORDER BY MAX(f.kev) DESC, {sev_rank}, MAX(f.cvss) DESC, f.cve_id
                    LIMIT ? OFFSET ?""",
                (*args, limit, offset),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["targets"] = sorted(set((d.get("targets") or "").split(",")) - {""})
            out.append(d)
        return out, int(total)

    def service_findings(self, service_id: int) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                """SELECT cve_id, severity, cvss, kev, epss, confidence, match_type,
                          matched_cpe, summary, published, ghsa_id, ghsa_url,
                          exploit_ref, osv_id, fix_version
                   FROM cve_findings WHERE service_id=? AND match_type!='all'
                   ORDER BY cvss DESC""",
                (service_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ---------- 消息推送：渠道 / 规则 / 历史 ----------

    CHANNEL_COLS = ("name", "type", "url", "secret", "recipients", "smtp_config", "enabled")
    RULE_COLS = ("name", "kind", "channel_id", "enabled", "config")

    def list_channels(self, enabled_only: bool = False) -> list[dict]:
        where = "WHERE enabled=1 " if enabled_only else ""
        with self._conn() as c:
            rows = c.execute(
                f"SELECT * FROM notify_channels {where}ORDER BY enabled DESC, id").fetchall()
        return [dict(r) for r in rows]

    def get_channel(self, cid: int) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM notify_channels WHERE id=?", (cid,)).fetchone()
        return dict(row) if row else None

    def create_channel(self, payload: dict) -> int:
        cols = list(self.CHANNEL_COLS)
        with self._write_lock, self._conn() as c:
            cur = c.execute(
                f"""INSERT INTO notify_channels({', '.join(cols)}, created_at, updated_at)
                    VALUES({','.join('?' * len(cols))}, ?, ?)""",
                [payload.get(k) for k in cols] + [_now(), _now()],
            )
            return int(cur.lastrowid)

    def update_channel(self, cid: int, payload: dict) -> bool:
        cols = [k for k in payload if k in self.CHANNEL_COLS]
        if not cols:
            return False
        sets = ", ".join(f"{k}=?" for k in cols) + ", updated_at=?"
        with self._write_lock, self._conn() as c:
            cur = c.execute(f"UPDATE notify_channels SET {sets} WHERE id=?",
                            [payload[k] for k in cols] + [_now(), cid])
            return int(cur.rowcount or 0) > 0

    def set_channel_test(self, cid: int, status: str, message: str = "") -> None:
        with self._write_lock, self._conn() as c:
            c.execute(
                """UPDATE notify_channels
                   SET last_test_at=?, last_test_status=?, last_test_message=?, updated_at=?
                   WHERE id=?""",
                (_now(), status, message[:400], _now(), cid))

    def delete_channel(self, cid: int) -> bool:
        with self._write_lock, self._conn() as c:
            c.execute("UPDATE notify_rules SET channel_id=NULL WHERE channel_id=?", (cid,))
            return int(c.execute("DELETE FROM notify_channels WHERE id=?",
                                 (cid,)).rowcount or 0) > 0

    def list_rules(self, kind: str = "", enabled_only: bool = False) -> list[dict]:
        clauses = []
        args: list[Any] = []
        if kind:
            clauses.append("kind=?")
            args.append(kind)
        if enabled_only:
            clauses.append("enabled=1")
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self._conn() as c:
            rows = c.execute(
                f"SELECT * FROM notify_rules{where} ORDER BY enabled DESC, id",
                args).fetchall()
        return [dict(r) for r in rows]

    def get_rule(self, rid: int) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM notify_rules WHERE id=?", (rid,)).fetchone()
        return dict(row) if row else None

    def create_rule(self, payload: dict) -> int:
        cols = list(self.RULE_COLS)
        with self._write_lock, self._conn() as c:
            cur = c.execute(
                f"""INSERT INTO notify_rules({', '.join(cols)}, created_at, updated_at)
                    VALUES({','.join('?' * len(cols))}, ?, ?)""",
                [payload.get(k) for k in cols] + [_now(), _now()],
            )
            return int(cur.lastrowid)

    def update_rule(self, rid: int, payload: dict) -> bool:
        cols = [k for k in payload if k in self.RULE_COLS]
        if not cols:
            return False
        sets = ", ".join(f"{k}=?" for k in cols) + ", updated_at=?"
        with self._write_lock, self._conn() as c:
            cur = c.execute(f"UPDATE notify_rules SET {sets} WHERE id=?",
                            [payload[k] for k in cols] + [_now(), rid])
            return int(cur.rowcount or 0) > 0

    def delete_rule(self, rid: int) -> bool:
        with self._write_lock, self._conn() as c:
            return int(c.execute("DELETE FROM notify_rules WHERE id=?",
                                 (rid,)).rowcount or 0) > 0

    def fire_rule(self, rid: int) -> None:
        with self._write_lock, self._conn() as c:
            c.execute("""UPDATE notify_rules
                         SET last_fired_at=?, fire_count=fire_count+1 WHERE id=?""",
                      (_now(), rid))

    def add_history(self, payload: dict) -> int:
        cols = ("rule_id", "rule_name", "channel_id", "channel_name", "kind",
                "title", "content", "dedup_key", "status", "error")
        with self._write_lock, self._conn() as c:
            cur = c.execute(
                f"""INSERT INTO notify_history({', '.join(cols)}, created_at)
                    VALUES({','.join('?' * len(cols))}, ?)""",
                [str(payload.get(k) or "")[:2000] for k in cols] + [_now()],
            )
            return int(cur.lastrowid)

    def list_history(self, limit: int = 50) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM notify_history ORDER BY id DESC LIMIT ?", (limit,
                )).fetchall()
        return [dict(r) for r in rows]

    def dedup_exists(self, rule_id: int, key: str) -> bool:
        with self._conn() as c:
            row = c.execute(
                "SELECT 1 FROM notify_history WHERE rule_id=? AND dedup_key=? LIMIT 1",
                (rule_id, key)).fetchone()
        return row is not None

    # ---------- 新发现查询（推送触发用） ----------

    def new_hosts_since(self, since: str) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                """SELECT id, ip, hostname, os, first_seen FROM hosts
                   WHERE first_seen >= ? ORDER BY first_seen, ip""", (since,)
            ).fetchall()
        return [dict(r) for r in rows]

    def new_services_since(self, since: str) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                """SELECT s.id, s.ip, s.port, s.protocol, s.service, s.product,
                          s.version, s.title, s.first_seen,
                          h.hostname, h.os
                   FROM services s LEFT JOIN hosts h ON h.id=s.host_id
                   WHERE s.first_seen >= ? ORDER BY s.first_seen, s.ip, s.port""",
                (since,)
            ).fetchall()
        return [dict(r) for r in rows]

    def new_findings_since(self, since: str) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                """SELECT * FROM cve_findings
                   WHERE first_seen >= ? ORDER BY cvss DESC, cve_id""", (since,)
            ).fetchall()
        return [dict(r) for r in rows]

    def asset_ips(self) -> list[str]:
        with self._conn() as c:
            rows = c.execute("SELECT DISTINCT ip FROM hosts ORDER BY ip").fetchall()
        return [r["ip"] for r in rows]


def compress_ports(ports: Iterable[int]) -> str:
    """[22,80,81,82,443] -> '22,80-82,443'（存库用，避免全端口扫出几百 KB 的 JSON）。"""
    nums = sorted({int(p) for p in ports})
    if not nums:
        return ""
    out: list[str] = []
    start = prev = nums[0]
    for n in nums[1:]:
        if n == prev + 1:
            prev = n
            continue
        out.append(str(start) if start == prev else f"{start}-{prev}")
        start = prev = n
    out.append(str(start) if start == prev else f"{start}-{prev}")
    return ",".join(out)
