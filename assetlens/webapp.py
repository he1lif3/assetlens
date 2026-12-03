"""FastAPI Web 层：看板 API、扫描任务调度、定时计划、资产导出。"""
from __future__ import annotations

import asyncio
import contextlib
import csv
import fnmatch
import hashlib
import io
import ipaddress
import json
import os
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path

import yaml
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, scheduler
from .auth import (ROLES, ROLE_LABEL, LoginThrottle, can, hash_password, hash_session,
                   new_session_token, password_problem, role_of, verify_password)
from .cve import refresh as cve_refresh
from .db import Database
from .engine import run_scan
from .fingerprint import FingerprintLibrary
from . import notify as notify_mod
from .port_profiles import PortProfiles
from .producticons import ProductIcons
from .settings import BASE, load_config
from .targets import parse_ports, parse_targets

CONFIG = load_config()
DB = Database(BASE / CONFIG.get("database", {}).get("path", "data/assets.db"))
FP = FingerprintLibrary(BASE / CONFIG.get("fingerprints", {}).get("dir", "fingerprints"))
FP_DIR = BASE / CONFIG.get("fingerprints", {}).get("dir", "fingerprints")
# 产品图标：随镜像分发的厂商图标，前端优先用它；没匹配到才退回站点自己的 favicon
PICONS = ProductIcons(FP_DIR / "product_icons.yaml", BASE / "web" / "static" / "product-icons")
PROFILES = PortProfiles(
    FP_DIR / "profiles.yaml",
    common_ports=FP.common_ports,
    web_ports=FP.web_ports,
    catalog_ports=[int(p) for p in FP.ports.get("port_services", {})],
    default=CONFIG.get("scan", {}).get("default_profile", "common"),
)


def _reload_fingerprints() -> None:
    """把数据库里的自定义指纹叠加到内存库（同 id 覆盖内置规则）。"""
    rows = DB.list_custom_fingerprints()
    FP.apply_custom([r["payload"] for r in rows if r["kind"] == "http"],
                    [r["payload"] for r in rows if r["kind"] == "service"])


_reload_fingerprints()


def _sync_schedule_boot() -> None:
    """补排期：只处理没有/无法解析 next_run_at 的启用计划。

    已经过期的排期故意不动——交给 tick 结合 catch_up_minutes 判断要不要补跑，
    这样「02:00 的计划、02:20 重启」还能正常跑一轮，而不是直接跳到明天。
    """
    now = datetime.now()
    for row in DB.list_schedules():
        if not row.get("enabled"):
            continue
        nxt = row.get("next_run_at")
        if nxt:
            try:
                datetime.fromisoformat(str(nxt))
                continue
            except (ValueError, TypeError):
                pass
        try:
            DB.update_schedule(row["id"], {
                "next_run_at": scheduler.compute_next_run(
                    row.get("mode"), row.get("at_time"), row.get("weekdays"),
                    row.get("interval_minutes"), base=now)
            })
        except Exception:
            pass
    for row in DB.list_cve_schedules():
        if not row.get("enabled"):
            continue
        nxt = row.get("next_run_at")
        if nxt:
            try:
                datetime.fromisoformat(str(nxt))
                continue
            except (ValueError, TypeError):
                pass
        try:
            DB.update_cve_schedule(row["id"], {
                "next_run_at": scheduler.compute_next_run(
                    row.get("mode"), row.get("at_time"), row.get("weekdays"),
                    row.get("interval_minutes"), base=now)
            })
        except Exception:
            pass


try:
    _sync_schedule_boot()
except Exception:
    pass



def _max_probes() -> int:
    """单次扫描的探测总量上限，防止误选全端口 + 大网段把内网打爆。"""
    try:
        return max(1, int(CONFIG.get("scan", {}).get("max_probes", 2000000)))
    except (TypeError, ValueError):
        return 2000000

SCAN = {
    "running": False,
    "task": None,
    "progress": {"stage": "idle", "done": 0, "total": 0, "pct": 0,
                 "message": "", "scan_id": None, "trigger_type": "manual",
                 "schedule_name": ""},
    "stop": None,
}

CVE_TASK = {
    "running": False,
    "task": None,
    "progress": {"stage": "idle", "pct": 0, "message": ""},
    "last": None,
}

# 进程内调度器状态：只记录心跳，真正的到期判断走数据库
SCHED = {"task": None, "last_tick": None, "last_started": None}


def _schedule_cfg() -> dict:
    return dict(CONFIG.get("schedule") or {})


def _tick_seconds() -> int:
    try:
        return max(5, min(300, int(_schedule_cfg().get("tick_seconds", 20))))
    except (TypeError, ValueError):
        return 20


def _catch_up_minutes() -> int:
    """停机后允许补跑的宽限时间；0 表示错过就跳过，不多跑一轮。"""
    try:
        return max(0, int(_schedule_cfg().get("catch_up_minutes", 60)))
    except (TypeError, ValueError):
        return 60


def _bootstrap_admin() -> None:
    """首次启动可用环境变量直接种一个管理员，省得先去界面点。"""
    pwd = os.environ.get("ASSETLENS_ADMIN_PASSWORD") or ""
    if not pwd or DB.count_users():
        return
    name = (os.environ.get("ASSETLENS_ADMIN_USER") or "admin").strip()
    problem = password_problem(pwd)
    if problem:
        print(f"[!] ASSETLENS_ADMIN_PASSWORD 不合规（{problem}），未创建管理员")
        return
    DB.create_user(name, hash_password(pwd), "admin")
    DB.add_audit(name, "user.add", "Bootstrap admin", "startup")
    print(f"[+] 已按环境变量创建管理员账号：{name}")


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    _bootstrap_admin()
    DB.purge_sessions()
    SCHED["task"] = asyncio.create_task(_scheduler_loop())
    try:
        yield
    finally:
        if SCHED["task"]:
            SCHED["task"].cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await SCHED["task"]
        if SCAN["task"] and not SCAN["task"].done():
            SCAN["task"].cancel()


app = FastAPI(title="AssetLens", version=__version__, lifespan=_lifespan)


def _scan_cfg(overrides: dict | None = None) -> dict:
    base = {
        "concurrency": 250,
        "connect_timeout": 1.0,
        "banner_timeout": 2.0,
        "http_timeout": 3.0,
        "banner_grab": True,
        "http_fingerprint": True,
        "offline_after": 2,
    }
    base.update(CONFIG.get("scan", {}))
    base["offline_after"] = (CONFIG.get("drift") or {}).get("offline_after", 2)
    if overrides:
        base.update({k: v for k, v in overrides.items() if v is not None})
    return base


SESSION_COOKIE = "assetlens_session"
LOGIN_THROTTLE = LoginThrottle()
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,31}$")
PUBLIC_API = {"/api/login", "/api/logout", "/api/meta"}


def _auth_cfg() -> dict:
    return CONFIG.get("auth") or {}


def _session_hours() -> float:
    try:
        return float(_auth_cfg().get("session_hours") or 12)
    except (TypeError, ValueError):
        return 12.0


def _auth_mode() -> str:
    """users（有账号，走用户名口令）/ none（无账号，单机免登录）。

    早期版本的共享访问令牌入口已移除，不再作为认证方式。
    """
    return "users" if DB.count_users() else "none"


def _is_https(request: Request) -> bool:
    proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    return request.url.scheme == "https" or proto == "https"


def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for") or ""
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else ""


def _identity(request: Request) -> dict | None:
    """逐请求解析身份：唯一方式是登录下发的会话 Cookie。"""
    raw = request.cookies.get(SESSION_COOKIE)
    if raw:
        sess = DB.get_session(hash_session(raw))
        if sess:
            DB.touch_session(sess["token_hash"], sess.get("last_seen"))
            return {"id": sess["id"], "username": sess["username"],
                    "role": role_of(sess), "via": "session"}
    return None


def _need_role(method: str, path: str) -> str:
    """路径 + 方法 → 所需最低角色。默认「读=只读、写=运维」，账号和清空单独提级。"""
    if path.startswith("/api/users") or path.startswith("/api/audit"):
        return "admin"
    if path == "/api/clear":
        return "admin"
    if path in ("/api/me", "/api/me/password"):
        return "viewer"
    if method in ("GET", "HEAD", "OPTIONS"):
        return "viewer"
    return "operator"


@app.middleware("http")
async def auth_guard(request: Request, call_next):
    path = request.url.path
    # 站点图标是 <img src> 直接加载的，浏览器不会带 Cookie 之外的头：单独放行，且只读
    if not path.startswith("/api/") or path.startswith("/api/icon/"):
        return await call_next(request)
    if path in PUBLIC_API:
        return await call_next(request)
    ident = _identity(request)
    if ident is None:
        if _auth_mode() == "none":
            ident = {"id": 0, "username": "local", "role": "admin", "via": "open"}
        else:
            return JSONResponse({"detail": "unauthorized"}, status_code=401)
    need = _need_role(request.method, path)
    if not can(ident["role"], need):
        return JSONResponse(
            {"detail": f"需要{ROLE_LABEL[need]}权限，当前是{ROLE_LABEL[role_of(ident)]}",
             "need": need, "role": ident["role"]}, status_code=403)
    request.state.user = ident
    return await call_next(request)


def _actor(request: Request) -> str:
    return ((getattr(request.state, "user", None) or {}).get("username")) or "-"


def _me_payload(request: Request) -> dict:
    ident = getattr(request.state, "user", None) or {
        "id": 0, "username": "local", "role": "admin", "via": "open"}
    role = role_of(ident)
    return {
        "username": ident["username"],
        "role": role,
        "role_label": ROLE_LABEL[role],
        "via": ident["via"],
        "can_write": can(role, "operator"),
        "can_admin": can(role, "admin"),
        "mode": _auth_mode(),
    }


@app.post("/api/login")
async def login(request: Request):
    """用户名 + 口令换会话 Cookie；连续失败会临时锁定。"""
    if _auth_mode() == "none":
        return {"ok": True, "mode": "none"}
    try:
        body = await request.json()
    except ValueError:
        raise HTTPException(400, "请求体不是合法 JSON")
    username = str((body or {}).get("username") or "").strip()
    password = str((body or {}).get("password") or "")
    ip = _client_ip(request)
    wait = LOGIN_THROTTLE.blocked(username, ip)
    if wait:
        raise HTTPException(429, f"失败次数过多，请 {wait} 秒后再试")
    user = DB.get_user_by_name(username)
    ok = bool(user) and bool(user.get("enabled")) and verify_password(password, user["password_hash"])
    if not ok:
        LOGIN_THROTTLE.fail(username, ip)
        DB.add_audit(username or "-", "login", "", ip, "fail")
        raise HTTPException(401, "用户名或口令错误")
    LOGIN_THROTTLE.reset(username, ip)
    raw = new_session_token()
    expires = DB.create_session(hash_session(raw), user["id"], _session_hours(),
                                ip, request.headers.get("user-agent", ""))
    DB.mark_login(user["id"], ip)
    DB.add_audit(user["username"], "login", "", ip, "ok")
    resp = JSONResponse({"ok": True, "username": user["username"], "role": user["role"],
                         "role_label": ROLE_LABEL[role_of(user)], "expires_at": expires})
    resp.set_cookie(SESSION_COOKIE, raw, max_age=int(_session_hours() * 3600),
                    httponly=True, samesite="lax", secure=_is_https(request), path="/")
    return resp


@app.post("/api/logout")
async def logout(request: Request):
    raw = request.cookies.get(SESSION_COOKIE)
    if raw:
        DB.delete_session(hash_session(raw))
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


@app.get("/api/me")
async def me(request: Request):
    return _me_payload(request)


@app.post("/api/me/password")
async def change_my_password(request: Request):
    """自己改口令：校验旧口令，改完把其它终端的会话全踢掉。"""
    ident = getattr(request.state, "user", None)
    if not ident or not ident.get("id"):
        raise HTTPException(403, "未登录或会话无效，请用账号登录")
    body = await request.json()
    old = str((body or {}).get("old_password") or "")
    new = str((body or {}).get("new_password") or "")
    user = DB.get_user(ident["id"])
    if not user or not verify_password(old, user["password_hash"]):
        raise HTTPException(400, "原口令不正确")
    problem = password_problem(new)
    if problem:
        raise HTTPException(400, problem)
    DB.update_user(user["id"], password_hash=hash_password(new))
    DB.delete_user_sessions(user["id"])
    raw = new_session_token()
    expires = DB.create_session(hash_session(raw), user["id"], _session_hours(),
                                _client_ip(request), request.headers.get("user-agent", ""))
    DB.add_audit(user["username"], "password", "self", _client_ip(request), "ok")
    resp = JSONResponse({"ok": True, "expires_at": expires})
    resp.set_cookie(SESSION_COOKIE, raw, max_age=int(_session_hours() * 3600),
                    httponly=True, samesite="lax", secure=_is_https(request), path="/")
    return resp


@app.get("/api/users")
async def list_users(request: Request):
    return {
        "users": DB.list_users(),
        "roles": [{"id": r, "label": ROLE_LABEL[r]} for r in ROLES],
        "session_hours": _session_hours(),
        "audit": DB.list_audit(30),
        "me": _me_payload(request),
    }


@app.post("/api/users")
async def create_user(request: Request):
    body = await request.json()
    username = str((body or {}).get("username") or "").strip()
    password = str((body or {}).get("password") or "")
    role = str((body or {}).get("role") or "viewer").lower()
    if not _USERNAME_RE.match(username):
        raise HTTPException(400, "用户名只能用字母、数字、点、- 和 _，2-32 位")
    if role not in ROLES:
        raise HTTPException(400, "角色只能是 viewer / operator / admin")
    problem = password_problem(password)
    if problem:
        raise HTTPException(400, problem)
    if DB.get_user_by_name(username):
        raise HTTPException(409, "用户名已存在")
    first = DB.count_users() == 0
    uid = DB.create_user(username, hash_password(password), role)
    DB.add_audit(_actor(request), "user.add", f"{username}({role})", _client_ip(request))
    if not first:
        return {"ok": True, "id": uid}
    # 建的第一个账号就是开启登录的那一下：顺手给他本人发个会话，别把人踢到登录页
    raw = new_session_token()
    DB.create_session(hash_session(raw), uid, _session_hours(),
                      _client_ip(request), request.headers.get("user-agent", ""))
    resp = JSONResponse({"ok": True, "id": uid, "username": username, "role": role,
                         "auto_login": True})
    resp.set_cookie(SESSION_COOKIE, raw, max_age=int(_session_hours() * 3600),
                    httponly=True, samesite="lax", secure=_is_https(request), path="/")
    return resp


@app.patch("/api/users/{uid}")
async def update_user(uid: int, request: Request):
    body = await request.json()
    user = DB.get_user(uid)
    if not user:
        raise HTTPException(404, "账号不存在")
    me_id = int(((getattr(request.state, "user", None) or {}).get("id")) or 0)
    role = body.get("role")
    enabled = body.get("enabled")
    password = body.get("password")
    if role is not None:
        role = str(role).lower()
        if role not in ROLES:
            raise HTTPException(400, "角色只能是 viewer / operator / admin")
        if user["role"] == "admin" and role != "admin" and DB.count_admins(exclude_id=uid) == 0:
            raise HTTPException(400, "至少要保留一个启用的管理员")
    if enabled is not None:
        enabled = bool(enabled)
        if user["role"] == "admin" and not enabled:
            if uid == me_id:
                raise HTTPException(400, "不能禁用当前登录的账号")
            if DB.count_admins(exclude_id=uid) == 0:
                raise HTTPException(400, "至少要保留一个启用的管理员")
    new_hash = None
    if password:
        problem = password_problem(str(password))
        if problem:
            raise HTTPException(400, problem)
        new_hash = hash_password(str(password))
    DB.update_user(uid, role=role, password_hash=new_hash, enabled=enabled)
    if new_hash or enabled is False:
        DB.delete_user_sessions(uid)          # 改密/禁用后旧会话立即失效
    changed = [k for k, v in (("role", role), ("password", new_hash),
                              ("enabled", enabled)) if v is not None]
    DB.add_audit(_actor(request), "user.update",
                 f"{user['username']}:{'+'.join(changed)}", _client_ip(request))
    return {"ok": True}


@app.delete("/api/users/{uid}")
async def delete_user(uid: int, request: Request):
    user = DB.get_user(uid)
    if not user:
        raise HTTPException(404, "账号不存在")
    me_id = int(((getattr(request.state, "user", None) or {}).get("id")) or 0)
    if uid == me_id:
        raise HTTPException(400, "不能删除当前登录的账号")
    if user["role"] == "admin" and DB.count_admins(exclude_id=uid) == 0:
        raise HTTPException(400, "至少要保留一个启用的管理员")
    DB.delete_user(uid)                        # 会话随外键级联删除
    DB.add_audit(_actor(request), "user.delete",
                 user["username"], _client_ip(request))
    return {"ok": True}


@app.get("/api/audit")
async def audit_log(limit: int = Query(40, ge=1, le=200)):
    return {"rows": DB.list_audit(limit)}


@app.middleware("http")
async def no_cache_assets(request: Request, call_next):
    # 内网工具静态资源很小，禁用浏览器缓存，避免前端修复后仍加载旧文件
    resp = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/")
async def index():
    return FileResponse(BASE / "web" / "index.html")


app.mount("/static", StaticFiles(directory=BASE / "web" / "static"), name="static")


@app.get("/api/meta")
async def meta(request: Request):
    mode = _auth_mode()
    return {
        "version": __version__,
        "auth_required": mode != "none",
        "auth": {
            "mode": mode,                              # none / users
            "users": DB.count_users(),
            "session_hours": _session_hours(),
        },
        "https": _is_https(request),
        "fingerprint_rules": {
            "http": len(FP.http),
            "services": len(FP.services),
            "ports": len(FP.ports.get("port_services", {})),
        },
        "default_profile": CONFIG.get("scan", {}).get("default_profile", "common"),
        "cve_enabled": bool(_cve_cfg().get("enabled", True)),
        "offline_after": (CONFIG.get("drift") or {}).get("offline_after", 2),
        "scheduler": {
            "enabled": bool(_schedule_cfg().get("enabled", True)),
            "tick_seconds": _tick_seconds(),
            "catch_up_minutes": _catch_up_minutes(),
            "auto_cve_default": bool(_schedule_cfg().get("auto_cve", False)),
        },
    }


@app.get("/api/port-profiles")
async def port_profiles():
    """端口集下拉菜单数据源：预设列表 + 默认项 + 单次探测上限。"""
    return {
        "default": PROFILES.default,
        "max_probes": _max_probes(),
        "profiles": PROFILES.meta(),
    }


def _prepare(body: dict) -> tuple[list[str], list[int], str]:
    """把一次扫描请求解析为 (主机列表, 端口列表, 原始端口表达式)。"""
    try:
        hosts = parse_targets(str(body.get("targets", "") or ""))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if not hosts:
        raise HTTPException(400, "目标列表为空")

    spec = str(body.get("ports") or CONFIG.get("scan", {}).get("default_profile", "common"))
    try:
        ports = parse_ports(
            spec,
            {"common_ports": FP.common_ports, "web_ports": FP.web_ports},
            profiles=PROFILES.by_id,
        )
    except ValueError as exc:
        raise HTTPException(400, f"端口表达式错误: {exc}")
    if not ports:
        raise HTTPException(400, "端口列表为空")
    return hosts, ports, spec


@app.post("/api/scan/estimate")
async def estimate(request: Request):
    """扫描前预估：目标数 × 端口数，供前端给出耗时/风险提示。"""
    body = await request.json()
    try:
        hosts, ports, spec = _prepare(body)
    except HTTPException as exc:
        return {"hosts": 0, "ports": 0, "probes": 0, "error": str(exc.detail)}
    probes = len(hosts) * len(ports)
    return {
        "hosts": len(hosts),
        "ports": len(ports),
        "probes": probes,
        "over_limit": probes > _max_probes(),
        "caution": PROFILES.is_caution(spec),
        "label": PROFILES.label(spec),
    }


@app.get("/api/stats")
async def stats():
    return DB.stats()


def _asset_query_args(port, state, ver_op, ver_ver) -> int | None:
    """资产类接口的公共参数校验，返回规范化后的 port。"""
    # 前端空筛选会传 port=""，用 str 接收再转换，避免 FastAPI 直接 422 让整张清单加载失败
    port_num = None
    if port not in (None, ""):
        try:
            port_num = int(port)
        except (TypeError, ValueError):
            raise HTTPException(400, "端口必须是数字")
    if state not in ("online", "offline", "all"):
        raise HTTPException(400, "state 只能是 online/offline/all")
    # 版本比较运算符白名单：只在合法时生效，避免拼进 SQL
    if ver_op and ver_op not in ("lt", "le", "eq", "ge", "gt"):
        raise HTTPException(400, "版本比较符只能是 lt/le/eq/ge/gt")
    if bool(ver_op) != bool(ver_ver):
        raise HTTPException(400, "版本比较需要同时提供比较符和版本号")
    return port_num


@app.get("/api/assets")
async def assets(q: str = "", port: str | None = None, service: str = "",
                 product: str = "", category: str = "", state: str = "online",
                 ver_op: str = "", ver_ver: str = "",
                 limit: int = 200, offset: int = 0):
    port_num = _asset_query_args(port, state, ver_op, ver_ver)
    rows, total = DB.query_assets(q=q, port=port_num, service=service, product=product,
                                  category=category, state=state, ver_op=ver_op, ver_ver=ver_ver,
                                  limit=limit, offset=offset)
    PICONS.decorate(rows)
    return {"total": total, "rows": rows}


@app.get("/api/assets/grouped")
async def assets_grouped(q: str = "", port: str | None = None, service: str = "",
                         product: str = "", category: str = "", state: str = "online",
                         ver_op: str = "", ver_ver: str = "",
                         limit: int = 200, offset: int = 0):
    """同一 IP 合并为一行的资产视图；分页按 IP 数，筛选语义与明细视图一致。"""
    port_num = _asset_query_args(port, state, ver_op, ver_ver)
    groups, total = DB.query_assets_grouped(
        q=q, port=port_num, service=service, product=product, category=category,
        state=state, ver_op=ver_op, ver_ver=ver_ver, limit=limit, offset=offset)
    for g in groups:
        PICONS.decorate(g["services"])
    return {"total": total, "rows": groups}


ICON_MEDIA = {"ico": "image/x-icon", "png": "image/png", "gif": "image/gif",
              "jpg": "image/jpeg"}


@app.get("/api/icon/{name}")
async def icon(name: str):
    """站点图标：只允许 16 进制文件名 + 位图扩展名，杜绝路径穿越。"""
    if not re.fullmatch(r"[0-9a-f]{8,64}\.(ico|png|gif|jpg)", name):
        raise HTTPException(404, "not found")
    path = DB.icons_dir / name
    if not path.is_file():
        raise HTTPException(404, "not found")
    return FileResponse(path, media_type=ICON_MEDIA.get(name.rsplit(".", 1)[-1], "application/octet-stream"),
                        headers={"Cache-Control": "public, max-age=86400"})


# ---------- 指纹库（内置规则清单 + 手动添加） ----------

def _http_rule_view(rule: dict, custom_ids: set[str]) -> dict:
    match = rule.get("match") or {}
    m = {k: v for k, v in match.items() if isinstance(v, list) and v}
    if rule.get("favicon_hash"):
        m.setdefault("favicon_hash_any", rule["favicon_hash"])
    return {
        "id": rule.get("id", ""),
        "name": rule.get("name") or rule.get("id", ""),
        "product": rule.get("product") or "",
        "category": rule.get("category") or "",
        "severity": rule.get("severity") or "info",
        "version_regex": rule.get("version_regex") or "",
        "match": m,
        "source": "custom" if rule.get("id") in custom_ids else "builtin",
    }


def _service_rule_view(rule: dict, custom_ids: set[str]) -> dict:
    match = rule.get("match") or {}
    return {
        "id": rule.get("id", ""),
        "name": rule.get("name") or rule.get("id", ""),
        "product": rule.get("product") or "",
        "category": rule.get("category") or "",
        "ports": [int(p) for p in (rule.get("ports") or []) if str(p).isdigit()],
        "banner_regex": match.get("banner_regex") or "",
        "banner_contains": match.get("banner_contains") or [],
        "source": "custom" if rule.get("id") in custom_ids else "builtin",
    }


@app.get("/api/fingerprints")
async def fingerprints():
    """指纹库清单：Web 指纹 / 服务指纹 / 端口映射 / 端口集，供页面检索。"""
    custom = DB.list_custom_fingerprints()
    custom_http = {r["rule_id"] for r in custom if r["kind"] == "http"}
    custom_svc = {r["rule_id"] for r in custom if r["kind"] == "service"}

    ports = []
    for key, info in (FP.ports.get("port_services") or {}).items():
        if not str(key).isdigit():
            continue
        ports.append({
            "port": int(key),
            "service": info.get("service") or "",
            "name": info.get("name") or "",
            "category": info.get("category") or "",
        })
    ports.sort(key=lambda x: x["port"])

    profiles = []
    for item in PROFILES.items:
        resolved = PROFILES.by_id.get(item["id"]) or []
        profiles.append({
            "id": item["id"], "name": item["name"],
            "description": item.get("description", ""),
            "count": len(resolved), "caution": item.get("caution", False),
            "preview": resolved[:12],
        })

    http_rows = [_http_rule_view(r, custom_http) for r in FP.http]
    svc_rows = [_service_rule_view(r, custom_svc) for r in FP.services]
    return {
        "counts": {
            "http": len(http_rows), "service": len(svc_rows), "ports": len(ports),
            "profiles": len(profiles), "custom": len(custom),
            "custom_http": len(custom_http), "custom_service": len(custom_svc),
        },
        "http": http_rows,
        "services": svc_rows,
        "ports": ports,
        "profiles": profiles,
        "custom": custom,
        "web_ports": FP.web_ports,
    }


_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,40}$")


@app.post("/api/fingerprints")
async def add_fingerprint(request: Request):
    """手动添加 Web / 服务指纹；同 kind + id 视为修改，保存后立即热加载。"""
    body = await request.json()
    kind = str(body.get("kind") or "http").lower()
    rule_id = str(body.get("rule_id") or "").strip().lower()
    name = str(body.get("name") or "").strip()
    category = str(body.get("category") or "").strip()[:40]
    if kind not in ("http", "service"):
        raise HTTPException(400, "类型只能是 http 或 service")
    if not _RULE_ID_RE.match(rule_id):
        raise HTTPException(400, "规则 ID 只能用小写字母、数字、- 和 _，2-41 位")
    if not name:
        raise HTTPException(400, "名称不能为空")

    if kind == "http":
        match = {}
        for key, label in (("body_any", "响应体"), ("title_any", "标题"),
                           ("header_any", "响应头"), ("cookie_any", "Cookie")):
            vals = [str(v).strip() for v in (body.get(key) or []) if str(v).strip()]
            if vals:
                match[key] = vals[:20]
        if not match:
            raise HTTPException(400, "至少填一个匹配条件（响应体 / 标题 / 响应头 / Cookie）")
        version_regex = str(body.get("version_regex") or "").strip()
        if version_regex:
            try:
                re.compile(version_regex, re.I)
            except re.error as exc:
                raise HTTPException(400, f"版本正则不合法：{exc}")
        rule = {
            "id": rule_id, "name": name,
            "product": str(body.get("product") or name).strip(),
            "category": category or "CMS",
            "match": match, "severity": str(body.get("severity") or "info"),
        }
        if version_regex:
            rule["version_regex"] = version_regex
    else:
        ports = []
        for raw in (body.get("ports") or []):
            try:
                p = int(raw)
            except (TypeError, ValueError):
                continue
            if 0 < p < 65536:
                ports.append(p)
        banner_regex = str(body.get("banner_regex") or "").strip()
        contains = [str(v).strip() for v in (body.get("banner_contains") or [])
                    if str(v).strip()]
        if not banner_regex and not contains:
            raise HTTPException(400, "Banner 正则和包含关键字至少填一个")
        if banner_regex:
            try:
                re.compile(banner_regex, re.I | re.S)
            except re.error as exc:
                raise HTTPException(400, f"Banner 正则不合法：{exc}")
        rule = {
            "id": rule_id, "name": name,
            "product": str(body.get("product") or name).strip(),
            "category": category or "custom",
            "ports": ports,
            "match": {"banner_regex": banner_regex, "banner_contains": contains},
            "version_group": int(body.get("version_group") or 1),
            "severity": str(body.get("severity") or "info"),
        }

    fid = DB.save_custom_fingerprint(kind, rule_id, name, rule.get("category", ""), rule)
    _reload_fingerprints()
    return {"ok": True, "id": fid, "rule": rule}


@app.delete("/api/fingerprints/{fid}")
async def delete_fingerprint(fid: int):
    if not DB.delete_custom_fingerprint(fid):
        raise HTTPException(404, "规则不存在（内置规则不能删除）")
    _reload_fingerprints()
    return {"ok": True}


@app.get("/api/facets")
async def facets():
    return DB.facets()


@app.get("/api/scans")
async def scans():
    return {"rows": DB.list_scans()}


# ---------- 资产趋势（按定时计划看每一轮） ----------

@app.get("/api/trend")
async def trend(schedule_id: int | None = None, scan_id: int | None = None,
                limit: int = 60):
    """按定时任务汇总每一轮的资产规模，用趋势代替「某两轮相减」。

    计划的 targets / port_spec 固定，轮次才能连成一条线；跨计划、跨范围的
    相减只会得到「这轮没扫那个端口」的噪音，所以这里不接受任意两轮对比。
    """
    options = []
    stats = DB.schedule_round_stats()
    for s in DB.list_schedules():
        st = stats.get(int(s["id"]), {})
        options.append({
            "id": int(s["id"]),
            "name": s.get("name") or f"计划 #{s['id']}",
            "enabled": bool(s.get("enabled")),
            "targets": s.get("targets") or "",
            "port_spec": s.get("port_spec") or "",
            "next_run_at": s.get("next_run_at"),
            "rounds": int(st.get("rounds") or 0),
            "last_at": st.get("last_at"),
        })
    if not options:
        return {"ready": False, "schedules": [],
                "message": "还没有定时任务：先到「定时任务」页建一个计划，跑完一轮就会留下趋势数据"}

    # 扫描历史里点「趋势」时只带 scan_id，这里反查它属于哪个计划
    pick = None
    if scan_id is not None:
        row = DB.get_scan(int(scan_id))
        if row and row.get("schedule_id"):
            pick = int(row["schedule_id"])
    ids = {o["id"] for o in options}
    if pick not in ids:
        pick = schedule_id if schedule_id in ids else None
    if pick is None:
        # 默认选最近有轮次的计划；都没跑过就选第一个
        ready = [o for o in options if o["rounds"]]
        pick = (sorted(ready, key=lambda o: o["last_at"] or "", reverse=True)[0]["id"]
                if ready else options[0]["id"])

    data = DB.trend(pick, limit=max(2, min(int(limit), 200)))
    data["ready"] = True
    data["schedules"] = options
    data["schedule"] = next(o for o in options if o["id"] == pick)
    return data


# ---------- CVE 情报关联 ----------

def _cve_cfg() -> dict:
    return dict(CONFIG.get("cve") or {})


# 未映射产品清单：刷新时落盘，页面随时可读（不依赖内存里的上一轮结果）
CPE_UNMAPPED_FILE = DB.path.parent / "cpe_unmapped.json"


def _save_unmapped(items: list[dict]) -> None:
    try:
        CPE_UNMAPPED_FILE.write_text(json.dumps({
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "items": items,
        }, ensure_ascii=False, indent=1), encoding="utf-8")
    except OSError:
        pass


def _load_unmapped() -> dict:
    try:
        data = json.loads(CPE_UNMAPPED_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {"generated_at": None, "items": []}


@app.get("/api/cve/meta")
async def cve_meta():
    cfg = _cve_cfg()
    enrich = dict(cfg.get("enrichment") or {})
    return {
        "enabled": bool(cfg.get("enabled", True)),
        "nvd_api_key": bool(str(cfg.get("nvd_api_key") or "")),
        "interval": cfg.get("request_interval"),
        "min_severity": cfg.get("min_severity", "low"),
        "kev": DB.kev_meta(),
        "cache": DB.cache_stats(),
        "summary": DB.findings_summary(),
        "unmapped": _load_unmapped(),
        "enrichment": {
            "github": bool((enrich.get("github_advisory") or {}).get("enabled", True)),
            "osv": bool((enrich.get("osv") or {}).get("enabled", True)),
            "max_cves": enrich.get("max_cves", 100),
            "coverage": DB.enrichment_meta(),
        },
        "new_cve": {
            "enabled": bool((cfg.get("new_cve") or {}).get("enabled", True)),
            "lookback_days": (cfg.get("new_cve") or {}).get("lookback_days", 7),
        },
    }


@app.get("/api/cve/status")
async def cve_status():
    return {"running": CVE_TASK["running"], **CVE_TASK["progress"],
            "last": CVE_TASK["last"]}


def _launch_cve_refresh(on_done=None, trigger: str = "manual") -> bool:
    """启动一轮 CVE 关联（手动按钮 / 扫描计划 / 关联计划共用），已在跑则返回 False。

    on_done: 可选 async 回调，签名 on_done(last: dict)，任务结束后调用一次。
    trigger: manual / scan / schedule，决定「新漏洞」推送规则是否匹配。
    """
    if CVE_TASK["running"]:
        return False
    CVE_TASK["running"] = True
    CVE_TASK["last"] = None
    CVE_TASK["progress"] = {"stage": "starting", "pct": 0, "message": "准备中"}
    # first_seen >= 这个时间的 finding 才算本轮新发现
    notify_started = datetime.now().isoformat(timespec="seconds")

    async def _run():
        result: dict = {}
        try:
            result = await cve_refresh(
                DB, _cve_cfg(), FP_DIR / "cpe_map.yaml",
                progress=lambda p: CVE_TASK["progress"].update(p),
            )
            CVE_TASK["last"] = result
            if not result.get("ok"):
                CVE_TASK["progress"] = {"stage": "error", "pct": 0,
                                        "message": result.get("message", "关联失败")}
            else:
                # 未映射产品落盘，页面上随时能看到「哪些产品还没接上情报」
                _save_unmapped(result.get("unmapped") or [])
        except Exception as exc:                      # noqa: BLE001
            CVE_TASK["last"] = {"ok": False, "message": str(exc)}
            CVE_TASK["progress"] = {"stage": "error", "pct": 0, "message": str(exc)}
        finally:
            CVE_TASK["running"] = False
            # 只有关联成功才推新漏洞；失败轮次没有可用的结论
            if result.get("ok"):
                try:
                    await _notify_vuln_done(notify_started, trigger)
                except Exception:                          # noqa: BLE001
                    pass
            if on_done is not None:
                try:
                    await on_done(CVE_TASK["last"] or {})
                except Exception:                          # noqa: BLE001
                    pass

    CVE_TASK["task"] = asyncio.create_task(_run())
    return True


@app.post("/api/cve/refresh")
async def cve_refresh_start():
    if CVE_TASK["running"]:
        raise HTTPException(409, "已经有一轮 CVE 关联在跑")
    if not _cve_cfg().get("enabled", True):
        raise HTTPException(400, "CVE 关联已在配置中关闭（cve.enabled）")
    _launch_cve_refresh()
    return {"started": True}


@app.get("/api/cve/findings")
async def cve_findings(severity: str = "", kev: bool = False, q: str = "",
                       wild: bool = False, limit: int = 200, offset: int = 0):
    rows, total = DB.query_findings(severity=severity, kev=kev or None, q=q,
                                    include_wild=wild, limit=limit, offset=offset)
    return {"total": total, "rows": rows, "summary": DB.findings_summary(include_wild=wild)}


@app.get("/api/assets/{service_id}/cves")
async def asset_cves(service_id: int):
    return {"rows": DB.service_findings(service_id)}


@app.get("/api/scan/status")
async def scan_status():
    return {"running": SCAN["running"], **SCAN["progress"]}


def _launch_scan(hosts: list[str], ports: list[int], spec: str, overrides: dict | None = None,
                 trigger_type: str = "manual", schedule: dict | None = None) -> None:
    """启动一次扫描任务（手动与定时计划共用入口）。"""
    schedule = schedule or {}
    SCAN["stop"] = asyncio.Event()
    SCAN["running"] = True
    # 扫描开始时间用于界定「本轮新发现」：资产行的 first_seen >= 这个时间
    notify_started = datetime.now().isoformat(timespec="seconds")
    SCAN["progress"] = {"stage": "starting", "done": 0, "total": 1, "pct": 0,
                        "message": "任务启动中", "scan_id": None,
                        "trigger_type": trigger_type,
                        "schedule_name": schedule.get("name", "")}
    task = asyncio.create_task(
        run_scan(
            DB, FP, hosts, ports, _scan_cfg(overrides),
            progress=lambda p: SCAN["progress"].update(p),
            stop_event=SCAN["stop"],
            port_label=PROFILES.label(spec),
            trigger_type=trigger_type,
            schedule_id=schedule.get("id"),
            schedule_name=schedule.get("name", ""),
        )
    )
    SCAN["task"] = task

    def _clear(fut):
        SCAN["running"] = False
        SCAN["stop"] = None
        if schedule.get("id"):
            try:
                asyncio.create_task(_finish_schedule(schedule, fut))
            except RuntimeError:
                pass
        # 新发现资产推送：与计划状态回写并行，互不阻塞
        try:
            asyncio.create_task(_notify_scan_done(
                fut, notify_started, trigger_type, schedule.get("id")))
        except RuntimeError:
            pass

    task.add_done_callback(_clear)


def _next_after(schedule: dict, base: datetime | None = None) -> str:
    return scheduler.compute_next_run(
        schedule.get("mode"), schedule.get("at_time"),
        schedule.get("weekdays"), schedule.get("interval_minutes"),
        base=base,
    )


async def _finish_schedule(schedule: dict, fut: asyncio.Future) -> None:
    """定时扫描结束后回写计划状态；勾了「自动 CVE」就接着跑一轮情报关联。"""
    sid = int(schedule["id"])
    try:
        result = fut.result()
    except asyncio.CancelledError:
        DB.schedule_finished(sid, "cancelled", "任务被取消")
        return
    except Exception as exc:                          # noqa: BLE001
        DB.schedule_finished(sid, "error", f"执行失败：{exc}")
        return

    if not isinstance(result, dict):
        DB.schedule_finished(sid, "error", "扫描任务未返回结果")
        return

    status = str(result.get("status") or "done")
    chg = result.get("changes") or {}
    extra = f" · 变更 {chg['total']} 项" if chg.get("total") else ""
    msg = (f"{result.get('hosts_found', 0)} 台主机 / "
           f"{result.get('services_found', 0)} 个服务{extra}")
    if status == "cancelled":
        msg = "已取消 · " + msg
    DB.schedule_finished(sid, status, msg, scan_id=result.get("scan_id"))

    # 兜底补排期：正常路径在触发时已经写好，这里只防手动改库/时钟漂移导致空档
    fresh = DB.get_schedule(sid)
    if fresh and fresh.get("enabled") and not fresh.get("next_run_at"):
        try:
            DB.update_schedule(sid, {"next_run_at": _next_after(fresh)})
        except Exception:
            pass

    if schedule.get("auto_cve") and status == "done" and _cve_cfg().get("enabled", True):
        if _launch_cve_refresh(trigger="scan") and CVE_TASK["task"] is not None:
            try:
                await CVE_TASK["task"]
                last = CVE_TASK["last"] or {}
                note = f" · CVE {last.get('cves', 0)} 条 / {last.get('assets', 0)} 服务"
                DB.schedule_finished(sid, status, msg + note, scan_id=result.get("scan_id"))
            except Exception:
                pass


# ---------- 定时扫描计划（同时也是扫描模板） ----------

def _truthy(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _schedule_view(row: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now()
    d = dict(row)
    d["enabled"] = bool(d.get("enabled"))
    d["auto_cve"] = bool(d.get("auto_cve"))
    try:
        d["freq_text"] = scheduler.describe(d.get("mode"), d.get("at_time"),
                                            d.get("weekdays"), d.get("interval_minutes"))
    except Exception:
        d["freq_text"] = "-"
    d["next_in"] = scheduler.humanize(d.get("next_run_at"), now)
    d["weekday_list"] = [int(x) for x in str(d.get("weekdays") or "").split(",")
                         if str(x).strip().isdigit()]
    # 目标/端口数量：解析失败时不要整体报错，前端只需要一个数量提示
    try:
        d["host_count"] = len(parse_targets(str(d.get("targets") or "")))
    except Exception:
        d["host_count"] = 0
    try:
        d["port_count"] = len(parse_ports(
            str(d.get("port_spec") or ""),
            {"common_ports": FP.common_ports, "web_ports": FP.web_ports},
            profiles=PROFILES.by_id,
        ))
    except Exception:
        d["port_count"] = 0
    return d


def _schedule_fields(body: dict) -> dict:
    """校验并归一化计划字段（目标/端口沿用与手动扫描完全相同的解析逻辑）。"""
    name = str(body.get("name") or "").strip()
    if not name:
        raise HTTPException(400, "计划名称不能为空")
    hosts, ports, spec = _prepare(body)
    probes = len(hosts) * len(ports)
    limit = _max_probes()
    if probes > limit:
        raise HTTPException(
            400,
            f"该计划每次将产生 {probes:,} 次连接，超过单次上限 {limit:,}，请缩小网段或端口集",
        )
    try:
        freq = scheduler.normalize(body)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    try:
        concurrency = int(body.get("concurrency") or CONFIG.get("scan", {}).get("concurrency", 250))
    except (TypeError, ValueError):
        concurrency = 250
    payload = {
        "name": name[:120],
        "targets": str(body.get("targets") or "").strip()[:4000],
        "port_spec": spec[:200],
        "concurrency": max(1, min(2000, concurrency)),
        **freq,
        "auto_cve": 1 if _truthy(body.get("auto_cve")) else 0,
        "enabled": 1 if _truthy(body.get("enabled", True)) else 0,
    }
    return payload


@app.get("/api/schedules")
async def list_schedules():
    rows = DB.list_schedules()
    now = datetime.now()
    return {
        "rows": [_schedule_view(r, now) for r in rows],
        "server_time": now.replace(microsecond=0).isoformat(),
        "scheduler": {
            "enabled": bool(_schedule_cfg().get("enabled", True)),
            "tick_seconds": _tick_seconds(),
            "catch_up_minutes": _catch_up_minutes(),
            "last_tick": SCHED["last_tick"],
        },
        "scan_running": SCAN["running"],
    }


@app.post("/api/schedules")
async def create_schedule(request: Request):
    body = await request.json()
    payload = _schedule_fields(body)
    payload["next_run_at"] = (_next_after(payload) if payload["enabled"] else None)
    sid = DB.create_schedule(payload)
    return {"created": True, "id": sid, "row": _schedule_view(DB.get_schedule(sid) or {})}


@app.put("/api/schedules/{sid}")
async def update_schedule(sid: int, request: Request):
    current = DB.get_schedule(sid)
    if not current:
        raise HTTPException(404, "计划不存在")
    body = await request.json()
    payload = _schedule_fields(body)
    payload["next_run_at"] = (_next_after(payload) if payload["enabled"] else None)
    DB.update_schedule(sid, payload)
    return {"updated": True, "row": _schedule_view(DB.get_schedule(sid) or {})}


@app.post("/api/schedules/{sid}/toggle")
async def toggle_schedule(sid: int, request: Request):
    current = DB.get_schedule(sid)
    if not current:
        raise HTTPException(404, "计划不存在")
    body = await request.json()
    enabled = _truthy(body.get("enabled", not current.get("enabled")))
    payload = {"enabled": 1 if enabled else 0,
               "next_run_at": _next_after(current) if enabled else None}
    DB.update_schedule(sid, payload)
    return {"updated": True, "row": _schedule_view(DB.get_schedule(sid) or {})}


@app.post("/api/schedules/{sid}/run")
async def run_schedule_now(sid: int):
    """立即执行一次：不改动既定排期，只额外插一轮。"""
    current = DB.get_schedule(sid)
    if not current:
        raise HTTPException(404, "计划不存在")
    if SCAN["running"]:
        raise HTTPException(409, "已有扫描任务在运行，请稍后再试")
    if CVE_TASK["running"]:
        raise HTTPException(409, "CVE 关联正在运行，请稍后再试")
    hosts, ports, spec = _prepare({"targets": current.get("targets"),
                                   "ports": current.get("port_spec")})
    if len(hosts) * len(ports) > _max_probes():
        raise HTTPException(400, "该计划的探测总量超过单次上限，请调整目标或端口集")
    schedule = dict(current)
    schedule["auto_cve"] = bool(current.get("auto_cve"))
    if schedule.get("enabled"):
        DB.update_schedule(sid, {"next_run_at": _next_after(schedule)})
    DB.schedule_started(sid, DB.get_schedule(sid).get("next_run_at"), "手动触发一次")
    _launch_scan(hosts, ports, spec,
                 {"concurrency": current.get("concurrency")},
                 trigger_type="schedule", schedule=schedule)
    return {"started": True, "hosts": len(hosts), "ports": len(ports), "schedule": sid}


@app.delete("/api/schedules/{sid}")
async def delete_schedule(sid: int):
    if not DB.delete_schedule(sid):
        raise HTTPException(404, "计划不存在")
    return {"deleted": True}


@app.post("/api/schedules/preview")
async def preview_schedule(request: Request):
    """表单里改频率时实时回显「下次执行」，避免用户凭感觉配。"""
    body = await request.json()
    try:
        freq = scheduler.normalize(body)
        next_run = scheduler.compute_next_run(**freq)
    except ValueError as exc:
        return {"error": str(exc)}
    return {
        "freq_text": scheduler.describe(**freq),
        "next_run_at": next_run,
        "next_in": scheduler.humanize(next_run),
    }


# ---------- 独立 CVE 关联计划 ----------

def _cve_schedule_view(row: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now()
    d = dict(row)
    d["enabled"] = bool(d.get("enabled"))
    try:
        d["freq_text"] = scheduler.describe(d.get("mode"), d.get("at_time"),
                                            d.get("weekdays"), d.get("interval_minutes"))
    except Exception:
        d["freq_text"] = "-"
    d["next_in"] = scheduler.humanize(d.get("next_run_at"), now)
    d["weekday_list"] = [int(x) for x in str(d.get("weekdays") or "").split(",")
                         if str(x).strip().isdigit()]
    return d


def _cve_schedule_fields(body: dict) -> dict:
    freq = scheduler.normalize(body)   # mode / at_time / weekdays / interval_minutes
    return {
        "name": str(body.get("name") or "CVE 关联").strip()[:120] or "CVE 关联",
        **freq,
        "enabled": 1 if _truthy(body.get("enabled", True)) else 0,
    }


@app.get("/api/cve/schedules")
async def list_cve_schedules():
    now = datetime.now()
    rows = DB.list_cve_schedules()
    return {
        "rows": [_cve_schedule_view(r, now) for r in rows],
        "scheduler": {"enabled": bool(_schedule_cfg().get("enabled", True))},
        "cve_enabled": bool(_cve_cfg().get("enabled", True)),
    }


@app.post("/api/cve/schedules")
async def create_cve_schedule(request: Request):
    body = await request.json()
    payload = _cve_schedule_fields(body)
    payload["next_run_at"] = _next_after(payload) if payload["enabled"] else None
    sid = DB.create_cve_schedule(payload)
    return {"created": True, "id": sid,
            "row": _cve_schedule_view(DB.get_cve_schedule(sid) or {})}


@app.put("/api/cve/schedules/{sid}")
async def update_cve_schedule(sid: int, request: Request):
    if not DB.get_cve_schedule(sid):
        raise HTTPException(404, "计划不存在")
    body = await request.json()
    payload = _cve_schedule_fields(body)
    payload["next_run_at"] = _next_after(payload) if payload["enabled"] else None
    DB.update_cve_schedule(sid, payload)
    return {"updated": True, "row": _cve_schedule_view(DB.get_cve_schedule(sid) or {})}


@app.post("/api/cve/schedules/{sid}/toggle")
async def toggle_cve_schedule(sid: int, request: Request):
    current = DB.get_cve_schedule(sid)
    if not current:
        raise HTTPException(404, "计划不存在")
    body = await request.json()
    enabled = _truthy(body.get("enabled", not current.get("enabled")))
    DB.update_cve_schedule(sid, {
        "enabled": 1 if enabled else 0,
        "next_run_at": _next_after(current) if enabled else None,
    })
    return {"updated": True, "row": _cve_schedule_view(DB.get_cve_schedule(sid) or {})}


@app.post("/api/cve/schedules/{sid}/run")
async def run_cve_schedule_now(sid: int):
    """立即跑一轮关联；不改既定排期，只额外插一轮。"""
    current = DB.get_cve_schedule(sid)
    if not current:
        raise HTTPException(404, "计划不存在")
    if CVE_TASK["running"]:
        raise HTTPException(409, "已有一轮 CVE 关联在跑")
    if SCAN["running"]:
        raise HTTPException(409, "扫描任务正在运行，请稍后再试")
    if not _cve_cfg().get("enabled", True):
        raise HTTPException(400, "CVE 关联已在配置中关闭（cve.enabled）")
    if current.get("enabled"):
        DB.update_cve_schedule(sid, {"next_run_at": _next_after(current)})
    DB.cve_schedule_started(sid, DB.get_cve_schedule(sid).get("next_run_at"), "手动触发一次")
    if not _launch_cve_refresh(trigger="schedule"):
        raise HTTPException(409, "无法启动关联任务")
    return {"started": True, "schedule": sid}


@app.delete("/api/cve/schedules/{sid}")
async def delete_cve_schedule(sid: int):
    if not DB.delete_cve_schedule(sid):
        raise HTTPException(404, "计划不存在")
    return {"deleted": True}


# ---------- 调度循环 ----------

async def _tick_cve_schedules() -> None:
    """独立关联计划到期触发：只跑 CVE 情报关联，不涉及扫描。"""
    if not _cve_cfg().get("enabled", True):
        return
    due = DB.due_cve_schedules()
    if not due:
        return
    grace = _catch_up_minutes()

    for row in due:
        sid = int(row["id"])
        overdue = 0.0
        if row.get("next_run_at"):
            try:
                overdue = (datetime.now()
                           - datetime.fromisoformat(str(row["next_run_at"]))).total_seconds() / 60
            except (ValueError, TypeError):
                overdue = 0.0
        if grace and overdue > grace:
            DB.cve_schedule_skipped(sid, _next_after(row),
                                    f"错过执行窗口（迟 {int(overdue)} 分钟），已顺延")
            continue

        # 与扫描/关联任务互斥，避免两轮关联叠加打爆 NVD 配额
        if CVE_TASK["running"] or SCAN["running"]:
            nxt = (datetime.now() + timedelta(minutes=5)).replace(microsecond=0).isoformat()
            DB.cve_schedule_skipped(sid, nxt, "上一轮任务仍在运行，已顺延 5 分钟")
            continue

        nxt = _next_after(row)
        DB.update_cve_schedule(sid, {"next_run_at": nxt})

        plan = dict(row)

        async def _on_done(last: dict, sid: int = sid) -> None:
            if last.get("ok"):
                msg = (f"{last.get('cves', 0)} 个 CVE / {last.get('assets', 0)} 个服务"
                       f" · KEV {last.get('kev', 0)}")
                DB.cve_schedule_finished(sid, "done", msg)
            else:
                DB.cve_schedule_finished(sid, "error",
                                         str(last.get("message") or "关联失败")[:300])

        DB.cve_schedule_started(sid, nxt, "已触发")
        _launch_cve_refresh(on_done=_on_done, trigger="schedule")


async def _scheduler_tick() -> None:
    if not _schedule_cfg().get("enabled", True):
        return
    SCHED["last_tick"] = datetime.now().replace(microsecond=0).isoformat()

    # 独立 CVE 关联计划：与扫描计划互不阻塞，先处理
    await _tick_cve_schedules()

    due = DB.due_schedules()
    if not due:
        return

    grace = _catch_up_minutes()
    for row in due:
        sid = int(row["id"])
        # 1) 停机太久：不补跑，直接顺延，避免一开机连扫十几轮
        overdue = 0.0
        if row.get("next_run_at"):
            try:
                overdue = (datetime.now()
                           - datetime.fromisoformat(str(row["next_run_at"]))).total_seconds() / 60
            except (ValueError, TypeError):
                overdue = 0.0
        if grace and overdue > grace:
            DB.schedule_skipped(sid, _next_after(row),
                                f"错过执行窗口（迟 {int(overdue)} 分钟），已顺延到下一轮")
            continue

        # 2) 已有任务在跑：顺延 5 分钟重试，不并行、不叠加
        if SCAN["running"] or CVE_TASK["running"]:
            nxt = (datetime.now() + timedelta(minutes=5)).replace(microsecond=0).isoformat()
            DB.schedule_skipped(sid, nxt, "上一轮任务仍在运行，已顺延 5 分钟")
            continue

        # 3) 计划本身失效（目标写错、端口表达式被改坏）→ 停用并留下原因
        try:
            hosts, ports, spec = _prepare({"targets": row.get("targets"),
                                           "ports": row.get("port_spec")})
        except HTTPException as exc:
            DB.update_schedule(sid, {"enabled": 0, "next_run_at": None})
            DB.schedule_finished(sid, "error", f"已自动停用：{exc.detail}")
            continue

        if len(hosts) * len(ports) > _max_probes():
            DB.schedule_skipped(sid, _next_after(row), "探测总量超过单次上限，本轮跳过")
            continue

        nxt = _next_after(row)
        DB.update_schedule(sid, {"next_run_at": nxt})
        DB.schedule_started(sid, nxt, "已触发")
        _launch_scan(hosts, ports, spec,
                     {"concurrency": row.get("concurrency")},
                     trigger_type="schedule", schedule=row)


async def _scheduler_loop() -> None:
    # 启动先等一会儿，让 uvicorn 完成绑定、首屏请求先跑完
    await asyncio.sleep(3)
    while True:
        try:
            await _scheduler_tick()
        except asyncio.CancelledError:
            raise
        except Exception:                             # noqa: BLE001
            pass
        await asyncio.sleep(_tick_seconds())


@app.post("/api/scan")
async def start_scan(request: Request):
    if SCAN["running"]:
        raise HTTPException(409, "已有扫描任务在运行")
    body = await request.json()
    hosts, ports, spec = _prepare(body)
    probes = len(hosts) * len(ports)
    limit = _max_probes()
    if probes > limit:
        raise HTTPException(
            400,
            f"本次将产生 {probes:,} 次连接，超过单次上限 {limit:,}。"
            "请缩小目标网段或拆分批次（可在 config.yaml 调整 scan.max_probes）",
        )

    overrides = {}
    for key in ("concurrency", "connect_timeout", "banner_timeout", "http_timeout"):
        if key in body:
            try:
                overrides[key] = float(body[key]) if key != "concurrency" else int(body[key])
            except (ValueError, TypeError):
                pass
    for key in ("banner_grab", "http_fingerprint"):
        if key in body:
            overrides[key] = bool(body[key])

    _launch_scan(hosts, ports, spec, overrides, trigger_type="manual")
    return {"started": True, "hosts": len(hosts), "ports": len(ports)}


@app.post("/api/scan/stop")
async def stop_scan():
    if not SCAN["running"] or SCAN["stop"] is None:
        raise HTTPException(400, "当前没有运行中的任务")
    SCAN["stop"].set()
    return {"stopping": True}


@app.get("/api/export")
async def export(fmt: str = Query("csv", alias="format"),
                 state: str = Query("online")):
    rows = DB.all_assets(state="all" if state == "all" else "online")
    if fmt == "json":
        return JSONResponse(rows, headers={
            "Content-Disposition": 'attachment; filename="assetlens-assets.json"'
        })

    fields = ["ip", "hostname", "port", "protocol", "state", "service", "product", "version",
              "title", "tls_cn", "tls_issuer", "tls_not_after", "tls_days_left", "os",
              "fingerprints", "cve_count", "cve_max", "cve_kev",
              "banner", "first_seen", "last_seen"]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        item = dict(row)
        tls = row.get("tls_detail") or {}
        item["tls_not_after"] = tls.get("not_after", "")
        item["fingerprints"] = "; ".join(
            f"{f.get('name', '')}{(' ' + f['version']) if f.get('version') else ''}"
            for f in (row.get("fingerprints") or [])
        )
        writer.writerow(item)
    content = "\ufeff" + buf.getvalue()  # UTF-8 BOM，Excel 直接打开不乱码
    return StreamingResponse(
        iter([content.encode("utf-8")]), media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="assetlens-assets.csv"'},
    )


@app.post("/api/clear")
async def clear(request: Request):
    """破坏性操作：必须显式带 confirm=CLEAR，避免误触/脚本误调直接清库。"""
    if SCAN["running"]:
        raise HTTPException(409, "扫描进行中，不能清空")
    try:
        body = await request.json()
    except Exception:
        body = {}
    if not isinstance(body, dict) or str(body.get("confirm") or "") != "CLEAR":
        raise HTTPException(400, "需要显式确认：请求体必须包含 confirm=CLEAR")
    counts = DB.clear()
    return {"cleared": True, **counts}


# ---------- 消息推送：筛选 / 格式化 / 分发 ----------

SEV_LABEL = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}


def _notify_cfg() -> dict:
    return dict(CONFIG.get("notify") or {})


def _nbool(value, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() not in ("0", "false", "no", "off", "")


def _clean_list(value, limit: int = 200) -> list[str]:
    if isinstance(value, str):
        value = value.replace("，", ",").split(",")
    return [str(x).strip() for x in (value or []) if str(x).strip()][:limit]


def _rule_cfg(rule: dict) -> dict:
    try:
        data = json.loads(rule.get("config") or "{}")
        return data if isinstance(data, dict) else {}
    except (ValueError, TypeError):
        return {}


def _match_patterns(value: Any, patterns: list[str]) -> bool:
    """重点资产筛选：为空=全部；支持精确 IP、CIDR、通配符、子串。"""
    if not patterns:
        return True
    text = str(value or "").strip().lower()
    for raw in patterns:
        token = str(raw).strip().lower()
        if not token:
            continue
        if token == "*":
            return True
        if "*" in token or "?" in token:
            if fnmatch.fnmatch(text, token):
                return True
        elif "/" in token:
            try:
                if ipaddress.ip_address(text) in ipaddress.ip_network(token, strict=False):
                    return True
            except ValueError:
                pass
        elif token == text or token in text:
            return True
    return False


def _match_service_patterns(service: dict, patterns: list[str]) -> bool:
    """关键服务筛选：纯数字只匹配端口，其余匹配服务/产品/版本/标题。"""
    if not patterns:
        return True
    port = str(service.get("port") or "")
    hay = " ".join(str(service.get(k) or "") for k in
                   ("service", "product", "version", "title")).lower()
    for raw in patterns:
        token = str(raw).strip().lower()
        if not token:
            continue
        if token.isdigit():
            if token == port:
                return True
        elif _match_patterns(hay, [token]):
            return True
    return False


def _dedup_key(prefix: str, keys) -> str:
    joined = "|".join(sorted({str(k) for k in keys if k}))
    return prefix + hashlib.md5(joined.encode("utf-8")).hexdigest()


def _asset_message(rule: dict, hosts: list[dict], services: list[dict],
                   result: dict) -> tuple[str, str, str]:
    title = f"【AssetLens】新发现资产 · {len(hosts)} 台主机 / {len(services)} 个服务"
    lines = [
        f"### {title}",
        "",
        f"扫描：{result.get('schedule_name') or '手动扫描'} · "
        f"本轮在线 {result.get('hosts_found', 0)} 台 / {result.get('services_found', 0)} 个服务",
    ]
    if hosts:
        lines += ["", f"**新主机（{len(hosts)}）**"]
        for h in hosts[:20]:
            extra = " / ".join(x for x in (h.get("hostname"), h.get("os")) if x)
            lines.append(f"- {h.get('ip')}" + (f" · {extra}" if extra else ""))
        if len(hosts) > 20:
            lines.append(f"- … 还有 {len(hosts) - 20} 台")
    if services:
        lines += ["", f"**新增服务（{len(services)}）**"]
        for s in services[:20]:
            detail = " ".join(x for x in (s.get("service"), s.get("product"),
                                          s.get("version")) if x)
            lines.append(f"- {s.get('ip')}:{s.get('port')}"
                         + (f" · {detail}" if detail else ""))
        if len(services) > 20:
            lines.append(f"- … 还有 {len(services) - 20} 个")
    text = "\n".join(lines)
    return title, text, text


def _vuln_message(rule: dict, findings: list[dict]) -> tuple[str, str, str]:
    counts: dict[str, int] = {}
    for f in findings:
        sev = str(f.get("severity") or "unknown").lower()
        counts[sev] = counts.get(sev, 0) + 1
    summary = " / ".join(f"{SEV_LABEL.get(k, k)} {v}" for k, v in
                         sorted(counts.items(), key=lambda x:
                                ("critical", "high", "medium", "low", "unknown").index(x[0])
                                if x[0] in ("critical", "high", "medium", "low", "unknown")
                                else 9))
    assets = len({(f.get("ip"), f.get("port")) for f in findings})
    title = f"【AssetLens】新发现漏洞 · {len(findings)} 条 / {assets} 个资产"
    lines = [
        f"### {title}",
        "",
        f"级别分布：{summary}",
        "",
    ]
    for f in findings[:20]:
        sev = SEV_LABEL.get(str(f.get("severity") or "").lower(), f.get("severity") or "?")
        cvss = f.get("cvss")
        score = f" CVSS {float(cvss):.1f}" if cvss is not None else ""
        mark = " [KEV]" if f.get("kev") else ""
        product = " ".join(x for x in (f.get("product"), f.get("version")) if x)
        lines.append(f"- **{f.get('cve_id')}**（{sev}{score}{mark}）"
                     f" {f.get('ip')}:{f.get('port')}" + (f" · {product}" if product else ""))
    if len(findings) > 20:
        lines.append(f"- … 还有 {len(findings) - 20} 条，详见 AssetLens 漏洞自查")
    text = "\n".join(lines)
    return title, text, text


async def _dispatch(rule: dict, dedup_key: str,
                    title: str, text: str, markdown: str) -> bool:
    channel = DB.get_channel(int(rule.get("channel_id") or 0))
    if not channel or not channel.get("enabled"):
        return False
    if dedup_key and DB.dedup_exists(int(rule["id"]), dedup_key):
        return False
    ok, message = await notify_mod.send(
        channel, title, text, markdown,
        (dict(_notify_cfg().get("smtp") or {})))
    DB.add_history({
        "rule_id": rule["id"], "rule_name": rule.get("name"),
        "channel_id": channel["id"], "channel_name": channel.get("name"),
        "kind": rule.get("kind"), "title": title, "content": text,
        "dedup_key": dedup_key, "status": "ok" if ok else "error",
        "error": "" if ok else message,
    })
    if ok:
        DB.fire_rule(int(rule["id"]))
    return ok


async def _notify_scan_done(fut, started: str, trigger: str, schedule_id) -> None:
    try:
        result = fut.result()
    except Exception:                                    # noqa: BLE001
        return
    if not isinstance(result, dict) or result.get("status") != "done":
        return
    rules = DB.list_rules(kind="asset", enabled_only=True)
    if not rules:
        return
    hosts = DB.new_hosts_since(started)
    services = DB.new_services_since(started)
    if not hosts and not services:
        return

    for rule in rules:
        cfg = _rule_cfg(rule)
        if _nbool(cfg.get("schedule_only"), True) and trigger != "schedule":
            continue
        allowed = [int(x) for x in (cfg.get("schedules") or []) if str(x).isdigit()]
        if allowed and schedule_id not in allowed:
            continue
        targets = _clean_list(cfg.get("targets"))
        svc_patterns = _clean_list(cfg.get("services"))
        events = cfg.get("events") or ["host", "service"]
        hit_hosts = ([h for h in hosts if _match_patterns(h.get("ip"), targets)]
                     if "host" in events else [])
        hit_services = ([s for s in services
                         if _match_patterns(s.get("ip"), targets)
                         and _match_service_patterns(s, svc_patterns)]
                        if "service" in events else [])
        if not hit_hosts and not hit_services:
            continue
        title, text, markdown = _asset_message(rule, hit_hosts, hit_services, result)
        keys = ([f"h:{h.get('ip')}" for h in hit_hosts]
                + [f"s:{s.get('ip')}:{s.get('port')}:{s.get('protocol')}"
                   for s in hit_services])
        await _dispatch(rule, _dedup_key("a:", keys), title, text, markdown)


async def _notify_vuln_done(started: str, trigger: str) -> None:
    rules = DB.list_rules(kind="vuln", enabled_only=True)
    if not rules:
        return
    findings = DB.new_findings_since(started)
    if not findings:
        return

    for rule in rules:
        cfg = _rule_cfg(rule)
        if _nbool(cfg.get("schedule_only"), True) and trigger not in ("schedule", "scan"):
            continue
        severities = [str(x).lower() for x in (cfg.get("severities") or [])]
        if severities:
            findings_rule = [f for f in findings
                             if str(f.get("severity") or "").lower() in severities]
        else:
            findings_rule = list(findings)
        if _nbool(cfg.get("kev_only")):
            findings_rule = [f for f in findings_rule if f.get("kev")]
        if _nbool(cfg.get("exploit_only")):
            findings_rule = [f for f in findings_rule if f.get("exploit_ref")]
        try:
            min_cvss = float(cfg.get("min_cvss") or 0)
        except (TypeError, ValueError):
            min_cvss = 0.0
        if min_cvss > 0:
            findings_rule = [f for f in findings_rule
                             if f.get("cvss") is not None and float(f["cvss"]) >= min_cvss]
        targets = _clean_list(cfg.get("targets"))
        svc_patterns = _clean_list(cfg.get("services"))
        findings_rule = [f for f in findings_rule
                         if _match_patterns(f.get("ip"), targets)
                         and _match_service_patterns(f, svc_patterns)]
        if not findings_rule:
            continue
        title, text, markdown = _vuln_message(rule, findings_rule)
        keys = [f"v:{f.get('service_id')}:{f.get('cve_id')}" for f in findings_rule]
        await _dispatch(rule, _dedup_key("v:", keys), title, text, markdown)


# ---------- 消息推送：配置 API ----------

def _channel_payload(body: dict) -> dict:
    name = str(body.get("name") or "").strip()
    typ = str(body.get("type") or "webhook").strip()
    if not name:
        raise HTTPException(400, "渠道名称不能为空")
    if typ not in notify_mod.CHANNEL_TYPES:
        raise HTTPException(400, "不支持的渠道类型")
    url = str(body.get("url") or "").strip()
    recipients = str(body.get("recipients") or "").strip()
    if typ == "email":
        if not recipients:
            raise HTTPException(400, "邮件渠道需要填写收件人")
    elif not url.startswith(("http://", "https://")):
        raise HTTPException(400, "请填写合法的 http(s) Webhook 地址")
    # 邮件渠道自带 SMTP：前端展开填写；密码单独处理（留空表示保留原值）
    smtp_cfg: dict = {}
    if typ == "email":
        raw = body.get("smtp_config")
        if isinstance(raw, str):
            try:
                raw = json.loads(raw or "{}")
            except (ValueError, TypeError):
                raw = {}
        if not isinstance(raw, dict):
            raw = {}
        smtp_cfg = {
            "host": str(raw.get("host") or "").strip()[:200],
            "port": raw.get("port", 25),
            "username": str(raw.get("username") or "").strip()[:200],
            "password": str(raw.get("password") or "")[:300],
            "from": str(raw.get("from") or "").strip()[:200],
            "starttls": _nbool(raw.get("starttls"), True),
        }
        try:
            smtp_cfg["port"] = int(smtp_cfg["port"])
        except (ValueError, TypeError):
            smtp_cfg["port"] = 25
    return {
        "name": name[:120], "type": typ, "url": url[:1000],
        "secret": str(body.get("secret") or "").strip()[:200],
        "recipients": recipients[:500],
        "smtp_config": json.dumps(smtp_cfg, ensure_ascii=False),
        "enabled": 1 if _nbool(body.get("enabled"), True) else 0,
    }


def _rule_payload(body: dict) -> dict:
    name = str(body.get("name") or "").strip()
    kind = str(body.get("kind") or "").strip()
    if not name:
        raise HTTPException(400, "规则名称不能为空")
    if kind not in ("asset", "vuln"):
        raise HTTPException(400, "规则类型只能是 asset / vuln")
    try:
        cid = int(body.get("channel_id") or 0)
    except (TypeError, ValueError):
        raise HTTPException(400, "请选择通知渠道")
    if not DB.get_channel(cid):
        raise HTTPException(400, "通知渠道不存在")
    config = body.get("config")
    if not isinstance(config, dict):
        raise HTTPException(400, "规则配置格式不正确")
    cfg = dict(config)
    cfg["targets"] = _clean_list(cfg.get("targets"), 100)
    cfg["services"] = _clean_list(cfg.get("services"), 100)
    cfg["schedule_only"] = _nbool(cfg.get("schedule_only"), True)
    if kind == "asset":
        events = [x for x in (cfg.get("events") or ["host", "service"])
                  if x in ("host", "service")]
        cfg["events"] = events or ["host", "service"]
        cfg["schedules"] = [int(x) for x in (cfg.get("schedules") or [])
                            if str(x).isdigit()][:100]
    else:
        sevs = [str(x).lower() for x in (cfg.get("severities") or [])
                if str(x).lower() in SEV_LABEL]
        cfg["severities"] = sevs or list(SEV_LABEL)
        cfg["kev_only"] = _nbool(cfg.get("kev_only"))
        cfg["exploit_only"] = _nbool(cfg.get("exploit_only"))
        try:
            cfg["min_cvss"] = max(0.0, min(10.0, float(cfg.get("min_cvss") or 0)))
        except (TypeError, ValueError):
            cfg["min_cvss"] = 0.0
    return {
        "name": name[:120], "kind": kind, "channel_id": cid,
        "enabled": 1 if _nbool(body.get("enabled"), True) else 0,
        "config": json.dumps(cfg, ensure_ascii=False),
    }


def _channel_view(row: dict) -> dict:
    """渠道配置回前端前脱敏：secret 与邮件密码不落浏览器，只留「是否已配置」标记。"""
    view = dict(row)
    view["has_secret"] = bool(str(view.get("secret") or ""))
    view["secret"] = ""
    # 邮件 SMTP 密码脱敏
    try:
        smtp = json.loads(view.get("smtp_config") or "{}")
    except (ValueError, TypeError):
        smtp = {}
    if isinstance(smtp, dict):
        view["has_smtp_password"] = bool(str(smtp.get("password") or ""))
        smtp["password"] = ""
        view["smtp_config"] = json.dumps(smtp, ensure_ascii=False)
    return view


@app.get("/api/notify/meta")
async def notify_meta():
    smtp = dict(_notify_cfg().get("smtp") or {})
    smtp_ready = bool(str(smtp.get("host") or ""))
    if not smtp_ready:
        for c in DB.list_channels():
            if str(c.get("type") or "") == "email":
                try:
                    if str(json.loads(c.get("smtp_config") or "{}").get("host") or ""):
                        smtp_ready = True
                        break
                except (ValueError, TypeError):
                    pass
    return {
        "types": notify_mod.TYPE_LABEL,
        "severities": SEV_LABEL,
        "channels": [_channel_view(c) for c in DB.list_channels()],
        "ips": DB.asset_ips(),
        "facets": DB.facets(),
        "schedules": [{"id": s["id"], "name": s["name"]}
                      for s in DB.list_schedules()],
        "smtp_configured": smtp_ready,
    }


@app.get("/api/notify/channels")
async def notify_channels():
    return {"rows": [_channel_view(c) for c in DB.list_channels()]}


@app.post("/api/notify/channels")
async def notify_channel_create(request: Request):
    body = await request.json()
    if not isinstance(body, dict):
        raise HTTPException(400, "请求格式不正确")
    cid = DB.create_channel(_channel_payload(body))
    DB.add_audit(_actor(request), "notify.channel.add",
                 str(body.get("name") or cid), _client_ip(request))
    return {"created": True, "id": cid}


@app.put("/api/notify/channels/{cid}")
async def notify_channel_update(cid: int, request: Request):
    if not DB.get_channel(cid):
        raise HTTPException(404, "渠道不存在")
    body = await request.json()
    if not isinstance(body, dict):
        raise HTTPException(400, "请求格式不正确")
    payload = _channel_payload(body)
    # 前端拿不到 secret，编辑时留空表示「保持不变」
    if not payload.get("secret"):
        payload.pop("secret", None)
    # 邮件 SMTP 密码同理：留空表示沿用原密码
    if str(body.get("type") or "") == "email":
        old = DB.get_channel(cid) or {}
        try:
            old_smtp = json.loads(old.get("smtp_config") or "{}")
        except (ValueError, TypeError):
            old_smtp = {}
        new_smtp = json.loads(payload.get("smtp_config") or "{}")
        if not new_smtp.get("password"):
            new_smtp["password"] = str(old_smtp.get("password") or "")
        payload["smtp_config"] = json.dumps(new_smtp, ensure_ascii=False)
    DB.update_channel(cid, payload)
    DB.add_audit(_actor(request), "notify.channel.update",
                 str(body.get("name") or cid), _client_ip(request))
    return {"updated": True}


@app.delete("/api/notify/channels/{cid}")
async def notify_channel_delete(cid: int, request: Request):
    if not DB.delete_channel(cid):
        raise HTTPException(404, "渠道不存在")
    DB.add_audit(_actor(request), "notify.channel.delete", str(cid), _client_ip(request))
    return {"deleted": True}


@app.post("/api/notify/channels/{cid}/test")
async def notify_channel_test(cid: int, request: Request):
    channel = DB.get_channel(cid)
    if not channel:
        raise HTTPException(404, "渠道不存在")
    title = "【AssetLens】推送测试"
    text = ("这是一条来自 AssetLens 的测试消息。\n\n"
            "如果你看到了它，说明渠道配置正确，可以把规则打开。")
    ok, message = await notify_mod.send(
        channel, title, text, f"### {title}\n\n{text}",
        dict(_notify_cfg().get("smtp") or {}))
    DB.set_channel_test(cid, "ok" if ok else "error", message)
    DB.add_audit(_actor(request), "notify.channel.test",
                 str(channel.get("name") or cid), _client_ip(request),
                 "ok" if ok else "fail")
    return {"ok": ok, "message": message}


@app.get("/api/notify/rules")
async def notify_rules():
    return {"rows": DB.list_rules()}


@app.post("/api/notify/rules")
async def notify_rule_create(request: Request):
    body = await request.json()
    if not isinstance(body, dict):
        raise HTTPException(400, "请求格式不正确")
    rid = DB.create_rule(_rule_payload(body))
    DB.add_audit(_actor(request), "notify.rule.add",
                 str(body.get("name") or rid), _client_ip(request))
    return {"created": True, "id": rid}


@app.put("/api/notify/rules/{rid}")
async def notify_rule_update(rid: int, request: Request):
    if not DB.get_rule(rid):
        raise HTTPException(404, "规则不存在")
    body = await request.json()
    if not isinstance(body, dict):
        raise HTTPException(400, "请求格式不正确")
    DB.update_rule(rid, _rule_payload(body))
    DB.add_audit(_actor(request), "notify.rule.update",
                 str(body.get("name") or rid), _client_ip(request))
    return {"updated": True}


@app.delete("/api/notify/rules/{rid}")
async def notify_rule_delete(rid: int, request: Request):
    if not DB.delete_rule(rid):
        raise HTTPException(404, "规则不存在")
    DB.add_audit(_actor(request), "notify.rule.delete", str(rid), _client_ip(request))
    return {"deleted": True}


@app.post("/api/notify/rules/{rid}/toggle")
async def notify_rule_toggle(rid: int, request: Request):
    rule = DB.get_rule(rid)
    if not rule:
        raise HTTPException(404, "规则不存在")
    body = await request.json()
    enabled = _nbool(body.get("enabled"), not rule.get("enabled"))
    DB.update_rule(rid, {"enabled": 1 if enabled else 0})
    return {"updated": True, "enabled": enabled}


@app.post("/api/notify/rules/{rid}/test")
async def notify_rule_test(rid: int, request: Request):
    """用示例数据走一遍筛选 + 发送，便于验证规则写法。"""
    rule = DB.get_rule(rid)
    if not rule:
        raise HTTPException(404, "规则不存在")
    if rule.get("kind") == "asset":
        sample_hosts = [{"ip": "192.168.1.10", "hostname": "example-host", "os": "Linux"}]
        sample_services = [{"ip": "192.168.1.10", "port": 443, "protocol": "tcp",
                            "service": "https", "product": "nginx", "version": "1.24.0",
                            "title": "示例关键服务"}]
        title, text, markdown = _asset_message(
            rule, sample_hosts, sample_services,
            {"schedule_name": "规则测试", "hosts_found": 1, "services_found": 1})
    else:
        sample = [{"cve_id": "CVE-2024-0001", "severity": "high", "cvss": 8.8,
                   "kev": 0, "ip": "192.168.1.10", "port": 443,
                   "product": "nginx", "version": "1.24.0"}]
        title, text, markdown = _vuln_message(rule, sample)
    ok = await _dispatch(rule, "", title, text, markdown)
    DB.add_audit(_actor(request), "notify.rule.test",
                 str(rule.get("name") or rid), _client_ip(request),
                 "ok" if ok else "fail")
    return {"ok": ok}


@app.get("/api/notify/history")
async def notify_history(limit: int = Query(50, ge=1, le=200)):
    return {"rows": DB.list_history(limit)}
