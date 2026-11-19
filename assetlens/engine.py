"""异步扫描引擎：端口探测 -> Banner/HTTP 抓取 -> 指纹匹配 -> 入库。

设计原则：
  - 只做只读探测（TCP connect、普通 GET、协议 Banner），不做爆破/漏洞利用
  - 全流程可取消、可回调进度
  - 单个目标的异常不会影响整批任务
"""
from __future__ import annotations

import asyncio
import hashlib
import re
import ssl
from pathlib import Path
from typing import Any, Callable

from .db import Database
from .fingerprint import FingerprintLibrary
from .probes import (BINARY_PROBES, NON_HTTP_PORTS, clean_banner,
                     printable_ratio, run_binary_probe)
from .x509 import parse_certificate

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"

TLS_PORTS = {443, 465, 587, 636, 989, 990, 993, 995, 1443, 3269,
             4433, 4443, 5443, 6443, 8443, 9443, 10000}

# 这些端口直接发 HTTP 请求，其余端口先读 Banner
HTTP_PORTS = {80, 443, 808, 591, 8080, 8081, 8082, 8088, 8090, 8098,
              8000, 8001, 8002, 8008, 8010, 8018, 8181, 8280, 8282,
              8443, 8880, 8888, 8889, 9000, 9001, 9060, 9080, 9090,
              9092, 9200, 9300, 10000, 15672, 16686, 3000, 5000, 5601}

# 主动探测包：端口 -> 要发送的字节（None 表示只读 Banner）
PROTO_PROBES: dict[int, bytes | None] = {
    21: None, 22: None, 23: None, 25: None, 110: None, 143: None,
    3306: None, 1433: None, 1521: None, 6379: None, 27017: None,
    11211: b"version\r\n", 2049: None, 2181: b"stat\r\n",
    5672: None, 5900: None, 5901: None, 8888: None,
}

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")
ICON_RE = re.compile(rb'<link[^>]+rel=["\']?icon["\']?[^>]+href=["\']([^"\']+)', re.I)

ProgressCB = Callable[[dict], None]


def _http_request(host: str, port: int) -> bytes:
    return (
        f"GET / HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"User-Agent: {UA}\r\n"
        f"Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\n"
        f"Accept-Language: zh-CN,zh;q=0.9,en;q=0.8\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("utf-8")


def _parse_http(raw: bytes) -> dict | None:
    # 二进制协议响应（MySQL 握手包、SMB 协商包、Telnet IAC…）绝不能当 HTML 解析，
    # 否则会把乱码塞进 <title> 或直接生成一堆 U+FFFD
    if not raw or printable_ratio(raw[:512]) < 0.80:
        return None
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep and not raw.lstrip().startswith((b"HTTP/", b"<")):
        return None
    text_head = head.decode("utf-8", "replace")
    lines = text_head.split("\r\n")
    status = lines[0].strip() if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    if not status.startswith("HTTP/"):
        # 有些设备直接返回 HTML，没有状态行
        body = raw
        status = "HTTP/0.9 200 OK"
    body_text = body.decode("utf-8", "replace")
    title = ""
    m = TITLE_RE.search(body_text)
    if m:
        title = TAG_RE.sub("", m.group(1)).strip()[:200]
    return {
        "status": status,
        "headers": headers,
        "body": body_text,
        "title": title,
        "raw": raw[:512],
    }


async def _read(reader: asyncio.StreamReader, timeout: float, limit: int = 131072) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(limit), timeout)
    except (asyncio.TimeoutError, ConnectionError, OSError):
        return b""


async def _read_all(reader: asyncio.StreamReader, timeout: float, limit: int) -> bytes:
    """读到 EOF 或读满 limit 为止。

    `reader.read(n)` 只保证「最多 n 字节」，数据分片到达时第一次就返回半截 —— 之前
    直接拿它当完整响应，存下来的 ICO 是截断的，浏览器解不出来就成了「有图标字段却
    空白」的格子。
    """
    buf = bytearray()
    while len(buf) < limit:
        chunk = await _read(reader, timeout, min(65536, limit - len(buf)))
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


async def _fetch_favicon(host: str, port: int, tls: bool, html: str,
                         timeout: float) -> tuple[str, bytes] | None:
    """返回 (favicon 的 mmh3 hash, 原始字节)，失败返回 None。"""
    path = "/favicon.ico"
    m = ICON_RE.search(html.encode("utf-8", "replace"))
    if m:
        try:
            candidate = m.group(1).decode("utf-8", "replace")
            if candidate.startswith("http://") or candidate.startswith("https://"):
                return None
            path = candidate if candidate.startswith("/") else "/" + candidate
        except Exception:
            pass

    ctx = None
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx,
                                    server_hostname=host if tls else None),
            timeout,
        )
    except Exception:
        return None
    try:
        req = (
            f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
            f"User-Agent: {UA}\r\nConnection: close\r\n\r\n"
        ).encode("utf-8")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout)
        raw = await _read_all(reader, timeout, 65536)
        head, sep, body = raw.partition(b"\r\n\r\n")
        if not sep:
            return None
        from .fingerprint import FingerprintLibrary as _FL
        if not body:
            return None
        return _FL.favicon_hash(body[:32768]), body[:65536]
    except Exception:
        return None
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 0.5)
        except Exception:
            pass


ICON_MAX_BYTES = 65536


def _icon_ext(data: bytes) -> str:
    """只认位图格式；SVG 可以内嵌脚本，直接不存。"""
    head = data[:16]
    if head[:4] == b"\x00\x00\x01\x00":
        return "ico"
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if head[:2] == b"\xff\xd8":
        return "jpg"
    return ""


def _icon_complete(data: bytes) -> bool:
    """字节完整吗？截断的图标浏览器解不出来，存下来只会让格子里一片空白。

    ICO 要看目录里每张图是否都落在文件内；PNG 要看结尾有没有 IEND 块。
    """
    if data[:4] == b"\x00\x00\x01\x00":
        if len(data) < 6:
            return False
        count = int.from_bytes(data[4:6], "little")
        if count == 0 or len(data) < 6 + count * 16:
            return False
        for i in range(count):
            off = 6 + i * 16
            size = int.from_bytes(data[off + 8:off + 12], "little")
            start = int.from_bytes(data[off + 12:off + 16], "little")
            if size <= 0 or start + size > len(data):
                return False
        return True
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return b"IEND" in data[-16:]
    return True      # GIF / JPEG 不做结构校验，只靠文件头


def _save_icon(directory: str, data: bytes) -> str:
    """按内容哈希存一份图标，同名即同一张图，重复扫描不会堆垃圾。"""
    if not directory or not data or len(data) > ICON_MAX_BYTES:
        return ""
    ext = _icon_ext(data)
    if not ext or not _icon_complete(data):
        return ""
    name = f"{hashlib.sha256(data).hexdigest()[:20]}.{ext}"
    path = Path(directory) / name
    try:
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".part")
            tmp.write_bytes(data)
            tmp.replace(path)
        return name
    except OSError:
        return ""


async def _probe_one(host: str, port: int, timeout: float,
                     sem: asyncio.Semaphore) -> bool:
    async with sem:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout
            )
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 0.3)
            except Exception:
                pass
            return True
        except Exception:
            return False


async def _inspect_one(host: str, port: int, cfg: dict, fp: FingerprintLibrary,
                       sem: asyncio.Semaphore) -> dict | None:
    """对已开放端口抓Banner/HTTP并做指纹匹配。"""
    async with sem:
        tls = port in TLS_PORTS
        http_port = port in HTTP_PORTS and port not in NON_HTTP_PORTS
        ctx = None
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ctx,
                                        server_hostname=host if tls else None),
                cfg["connect_timeout"],
            )
        except Exception:
            return None

        banner_raw = b""
        resp: dict | None = None
        cn = issuer = ""
        tls_detail: dict = {}
        probe_hit: dict | None = None
        probe_name = ""
        try:
            probe_name = BINARY_PROBES.get(port, "") if cfg["banner_grab"] else ""
            if probe_name:
                probe_hit = await run_binary_probe(
                    probe_name, host, port, reader, writer,
                    min(float(cfg["banner_timeout"]), 1.5),
                )

            # 结构化探针已拿到结果：不再向协议端口发 HTTP GET（既不準也会污染目标日志）
            if probe_hit:
                pass
            elif http_port:
                writer.write(_http_request(host, port))
                await asyncio.wait_for(writer.drain(), cfg["connect_timeout"])
                raw = await _read(reader, cfg["http_timeout"])
                resp = _parse_http(raw)
                banner_raw = (resp or {}).get("raw", b"")
            elif cfg["banner_grab"]:
                probe = PROTO_PROBES.get(port, "__SKIP__")
                if probe != "__SKIP__" and probe:
                    try:
                        writer.write(probe)
                        await asyncio.wait_for(writer.drain(), 0.5)
                    except Exception:
                        pass
                # 先短超时等主动 Banner（SSH/FTP/MySQL/SMTP 会主动推送）
                passive_timeout = min(float(cfg["banner_timeout"]), 0.5)
                banner_raw = await _read(reader, passive_timeout, 8192)
                if banner_raw.lstrip().startswith((b"HTTP/", b"<!DOCTYPE", b"<html")):
                    payload = banner_raw + await _read(reader, cfg["http_timeout"])
                    resp = _parse_http(payload)
                elif banner_raw:
                    # 有非 HTTP Banner，再补读一小段交给服务指纹匹配
                    banner_raw += await _read(reader, 0.3, 8192)
                else:
                    # 服务端不主动推送：内网大量系统跑在非标端口上的 Web，
                    # 主动发一个只读 GET 试探，避免整类资产漏识别
                    try:
                        writer.write(_http_request(host, port))
                        await asyncio.wait_for(writer.drain(), 0.5)
                        raw = await _read(reader, cfg["http_timeout"])
                        r = _parse_http(raw)
                        if r and r.get("status", "").startswith("HTTP/"):
                            resp = r
                            banner_raw = r.get("raw", b"")
                    except Exception:
                        pass

            if tls:
                try:
                    ssl_obj = writer.get_extra_info("ssl_object")
                    der = ssl_obj.getpeercert(binary_form=True) if ssl_obj else b""
                    parsed = parse_certificate(der) if der else None
                    if parsed:
                        tls_detail = parsed
                        subj = parsed.get("subject") or {}
                        iss = parsed.get("issuer") or {}
                        cn = subj.get("cn", "") or cn
                        issuer = iss.get("cn") or iss.get("o") or issuer
                    if ssl_obj:
                        tls_detail["version"] = ssl_obj.version() or ""
                        cipher = ssl_obj.cipher()
                        if cipher:
                            tls_detail["cipher"] = cipher[0]
                            tls_detail["bits"] = int(cipher[2] or 0)
                except Exception:
                    pass
        finally:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 0.3)
            except Exception:
                pass

        banner = ""
        if probe_hit:
            banner = probe_hit.get("banner", "")
        elif banner_raw:
            banner = clean_banner(banner_raw)
        if resp:
            server = resp["headers"].get("server", "")
            if server and server not in banner:
                banner = f"{banner} | Server: {server}".strip(" |")
        banner = banner.replace("\ufffd", "").strip()[:1000]

        svc_match = fp.match_service(banner, port) if banner else None
        http_matches = fp.match_http(resp) if (resp and cfg["http_fingerprint"]) else []

        if http_matches:
            best = http_matches[0]
            product = best["product"]
            version = best["version"]
            category = best["category"]
            matches = http_matches[:5]
        elif probe_hit and probe_hit.get("product"):
            product = probe_hit["product"]
            version = probe_hit.get("version", "")
            category = "protocol"
            matches = [{
                "id": f"probe-{probe_name}", "name": product,
                "category": "Protocol", "version": version, "severity": "info",
            }]
        elif svc_match:
            product = svc_match["product"]
            version = svc_match["version"]
            category = svc_match["category"]
            matches = [svc_match]
        else:
            product = version = category = ""
            matches = []

        port_info = fp.port_info(port)
        service = port_info.get("service", "")
        # 实证识别优先于端口推测：非标端口上跑什么，应以抓到的响应为准，
        # 否则会出现「18080 识别成 Jenkins，service 列却写 spark-history」这类割裂。
        if http_matches or (probe_hit and probe_hit.get("product")):
            if probe_hit and probe_hit.get("service"):
                service = probe_hit["service"]
            elif resp:
                service = "https" if tls else "http"
        elif not service and probe_hit:
            service = probe_hit.get("service", "")
        elif not service and resp:
            service = "https" if tls else "http"
        if not service and product:
            service = product.lower().split()[0]

        title = (resp or {}).get("title", "")
        # 按字符判断，中文标题必须保留（不能拿 UTF-8 字节做可打印性判断）
        if "\ufffd" in title or any(ord(ch) < 32 for ch in title):
            title = ""

        favhash = ""
        icon_name = ""
        if resp and cfg["http_fingerprint"]:
            try:
                fetched = await _fetch_favicon(
                    host, port, tls, resp.get("body", ""), cfg["banner_timeout"]
                )
                if fetched:
                    favhash, icon_bytes = fetched
                    icon_name = _save_icon(str(cfg.get("icons_dir") or ""), icon_bytes)
                if favhash:
                    fav_matches = fp.match_http({"favicon_hash": favhash})
                    if fav_matches:
                        for fm in fav_matches:
                            if fm["id"] not in {x["id"] for x in matches}:
                                matches.append(fm)
                        if not product:
                            product = fav_matches[0]["product"]
                            category = fav_matches[0]["category"]
            except Exception:
                pass

        return {
            "port": port,
            "protocol": "tcp",
            "state": "open",
            "service": service,
            "product": product,
            "version": version,
            "title": title,
            "banner": banner,
            "tls_cn": cn,
            "tls_issuer": issuer,
            "tls_detail": tls_detail,
            "icon": icon_name,
            "fingerprints": [
                {"id": m["id"], "name": m["name"], "category": m.get("category", ""),
                 "version": m.get("version", ""), "severity": m.get("severity", "info")}
                for m in matches
            ],
            "evidence": {
                "service_match": (svc_match or {}).get("evidence", ""),
                "http_match": http_matches[0]["evidence"] if http_matches else "",
                "http_status": (resp or {}).get("status", ""),
                "server_header": (resp or {}).get("headers", {}).get("server", ""),
                "favicon_hash": favhash,
                "tls_cn": cn,
                "tls_version": tls_detail.get("version", ""),
                "tls_cipher": tls_detail.get("cipher", ""),
                "protocol_probe": (probe_hit or {}).get("evidence", ""),
                "protocol_note": (probe_hit or {}).get("extra", ""),
            },
            "_category": category,
        }


async def run_scan(db: Database, fp: FingerprintLibrary,
                   hosts: list[str], ports: list[int], cfg: dict,
                   progress: ProgressCB | None = None,
                   stop_event: asyncio.Event | None = None,
                   port_label: str | None = None,
                   trigger_type: str = "manual",
                   schedule_id: int | None = None,
                   schedule_name: str = "") -> dict:
    """执行一次完整扫描，返回汇总。"""
    cfg = dict(cfg)
    cfg["icons_dir"] = str(db.icons_dir)
    sem = asyncio.Semaphore(max(1, int(cfg.get("concurrency", 250))))
    scan_id = db.new_scan(", ".join(hosts[:30]) + ("..." if len(hosts) > 30 else ""),
                          port_label or f"{len(ports)} ports",
                          trigger_type=trigger_type, schedule_id=schedule_id,
                          schedule_name=schedule_name)

    def emit(stage: str, done: int, total: int, message: str = "") -> None:
        if progress:
            # 统一总进度：端口探测占 0-70%，服务识别占 70-100%，避免两个阶段各自 0→100% 来回跳
            if stage == "done":
                pct = 100
            elif stage == "ports":
                pct = round(done / total * 70) if total else 0
            elif stage == "inspect":
                pct = (70 + round(done / total * 30)) if total else 70
            else:
                pct = round(done / total * 100) if total else 0
            pct = max(0, min(100, pct))
            try:
                progress({"stage": stage, "done": done, "total": total,
                          "pct": pct, "message": message, "scan_id": scan_id})
            except Exception:
                pass

    emit("ports", 0, len(hosts) * len(ports), "端口探测中")
    open_targets: list[tuple[str, int]] = []
    total = len(hosts) * len(ports)
    done = 0
    batch: list[asyncio.Task] = []

    # 分批调度，避免一次性创建十万个 task
    chunk_size = max(500, int(cfg.get("concurrency", 250)) * 4)
    for i in range(0, total, chunk_size):
        if stop_event and stop_event.is_set():
            break
        chunk = []
        for idx in range(i, min(i + chunk_size, total)):
            host = hosts[idx // len(ports)] if ports else hosts[0]
            port = ports[idx % len(ports)]
            chunk.append(_probe_one(host, port, cfg["connect_timeout"], sem))
        results = await asyncio.gather(*chunk, return_exceptions=True)
        for (host, port), ok in zip(
            [(hosts[j // len(ports)], ports[j % len(ports)])
             for j in range(i, min(i + chunk_size, total))],
            results,
        ):
            if ok is True:
                open_targets.append((host, port))
        done = min(i + chunk_size, total)
        emit("ports", done, total, f"端口探测 {done}/{total}，已发现 {len(open_targets)} 个开放端口")

    emit("inspect", 0, len(open_targets), "服务识别与指纹提取中")
    hosts_seen: set[str] = set()
    services_written = 0
    batch = []
    for i in range(0, len(open_targets), chunk_size):
        if stop_event and stop_event.is_set():
            break
        chunk = []
        for host, port in open_targets[i:i + chunk_size]:
            chunk.append(_inspect_one(host, port, cfg, fp, sem))
        results = await asyncio.gather(*chunk, return_exceptions=True)
        for (host, port), info in zip(open_targets[i:i + chunk_size], results):
            if not isinstance(info, dict):
                continue
            try:
                hid = db.upsert_host(host, scan_id=scan_id)
                hosts_seen.add(host)
                db.upsert_service(hid, host, port, scan_id=scan_id,
                                  protocol=info["protocol"], state=info["state"],
                                  service=info["service"], product=info["product"],
                                  version=info["version"], title=info["title"],
                                  banner=info["banner"], tls_cn=info["tls_cn"],
                                  tls_issuer=info["tls_issuer"],
                                  tls_detail=info["tls_detail"], icon=info["icon"],
                                  fingerprints=info["fingerprints"],
                                  evidence=info["evidence"])
                services_written += 1
            except Exception:
                pass
        emit("inspect", min(i + chunk_size, len(open_targets)), len(open_targets),
             f"指纹提取 {min(i + chunk_size, len(open_targets))}/{len(open_targets)}")

    status = "cancelled" if (stop_event and stop_event.is_set()) else "done"
    db.finish_scan(scan_id, len(hosts_seen), services_written, status=status)

    # 轮次快照 + 离线判定：只有完整跑完的扫描才留快照，
    # 中途取消的扫描范围不全，拿来跟同计划上一轮对比会把没扫的全判成「消失」
    changes: dict = {}
    if status == "done":
        try:
            db.set_scan_scope(scan_id, hosts, ports)
            db.snapshot_scan(scan_id)
            changes = db.mark_offline(
                scan_id, set(hosts), set(ports),
                after=int(cfg.get("offline_after", 2) or 2),
            )
        except Exception:
            changes = {}

    summary = {
        "scan_id": scan_id,
        "hosts_scanned": len(hosts),
        "ports_scanned": len(ports),
        "hosts_found": len(hosts_seen),
        "services_found": services_written,
        "status": status,
        "changes": changes,
        "trigger_type": trigger_type,
        "schedule_name": schedule_name,
    }
    emit("done", 1, 1, f"扫描完成：{len(hosts_seen)} 台主机，{services_written} 个服务")
    return summary
