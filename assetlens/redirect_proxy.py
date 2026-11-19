"""同端口 HTTP -> HTTPS 跳转代理 + TLS 终结（注入真实来源 IP）。

背景：
    早期版本这里对 TLS 做纯 TCP 透传到内部 uvicorn，导致应用看到的对端地址
    永远是代理的 127.0.0.1，审计日志里的「操作来源 IP」失真。

现在的做法（对外仍是同一个端口，例如 8766）：

    浏览器 ── 明文 HTTP ──> 本代理 ── 301 ──> 浏览器改走 https

    浏览器 ── TLS ──> 本代理(终结 TLS，知道真实 IP)
                        ── 明文 HTTP + X-Forwarded-For / X-Forwarded-Proto ──>
                       内部 uvicorn(127.0.0.1:8767, 明文)

    应用层 webapp._client_ip() 优先读 X-Forwarded-For，注入后即可拿到真实客户端 IP；
    X-Forwarded-Proto=https 让会话 Cookie 继续带 Secure 属性。

协议分流靠首字节：0x16 = TLS ClientHello -> TLS 终结；其它 = 明文 HTTP -> 301。
TLS 解密/加密用标准库 ssl.MemoryBIO，无新增依赖。

连接模型：每个 TLS 连接只处理一个 HTTP 请求然后关闭（Connection: close）。
这是内网小工具，无长连接/流式需求；换取的是实现简单、行为可预测。
"""
from __future__ import annotations

import asyncio
import logging
import ssl

log = logging.getLogger("assetlens.redirect")

TLS_HANDSHAKE = 0x16
_BUF = 64 * 1024
_READ_TIMEOUT = 30.0


def _parse_http_request(head: bytes) -> tuple[str, str, str]:
    """明文 HTTP 首行解析：取 (method, host, target)，用于 301 跳转。"""
    try:
        text = head.decode("latin-1")
    except Exception:
        text = ""
    lines = text.split("\r\n")
    method = host = ""
    target = "/"
    if lines:
        parts = lines[0].split(" ")
        method = parts[0].upper() if parts else ""
        if len(parts) >= 2:
            target = parts[1]
    for line in lines[1:]:
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()
            break
    return method, host, target


def _redirect_response(host: str, port: int, target: str) -> bytes:
    authority = host or (f"127.0.0.1:{port}" if port != 443 else "127.0.0.1")
    authority = "".join(ch for ch in authority if 33 <= ord(ch) <= 126)
    if not target.startswith("/"):
        target = "/"
    target = "".join(ch for ch in target if 33 <= ord(ch) <= 126)
    body = (b"<!DOCTYPE html><html><head><meta charset='utf-8'><title>Redirect</title></head>"
            b"<body>Redirecting to HTTPS...</body></html>")
    return (
        "HTTP/1.1 301 Moved Permanently\r\n"
        f"Location: https://{authority}{target}\r\n"
        "Cache-Control: no-store\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("latin-1") + body


def _inject_forward_headers(request: bytes, real_ip: str) -> bytes:
    """在 HTTP 请求头末尾插入 XFF/XFP，body 及分块编码原样保留。

    只做两件事：
      1) 把 Connection 头统一改成 close（单请求模型）；
      2) 去掉客户端可能自带的伪造 XFF/XFP，插入代理信任的真实值。
    """
    head, sep, body = request.partition(b"\r\n\r\n")
    if not sep:
        return request
    lines = head.split(b"\r\n")
    out: list[bytes] = []
    for line in lines:
        low = line.lower()
        if low.startswith(b"connection:"):
            continue
        if low.startswith(b"x-forwarded-for:") or low.startswith(b"x-forwarded-proto:"):
            continue
        out.append(line)
    out.append(b"Connection: close")
    out.append(b"X-Forwarded-For: " + real_ip.encode("latin-1", "replace"))
    out.append(b"X-Forwarded-Proto: https")
    return b"\r\n".join(out) + b"\r\n\r\n" + body


async def _drain_bio(outgoing: ssl.MemoryBIO, writer: asyncio.StreamWriter) -> None:
    while True:
        data = outgoing.read()
        if not data:
            break
        writer.write(data)
        await writer.drain()


async def _tls_handshake(ssl_obj: ssl.SSLObject, incoming: ssl.MemoryBIO,
                         outgoing: ssl.MemoryBIO, reader: asyncio.StreamReader,
                         writer: asyncio.StreamWriter, first: bytes, buffered: bytes) -> bool:
    incoming.write(first)
    if buffered:
        incoming.write(buffered)
    while True:
        try:
            ssl_obj.do_handshake()
            await _drain_bio(outgoing, writer)
            return True
        except ssl.SSLWantReadError:
            await _drain_bio(outgoing, writer)
            try:
                chunk = await asyncio.wait_for(reader.read(_BUF), _READ_TIMEOUT)
            except (asyncio.TimeoutError, ConnectionError, OSError):
                return False
            if not chunk:
                return False
            incoming.write(chunk)


async def _ssl_read(ssl_obj: ssl.SSLObject, incoming: ssl.MemoryBIO,
                    outgoing: ssl.MemoryBIO, reader: asyncio.StreamReader,
                    writer: asyncio.StreamWriter, n: int = _BUF) -> bytes:
    while True:
        try:
            return ssl_obj.read(n)
        except ssl.SSLWantReadError:
            await _drain_bio(outgoing, writer)
            chunk = await asyncio.wait_for(reader.read(_BUF), _READ_TIMEOUT)
            if not chunk:
                return b""
            incoming.write(chunk)


async def _ssl_write(ssl_obj: ssl.SSLObject, outgoing: ssl.MemoryBIO,
                     writer: asyncio.StreamWriter, data: bytes) -> None:
    if not data:
        return
    view = memoryview(data)
    while view:
        try:
            n = ssl_obj.write(view)
            if n <= 0:
                break
            view = view[n:]
        except ssl.SSLWantReadError:
            pass
        await _drain_bio(outgoing, writer)


def _body_bytes(head: bytes) -> tuple[bytes, int | None]:
    """从已读的明文里拆出 (请求整体已读部分, 还差多少 body 字节)。

    返回 remaining=None 表示 chunked/无长度（读到客户端 EOF 为止）。
    """
    header, sep, body = head.partition(b"\r\n\r\n")
    if not sep:
        return head, 0
    length = None
    chunked = False
    for line in header.split(b"\r\n")[1:]:
        low = line.lower()
        if low.startswith(b"content-length:"):
            try:
                length = int(line.split(b":", 1)[1].strip())
            except ValueError:
                length = None
        elif low.startswith(b"transfer-encoding:") and b"chunked" in low:
            chunked = True
    if chunked:
        return head, None
    if length is None:
        return head, 0
    return head, max(0, length - len(body))


def _content_length(head: bytes) -> int | None:
    header = head.partition(b"\r\n\r\n")[0]
    for line in header.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            try:
                return int(line.split(b":", 1)[1].strip())
            except ValueError:
                return None
    return 0


async def _handle_tls(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                      ssl_ctx: ssl.SSLContext, relay_host: str, relay_port: int,
                      real_ip: str, first: bytes, buffered: bytes) -> None:
    incoming_bio = ssl.MemoryBIO()
    outgoing_bio = ssl.MemoryBIO()
    ssl_obj = ssl_ctx.wrap_bio(incoming_bio, outgoing_bio, server_side=True)
    if not await _tls_handshake(ssl_obj, incoming_bio, outgoing_bio,
                                reader, writer, first, buffered):
        writer.close()
        return

    try:
        # 读第一个完整 HTTP 请求（请求头 + 按 Content-Length 的 body）
        request = b""
        while b"\r\n\r\n" not in request:
            data = await _ssl_read(ssl_obj, incoming_bio, outgoing_bio, reader, writer)
            if not data:
                break
            request += data
        if not request:
            return

        _head, remaining = _body_bytes(request)
        if remaining is None:
            # chunked：读到 TLS 层关闭为止（内网工具里基本不会出现，兜底处理）
            while True:
                data = await _ssl_read(ssl_obj, incoming_bio, outgoing_bio, reader, writer)
                if not data:
                    break
                request += data
                if request.endswith(b"0\r\n\r\n"):
                    break
        elif remaining > 0:
            while remaining > 0:
                data = await _ssl_read(ssl_obj, incoming_bio, outgoing_bio, reader, writer)
                if not data:
                    break
                request += data
                remaining -= len(data)

        forwarded = _inject_forward_headers(request, real_ip)

        up_reader, up_writer = await asyncio.open_connection(relay_host, relay_port)
        try:
            up_writer.write(forwarded)
            await up_writer.drain()
            # 后端响应原样读回并加密（单请求，读到 EOF）
            while True:
                data = await up_reader.read(_BUF)
                if not data:
                    break
                await _ssl_write(ssl_obj, outgoing_bio, writer, data)
            await _drain_bio(outgoing_bio, writer)
        finally:
            up_writer.close()
    except (ConnectionError, OSError, asyncio.IncompleteReadError, asyncio.TimeoutError) as exc:
        log.debug("TLS 代理连接处理结束: %s", exc)
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                        relay_host: str, relay_port: int, public_port: int,
                        ssl_ctx: ssl.SSLContext | None) -> None:
    """首字节分流：TLS 终结处理，明文 HTTP 回 301。"""
    peer = writer.get_extra_info("peername") or ("", 0)
    real_ip = peer[0] or ""
    try:
        first = await asyncio.wait_for(reader.readexactly(1), _READ_TIMEOUT)
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, OSError):
        writer.close()
        return

    if first[0] == TLS_HANDSHAKE and ssl_ctx is not None:
        buffered = bytes(reader._buffer) if getattr(reader, "_buffer", None) else b""
        if hasattr(reader, "_buffer"):
            reader._buffer.clear()
        await _handle_tls(reader, writer, ssl_ctx, relay_host, relay_port,
                          real_ip, first, buffered)
    else:
        head = bytearray(first)
        try:
            while b"\r\n\r\n" not in head and len(head) < 64 * 1024:
                chunk = await asyncio.wait_for(reader.read(_BUF), _READ_TIMEOUT)
                if not chunk:
                    break
                head.extend(chunk)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        _method, host, target = _parse_http_request(bytes(head))
        try:
            writer.write(_redirect_response(host, public_port, target))
            await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()


async def serve(public_host: str, public_port: int, relay_host: str, relay_port: int,
                ssl_ctx: ssl.SSLContext | None = None) -> None:
    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, relay_host, relay_port, public_port, ssl_ctx),
        public_host, public_port,
    )
    addrs = ", ".join(str(s.getsockname()) for s in server.sockets or [])
    log.info("HTTP->HTTPS 跳转代理已启动: %s -> %s:%s (TLS 终结 + 注入 XFF)",
             addrs, relay_host, relay_port)
    async with server:
        await server.serve_forever()
