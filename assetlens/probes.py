"""只读二进制协议探针。

内网里最值钱的资产（MySQL / SMB / RDP / Redis / PostgreSQL ...）几乎都不主动推送
可读 Banner，靠正则匹配 base 里那串乱码是识别不出来的。这里按各自的协议规范，
只发送「协商 / 版本查询」这类无副作用的最小报文，然后解析响应：

  - 不认证、不登录、不执行任何命令（Redis 的 INFO 是只读状态查询）
  - 不利用、不写目标，与项目既有的「只读探测」原则一致
  - 解析结果统一转成人类可读文本，绝不把二进制直接塞进资产库

所有函数都是 best-effort：失败返回 None，由引擎回落到通用端口映射。
"""
from __future__ import annotations

import asyncio
import re
import struct
from typing import Any

# 端口 -> 探针名。命中即优先走结构化探测，失败才回落通用 Banner/HTTP 流程
BINARY_PROBES: dict[int, str] = {
    3306: "mysql", 3307: "mysql",
    445: "smb",
    3389: "rdp",
    6379: "redis", 6380: "redis",
    5432: "postgresql",
    27017: "mongodb",
    1433: "mssql",
    1521: "oracle",
    23: "telnet",
    5900: "vnc", 5901: "vnc", 5902: "vnc",
}

# 这些端口的响应天然是二进制，不应尝试按 HTML 解析
NON_HTTP_PORTS: set[int] = set(BINARY_PROBES) | {
    21, 22, 25, 110, 143, 445, 139, 3389, 1521, 2049, 111,
    2181, 5672, 9092, 11211, 27017, 27018, 3306, 3307, 6379,
    1433, 5432, 873, 1099, 502, 1883,
}

SMB_DIALECTS = {
    0x0202: "2.0.2",
    0x0210: "2.1",
    0x0300: "3.0",
    0x0302: "3.0.2",
    0x0311: "3.1.1",
    0x02FF: "2.x（服务端要求升级）",
    0x0310: "3.1.0",
}

RDP_PROTOCOLS = {
    0: "标准 RDP（无加密协商）",
    1: "TLS",
    2: "CredSSP / NLA",
    4: "RDSTLS",
    8: "HYBRID_EX",
}


def printable_ratio(raw: bytes) -> float:
    """判断一段响应是否像「文本」而不是二进制协议包。

    不能简单按字节统计 0x20-0x7e：中文页面的 UTF-8 字节全都 > 0x7e，
    会被误判成二进制，导致整个 HTTP 响应（含中文 title）被丢弃。
    这里先看 NUL 数量（协议二进制包的强特征），再尝试合法 UTF-8 解码，
    最后才回落到 ASCII 比例。
    """
    if not raw:
        return 1.0
    sample = raw[:1024]
    if sample.count(0x00) >= 3:
        return 0.0
    text = None
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError as exc:
        # 采样恰好截断在末尾多字节字符中间，不算二进制
        if exc.end >= len(sample) - 3:
            try:
                text = sample[:exc.start].decode("utf-8")
            except UnicodeDecodeError:
                text = None
        if text is None:
            ok = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126)
            return ok / len(sample)
    if not text:
        return 0.0
    ctrl = sum(1 for ch in text if ord(ch) < 32 and ch not in "\t\n\r")
    return max(0.0, 1.0 - ctrl / len(text))


def clean_banner(raw: bytes, max_len: int = 600) -> str:
    """把任意响应转成不含替换字符（U+FFFD）的可读文本。

    文本型 Banner 直接解码；二进制型只保留可打印 ASCII 片段 + 短 HEX 摘要，
    保证资产清单、CSV 导出和详情抽屉里永远不会出现「锟斤拷 / □□」乱码。
    """
    if not raw:
        return ""
    if printable_ratio(raw) >= 0.85:
        text = raw.decode("utf-8", "replace")
        text = text.replace("\ufffd", "").replace("\ufffe", "")
        text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", text)
        text = re.sub(r"[ \t]{2,}", " ", text)
        return " ".join(text.split())[:max_len]

    # 二进制：抽取长度 >= 3 的可打印 ASCII 片段
    parts = [m.group().decode("ascii", "ignore")
             for m in re.finditer(rb"[\x20-\x7e]{3,}", raw[:512])]
    snippet = " ".join(parts)[:220].strip()
    hex_head = " ".join(f"{b:02x}" for b in raw[:16])
    out = f"二进制协议响应（{len(raw)} 字节，HEX: {hex_head}…）"
    if snippet:
        out += f" | 可读片段: {snippet}"
    return out[:max_len]


async def _recv(reader: asyncio.StreamReader, timeout: float,
                idle: float = 0.18, limit: int = 65536) -> bytes:
    """读一批数据：等首包用 timeout，之后用较短 idle 补读分片。"""
    loop = asyncio.get_running_loop()
    buf = bytearray()
    deadline = loop.time() + max(0.1, timeout)
    while len(buf) < limit:
        remain = deadline - loop.time()
        if remain <= 0:
            break
        wait = min(remain, timeout if not buf else idle)
        try:
            chunk = await asyncio.wait_for(reader.read(limit - len(buf)), wait)
        except (asyncio.TimeoutError, ConnectionError, OSError, asyncio.CancelledError):
            break
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


async def _exchange(writer: asyncio.StreamWriter, reader: asyncio.StreamReader,
                    payload: bytes, timeout: float) -> bytes:
    try:
        writer.write(payload)
        await asyncio.wait_for(writer.drain(), 0.5)
    except Exception:
        return b""
    return await _recv(reader, timeout)


def _result(product: str, version: str, banner: str,
            evidence: str, service: str = "", extra: str = "") -> dict:
    return {
        "product": product,
        "version": version,
        "banner": banner,
        "evidence": evidence,
        "service": service or product.lower().split()[0],
        "extra": extra,
    }


# ---------------- MySQL / MariaDB ----------------

def parse_mysql_handshake(raw: bytes) -> dict | None:
    """解析 MySQL 初始握手包（服务端主动推送，无需发送任何数据）。"""
    if len(raw) < 12:
        return None
    # NetBIOS? 不，MySQL 是 3 字节小端包长 + 1 字节序号
    proto = raw[4]
    if proto not in (9, 10, 11):
        return None
    end = raw.find(b"\x00", 5)
    if end < 0 or end > 96:
        return None
    ver_raw = raw[5:end].decode("ascii", "replace")
    if not re.match(r"^\d+\.\d+", ver_raw):
        return None

    plugin = ""
    for p in (b"caching_sha2_password", b"mysql_native_password",
              b"sha256_password", b"mysql_clear_password",
              b"auth_gssapi_client", b"client_ed25519"):
        if p in raw:
            plugin = p.decode("ascii")
            break

    mariadb = "mariadb" in ver_raw.lower()
    if mariadb:
        # 兼容 5.5.5-10.6.18-MariaDB 这种伪装前缀
        m = re.findall(r"(\d+\.\d+\.\d+)", ver_raw)
        version = m[-1] if m else ver_raw
        product = "MariaDB"
    else:
        m = re.match(r"^(\d+\.\d+\.\d+)", ver_raw)
        version = m.group(1) if m else ver_raw
        product = "MySQL"

    banner = f"{product} {version} 握手响应（协议 v{proto}"
    if plugin:
        banner += f"，认证插件 {plugin}"
    banner += "）"
    return _result(product, version, banner,
                   f"handshake: {ver_raw} / {plugin or 'unknown'}",
                   service="mysql")


# ---------------- SMB ----------------

def _smb2_negotiate_request(dialects: tuple[int, ...] | None = None) -> bytes:
    # 注意：部分 Samba 见到请求里包含自己不支持的方言（如 0x0311）会直接回
    # STATUS_INVALID_PARAMETER，而不是挑一个支持的方言。所以不能一次塞全部方言，
    # 由 run_binary_probe 从高到低分组试探。
    dialects = dialects or (0x0302, 0x0300, 0x0210, 0x0202)
    header = (
        b"\xfeSMB"
        + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0)
        + b"\x00" * 16
    )
    body = struct.pack("<HHHHI", 36, len(dialects), 1, 0, 0)
    body += b"\x00" * 16 + b"\x00" * 8
    body += b"".join(struct.pack("<H", d) for d in dialects)
    return b"\x00" + len(header + body).to_bytes(3, "big") + header + body


def _smb1_negotiate_request() -> bytes:
    dialects = (
        b"\x02NT LM 0.12\x00"
        b"\x02SMB 2.002\x00"
        b"\x02SMB 2.???\x00"
    )
    smb = (
        b"\xffSMB" + b"\x72" + b"\x00" * 4 + b"\x00" + b"\x00" * 2
        + b"\x00" * 2 + b"\x00" * 8 + b"\x00" * 2
        + b"\x00" * 2 + b"\x00" * 2 + b"\x00" * 2 + b"\x00" * 2
    )
    payload = b"\x00" + struct.pack("<H", len(dialects)) + dialects
    return b"\x00" + len(smb + payload).to_bytes(3, "big") + smb + payload


def parse_smb2_response(raw: bytes) -> dict | None:
    if len(raw) < 74 or raw[0] != 0x00:
        return None
    smb2 = raw[4:]
    if smb2[:4] != b"\xfeSMB":
        return None
    status = struct.unpack_from("<I", smb2, 8)[0]
    if status != 0:  # 例如 0xc000000d STATUS_INVALID_PARAMETER
        return None
    body = smb2[64:]
    # StructureSize 必须是 65（NEGOTIATE 响应）；9 是 SMB2 错误响应，不能当协商成功
    if len(body) < 6 or struct.unpack_from("<H", body, 0)[0] != 65:
        return None
    dialect = struct.unpack_from("<H", body, 4)[0]
    label = SMB_DIALECTS.get(dialect, f"0x{dialect:04x}")
    version = label if re.match(r"^[0-9]+\.[0-9]", label) else ""
    banner = f"SMB {label} Negotiate 响应（SMB2/3 协议族）"
    return _result("SMB", version, banner,
                   f"SMB2 NEGOTIATE dialect=0x{dialect:04x}", service="smb")


def parse_smb1_response(raw: bytes) -> dict | None:
    if len(raw) < 40 or raw[0] != 0x00:
        return None
    smb1 = raw[4:]
    if smb1[:4] != b"\xffSMB" or smb1[4] != 0x72:
        return None
    wc = smb1[32]
    if wc != 17:
        return None
    idx = struct.unpack_from("<H", smb1, 33)[0]
    bc = struct.unpack_from("<H", smb1, 33 + 34)[0]
    blob = smb1[33 + 34 + 2: 33 + 34 + 2 + min(bc, 512)]
    names = [m.group().decode("ascii", "replace").lstrip("\x02")
             for m in re.finditer(rb"\x02[^\x00\x02]{1,40}\x00", b"\x02" + blob)]
    picked = names[idx] if 0 <= idx < len(names) else ""
    label = picked or "NT LM 0.12"
    return _result("SMB", "1.0", f"SMB 1.0 Negotiate 响应（{label}，旧版协议）",
                   f"SMB1 NEGOTIATE dialectIndex={idx} ({label})", service="smb",
                   extra="SMBv1 已启用（建议评估关闭）")


# ---------------- RDP ----------------

def _rdp_connection_request() -> bytes:
    cookie = b"Cookie: mstshash=assetlens\r\n"
    neg = struct.pack("<BBHI", 1, 0, 8, 3)  # RDP_NEG_REQ, PROTOCOL_SSL|HYBRID
    li = 6 + len(cookie) + len(neg)
    tpdu = bytes([li]) + b"\xe0\x00\x00\x00\x00\x00" + cookie + neg
    return b"\x03\x00" + struct.pack(">H", 4 + len(tpdu)) + tpdu


def parse_rdp_response(raw: bytes) -> dict | None:
    if len(raw) < 11 or raw[:2] != b"\x03\x00":
        return None
    if b"\xd0" not in raw[:16]:  # X.224 Connection Confirm
        return None
    protocol = ""
    for i in range(max(0, len(raw) - 7)):
        if i + 8 > len(raw):
            break
        if raw[i] in (0x02, 0x03) and raw[i + 2:i + 4] == b"\x08\x00":
            val = struct.unpack_from("<I", raw, i + 4)[0]
            protocol = RDP_PROTOCOLS.get(val, f"0x{val:x}")
            if raw[i] == 0x03:
                protocol = "协商失败（可能需要 NLA）"
            break
    banner = f"Microsoft RDP X.224 连接确认"
    if protocol:
        banner += f"（{protocol}）"
    note = ""
    if protocol.startswith("标准 RDP"):
        note = "服务端仅接受标准 RDP 协商（未启用 TLS / NLA），建议核查远程桌面加密配置"
    return _result("Microsoft RDP", "", banner,
                   f"X.224 CC / {protocol or 'no neg rsp'}", service="rdp",
                   extra=note)


# ---------------- Redis ----------------

def parse_redis_info(raw: bytes) -> dict | None:
    text = raw.decode("utf-8", "replace")
    if "redis_version" not in text and "NOAUTH" not in text and "ERR" not in text:
        return None
    m = re.search(r"redis_version[: ]([0-9][0-9.]*)", text)
    version = m.group(1) if m else ""
    mode = ""
    mm = re.search(r"redis_mode[: ]([a-z]+)", text)
    if mm:
        mode = mm.group(1)
    noauth = "NOAUTH" in text
    banner = f"Redis {version or ''} INFO 响应"
    if mode:
        banner += f"（{mode}）"
    if noauth:
        banner += "（需认证，未读取配置）"
    return _result("Redis", version, banner.strip(),
                   f"INFO: {text[:160].strip()}", service="redis",
                   extra="Redis 未授权访问风险" if not noauth else "")


# ---------------- PostgreSQL ----------------

def _pg_ssl_request() -> bytes:
    return struct.pack(">II", 8, 80877103)


def parse_pg_response(raw: bytes) -> dict | None:
    if not raw or raw[:1] not in (b"S", b"N", b"E"):
        return None
    ssl = raw[:1] == b"S"
    banner = "PostgreSQL SSLRequest 响应（" + ("支持 TLS" if ssl else "未启用 TLS") + "）"
    return _result("PostgreSQL", "", banner,
                   f"SSLRequest -> {raw[:1].decode('ascii','replace')}",
                   service="postgresql")


# ---------------- MongoDB ----------------

def _mongo_ismaster_request() -> bytes:
    """OP_MSG + {isMaster: 1, $db: admin}。isMaster/hello 是无需认证的只读命令。"""
    db = b"admin\x00"
    elements = (b"\x10" + b"isMaster\x00" + struct.pack("<i", 1)
                + b"\x02" + b"$db\x00" + struct.pack("<i", len(db)) + db)
    doc = struct.pack("<i", 4 + len(elements) + 1) + elements + b"\x00"
    payload = struct.pack("<i", 0) + b"\x00" + doc  # flagBits + kind-0 section
    return struct.pack("<iiii", 16 + len(payload), 1, 0, 2013) + payload


def parse_mongo_response(raw: bytes) -> dict | None:
    if len(raw) < 21 or struct.unpack_from("<i", raw, 12)[0] not in (1, 2013):
        return None
    key = b"\x02version\x00"
    pos = raw.find(key)
    version = ""
    if pos >= 0 and pos + len(key) + 4 <= len(raw):
        size = struct.unpack_from("<i", raw, pos + len(key))[0]
        if 0 < size < 64 and pos + len(key) + 4 + size <= len(raw):
            version = raw[pos + len(key) + 4: pos + len(key) + 4 + size - 1].decode(
                "ascii", "replace")
    if not version and b"ismaster" not in raw.lower() and b"helloOk" not in raw:
        return None
    banner = f"MongoDB {version or ''} isMaster 响应".strip()
    return _result("MongoDB", version, banner,
                   f"OP_MSG isMaster / version={version or 'unknown'}",
                   service="mongodb")


# ---------------- Telnet / VNC（被动 Banner 清洗） ----------------

def parse_telnet_banner(raw: bytes) -> dict | None:
    if not raw:
        return None
    # 剥掉 IAC 协商序列：FF <cmd> [option]
    text_bytes = bytearray()
    i = 0
    while i < len(raw):
        if raw[i] == 0xFF and i + 1 < len(raw):
            cmd = raw[i + 1]
            i += 3 if cmd in (0xFB, 0xFC, 0xFD, 0xFE) and i + 2 < len(raw) else 2
            continue
        text_bytes.append(raw[i])
        i += 1
    text = clean_banner(bytes(text_bytes))
    if not text:
        return None
    return _result("Telnet", "", f"Telnet 协商响应 | {text}",
                   f"IAC-stripped: {text[:160]}", service="telnet")


def parse_vnc_banner(raw: bytes) -> dict | None:
    m = re.match(rb"RFB\s+(\d{3})\.(\d{3})", raw)
    if not m:
        return None
    version = f"{m.group(1).decode()}.{m.group(2).decode()}"
    return _result("VNC/RFB", version, f"VNC RFB {version} Banner",
                   f"RFB {m.group(1).decode()}.{m.group(2).decode()}",
                   service="vnc")


# ---------------- 统一入口 ----------------

async def _smb_retry(host: str, port: int, payload: bytes,
                     timeout: float, allow_smb1: bool = False) -> dict | None:
    """SMB 协商失败后重连再试（服务端通常会关闭连接）。"""
    r2 = w2 = None
    try:
        r2, w2 = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout)
        raw = await _exchange(w2, r2, payload, timeout)
        if allow_smb1:
            return parse_smb1_response(raw) or parse_smb2_response(raw)
        return parse_smb2_response(raw)
    except Exception:
        return None
    finally:
        if w2 is not None:
            w2.close()
            try:
                await asyncio.wait_for(w2.wait_closed(), 0.3)
            except Exception:
                pass


async def run_binary_probe(name: str, host: str, port: int,
                           reader: asyncio.StreamReader,
                           writer: asyncio.StreamWriter,
                           timeout: float = 1.2) -> dict | None:
    """执行一个结构化探针。失败返回 None，让引擎回落到通用流程。"""
    try:
        if name == "mysql":
            raw = await _recv(reader, timeout)
            return parse_mysql_handshake(raw)

        if name == "smb":
            # 从高到低分组试探：3.1.1 单独问成功的多半是新版 Windows；
            # 老 Samba 一见 0x0311 就 INVALID_PARAMETER，需要换成不含它的方言列表。
            hit = parse_smb2_response(await _exchange(
                writer, reader, _smb2_negotiate_request((0x0311,)), timeout))
            if hit:
                return hit
            hit = await _smb_retry(host, port, _smb2_negotiate_request(), timeout)
            if hit:
                return hit
            # 最后兜底：只说 SMB1 的老设备 / NAS / 打印机
            return await _smb_retry(host, port, _smb1_negotiate_request(),
                                    timeout, allow_smb1=True)

        if name == "smb1":
            raw = await _exchange(writer, reader, _smb1_negotiate_request(), timeout)
            return parse_smb1_response(raw) or parse_smb2_response(raw)

        if name == "rdp":
            raw = await _exchange(writer, reader, _rdp_connection_request(), timeout)
            return parse_rdp_response(raw)

        if name == "redis":
            raw = await _exchange(writer, reader, b"INFO\r\n", timeout)
            return parse_redis_info(raw)

        if name == "postgresql":
            raw = await _exchange(writer, reader, _pg_ssl_request(), timeout)
            return parse_pg_response(raw)

        if name == "mongodb":
            raw = await _exchange(writer, reader, _mongo_ismaster_request(), timeout)
            return parse_mongo_response(raw)

        if name == "telnet":
            raw = await _recv(reader, timeout, idle=0.1)
            return parse_telnet_banner(raw)

        if name == "vnc":
            raw = await _recv(reader, timeout, idle=0.1)
            return parse_vnc_banner(raw)

        # mssql / oracle：暂不主动发包，交给通用清洗 + 端口映射
        if name in {"mssql", "oracle"}:
            raw = await _recv(reader, timeout, idle=0.1)
            return {
                "product": "", "version": "", "banner": clean_banner(raw),
                "evidence": "", "service": name, "extra": "",
            } if raw else None
    except Exception:
        return None
    return None
