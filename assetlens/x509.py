"""极简 X.509 解析：只取看板需要的字段，不引入 cryptography 依赖。

探测时 ssl 用 CERT_NONE 拿到的是二进制 DER（getpeercert() 在关闭校验时返回 {}），
所以这里自己解析 DER：主体/颁发者、有效期、SAN、签名算法、公钥算法与位数、指纹。
只支持常见结构，解析失败一律返回 None，绝不影响扫描主流程。
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone

# Name 里常见的 OID（只保留看板展示用的几项）
_NAME_OIDS = {
    "2.5.4.3": "cn",
    "2.5.4.6": "c",
    "2.5.4.7": "l",
    "2.5.4.8": "st",
    "2.5.4.10": "o",
    "2.5.4.11": "ou",
    "1.2.840.113549.1.9.1": "email",
}

_SIG_OIDS = {
    "1.2.840.113549.1.1.4": "md5WithRSA",
    "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.11": "sha256WithRSA",
    "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

_KEY_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.113549.1.3.1": "DSA",
}

_CURVES = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
}


def _tlv(data: bytes, i: int) -> tuple[int, bytes, int]:
    """读一个 DER TLV，返回 (tag, value, next_offset)。"""
    if i + 2 > len(data):
        raise ValueError("truncated")
    tag = data[i]
    i += 1
    first = data[i]
    i += 1
    length = first
    if first & 0x80:
        n = first & 0x7F
        if n == 0 or n > 4 or i + n > len(data):
            raise ValueError("bad length")
        length = int.from_bytes(data[i:i + n], "big")
        i += n
    if length < 0 or i + length > len(data):
        raise ValueError("truncated value")
    return tag, data[i:i + length], i + length


def _oid(raw: bytes) -> str:
    if not raw:
        return ""
    first = raw[0]
    parts = [str(first // 40), str(first % 40)]
    val = 0
    for byte in raw[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def _string(tag: int, raw: bytes) -> str:
    try:
        if tag == 0x1E:                      # BMPString
            return raw.decode("utf-16-be", "ignore").strip()
        if tag == 0x1C:                      # UniversalString
            return raw.decode("utf-32-be", "ignore").strip()
        if tag in (0x14, 0x13, 0x16):        # T61 / Printable / IA5
            return raw.decode("latin-1", "ignore").strip()
        return raw.decode("utf-8", "ignore").strip()
    except Exception:
        return ""


def _name(raw: bytes) -> dict[str, str]:
    """RDNSequence -> {cn/o/ou/c/...}，同名属性保留第一个。"""
    out: dict[str, str] = {}
    i = 0
    while i < len(raw):
        tag, rdn, i = _tlv(raw, i)
        if tag != 0x31:                      # SET
            continue
        j = 0
        while j < len(rdn):
            tag, atv, j = _tlv(rdn, j)
            if tag != 0x30:
                continue
            k = 0
            _t, oid_raw, k = _tlv(atv, k)
            t_val, val_raw, k = _tlv(atv, k)
            key = _NAME_OIDS.get(_oid(oid_raw))
            if key and key not in out:
                text = _string(t_val, val_raw)
                if text:
                    out[key] = text
    return out


def _time(tag: int, raw: bytes) -> str:
    text = raw.decode("ascii", "ignore").strip()
    if text.endswith("Z"):
        text = text[:-1]
    text = text.split("+")[0].split("-")[0] if len(text) > 14 else text
    try:
        if tag == 0x17 and len(text) >= 10:          # UTCTime YYMMDDHHMM[SS]
            yy = int(text[:2])
            year = 2000 + yy if yy < 50 else 1900 + yy
            rest = text[2:]
        else:                                        # GeneralizedTime YYYYMMDDHHMM[SS]
            year = int(text[:4])
            rest = text[4:]
        month, day = int(rest[0:2]), int(rest[2:4])
        hour, minute = int(rest[4:6] or 0), int(rest[6:8] or 0)
        second = int(rest[8:10] or 0)
        return datetime(year, month, day, hour, minute, second).isoformat(timespec="seconds")
    except (ValueError, IndexError):
        return ""


def _san(raw: bytes) -> list[str]:
    """extensions 里 2.5.29.17 的 OCTET STRING 内容 -> dNSName / IP 列表。"""
    out: list[str] = []
    try:
        tag, seq, _ = _tlv(raw, 0)
        if tag != 0x30:
            return out
        i = 0
        while i < len(seq) and len(out) < 24:
            tag, val, i = _tlv(seq, i)
            if tag == 0x82:
                name = val.decode("ascii", "ignore").strip()
            elif tag == 0x87 and len(val) in (4, 16):
                name = ".".join(str(b) for b in val) if len(val) == 4 else val.hex()
            else:
                continue
            if name and name not in out:
                out.append(name)
    except (ValueError, IndexError):
        pass
    return out


def _key_bits(name: str, key: bytes) -> int:
    """公钥位数：RSA/DSA 取模数位长，EC 取点坐标位长，Ed 固定。"""
    if not key:
        return 0
    if name in ("RSA", "RSA-PSS", "DSA"):
        try:
            _t, seq, _ = _tlv(key, 0)
            _t, mod, _ = _tlv(seq, 0)
            return int.from_bytes(mod, "big").bit_length()
        except (ValueError, IndexError):
            return 0
    if name == "EC":
        return (len(key) - 1) * 4 if key[:1] == b"\x04" else 0
    if name == "Ed25519":
        return 256
    if name == "Ed448":
        return 448
    return len(key) * 8


def _spki(raw: bytes) -> tuple[str, int]:
    """SubjectPublicKeyInfo -> ("RSA 2048", 2048)。"""
    try:
        # raw 是 SubjectPublicKeyInfo 的 SEQUENCE 内容：第一个元素是算法标识，第二个是 BIT STRING
        tag, alg, i = _tlv(raw, 0)
        if tag != 0x30:
            return "", 0
        t_bits, bits, _ = _tlv(raw, i)
        if t_bits != 0x03:
            return "", 0
        a = 0
        _t, oid_raw, a = _tlv(alg, 0)
        name = _KEY_OIDS.get(_oid(oid_raw), _oid(oid_raw))
        curve = ""
        if a < len(alg):
            t_param, param, _ = _tlv(alg, a)
            if t_param == 0x06:
                curve = _CURVES.get(_oid(param), _oid(param))
        size = _key_bits(name, bytes(bits[1:]) if bits else b"")
        if name == "EC":
            return (f"EC {curve} {size}" if curve and size else f"EC {curve}".strip()), size
        if name in ("Ed25519", "Ed448"):
            return name, size
        return (f"{name} {size}" if size else name), size
    except (ValueError, IndexError):
        return "", 0


def parse_certificate(der: bytes) -> dict | None:
    """解析 DER 证书，返回展示用字段；结构不认识就返回 None。"""
    if not der or len(der) < 64:
        return None
    try:
        tag, cert, _ = _tlv(der, 0)
        if tag != 0x30:
            return None
        tag, tbs, _ = _tlv(cert, 0)
        if tag != 0x30:
            return None

        i = 0
        tag, _val, nxt = _tlv(tbs, i)
        if tag == 0xA0:                    # [0] version
            i = nxt
            tag, _val, nxt = _tlv(tbs, i)
        if tag != 0x02:                    # serialNumber
            return None
        serial_raw = _val
        i = nxt
        _t, _sig, i = _tlv(tbs, i)         # signature AlgorithmIdentifier
        _t, issuer_raw, i = _tlv(tbs, i)   # issuer
        _t, validity_raw, i = _tlv(tbs, i)
        _t, subject_raw, i = _tlv(tbs, i)
        _t, spki_raw, i = _tlv(tbs, i)

        not_before = not_after = ""
        j = 0
        t1, v1, j = _tlv(validity_raw, j)
        t2, v2, j = _tlv(validity_raw, j)
        not_before = _time(t1, v1)
        not_after = _time(t2, v2)

        san: list[str] = []
        while i < len(tbs):
            t, val, i = _tlv(tbs, i)
            if t != 0xA3:                  # [3] extensions
                continue
            _t, exts, _k = _tlv(val, 0)
            x = 0
            while x < len(exts):
                t_ext, ext, x = _tlv(exts, x)
                if t_ext != 0x30:
                    continue
                y = 0
                _t, oid_raw, y = _tlv(ext, y)
                t_val, v, y = _tlv(ext, y)
                if t_val == 0x01:          # critical BOOLEAN
                    t_val, v, y = _tlv(ext, y)
                if _oid(oid_raw) == "2.5.29.17":
                    san = _san(v)
                    break

        sig_oid = ""
        # 证书外层签名算法：cert 的第二个元素
        try:
            _t, _tbs_val, pos = _tlv(cert, 0)
            _t, sig_alg, pos = _tlv(cert, pos)
            _t, oid_raw, pos2 = _tlv(sig_alg, 0)
            sig_oid = _oid(oid_raw)
        except (ValueError, IndexError):
            sig_oid = ""

        subject = _name(subject_raw)
        issuer = _name(issuer_raw)
        key_label, _key_size = _spki(spki_raw)
        serial = serial_raw.hex().upper()
        if len(serial) > 32:
            serial = serial[:32] + "…"

        return {
            "subject": subject,
            "issuer": issuer,
            "not_before": not_before,
            "not_after": not_after,
            "san": san,
            "serial": serial,
            "sig_alg": _SIG_OIDS.get(sig_oid, sig_oid),
            "key": key_label,
            "sha256": ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest()),
            "self_signed": bool(subject) and subject == issuer,
        }
    except (ValueError, IndexError, TypeError):
        return None


def days_left(tls: dict | None) -> int | None:
    """证书剩余天数（按 UTC 当天算），没解析出有效期时返回 None。"""
    if not tls:
        return None
    raw = tls.get("not_after") or ""
    try:
        end = datetime.fromisoformat(raw)
    except (ValueError, TypeError):
        return None
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    return (end - now).days
