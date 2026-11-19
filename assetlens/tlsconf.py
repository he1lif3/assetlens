"""HTTPS：自签证书生成 + uvicorn 的 ssl 参数。

证书用镜像里自带的 `openssl` 命令行生成（不引 cryptography 依赖），SAN 里会写入
本机主机名、解析到的 IP 和配置里额外列的地址 —— 用 `https://192.168.1.10:8766`
访问时不会因为「证书里没有这个 IP」而多一层报错。

已经存在的证书只要还有效（剩余 > 7 天）就直接复用，不覆盖运维自己换过的正式证书。
"""
from __future__ import annotations

import os
import re
import shutil
import socket
import ssl
import subprocess
from pathlib import Path

from .x509 import days_left, parse_certificate

_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_MIN_DAYS = 7


def _env(name: str) -> str:
    return (os.environ.get(name) or "").strip()


def enabled(cfg_value: bool = False) -> bool:
    """`server.ssl.enabled` 可被 ASSETLENS_SSL=1/true 覆盖。"""
    raw = _env("ASSETLENS_SSL")
    if not raw:
        return bool(cfg_value)
    return raw.lower() not in ("0", "false", "no", "off")


def cert_paths(base: Path, cfg: dict) -> tuple[Path, Path]:
    cert = Path(_env("ASSETLENS_SSL_CERT") or cfg.get("certfile") or "data/certs/assetlens.crt")
    key = Path(_env("ASSETLENS_SSL_KEY") or cfg.get("keyfile") or "data/certs/assetlens.key")
    return (cert if cert.is_absolute() else base / cert,
            key if key.is_absolute() else base / key)


def _env_hosts() -> list[str]:
    """ASSETLENS_SSL_HOSTS=192.168.1.10,assetlens.lan —— 容器里没法自动猜到对外 IP。"""
    raw = _env("ASSETLENS_SSL_HOSTS")
    return [h for h in re.split(r"[,\s]+", raw) if h]


def local_names(extra: list[str] | None = None) -> list[str]:
    """SAN 候选：localhost、主机名、本机 IP，外加配置里手写的地址和环境变量。"""
    names = ["localhost", "127.0.0.1"]
    host = socket.gethostname()
    if host:
        names.append(host)
    try:
        ip = socket.gethostbyname(host)
        if ip:
            names.append(ip)
    except OSError:
        pass
    for raw in list(extra or []) + _env_hosts():
        name = str(raw or "").strip()
        if name and name not in names:
            names.append(name)
    return names


def _san_value(names: list[str]) -> str:
    return ",".join(f"IP:{n}" if _IPV4.match(n) else f"DNS:{n}" for n in names)


def generate(cert: Path, key: Path, names: list[str], days: int = 825) -> None:
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("镜像里没有 openssl，无法生成自签证书")
    cert.parent.mkdir(parents=True, exist_ok=True)
    key.parent.mkdir(parents=True, exist_ok=True)
    cmd = [openssl, "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes",
           "-keyout", str(key), "-out", str(cert), "-days", str(days),
           "-subj", "/O=AssetLens/CN=AssetLens",
           "-addext", f"subjectAltName={_san_value(names)}"]
    proc = subprocess.run(cmd, capture_output=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError("openssl 生成证书失败：" + proc.stderr.decode("utf-8", "replace")[:300])
    try:
        key.chmod(0o600)
    except OSError:
        pass


def _existing_info(cert: Path) -> dict:
    """复用已有证书前先看一眼：能否解析、还剩几天、SAN 里有哪些名字。"""
    try:
        pem = cert.read_text(encoding="ascii", errors="ignore")
        der = ssl.PEM_cert_to_DER_cert(pem)
        info = parse_certificate(der)
        info["days_left"] = days_left(info)
        return info
    except (OSError, ValueError):
        return {}


def ensure(base: Path, cfg: dict, names: list[str] | None = None) -> tuple[Path, Path] | None:
    """确保有可用证书：能复用就复用，缺了/快过期就重签。失败返回 None。"""
    cert, key = cert_paths(base, cfg)
    wanted = names or local_names(cfg.get("extra_hosts") or [])
    if cert.exists() and key.exists():
        info = _existing_info(cert)
        if info and (info.get("days_left") or 0) > _MIN_DAYS:
            print(f"[+] 复用已有证书 {cert}（剩余 {info['days_left']} 天，"
                  f"SAN: {', '.join(info.get('san') or []) or '-'}）")
            missing = [n for n in wanted if n not in (info.get("san") or [])]
            if missing:
                print(f"[!] 证书 SAN 里没有 {', '.join(missing)}：浏览器会提示名称不匹配，"
                      f"可删掉 {cert} 后重启重签")
            return cert, key
    try:
        generate(cert, key, wanted, int(cfg.get("days") or 825))
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"[!] HTTPS 证书生成失败，回落到 HTTP：{exc}")
        return None
    print(f"[+] 已生成自签证书 {cert}（SAN: {', '.join(wanted)}，有效期 "
          f"{int(cfg.get('days') or 825)} 天）")
    return cert, key
