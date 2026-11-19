"""目标与端口表达式解析。支持 IP / CIDR / 范围 / 文件 / 端口段。"""
from __future__ import annotations

import ipaddress
import re
from typing import Iterable


def _expand_token(token: str) -> set[str]:
    token = token.strip()
    if not token:
        return set()

    # CIDR: 192.168.1.0/24
    if "/" in token:
        net = ipaddress.ip_network(token, strict=False)
        return {str(h) for h in net.hosts()}

    # 范围: 192.168.1.1-192.168.1.50 或 192.168.1.1-50
    if "-" in token and token.count(".") >= 3:
        left, right = token.split("-", 1)
        left_ip = ipaddress.ip_address(left.strip())
        if "." in right:
            right_ip = ipaddress.ip_address(right.strip())
        else:
            base = ".".join(left.split(".")[:3])
            right_ip = ipaddress.ip_address(f"{base}.{right.strip()}")
        lo, hi = sorted([int(left_ip), int(right_ip)])
        return {str(ipaddress.ip_address(i)) for i in range(lo, hi + 1)}

    # 单 IP
    ip = ipaddress.ip_address(token)
    return {str(ip)}


def parse_targets(text: str, max_hosts: int = 20000) -> list[str]:
    """从一段文本（可多行、逗号/空格分隔）解析出 IP 列表，去重并排序。"""
    tokens: list[str] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        tokens.extend(t for t in re.split(r"[,\s]+", line) if t)

    hosts: set[str] = set()
    for token in tokens:
        try:
            hosts |= _expand_token(token)
        except ValueError as exc:
            raise ValueError(f"无法解析目标 {token!r}: {exc}") from exc
        if len(hosts) > max_hosts:
            raise ValueError(f"目标数量超过上限 {max_hosts}，请缩小范围")

    return sorted(hosts, key=lambda ip: int(ipaddress.ip_address(ip)))


def expand_port_expr(spec: str) -> list[int]:
    """展开自定义端口表达式：'22,80,443,8000-8100' -> 有序去重端口列表。"""
    ports: list[int] = []
    for chunk in re.split(r"[,\s]+", str(spec).strip()):
        if not chunk:
            continue
        if "-" in chunk:
            a, b = chunk.split("-", 1)
            try:
                lo, hi = int(a), int(b)
            except ValueError as exc:
                raise ValueError(f"无效端口范围 {chunk!r}") from exc
            if lo > hi:
                lo, hi = hi, lo
            if hi - lo > 100000:
                raise ValueError(f"端口范围 {chunk} 过大")
            ports.extend(range(lo, hi + 1))
        else:
            try:
                ports.append(int(chunk))
            except ValueError as exc:
                raise ValueError(
                    f"无效端口 {chunk!r}；请填端口/范围（22,80,443,8000-8100）"
                    "或预设 id（common/web/enterprise/audit/full）"
                ) from exc
    return sorted({int(p) for p in ports if 0 < int(p) <= 65535})


def parse_ports(spec: str | Iterable[int] | None, profile_ports: dict,
                profiles: dict[str, list[int]] | None = None) -> list[int]:
    """解析端口表达式。

    spec 可以是:
      - 端口集预设 id（profiles 里定义的 common / web / enterprise / audit / full）
      - 'common' / 'web' / 'full'  (兼容旧调用，取自指纹库 ports.yaml)
      - '22,80,443,8000-8100'
      - None -> 使用 profile_ports['common_ports']
    """
    if spec is None:
        spec = "common"

    if isinstance(spec, (list, tuple, set)):
        return sorted({int(p) for p in spec if 0 < int(p) <= 65535})

    key = str(spec).strip().lower()
    # 预设优先：profiles.yaml 里可以覆盖/重定义同名 id
    if profiles and key in profiles and profiles[key]:
        return sorted({int(p) for p in profiles[key] if 0 < int(p) <= 65535})

    if key in ("common", "default"):
        ports = profile_ports.get("common_ports", [])
    elif key == "web":
        ports = profile_ports.get("web_ports", [])
    elif key == "full":
        ports = list(range(1, 65536))
    else:
        ports = expand_port_expr(key)

    return sorted({int(p) for p in ports if 0 < int(p) <= 65535})
