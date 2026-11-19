"""端口集预设加载器。

预设定义在 fingerprints/profiles.yaml，支持 source / include / ports 三种来源组合，
所有来源合并去重后得到最终端口列表。规则库扩充（port_services）会自动带入「企业级」。
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .targets import expand_port_expr

# 内置兜底：即使预设文件缺失/写坏，common / web / full 仍可用
FALLBACK: list[dict[str, Any]] = [
    {"id": "common", "name": "常规 · 快速摸底",
     "description": "指纹库内置 common_ports", "source": "common_ports"},
    {"id": "web", "name": "Web 应用 · 管理后台",
     "description": "指纹库内置 web_ports", "source": "web_ports"},
    {"id": "full", "name": "全端口 · 1-65535",
     "description": "完整 TCP 端口扫描，耗时与连接量极大", "source": "full",
     "caution": True},
]


class PortProfiles:
    def __init__(self, path: str | Path, common_ports: list[int] | None = None,
                 web_ports: list[int] | None = None,
                 catalog_ports: list[int] | None = None,
                 default: str = "common"):
        self.path = Path(path)
        self.default = str(default or "common").lower()
        self._sources: dict[str, list[int]] = {
            "common_ports": [int(p) for p in (common_ports or [])],
            "web_ports": [int(p) for p in (web_ports or [])],
            "port_services": [int(p) for p in (catalog_ports or [])],
            "full": list(range(1, 65536)),
        }
        self.items: list[dict[str, Any]] = []
        self.by_id: dict[str, list[int]] = {}
        self._raw: dict[str, dict[str, Any]] = {}
        self.load()

    def load(self) -> None:
        raw_items: list[dict] = []
        if self.path.exists():
            try:
                data = yaml.safe_load(self.path.read_text(encoding="utf-8")) or {}
                raw_items = [x for x in (data.get("profiles") or [])
                             if isinstance(x, dict) and x.get("id")]
            except (yaml.YAMLError, OSError, AttributeError):
                raw_items = []
        if not raw_items:
            raw_items = list(FALLBACK)

        self.items = []
        self._raw = {}
        for entry in raw_items:
            pid = str(entry["id"]).strip().lower()
            self._raw[pid] = entry
            self.items.append({
                "id": pid,
                "name": str(entry.get("name") or pid),
                "description": str(entry.get("description") or ""),
                "caution": bool(entry.get("caution")),
            })

        self.by_id = {}
        for item in self.items:
            try:
                self.by_id[item["id"]] = self._resolve(item["id"])
            except (ValueError, TypeError):
                self.by_id[item["id"]] = []
            item["count"] = len(self.by_id[item["id"]])

        if self.default not in self.by_id:
            self.default = self.items[0]["id"] if self.items else "common"

    def _resolve(self, pid: str, stack: tuple[str, ...] = ()) -> list[int]:
        if pid in self.by_id:
            return self.by_id[pid]
        if pid in stack:
            raise ValueError(f"端口集预设循环引用: {' -> '.join(stack + (pid,))}")
        entry = self._raw.get(pid)
        if entry is None:
            raise ValueError(f"未知端口集预设: {pid}")

        ports: set[int] = set()
        for inc in (entry.get("include") or []):
            ports.update(self._resolve(str(inc).lower(), stack + (pid,)))

        source = entry.get("source")
        if source:
            if str(source) not in self._sources:
                raise ValueError(f"未知端口来源: {source}")
            ports.update(self._sources[str(source)])

        expr = entry.get("ports")
        if isinstance(expr, (list, tuple)):
            expr = ",".join(str(x) for x in expr)
        if expr:
            ports.update(expand_port_expr(str(expr)))

        return sorted(p for p in ports if 0 < int(p) <= 65535)

    def resolve(self, spec: str) -> list[int] | None:
        """命中预设返回端口列表；否则返回 None 交给 parse_ports 按自定义表达式解析。"""
        key = str(spec or "").strip().lower()
        return self.by_id.get(key) or None

    def label(self, spec: str) -> str:
        key = str(spec or "").strip().lower()
        for item in self.items:
            if item["id"] == key:
                return f"{item['name']} ({item['count']} ports)"
        return f"{spec} (custom)"

    def is_caution(self, spec: str) -> bool:
        key = str(spec or "").strip().lower()
        return any(i["id"] == key and i.get("caution") for i in self.items)

    def meta(self) -> list[dict[str, Any]]:
        return list(self.items)
