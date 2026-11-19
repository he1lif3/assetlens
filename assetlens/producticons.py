"""产品图标库：识别到的产品 → 本地图标文件。

扫描时只抓目标站点自己的 `/favicon.ico`，抓不到（404、自签证书、非 Web 服务）
就没有图标 —— 于是同一个 nginx 在清单里「有的有图标、有的没有」。这里用厂商
官网图标补位：图标文件随镜像一起分发（内网不需要联网），映射表在
`fingerprints/product_icons.yaml`，可用 `tools/fetch_product_icons.py` 刷新。

展示优先级（前端 `svcIconHtml`）：产品图标 > 站点自己的 favicon > 不显示。
产品身份确定时外观就统一（所有 nginx 都是同一个徽标）；没收录的产品才退回
这台机器实际返回的图标。
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

ICON_EXTS = (".ico", ".png", ".gif", ".jpg")


def normalize(product: str) -> str:
    """产品名归一：小写、下划线转空格、压缩空白，其余保持原样做精确匹配。

    不做模糊匹配 —— `apache` 既能是 httpd 也能是 shiro，猜错不如不显示。
    """
    s = str(product or "").strip().lower().replace("_", " ")
    s = re.sub(r"\s+", " ", s)
    return s.strip(" .")


class ProductIcons:
    """按产品名查本地图标；yaml 改动后自动热加载（比对 mtime）。"""

    def __init__(self, yaml_path: str | Path, icon_dir: str | Path):
        self.yaml_path = Path(yaml_path)
        self.icon_dir = Path(icon_dir)
        self._map: dict[str, str] = {}
        self._mtime: float | None = None

    # ---------- 内部 ----------
    def _available(self) -> dict[str, str]:
        """slug -> 实际文件名；同 slug 有多个扩展名时按名字序取第一个。"""
        files: dict[str, str] = {}
        if not self.icon_dir.is_dir():
            return files
        for p in sorted(self.icon_dir.iterdir()):
            if p.is_file() and p.suffix.lower() in ICON_EXTS:
                files.setdefault(p.stem.lower(), p.name)
        return files

    def _load(self) -> None:
        try:
            mtime = self.yaml_path.stat().st_mtime
        except OSError:
            self._map, self._mtime = {}, None
            return
        if self._mtime == mtime:
            return
        try:
            data = yaml.safe_load(self.yaml_path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            self._map, self._mtime = {}, mtime
            return

        files = self._available()
        mapping: dict[str, str] = {}
        for entry in (data.get("products") or []):
            if not isinstance(entry, dict):
                continue
            slug = str(entry.get("slug") or "").strip().lower()
            name = files.get(slug) or files.get(str(entry.get("fallback") or "").strip().lower())
            if not slug or not name:
                continue
            for alias in (entry.get("match") or []):
                key = normalize(alias)
                if key:
                    mapping.setdefault(key, name)
        self._map, self._mtime = mapping, mtime

    # ---------- 对外 ----------
    def resolve(self, product: str) -> str:
        """返回图标文件名（如 `nginx.ico`），查不到返回空串。"""
        self._load()
        return self._map.get(normalize(product), "")

    def decorate(self, rows: list[dict]) -> list[dict]:
        """给接口返回的行补 `product_icon` 字段。"""
        self._load()
        for row in rows:
            row["product_icon"] = self._map.get(normalize(row.get("product", "")), "")
        return rows

    @property
    def count(self) -> int:
        self._load()
        return len(set(self._map.values()))
