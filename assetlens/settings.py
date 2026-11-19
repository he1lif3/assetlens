"""配置加载：config.yaml + 环境变量覆盖（便于容器部署不改文件）。"""
from __future__ import annotations

import os
from pathlib import Path

import yaml

BASE = Path(__file__).resolve().parent.parent


def _as_bool(raw: str) -> bool:
    return str(raw).strip().lower() not in ("0", "false", "no", "off", "")

# 环境变量 -> (配置段, 键, 类型转换)
ENV_MAP: dict[str, tuple[str, str, type]] = {
    "ASSETLENS_HOST": ("server", "host", str),
    "ASSETLENS_PORT": ("server", "port", int),
    "ASSETLENS_CONCURRENCY": ("scan", "concurrency", int),
    "ASSETLENS_CONNECT_TIMEOUT": ("scan", "connect_timeout", float),
    "ASSETLENS_BANNER_TIMEOUT": ("scan", "banner_timeout", float),
    "ASSETLENS_HTTP_TIMEOUT": ("scan", "http_timeout", float),
    "ASSETLENS_DEFAULT_PROFILE": ("scan", "default_profile", str),
    "ASSETLENS_MAX_PROBES": ("scan", "max_probes", int),
    "ASSETLENS_DB_PATH": ("database", "path", str),
    "ASSETLENS_FP_DIR": ("fingerprints", "dir", str),
    "ASSETLENS_DRIFT_OFFLINE_AFTER": ("drift", "offline_after", int),
    "ASSETLENS_CVE_ENABLED": ("cve", "enabled", _as_bool),
    "ASSETLENS_NVD_API_KEY": ("cve", "nvd_api_key", str),
    "ASSETLENS_CVE_INTERVAL": ("cve", "request_interval", float),
    "ASSETLENS_CVE_CACHE_HOURS": ("cve", "cache_hours", float),
    "ASSETLENS_CVE_MIN_SEVERITY": ("cve", "min_severity", str),
    "ASSETLENS_CVE_PROXY": ("cve", "proxy", str),
    "ASSETLENS_SCHEDULE_ENABLED": ("schedule", "enabled", _as_bool),
    "ASSETLENS_SCHEDULE_TICK": ("schedule", "tick_seconds", int),
    "ASSETLENS_SCHEDULE_CATCH_UP": ("schedule", "catch_up_minutes", int),
}

# SMTP 是三级结构 notify.smtp.*，单独走一组映射
SMTP_ENV_MAP: dict[str, tuple[str, type]] = {
    "ASSETLENS_SMTP_HOST": ("host", str),
    "ASSETLENS_SMTP_PORT": ("port", int),
    "ASSETLENS_SMTP_USERNAME": ("username", str),
    "ASSETLENS_SMTP_PASSWORD": ("password", str),
    "ASSETLENS_SMTP_FROM": ("from", str),
    "ASSETLENS_SMTP_STARTTLS": ("starttls", _as_bool),
}


def load_config() -> dict:
    path = BASE / "config.yaml"
    cfg: dict = {}
    if path.exists():
        try:
            cfg = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (yaml.YAMLError, OSError):
            cfg = {}

    for env_name, (section, key, caster) in ENV_MAP.items():
        raw = os.environ.get(env_name)
        if raw is None or raw == "":
            continue
        try:
            value = caster(raw)
        except (ValueError, TypeError):
            continue
        cfg.setdefault(section, {})[key] = value

    for env_name, (key, caster) in SMTP_ENV_MAP.items():
        raw = os.environ.get(env_name)
        if raw is None or raw == "":
            continue
        try:
            cfg.setdefault("notify", {}).setdefault("smtp", {})[key] = caster(raw)
        except (ValueError, TypeError):
            continue

    return cfg
