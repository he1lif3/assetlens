#!/usr/bin/env python3
"""从厂商官网抓产品图标，落到 web/static/product-icons/。

用途：资产清单里「同一产品有的有图标、有的没有」很难看。目标站点抓不到的
favicon 用产品官方图标兜底，所以这份图标库要随镜像一起分发（内网不联外网）。

用法：
    python tools/fetch_product_icons.py            # 抓缺的
    python tools/fetch_product_icons.py --force    # 全部重抓

图标来源写进 fingerprints/product_icons.yaml 的 source 字段，便于审计来源。
只接受 ICO/PNG/GIF/JPEG，SVG 一律不收（可内嵌脚本）。
"""
from __future__ import annotations

import argparse
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "web" / "static" / "product-icons"
UA = "Mozilla/5.0 (compatible; AssetLens/0.8 product-icon fetcher)"
MAX = 256 * 1024

# slug -> (官网图标地址, 依次尝试的备用地址)
CATALOG: dict[str, list[str]] = {
    # --- 本次盘点里出现最多的 ---
    "nginx": ["https://nginx.org/favicon.ico"],
    "apache": ["https://www.apache.org/favicon.ico"],
    "openssh": ["https://www.openssh.com/favicon.ico", "https://www.openssh.com/"],
    "samba": ["https://www.samba.org/favicon.ico"],
    "redis": ["https://redis.io/favicon.ico"],
    "postgresql": ["https://www.postgresql.org/favicon.ico"],
    "mysql": ["https://www.mysql.com/favicon.ico"],
    "microsoft": ["https://www.microsoft.com/favicon.ico"],
    "tomcat": ["https://tomcat.apache.org/favicon.ico"],
    "openresty": ["https://openresty.org/favicon.ico"],
    "uvicorn": ["https://www.uvicorn.org/favicon.ico"],
    "gunicorn": ["https://gunicorn.org/favicon.ico"],
    "jetty": ["https://jetty.org/favicon.ico"],
    "jira": ["https://www.atlassian.com/favicon.ico"],
    "spring": ["https://spring.io/favicon.ico"],
    "kubernetes": ["https://kubernetes.io/favicon.ico"],
    "elastic": ["https://www.elastic.co/favicon.ico"],
    "rabbitmq": ["https://www.rabbitmq.com/favicon.ico"],
    "minio": ["https://min.io/favicon.ico"],
    "zabbix": ["https://www.zabbix.com/favicon.ico"],
    "filezilla": ["https://filezilla-project.org/favicon.ico"],
    "synology": ["https://www.synology.com/favicon.ico"],
    "dlink": ["https://www.dlink.com/favicon.ico"],
    "php": ["https://www.php.net/favicon.ico"],
    "weaver": ["https://www.weaver.com.cn/favicon.ico"],
    # --- 常见 Web 应用 / 中间件 ---
    "jenkins": ["https://www.jenkins.io/favicon.ico"],
    "gitlab": ["https://about.gitlab.com/favicon.ico"],
    "gitea": ["https://about.gitea.com/favicon.ico", "https://gitea.io/favicon.ico"],
    "grafana": ["https://grafana.com/favicon.ico"],
    "prometheus": ["https://prometheus.io/favicon.ico"],
    "phpmyadmin": ["https://www.phpmyadmin.net/favicon.ico"],
    "harbor": ["https://goharbor.io/favicon.ico"],
    "nexus": ["https://www.sonatype.com/favicon.ico"],
    "sonarqube": ["https://www.sonarsource.com/favicon.ico"],
    "jumpserver": ["https://www.jumpserver.org/favicon.ico"],
    "confluence": ["https://www.atlassian.com/favicon.ico"],
    "weblogic": ["https://www.oracle.com/favicon.ico"],
    "wildfly": ["https://www.wildfly.org/favicon.ico"],
    "kibana": ["https://www.elastic.co/favicon.ico"],
    # --- 语言 / 框架 ---
    "python": ["https://www.python.org/favicon.ico"],
    "nodejs": ["https://nodejs.org/favicon.ico"],
    "django": ["https://www.djangoproject.com/favicon.ico"],
    "flask": ["https://flask.palletsprojects.com/favicon.ico"],
    "fastapi": ["https://fastapi.tiangolo.com/favicon.ico"],
    "php-lang": ["https://www.php.net/favicon.ico"],
    # --- CMS ---
    "wordpress": ["https://wordpress.org/favicon.ico"],
    "drupal": ["https://www.drupal.org/favicon.ico"],
    "joomla": ["https://www.joomla.org/favicon.ico"],
    "dedecms": ["https://www.dedecms.com/favicon.ico"],
    "discuz": ["https://www.discuz.net/favicon.ico"],
    "typecho": ["https://typecho.org/favicon.ico"],
    # --- 网络设备 ---
    "hikvision": ["https://www.hikvision.com/favicon.ico"],
    "dahua": ["https://www.dahuasecurity.com/favicon.ico"],
    "h3c": ["https://www.h3c.com/favicon.ico"],
    "huawei": ["https://www.huawei.com/favicon.ico"],
    "tplink": ["https://www.tp-link.com/favicon.ico"],
    "ruijie": ["https://www.ruijie.com.cn/favicon.ico"],
    "cisco": ["https://www.cisco.com/favicon.ico"],
    "fortinet": ["https://www.fortinet.com/favicon.ico"],
    "sangfor": ["https://www.sangfor.com.cn/favicon.ico"],
    "vnc": ["https://www.realvnc.com/favicon.ico"],
    "postfix": ["https://www.postfix.org/favicon.ico"],
    "httpd": ["https://httpd.apache.org/favicon.ico"],
    "lighttpd": ["https://www.lighttpd.net/favicon.ico"],
    "caddy": ["https://caddyserver.com/favicon.ico"],
}


def sniff(data: bytes) -> str:
    head = data[:16]
    if head[:4] == b"\x00\x00\x01\x00":
        return "ico"
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if head[:2] == b"\xff\xd8":
        return "jpg"
    if head.lstrip()[:5].lower() == b"<html" or head.lstrip()[:5].lower() == b"<!doc":
        return ""      # 站点把 404 页面当图标返回
    return ""


def fetch(url: str) -> tuple[bytes, str] | None:
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "image/*,*/*;q=0.8"})
    try:
        with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
            data = r.read(MAX + 1)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
        print(f"    ! {url} -> {exc}")
        return None
    if len(data) > MAX or len(data) < 16:
        print(f"    ! {url} -> 体积异常 {len(data)}")
        return None
    ext = sniff(data)
    if not ext:
        print(f"    ! {url} -> 不是位图（可能是 HTML 页面）")
        return None
    return data, ext


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="已存在的也重抓")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)

    ok = skip = fail = 0
    for slug, urls in CATALOG.items():
        existing = list(OUT.glob(slug + ".*"))
        if existing and not args.force:
            skip += 1
            continue
        print(f"  {slug}")
        got = None
        for url in urls:
            got = fetch(url)
            if got:
                break
        if not got:
            fail += 1
            continue
        data, ext = got
        for old in existing:
            old.unlink()
        (OUT / f"{slug}.{ext}").write_bytes(data)
        print(f"    + {slug}.{ext}  {len(data)}B")
        ok += 1

    total = len(CATALOG)
    print(f"\n完成：新抓 {ok} / 已存在跳过 {skip} / 失败 {fail}（共 {total} 个产品）")
    print(f"输出目录：{OUT}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
