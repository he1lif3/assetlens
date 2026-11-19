"""容器健康检查：HTTP / HTTPS 都能探，免得开了 HTTPS 后 healthcheck 一直 unhealthy。"""
from __future__ import annotations

import os
import ssl
import sys
import urllib.request

def main() -> int:
    port = os.environ.get("ASSETLENS_PORT", "8766")
    urls = [os.environ.get("ASSETLENS_HEALTH_URL") or "",
            f"https://127.0.0.1:{port}/",
            f"http://127.0.0.1:{port}/"]
    ctx = ssl._create_unverified_context()   # 自签证书，本地探测不校验链
    for url in urls:
        if not url:
            continue
        try:
            urllib.request.urlopen(url, context=ctx, timeout=3).read(1)
            return 0
        except Exception:
            continue
    return 1


if __name__ == "__main__":
    sys.exit(main())
