"""命令行入口：python -m assetlens serve|scan|fingerprints"""
from __future__ import annotations

import argparse
import asyncio
import sys

from .settings import BASE, load_config


def cmd_serve(args) -> None:
    import os
    import uvicorn
    from . import tlsconf

    cfg = load_config()
    server = cfg.get("server", {})
    ssl_cfg = server.get("ssl") or {}
    want_ssl = tlsconf.enabled(getattr(args, "ssl", None) if getattr(args, "ssl", None) is not None
                               else bool(ssl_cfg.get("enabled")))
    host = args.host or server.get("host", "0.0.0.0")
    port = args.port or int(server.get("port", 8766))

    cert_paths = None
    if want_ssl:
        cert_paths = tlsconf.ensure(BASE, ssl_cfg)
        if not cert_paths:
            print("[!] 没有可用证书，本次以 HTTP 启动")

    if not cert_paths:
        # 没有 HTTPS：保持原样，明文 HTTP 直接对外
        print(f"[*] AssetLens 即将启动：http://{host}:{port}/")
        uvicorn.run("assetlens.webapp:app", host=host, port=port, log_level="info")
        return

    # HTTPS：对外端口交给终结 TLS 的代理，内部 uvicorn 只监听回环端口的明文。
    # 代理解密后注入 X-Forwarded-For（真实客户端 IP），应用据此记录操作来源。
    import asyncio
    import ssl
    from . import redirect_proxy

    relay_port = int(os.environ.get("ASSETLENS_RELAY_PORT") or (port + 1))
    if relay_port == port:
        relay_port = port + 1
    relay_host = "127.0.0.1"
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(str(cert_paths[0]), str(cert_paths[1]))
    print(f"[*] AssetLens 即将启动：https://{host}:{port}/")
    print(f"[*] HTTP 访问 {host}:{port} 会自动 301 跳转到 HTTPS")
    print(f"[*] TLS 由对外代理终结并注入真实来源 IP（内部明文 -> {relay_host}:{relay_port}）")

    async def _run() -> None:
        # 内部 uvicorn 是明文；它信任代理注入的 X-Forwarded-For / X-Forwarded-Proto
        uv_config = uvicorn.Config(
            "assetlens.webapp:app", host=relay_host, port=relay_port,
            log_level="info", proxy_headers=True,
            forwarded_allow_ips="127.0.0.1",
        )
        uv_server = uvicorn.Server(uv_config)
        uv_task = asyncio.create_task(uv_server.serve())
        proxy_task = asyncio.create_task(
            redirect_proxy.serve(host, port, relay_host, relay_port, ssl_ctx)
        )
        # 任一服务退出（如 uvicorn 收到 SIGTERM 正常关闭），就把另一个也取消，
        # 保证容器 stop 时不会卡在代理的 serve_forever 上。
        done, pending = await asyncio.wait(
            {uv_task, proxy_task}, return_when=asyncio.FIRST_COMPLETED
        )
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        for task in done:
            exc = task.exception() if not task.cancelled() else None
            if exc:
                raise exc

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        pass


def cmd_scan(args) -> None:
    from .fingerprint import FingerprintLibrary
    from .port_profiles import PortProfiles
    from .targets import parse_ports, parse_targets

    cfg = load_config()
    fp_dir = BASE / cfg.get("fingerprints", {}).get("dir", "fingerprints")
    fp = FingerprintLibrary(fp_dir)
    profiles = PortProfiles(fp_dir / "profiles.yaml",
                            common_ports=fp.common_ports, web_ports=fp.web_ports,
                            catalog_ports=[int(p) for p in fp.ports.get("port_services", {})],
                            default=cfg.get("scan", {}).get("default_profile", "common"))
    db = Database(BASE / cfg.get("database", {}).get("path", "data/assets.db"))
    try:
        hosts = parse_targets(args.targets)
    except ValueError as exc:
        print(f"[!] {exc}")
        sys.exit(2)
    try:
        ports = parse_ports(args.ports or profiles.default,
                            {"common_ports": fp.common_ports, "web_ports": fp.web_ports},
                            profiles=profiles.by_id)
    except ValueError as exc:
        print(f"[!] 端口表达式错误: {exc}")
        sys.exit(2)
    if not hosts or not ports:
        print("[!] 目标或端口为空")
        sys.exit(2)

    scan_cfg = {
        "concurrency": args.concurrency,
        "connect_timeout": args.timeout,
        "banner_timeout": max(args.timeout, 2.0),
        "http_timeout": max(args.timeout + 1, 3.0),
        "banner_grab": True,
        "http_fingerprint": True,
    }

    def progress(p):
        if p["stage"] == "done":
            print(f"\n[+] {p['message']}")
        else:
            print(f"\r[*] {p['message']:<70}", end="", flush=True)

    summary = asyncio.run(run_scan(db, fp, hosts, ports, scan_cfg, progress=progress))
    print(f"\n[+] 扫描记录 ID: {summary['scan_id']}")
    print("[+] 用 'python -m assetlens serve' 启动 Web 看板查看资产")


def cmd_fingerprints(args) -> None:
    from .fingerprint import FingerprintLibrary
    from .port_profiles import PortProfiles
    from .probes import BINARY_PROBES
    fp_dir = BASE / "fingerprints"
    fp = FingerprintLibrary(fp_dir)
    profiles = PortProfiles(fp_dir / "profiles.yaml",
                            common_ports=fp.common_ports, web_ports=fp.web_ports,
                            catalog_ports=[int(p) for p in fp.ports.get("port_services", {})])
    files = sorted(p.name for p in fp_dir.glob("*.yaml"))
    print(f"端口映射: {len(fp.ports.get('port_services', {}))} 条")
    print(f"Web 指纹: {len(fp.http)} 条")
    print(f"服务指纹: {len(fp.services)} 条")
    print(f"默认端口: {len(fp.common_ports)} 个 | Web 端口: {len(fp.web_ports)} 个")
    print(f"二进制协议探针: {len(set(BINARY_PROBES.values()))} 种 / {len(BINARY_PROBES)} 个端口")
    print("端口集预设: " + ", ".join(f"{p['id']}({p['count']})" for p in profiles.meta()))
    print(f"规则文件: {len(files)} 个 -> {', '.join(files)}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="assetlens", description="内网资产梳理与展示")
    sub = parser.add_subparsers(dest="cmd")

    p_serve = sub.add_parser("serve", help="启动 Web 看板")
    p_serve.add_argument("--host")
    p_serve.add_argument("--port", type=int)
    p_serve.add_argument("--ssl", dest="ssl", action="store_true", default=None,
                         help="强制启用 HTTPS（自签证书，首次启动自动生成）")
    p_serve.add_argument("--no-ssl", dest="ssl", action="store_false",
                         help="强制使用 HTTP，忽略配置里的 ssl.enabled")
    p_serve.set_defaults(func=cmd_serve)

    p_scan = sub.add_parser("scan", help="命令行扫描")
    p_scan.add_argument("-t", "--targets", required=True,
                        help="IP / CIDR / 范围，多个用逗号分隔")
    p_scan.add_argument("-p", "--ports", default=None,
                        help="端口集预设 common|web|enterprise|audit|full 或自定义 22,80,443,8000-8100")
    p_scan.add_argument("--concurrency", type=int, default=250)
    p_scan.add_argument("--timeout", type=float, default=1.0)
    p_scan.set_defaults(func=cmd_scan)

    p_fp = sub.add_parser("fingerprints", help="查看指纹库统计")
    p_fp.set_defaults(func=cmd_fingerprints)

    args = parser.parse_args()
    if not hasattr(args, "func"):
        parser.print_help()
        return
    args.func(args)


if __name__ == "__main__":
    main()
