"""消息推送渠道：企业微信 / 钉钉 / 飞书 / Teams 群机器人 + 微信(Server酱/PushPlus) + 通用 Webhook + 邮件。

设计边界：
  - 只做「把格式化好的文本送出内网」，不解析回执内容、不重试刷屏；
  - 平台返回的 HTTP 200 但 errcode != 0 也算失败，写进历史方便排查；
  - 签名算法按各群机器人官方文档实现，secret 只存在数据库里，不写日志；
  - 微信走公众号转发服务（Server酱/PushPlus），不做个人号 hook，规避封号风险。
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import smtplib
import time
import urllib.parse
from email.message import EmailMessage

import aiohttp

CHANNEL_TYPES = ("webhook", "wecom", "dingtalk", "feishu", "teams",
                 "serverchan", "pushplus", "email")
TYPE_LABEL = {
    "webhook": "通用 Webhook",
    "wecom": "企业微信机器人",
    "dingtalk": "钉钉机器人",
    "feishu": "飞书机器人",
    "teams": "Microsoft Teams 群组",
    "serverchan": "微信 · Server酱",
    "pushplus": "微信 · PushPlus",
    "email": "邮件 (SMTP)",
}


def _hmac_b64(secret: str, text: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), text.encode("utf-8"), hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def _join_query(url: str, params: str) -> str:
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}{params}"


def _wecom_url(url: str, secret: str) -> str:
    if not secret:
        return url
    ts = str(int(time.time()))
    sign = hashlib.sha256(f"{ts}\n{secret}".encode("utf-8")).hexdigest()
    return _join_query(url, f"timestamp={ts}&msg_signature={sign}")


def _dingtalk_url(url: str, secret: str) -> str:
    if not secret:
        return url
    ts = str(int(time.time() * 1000))
    sign = _hmac_b64(secret, f"{ts}\n{secret}")
    return _join_query(url, f"timestamp={ts}&sign={urllib.parse.quote(sign)}")


def _teams_theme(content: str) -> tuple[str, str]:
    """按内容里的级别关键词给 Teams 卡片上色：返回 (adaptive_color, theme_hex)。"""
    t = (content or "").lower()
    if any(k in t for k in ("严重", "critical", "kev")):
        return "Attention", "A4262C"        # 红
    if any(k in t for k in ("高危", "high")):
        return "Warning", "D83B01"          # 橙
    if any(k in t for k in ("中危", "medium")):
        return "Warning", "F2A900"          # 黄
    if any(k in t for k in ("新发现资产", "asset")):
        return "Good", "107C10"             # 绿
    return "Accent", "0078D4"               # 蓝（默认）


def _teams_payload(url: str, title: str, markdown: str) -> dict:
    """构造 Teams 消息体。

    新式的 Workflows / webhookb2 / Power Automate 收 Adaptive Card 信封；
    老式 outlook.office.com/webhook 收 MessageCard。按 URL 自动判断。
    """
    color, hex_color = _teams_theme(title + "\n" + markdown)
    legacy = ("outlook.office.com/webhook" in url.lower()
              and "webhookb2" not in url.lower())
    if legacy:
        return {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": hex_color,
            "summary": title[:120],
            "sections": [{"activityTitle": title[:120],
                          "text": markdown[:4000], "markdown": True}],
        }
    return {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": None,
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": [
                    {"type": "TextBlock", "text": title[:200], "wrap": True,
                     "size": "Medium", "weight": "Bolder", "color": color},
                    {"type": "TextBlock", "text": markdown[:4000], "wrap": True},
                ],
            },
        }],
    }


def build_payload(channel: dict, title: str, text: str,
                  markdown: str) -> tuple[str, dict, dict]:
    """返回 (最终 URL, headers, JSON body)。"""
    typ = str(channel.get("type") or "webhook")
    url = str(channel.get("url") or "").strip()
    secret = str(channel.get("secret") or "").strip()

    if typ == "wecom":
        return _wecom_url(url, secret), {}, {
            "msgtype": "markdown", "markdown": {"content": markdown[:4096]}}
    if typ == "dingtalk":
        return _dingtalk_url(url, secret), {}, {
            "msgtype": "markdown",
            "markdown": {"title": title[:120], "text": markdown[:4096]}}
    if typ == "feishu":
        # 飞书自定义机器人：text 最稳；markdown 放正文里也能可读地渲染
        body = {"msg_type": "text", "content": {"text": f"{title}\n\n{text}"[:4096]}}
        if secret:
            ts = str(int(time.time()))
            body["timestamp"] = ts
            body["sign"] = _hmac_b64(secret, f"{ts}\n{secret}")
        return url, {}, body
    if typ == "teams":
        return url, {}, _teams_payload(url, title, markdown)
    if typ == "serverchan":
        # Server酱 Turbo：URL 里带 sendkey（形如 .../SCTxxx.send）
        body = {"title": title[:120], "desp": markdown[:8000]}
        return url, {}, body
    if typ == "pushplus":
        # PushPlus：token 可放 secret 或 URL；template=markdown 走 Markdown 渲染
        body = {"token": secret, "title": title[:120],
                "content": markdown[:10000], "template": "markdown"}
        return url, {}, body
    # webhook / 未知类型：统一结构，方便对接自建网关、SOAR、日志平台
    return url, {}, {"title": title, "text": text, "markdown": markdown}


async def _post(url: str, headers: dict, body: dict,
                ok_codes=(0, "0", None)) -> tuple[bool, str]:
    timeout = aiohttp.ClientTimeout(total=12)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.post(url, json=body, headers=headers) as resp:
            raw = await resp.text()
            if resp.status >= 400:
                return False, f"HTTP {resp.status}: {raw[:200]}"
            # 群机器人大多用 200 + errcode 表示业务失败，必须检查
            try:
                data = json.loads(raw)
                if isinstance(data, dict):
                    code = data.get("errcode", data.get("code", 0))
                    if code not in ok_codes:
                        msg = data.get("errmsg") or data.get("msg") or ""
                        return False, f"平台返回 {code}: {msg}"[:300]
            except (ValueError, TypeError):
                pass
            return True, "ok"


def _send_email_sync(smtp: dict, recipients: list[str],
                     title: str, text: str) -> None:
    host = str(smtp.get("host") or "")
    if not host:
        raise ValueError("未配置 notify.smtp.host")
    port = int(smtp.get("port") or 25)
    user = str(smtp.get("username") or "")
    password = str(smtp.get("password") or "")
    sender = str(smtp.get("from") or user or f"assetlens@{host}")
    starttls = smtp.get("starttls", True)
    if isinstance(starttls, str):
        starttls = starttls.strip().lower() not in ("0", "false", "no", "off")

    msg = EmailMessage()
    msg["Subject"] = title
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(text)

    # 465 是隐式 TLS（SMTPS），必须一上来就用 SMTP_SSL；
    # 其它端口（25/587/2525）用明文连接，需要时再 STARTTLS。
    implicit_tls = (port == 465)
    if implicit_tls:
        client = smtplib.SMTP_SSL(host, port, timeout=12)
        use_starttls = False
    else:
        client = smtplib.SMTP(host, port, timeout=12)
        use_starttls = starttls
    with client:
        client.ehlo()
        if use_starttls:
            client.starttls()
            client.ehlo()          # STARTTLS 后必须重新 EHLO，否则拿不到 AUTH
        # 服务器宣告 AUTH 才登录；否则按匿名中继处理（内网 relay 常见），
        # 直接投递。若服务器其实需要认证，send_message 会带出真实拒绝原因。
        if user and client.has_extn("auth"):
            client.login(user, password)
        client.send_message(msg)


async def send(channel: dict, title: str, text: str, markdown: str,
               smtp: dict | None = None) -> tuple[bool, str]:
    """发送一条消息，返回 (是否成功, 说明)。任何异常都收敛成失败结果。"""
    typ = str(channel.get("type") or "webhook")
    try:
        if typ == "email":
            recipients = [x.strip() for x in str(channel.get("recipients") or "")
                          .replace("，", ",").split(",") if x.strip()]
            if not recipients:
                return False, "未配置收件人"
            # 邮件渠道自带 SMTP 配置优先（每个渠道可不同邮箱），没有则回退全局 config.yaml
            own = channel.get("smtp_config")
            if isinstance(own, str):
                try:
                    own = json.loads(own or "{}")
                except (ValueError, TypeError):
                    own = {}
            if isinstance(own, dict) and str(own.get("host") or "").strip():
                smtp = own
            if not smtp or not str(smtp.get("host") or "").strip():
                return False, "未配置 SMTP 服务器（请在渠道里填写或配置 notify.smtp）"
            await asyncio.to_thread(_send_email_sync, smtp, recipients, title, text)
            return True, "ok"

        url, headers, body = build_payload(channel, title, text, markdown)
        if not url.startswith(("http://", "https://")):
            return False, "Webhook 地址不合法"
        # PushPlus 成功码是 200，Server酱/群机器人是 0
        ok_codes = (0, "0", 200, "200", None) if typ == "pushplus" else (0, "0", None)
        return await _post(url, headers, body, ok_codes)
    except asyncio.CancelledError:
        raise
    except Exception as exc:                              # noqa: BLE001
        return False, str(exc)[:300]
