"""账号与权限：本地账号、口令哈希、会话令牌、角色。

两种运行模式（随「有没有账号」动态变化）：

- `none`  —— 还没有任何账号：单机免登录，所有请求按管理员处理
- `users` —— 有账号：用户名 + 口令登录，按角色授权

早期版本的共享访问令牌（X-Token / auth.token）入口已移除，登录只走用户名 + 口令。

角色只有三档，够用且不容易配错：

| 角色 | 能做什么 |
|---|---|
| `viewer` 只读 | 只看：资产、趋势、CVE、历史、导出 |
| `operator` 运维 | 只读 + 发起扫描、跑 CVE、改指纹、管定时任务 |
| `admin` 管理员 | 全部 + 账号管理、清空数据 |

口令用标准库 PBKDF2-HMAC-SHA256（无外部依赖），会话令牌只落库存哈希，泄库也拿不到可用令牌。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from collections import defaultdict

ROLES = ("viewer", "operator", "admin")
ROLE_RANK = {"viewer": 1, "operator": 2, "admin": 3}
ROLE_LABEL = {"viewer": "只读", "operator": "运维", "admin": "管理员"}

PBKDF2_ROUNDS = 240_000
SALT_BYTES = 16
MIN_PASSWORD = 8


# ---------- 口令 ----------
def hash_password(password: str) -> str:
    """`pbkdf2_sha256$轮数$盐$哈希`，盐随机，同一口令两次结果不同。"""
    salt = secrets.token_bytes(SALT_BYTES)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return "pbkdf2_sha256${}${}${}".format(
        PBKDF2_ROUNDS,
        base64.b64encode(salt).decode(),
        base64.b64encode(digest).decode(),
    )


def verify_password(password: str, stored: str) -> bool:
    """常数时间比较，避免按响应时间猜口令。"""
    try:
        algo, rounds, salt_b64, hash_b64 = (stored or "").split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(rounds))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest, expected)


def password_problem(password: str) -> str:
    """返回不合规原因，合规返回空串。弱口令只拦长度和白名单式的常见口令。"""
    pw = str(password or "")
    if len(pw) < MIN_PASSWORD:
        return f"口令至少 {MIN_PASSWORD} 位"
    if len(pw) > 128:
        return "口令不要超过 128 位"
    if pw.lower() in _WEAK:
        return "这个口令太常见了，换一个"
    if pw.isdigit() or pw.isalpha():
        return "口令里最好同时有字母和数字"
    return ""


_WEAK = {
    "password", "password1", "passw0rd", "12345678", "123456789", "1234567890",
    "admin123", "administrator", "qwertyui", "abc12345", "assetlens", "88888888",
    "11111111", "p@ssw0rd", "iloveyou", "admin@123", "root1234",
}


# ---------- 会话 ----------
def new_session_token() -> str:
    """32 字节随机令牌，只在下发时出现一次，库里存 sha256。"""
    return secrets.token_urlsafe(32)


def hash_session(token: str) -> str:
    return hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()


def role_of(user: dict | None) -> str:
    role = str((user or {}).get("role") or "viewer").lower()
    return role if role in ROLE_RANK else "viewer"


def can(role: str, need: str) -> bool:
    return ROLE_RANK.get(role, 0) >= ROLE_RANK.get(need, 99)


# ---------- 登录失败节流 ----------
class LoginThrottle:
    """同一 IP + 用户名 5 分钟内失败 5 次，锁 5 分钟。

    纯内存，重启即清空 —— 内网工具够用，也避免引入 Redis。
    """

    def __init__(self, limit: int = 5, window: float = 300.0, lockout: float = 300.0):
        self.limit = limit
        self.window = window
        self.lockout = lockout
        self._fails: dict[str, list[float]] = defaultdict(list)
        self._until: dict[str, float] = {}

    @staticmethod
    def _key(username: str, ip: str) -> str:
        return f"{(username or '').strip().lower()}@{(ip or '')}"

    def blocked(self, username: str, ip: str) -> int:
        """还剩多少秒解锁；0 表示可以尝试。"""
        key = self._key(username, ip)
        until = self._until.get(key, 0.0)
        left = int(until - time.monotonic())
        if left > 0:
            return left
        if until:
            self._until.pop(key, None)
            self._fails.pop(key, None)
        return 0

    def fail(self, username: str, ip: str) -> None:
        key = self._key(username, ip)
        now = time.monotonic()
        marks = [t for t in self._fails[key] if now - t < self.window]
        marks.append(now)
        self._fails[key] = marks
        if len(marks) >= self.limit:
            self._until[key] = now + self.lockout

    def reset(self, username: str, ip: str) -> None:
        key = self._key(username, ip)
        self._fails.pop(key, None)
        self._until.pop(key, None)
