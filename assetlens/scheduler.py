"""定时扫描计划的频率计算与描述。

只做时间运算，不依赖数据库/网络，前端预览与后端调度共用同一套逻辑，
避免「页面说 02:00、实际 03:00 才跑」这类对不上的问题。

调度本身跑在 webapp 的常驻协程里（进程内调度），不依赖外部 cron 或系统 crontab：
  - 容器重启后按库里存的 next_run_at 继续
  - 默认不补跑错过太久的轮次，避免停机一天后开机瞬间连扫十几轮
"""
from __future__ import annotations

from datetime import datetime, timedelta

MODES = ("daily", "weekly", "interval")
WEEK_LABELS = {1: "一", 2: "二", 3: "三", 4: "四", 5: "五", 6: "六", 7: "日"}

MIN_INTERVAL = 5            # 最短 5 分钟，避免误配成每分钟扫一遍
MAX_INTERVAL = 30 * 24 * 60  # 最长 30 天


def parse_hhmm(text: str) -> tuple[int, int]:
    raw = str(text or "").strip()
    try:
        hh, mm = raw.split(":")
        hour, minute = int(hh), int(mm)
    except (ValueError, AttributeError):
        raise ValueError("时间格式应为 HH:MM（例如 02:00）")
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError("时间需在 00:00 - 23:59 之间")
    return hour, minute


def parse_weekdays(raw) -> list[int]:
    """1=周一 … 7=周日（与 Python isoweekday 一致）。"""
    parts = raw if isinstance(raw, (list, tuple)) else str(raw or "").replace("，", ",").split(",")
    days: list[int] = []
    for part in parts:
        token = str(part).strip()
        if not token:
            continue
        try:
            day = int(token)
        except ValueError:
            raise ValueError("星期取值应为 1-7")
        if not 1 <= day <= 7:
            raise ValueError("星期取值应为 1-7（1 = 周一）")
        if day not in days:
            days.append(day)
    return sorted(days) or [1, 2, 3, 4, 5]


def normalize(payload: dict) -> dict:
    """校验并归一化频率字段，非法时抛 ValueError（由 API 转成 400）。"""
    mode = str(payload.get("mode") or "daily").strip().lower()
    if mode not in MODES:
        raise ValueError("频率类型只能是 daily / weekly / interval")

    at_time = str(payload.get("at_time") or "02:00").strip() or "02:00"
    interval_raw = payload.get("interval_minutes", 360)
    try:
        interval = int(interval_raw)
    except (TypeError, ValueError):
        raise ValueError("间隔分钟数必须是数字")
    if not MIN_INTERVAL <= interval <= MAX_INTERVAL:
        raise ValueError(f"间隔需在 {MIN_INTERVAL} 分钟到 {MAX_INTERVAL // 1440} 天之间")

    # 非 interval 模式也要校验时间，避免存进去一个非法值到执行时才炸
    parse_hhmm(at_time)
    return {
        "mode": mode,
        "at_time": at_time if mode != "interval" else "02:00",
        "weekdays": ",".join(str(d) for d in parse_weekdays(payload.get("weekdays"))),
        "interval_minutes": interval,
    }


def describe(mode: str, at_time: str = "02:00",
             weekdays="1,2,3,4,5", interval_minutes: int = 1440) -> str:
    mode = str(mode or "daily").lower()
    if mode == "interval":
        minutes = max(1, int(interval_minutes or 60))
        if minutes % 1440 == 0:
            return f"每 {minutes // 1440} 天"
        if minutes % 60 == 0:
            return f"每 {minutes // 60} 小时"
        return f"每 {minutes} 分钟"
    if mode == "weekly":
        days = [WEEK_LABELS.get(d, str(d)) for d in parse_weekdays(weekdays)]
        return f"每周{'、'.join(days)} {at_time}"
    return f"每天 {at_time}"


def compute_next_run(mode: str, at_time: str = "02:00", weekdays="1,2,3,4,5",
                     interval_minutes: int = 1440,
                     base: datetime | None = None) -> str:
    """返回下一次执行时间（本地时间，ISO 秒级）。"""
    base = base or datetime.now()
    mode = str(mode or "daily").lower()

    if mode == "interval":
        minutes = max(MIN_INTERVAL, int(interval_minutes or 60))
        return (base + timedelta(minutes=minutes)).replace(microsecond=0).isoformat()

    hour, minute = parse_hhmm(at_time)
    if mode == "weekly":
        days = parse_weekdays(weekdays)
        for offset in range(0, 8):
            cand = (base + timedelta(days=offset)).replace(
                hour=hour, minute=minute, second=0, microsecond=0)
            if cand > base and cand.isoweekday() in days:
                return cand.isoformat()

    # daily：今天这个点过了就顺延到明天
    cand = base.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if cand <= base:
        cand += timedelta(days=1)
    return cand.isoformat()


def humanize(next_run: str | None, now: datetime | None = None) -> str:
    """把 next_run_at 变成「2 小时 15 分后」这种一眼能读的剩余时间。"""
    if not next_run:
        return "未排期"
    try:
        target = datetime.fromisoformat(str(next_run))
    except (ValueError, TypeError):
        return "未排期"
    delta = (target - (now or datetime.now())).total_seconds()
    if delta <= 0:
        return "即将执行"
    if delta < 3600:
        return f"{int(delta // 60)} 分钟后"
    if delta < 86400:
        return f"{int(delta // 3600)} 小时 {int(delta % 3600 // 60)} 分后"
    return f"{int(delta // 86400)} 天 {int(delta % 86400 // 3600)} 小时后"
