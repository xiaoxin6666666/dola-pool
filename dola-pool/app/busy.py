# -*- coding: utf-8 -*-
"""「这个号现在谁在用」——**全项目唯一的一本占用账**。

★ 为什么必须有（用户 2026-10-04：「测活和登录好像有冲突啊，那会不会和视频任务也有冲突」）：

  这个项目里**同一时刻只能有一个浏览器占着某个号的 profile**：
  浏览器是 `--user-data-dir=app/accounts/<邮箱>/profile` 启动的，而 Chromium 有个硬规则 ——
  **同一个 user-data-dir 的第二个实例会把自己的命令行交给第一个实例然后自己退出**，
  新实例的调试端口永远等不到。于是：

    · 登录 和 测活 同时上同一个号 → 后一个"起不来"（或把前一个的窗口搞乱）；
    · 出片 和 测活 同时上同一个号 → 同上，而且出片的 UI 操作会被测活的导航打断。

  以前只有出片那边有一张 `video.busy_map()`，测活只是"顺手看一眼"它，
  登录那条路**完全没有检查** —— 所以冲突会真发生。

  现在：三条路（login / alive / video）都要先在这里 `acquire()` 拿到这个号，
  拿不到就别开工，并把"谁在用、什么时候开始用的"原样报给用户。

用法：\n
    r = busy.acquire(account_key, "alive", note="面板点测活")
    if not r["ok"]:
        return {"ok": False, "skipped": True, "note": r["why"]}
    try:
        ... 干活 ...
    finally:
        busy.release(account_key, "alive")
"""
import threading
import time

_LOCK = threading.Lock()
# account_key -> {"who": "login|alive|video", "since": ts, "note": "…"}
_USING: dict = {}

WHO_CN = {"login": "登录", "alive": "测活", "video": "出片", "take_ck": "导 CK",
          "view": "看窗口"}


def _label(who: str) -> str:
    return WHO_CN.get(str(who or ""), str(who or "别的任务"))


def who(key: str) -> dict:
    """这个号现在被谁占着（没占就返回 {}）。"""
    with _LOCK:
        d = _USING.get(str(key or ""))
        return dict(d) if d else {}


def uses(key: str) -> set:
    """这个号现在被哪些人占着（正常只有一个）。"""
    d = who(key)
    return {d["who"]} if d else set()


def all_() -> dict:
    with _LOCK:
        return {k: dict(v) for k, v in _USING.items()}


def holders(keys=None) -> dict:
    """只报"有人在用"的那些号：{account_key: {who, since, note, sec}}。"""
    out = {}
    now = time.time()
    for k, v in all_().items():
        if keys is not None and k not in set(keys):
            continue
        out[k] = {**v, "sec": max(0.0, now - float(v.get("since") or now)),
                  "who_cn": _label(v.get("who"))}
    return out


def acquire(key: str, who: str, note: str = "") -> dict:
    """抢这个号。返回 {ok, why, held}（held = 别人占着的记录，拿不到时才有）。"""
    key = str(key or "").strip()
    if not key:
        return {"ok": False, "why": "没有账号 key", "held": {}}
    with _LOCK:
        cur = _USING.get(key)
        if cur:
            sec = max(0.0, time.time() - float(cur.get("since") or time.time()))
            held = dict(cur)
            held["sec"] = sec
            return {
                "ok": False, "held": held,
                "why": ("这个号现在正被「%s」用着（%s开始，已经 %.0f 秒%s）"
                        "—— 同一个号不能同时开两个浏览器：Chromium 只认第一个实例，"
                        "后开的那个起不来（或者把前一个的窗口搞乱）。"
                        "等它跑完再试。"
                        % (_label(cur.get("who")), _hhmm(cur.get("since")), sec,
                           "：" + str(cur.get("note")) if cur.get("note") else "")),
            }
        _USING[key] = {"who": str(who or ""), "since": time.time(),
                       "note": str(note or "")[:200]}
    return {"ok": True, "why": "", "held": {}}


def release(key: str, who: str = "") -> bool:
    """放号。who 传了的话，只有确实是它占的才放（防止误放别人的）。"""
    key = str(key or "").strip()
    if not key:
        return False
    with _LOCK:
        cur = _USING.get(key)
        if not cur:
            return False
        if who and cur.get("who") != who:
            return False
        _USING.pop(key, None)
        return True


def clear() -> int:
    with _LOCK:
        n = len(_USING)
        _USING.clear()
        return n


def _hhmm(ts) -> str:
    try:
        return time.strftime("%H:%M:%S", time.localtime(float(ts)))
    except Exception:
        return "?"
