# -*- coding: utf-8 -*-
"""脸书账号库：把 Facebook 账号信息**独立存一份**，不和 dola 账号文件夹绑死。

为什么要单独一份（用户 2026-10-13 要求）：
  · 现在 CK 交割（API 取走）默认会**连账号文件夹一起删** —— 脸书的
    UID / 密码 / 2FA / Cookie / Token 就跟着没了，这个号再也复用不了；
  · 用户要的是：dola 登录成功后把脸书资料存进这个库；之后按**自定义天数**
    倒计时，到期了**再拿同一个脸书号去登一次 dola**（拿一份新的 CK）；
  · 提取 CK 只交割 dola 的 CK，**不许删这里的脸书账号信息**。

存储：`app/fb_accounts.json`（一个 JSON 文件，键是脸书 UID）。
  ★ 不放进账号文件夹：账号文件夹会被交割删掉，而这份要活得比它久。
  ★ 明文保存（密码/2FA/Cookie/Token）——和 `facebook.login.json` 同一安全等级：
    只在本机、`settings.json` 那套不进 zip 的规则同样适用（见 pack_for_aws 忽略表）。
"""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import config

POOL_FILE = config.BASE_DIR / "fb_accounts.json"
LOCK = threading.RLock()

# 库里保存的字段（其它一律不落盘，避免把无关的临时字段带进来）
KEEP_FIELDS = ("uid", "password", "two_factor_secret", "two_factor_code",
               "contact_email", "cookies", "token", "note", "source",
               # ★ 商城发货的那一整行（含 2FA 段）——复制/导出用它才是字节一致
               "raw_line")


def _load() -> dict:
    try:
        data = json.loads(POOL_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    items = data.get("items")
    if isinstance(items, dict):
        return items
    return {}


def _save(items: dict) -> None:
    payload = {"updated_at": time.time(), "items": items}
    try:
        tmp = POOL_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        tmp.replace(POOL_FILE)
    except Exception:
        POOL_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                             encoding="utf-8")


def _clean(row: dict) -> dict:
    out = {}
    for k in KEEP_FIELDS:
        if k in row and row[k] is not None:
            out[k] = row[k]
    out["uid"] = str(out.get("uid") or "").strip()
    return out


def cookie_string(cookies: list) -> str:
    """把 cookie 列表拼回 `a=1;b=2` 那种字符串（发货格式里就是这东西）。"""
    parts = []
    for c in cookies or []:
        name = (c or {}).get("name")
        if not name:
            continue
        parts.append("%s=%s" % (name, (c or {}).get("value") or ""))
    return ";".join(parts)


def format_line(rec: dict) -> str:
    """按发货格式拼回一行：`UID|密码|2FA|||cookie|token`（解析器认这个形状）。

    ★ 有原始行（`raw_line`）就**原样返回** —— 用户 2026-10-13：
      "要保存脸书的所有发货信息"。商城给的那一行里可能还有我们没建模的字段，
      重新拼会丢东西；原样吐出来才对得上。
    """
    raw = (rec.get("raw_line") or "").strip()
    if raw:
        return raw
    uid = str(rec.get("uid") or "")
    pwd = rec.get("password") or ""
    two = rec.get("two_factor_secret") or rec.get("two_factor_code") or ""
    ck = cookie_string(rec.get("cookies") or [])
    token = rec.get("token") or ""
    if token:
        return "%s|%s|%s|||%s|%s" % (uid, pwd, two, ck, token)
    return "%s|%s|%s|||%s" % (uid, pwd, two, ck)


def upsert(row: dict, source: str = "", last_dola_login_at: float | None = None,
           count_login: bool = False) -> dict:
    """把一条脸书记录写进库（按 uid 合并，不覆盖已有密钥/令牌）。

    ★ 不覆盖原则：交割时账号文件夹里那份可能只剩 cookie，而库里已经有
      2FA 密钥/Token —— 一律"新的非空才覆盖"，避免把好数据冲成空的。
    """
    # 解析器给的是 `raw`，库里叫 `raw_line`（统一一下，别两套名字）
    if not row.get("raw_line") and row.get("raw"):
        row = dict(row, raw_line=row.get("raw"))
    rec = _clean(row)
    uid = rec.get("uid")
    if not uid:
        return {}
    with LOCK:
        items = _load()
        old = items.get(uid) or {}
        now = time.time()
        merged = dict(old)
        for k, v in rec.items():
            if k in ("uid", "note", "source"):
                continue
            if v not in ("", None, [], {}):
                merged[k] = v
            elif k not in merged:
                merged[k] = v
        merged["uid"] = uid
        merged["source"] = source or old.get("source") or ""
        merged["saved_at"] = old.get("saved_at") or now
        merged["updated_at"] = now
        if last_dola_login_at:
            merged["last_dola_login_at"] = float(last_dola_login_at)
        if count_login:
            merged["dola_login_count"] = int(old.get("dola_login_count") or 0) + 1
        else:
            merged.setdefault("dola_login_count", int(old.get("dola_login_count") or 0))
        items[uid] = merged
        _save(items)
        return merged


def from_login_record(rec: dict) -> dict:
    """把账号文件夹里的 `facebook.login.json` 转成库里的形状。"""
    if not rec or rec.get("provider") != "facebook":
        return {}
    return _clean({
        "uid": rec.get("uid"),
        "password": rec.get("password") or "",
        "two_factor_secret": rec.get("two_factor_secret") or "",
        "two_factor_code": rec.get("two_factor_code") or "",
        "contact_email": rec.get("email") or "",
        "cookies": rec.get("cookies") or [],
        "token": rec.get("token") or "",
        "raw_line": rec.get("raw_line") or "",
    })


def save_from_account(account_key: str, source: str = "",
                      last_dola_login_at: float | None = None,
                      count_login: bool = False) -> dict:
    """从账号文件夹读脸书资料入（找不到就返回 {}）—— 失败也不能影响主流程。"""
    try:
        import accounts
        rec = accounts.load_login_record(account_key)
    except Exception:
        return {}
    row = from_login_record(rec)
    if not row:
        return {}
    return upsert(row, source=source, last_dola_login_at=last_dola_login_at,
                  count_login=count_login)


def saved_after_login(account_key: str) -> dict:
    """dola 登录成功后的收尾：把脸书资料入（或更新）库 + 开始算倒计时。

    ★ 用户原话："当登录成功 dola 之后就保存" —— 就是这个入口。
    """
    row = save_from_account(account_key, source="dola_login")
    if not row:
        return {}
    return mark_dola_login(row.get("uid"), ok=True)


def mark_dola_login(uid: str, ok: bool = True) -> dict:
    """记一次「拿这个脸书号去登了 dola」——倒计时从这里开始算。"""
    uid = str(uid or "").strip()
    if not uid:
        return {}
    with LOCK:
        items = _load()
        rec = items.get(uid)
        if not rec:
            return {}
        now = time.time()
        rec["last_dola_login_at"] = now
        rec["last_dola_ok"] = bool(ok)
        rec["dola_login_count"] = int(rec.get("dola_login_count") or 0) + 1
        rec["updated_at"] = now
        items[uid] = rec
        _save(items)
        return rec


def get(uid: str) -> dict:
    with LOCK:
        return _load().get(str(uid or "").strip()) or {}


def remove(uid: str) -> bool:
    uid = str(uid or "").strip()
    with LOCK:
        items = _load()
        if uid not in items:
            return False
        items.pop(uid, None)
        _save(items)
        return True


def account_key(uid: str) -> str:
    """这个脸书号在账号池里的键（和 accounts.parse_login_line 保持一致）。"""
    return "facebook_" + str(uid or "").strip()


def _due_at(rec: dict, days: float) -> float:
    base = rec.get("last_dola_login_at") or rec.get("saved_at") or 0
    return float(base or 0) + max(0.0, float(days)) * 86400.0


def list_items(reuse_days: float = 0.0) -> list:
    """列出库里的号，并算好倒计时（到没到期、还剩几天）。"""
    now = time.time()
    with LOCK:
        items = _load()
    out = []
    for uid, rec in items.items():
        row = dict(rec)
        due_at = _due_at(row, reuse_days)
        left = due_at - now
        row["uid"] = uid
        row["account_key"] = account_key(uid)
        row["due_at"] = due_at
        row["due"] = bool(due_at and left <= 0)
        row["days_left"] = round(max(0.0, left) / 86400.0, 2)
        row["has_two_factor"] = bool(row.get("two_factor_secret")
                                     or row.get("two_factor_code"))
        row["two_factor_kind"] = ("secret" if row.get("two_factor_secret")
                                  else ("code" if row.get("two_factor_code") else ""))
        row["has_raw_line"] = bool(row.get("raw_line"))
        row["has_password"] = bool((row.get("password") or "").strip())
        row["cookie_count"] = len(row.get("cookies") or [])
        row.pop("cookies", None)          # 列表不带凭据体，要用时按需取
        row.pop("raw_line", None)         # 发货整行也是凭据（按需用 /line 取）
        out.append(row)
    out.sort(key=lambda x: (not x["due"], x.get("due_at") or 0))
    return out


def pick_due(reuse_days: float, limit: int = 1) -> list:
    """挑出「倒计时已经到、可以再拿去登 dola」的号（最久没登的优先）。"""
    rows = [r for r in list_items(reuse_days) if r["due"]]
    rows.sort(key=lambda x: x.get("last_dola_login_at") or 0)
    return rows[:max(1, int(limit))] if limit else rows


def stats(reuse_days: float = 0.0) -> dict:
    rows = list_items(reuse_days)
    return {"total": len(rows), "due": sum(1 for r in rows if r["due"]),
            "with_2fa": sum(1 for r in rows if r["has_two_factor"])}
