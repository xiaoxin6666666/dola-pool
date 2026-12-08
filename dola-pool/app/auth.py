# -*- coding: utf-8 -*-
"""面板的账号密码登录（单用户，够用且不裸奔）。

设计取舍：
  * 凭据存 app/auth.json —— **只存 salt + PBKDF2 哈希**，不存明文
  * 首次启动：用环境变量 SLICE_USER / SLICE_PASS；没给就**随机生成**一个密码，
    打印到控制台并写到 app/auth.txt（你看完可以删掉那个文件）
  * 会话：cookie `slice_session` = "user.expiry.hmac"，HMAC 用 auth.json 里的 secret
    —— 不需要在服务端存 session，重启也不掉登录
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
AUTH_JSON = BASE / "auth.json"
AUTH_TXT = BASE / "auth.txt"

ITERATIONS = 200_000
SESSION_DAYS = 30
COOKIE_NAME = "slice_session"


def _hash(password: str, salt: str, iterations: int = ITERATIONS) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", (password or "").encode("utf-8"),
                             salt.encode("utf-8"), iterations)
    return dk.hex()


def _save(cfg: dict) -> None:
    clean = {k: v for k, v in cfg.items() if not k.startswith("created_")}
    AUTH_JSON.write_text(json.dumps(clean, ensure_ascii=False, indent=2),
                         encoding="utf-8")


def load_or_create() -> dict:
    """返回配置；不存在就新建（把明文密码放在 created_password 里交给调用方展示）。"""
    if AUTH_JSON.exists():
        try:
            cfg = json.loads(AUTH_JSON.read_text(encoding="utf-8"))
            if cfg.get("hash") and cfg.get("secret") and cfg.get("salt"):
                cfg["created_password"] = ""
                return cfg
        except Exception:
            pass  # 文件坏了就重建

    user = (os.getenv("SLICE_USER") or "admin").strip() or "admin"
    pw = os.getenv("SLICE_PASS", "").strip()
    generated = not pw
    if generated:
        pw = secrets.token_urlsafe(9)

    salt = secrets.token_hex(16)
    cfg = {"user": user, "salt": salt, "hash": _hash(pw, salt),
           "iterations": ITERATIONS, "secret": secrets.token_hex(32),
           "created_at": time.time()}
    _save(cfg)

    if generated:
        try:
            AUTH_TXT.write_text(
                "dola 控制台登录信息（看完请删掉这个文件）\n"
                "=================================\n"
                "用户名 : %s\n"
                "密码   : %s\n\n"
                "想换成自己的密码：登录后在页面顶部点「改密码」。\n"
                % (user, pw), encoding="utf-8")
        except Exception:
            pass

    cfg["created_password"] = pw if generated else ""
    return cfg


def verify(cfg: dict, user: str, password: str) -> bool:
    if not hmac.compare_digest((user or "").strip(), str(cfg.get("user", ""))):
        return False
    got = _hash(password, cfg["salt"], int(cfg.get("iterations", ITERATIONS)))
    return hmac.compare_digest(got, str(cfg.get("hash", "")))


def set_password(cfg: dict, new_password: str) -> None:
    salt = secrets.token_hex(16)
    cfg["salt"] = salt
    cfg["hash"] = _hash(new_password, salt)
    cfg["iterations"] = ITERATIONS
    _save(cfg)


def make_session(cfg: dict, days: int = SESSION_DAYS) -> str:
    exp = int(time.time()) + days * 86400
    payload = "%s.%d" % (cfg["user"], exp)
    sig = hmac.new(str(cfg["secret"]).encode(), payload.encode(),
                   hashlib.sha256).hexdigest()
    return payload + "." + sig


def check_session(cfg: dict, token: str) -> bool:
    if not token:
        return False
    parts = token.rsplit(".", 2)     # 用户名里可能有 . ，所以从右边切
    if len(parts) != 3:
        return False
    user, exp_s, sig = parts
    payload = user + "." + exp_s
    want = hmac.new(str(cfg["secret"]).encode(), payload.encode(),
                    hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, want):
        return False
    try:
        return int(exp_s) > time.time()
    except ValueError:
        return False
