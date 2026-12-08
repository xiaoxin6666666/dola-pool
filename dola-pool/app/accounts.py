# -*- coding: utf-8 -*-
"""账号档案：**一个号一个文件夹**。

app/accounts/<邮箱安全名>/
    account.json     元信息：邮箱 / 状态 / 最近任务 / 最近结果
    google.ck.json   最后一次提交的 Google CK（原样留着，出错能原地重放）
    <面板名字>.dola.ck.json   ★ 长期凭据：抓到的 dola cookie（含 sessionid）
                            名字 = 面板上那个名字（`f…`=脸书 / `g…`=谷歌）+
                            `.dola.ck.json`；老账号里那份还叫 `dola.ck.json`
                            （两边都认，下次保存会自动改成新名字）
    history.jsonl    每次尝试一行（时间 / 事件 / 结果）

为什么不塞数据库：文件即注册表 —— 加号就是加文件夹、重启不丢、排查时直接翻目录。
以后要做控制面（Postgres）时，库只是给这些文件夹建索引，不影响这份结构。
"""
from __future__ import annotations

import json
import copy
import hashlib
from collections import OrderedDict
import os
import re
import shutil
import threading
import time
from pathlib import Path

import config

ACCOUNTS_DIR = config.BASE_DIR / "accounts"
ACCOUNTS_DIR.mkdir(parents=True, exist_ok=True)

# 老版本把浏览器数据放在 app/profiles/<名字>，现在搬进账号文件夹
LEGACY_PROFILE_ROOT = config.PROFILE_ROOT
# ★ dola CK 文件名的两个常量（命名规则只放在 `dola_ck_filename` 一处）：
#   `DOLA_CK_SUFFIX` 是新名字的后缀（`f….dola.ck.json`），
#   `DOLA_CK_LEGACY_NAME` 是老账号里那份的名字 —— **读的时候必须兼容**。
DOLA_CK_SUFFIX = ".dola.ck.json"
DOLA_CK_LEGACY_NAME = "dola.ck.json"
PROFILE_CACHE_LOCK = threading.RLock()
PROFILE_CACHE_DIRS = (
    "Default/Cache",
    "Default/Code Cache",
    "Default/GPUCache",
    "Default/Network/Cache",
    "Default/Service Worker/ScriptCache",
    "Cache",
    "Code Cache",
    "GPUCache",
    "ShaderCache",
    "GrShaderCache",
    "GraphiteCache",
    "DawnCache",
    "DawnGraphiteCache",
    "GPUPersistentCache",
)


def safe_name(email: str) -> str:
    return config.sanitize(email)


def display_name(account_key: str, provider: str = "google") -> str:
    """稳定展示名；不更改已有凭据目录和 API 账号键。"""
    prefix = "f" if provider == "facebook" else "g"
    return prefix + hashlib.sha256(account_key.encode("utf-8")).hexdigest()[:12]

def canonical_key(account_key: str) -> str:
    """这个号的**规范键**：优先 `account.json` 里的 `email`，没有就用给进来的名字。

    ★★ 2026-10-15 实测踩到（用真实 HTTP 请求打出来才发现）：面板显示的名字是用
      `account.json.email` 算的，而按"文件夹名"调 API 时用的是目录名 ——
      这两个字符串**不一样**（邮箱里的 `@` 在目录名里是 `_`），
      哈希出来的名字自然不同 → 同一个号会出现两个名字（`g945b81667263` vs `g…`），
      表现为「按名字取号 404」「文件名跟面板对不上」。
      规矩：算名字之前先归一化到规范键。
    """
    try:
        acc = _read_json(account_dir(account_key) / "account.json", {}) or {}
    except Exception:
        acc = {}
    return str(acc.get("email") or account_key or "")


def ck_display_name(account_key: str, rec: dict | None = None,
                    canonical: bool = True) -> str:
    """这个号**在面板上显示的名字**（`f…` = 脸书 / `g…` = 谷歌）。

    ★ 判定方式必须和面板（`_account_list_item` 里那一行）**完全一致**，
      否则会出现“面板显示 g…、文件名却叫 f…”这种对不上的情况。
    ★ `canonical=True`（默认）会先把账号键归一化（见 `canonical_key`）——
      这样"邮箱 / 文件夹名 / 名字"三种地址算出来的名字都一样。
    ★ `rec` 可以传进来复用（省一次读盘）。
    """
    key = str(account_key or "")
    if canonical:
        key = canonical_key(key) or key
    if rec is None:
        rec = load_login_record(key) or {}
    return display_name(key, rec.get("provider") or "google")


def dola_ck_filename(account_key: str, rec: dict | None = None) -> str:
    """这个号的 dola CK 文件叫什么：`<面板上那个名字>.dola.ck.json`。

    ★ 用户 2026-10-13（原话）：“这个跟 api 有啥关系，不是你储存 dola ck 的
      JSON 的时候要命名的吗” —— 所以名字是在**保存**这一步定的：
        · 存进账号文件夹的时候就叫 `f….dola.ck.json` / `g….dola.ck.json`；
        · 面板、导出、下游拿到的自然都是同一个名字，不用各处各拼一遍。
    ★ 老账号里那份仍叫 `dola.ck.json`：读的时候两个都认（`find_dola_ck_file`），
      下次保存会写成新名字并**把旧的那份删掉**。
    """
    return ck_display_name(account_key, rec) + DOLA_CK_SUFFIX


def dola_ck_path(account_key: str, rec: dict | None = None) -> Path:
    """这个号的 CK 文件该在哪（**不保证存在**）。"""
    return account_dir(account_key) / dola_ck_filename(account_key, rec)


def find_dola_ck_file(account_key: str, rec: dict | None = None) -> Path | None:
    """找到这个号的 CK 文件。

    顺序：① 新名字（`f…`/`g…`.dola.ck.json）→ ② 老的 `dola.ck.json`
    → ③ **目录里任何 `*.dola.ck.json`**（兜底：万一名字和现在的记录对不上，
       比如先存了 CK、后来才补上登录记录，也不能读不到）。
    """
    new = dola_ck_path(account_key, rec)
    if new.exists():
        return new
    d = account_dir(account_key)
    old = d / DOLA_CK_LEGACY_NAME
    if old.exists():
        return old
    return _any_dola_ck_in(d)


def _any_dola_ck_in(d: Path) -> Path | None:
    """这个账号目录里任意一份 `*.dola.ck.json`（取名字最小的那个，保证结果稳定）。"""
    try:
        found = sorted(p for p in d.glob("*" + DOLA_CK_SUFFIX) if p.is_file())
    except OSError:
        return None
    return found[0] if found else None


def read_dola_ck_dir(d: Path, rec: dict | None = None):
    """从一个**账号目录**里读那份 CK（优先 `*.dola.ck.json`，兜底 `dola.ck.json`）。"""
    data = _read_json(d / dola_ck_filename(d.name, rec), None)
    if data is None:
        data = _read_json(d / DOLA_CK_LEGACY_NAME, None)
    if data is None:
        alt = _any_dola_ck_in(d)
        if alt is not None:
            data = _read_json(alt, None)
    return data

def account_dir(email: str) -> Path:
    return ACCOUNTS_DIR / safe_name(email)


def profile_dir(email: str, create: bool = True) -> Path:
    """这个号的**浏览器数据目录**（真正的 cookie 缓存就在里面）。

    ★ cookie 存在 <profile>/Default/Network/Cookies —— 浏览器原生的 SQLite 库，
      不是我们导出的 JSON。所以我们不需要「每次注入」也能带着登录态。
      一个号一个目录，这就是账号隔离本身。

    create=False 时**不会建目录**：只统计/只展示一律用它，
    否则面板刷一下列表就会凭空多出几个空账号文件夹。
    """
    d = account_dir(email) / "profile"
    if create:
        d.mkdir(parents=True, exist_ok=True)
    return d


def migrate_legacy_profile(email: str) -> Path:
    """把老位置 app/profiles/<名字> 里的浏览器数据搬进账号文件夹。"""
    new = profile_dir(email)
    old = LEGACY_PROFILE_ROOT / safe_name(email)
    try:
        if old.is_dir() and not any(new.iterdir()):
            for item in old.iterdir():
                shutil.move(str(item), str(new / item.name))
            old.rmdir()
    except Exception:
        pass
    return new


def native_cookie_stats(email: str) -> dict:
    """读**浏览器自己的** cookie 库（拷贝一份再只读打开，不碰正在用的文件）。

    用来回答「cookie 到底存成什么样子」：值是加密的，但名字/域名是明文，
    所以能数出条数、看出有没有 sessionid。
    """
    p = profile_dir(email, create=False) / "Default" / "Network" / "Cookies"
    if not p.exists():
        return {"exists": False}
    info: dict = {"exists": True, "size": p.stat().st_size, "path": str(p)}
    try:
        import sqlite3
        import tempfile
        tmpdir = Path(tempfile.mkdtemp(prefix="ck"))
        tmp = tmpdir / "Cookies"
        shutil.copy2(p, tmp)
        try:
            con = sqlite3.connect(str(tmp))
            try:
                info["total"] = con.execute("select count(*) from cookies").fetchone()[0]
                names = [r[0] for r in con.execute(
                    "select distinct name from cookies").fetchall()]
                hosts = [r[0] for r in con.execute(
                    "select distinct host_key from cookies").fetchall()]
            finally:
                con.close()
            info["names"] = sorted(names)
            info["hosts"] = sorted(hosts)
            info["has_sessionid"] = "sessionid" in names
            info["dola_count"] = sum(
                1 for r in hosts if "dola" in (r or ""))
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
    except Exception as exc:
        info["error"] = "%s: %s" % (type(exc).__name__, exc)
    return info


def account_details(email: str) -> dict:
    """昂贵的 profile/history 详情仅在用户展开单个账号时读取。"""
    hp = account_dir(email) / "history.jsonl"
    hist_lines = 0
    try:
        with hp.open(encoding="utf-8") as fh:
            hist_lines = sum(1 for _ in fh)
    except FileNotFoundError:
        pass
    except Exception:
        hist_lines = None
    return {"native": native_cookie_stats(email), "history_lines": hist_lines}


def clear_profile_caches(active_profiles=()) -> dict:
    """清理已关闭账号 profile 的可再生 Chromium 缓存，不碰登录数据。"""
    norm = lambda p: os.path.normcase(os.path.abspath(str(p))).rstrip("\\/")
    active = {norm(p) for p in active_profiles if p}
    cleared_dirs = 0
    bytes_freed = 0
    skipped_active = 0
    if not ACCOUNTS_DIR.is_dir():
        return {"cleared_dirs": 0, "bytes_freed": 0, "skipped_active": 0}
    with PROFILE_CACHE_LOCK:
        for account in ACCOUNTS_DIR.iterdir():
            profile = account / "profile"
            if not account.is_dir() or not profile.is_dir():
                continue
            if norm(profile) in active:
                skipped_active += 1
                continue
            result = clear_profile_cache(profile)
            cleared_dirs += result["cleared_dirs"]
            bytes_freed += result["bytes_freed"]
    return {"cleared_dirs": cleared_dirs, "bytes_freed": bytes_freed,
            "skipped_active": skipped_active}


def clear_profile_cache(profile_dir: str | Path) -> dict:
    """调用方须持有 PROFILE_CACHE_LOCK 且确认浏览器未使用该 profile。"""
    profile = Path(profile_dir)
    cleared_dirs = 0
    bytes_freed = 0
    with PROFILE_CACHE_LOCK:
        for rel in PROFILE_CACHE_DIRS:
            cache_dir = profile / rel
            try:
                if cache_dir.is_dir():
                    size = 0
                    for path in cache_dir.rglob("*"):
                        try:
                            if path.is_file():
                                size += path.stat().st_size
                        except OSError:
                            continue
                    shutil.rmtree(cache_dir)
                    cleared_dirs += 1
                    bytes_freed += size
            except OSError:
                continue
    return {"cleared_dirs": cleared_dirs, "bytes_freed": bytes_freed}


def assert_isolation() -> dict:
    """自检：现有账号之间不能有撞名的目录。"""
    seen: dict = {}
    dups = []
    for a in list_accounts():
        n = a["dir_name"]
        if n in seen:
            dups.append(n)
        seen[n] = True
    return {"accounts": len(seen), "unique": not dups, "duplicates": dups}


_JSON_CACHE = OrderedDict()
_JSON_LOCK = threading.RLock()


def _read_json(path: Path, default):
    try:
        with _JSON_LOCK:
            stat = path.stat()
            signature = (stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size)
            cached = _JSON_CACHE.get(path)
            if cached and cached[0] == signature:
                _JSON_CACHE.move_to_end(path)
                return copy.deepcopy(cached[1])
            data = json.loads(path.read_text(encoding="utf-8"))
            _JSON_CACHE[path] = (signature, data)
            _JSON_CACHE.move_to_end(path)
            while len(_JSON_CACHE) > 256:
                _JSON_CACHE.popitem(last=False)
            return copy.deepcopy(data)
    except Exception:
        return default


def _write_json(path: Path, data) -> None:
    """先写临时文件再改名 —— 中途崩了也不会留下半个坏档案。"""
    with _JSON_LOCK:
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        tmp.replace(path)
        _JSON_CACHE.pop(path, None)


def ensure_account(email: str) -> dict:
    d = account_dir(email)
    d.mkdir(parents=True, exist_ok=True)
    path = d / "account.json"
    acc = _read_json(path, None)
    if not isinstance(acc, dict):
        acc = {"email": (email or "").strip(), "created_at": time.time()}
    # ★ 老目录是从 profile 迁过来的，当时的「邮箱」被写成了目录名
    #   （qwerlbwnb_gmail.com 而不是 qwerlbwnb@gmail.com）。
    #   一旦我们拿到真邮箱，就把它修正过来。
    if "@" in (email or ""):
        acc["email"] = (email or "").strip()
    else:
        acc.setdefault("email", (email or "").strip())
    acc.setdefault("created_at", time.time())
    acc["dir"] = str(d)
    _write_json(path, acc)
    return acc


def update_account(account_key: str, **fields) -> dict:
    """★ 第一个参数叫 account_key 而不叫 email —— 否则 update_account(x, email=y)
    会报 `got multiple values for argument 'email'`（我踩过）。"""
    acc = ensure_account(account_key)
    if "email" in fields and "@" not in (fields.get("email") or ""):
        fields.pop("email")
    acc.update(fields)
    acc["updated_at"] = time.time()
    _write_json(account_dir(account_key) / "account.json", acc)
    return acc


def save_google_ck(email: str, cookies: list, meta: dict | None = None) -> Path:
    ensure_account(email)          # ★ 顺手把 account.json 建上，一个号一个文件夹自洽
    path = account_dir(email) / "google.ck.json"
    _write_json(path, {
        "saved_at": time.time(),
        "note": "Google CK 只有分钟级有效期，这份只是记录，不能当库存用",
        **(meta or {}),
        "cookies": cookies,
    })
    return path


def save_dola_ck(email: str, cookies: list, meta: dict | None = None) -> Path:
    """把 dola 的 ck 存成这个账号的 **同一份文件**（同号再提交 = 更新，不新增文件）。

    ★ 文件名 = 面板上那个名字（`f…`/`g…`）+ `.dola.ck.json`（见 `dola_ck_filename`）。
      用户 2026-10-13：“不是你储存 dola ck 的 JSON 的时候要命名的吗” ——
      命名就放在这里，存下来是什么名字，面板/导出/下游拿到的就是什么名字。
    """
    ensure_account(email)          # ★ 顺手把 account.json 建上，一个号一个文件夹自洽
    path = dola_ck_path(email)
    _write_json(path, {"saved_at": time.time(), **(meta or {}), "cookies": cookies})
    # ★ 老名字那份（`dola.ck.json`）如果还在，删掉：一个号留两份 CK，
    #   交割时极容易漏删一份 —— 那正是“两边同时用同一个号”的来源。
    try:
        legacy = account_dir(email) / DOLA_CK_LEGACY_NAME
        if legacy.exists() and legacy != path:
            legacy.unlink()
    except OSError:
        pass
    return path


def load_dola_ck(email: str) -> list:
    path = find_dola_ck_file(email)
    data = _read_json(path, None) if path else None
    if isinstance(data, dict):
        return data.get("cookies") or []
    return data if isinstance(data, list) else []


def load_google_ck(email: str) -> list:
    data = _read_json(account_dir(email) / "google.ck.json", None)
    if isinstance(data, dict):
        return data.get("cookies") or []
    return data if isinstance(data, list) else []


# ---- 录入的「账号|密码|辅助邮箱」--------------------------------------------
# ★ 用户给的格式：  lailareaganmqeeqj2302@8edu.org|AKA999aka|reaganlaila2302@gmail.com
#   第 1 段 = Google 账号（**只有它能当账号键**）
#   第 2 段 = 密码（只做记录，页面上打码显示）
#   第 3 段 = **辅助邮箱 —— 必须过滤掉，绝不能当账号用**
#   为什么强调：辅助邮箱长得也像个邮箱，拿它当账号键就会建出一个根本不存在的号。
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
SPLIT_RE = re.compile(r"[|,\t;]|\s*----+\s*| {2,}")


def parse_login_line(line: str) -> dict:
    """把一行「账号|密码|辅助邮箱」拆开，并把辅助邮箱过滤出去。"""
    raw = (line or "").strip()
    if not raw or raw.startswith("#"):
        return {"skip": True}
    # Facebook 发货必须先按竖线拆；Cookie 内的分号不能作为字段分隔符。
    fb = [p.strip() for p in raw.split("|")]
    if fb[0].isdigit():
        indices = [i for i, part in enumerate(fb[2:], 2) if re.search(r'(?:^|;\s*)c_user=', part)]
        if len(indices) != 1:
            return {"skip": True, "error": "Facebook 发货必须包含唯一 Cookie 字段"}
        cookie_index = indices[0]
        prefix = [part for part in fb[2:cookie_index] if part]
        if len(prefix) > 1:
            return {"skip": True, "error": "Facebook Cookie 前存在无法识别的多余字段"}
        two_factor = re.sub(r'[\s-]', '', prefix[0]).upper() if prefix else ''
        if two_factor and not (re.fullmatch(r'\d{6,8}', two_factor) or re.fullmatch(r'[A-Z2-7]{16,64}={0,6}', two_factor)):
            return {"skip": True, "error": "Facebook 2FA 应为 Base32 密钥或 6 到 8 位验证码"}
        cookies = parse_facebook_cookies(fb[cookie_index], fb[0])
        if not cookies:
            return {"skip": True, "error": "Facebook Cookie 缺少 c_user/xs 或 UID 不一致"}
        tail = [part for part in fb[cookie_index + 1:] if part]
        if len(tail) > 2:
            return {"skip": True, "error": "Facebook Cookie 后存在无法识别的多余字段"}
        token = tail[0] if tail and not EMAIL_RE.fullmatch(tail[0]) else ''
        email = tail[-1] if tail and EMAIL_RE.fullmatch(tail[-1]) else ''
        if len(tail) == 2 and not email:
            return {"skip": True, "error": "Facebook 邮箱格式不正确"}
        if email and not EMAIL_RE.fullmatch(email):
            return {"skip": True, "error": "Facebook 邮箱格式不正确"}
        return {"skip": False, "provider": "facebook", "uid": fb[0],
                "email": "facebook_" + fb[0], "contact_email": email,
                "password": fb[1], "cookies": cookies, "token": token,
                # ★ 原始那一行原样带着（2026-10-13 用户："要保存脸书的所有发货信息"）。
                #   存下来之后复制/导出就是**字节一致**的那一条，不会因为
                #   我们重新拼字段而丢掉商城给的任何东西（包括 2FA 那一段）。
                "raw": raw,
                "two_factor_secret": two_factor if two_factor and not two_factor.isdigit() else '',
                "two_factor_code": two_factor if two_factor.isdigit() else '',
                "recovery": "", "filtered_recovery": False}
    parts = [p.strip() for p in SPLIT_RE.split(raw) if p.strip()]
    if not parts:
        return {"skip": True}
    email = ""
    password = ""
    recovery = ""
    for i, p in enumerate(parts):
        if EMAIL_RE.fullmatch(p):
            if not email:
                email = p                      # 第 1 个邮箱 = 账号
            elif not recovery:
                recovery = p                   # 第 2 个邮箱 = 辅助邮箱 -> 丢弃
        elif not password and i > 0:
            password = p
    if not email:
        return {"skip": True, "raw": raw}
    return {"skip": False, "email": email, "password": password,
            "recovery": recovery, "raw": raw,
            "filtered_recovery": bool(recovery)}


def save_login_record(email: str, password: str = "",
                      recovery: str = "") -> Path:
    """把账号/密码/辅助邮箱存到账号文件夹（辅助邮箱只留痕，不当账号）。"""
    ensure_account(email)
    path = account_dir(email) / "google.login.json"
    old = _read_json(path, {}) or {}
    _write_json(path, {
        "email": email,
        "password": password or old.get("password") or "",
        "recovery_email": recovery or old.get("recovery_email") or "",
        "note": "密码只存在本机，页面上打码显示；辅助邮箱仅记录，绝不作为账号",
        "saved_at": time.time(),
    })
    return path


def load_login_record(email: str) -> dict:
    facebook = _read_json(account_dir(email) / "facebook.login.json", {}) or {}
    if facebook:
        return facebook
    return _read_json(account_dir(email) / "google.login.json", {}) or {}


def parse_facebook_cookies(text: str, uid: str) -> list:
    pairs = {}
    for part in text.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name and value:
            pairs[name] = value
    if pairs.get("c_user") != uid or not pairs.get("xs"):
        return []
    return [{"name": name, "value": value, "domain": ".facebook.com",
             "path": "/", "secure": True, "sameSite": "None"}
            for name, value in pairs.items()]


def save_facebook_record(row: dict) -> Path:
    key = row["email"]
    ensure_account(key)
    path = account_dir(key) / "facebook.login.json"
    old = _read_json(path, {}) or {}
    _write_json(path, {"provider": "facebook", "uid": row["uid"],
                       "email": row.get("contact_email", ""),
                       "password": row["password"], "cookies": row["cookies"],
                       "token": row["token"],
                       # ★ 商城发货的那一整行（含 2FA 那一段）原样留着
                       "raw_line": (row.get("raw") or old.get("raw_line") or ""),
                       "two_factor_secret": row.get('two_factor_secret') or old.get('two_factor_secret', ''),
                       "two_factor_code": row.get('two_factor_code') or old.get('two_factor_code', ''),
                       "saved_at": time.time()})
    update_account(key, provider="facebook", facebook_uid=row["uid"])
    return path


def can_auto_login(rec: dict) -> bool:
    if rec.get("provider") == "facebook":
        return bool(rec.get("cookies"))
    return bool((rec.get("password") or "").strip())


def mask_password(pw: str) -> str:
    pw = pw or ""
    if len(pw) <= 3:
        return "*" * len(pw)
    return pw[:3] + "*" * (len(pw) - 3)


def delete_account(email: str) -> bool:
    """**整个删掉**一个账号：ck、历史、浏览器数据全都删。

    ★ 调用方要先把用着这个 profile 的窗口关掉 —— 否则 Windows 下会删不干净。
    """
    d = account_dir(email)
    if not d.exists():
        return False
    for _ in range(4):
        try:
            shutil.rmtree(d)
            break
        except Exception:
            time.sleep(1.0)
    for suffix in ("", "-journal", "-wal", "-shm"):
        try:
            p = Path(str(d) + suffix)
            if p.exists():
                p.unlink()
        except Exception:
            pass
    return not d.exists()


def dola_ck_age_hours(email: str, data: dict | None = None) -> float | None:
    """这个号的 dola ck 是**多久以前**拿到的（小时）。没 ck / 没时间戳 → None。

    用途：刚登录的号先“养”一天（用户要求：不满 24 小时不测活、也不跑视频任务）。
    时间戳取 ck 文件里的 saved_at；旧文件没这个字段就退回文件修改时间。
    """
    # ★ 新名字（`f…`/`g…`.dola.ck.json）优先，老名字 `dola.ck.json` 兜底
    path = find_dola_ck_file(email) or dola_ck_path(email)
    if data is None:
        data = _read_json(path, None)
    ts = None
    if isinstance(data, dict):
        ts = data.get("saved_at")
    if not isinstance(ts, (int, float)):
        try:
            ts = path.stat().st_mtime if path.exists() else None
        except Exception:
            ts = None
    if not isinstance(ts, (int, float)):
        return None
    return max(0.0, (time.time() - float(ts)) / 3600.0)


def set_alive(email: str, alive: bool | None, note: str = "",
              extra: dict | None = None) -> dict:
    """把一次「测活」结果写进账号档案（纯新增字段，不动老字段）。

    alive: True 活 / False 失效 / None 没得出结论
    extra: 额外留痕（截图、正文片段…）—— 判据错了要能回头看
    """
    ts = time.time()
    fields = {"alive": alive, "alive_checked_at": ts,
              "alive_note": (note or "")[:300]}
    for k, v in (extra or {}).items():
        if k in ("alive_screenshot", "alive_url", "alive_body_excerpt"):
            fields[k] = v
    acc = update_account(email, **fields)
    try:
        append_history(email, event="alive_check", ok=bool(alive),
                       alive=alive, note=(note or "")[:300], **(extra or {}))
    except Exception:
        pass
    return acc


def append_history(email: str, **record) -> None:
    d = account_dir(email)
    d.mkdir(parents=True, exist_ok=True)
    rec = {"ts": time.time(), **record}
    with open(d / "history.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def dola_sessionid_expiry(cookies: list) -> float | None:
    """sessionid 自己声明的过期时间（用来估这个号还能活多久）。"""
    for c in cookies or []:
        if c.get("name") == "sessionid":
            e = c.get("expires")
            if isinstance(e, (int, float)) and e > 0:
                return float(e)
    return None


def _account_list_item(d: Path, acc: dict) -> dict:
    rec = load_login_record(d.name)
    dola = read_dola_ck_dir(d, rec)
    dola_cookies = (dola or {}).get("cookies") if isinstance(dola, dict) else None
    has_dola = bool(dola_cookies)
    cookie_path = profile_dir(d.name, create=False) / "Default" / "Network" / "Cookies"
    try:
        cookie_stat = cookie_path.stat()
        native = {"exists": True, "size": cookie_stat.st_size, "deferred": True}
    except OSError:
        native = {"exists": False, "size": 0, "deferred": True}
    return {
            "dir_name": d.name,
            "email": acc.get("email") or d.name,
            "account_key": acc.get("email") or d.name,
            "name": display_name(acc.get("email") or d.name, (rec or {}).get("provider", "google")),
            "provider": (rec or {}).get("provider", "google"),
            "facebook_uid": (rec or {}).get("uid", ""),
            "contact_email": (rec or {}).get("email", "") if (rec or {}).get("provider") == "facebook" else acc.get("email") or d.name,
            "dir": str(d),
            "profile_dir": str(profile_dir(d.name, create=False)),
            "native": native,
            "has_dola_ck": has_dola,
            "dola_saved_at": (dola or {}).get("saved_at") if isinstance(dola, dict) else None,
            "dola_age_hours": dola_ck_age_hours(d.name, dola),
            "alive": acc.get("alive"),
            "alive_checked_at": acc.get("alive_checked_at"),
            "alive_note": (acc.get("alive_note") or "")[:200],
            "alive_screenshot": acc.get("alive_screenshot") or "",
            # ★ CK 是否已被 API 取走（交割）。**必须从档案里读出来**（2026-10-03 补）：
            #   以前这个字段只写不读 —— `main.py` 交割时写进 account.json，
            #   但这里不返回 → 接口永远报 handed_over=false，原因也写成"没有 dola CK"
            #   （阻塞碰巧靠"CK 文件已被删"生效，可一旦 CK 被重新导入就彻底失效）。
            "handed_over": bool(acc.get("handed_over")),
            "ck_consumed_at": acc.get("ck_consumed_at"),
            "ck_consumed_by": acc.get("ck_consumed_by") or "",
            "sessionid_expires": dola_sessionid_expiry(dola_cookies),
            "last_state": acc.get("last_state"),
            "last_message": (acc.get("last_message") or "")[:300],
            "last_job_id": acc.get("last_job_id"),
            "login_record": {
                "provider": (rec or {}).get("provider", "google"),
                "has_cookie": bool((rec or {}).get("cookies")),
                "has_two_factor": bool((rec or {}).get('two_factor_secret') or (rec or {}).get('two_factor_code')),
                "can_auto_login": can_auto_login(rec or {}),
                "has_password": bool((rec or {}).get("password")),
                "password_masked": mask_password((rec or {}).get("password") or ""),
                "recovery_email": (rec or {}).get("recovery_email") or "",
                "saved_at": (rec or {}).get("saved_at"),
            } if rec else None,
            "history_lines": None,
            "updated_at": acc.get("updated_at"),
        }


def list_accounts() -> list:
    out = []
    if not ACCOUNTS_DIR.is_dir():
        return out
    for d in ACCOUNTS_DIR.iterdir():
        if d.is_dir():
            acc = _read_json(d / "account.json", {}) or {}
            out.append(_account_list_item(d, acc))
    out.sort(key=lambda x: x.get("updated_at") or 0, reverse=True)
    return out


def list_accounts_runtime(include_login: bool = False) -> list:
    """调度和进度统计只读必要字段，不构建 UI 的 profile/凭据详情。"""
    rows = []
    if not ACCOUNTS_DIR.is_dir():
        return rows
    for d in ACCOUNTS_DIR.iterdir():
        if not d.is_dir():
            continue
        acc = _read_json(d / "account.json", {}) or {}
        dola = read_dola_ck_dir(d) or {}
        rec = load_login_record(d.name) if include_login else {}
        rows.append({"email": acc.get("email") or d.name, "dir_name": d.name,
                     "has_dola_ck": bool(dola.get("cookies")),
                     "handed_over": bool(acc.get("handed_over")),
                     "last_state": acc.get("last_state"),
                     # ★ 2026-10-15：池子自动排队要用它分辨“这次不顺（网络/加载出错，
                     #   应该再试）”和“这个号废了（密码错、没 2FA 凭据）”。
                     "last_message": acc.get("last_message"),
                     "updated_at": acc.get("updated_at"),
                     "login_record": {"can_auto_login": can_auto_login(rec)}})
    rows.sort(key=lambda row: row.get("updated_at") or 0, reverse=True)
    return rows


def list_accounts_page(offset: int = 0, limit: int = 100,
                       keyword: str = "") -> tuple[list, int]:
    """Read only page-sized account details; account.json mtime orders the index."""
    if not ACCOUNTS_DIR.is_dir():
        return [], 0
    query = (keyword or "").strip().casefold()
    candidates = []
    for d in ACCOUNTS_DIR.iterdir():
        if not d.is_dir():
            continue
        path = d / "account.json"
        try:
            sort_time = path.stat().st_mtime
        except OSError:
            sort_time = d.stat().st_mtime
        acc = None
        if query:
            acc = _read_json(path, {}) or {}
            email = str(acc.get("email") or d.name).casefold()
            provider = acc.get("provider", "facebook" if (acc.get("email") or d.name).startswith("facebook_") else "google")
            alias = display_name(str(acc.get("email") or d.name), provider)
            if query not in email and query not in d.name.casefold() and query not in alias:
                continue
        candidates.append((sort_time, d, acc))
    candidates.sort(key=lambda item: item[0], reverse=True)
    total = len(candidates)
    start = max(0, int(offset))
    end = start + max(1, int(limit))
    items = []
    for _sort_time, d, acc in candidates[start:end]:
        if acc is None:
            acc = _read_json(d / "account.json", {}) or {}
        items.append(_account_list_item(d, acc))
    return items, total
