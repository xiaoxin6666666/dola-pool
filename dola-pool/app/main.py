# -*- coding: utf-8 -*-
"""垂直切片服务：浏览器后台 -> 提交 Google CK -> 自动登录 dola -> 回报结果。

只做一件事的验证，不包含出片、不包含数据库。
用法： python -m uvicorn main:app --host 127.0.0.1 --port 8010 --app-dir app
"""
from __future__ import annotations

import io
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as _FutTimeout
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import auth
import accounts
import busy
import config
import fb_pool
import video
from cookie_parse import parse_cookie_text, summarize
from login_flow import (BROWSER_LIB, account_close_view, account_liveness,
                        account_open_view, account_window_count,
                        account_view_status, ck_completeness, cookie_inventory,
                        detect_google_email, dola_login_in_session,
                        google_grab_close,
                        google_grab_export, google_grab_open,
                        google_login_with_password, harvest_dola_cookies,
                        import_login_records, list_our_browsers,
                        login_and_capture, rescue_grab, sweep_browsers,
                        verify_profile)
import login_flow

WEB_DIR = Path(__file__).resolve().parent / "web"

# ---------------- 面板登录 ----------------
# 账号存 app/auth.json（只存 salt + PBKDF2 哈希）。
# 首次启动没给 SLICE_USER/SLICE_PASS 就随机生成一个密码，打印到控制台
# 并写到 app/auth.txt。登录后用签名 cookie 保持会话，重启不掉。
AUTH = auth.load_or_create()
if AUTH.get("created_password"):
    print("=" * 70, flush=True)
    print("  面板登录信息（已写入 app/auth.txt，看完可以删掉那个文件）", flush=True)
    print("    用户名 : %s" % AUTH["user"], flush=True)
    print("    密码   : %s" % AUTH["created_password"], flush=True)
    print("  想换密码：登录后点页面右上角「改密码」", flush=True)
    print("=" * 70, flush=True)

# 这几个路径不需要登录（登录页自己和它的接口）
OPEN_PATHS = {"/login", "/api/auth/login", "/favicon.ico"}

# ---------------- 【新增】对外 API Token（给别的程序对接用）----------------
# ★ 为什么必须有（用户问「只能本地调那写这 API 干嘛」）：面板登录态是**浏览器
#   cookie**，外部程序（另一台机器 / 别的服务）用起来既麻烦又会过期。
#   这里给一个**长期 token**：带上 `Authorization: Bearer <token>` 就能调所有
#   /api/*（权限等同面板）。存在本机 settings.json，每台机器自己一份（不进 zip）。
# ★ 默认只监听 127.0.0.1 —— 外面根本连不上；要对外就显式绑 0.0.0.0
#   （start-public.cmd），那时**这个 token 就是唯一的门锁**，所以：
#     · 别外传；· 只白名单 IP 能连；· 建议再加一层 HTTPS/反代。
#   （token 能删账号、能启动登录队列 = 权限等同面板，不是只读的东西。）
def _ensure_api_token() -> str:
    """拿当前的 token；没有就生成一个并存盘（这样面板上随时能看到可用的）。"""
    try:
        tok = (config.load_settings().get("api_token") or "").strip()
    except Exception:
        tok = ""
    if tok:
        return tok
    tok = secrets.token_urlsafe(24)
    try:
        config.save_settings({"api_token": tok})
    except Exception:
        pass
    return tok

API_TOKEN = _ensure_api_token()

def _bearer_ok(request) -> bool:
    """请求头里带对了 Bearer token 吗。"""
    if not API_TOKEN:
        return False
    hdr = ""
    try:
        hdr = request.headers.get("authorization") or ""
    except Exception:
        return False
    if not hdr.lower().startswith("bearer "):
        return False
    return secrets.compare_digest(hdr[7:].strip(), API_TOKEN)

def _client_ip(request) -> str:
    """调用方 IP。

    ★ 默认**不信** X-Forwarded-For（那是能随便伪造的头）—— 除非显式设了
      SLICE_TRUST_PROXY=1（确实放在自己可信的反代后面时才该开）。
    """
    host = ""
    try:
        host = (request.client.host if request.client else "") or ""
    except Exception:
        host = ""
    if os.getenv("SLICE_TRUST_PROXY", "") == "1":
        try:
            xff = (request.headers.get("x-forwarded-for") or "").split(",")
        except Exception:
            xff = []
        first = (xff[0].strip() if xff else "")
        if first:
            return first
    return host

def _ip_allowed(request) -> bool:
    """token 调用方的 IP 在不在白名单里。

    · 白名单为空 = 不限制（默认，方便你就是想让它谁都能调）。
    · 支持三种写法：单个 IP `1.2.3.4`、通配 `192.168.1.*`、网段 `203.0.113.0/24`。
    · ★ 拿不到调用方 IP 时**一律拒绝**（不能因为"读不到 IP"就默认放行）。
    """
    try:
        raw = (config.load_settings().get("api_allow_ips") or "").strip()
    except Exception:
        raw = ""
    if not raw:
        return True
    allow = [x for x in re.split(r"[\s,;]+", raw) if x]
    ip = _client_ip(request)
    if not ip:
        return False
    for a in allow:
        if a == "*":
            return True
        if a.endswith("*"):                       # 192.168.1.* 这种
            if ip.startswith(a[:-1]):
                return True
            continue
        if a == ip:
            return True
        if "/" in a:                              # CIDR 网段
            try:
                import ipaddress
                if ipaddress.ip_address(ip) in ipaddress.ip_network(a, strict=False):
                    return True
            except Exception:
                continue
    return False

app = FastAPI(title="dola 切片：CK -> 自动登录 dola")

@app.middleware("http")
async def auth_guard(request, call_next):
    path = request.url.path
    if path in OPEN_PATHS:
        return await call_next(request)
    # ★ 两种鉴权都收：① 面板会话 cookie（浏览器） ② Bearer token（外部程序对接）
    if _bearer_ok(request):
        # ★ token 这条路才查 IP 白名单（面板的 cookie 不查）——
        #   否则用 SSH 隧道看面板的人会被自己的设置关在门外。
        if not _ip_allowed(request):
            return JSONResponse(
                {"error": "ip_not_allowed",
                 "hint": "这个 IP（%s）不在 API 白名单里；在面板 ⑤ 设置里改"
                         "「API 白名单 IP」，或把它清空表示不限制"
                         % (_client_ip(request) or "未知")},
                status_code=403)
        return await call_next(request)
    if auth.check_session(AUTH, request.cookies.get(auth.COOKIE_NAME, "")):
        return await call_next(request)
    if path.startswith("/api/") or path.startswith("/v1/"):
        # ★ /v1/ 也要走这里：下游是程序，收到 303 跳转没法办（以前只判 /api/）
        return JSONResponse({"error": "unauthorized", "hint": "先登录，或者带上 Authorization: Bearer <token>"},
                            status_code=401)
    return RedirectResponse("/login", status_code=303)

app.mount("/shots", StaticFiles(directory=str(config.SHOT_DIR)), name="shots")

# ---------- 任务状态（内存态；重启即丢，但结果文件留在磁盘上） ----------
JOBS: dict[str, dict] = {}
JOBS_LOCK = threading.Lock()
CANCELED: set[str] = set()

# 登录并发硬限 1：登录很吃内存，多开浏览器会 OOM
EXECUTOR = ThreadPoolExecutor(max_workers=config.MAX_LOGIN_CONCURRENCY,
                              thread_name_prefix="login")

# ★ 2026-10-16 「登录卡死」兜底哨兵用的心跳：任何一次 update_job（登录流程每走一步
#   都会调）都会把它推到当前时间。
#   为什么必须有这个（用户报的）：一个号卡在「开一个干净窗口」**三个多小时**
#   （真机现象：Edge 无痕窗口停在起始页；另一个号直接
#   `BrowserType.connect_over_cdp: Connection closed while reading from the driver`）。
#   根因：Playwright 的 CDP `session.send()` **没有超时参数** —— 浏览器那头不响应，
#   线程就永久挂在 socket 读上。而 EXECUTOR 只有 1 个 worker ⇒ **一个线程挂死 =
#   之后所有登录永远排在队里**（面板看着就是「一直不动」）。
#   给每一处 CDP 调用加 timeout 是堵不完的，所以用一个不看原因的哨兵：
#   只要在跑的登录任务**连续 N 分钟没有任何进展**，就判失败、替它放掉占号锁、
#   并**换掉整个线程池**（Python 杀不掉挂住的线程，但可以不再用它）。
LAST_PROGRESS: dict = {"at": time.time()}
LOGIN_STUCK_SEC = 900            # 15 分钟没任何进展 = 卡死了（够宽容，不会误杀慢机器）
_HUMAN_WAIT_MARKERS = ("人工", "验证", "challenge", "我已登完", "两步")

# ★★ 2026-10-24 用户（截图：4 个号同时「卡在『排队中』15 分钟」全部判失败）：
#   “这种情况为什么要停，直接关闭浏览器继续运行不就行了吗…
#    有的账号登录不上登录失败就跳过换下一个账号啊”
#   根因（两层，缺一不可）：
#     ① 哨兵把**排队中（还没开浏览器）**的任务也当“没进展”一起判失败了 → 整批判死；
#     ② `_reset_login_executor()` 换掉线程池后，原来排队的 future 还挂在**旧池**队列里，
#        旧 worker 已经挂死 → 它们永远轮不到，只等着 15 分钟后被同样判失败。
#   现在：排队登记簿（job_id → 这一次提交的 call + 第几次提交）。换池后把**还排着的**
#   重新提交到新池；旧的那一次提交靠 attempt 对不上自己让位（绝不重复跑同一个号）。
QUEUE_REG: dict = {}
QUEUE_REG_LOCK = threading.Lock()

# 取 CK 用的常驻浏览器：Playwright 的对象绑定在**创建它的线程**上，
# 所以这三个操作必须永远跑在同一个线程里 —— 单线程池正好保证这一点。
GRAB_POOL = ThreadPoolExecutor(max_workers=1, thread_name_prefix="grab")

# 「打开某个账号的 dola / Google 窗口看一眼」——也是常驻 Playwright，
# 同样必须永远跑在同一个线程里。单独开一个池，免得跟取 CK 那个互相弄乱。
VIEW_POOL = ThreadPoolExecutor(max_workers=1, thread_name_prefix="view")

# ---------- 【新增】测活 + 视频任务并发（都不影响上面已有的三个池）----------
# 测活：同样是常驻 Playwright，所以单独一个单线程池。
LIVE_POOL = ThreadPoolExecutor(max_workers=1, thread_name_prefix="live")

# 视频任务并发数：面板上可调（app/settings.json）。
# ★ 现在还没有视频任务在跑 —— 这个池先建好，等视频模块接上就直接用它；
#   并发数改了会重建池（见 /api/settings）。
def _make_video_pool() -> ThreadPoolExecutor:
    try:
        n = int(config.load_settings().get("video_concurrency") or 1)
    except Exception:
        n = 1
    return ThreadPoolExecutor(max_workers=max(1, min(10, n)),
                              thread_name_prefix="video")

VIDEO_POOL = _make_video_pool()
VIDEO_POOL_LOCK = threading.Lock()

def _rebuild_video_pool() -> int:
    """并发数改了之后重建视频任务池（老池里的任务自己跑完，不强杀）。"""
    global VIDEO_POOL
    with VIDEO_POOL_LOCK:
        old, VIDEO_POOL = VIDEO_POOL, _make_video_pool()
        try:
            old.shutdown(wait=False)
        except Exception:
            pass
        return VIDEO_POOL._max_workers

# ---------- 运行事件（哨兵 / 登录队列的日志尾巴；纯内存，不对外提供接口）----
APP_LOG: list = []

def _app_log(step: str, note: str = "") -> None:
    APP_LOG.append({"ts": time.time(), "step": str(step)[:60],
                    "note": str(note)[:300]})
    del APP_LOG[:-120]

# ★★ 2026-10-15 用户：“有时候他运行的时候卡在这或者网页无法加载了加载出错他就会
#   停在这了不能自动那啥”。除了让登录流程自己重试（login_flow 里那套），**池子自动
#   排队**也得再给它一次机会：原来 `last_state == failed` 的号会被 `_login_pending()`
#   **永久跳过** —— 一次网络抽风/页面没加载出来，这个号就再也不会被自动碰了，
#   只能人工点一次（就是用户说的“不能自动那啥”）。
#   现在：看起来是“临时故障”的失败，允许自动再试最多 `POOL_RETRY_MAX` 次。
POOL_RETRY: dict[str, int] = {}
POOL_RETRY_MAX = 3
# 失败消息里出现这些词 = 大概率是“这次不顺”（网络/加载/超时），值得再试；
# 反例（不重试）：密码错、发货记录不完整、格式不对 —— 再试一百次也登不上。
_TRANSIENT_FAIL_MARKERS = (
    "加载出错", "空白页", "卡在", "救不回来", "导航异常", "自动重开",
    "net::err", "err_connection", "err_name", "err_timed_out", "timeout",
    "超时", "未等到 dola sessionid", "页面可能变了", "没找到邮箱输入框",
    "异常结束", "流程异常",
    # ★ 2026-10-16：浏览器/CDP 那边“掉了”也算“这次不顺”（用户截图里的
    #   `BrowserType.connect_over_cdp: Connection closed while reading from the driver`
    #   就是这种：窗口被关了/渲染进程崩了）—— 这种值得再试，不该直接判这个号死。
    "connection closed", "connect_over_cdp", "target closed",
    "browser has been closed", "execution context was destroyed", "protocol error",
    "driver", "websocket",
)

# ★★ 2026-10-24 用户截图（hemcoyyg3@s.vis2.tokyo）：
#   Google 页面「无法登录 / 您的登录设置不符合您组织的两步验证政策 / 请与您的管理员联系」。
#   这是**死号**（账号侧策略，跟网络/加载无关），再试一百次也还是这一页。
#   用户原话：“这样子就停在这了也不跳过运行下一个号” —— 所以：
#     ① `_login_retryable()` 命中这些词一律**不自动重试**（优先级高于临时故障词）；
#     ② `_job_is_human_wait()` 命中这些词**不算等人工**（否则哨兵会一直豁免它，
#        整条队列就卡在这一个号上）。
_HARD_FAIL_MARKERS = (
    "拒绝登录", "登录设置不符合", "两步验证政策", "账号已被停用", "此账号已停用",
    "找不到您的 google 账号", "密码不正确", "密码不对", "没有录入密码",
    "缺少登录凭据", "缺少 google 密码",
)

def _is_hard_fail_text(txt: str) -> bool:
    """这句话是不是「死号」失败（再试也没用）。抽出来是为了能被门禁直接喂。"""
    low = str(txt or "").lower()
    return any(m.lower() in low for m in _HARD_FAIL_MARKERS)

def _login_retryable(a: dict) -> bool:
    """失败的号还该不该被自动排队再试一次（临时故障 → 再试，最多 POOL_RETRY_MAX 次）。"""
    if a.get("last_state") != "failed":
        return False
    email = a.get("email") or ""
    if int(POOL_RETRY.get(email) or 0) >= POOL_RETRY_MAX:
        return False
    msg = str(a.get("last_message") or "")
    # ★ 2026-10-24：死号优先 —— 就算这句话里也带了「超时」之类的字眼，
    #   「拒绝登录 / 组织策略」这种再试也没用，不许拿临时故障的名义重试。
    if _is_hard_fail_text(msg):
        return False
    low = msg.lower()
    return any(m.lower() in low for m in _TRANSIENT_FAIL_MARKERS)

def _login_pending() -> list:
    """池子里「还没登录好」的号：有密码、没有 dola CK、还没定论。

    ★ **临时故障**（卡住 / 加载出错 / CDP 掉线 / 超时）允许自动再试最多
      `POOL_RETRY_MAX` 次（见 `_login_retryable`）；密码错、被 Google 判死号
      这类真废的号直接跳过，不浪费一次浏览器启动。
    """
    rows = []
    for a in accounts.list_accounts_runtime(include_login=True):
        email = a.get("email") or ""
        if not email:
            continue
        if a.get("has_dola_ck") or a.get("last_state") == "success":
            continue
        if a.get("last_state") == "failed" and not _login_retryable(a):
            continue
        if not (a.get("login_record") or {}).get("can_auto_login"):
            continue
        rows.append((a.get("updated_at") or 0, email))
    rows.sort()
    return [r[1] for r in rows]

def _login_one(email: str, should_stop=None) -> tuple:
    """跑一个号的自动登录（Google → dola），**同步等它跑完**再返回成败。

    为什么同步等：登录并发就是 1，调用方还要知道这一个到底成没成。
    ★ 不能用 `EXECUTOR.submit(...).result()`（**不带超时、不可打断**）：
      一次登录好几分钟，点停止时面板会像卡住。这里**每 2 秒醒一次看停止标志**，
      收到停止就马上返回（那一次登录本身取消不了，但队列不再往下走）。
    """
    job = _new_job(email, "auto")
    update_job(job["id"], account_key=email,
               event={"step": "排队登录", "note": "按账号来源登录 → Dola"})
    try:
        # ★ 2026-10-24：走统一登记入口 —— 这个号万一卡死、线程池被换掉，
        #   它才可能被重新排上（不会永远挂在旧池里轮不到）。
        fut = _submit_login_job(
            job["id"],
            lambda: _run_auto_guarded(
                job["id"], email, lambda: bool(should_stop and should_stop())))
    except Exception as exc:
        return False, "%s: %s" % (type(exc).__name__, exc)
    while True:
        try:
            fut.result(timeout=2.0)
            break
        except _FutTimeout:
            if should_stop and should_stop():
                canceled = fut.cancel()
                if canceled:
                    _forget_login_job(job["id"])
                    update_job(job["id"], state="canceled",
                               message="流水线已停止，排队中的登录没有启动",
                               ended_at=time.time())
                return False, ("已收到停止指令 —— 这一次登录还在后台自己跑；"
                               "队列已不再往下走")
            continue
        except Exception as exc:
            return False, "%s: %s" % (type(exc).__name__, exc)
    j = snapshot(job["id"]) or {}
    ok = (j.get("state") == "success")
    why = (j.get("message") or j.get("error") or j.get("state") or "")[:200]
    return ok, why

def _login_gap_sec() -> int:
    """每个账号之间该歇多少秒。

    ★ 为什么真有必要：登一个号 = 开一个真浏览器 + 导航 dola + 跑完整条登录链，
      连着不歇地跑，CPU/内存/磁盘都会被拉满，后面几个号反而更容易失败。
      0 = 不歇（不建议）。
    """
    try:
        n = int(config.load_settings().get("login_interval_sec") or 0)
    except Exception:
        n = 0
    return max(0, min(3600, n))

# ★ 「每个号之间间隔」只有**一把尺子**：上一次登录**结束** → 这一次开始，
#   至少隔 `login_interval_sec` 秒（面板 ⑤ 设置里可调）。
#   所有登录入口都经过 `_run_auto_guarded`，在那里量最省事、也不会漏。
LAST_LOGIN_TS: dict = {"done": 0.0}

def _login_gap_wait(job_id: str = "", account_key: str = "",
                    should_stop=None):
    """距上一次登录结束不满「间隔」就等一下。

    返回：真正等了几秒（0 = 没等）；**None = 等的过程中被叫停了**（不要启动登录）。
    """
    gap = _login_gap_sec()
    if gap <= 0:
        return 0.0
    try:
        last = float(LAST_LOGIN_TS.get("done") or 0.0)
    except (TypeError, ValueError):
        last = 0.0
    if last <= 0:
        return 0.0                      # 进程刚起来 / 还没跑过号 → 不用等
    left = gap - (time.time() - last)
    if left <= 0.5:
        return 0.0
    try:
        if job_id:
            update_job(job_id, step="等待间隔", event={
                "step": "等待间隔",
                "note": "上一个号刚跑完，等 %d 秒再登这个（间隔可在面板上调）"
                        % int(round(left))})
    except Exception:
        pass
    waited = 0.0
    while waited < left:
        if should_stop and should_stop():
            return None
        # ★ 2026-10-24：等间隔也算“在正常走”，每秒推一次心跳 ——
        #   否则间隔调到 20 分钟以上时，这个号会被卡死哨兵当成没进展杀掉。
        LAST_PROGRESS["at"] = time.time()
        step = min(1.0, left - waited)
        time.sleep(step)
        waited += step
    return waited

# ---------- 【新增】测活的状态（不影响 JOBS）----------
ALIVE_STATE: dict = {"running": "", "queue": [], "done": {}, "started_at": None,
                     "note": ""}
ALIVE_LOCK = threading.Lock()
ALIVE_CANCEL = set()

def _alive_set(**fields) -> None:
    with ALIVE_LOCK:
        ALIVE_STATE.update(fields)

def _run_account_job_guarded(job_id: str, account_key: str, who: str,
                             runner, *args) -> None:
    """在账号独占锁内运行一个账号级后台任务。"""
    got = busy.acquire(account_key, who, note="任务 %s" % job_id)
    if not got["ok"]:
        try:
            update_job(job_id, state="failed", error={"message": got["why"]},
                       message=got["why"], ended_at=time.time())
        except Exception:
            pass
        return
    try:
        runner(job_id, account_key, *args)
    finally:
        busy.release(account_key, who)

def _run_auto_guarded(job_id: str, account_key: str,
                      should_stop=None) -> None:
    """自动登录入口：先拿账号独占权；若仍在队列时已停止，则不启动登录。"""
    if should_stop and should_stop():
        update_job(job_id, state="canceled", message="流水线已停止，排队中的登录没有启动",
                   ended_at=time.time())
        return
    got = busy.acquire(account_key, "login", note="自动登录 → Dola")
    if not got["ok"]:
        try:
            update_job(job_id, state="failed", error={"message": got["why"]},
                       message=got["why"], ended_at=time.time())
        except Exception:
            pass
        return
    try:
        # 停止可能刚好发生在拿锁期间；再检查一次，避免启动一个尚未开始的登录。
        if should_stop and should_stop():
            update_job(job_id, state="canceled", message="流水线已停止，排队中的登录没有启动",
                       ended_at=time.time())
            return
        # ★ 2026-10-16：所有登录入口（手动排队 / 导入即跑 / 池子自动 / 脸书复用 /
        #   脸书复用）都在这里过一遍「每个号之间间隔」。
        gap_waited = _login_gap_wait(job_id, account_key, should_stop)
        if gap_waited is None:
            update_job(job_id, state="canceled",
                       message="等间隔的时候被停止了，这个号没有启动",
                       ended_at=time.time())
            return
        _run_auto(job_id, account_key)
    except Exception as exc:
        with JOBS_LOCK:
            state = (JOBS.get(job_id) or {}).get('state')
        if state not in ('success', 'failed', 'canceled'):
            update_job(job_id, state='failed', ended_at=time.time(),
                       step='登录任务异常结束', error='登录流程异常：' + type(exc).__name__)
    finally:
        # ★ 2026-10-16：记下「这个号登录结束的时刻」—— 下一个号就是从这里开始算间隔。
        LAST_LOGIN_TS["done"] = time.time()
        busy.release(account_key, "login")

def _run_liveness(account_key: str) -> dict:
    """跑一次测活，把结果写进账号档案，并把结论放进 ALIVE_STATE。

    ★ 和出片互斥（2026-10-03）：测活和出片用的是**同一个账号的同一个窗口**，
      所以：
        · 这个号正在出片 → **不测**（测活会把那个窗口导航走，把出片搞死）；
        · 测活期间登记到 video.ALIVE_BUSY，让出片挑号时避开它。
      跳过也要落一条结果，否则面板上看不出"为什么一直没测"。
    """
    holder = None
    try:
        holder = video.busy_map().get(account_key)
    except Exception:
        holder = None
    why_holder = ""
    if holder:
        why_holder = "正在出片（任务 %s）" % holder
    else:
        # ★ 2026-10-04：还要看「登录」那条路占没占（以前只看出片）——
        #   用户就问过「测活和登录好像有冲突啊」。同一个 profile 只能一个浏览器。
        b = busy.who(account_key)
        if b and b.get("who") != "alive":
            why_holder = "正在%s（%s 开始%s）" % (
                busy.WHO_CN.get(b.get("who"), b.get("who")),
                time.strftime("%H:%M:%S", time.localtime(
                    float(b.get("since") or time.time()))),
                ("：" + str(b.get("note"))) if b.get("note") else "")
    if why_holder:
        note = ("跳过：这个号%s —— 同一个窗口/同一份 profile，"
                "同时再开一个浏览器是会打架的（后开的那个起不来）；"
                "等它跑完再测" % why_holder)
        with ALIVE_LOCK:
            ALIVE_STATE["done"][account_key] = {
                "alive": None, "note": note,
                "skipped": "video_busy" if holder else "busy",
                "at": time.time()}
            ALIVE_STATE["note"] = "%s：%s" % (account_key, note)
        return {"ok": False, "alive": None, "note": note}
    # ★ 拿这个号的独占权（登录/出片都在抢同一把锁；拿不到就跳过，别开第二个浏览器）
    got = busy.acquire(account_key, "alive", note="面板/自动测活")
    if not got["ok"]:
        with ALIVE_LOCK:
            ALIVE_STATE["done"][account_key] = {
                "alive": None, "note": "跳过：%s" % got["why"],
                "skipped": "busy", "at": time.time()}
            ALIVE_STATE["note"] = "%s：%s" % (account_key, got["why"])
        return {"ok": False, "alive": None, "note": got["why"]}
    video.alive_begin(account_key)
    _alive_set(running=account_key, note="正在测活：%s" % account_key,
               started_at=time.time())
    try:
        res = account_liveness(account_key)
    except Exception as exc:
        res = {"ok": False, "alive": None, "note": "%s: %s"
               % (type(exc).__name__, exc), "url": "", "title": "",
               "screenshot": "", "sessionid": False, "ck_age_hours": None}
    finally:
        video.alive_end(account_key)
        busy.release(account_key, "alive")
    try:
        accounts.set_alive(account_key, res.get("alive"),
                           res.get("note") or "",
                           extra={"alive_screenshot": res.get("screenshot") or "",
                                  "alive_url": res.get("url") or "",
                                  "alive_body_excerpt": (res.get("body_excerpt")
                                                         or "")[:300]})
    except Exception:
        pass
    with ALIVE_LOCK:
        ALIVE_STATE["done"][account_key] = {
            "alive": res.get("alive"), "note": res.get("note") or "",
            "url": res.get("url") or "", "title": res.get("title") or "",
            "screenshot": res.get("screenshot") or "",
            "sessionid": bool(res.get("sessionid")),
            "logged_out_markers": res.get("logged_out_markers") or [],
            "body_excerpt": (res.get("body_excerpt") or "")[:200],
            "ck_age_hours": res.get("ck_age_hours"),
            "at": time.time(),
        }
        ALIVE_STATE["running"] = ""
        ALIVE_STATE["note"] = "%s：%s" % (account_key, res.get("note") or "")
        if ALIVE_STATE["queue"]:
            nxt = ALIVE_STATE["queue"].pop(0)
            LIVE_POOL.submit(_run_liveness, nxt)
            ALIVE_STATE["note"] = "测活中… 队列还剩 %d 个" % len(ALIVE_STATE["queue"])
        else:
            ALIVE_STATE["note"] = "测活跑完了"
    return res

def alive_quiet_wait(item: dict) -> dict:
    """「刚登录的号先别测」——登录静默期（默认 12 小时，可在面板上调/关）。

    ★ 为什么（用户 2026-10-03 实测）：刚登录完，自动测活马上就去开窗口进 dola 测一下
      —— 用户说"我刚登录他就自己测活不行的"。新会话应该先静一会儿。
    ★ 判据用 **dola CK 的 saved_at**（= 上次拿到会话的时间）：
      `list_accounts()` 已经算好成 `dola_age_hours`，这里直接用它。
      没有时间戳（比如手写的 CK）→ **不拦**（拦不住的不要假装拦得住）。
    ★ 和视频池的门槛无关：这里只管测活，出片不受静默期限制。
    """
    try:
        quiet_h = float(config.load_settings().get("alive_quiet_hours") or 0)
    except Exception:
        quiet_h = 0.0
    age = item.get("dola_age_hours")
    info = {"blocked": False, "quiet_h": quiet_h, "age_h": age, "left_h": 0.0, "why": ""}
    if quiet_h <= 0 or age is None:
        return info
    left = quiet_h - float(age)
    if left <= 0:
        return info
    info.update({"blocked": True, "left_h": round(left, 1),
                 "age_h": round(float(age), 1),
                 "why": ("刚登录 %.1f 小时，登录静默期 %.0f 小时内不测活"
                         "（还要等 %.1f 小时）" % (float(age), quiet_h, left))})
    return info

def liveness_gate(account_key: str, force: bool = False,
                  item: dict | None = None) -> dict:
    """能不能测活。现在两道门槛：

    ① 得有 dola CK（没 CK 的号没啥可测的）；
    ② **登录静默期**（默认 12 小时）：刚登录的号先别测 —— 用户实测："我刚登录
       他就自己测活不行的"。新会话该先静一会儿。`force=True` 可以强行测。
    ★ 「养号小时数」那条**已经删掉**了（用户说养号没用了），别再捡回来：
      静默期 ≠ 养号 —— 前者只是"登录后别立刻动它"。
    """
    if item is None:
        for a in accounts.list_accounts():
            if a.get("email") == account_key or a.get("dir_name") == account_key:
                item = a
                break
    item = item or {}
    age = (item or {}).get("dola_age_hours")
    if not (item or {}).get("has_dola_ck"):
        if (item or {}).get("handed_over"):
            return {"ok": False, "age_hours": age,
                    "why": "这个号的 CK 已经被 API 取走（交割），本机不再测活"}
        return {"ok": False, "why": "没有 dola CK（先跑一次登录）", "age_hours": age}
    quiet = alive_quiet_wait(item)
    if quiet["blocked"] and not force:
        return {"ok": False, "age_hours": age, "quiet": quiet, "why": quiet["why"]}
    return {"ok": True, "why": "", "age_hours": age, "quiet": quiet}

def video_gate(account_key: str, item: dict | None = None) -> dict:
    """能不能拿这个号去跑**视频任务**。

        规则：必须有 dola CK，且没有交割给下游；历史测活字段不再参与判断。
    """
    if item is None:
        for a in accounts.list_accounts():
            if a.get("email") == account_key or a.get("dir_name") == account_key:
                item = a
                break
    item = item or {}
    age = item.get("dola_age_hours")
    if item.get("handed_over"):
        return {"ok": False,
                "why": ("这个号的 CK 已经被 API 取走（交割给下游了），"
                        "本机不再用它出片 —— 否则两边同时用一个号会互掀"),
                "age_hours": age}
    if not item.get("has_dola_ck"):
        return {"ok": False, "why": "没有 dola CK"}
    return {"ok": True, "why": "", "age_hours": age}

def _startup_sweep() -> None:
    """开机先把上一轮漏下的浏览器收掉。

    ★ 为什么必须做：残留进程会**占着那个账号的 profile 锁**，
      之后这个号的每一次任务都会失败（新实例自己退出、把窗口交给旧实例）。
      这里只收 only_orphans（调试端口已经不响应的），正在被使用的浏览器不动。
    """
    try:
        res = sweep_browsers(only_orphans=True)
        killed = res.get("killed") or []
        if killed:
            print("[启动自清] 收掉 %d 个残留浏览器进程" % len(killed), flush=True)
            for k in killed:
                print("           pid %s （端口 %s）" % (k.get("pid"),
                                                          k.get("port") or "-"),
                      flush=True)
            print("[启动自清] 之后就干净了 —— 不需要你手动去任务管理器里关", flush=True)
        with accounts.PROFILE_CACHE_LOCK:
            rows = login_flow.list_our_browsers()
            if not any(r.get("error") for r in rows):
                active_profiles = [r.get("user_data_dir") for r in rows
                                   if r.get("user_data_dir")]
                stale_grab_profiles = login_flow._cleanup_grab_profiles(
                    keep=active_profiles)
                if stale_grab_profiles:
                    print("[缓存自清] 回收 %d 个遗留取 CK 临时 profile"
                          % len(stale_grab_profiles), flush=True)
                cache_result = accounts.clear_profile_caches(active_profiles)
                if cache_result["cleared_dirs"]:
                      print("[缓存自清] 清理 %d 个闲置账号缓存目录，释放 %.1f MB，跳过 %d 个运行中 profile"
                          % (cache_result["cleared_dirs"],
                             cache_result["bytes_freed"] / 1048576,
                             cache_result["skipped_active"]), flush=True)
    except Exception as exc:  # 自清失败不能影响启动
        print("[启动自清] 跳过：%s: %s" % (type(exc).__name__, exc), flush=True)

threading.Thread(target=_startup_sweep, name="startup-sweep",
                 daemon=True).start()

# ★ 让登录/测活那条路知道"谁在出片"（login_flow 不能反过来 import main，
#   所以用一个挂函数的方式），否则 LRU 收尾可能把正在出片那个号的窗口关掉。
try:
    login_flow.set_busy_source(lambda: list(video.busy_map().keys()))
except Exception:
    pass

# ---------- 【新增】自动测活（取代原来的「养号」）----------
# 为什么要它（用户 2026-10-03）：养号那套（等满 24 小时才测活/跑视频）没用了，
# 改成**定期自动测活** —— 到点就挑「最久没测过」的那个号测一下，一个测完再测下一个。
# 这样面板上的「活着 / 已失效」会自己更新，视频任务也不会派给一个已经掉线的号。
AUTO_ALIVE: dict = {"last_key": "", "last_at": 0.0, "skipped": ""}

def _auto_alive_tick() -> str:
    """跑一轮判断：该不该测、测谁。返回做了什么（给日志/状态用）。"""
    st = config.load_settings()
    try:
        iv_min = int(st.get("alive_check_interval_min") or 0)
    except Exception:
        iv_min = 0
    if iv_min <= 0:
        return "auto-alive: 间隔是 0（关掉了）"
    if ALIVE_STATE.get("running") or ALIVE_STATE.get("queue"):
        return "auto-alive: 上一个还没测完（running=%s queue=%d）" % (
            ALIVE_STATE.get("running"), len(ALIVE_STATE.get("queue") or []))
    rows = [a for a in accounts.list_accounts()
            if a.get("has_dola_ck") and (a.get("email") or a.get("dir_name"))]
    if not rows:
        return "auto-alive: 没有带 CK 的号"
    # ★ 正在出片的号**不碰**（默认会自动跳过它去挑下一个，而不是干等）
    try:
        busy = video.busy_map()
    except Exception:
        busy = {}
    free = [a for a in rows
            if (a.get("email") or a.get("dir_name")) not in busy]
    if not free:
        return "auto-alive: 所有号都在出片，跳过（%d 个）" % len(rows)
    available = [a for a in free if not alive_quiet_wait(a)["blocked"]]
    if not available:
        return ("auto-alive: %d 个号都在登录静默期（刚登录，等一等再测）"
                % len(free))
    rows = available
    rows.sort(key=lambda a: a.get("alive_checked_at") or 0)
    a = rows[0]
    key = a.get("email") or a.get("dir_name")
    last = a.get("alive_checked_at") or 0
    waited = (time.time() - last) if last else None
    if last and waited < iv_min * 60:
        # 最久没测的那个都还没到点 → 这一轮不用测
        return "auto-alive: 最久没测的 %s 才过了 %.0f 分钟（阈值 %d）" % (
            key, waited / 60.0, iv_min)
    LIVE_POOL.submit(_run_liveness, key)
    AUTO_ALIVE["last_key"] = key
    AUTO_ALIVE["last_at"] = time.time()
    return "auto-alive: 开始测 %s（上次 %s）" % (
        key, ("%.0f 分钟前" % (waited / 60.0)) if waited is not None else "从没测过")

def _auto_alive_loop() -> None:
    """每分钟醒一次看要不要测活。整条链路失败都不能把服务搞挂。"""
    while True:
        try:
            time.sleep(60)
            msg = _auto_alive_tick()
            if msg.startswith("auto-alive: 开始"):
                print("[自动测活] %s" % msg, flush=True)
            AUTO_ALIVE["skipped"] = msg
        except Exception as exc:
            print("[自动测活] 这轮出错（跳过）：%s: %s" % (type(exc).__name__, exc),
                  flush=True)

# 测活功能已按用户要求停用；旧数据保留，只供兼容读取。

def update_job(job_id: str, **fields) -> None:
    event = fields.pop("event", None)
    LAST_PROGRESS["at"] = time.time()      # ★ 心跳：登录流程每走一步都推一下
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if job is None:
            return
        job.update(fields)
        if event:
            job["events"].append({"ts": time.time(), **event})

def _job_is_human_wait(job: dict) -> bool:
    """这个任务是不是在「等你手动点验证」（这种没进展是正常的，不许当卡死杀）。

    ★ 抽成函数是为了能被门禁直接喂假任务验证。
    ★ 2026-10-24：**死号不算等人工** —— 「拒绝登录 / 组织两步验证政策」这种页面
      人工点也没用；不豁免它，哨兵才能把它清掉、队列换下一个号跑。
    """
    txt = "%s %s" % (job.get("step") or "", job.get("message") or "")
    if _is_hard_fail_text(txt):
        return False
    return bool(job.get("needs_human")) or any(
        k in txt for k in _HUMAN_WAIT_MARKERS)

def _reset_login_executor(why: str = "") -> None:
    """把可能已经挂死的登录线程池**整个换掉**（旧的不 wait，让它自生自灭）。

    ★ 为什么不杀掉那个线程：Python 没这个能力（它卡在 CDP 的 socket 读上）。
      但 EXECUTOR 只有 1 个 worker，留着它 = 之后所有登录永远排在队里。
    """
    global EXECUTOR
    old = EXECUTOR
    try:
        EXECUTOR = ThreadPoolExecutor(max_workers=config.MAX_LOGIN_CONCURRENCY,
                                      thread_name_prefix="login")
    except Exception:
        return
    try:
        old.shutdown(wait=False)          # ★ 绝不能 wait：挂住的那个不等它
    except Exception:
        pass
    _app_log("换掉可能挂死的登录线程池", why or "长期没有任何进展")

def _close_browsers_for(account_key: str) -> list:
    """关掉这个号正在用的浏览器（卡死时用：进程还在，但 CDP 已经不应答了）。

    ★ 2026-10-24 用户：“这种情况为什么要停，直接关闭浏览器继续运行不就行了吗”
      关掉进程后，挂住的那条线程会立刻从 socket 读上掉下来（异常退出），
      占号锁能正常放掉，下一个号也能马上开自己的浏览器 —— 不用重启服务。
    ★ 只按这个号的 profile 目录前缀收，绝不碰别的号。
    """
    killed = []
    try:
        prof = accounts.profile_dir(account_key, create=False)
        killed = (login_flow.sweep_browsers(prefix=str(prof)).get("killed") or [])
    except Exception:
        killed = []
    return killed

def _queue_attempt(job_id: str, attempt: int, call) -> None:
    """线程池里**真正被执行**的那一层：确认自己还是「当前那一次」提交再跑。

    ★ 用途：卡死换池后同一个 job 会被重新提交一次。旧的那一次（挂在旧池里、
      后来碰巧被放出来的）attempt 对不上就**直接让位** —— 绝不重复跑同一个号。
    """
    with QUEUE_REG_LOCK:
        rec = QUEUE_REG.get(job_id)
        cur = int(rec.get("attempt") or 0) if rec else attempt
    if cur != attempt:
        return
    try:
        call()
    finally:
        with QUEUE_REG_LOCK:
            rec = QUEUE_REG.get(job_id)
            if rec and int(rec.get("attempt") or 0) == attempt:
                QUEUE_REG.pop(job_id, None)

def _submit_login_job(job_id: str, call, attempt: int = 1):
    """把一个登录类任务排进登录线程池，**并登记**（卡死换池后还能重新排队）。"""
    with QUEUE_REG_LOCK:
        QUEUE_REG[job_id] = {"attempt": int(attempt), "call": call,
                             "at": time.time()}
    try:
        return EXECUTOR.submit(_queue_attempt, job_id, int(attempt), call)
    except Exception:
        with QUEUE_REG_LOCK:
            QUEUE_REG.pop(job_id, None)
        raise

def _forget_login_job(job_id: str) -> None:
    """任务已经结束/被取消 → 从排队登记簿里划掉（别在重排时再提它一次）。"""
    with QUEUE_REG_LOCK:
        QUEUE_REG.pop(job_id, None)

def _resubmit_queued_jobs(submit=None) -> list:
    """把**还排在队里、没轮到**的登录任务重新提交到（换过之后的）线程池。

    ★ 不这么做的话：`_reset_login_executor()` 换掉池子后，那些 future 还挂在**旧池**
      的队列里，而旧 worker 已经挂死 → 它们永远轮不到，只等着 15 分钟后被哨兵
      一个个判失败（用户截图就是这个：4 个号同时「卡在『排队中』」全部失败）。
    ★ 只重排 state 还是 queued 的；已经在跑的、已经结束的一律不碰。
    submit 可注入，门禁/探针用它验证「到底有没有重新提交」。
    """
    out = []
    with QUEUE_REG_LOCK:
        items = [(jid, dict(rec)) for jid, rec in QUEUE_REG.items()]
    for jid, rec in items:
        job = snapshot(jid) or {}
        st = job.get("state")
        if st in ("success", "failed", "canceled"):
            _forget_login_job(jid)        # 已经结束的，别在重排时再提它一次
            continue
        if st != "queued":
            continue
        nxt = int(rec.get("attempt") or 0) + 1
        with QUEUE_REG_LOCK:
            if jid in QUEUE_REG:
                QUEUE_REG[jid]["attempt"] = nxt
                QUEUE_REG[jid]["at"] = time.time()
        try:
            (submit or EXECUTOR.submit)(_queue_attempt, jid, nxt,
                                        rec.get("call"))
        except Exception:
            continue
        out.append(jid)
    return out

def _login_stuck_tick() -> list:
    """兜底哨兵：**在跑**的登录任务长时间没进展 → 关掉它的浏览器 + 判失败 + 换线程池。

    返回被判掉的任务（带 email / 卡在哪一步 / 多久没动），给面板和日志用。

    ★★ 2026-10-24 用户（截图：4 个号同时「卡在『排队中』」全判失败）：
      “这种情况为什么要停，直接关闭浏览器继续运行不就行了吗”
      规矩改成：
        ① **排队中的（state=queued，还没开浏览器）永远不因“没进展”判失败** ——
           它没东西可关、也没东西可救，判它失败就是把整批号杀掉；
        ② 真卡住的那个号：**先关掉它的浏览器**，再替它放掉占号锁、判失败；
        ③ 换线程池后把还排着的任务**重新提交**，让队列继续往下走（不用人工再点一遍）；
        ④ 没有人卡住、只是队列一直轮不到（worker 已挂死但任务记录都不在跑）
           → 同样换池重排，**不判失败**。
    """
    now = time.time()
    with JOBS_LOCK:
        live = [dict(j) for j in JOBS.values()
                if j.get("state") in ("running", "queued")]
    if not live:
        LAST_PROGRESS["at"] = now         # 没有在跑的 → 心跳跟着走，别攒着
        return []
    idle = now - float(LAST_PROGRESS.get("at") or now)
    if idle < LOGIN_STUCK_SEC:
        return []
    running = [j for j in live if j.get("state") == "running"]
    queued = [j for j in live if j.get("state") == "queued"]
    # ① 等人工点验证的号**绝不算卡**；它在占着唯一的 worker，排队的也别去动
    #    （动只会多开一个浏览器打架）。
    if running and all(_job_is_human_wait(j) for j in running):
        LAST_PROGRESS["at"] = now
        return []
    stuck = [j for j in running if not _job_is_human_wait(j)]
    if not stuck:
        # ③ 没有任何任务在跑，队列却一直没动 → 线程池是死的。不判失败，换池重排。
        if queued:
            _reset_login_executor("队列里 %d 个登录 %d 分钟没动"
                                  % (len(queued), int(idle // 60)))
            n = _resubmit_queued_jobs()
            _app_log("队列卡住已重排",
                      "%d 个排队的登录已重新提交（%d 分钟没动，没判它们失败）"
                      % (len(n), int(idle // 60)))
        LAST_PROGRESS["at"] = now
        return []
    out = []
    for j in stuck:
        jid = j.get("id") or ""
        email = j.get("account_key") or ""
        mins = int(idle // 60)
        # ② 先把它的浏览器关掉：进程不放，挂住的线程和 profile 锁都会一直赖着
        killed = _close_browsers_for(email)
        note = ("卡在「%s」%d 分钟没有任何进展 —— 已关掉这个号的浏览器（%d 个进程）、"
                "跳过它继续下一个；含「卡在」→ 账号池会自己再试，"
                "临时故障最多重试 %d 次"
                % ((j.get("step") or "?")[:40], mins, len(killed),
                   POOL_RETRY_MAX))
        try:
            # ★ 替那个挂住的线程把「占号锁」放掉 —— 不放的话这个号永远排不上
            busy.release(email, "login")
        except Exception:
            pass
        update_job(jid, state="failed", ended_at=now, step="卡住（已关窗口并跳过）",
                   error={"message": note}, message=note)
        try:
            accounts.update_account(email, last_job_id=jid, last_state="failed",
                                    last_message=note[:300])
        except Exception:
            pass
        _app_log("登录卡死，已关窗口并跳过",
                  "%s：%s（%d 分钟没动，关了 %d 个浏览器进程）"
                  % (email, note, mins, len(killed)))
        out.append({"id": jid, "email": email, "step": j.get("step") or "",
                    "idle_sec": int(idle), "closed": len(killed)})
    _reset_login_executor("有 %d 个登录任务卡住超过 %d 分钟" % (len(out), int(idle // 60)))
    # ③ 换完池子，把后面还排着的号接上 —— 不然它们永远轮不到（旧池的 worker 已挂死）
    n = _resubmit_queued_jobs()
    if n:
        _app_log("卡死的号已跳过", "队列里 %d 个登录已重新排队，接着跑" % len(n))
    LAST_PROGRESS["at"] = now
    return out

def _login_stuck_loop() -> None:
    """后台哨兵：面板关着也照样跑。"""
    while True:
        time.sleep(45)
        try:
            _login_stuck_tick()
        except Exception:
            continue

def snapshot(job_id: str) -> dict | None:
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        return dict(job) if job else None

def _new_job(account_key: str, kind: str) -> dict:
    job_id = f"{kind}_{uuid.uuid4().hex[:10]}"
    with JOBS_LOCK:
        JOBS[job_id] = {
            "id": job_id,
            "account_key": account_key,
            "kind": kind,
            "state": "queued",
            "step": "排队中",
            "message": "",
            "error": "",
            "created_at": time.time(),
            "started_at": None,
            "ended_at": None,
            "events": [],
        }
    return {"id": job_id}

def _save_submitted_ck(job_id: str, account_key: str, cookies: list[dict]) -> Path:
    """把提交的 CK 原文落到盘上 —— 出问题时能离线复现，不用让人重贴一遍。"""
    out = config.CAPTURE_DIR / f"{job_id}.submitted.json"
    out.write_text(json.dumps(cookies, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    # 顺便存一条 meta：任务的账号标识是内存态的，重启就丢；
    # 落了盘才能在重启后用「用这份 CK 再跑一次」
    (config.CAPTURE_DIR / f"{job_id}.meta.json").write_text(
        json.dumps({"account_key": account_key, "ts": time.time()},
                   ensure_ascii=False), encoding="utf-8")
    return out

def _run_auto(job_id: str, account_key: str) -> None:
    """一条龙：账号+密码 -> 自动登 Google -> 导出 CK -> 自动登 dola -> 存 dola CK。

    最后一段直接复用 _run_login（它已经把「注入 Google CK -> 登 dola -> 抓
    sessionid -> 存账号文件夹」这条链验证过了），所以这里只补第一步。
    """
    def report(**fields):
        update_job(job_id, **fields)

    if accounts.load_login_record(account_key).get("provider") == "facebook":
        if job_id in CANCELED:
            update_job(job_id, state="canceled", ended_at=time.time(), message="已取消")
            CANCELED.discard(job_id)
            return
        update_job(job_id, state="running", started_at=time.time(), step="Facebook CK 登录 → Dola")
        finalized = False
        def finish_facebook(result):
            nonlocal finalized
            _finish_dola_success(job_id, account_key, result['cookies'], result['note'],
                                 {key: result.get(key, {}) for key in
                                  ('facebook_token', 'facebook_injection', 'facebook_popup_injection', 'facebook_cookie_request',
                                   'facebook_login_method', 'facebook_ck_verified')})
            finalized = True
        res = login_flow.facebook_login_to_dola(
            job_id, account_key, report=report,
            should_cancel=lambda: job_id in CANCELED, on_success=finish_facebook)
        if finalized:
            CANCELED.discard(job_id)
            return
        if res.get("ok") and res.get("cookies"):
            _finish_dola_success(job_id, account_key, res["cookies"], res["note"],
                                 {"screenshot": res.get("screenshot", ""),
                                  "facebook_token": res.get("facebook_token", {}),
                                  "facebook_injection": res.get("facebook_injection", {}),
                                  "facebook_popup_injection": res.get("facebook_popup_injection", {})})
        else:
            canceled = job_id in CANCELED
            update_job(job_id, state="canceled" if canceled else "failed",
                       ended_at=time.time(), message=res.get("note", "登录失败"),
                       error="" if canceled else res.get("note", "登录失败"),
                       needs_human=res.get("needs_human", False),
                       screenshot=res.get("screenshot", ""))
            update_job(job_id, facebook_injection=res.get("facebook_injection", {}))
            update_job(job_id, facebook_popup_injection=res.get("facebook_popup_injection", {}))
            update_job(job_id, facebook_token=res.get("facebook_token", {}))
            update_job(job_id, facebook_cookie_request=res.get("facebook_cookie_request", {}))
            accounts.update_account(account_key, last_job_id=job_id,
                                    last_state="canceled" if canceled else "failed",
                                    last_message=res.get("note", "登录失败"))
        CANCELED.discard(job_id)
        return

    def should_cancel() -> bool:
        # ★ 这个函数必须在这里定义 —— 我在「同一个窗口登 dola」那步用了它，
        #   忘了定义，pyflakes 直接报 undefined name 拦下来了。
        #   （上一轮同样是"抽函数/加分支漏变量"，代价是白费一个花钱买的号。）
        return job_id in CANCELED

    update_job(job_id, state="running", started_at=time.time(),
               step="准备自动登录 Google")
    if job_id in CANCELED:
        update_job(job_id, state="canceled", ended_at=time.time(),
                   message="已取消")
        CANCELED.discard(job_id)
        return

    # ---- 第 1 步：自动登录 Google，拿 Google CK ----
    try:
        res = google_login_with_password(account_key, report=report,
                                        keep_open=True)
    except Exception as exc:
        update_job(job_id, state="failed", ended_at=time.time(),
                   error="%s: %s" % (type(exc).__name__, exc),
                   message="自动登录 Google 时抛异常")
        return

    cookies = res.get("cookies") or []
    if not res.get("ok") or not cookies:
        msg = res.get("note") or "自动登 Google 失败"
        needs_human = bool(res.get("needs_human"))
        if needs_human:
            # 人工验证这关程序做不了 —— 窗口必须留着，你点完再按「我已登完，继续」。
            # （只有这一种情况会留窗口，其余一律自动关）
            # ★ 不再往 msg 里拼「窗口给你留着…」那句：
            #   google_login_with_password 的 note 末尾已经带了，
            #   两处都拼就会出现两次（用户截图里就是重复了两遍）。
            pass
        else:
            # ★ 自动关：不给用户留手动「关闭浏览器」按钮（他明确要求的）
            _close_window(res.get("handle"), "Google 登录失败")
        update_job(job_id, state="failed", ended_at=time.time(),
                   message=msg, error=msg,
                   needs_human=needs_human,
                   google_url=res.get("url") or "",
                   screenshot=res.get("screenshot") or "")
        try:
            accounts.update_account(account_key, last_job_id=job_id,
                                    last_state="failed",
                                    last_message=msg[:300])
            accounts.append_history(account_key, event="auto_login_google",
                                    job_id=job_id, ok=False, note=msg[:300])
        except Exception:
            pass
        return

    update_job(job_id, step="Google 登录成功，开始登 dola",
               google_cookie_count=len(cookies),
               google_url=res.get("url") or "",
               event={"step": "拿到 Google CK", "note": "%d 条" % len(cookies)})
    try:
        accounts.save_google_ck(account_key, cookies,
                                {"source": "auto_login"})
    except Exception:
        pass

    # ---- 第 2 步（首选）：**同一个窗口新开标签直接登 dola** ----------
    # ★ 用户提的做法，比原来好：Google 的 CK 是分钟级的，原来要
    #   「A 窗口登 Google → 导 CK → 另开 B 窗口注入 CK」—— 一转手就可能过期，
    #   而且开两次浏览器慢。同一个窗口里直接去 dola，Google 已是登录态，
    #   点一下就过，几十秒内完成。
    handle = res.get("handle")
    if handle is not None:
        try:
            report(step="同一个窗口里新开标签去 dola")
            login_flow.attach_real_browser(login_flow._grab_playwright(),
                                           handle, fresh_page=False)
        except Exception as exc:
            update_job(job_id, event={"step": "重新接管窗口失败，改走老流程",
                                      "note": "%s: %s" % (type(exc).__name__, exc)})
            handle = None
    if handle is not None:
        try:
            dres = dola_login_in_session(job_id, account_key, handle,
                                         report, should_cancel)
        except Exception as exc:
            dres = {"ok": False, "note": "%s: %s" % (type(exc).__name__, exc),
                    "cookies": [], "url": "", "screenshot": ""}
        report(event={"step": "同窗口登 dola 结果", "note": dres.get("note") or ""})
        if dres.get("ok") and dres.get("cookies"):
            _finish_dola_success(job_id, account_key, dres["cookies"],
                                 dres.get("note") or "", dres)
            _close_window(handle, "登录成功")
            return
        # ⚠ 同窗口没登成。★ 窗口现在**自动关掉**（不再给用户一个手动关闭按钮）；
        #   然后退回「注入 CK」那条已验证过的兜底路（它会自己另开一个新窗口）。
        report(event={"step": "同窗口没登成，自动关掉它，改走「注入 CK」兜底流程"})
        _close_window(handle, "同窗口登 dola 失败")

    # ---- 第 2 步（兜底）：交给已有的 dola 登录链 ----
    _run_login(job_id, account_key, cookies)

def _finish_dola_success(job_id: str, account_key: str, cookies: list,
                         message: str, extra: dict | None = None) -> None:
    """dola 登录成功后的收尾：存档 + 写账号档案 + 记历史。"""
    try:
        out = config.CAPTURE_DIR / f"{login_flow.sanitize(account_key)}.dola-cookies.json"
        out.write_text(json.dumps(cookies, ensure_ascii=False, indent=2),
                       encoding="utf-8")
    except Exception:
        out = None
    saved = None
    try:
        saved = accounts.save_dola_ck(
            account_key, cookies,
            {"job_id": job_id,
             "sessionid_expires": accounts.dola_sessionid_expiry(cookies),
             "source": "same_session"})
    except Exception:
        pass
    if not saved:
        raise RuntimeError('Dola CK 保存失败，不能将登录任务标记成功')
    update_job(job_id, state="success", step="Dola 登录完成", message=message, error="",
               ended_at=time.time(),
               dola_cookie_count=len(cookies),
               captured_file=str(out) if out else "",
               captured_cookie_names=[c.get("name") for c in cookies],
               **(extra or {}))
    try:
        accounts.update_account(account_key, last_job_id=job_id,
                                last_state="success",
                                last_message=(message or "")[:300],
                                has_dola_ck=bool(saved),
                                dola_ck_saved_at=time.time() if saved else None,
                                dola_ck_file=str(saved) if saved else None)
        accounts.append_history(account_key, event="login", job_id=job_id,
                                ok=True, source="same_session",
                                dola_cookie_count=len(cookies),
                                note=(message or "")[:300])
    except Exception:
        pass
    # ★ 2026-10-13 用户要求：脸书号登录 dola 成功后，把脸书资料存进「脸书账号库」，
    #   并从这一刻开始算倒计时（到期后再拿这个号登一次 dola）。
    #   失败不能影响登录本身 —— 所以单独 try。
    try:
        fb_pool.saved_after_login(account_key)
    except Exception:
        pass

def _run_login(job_id: str, account_key: str, cookies: list[dict]) -> None:
    def report(**fields):
        update_job(job_id, **fields)

    def should_cancel() -> bool:
        return job_id in CANCELED

    update_job(job_id, state="running", started_at=time.time())
    try:
        ok, message = login_and_capture(job_id, account_key, cookies, report, should_cancel)
    except Exception as exc:  # 兜底：不要让 worker 静默死掉
        update_job(job_id, state="failed", error=f"{type(exc).__name__}: {exc}",
                   message="执行过程中抛异常", ended_at=time.time())
        try:
            accounts.update_account(account_key, last_job_id=job_id,
                                    last_state="failed",
                                    last_message=f"{type(exc).__name__}: {exc}"[:300])
            accounts.append_history(account_key, event="login_crash",
                                    job_id=job_id, error=str(exc)[:400])
        except Exception:
            pass
        return
    update_job(job_id,
               state="success" if ok else "failed",
               message=message,
               error="" if ok else message,
               ended_at=time.time())
    if job_id in CANCELED:
        update_job(job_id, state="canceled")
    CANCELED.discard(job_id)

    # ---- 写回账号档案 ----
    try:
        job = snapshot(job_id) or {}
        final_state = job.get("state") or ("success" if ok else "failed")
        saved = None
        if ok:
            # login_and_capture 成功时会把 dola cookie 存到 captured/<email>.dola-cookies.json
            cf = (job.get("captured_file") or "").strip()
            dola = []
            if cf and Path(cf).exists():
                try:
                    dola = json.loads(Path(cf).read_text(encoding="utf-8"))
                except Exception:
                    dola = []
            if not dola:
                # 收尾时浏览器被关掉的话，profile 里其实还留着 cookie，补捞一次
                try:
                    dola = harvest_dola_cookies(
                        account_key,
                        report=lambda **kw: update_job(job_id, **kw))
                except Exception as exc:
                    update_job(job_id, event={"step": "补捞 cookie 失败",
                                              "note": str(exc)[:200]})
            if dola:
                saved = accounts.save_dola_ck(
                    account_key, dola,
                    {"job_id": job_id,
                     "sessionid_expires": accounts.dola_sessionid_expiry(dola),
                     "source": "login"})
                update_job(job_id, dola_recovered_from_profile=bool(not cf))
        accounts.update_account(
            account_key, last_job_id=job_id, last_state=final_state,
            last_message=(message or "")[:300],
            has_dola_ck=bool(saved),
            dola_ck_saved_at=time.time() if saved else None,
            dola_ck_file=str(saved) if saved else None)
        accounts.append_history(
            account_key, event="login", job_id=job_id, ok=bool(ok),
            state=final_state, message=(message or "")[:400],
            google_verdict=job.get("google_verdict"),
            dola_cookie_count=job.get("dola_cookie_count"),
            dola_ck_file=str(saved) if saved else None)
    except Exception as exc:
        update_job(job_id, event={"step": "写账号档案失败", "note": str(exc)[:200]})

def _run_verify(job_id: str, account_key: str) -> None:
    def report(**fields):
        update_job(job_id, **fields)

    update_job(job_id, state="running", started_at=time.time())
    try:
        ok, message = verify_profile(account_key, report)
    except Exception as exc:
        update_job(job_id, state="failed", error=f"{type(exc).__name__}: {exc}",
                   ended_at=time.time())
        return
    update_job(job_id, state="success" if ok else "failed", message=message,
               error="" if ok else message, ended_at=time.time())

# ---------- 接口 ----------
class ParseIn(BaseModel):
    cookie_text: str
    default_domain: Optional[str] = None

class LoginIn(BaseModel):
    account_key: str
    cookie_text: str
    default_domain: Optional[str] = None

class VerifyIn(BaseModel):
    account_key: str

class ViewIn(BaseModel):
    account_key: str
    target: str = "dola"        # dola | google

class ImportIn(BaseModel):
    text: str
    auto_start: bool = False     # 导入后**直接排队跑**，不用再手动点
    skip_has_ck: bool = True     # 已经有 dola CK 的号不再重复跑

class AutoAllIn(BaseModel):
    text: str = ""               # ★ 文本框里粘的行：先保存，再排队（不然排到的是空）
    skip_has_ck: bool = True

class CheckIn(BaseModel):
    account_key: str = ""
    force: bool = False          # 兼容旧参数（以前用它跳过「养号小时数」，现在没这个闸门了）

class CheckAllIn(BaseModel):
    force: bool = False          # 兼容旧参数，同上
    skip_young: bool = False     # 兼容旧参数，同上

class DeleteAccountsIn(BaseModel):
    """批量删号：勾了几个删几个（每个 = 一整个文件夹）。"""
    account_keys: list[str] = []

class SettingsIn(BaseModel):
    video_concurrency: int | None = None
    # ★ 每个号之间的登录间隔（秒）—— 存在老接口里，只是多两个可选字段。
    login_interval_sec: int | None = None
    # ★ 池子里的号自动排队登录（后台常驻循环的开关）
    pool_auto_run: bool | None = None
    # ★ API 取号（交割）时，连账号文件夹一起删（默认开）
    ck_take_delete_account: bool | None = None
    # 对外 API 白名单（只在用 Bearer token 调用时生效；留空 = 不限制）
    api_allow_ips: str | None = None
    # ★ 脸书账号库：开启倒计时复用 + 多少天
    fb_reuse_enabled: bool | None = None
    fb_reuse_days: int | None = None

class BuyOneIn(BaseModel):
    import_pool: bool = True       # 买到就顺手导入账号池

class RescueIn(BaseModel):
    texts: list = []             # 要点的按钮文案（可多语言/多轮）
    account_key: str = ""
    do_export: bool = False      # True = 点完就导 CK 并接着登 dola

@app.get("/login")
def panel_login_page():
    return FileResponse(str(WEB_DIR / "login.html"),
                        headers={"Cache-Control": "no-store, max-age=0"})

class PanelLoginIn(BaseModel):
    user: str
    password: str

class ChangePwIn(BaseModel):
    old_password: str
    new_password: str

@app.post("/api/auth/login")
def panel_login(body: PanelLoginIn):
    if not auth.verify(AUTH, body.user, body.password):
        raise HTTPException(401, "用户名或密码不对")
    resp = JSONResponse({"ok": True, "user": AUTH["user"]})
    resp.set_cookie(auth.COOKIE_NAME, auth.make_session(AUTH), httponly=True,
                    samesite="lax", max_age=auth.SESSION_DAYS * 86400)
    return resp

@app.post("/api/auth/logout")
def panel_logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(auth.COOKIE_NAME)
    return resp

@app.get("/api/auth/me")
def panel_me():
    return {"user": AUTH["user"]}

# ---------------- 【新增】面板上看/重置对外 API Token ----------------
@app.get("/api/api-token")
def api_get_api_token(request: Request):
    """看当前对外 API Token + 当前白名单 + **你自己的调用方 IP**（面板上用）。

    ★ 报出 client_ip 是为了方便填白名单 —— 不然用户得自己去猜
      「我这个网站服务器的出口 IP 是多少」。
    """
    tok = API_TOKEN
    try:
        allow = (config.load_settings().get("api_allow_ips") or "").strip()
    except Exception:
        allow = ""
    return {"api_ok": True, "token": tok, "len": len(tok),
            "masked": (tok[:6] + "…" + tok[-4:]) if len(tok) > 12 else "…",
            "allow_ips": allow,
            "client_ip": _client_ip(request),
            "trust_proxy": os.getenv("SLICE_TRUST_PROXY", "") == "1",
            "usage": "curl -H 'Authorization: Bearer <token>' <BASE>/api/accounts"}

@app.post("/api/api-token/reset")
def api_reset_api_token():
    """重新生成 token（旧的马上失效，别的程序要换成新的）。"""
    global API_TOKEN
    API_TOKEN = secrets.token_urlsafe(24)
    try:
        config.save_settings({"api_token": API_TOKEN})
    except Exception:
        pass
    return {"api_ok": True, "token": API_TOKEN,
            "note": "已重新生成并存在本机 settings.json；旧的立刻失效，"
                    "正在对接的程序要换成新的"}

@app.post("/api/auth/change-password")
def panel_change_pw(body: ChangePwIn):
    if not auth.verify(AUTH, AUTH["user"], body.old_password):
        raise HTTPException(400, "当前密码不对")
    new = (body.new_password or "").strip()
    if len(new) < 6:
        raise HTTPException(400, "新密码至少 6 位")
    auth.set_password(AUTH, new)
    try:      # 改完就把明文文件删掉
        auth.AUTH_TXT.unlink()
    except Exception:
        pass
    return {"ok": True, "note": "密码已更新"}

@app.get("/")
def index():
    # ★ 禁止缓存：以前吃过亏 —— 前端文件改了，浏览器还在跑缓存里那份坏副本，
    #   反复怀疑代码。这里直接把 no-store 打上。
    return FileResponse(str(WEB_DIR / "index.html"),
                        headers={"Cache-Control": "no-store, max-age=0"})

# ---- 构建号：一眼看出「VPS 上跑的到底是不是最新一包」-------------------------
# ★ 为什么需要（2026-09-30 真实坑）：用户把 zip 复制上去但**没重启服务**，
#   进程里还是旧模块，于是「明明修好了却还是老报错」。当时靠一句重复的提示文案
#   才推断出「跑的是旧代码」。有构建号就不用猜了：面板上显示的和打包时打印的
#   对不上，就是没部署/没重启。
#   （算的是 app 下几个关键文件的 md5 前 8 位；只看源码，不看账号数据。）
#   ★ 教训：有模块漏算 → 改了它构建号不变，「看构建号判断部署没部署」当场失灵。
#     **新增模块必须同步加进这个清单**，pack_for_vps.py 里那份也要改（算法必须一致）。
BUILD_FILES = ("login_flow.py", "main.py", "accounts.py", "config.py", "busy.py",
               "cookie_parse.py", "web/index.html",
               # ★ 视频线（2026-10-02）：改了出片相关代码，构建号也必须变，
               #   否则「看构建号判断部署没部署」会当场失灵。
               #   captcha.py = 拼图人机验证的识别 + 抖动拖拽（出片必经之路）。
               "video.py", "video_runner.py", "captcha.py")

def _compute_build_id() -> str:
    import hashlib
    h = hashlib.md5()
    for rel in BUILD_FILES:
        try:
            h.update(Path(__file__).resolve().parent.joinpath(rel)
                     .read_bytes())
        except Exception:
            h.update(b"?")
    return h.hexdigest()[:8].upper()

BUILD_ID = _compute_build_id()

@app.get("/api/env")
def api_env():
    return {
        "build": BUILD_ID,
        "browser_lib": BROWSER_LIB,
        "browser_path": config.BROWSER_PATH,
        "headless": config.HEADLESS,
        "incognito": config.INCOGNITO,
        "dola_home": config.DOLA_HOME,
        "login_timeout_sec": config.LOGIN_TIMEOUT_SEC,
        "default_cookie_domain": config.DEFAULT_COOKIE_DOMAIN,
        "profile_root": str(config.PROFILE_ROOT),
    }

@app.post("/api/parse")
def api_parse(body: ParseIn):
    cookies, problems, kind = parse_cookie_text(body.cookie_text, body.default_domain)
    return {"kind": kind, "problems": problems,
            **summarize(cookies), **ck_completeness(cookies)}

@app.post("/api/google/open")
def api_google_open():
    """开一个**全新的干净窗口**让人工登录 Google（每次点都是新的，不带登录态）。

    导出/关闭时那个临时 profile 会被删掉 —— 所以你要加几个号都不会互相串。
    跑某个账号时用的是那个账号自己的目录（app/accounts/<邮箱>/profile），
    跟这里完全无关。
    """
    return GRAB_POOL.submit(google_grab_open).result(timeout=180)

@app.post("/api/google/export")
def api_google_export():
    """把常驻浏览器里的 Google cookie 导出成 JSON，直接填到文本框用。"""
    return GRAB_POOL.submit(google_grab_export).result(timeout=180)

@app.post("/api/google/close")
def api_google_close():
    return GRAB_POOL.submit(google_grab_close).result(timeout=60)

@app.get("/api/browsers")
def api_browsers():
    """我们现在开着哪些浏览器窗口（含僵尸进程）。"""
    rows = list_our_browsers()
    if rows and rows[0].get("error"):
        return {"ok": False, "error": rows[0]["error"], "items": [],
                "count": 0, "orphans": 0}
    orphans = [r for r in rows if not r.get("alive")]
    return {"ok": True, "items": rows, "count": len(rows),
            "orphans": len(orphans)}

@app.post("/api/browsers/close")
def api_browsers_close():
    """一键收掉我们启动的所有浏览器（你自己日常用的 Edge 不受影响）。"""
    busy = [j for j in list(JOBS.values())
            if j.get("state") in ("queued", "running")]
    try:  # 取 CK 那个常驻浏览器也一起收（它绑在专属线程上，必须丢回那个线程做）
        GRAB_POOL.submit(google_grab_close).result(timeout=30)
    except Exception:
        pass
    res = sweep_browsers()
    try:  # 顺手把取 CK 留下的临时 profile 目录清掉（进程杀了但目录还在）
        login_flow._cleanup_grab_profiles()
    except Exception:
        pass
    n = len(res.get("killed") or [])
    note = ("收掉 %d 个窗口" % n) if n else "没有需要关的窗口"
    if busy:
        note += "（注意：当时还有 %d 个任务在跑，会被一起打断）" % len(busy)
    return {"ok": res.get("ok", False), "found": res.get("found", 0),
            "killed": n,
            "items": [{"pid": k["pid"], "port": k.get("port"),
                       "user_data_dir": k.get("user_data_dir")}
                      for k in (res.get("killed") or [])],
            "busy_jobs": len(busy), "note": note}

@app.post("/api/login")
def api_login(body: LoginIn):
    account_key = (body.account_key or "").strip()
    if not account_key:
        raise HTTPException(400, "邮箱（账号标识）必填 —— 它同时是去重键和 profile 目录名")
    cookies, problems, kind = parse_cookie_text(body.cookie_text, body.default_domain)
    if not cookies:
        raise HTTPException(400, "解析后没有任何可用的 cookie：" + "；".join(problems[:3]))
    inv = cookie_inventory(cookies)
    job = _new_job(account_key, "login")
    try:
        submitted = _save_submitted_ck(job["id"], account_key, cookies)
    except Exception as exc:  # 存不下来不该拦住主流程
        submitted = None
        update_job(job["id"], event={"step": "存档 CK 失败", "note": str(exc)[:200]})

    # ★ 落到账号文件夹：一个号一个目录（加号就是加文件夹，重启不丢）
    try:
        accounts.ensure_account(account_key)
        ck_file = accounts.save_google_ck(
            account_key, cookies,
            {"cookie_count": len(cookies), "job_id": job["id"],
             "key_present": inv.get("google_key_present"),
             "key_missing": inv.get("google_key_missing")})
        accounts.update_account(account_key, last_job_id=job["id"],
                                last_state="queued",
                                google_ck_file=str(ck_file),
                                google_ck_saved_at=time.time(),
                                cookie_count=len(cookies))
        accounts.append_history(account_key, event="submit", job_id=job["id"],
                                cookie_count=len(cookies),
                                key_missing=inv.get("google_key_missing"))
    except Exception as exc:
        update_job(job["id"], event={"step": "写账号文件夹失败", "note": str(exc)[:200]})

    update_job(job["id"], parse_kind=kind, parse_problems=problems,
               cookie_count=len(cookies),
               submitted_file=str(submitted) if submitted else "")
    _submit_login_job(
        job["id"],
        lambda: _run_account_job_guarded(job["id"], account_key, "login",
                                         _run_login, cookies))
    return job

@app.post("/api/verify")
def api_verify(body: VerifyIn):
    account_key = (body.account_key or "").strip()
    if not account_key:
        raise HTTPException(400, "邮箱必填")
    job = _new_job(account_key, "verify")
    _submit_login_job(
        job["id"],
        lambda: _run_account_job_guarded(job["id"], account_key, "login",
                                         _run_verify))
    return job

@app.post("/api/jobs/{job_id}/relogin")
def api_relogin(job_id: str):
    """用这个任务存档的 CK 再跑一次登录（不用重贴，方便反复调试同一条链）。"""
    job = snapshot(job_id)
    if not job:
        raise HTTPException(404, "job not found")
    path = (job.get("submitted_file") or "").strip()
    if not path or not Path(path).exists():
        raise HTTPException(400, "这个任务没有存档的 CK（submitted_file 为空）")
    try:
        cookies = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:
        raise HTTPException(400, "存档的 CK 读不出来：%s" % exc)
    if not cookies:
        raise HTTPException(400, "存档的 CK 是空的")
    new = _new_job(job["account_key"], "login")
    update_job(new["id"], parse_kind="archived", parse_problems=[],
               cookie_count=len(cookies), submitted_file=path)
    _submit_login_job(
        new["id"],
        lambda: _run_account_job_guarded(new["id"], job["account_key"], "login",
                                         _run_login, cookies))
    return new

@app.get("/api/captured")
def api_captured():
    """列出所有存档的 CK（重启也不丢），供「再跑一次」用。"""
    items = []
    for p in config.CAPTURE_DIR.glob("*.submitted.json"):
        job_id = p.name[: -len(".submitted.json")]
        account_key, ts = "", 0.0
        mp = config.CAPTURE_DIR / f"{job_id}.meta.json"
        if mp.exists():
            try:
                meta = json.loads(mp.read_text(encoding="utf-8"))
                account_key = meta.get("account_key", "")
                ts = float(meta.get("ts") or 0)
            except Exception:
                pass
        try:
            count = len(json.loads(p.read_text(encoding="utf-8")))
        except Exception:
            count = -1
        items.append({"job_id": job_id, "file": p.name, "cookies": count,
                      "account_key": account_key, "mtime": p.stat().st_mtime,
                      "ts": ts or p.stat().st_mtime})
    items.sort(key=lambda x: x["ts"], reverse=True)
    return {"items": items, "dir": str(config.CAPTURE_DIR)}

class ReloginFileIn(BaseModel):
    file: str
    account_key: Optional[str] = None

@app.post("/api/captured/relogin")
def api_captured_relogin(body: ReloginFileIn):
    """用某份存档 CK 发起一次登录（不用重贴）。"""
    name = os.path.basename((body.file or "").strip())
    p = config.CAPTURE_DIR / name
    if not name.endswith(".submitted.json") or not p.exists():
        raise HTTPException(400, "找不到存档：%s" % name)
    try:
        cookies = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        raise HTTPException(400, "存档读不出来：%s" % exc)
    if not cookies:
        raise HTTPException(400, "存档是空的")

    account_key = (body.account_key or "").strip()
    if not account_key:
        mp = config.CAPTURE_DIR / (name[: -len(".submitted.json")] + ".meta.json")
        if mp.exists():
            try:
                account_key = (json.loads(mp.read_text(encoding="utf-8"))
                               .get("account_key") or "").strip()
            except Exception:
                pass
    if not account_key:
        raise HTTPException(400, "这份存档没有账号标识，请在请求里带上 account_key")

    new = _new_job(account_key, "login")
    update_job(new["id"], parse_kind="archived", parse_problems=[],
               cookie_count=len(cookies), submitted_file=str(p))
    _submit_login_job(
        new["id"],
        lambda: _run_account_job_guarded(new["id"], account_key, "login",
                                         _run_login, cookies))
    return new

@app.post("/api/detect-email")
def api_detect_email(body: ParseIn):
    """认出这批 cookie 是哪个 Google 号（顺带告诉你这个 CK 能不能用）。

    浏览器一次只能开一个，所以后台有任务在跑时直接拒绝。
    """
    cookies, problems, _kind = parse_cookie_text(body.cookie_text,
                                                 body.default_domain)
    if not cookies:
        raise HTTPException(400, "解析后没有任何可用的 cookie："
                            + "；".join(problems[:3]))
    with JOBS_LOCK:
        busy = [j["id"] for j in JOBS.values()
                if j.get("state") in ("running", "queued")]
    if busy:
        raise HTTPException(409, "后台有任务在跑（%s），浏览器一次只能开一个，"
                                 "等它跑完再试" % busy[0])
    try:
        return EXECUTOR.submit(detect_google_email, cookies).result(timeout=180)
    except Exception as exc:
        raise HTTPException(500, "%s: %s" % (type(exc).__name__, exc))

@app.post("/api/accounts/import")
def api_accounts_import(body: ImportIn):
    """批量录入「账号|密码|辅助邮箱」—— **辅助邮箱自动过滤，不会被当成账号**。

    auto_start=True：导入完**直接排队开始跑**（不用再一个个点「自动登录」）。
    执行器是**单线程**的，所以天然是「一个号跑完再跑下一个」。
    """
    res = import_login_records(body.text)
    res["queued"] = []
    res["queue_skipped"] = []
    res["already_ok"] = []
    if body.auto_start:
        q = _queue_auto_for(res.get("added", []) + res.get("updated", []),
                            skip_has_ck=body.skip_has_ck)
        res["queued"] = q["queued"]
        res["queue_skipped"] = q["no_password"]
        res["already_ok"] = q["already_ok"]
        res["note"] += "；" + _queue_note(q)
    return res

def _queue_auto_for(emails: list, skip_has_ck: bool = True) -> dict:
    """把一批账号丢进队列逐个跑。返回排上的清单。

    ★ 语义（用户反复强调）：**排队只跟「还没登录好、需要去登录」的号有关**。
      - 已经有 dola CK 的号 = 已经登录好了 → 根本不用跑，也**不会**出现在
        「跳过 / 没排队」清单里（之前把它们列出来，用户看到的就是
        「我粘的号跟这个号有什么关系？」这种莫名其妙的结果）。
      - 没录密码的号排不了，这个必须告诉用户（他得去补录）。
    """
    queued, no_password, already_ok = [], [], []
    for email in emails:
        email = (email or "").strip()
        if not email:
            continue
        # ① 先看是不是已经登录好了 —— 这种号压根不参与排队
        if skip_has_ck and accounts.load_dola_ck(email):
            already_ok.append(email)
            continue
        # ② 没密码 = 自动登录做不了，得让用户知道
        rec = accounts.load_login_record(email) or {}
        if not accounts.can_auto_login(rec):
            no_password.append({"email": email, "why": "缺少 Google 密码或 Facebook CK"})
            continue
        job = _new_job(email, "auto")
        update_job(job["id"], account_key=email,
                   event={"step": "已排队", "note": "自动登录 → Dola"})
        # ★ 2026-10-24：整批排队的号都**登记**在册。前面那个号把线程池挂死时，
        #   哨兵换池后会把「还排着的」重新提交 —— 不会像以前那样一起判失败。
        _submit_login_job(job["id"],
                          lambda jid=job["id"], addr=email:
                          _run_auto_guarded(jid, addr))
        queued.append({"email": email, "job_id": job["id"]})
    return {"queued": queued, "skipped": no_password,
            "no_password": no_password, "already_ok": already_ok}

def _queue_note(q: dict) -> str:
    """排队结果的一句话说明（统一口径，免得各接口写法不一致）。"""
    note = "已排队 %d 个（一个跑完再跑下一个）" % len(q["queued"])
    if q.get("already_ok"):
        note += "；另有 %d 个已经登录好了，没动它们" % len(q["already_ok"])
    if q.get("no_password"):
        note += "；%d 个没录密码，排不了" % len(q["no_password"])
    return note

def _close_window(handle, why: str = "") -> bool:
    """把一次登录用的**临时窗口**收掉（连临时 profile 一起删）。

    ★ 用户要求：浏览器由程序自动开、自动关，别再给他一个手动的「关闭浏览器」按钮。
    ⚠ 只能用在临时窗口（google_login_with_password 开的那个）；
      账号自己的 profile 目录不能碰。
    """
    if not handle:
        return False
    try:
        login_flow.close_real_browser(handle)
    except Exception:
        pass
    wiped = False
    try:
        wiped = bool(login_flow._wipe_dir(handle.get("profile_dir") or "", tries=3))
    except Exception:
        pass
    try:
        if login_flow.GRAB.get("handle") is handle:
            login_flow.GRAB.update({"handle": None, "playwright": None,
                                    "profile": None})
    except Exception:
        pass
    return wiped

@app.post("/api/accounts/auto-login-all")
def api_accounts_auto_login_all(body: AutoAllIn | None = None):
    """把**所有已录入密码、且还没有 dola CK** 的账号排到队列里逐个跑。

    ★ 如果 body.text 里也粘了账号行，会**先保存再排队** —— 不这样做的话，
      用户粘了新号却只点了这个按钮，新号不会被存下来，报告里只会出现
      一个跟他无关的旧号（真的发生过，很难解释）。
    """
    text = ((body.text if body else "") or "").strip()
    skip_has_ck = True if body is None else body.skip_has_ck
    imported = import_login_records(text) if text else None
    emails = [a["email"] for a in accounts.list_accounts()
              if a.get("email")]
    q = _queue_auto_for(emails, skip_has_ck=skip_has_ck)
    out = {"ok": True, "queued": q["queued"], "skipped": q["no_password"],
           "no_password": q["no_password"], "already_ok": q["already_ok"],
           "count": len(q["queued"]), "note": _queue_note(q)}
    if imported is not None:
        out["imported"] = {
            "added": imported.get("added", []),
            "updated": imported.get("updated", []),
            "skipped": imported.get("skipped", []),
            "filtered_recovery": imported.get("filtered_recovery", []),
        }
        if not out["count"] and (out["imported"]["added"] or out["imported"]["updated"]):
            out["note"] += "；但文本框里那几个号一个都没排上（看下面的原因）"
    return out

@app.delete("/api/accounts/{account_key}")
def api_account_delete(account_key: str):
    """删掉一个账号：先关掉用着它的窗口，再把整个文件夹删掉。"""
    account_key = (account_key or "").strip()
    if not account_key:
        raise HTTPException(400, "账号必填")
    d = accounts.account_dir(account_key)
    if not d.exists():
        raise HTTPException(404, "没有这个账号：%s" % account_key)
    prof = accounts.profile_dir(account_key, create=False)
    killed = []
    try:
        killed = sweep_browsers(prefix=str(prof)).get("killed") or []
        time.sleep(0.6)
        sweep_browsers(prefix=str(prof))
    except Exception:
        pass
    ok = accounts.delete_account(account_key)
    try:
        accounts.ACCOUNTS_DIR.exists()  # noqa: B018  仅探测目录仍在
    except Exception:
        pass
    return {"ok": ok, "note": ("已删除 %s（文件夹 %s，含 ck / 历史 / 浏览器数据）"
                               % (account_key, d.name)) if ok
            else "删除失败：文件夹可能被占用（先把窗口关掉再试）",
            "closed_browsers": len(killed)}

@app.post("/api/accounts/delete")
def api_accounts_delete(body: DeleteAccountsIn | None = None):
    """**批量删号**：勾几个删几个（每个 = 一整个文件夹：CK / 历史 / 浏览器数据）。

    为什么要它（用户 2026-10-03）："一个一个点开删除好麻烦"。
    三道保护（都是实测过的坑，别去掉）：
      · **正在出片的号不删** —— 删了会把任务打断；那种号的窗口也未必关得掉；
      · **正在测活的号先跳过** —— 测活和出片用的是同一个窗口，硬删会两头都乱；
      · **空列表直接 400** —— 前端要是勾选收集坏了，绝不能变成"什么都没勾就全删"。
    """
    keys, seen = [], set()
    for k in ((body.account_keys if body else []) or []):
        k = str(k or "").strip()
        if k and k not in seen:
            seen.add(k)
            keys.append(k)
    if not keys:
        raise HTTPException(400, "没有勾选任何账号（account_keys 是空的）")

    try:
        busy = video.busy_map()
    except Exception:
        busy = {}
    with ALIVE_LOCK:
        alive_running = str(ALIVE_STATE.get("running") or "")
        alive_queue = set(ALIVE_STATE.get("queue") or [])

    deleted, skipped, missing = [], [], []
    for k in keys:
        holder = busy.get(k)
        if holder:
            skipped.append({"account_key": k,
                            "why": "正在出片（任务 %s）—— 删了会把任务打断，等它跑完再删"
                                   % holder})
            continue
        if k == alive_running or k in alive_queue:
            skipped.append({"account_key": k,
                            "why": "正在测活（用的是同一个浏览器窗口）—— 等它测完再删"})
            continue
        d = accounts.account_dir(k)
        if not d.exists():
            missing.append(k)
            continue
        prof = accounts.profile_dir(k, create=False)
        try:
            sweep_browsers(prefix=str(prof))
            time.sleep(0.5)
            sweep_browsers(prefix=str(prof))
        except Exception:
            pass
        if accounts.delete_account(k):
            deleted.append(k)
        else:
            skipped.append({"account_key": k,
                            "why": "删除失败：文件夹可能还被占用（把它的窗口关掉再试）"})
    note = ("删掉了 %d 个" % len(deleted)) if deleted else "一个都没删"
    if skipped:
        note += "，跳过 %d 个（见下面原因）" % len(skipped)
    if missing:
        note += "，%d 个本来就没有" % len(missing)
    return {"ok": bool(deleted) and not skipped, "deleted": deleted,
            "skipped": skipped, "missing": missing, "note": note}

@app.post("/api/accounts/cleanup-handovers")
def api_cleanup_handovers():
    """把**已经交割出去的号**的残留文件夹清掉（用户 2026-10-03 要求）。

    为什么需要它：早期"交割"只删 CK 文件、把号标成 handed_over → 面板上留着
    一个空壳（"ck 是删了但是这个记录还留着应该也一起删掉的"）。现在交割默认连
    文件夹一起删，但**之前留下的**空壳得有个地方一次清掉。

    安全边界（故意收得很紧）：**只删 handed_over=True 的号**，
    而且删之前照样往 `app/ck_handed_over.jsonl` 记台账（留痕不跟着一起没）。
    """
    removed, skipped = [], []
    for a in accounts.list_accounts():
        key = a.get("email") or a.get("dir_name") or ""
        if not key or not a.get("handed_over"):
            continue
        holder = video.busy_map().get(key)
        if holder:
            skipped.append({"account_key": key,
                            "why": "正在出片（任务 %s）" % holder})
            continue
        with ALIVE_LOCK:
            if key == ALIVE_STATE.get("running"):
                skipped.append({"account_key": key, "why": "正在测活"})
                continue
        _log_handover({"account_key": key, "by": _client_ip(None) or "?",
                       "ck_deleted": not a.get("has_dola_ck"),
                       "wiped_profile": True, "delete_account": True,
                       "ck_saved_at": a.get("dola_saved_at"),
                       "note": "cleanup-handovers：清掉已交割的空壳"})
        try:
            d = accounts.account_dir(key)
            try:
                sweep_browsers(prefix=str(d))
                time.sleep(0.4)
                sweep_browsers(prefix=str(d))
            except Exception:
                pass
            if accounts.delete_account(key):
                removed.append(key)
            else:
                skipped.append({"account_key": key,
                                "why": "删除失败：文件夹可能被占用"})
        except Exception as exc:
            skipped.append({"account_key": key, "why": str(exc)[:100]})
    return {"ok": True, "removed": removed, "skipped": skipped,
            "note": ("清掉了 %d 个已交割的空壳账号" % len(removed)) if removed
                    else "没有已交割的空壳账号要清"}

@app.post("/api/accounts/auto-login")
def api_accounts_auto_login(body: VerifyIn):
    """一条龙：用录入的账号+密码 → 自动登 Google → 拿 Google CK →
    自动登 dola → 拿 dola CK。全程后台跑，进度看「任务」卡片。"""
    account_key = (body.account_key or "").strip()
    if not account_key:
        raise HTTPException(400, "账号必填")
    rec = accounts.load_login_record(account_key) or {}
    if not accounts.can_auto_login(rec):
        raise HTTPException(
            400, "缺少登录凭据：请导入 Google 账号密码或 Facebook UID 和 CK")
    job = _new_job(account_key, "auto")
    update_job(job["id"], account_key=account_key,
               event={"step": "已排队", "note": "自动登录 → Dola"})
    _submit_login_job(job["id"],
                      lambda: _run_auto_guarded(job["id"], account_key))
    return {"ok": True, "job_id": job["id"],
            "note": "已开始：自动登录 → Dola"}

@app.post("/api/accounts/rescue")
def api_accounts_rescue(body: RescueIn):
    """【现场救火】在还开着的窗口里按文案点东西（不同语种的页面），
    然后回报现状（截图 + 页面上还有哪些按钮）。

    do_export=True 时：点完直接导出 Google CK 并接着自动登 dola。
    """
    texts = body.texts or []
    if body.do_export:
        account_key = (body.account_key or "").strip()
        if not account_key:
            raise HTTPException(400, "do_export 时必须给 account_key")
        job = _new_job(account_key, "auto")
        update_job(job["id"], account_key=account_key,
                   step="现场点击 → 导 CK → 登 dola",
                   event={"step": "现场救火", "note": "点：%s" % "、".join(texts)})
        _submit_login_job(
            job["id"],
            lambda: _run_account_job_guarded(job["id"], account_key, "login",
                                             _run_rescue_and_continue, texts))
        return {"ok": True, "job_id": job["id"],
                "note": "已开始：现场点击 → 导 CK → 自动登 dola"}
    return GRAB_POOL.submit(rescue_grab, texts).result(timeout=180)

def _run_rescue_and_continue(job_id: str, account_key: str, texts: list) -> None:
    """现场点掉那几下 -> 导出 CK -> 接着跑 dola 登录链。"""
    def report(**fields):
        update_job(job_id, **fields)

    update_job(job_id, state="running", started_at=time.time())
    try:
        resc = GRAB_POOL.submit(rescue_grab, texts).result(timeout=180)
    except Exception as exc:
        resc = {"ok": False, "note": "%s: %s" % (type(exc).__name__, exc)}
    report(event={"step": "现场点击结果",
                  "note": "｜".join(str(x) for x in (resc.get("clicked") or []))
                          or (resc.get("note") or "没点任何东西")})
    if not resc.get("ok"):
        msg = resc.get("note") or "现场点击失败"
        update_job(job_id, state="failed", ended_at=time.time(),
                   message=msg, error=msg)
        return
    _continue_after_grab(job_id, account_key, resc)

@app.post("/api/accounts/rescue/status")
def api_accounts_rescue_status(body: RescueIn | None = None):
    """不开新任务，只看现在那个窗口长什么样 + 有哪些按钮可点。"""
    return GRAB_POOL.submit(rescue_grab, []).result(timeout=120)

@app.post("/api/accounts/auto-login/resume")
def api_accounts_auto_login_resume(body: VerifyIn):
    """人工把验证码点完之后，接着跑：从**还开着的那个窗口**导 CK → 自动登 dola。

    ★ 为什么需要：Google 弹「确认是你本人 / 两步验证」时程序做不了，
      但窗口被我们故意留着了。你点完验证 → 点这个 → 从同一个窗口把 cookie 导出来，
      后面「登 dola、存 dola CK」就全自动了。
    """
    account_key = (body.account_key or "").strip()
    if not account_key:
        raise HTTPException(400, "账号必填")
    job = _new_job(account_key, "auto")
    update_job(job["id"], account_key=account_key,
               step="从留着的窗口导出 Google CK",
               event={"step": "续跑", "note": "人工已完成验证，接着导 CK 并登 dola"})
    _submit_login_job(
        job["id"],
        lambda: _run_account_job_guarded(job["id"], account_key, "login",
                                         _run_auto_resume))
    return {"ok": True, "job_id": job["id"],
            "note": "已开始：从留着那个窗口导 CK → 自动登 dola"}

def _run_auto_resume(job_id: str, account_key: str) -> None:
    """续跑：导出 CK（用还开着的窗口）→ 保存 → 跑 dola 登录链。"""
    update_job(job_id, state="running", started_at=time.time())
    _continue_after_grab(job_id, account_key)

def _continue_after_grab(job_id: str, account_key: str, ctx: dict | None = None) -> None:
    """从「还开着的窗口」导出 Google CK → 存下来 → 接着自动登 dola。

    ★ 抽成函数是因为有两条路都要用它：
      ① 人工在窗口里点完验证后点「续跑」
      ② 我在现场用 rescue 点掉某个没见过的页面之后继续
    """
    try:
        exp = GRAB_POOL.submit(google_grab_export).result(timeout=180)
    except Exception as exc:
        exp = {"ok": False, "note": "%s: %s" % (type(exc).__name__, exc)}
    cookies = []
    try:
        cookies = json.loads(exp.get("cookies_json") or "[]")
    except Exception:
        cookies = []
    if not exp.get("ok") or not cookies:
        msg = "没能从窗口里导出 Google CK：" + (exp.get("note") or "未知原因")
        update_job(job_id, state="failed", ended_at=time.time(),
                   message=msg, error=msg)
        try:
            accounts.append_history(account_key, event="auto_resume", job_id=job_id,
                                    ok=False, note=msg[:300])
        except Exception:
            pass
        return

    update_job(job_id, google_cookie_count=len(cookies),
               step="拿到 Google CK，开始登 dola",
               email=exp.get("email") or "",
               event={"step": "续跑：拿到 Google CK", "note": "%d 条" % len(cookies)})
    try:
        accounts.save_google_ck(account_key, cookies, {"source": "auto_resume"})
    except Exception:
        pass
    _run_login(job_id, account_key, cookies)

@app.get("/api/accounts/view")
def api_account_view_status():
    return VIEW_POOL.submit(account_view_status).result(timeout=30)

@app.post("/api/accounts/view")
def api_account_open_view(body: ViewIn):
    """开一个干净窗口、注入这个账号的 ck、打开 dola/Google，留着给人看。"""
    return VIEW_POOL.submit(account_open_view, body.account_key,
                            body.target).result(timeout=180)

@app.post('/api/accounts/{account_key}/2fa-code')
def api_account_2fa_code(account_key: str):
    rec = accounts.load_login_record(account_key)
    if not rec:
        raise HTTPException(404, '账号不存在')
    secret = rec.get('two_factor_secret')
    if rec.get('provider') != 'facebook' or not secret:
        raise HTTPException(400, '此账号未保存可生成验证码的 Facebook 2FA 密钥')
    now = time.time()
    try:
        code = login_flow._facebook_totp(secret, now)
    except Exception:
        raise HTTPException(400, '此账号的 2FA 密钥格式不正确')
    return JSONResponse({'code': code, 'server_time': now,
                         'expires_at': (int(now) // 30 + 1) * 30},
                        headers={'Cache-Control': 'no-store', 'Pragma': 'no-cache'})

@app.post("/api/accounts/view/close")
def api_account_close_view():
    return VIEW_POOL.submit(account_close_view).result(timeout=60)

@app.get("/api/accounts/details")
def api_account_details(email: str):
    if not accounts.account_dir(email).is_dir():
        raise HTTPException(404, "账号不存在")
    return accounts.account_details(email)

@app.get("/api/accounts/page")
def api_accounts_page(offset: int = 0, limit: int = 100, keyword: str = ""):
    offset = max(0, offset)
    limit = min(200, max(1, limit))
    items, total = accounts.list_accounts_page(offset, limit, keyword)
    for a in items:
        key = a.get("email") or a.get("dir_name") or ""
        vg = video_gate(key, item=a)
        a["can_video"] = vg["ok"]
        a["video_block_reason"] = vg["why"]
        a["can_check_alive"] = False
        a["alive_block_reason"] = "测活功能已停用"
        a["too_young"] = False
        a["handed_over"] = bool(a.get("handed_over"))
    return {"items": items, "total": total, "offset": offset, "limit": limit}

@app.get("/api/accounts")
def api_accounts():
    items = accounts.list_accounts()
    # ★ 新增字段（不动任何老字段）：这个号现在能不能测活 / 能不能跑视频任务。
    for a in items:
        key = a.get("email") or a.get("dir_name") or ""
        vg = video_gate(key, item=a)
        a["can_video"] = vg["ok"]
        a["video_block_reason"] = vg["why"]
        # 兼容旧客户端保留字段，但测活已移除，不再允许发起检查。
        a["can_check_alive"] = False
        a["alive_block_reason"] = "测活功能已停用"
        # ★ 2026-10-03：「养号」取消后不再有"太新"这回事，保留字段是为了不打破旧前端。
        a["too_young"] = False
        # ★ CK 是否已被 API 取走（交割）。**永远给这个键**（没交割就是 false）——
        #   下游脚本不用先判断"字段在不在"（文档里承诺了这个字段）。
        a["handed_over"] = bool(a.get("handed_over"))
    return {"items": items, "dir": str(accounts.ACCOUNTS_DIR)}

@app.post("/api/accounts/cleanup-cache")
def api_accounts_cleanup_cache():
    with accounts.PROFILE_CACHE_LOCK:
        rows = login_flow.list_our_browsers()
        if any(r.get("error") for r in rows):
            raise HTTPException(503, "无法确认浏览器占用情况，已跳过缓存清理")
        active_profiles = [r.get("user_data_dir") for r in rows
                           if r.get("user_data_dir")]
        result = accounts.clear_profile_caches(active_profiles)
    return {"ok": True, **result,
            "note": "清理完成；Cookies、CK、登录历史和 Local Storage 均未改动"}

# ---------------- 【新增】导出 dola CK（一个号一个 JSON 文件）----------------
# ★ 用户要的：把号里的 dola CK 导出来（就是账号文件夹里那份 `<面板名字>.dola.ck.json`
#   的原样字节；老账号里那份叫 `dola.ck.json`，两个名字都认）。
#   **一个号一个文件**，导哪些号由用户自己挑；能单选也能多选（多选打包成 zip）。
# ★ 为什么不重新拼 JSON、而是直接把文件字节发出去：这样导出的东西和「浏览器里正在用的
#   那份」**字节一致**，不会因为字段顺序/新增字段对不上而出现「导入回去不能用」。
class CkExportIn(BaseModel):
    account_keys: list[str] = []
    # ★ 2026-10-03（用户要求）：API 取走 CK 之后**要删掉**（交割语义）。
    #   None = 按调用方式定：带 Bearer token 的（外部对接）默认删；面板 cookie 调用默认不删。
    consume: bool | None = None
    # 连浏览器数据（profile）也一起删 —— 真正"一点都不留"。默认不删。
    wipe_profile: bool = False
    # ★ 连**整个账号文件夹**一起删（取走即删号）。None = 按设置 `ck_take_delete_account`
    #   （默认开）。用户原话："给 js 的 ck 了，但是没有自动删除已经取走的账号"。
    delete_account: bool | None = None

CK_HANDOVER_LOG = config.BASE_DIR / "ck_handed_over.jsonl"

def _log_handover(rec: dict) -> None:
    """交割台账：**独立一份文件**，不放在账号文件夹里。

    ★ 为什么单独记（2026-10-03）：删号之后账号文件夹（含 history.jsonl）一起没了，
      以后想查"这个号什么时候被谁取走的"就没地方查。所以删除**之前**先往这里记一条。
    """
    try:
        with open(CK_HANDOVER_LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": time.time(), **rec}, ensure_ascii=False) + "\n")
    except Exception:
        pass

def _consume_ck_file(account_key: str, request, wipe_profile: bool = False,
                     delete_account: bool = False) -> dict:
    """把这份 CK **交割出去**：删文件 + 标记"已被取走"，可选**连账号一起删**。

    ★ 为什么要删（用户 2026-10-03 明确要求）：API 把 CK 取走，就是把号交给
      对方系统了。本地还留一份，就会出现**两边同时用同一个号**（抢登录态、
      互相把对方挤下线）。所以：取走即标记，本机不再拿它测活/出片。
    ★ 为什么默认连账号文件夹也删（同一天用户追的）："给 js 的 ck 了，但是没有
      自动删除已经取走的账号" —— 光删 CK 文件会留下一个空壳账号（面板里还在、
      只是不能用），看着像没交割。现在默认连文件夹一起删（可在面板上关掉）。
    ★ 顺序很重要：先读字节（在外面做）→ 删 CK → 删 profile → **删文件夹** → 记台账。
    ★ 返回的是**取走前后的事实**（删没删、标没标），不猜。
    """
    try:
        out = {"deleted": False, "wiped_profile": False, "account_deleted": False,
               "at": time.time(), "by": "", "wipe_error": ""}
        try:
            out["by"] = _client_ip(request) or "?"
        except Exception:
            out["by"] = "?"
        # ★ 2026-10-13 用户要求：**提取 CK 不删除脸书的账号信息**。
        #   下面会把 CK / profile / 整个账号文件夹删掉；所以在动手之前，
        #   先把脸书那份资料复制进「脸书账号库」—— 之后还能拿它再登 dola。
        out["fb_preserved"] = False
        try:
            if fb_pool.save_from_account(account_key, source="handover"):
                out["fb_preserved"] = True
        except Exception:
            pass
        p = _dola_ck_file(account_key)
        try:
            if p.exists():
                p.unlink()
                out["deleted"] = True
        except Exception as exc:
            out["wipe_error"] = "删 CK 失败：%s" % str(exc)[:120]
        # ★ 老名字那份（`dola.ck.json`）也顺手删掉：一个号留两份 CK，
        #   万一漏删一份就又变成“两边同时用同一个号”。
        try:
            legacy = accounts.account_dir(account_key) / accounts.DOLA_CK_LEGACY_NAME
            if legacy.exists() and legacy != p:
                legacy.unlink()
                out["deleted"] = True
        except Exception as exc:
            out["wipe_error"] += " 删老名字 CK 失败：%s" % str(exc)[:100]
        if wipe_profile or delete_account:
            try:
                d = accounts.profile_dir(account_key, create=False)
                if d.exists():
                    # ★ 先把用这个 profile 的浏览器收掉：Windows 下不关干净会删不掉
                    try:
                        sweep_browsers(prefix=str(d))
                        time.sleep(0.5)
                        sweep_browsers(prefix=str(d))
                    except Exception:
                        pass
                    import shutil as _sh
                    _sh.rmtree(str(d), ignore_errors=True)
                    out["wiped_profile"] = not d.exists()
            except Exception as exc:
                out["wipe_error"] += " 删 profile 失败：%s" % str(exc)[:100]
        # 台账先记（下面可能把整个文件夹删掉，history.jsonl 会跟着没）
        _log_handover({"account_key": account_key, "by": out["by"],
                       "ck_deleted": out["deleted"],
                       "wiped_profile": out["wiped_profile"],
                       "delete_account": bool(delete_account),
                       "ck_saved_at": None})
        if delete_account:
            try:
                # 再收一次（可能还有窗口刚起来）+ 删整个账号目录
                try:
                    sweep_browsers(prefix=str(accounts.account_dir(account_key)))
                    time.sleep(0.4)
                except Exception:
                    pass
                out["account_deleted"] = bool(accounts.delete_account(account_key))
                if not out["account_deleted"]:
                    out["wipe_error"] += " 删账号文件夹失败（可能被占用）"
            except Exception as exc:
                out["wipe_error"] += " 删账号文件夹异常：%s" % str(exc)[:100]
        # 档案里标记：这个号已经交割出去了（闸门会拦住它，不再测活/出片）
        #   ★ 文件夹已经被删掉时 write 会重新建目录 —— 所以只在没删号时标；
        #     删掉的情况下台账里已经留痕（不需要一个空壳文件夹来记住这件事）。
        if not out["account_deleted"]:
            try:
                accounts.update_account(
                    account_key, handed_over=True,
                    ck_consumed_at=out["at"], ck_consumed_by=out["by"],
                    ck_consumed_wipe_profile=bool(out["wiped_profile"]),
                    ck_consumed_delete_account=bool(out["account_deleted"]))
            except Exception:
                pass
            try:
                accounts.append_history(account_key, event="ck_consumed",
                                        by=out["by"], deleted=out["deleted"],
                                        wiped_profile=out["wiped_profile"],
                                        note="CK 已被 API 取走（交割），本机不再使用这个号")
            except Exception:
                pass
        return out
    except Exception as exc:                     # 兜底：交割不能把上层搞挂
        return {"deleted": False, "wiped_profile": False, "account_deleted": False,
                "at": time.time(), "by": "?", "wipe_error": str(exc)[:150]}

def _dola_ck_file(account_key: str) -> Path:
    """这个号的 dola CK 文件（**可能存在的位置**：新名字优先，老名字兜底）。

    ★ 新存的叫 `<面板名字>.dola.ck.json`（例：`f22cc58aa3895.dola.ck.json`），
      老账号里那份还叫 `dola.ck.json` —— 导出、交割都走这一个函数，
      免得一处认新名字、一处认老名字。
    """
    return (accounts.find_dola_ck_file(account_key)
            or accounts.dola_ck_path(account_key))

def _ck_display_name(account_key: str) -> str:
    """这个号在面板上显示的名字（`f…` = 脸书 / `g…` = 谷歌）—— 导出文件名也用它。

    ★ 用户 2026-10-13：“我要的不只是控制面板，还是他们提取的 ckJSON 文件也是
      那种开头名字”。名字的算法只放在 `accounts.ck_display_name` 一处，
      面板和导出文件共用同一个，避免两边算出不同的名字。
    """
    try:
        return accounts.ck_display_name(account_key) or "account"
    except Exception:
        return "account"

# ★★ 2026-10-15 用户：“我在控制面板提取 ck 是按照现在的名字命名 JSON 文件了，
#   api 提取还是显示那些账号邮箱啊什么的” —— API 里地址还必须是邮箱
#   （`/api/accounts/<邮箱>/dola-ck`）。现在**名字也能当账号键**用：
#   对接方直接拿列表接口里的 `name`（`f…`/`g…`）就能取号，不必关心邮箱。
#   名字是哈希出来的、没法反推，所以要建一张「名字 -> 账号键」的索引；
#   索引 30 秒缓存一次（目录数量变了就重建），免得每次取号都扫一遍账号池。
_NAME_INDEX: dict = {"at": 0.0, "count": -1, "map": {}}
_NAME_INDEX_LOCK = threading.Lock()
_NAME_INDEX_TTL = 30.0

def _display_name_map() -> dict:
    """`面板名字 -> 账号键` 的索引（带缓存，见上面的说明）。"""
    now = time.time()
    with _NAME_INDEX_LOCK:
        try:
            count = sum(1 for d in accounts.ACCOUNTS_DIR.iterdir() if d.is_dir())
        except OSError:
            count = -1
        cached = _NAME_INDEX.get("map") or {}
        if (cached and now - float(_NAME_INDEX.get("at") or 0) < _NAME_INDEX_TTL
                and _NAME_INDEX.get("count") == count):
            return cached
        mapping = {}
        try:
            rows = accounts.list_accounts_runtime()
        except Exception:
            rows = []
        for row in rows:
            key = row.get("email") or row.get("dir_name") or ""
            if not key:
                continue
            try:
                mapping[accounts.ck_display_name(key)] = key
            except Exception:
                continue
        _NAME_INDEX.update({"at": now, "count": count, "map": mapping})
        return mapping

def _resolve_account_key(key: str) -> str:
    """把 API 里的 `account_key` 归一化：邮箱 / 文件夹名照旧，**面板名字（f…/g…）也收**。

    ★ 找不到就原样返回（让调用方照老规矩报 404），**不猜账号**。
    """
    key = (key or "").strip()
    if not key:
        return key
    try:
        if accounts.account_dir(key).is_dir():
            return key
    except Exception:
        pass
    try:
        mapping = _display_name_map()
        hit = mapping.get(key)
        if hit:
            return hit
        low = key.lower()
        for name, real in mapping.items():
            if str(name).lower() == low:
                return real
    except Exception:
        pass
    return key

def _ck_disposition(filename: str) -> str:
    """Content-Disposition：**两种写法都发**（`filename="…"` + `filename*=utf-8''…`）。

    ★★ 2026-10-15 真凶（用户："不还是一样吗 api 对接取号给我点的还是带账号的 JSON
      文件"）：老版本文件名是**邮箱**，里面有 `@` → Starlette 会（也只有它会）
      写成 `filename*=utf-8''邮箱%40…`；新版本文件名是 `g…`（纯 ASCII）→
      Starlette 只写 `filename="g….dola.ck.json"`。
      对接方的下载器如果**只解析 `filename*=`**，新版它就解析不到名字，
      于是退回自己拼的 `email.dola.ck.json` —— 表现就是"我改了，它还是邮箱名"。
      RFC 6266 允许两个都给，客户端优先用 `filename*`（且按规定忽略 `filename`），
      所以两种都写：谁认哪种都能拿到我们的名字。
    """
    quoted = urllib.parse.quote(filename)
    return ('attachment; filename="%s"; filename*=utf-8\'\'%s'
            % (filename, quoted))

def _ck_download_name(account_key: str, display: str = "") -> str:
    """下载 / zip 里的文件名：`<面板上那个名字>.dola.ck.json`（`f…`/`g…`）。

    ★★ 2026-10-15 用户（两次澄清后的原话）：“api 接口要那个名字，不要邮箱名字，
      api 取号的时候也要那个名字不要带账号那些，只是说不改变现在的 api 对接方式”。
      —— 所以**面板和 API 给的是同一个名字**（就是列表里显示的那个 `f…`/`g…`），
      而**对接方式（地址 / token / consume 语义 / 响应体）一个字都没改**：
      对接方不用重新对接，只是拿到的文件名从“邮箱名”变成了“面板那个名字”。
      自己拼文件名的老代码，把 `a["email"]` 换成 `a["name"]`（或读响应头
      `X-Account-Name`）即可。
    ★ `display` 可以由调用方**提前算好传进来**：交割会把账号文件夹删掉，
      事后再去算名字会去读那个（已不存在的）文件夹——在测试的假账户目录里
      这一步还会把刚删掉的目录「重建」出来（门禁里真踩过）。
    ★ 后缀仍是 `.dola.ck.json` —— 下游按这个名字模式取文件，不打破老流程。
    ★ 只留 `A-Za-z0-9._@-`，而且**把连续的点收成一个、去掉首尾的点**：
      这个字符串有两个用途 —— Content-Disposition，以及 **zip 里的条目名**。
      zip 条目名里带两个点开头是经典的「解压时路径穿越」写法（斜杠已经被
      换掉了，但账号键是外部输入，多收一道不吃亏）。
    """
    stem = (display or _ck_display_name(account_key)).strip()
    safe = re.sub(r'[^A-Za-z0-9._@\-]+', "_", stem)
    safe = re.sub(r"\.{2,}", ".", safe).strip(".")
    return "%s.dola.ck.json" % (safe or "account")

@app.get("/api/accounts/{account_key}/dola-ck")
def api_export_dola_ck(account_key: str, request: Request = None,
                       consume: int | None = None, wipe_profile: int = 0,
                       delete_account: int | None = None):
    """导出一个号的 dola CK（application/json，直接下载）。

    ★ 交割语义（2026-10-03，用户要求）：
      · 带 **Bearer token** 调的（= 外部对接来取）→ 默认 **consume=1**：
        先把字节读进内存 → **删掉本地 CK 文件** → 标记"已被取走" → 再回给你。
        档案一标，本机就**不再拿这个号测活/出片**（否则两边同时用同一个号会互掀）。
      · 面板（cookie）调的 → 默认 **consume=0**（操作员调试要能反复导）。
      · 显式传 `?consume=0` / `?consume=1` 可以覆盖默认。
      · `?wipe_profile=1`：连浏览器数据一起删（真正一点都不留；默认不删）。
      · `?delete_account=1/0`：**连整个账号文件夹一起删**（取走即删号）。
        默认按设置 `ck_take_delete_account`（**默认开**）——
        用户原话："给 js 的 ck 了，但是没有自动删除已经取走的账号"。
        删除前会往 `app/ck_handed_over.jsonl` 记一条台账（留痕不跟着文件夹一起没）。
    """
    key = _resolve_account_key(account_key)
    if not key:
        raise HTTPException(400, "要指定账号（account_key=邮箱，也可以直接用面板上那个名字）")
    path = _dola_ck_file(key)
    if not path.exists():
        raise HTTPException(404, "这个号没有 dola CK 文件（先登录一次再导出）：%s" % key)
    via_token = _bearer_ok(request)
    # ★ 名字必须在**交割之前**算好：交割会把账号文件夹删掉。
    #   文件名用**面板那个名字**（对接方拿到的也是同一个，见 `_ck_download_name`）。
    ck_name = _ck_display_name(key)
    ck_file = _ck_download_name(key, ck_name)
    do_consume = (bool(consume) if consume is not None else via_token)
    # ★ 删号只跟着"交割"走：面板 consume=0 导出**绝不能删账号**
    do_del = bool(config.load_settings().get("ck_take_delete_account"))
    if delete_account is not None:
        do_del = bool(delete_account)
    if not do_consume:
        do_del = False
    if do_consume:
        # ★ 正在出片/测活的号不能交割：窗口就拿着这份 profile，删一半更糟
        holder = video.busy_map().get(key)
        if holder:
            raise HTTPException(409, "这个号正在出片（任务 %s），现在取走 CK 会把它弄断 —— 等它跑完再取"
                                % holder)
        with ALIVE_LOCK:
            if key == ALIVE_STATE.get("running") or key in (ALIVE_STATE.get("queue") or []):
                raise HTTPException(409, "这个号正在测活（用的是同一个浏览器窗口）—— 等它测完再取")
        # 先把字节读到内存，再删文件（不然删完就读不到了）
        data = path.read_bytes()
        info = _consume_ck_file(key, request, wipe_profile=bool(wipe_profile),
                                delete_account=do_del)
        return Response(
            content=data, media_type="application/json",
            headers={"Content-Disposition": _ck_disposition(ck_file),
                     # ★ 面板上那个名字也放进响应头（对接方记台账时跟文件对得上）
                     "X-Account-Name": ck_name,
                     # ★ 凭据不入缓存；并明确告诉对方"这份已经被本机销毁了"
                     "Cache-Control": "no-store, max-age=0",
                     "X-Ck-Consumed": "1",
                     "X-Ck-Deleted": "1" if info.get("deleted") else "0",
                     "X-Ck-Wiped-Profile": "1" if info.get("wiped_profile") else "0",
                     "X-Account-Handed-Over": "1",
                     # ★ 账号文件夹删没删（用户真正想要的"自动删除已经取走的账号"）
                     "X-Account-Deleted": "1" if info.get("account_deleted") else "0"})
    # ★ no-store：CK 是凭据，不能进浏览器/中间层缓存。
    #   （实测踩过：不加这个头时，同浏览器里一个「不带凭据」的请求
    #     能直接**从缓存**里拿到之前带会话时取回的 CK，看着像鉴权失效。）
    return FileResponse(str(path), media_type="application/json",
                        # ★ 不要用 filename= 参数（那会按 ASCII/非 ASCII 二选一写头），
                        #   自己给头 -> **两种写法都有**，只认 filename*= 的下载器也能拿到名字
                        headers={"Content-Disposition": _ck_disposition(ck_file),
                                 "Cache-Control": "no-store, max-age=0",
                                 "X-Ck-Consumed": "0",
                                 # ★ 同上：文件名/头里都给"面板上那个名字"
                                 "X-Account-Name": ck_name})

@app.post("/api/accounts/dola-ck/export")
def api_export_dola_ck_many(body: CkExportIn | None = None,
                            request: Request = None):
    """一批号的 dola CK：**一个号一个文件**打包成 zip；只挑了一个号就直接给那个 JSON。

    交割规则同单个导出：带 token 调默认 consume=1（取走就删），
    body 里显式传 `"consume": false` 可以只下载不删。
    """
    body = body or CkExportIn()
    keys, seen = [], set()
    for k in (body.account_keys or []):
        # ★ 名字（f…/g…）也收（跟单个导出一致）
        k = _resolve_account_key(k)
        if k and k not in seen:
            seen.add(k)
            keys.append(k)
    if not keys:
        raise HTTPException(400, "至少要挑一个号")
    # ★ 名字在动手删之前算好（取号即删号；删完再读那个文件夹就晚了）
    ck_names = {k: _ck_display_name(k) for k in keys}
    via_token = _bearer_ok(request) if request is not None else False
    do_consume = (bool(body.consume) if body.consume is not None else via_token)
    # ★ 删号也跟着设置走（面板 consume=0 不删；显式传就听传的）
    do_del = bool(config.load_settings().get("ck_take_delete_account"))
    if body.delete_account is not None:
        do_del = bool(body.delete_account)
    if not do_consume:
        do_del = False
    if len(keys) == 1:
        return api_export_dola_ck(keys[0], request,
                                  consume=(1 if do_consume else 0),
                                  wipe_profile=(1 if body.wipe_profile else 0),
                                  delete_account=(1 if do_del else 0))

    buf = io.BytesIO()
    missing, consumed, removed = [], [], []
    busy = video.busy_map()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for k in keys:
            p = _dola_ck_file(k)
            if not p.exists():
                missing.append(k)
                continue
            # ★ 保持原样字节；文件名 = 面板上那个名字（`f…`/`g…`，token 调用也是它）
            z.writestr(_ck_download_name(k, ck_names.get(k, "")), p.read_bytes())
            if do_consume and k not in busy:
                # 在出片的号那份**先不删**（正在用的窗口拿着这个 profile），
                # 但照样不给它续用：下面会标记，并且在响应头里说清楚谁没删。
                info = _consume_ck_file(k, request,
                                        wipe_profile=bool(body.wipe_profile),
                                        delete_account=do_del)
                consumed.append(k)
                if info.get("account_deleted"):
                    removed.append(k)
            elif do_consume:
                missing.append("%s（正在出片，CK 没删）" % k)
        if missing:
            # ★ 不静默丢：没导出的号写在里面，一眼能看到少了谁
            z.writestr("_没找到 CK 的号.txt",
                       ("下面这些号没有取到 dola CK（先登录一次再导出）：\n"
                        + "\n".join(missing) + "\n"),
                       zipfile.ZIP_DEFLATED)
    data = buf.getvalue()
    return Response(
        content=data, media_type="application/zip",
        headers={"Content-Disposition": _ck_disposition("dola-ck-export.zip"),
                 "X-Ck-Count": str(len(keys) - len([m for m in missing
                                                    if "（" not in m])),
                 "X-Ck-Missing": str(len(missing)),
                 # ★ 交割语义：这几个的本地 CK 已经删了（其余号仍归本机）
                 "X-Ck-Consumed": str(len(consumed)),
                 # ★ 每个 CK 文件叫什么（跟面板上的名字一一对应，顺序同 X-Account-Handed-Over）
                 "X-Account-Names": ",".join(ck_names.get(k, "") for k in keys)[:800] or "-",
                 # ★ 交割掉的号也都给一份「名字」（对接方记台账时跟文件对得上）
                 "X-Account-Handed-Over-Names":
                     ",".join(ck_names.get(k, "") for k in consumed)[:800] or "-",
                 "X-Account-Handed-Over": ",".join(consumed)[:800] or "-",
                 # ★ 其中这几个的**账号文件夹也删掉了**（取走即删号）
                 "X-Account-Deleted": ",".join(removed)[:800] or "-",
                 # ★ 同上：里面装的是凭据，一律不入缓存
                 "Cache-Control": "no-store, max-age=0"})

# ---------------- ★ 脸书账号库（2026-10-13 用户要求）----------------
#   用户原话："加一个卡片…用于储存脸书的那些账号格式账号信息，当登录成功 dola
#   之后就保存，然后脸书开启自定义多少天的倒计时，时间到了再继续复用这个号去登录
#   dola，提取 ck 不删除这个脸书的账号信息"。
#   所以这里是一个**循环**：登录成功 → 入库并开始倒计时 → 到期 → 拿同一个脸书号
#   再登一次 dola（拿新 CK，可再被提取）→ 登录成功又重新开始倒计时。
FB_REUSE_STATE: dict = {"running": "", "last_uid": "", "last_at": 0.0, "note": ""}

class FbPoolIn(BaseModel):
    uid: str = ""
    enabled: bool | None = None
    days: int | None = None

def _fb_reuse_days() -> float:
    try:
        return float(config.load_settings().get("fb_reuse_days") or 0)
    except Exception:
        return 0.0

def _fb_reuse_one(uid: str) -> dict:
    """把一个到期的脸书号**重新跑一遍自动登录**（Facebook → dola，拿新 CK）。

    ★ 倒计时由 `_finish_dola_success` 里的 `fb_pool.saved_after_login()` 重置 ——
      登录成功就会重新开始计时，所以这里**不重复计数**（否则一轮 +2）。
    """
    uid = str(uid or "").strip()
    rec = fb_pool.get(uid)
    if not rec:
        return {"ok": False, "note": "脸书账号库里没有 %s" % uid}
    if FB_REUSE_STATE.get("running"):
        return {"ok": False, "note": "已经在复用 %s 了，等它跑完再点"
                                     % FB_REUSE_STATE["running"]}
    key = fb_pool.account_key(uid)
    FB_REUSE_STATE.update({"running": key, "last_uid": uid, "last_at": time.time(),
                           "note": "正在复用 %s 登录 dola" % key})
    try:
        cookies = rec.get("cookies") or []
        if not cookies:
            FB_REUSE_STATE.update({"running": "", "note": "这个号库里没有 Cookie，没法复用"})
            return {"ok": False, "note": "库里这个脸书号没有存 Cookie，没法复用登录"}
        # ① 把库里的资料写回账号文件夹（那个文件夹很可能已经被交割删掉了）
        accounts.save_facebook_record({
            "email": key, "uid": uid,
            "contact_email": rec.get("contact_email") or "",
            "password": rec.get("password") or "",
            "cookies": cookies,
            "token": rec.get("token") or "",
            "two_factor_secret": rec.get("two_factor_secret") or "",
            "two_factor_code": rec.get("two_factor_code") or "",
        })
        # ② 走**同一条**自动登录链
        ok, why = _login_one(key)
    except Exception as exc:
        FB_REUSE_STATE.update({"running": "", "note": "%s: %s"
                               % (type(exc).__name__, exc)})
        return {"ok": False, "note": "%s: %s" % (type(exc).__name__, exc)}
    FB_REUSE_STATE.update({"running": "", "note": ("✔ %s 已重新拿到 dola CK，"
                                                   "倒计时重新开始（%s）"
                                                   % (uid, why)) if ok
                                                   else ("✖ %s 复用失败：%s" % (uid, why))})
    return {"ok": bool(ok), "uid": uid, "account_key": key,
            "note": ("已复用登录成功，倒计时从头开始" if ok else why)}

def _fb_reuse_loop() -> None:
    """后台：脸书号倒计时到了就**自动**复用（一次一个）。

    ★ 睡觉放在循环**开头**、但第一轮只等 30 秒：否则服务刚起来要等满 10 分钟
      才动第一次，看着就像“没生效”。之后每 10 分钟一轮。
    """
    delay = 30.0
    while True:
        time.sleep(delay)
        delay = 600.0
        try:
            st = config.load_settings()
            if not st.get("fb_reuse_enabled") or FB_REUSE_STATE.get("running"):
                continue
            rows = fb_pool.pick_due(_fb_reuse_days(), limit=1)
            if not rows:
                continue
            _fb_reuse_one(rows[0]["uid"])
        except Exception:
            continue

threading.Thread(target=_fb_reuse_loop, name="fb-reuse", daemon=True).start()

# ---------------- ★ 池子里的号自动排队登录 --------------------------------------
#   只要池子里有「还没登录好」的号，这个常驻循环就一直往前推 ——
#   不用人工点「把还没登录的号全部排队」。
POOL_RUN: dict = {"running": "", "last_at": 0.0, "done": 0, "fail": 0, "note": ""}

def _auto_job_active() -> bool:
    """有没有手/自动排队的 auto 任务还在跑（有就别插队）。"""
    try:
        with JOBS_LOCK:
            for j in JOBS.values():
                if j.get("kind") == "auto" and j.get("state") in ("running", "queued"):
                    return True
    except Exception:
        pass
    return False

def _pool_auto_step() -> dict:
    """自动排队的**一轮决策**（抽出来是为了能被门禁/探针直接调用验证）。

    返回 action：
      off            开关关着
      busy           已经有别的在跑（本循环 / 脸书复用）
      job_active     还有排队中的 auto 任务（别插队）
      empty          池子里没有待跑的号
      ran            跑了一个（带 email / ok / why）
    """
    if not config.load_settings().get("pool_auto_run"):
        return {"action": "off"}
    if POOL_RUN.get("running") or FB_REUSE_STATE.get("running"):
        return {"action": "busy"}
    if _auto_job_active():
        return {"action": "job_active"}
    rows = _login_pending()
    if not rows:
        return {"action": "empty"}
    email = rows[0]
    POOL_RUN.update({"running": email, "last_at": time.time(),
                     "note": "正在自动登录 %s（池子里排到的）" % email})
    try:
        ok, why = _login_one(email)
    except Exception as exc:
        ok, why = False, "%s: %s" % (type(exc).__name__, exc)
    POOL_RUN.update({"running": ""})
    # ★ 2026-10-15：记重试账本 —— 成功的号清掉记录；失败的号 +1，
    #   到 POOL_RETRY_MAX 就不再自动碰它（避免死号无限重试）。
    try:
        if ok:
            POOL_RETRY.pop(email, None)
        else:
            POOL_RETRY[email] = int(POOL_RETRY.get(email) or 0) + 1
    except Exception:
        pass
    return {"action": "ran", "email": email, "ok": bool(ok), "why": str(why),
            "retry_n": int(POOL_RETRY.get(email) or 0),
            "will_retry": bool(not ok and int(POOL_RETRY.get(email) or 0) < POOL_RETRY_MAX)}

def _pool_auto_loop() -> None:
    """池子里「买了/导入了但还没登录好」的号 → 自动一个一个跑。

    ★ 三道"别添乱"的防护：
      ① 开关 `pool_auto_run`（面板上可关）；关掉就一动不动；
      ② 脸书复用正在跑时不插队（同一件事的另外一条路）；
      ③ 连续失败会**退避**（不是死循环烧号）：失败后 1 分钟、5 分钟、15 分钟…
         最多 60 分钟再试。跑过的号 `last_state` 会变 failed，`_login_pending()`
         本来就会跳过它 —— 所以同一批烂号不会被无限重试。
    """
    delay = 20.0
    backoff = 0.0
    while True:
        time.sleep(delay)
        delay = 60.0
        try:
            if backoff:                       # 连着失败过 → 先歇一会儿
                POOL_RUN.update({"note": "上一个号登录失败（连续 %d 次），"
                                         "%d 分钟后再试池子里的下一个"
                                         % (POOL_RUN.get("fail") or 0,
                                            max(1, int(backoff // 60)))})
                time.sleep(backoff)
                continue
            res = _pool_auto_step()
            if res["action"] == "ran":
                if res["ok"]:
                    backoff = 0.0
                    POOL_RUN.update({"done": int(POOL_RUN.get("done") or 0) + 1,
                                     "fail": 0,
                                     "note": "✔ %s 登录成功（自动排队第 %d 个）"
                                             % (res["email"],
                                                int(POOL_RUN.get("done") or 0) + 1)})
                else:
                    n = int(POOL_RUN.get("fail") or 0) + 1
                    backoff = float(min(3600, 60 * (5 ** (n - 1))))
                    # ★ 2026-10-15：临时故障（卡住/加载出错）会**再试同一个号**，
                    #   所以提示要写清楚是"再来一次"还是"这个号不再自动碰了"。
                    _tail = ("（第 %d/%d 次重试，%d 分钟后再来）"
                             % (res.get("retry_n") or 0, POOL_RETRY_MAX,
                                max(1, int(backoff // 60)))
                             if res.get("will_retry")
                             else "（不再自动重试它，%d 分钟后跑下一个）"
                                  % max(1, int(backoff // 60)))
                    POOL_RUN.update({"fail": n,
                                     "note": "✖ %s 登录失败：%s%s"
                                             % (res["email"], res["why"][:120],
                                                _tail)})
            elif res["action"] == "empty":
                backoff = 0.0
                POOL_RUN.update({"note": "池子里没有待跑的号", "fail": 0})
        except Exception as exc:
            POOL_RUN.update({"running": "",
                             "note": "自动排队循环出错：%s: %s"
                                     % (type(exc).__name__, exc)})
            continue

threading.Thread(target=_pool_auto_loop, name="pool-auto", daemon=True).start()
threading.Thread(target=_login_stuck_loop, name="login-stuck", daemon=True).start()

@app.get("/api/fb/pool")
def api_fb_pool():
    """脸书账号库：列表 + 倒计时 + 开关。"""
    st = config.load_settings()
    days = _fb_reuse_days()
    return {"ok": True,
            "items": fb_pool.list_items(days),
            "stats": fb_pool.stats(days),
            "enabled": bool(st.get("fb_reuse_enabled")),
            "days": st.get("fb_reuse_days"),
            "reuse_state": dict(FB_REUSE_STATE),
            "note": "登录 dola 成功后入库；提取 CK 不会删这里的账号信息"}

@app.get("/api/fb/pool/line")
def api_fb_pool_line(uid: str):
    """取回发货格式的那一行（`UID|密码|2FA|||Cookie|Token`），方便复制真机复用。"""
    rec = fb_pool.get(uid)
    if not rec:
        raise HTTPException(404, "脸书账号库里没有 %s" % uid)
    return {"ok": True, "line": fb_pool.format_line(rec),
            "note": "这一行就是发货格式原文，可直接粘回导入框"}

@app.post("/api/fb/pool/config")
def api_fb_pool_config(body: FbPoolIn):
    st = config.save_settings({"fb_reuse_enabled": body.enabled,
                               "fb_reuse_days": body.days})
    return {"ok": True, "enabled": bool(st.get("fb_reuse_enabled")),
            "days": st.get("fb_reuse_days"),
            "note": ("已保存：%s，倒计时 %s 天"
                     % ("开启到期自动复用" if st.get("fb_reuse_enabled") else "关闭复用",
                        st.get("fb_reuse_days")))}

@app.post("/api/fb/pool/delete")
def api_fb_pool_delete(body: FbPoolIn):
    """从脸书库里删一个号（只删库里这份，dola 账号池不动）。"""
    if not fb_pool.remove(body.uid):
        raise HTTPException(404, "脸书账号库里没有 %s" % body.uid)
    return {"ok": True, "note": "已从脸书账号库删掉 %s" % body.uid}

@app.post("/api/fb/pool/reuse")
def api_fb_pool_reuse(body: FbPoolIn | None = None):
    """拿库里的脸书号**再登一次 dola**。不传 uid = 挑一个到期的。"""
    uid = ((body.uid if body else "") or "").strip()
    if uid:
        return _fb_reuse_one(uid)
    rows = fb_pool.pick_due(_fb_reuse_days(), limit=1)
    if not rows:
        return {"ok": False, "note": "现在没有到期的脸书号（倒计时还没到）"}
    return _fb_reuse_one(rows[0]["uid"])

# ---------------- 【新增】设置：视频任务并发数 / 自动测活间隔 ----------------
@app.get("/api/settings")
def api_get_settings():
    st = config.load_settings()
    st["_defaults"] = dict(config.DEFAULT_SETTINGS)
    st["_limits"] = {k: list(v) for k, v in config.SETTINGS_LIMITS.items()}
    # 旧配置值保留在 settings.json 以兼容已有文件，但不再向 UI 暴露测活设置。
    for k in ("alive_check_interval_min", "alive_quiet_hours", "alive_keep_window"):
        st.pop(k, None)
        st["_defaults"].pop(k, None)
        st["_limits"].pop(k, None)
    st["video_pool_workers"] = VIDEO_POOL._max_workers
    return st

@app.post("/api/settings")
def api_post_settings(body: SettingsIn):
    st = config.save_settings({"video_concurrency": body.video_concurrency,
                               "ck_take_delete_account": body.ck_take_delete_account,
                               "api_allow_ips": body.api_allow_ips,
                               "fb_reuse_enabled": body.fb_reuse_enabled,
                               "fb_reuse_days": body.fb_reuse_days,
                               "login_interval_sec": body.login_interval_sec,
                               "pool_auto_run": body.pool_auto_run})
    workers = _rebuild_video_pool()
    allow = (st.get("api_allow_ips") or "").strip()
    delacc = bool(st.get("ck_take_delete_account"))
    note = ("已保存：视频任务并发 %d；每个号之间间隔 %s 秒；池子自动排队%s；"
            "API 取号后%s；API 白名单：%s；脸书账号库：%s，倒计时 %s 天"
            % (st["video_concurrency"], st.get("login_interval_sec"),
               "开" if st.get("pool_auto_run") else "关",
               "连账号一起删（取走即删号）" if delacc else "只删 CK、账号留着（标记为已交割）",
               ("只允许 %s" % allow) if allow else "不限制（任何 IP 带对 token 都能调）",
               "开启复用" if st.get("fb_reuse_enabled") else "关闭复用",
               st.get("fb_reuse_days")))
    return {"ok": True, "settings": st, "video_pool_workers": workers,
            "note": note}

# ---------------- 【新增】测活 ----------------
def _alive_busy(key: str) -> bool:
    with ALIVE_LOCK:
        return key == ALIVE_STATE["running"] or key in ALIVE_STATE["queue"]

@app.get("/api/accounts/check")
def api_alive_status():
    """兼容旧客户端：明确告知测活已移除。"""
    raise HTTPException(410, "测活功能已停用")

@app.post("/api/accounts/clear-alive")
def api_clear_alive_verdict(body: DeleteAccountsIn | None = None):
    """把"被判失效"的标记清掉（改回"没测过"）—— 救回被误判的号。

    ★★ 为什么需要（2026-10-04 真实事故）：修好之前测活用的是错判据，把**所有号**
      都判成了"失效"（ck 明明还在）。而"失效"会**挡住视频任务**，所以光修代码不够 ——
      已经写进账号档案里的误判还得能一键抹掉，不然还得一个一个重测。
      清掉之后：① 出片不再被挡；② 自动测活会重新测它（没测过的优先）。
      只动 `alive / alive_note / alive_checked_at`，**不碰 ck、不碰历史**。
    """
    items = [a for a in accounts.list_accounts()
             if a.get("email") and "@" in a["email"]]
    # ★ 2026-10-04 踩到（面板点了报 500，而我自己的门禁没拦到）：
    #   这里原来是 `body.account_keys`，但 body 的模型我错用了 `CheckAllIn`
    #   —— 它**没有** account_keys 这个字段 → 面板发 `{}` → AttributeError → 500。
    #   两处修正：① 模型换成 DeleteAccountsIn（它才有 account_keys）；
    #   ② 取字段用 getattr 兜底（再也不怕模型换错）。
    #   门禁也跟着改了：现在它是**用真的模型调一次**，不再传 None 绕过去。
    want = [str(k).strip()
            for k in (getattr(body, "account_keys", None) or []) if k]
    cleared, skipped = [], []
    for a in items:
        key = a["email"]
        if want and key not in want:
            continue
        if a.get("alive") is not False:
            skipped.append(key)
            continue
        accounts.set_alive(key, None,
                           note="（已清掉误判的「失效」标记 —— 修复后请重测一次）")
        cleared.append(key)
    # ★★ 2026-10-15 真事故（用户：“没改之后还正常，怎么改了之后其他地方又出问题了”）：
    #   上一轮我删测活时把这段 `return` **误缩进到了 for 循环里**，
    #   循环外一个 return 都没有 —— 于是「没有带失效标记的号」这条最常见的路径
    #   会让函数返回 None，FastAPI 就回 **HTTP 200 + 空 body**，
    #   面板上显示的是「HTTP 200（不是 JSON）：（空）」（用户截图就是这行）。
    #   规矩：这种汇总结果一律**在循环之后**返回，且保证任何路径都有返回值。
    return {"ok": True, "cleared": cleared, "count": len(cleared),
            "skipped": skipped,
            "note": ("清掉 %d 个号的旧「失效」标记（改回「未确认」）；"
                     "CK 和登录历史没动。旧标记不再阻挡出片。" % len(cleared))
                    if cleared else
                    "没有需要清的了（当前没有带「失效」标记的号）"}

@app.post("/api/accounts/check")
def api_alive_one(body: CheckIn):
    """兼容旧客户端：测活已移除。"""
    raise HTTPException(410, "测活功能已停用")

@app.post("/api/accounts/check-all")
def api_alive_all(body: CheckAllIn | None = None):
    """兼容旧客户端：测活已移除。"""
    raise HTTPException(410, "测活功能已停用")

# ---------------- 【新增】视频任务闸门（给后面的视频模块用）----------------
    return t[:4] + "…" + t[-4:] if len(t) > 10 else "…"

@app.get("/api/accounts/video-gate")
def api_video_gate(account_key: str = ""):
    """问「这个号现在能不能跑视频任务」。没传 account_key 就报所有号的。"""
    if account_key:
        return {"ok": True, **video_gate(account_key)}
    out = []
    for a in accounts.list_accounts():
        g = video_gate(a.get("email") or a.get("dir_name") or "", item=a)
        out.append({"email": a.get("email") or a.get("dir_name"),
                    "can_video": g["ok"], "why": g["why"],
                    "age_hours": g.get("age_hours")})
    return {"ok": True, "items": out,
            "can_video_count": sum(1 for x in out if x["can_video"])}

@app.get("/api/diagnose")
def api_diagnose():
    """把排障要用的东西攒成一份纯文本 —— 界面上一键复制，直接发出来就行。"""
    import platform as _pf
    import subprocess as _sp

    out: list[str] = []

    def add(s: str = "") -> None:
        out.append(str(s))

    add("=== 1. 环境 ===")
    add("python       : %s" % sys.version.replace("\n", " "))
    add("platform     : %s" % _pf.platform())
    add("browser_path : %s" % (config.BROWSER_PATH
                               or "(未配置 -> 会退回内置 Chromium，Google 必拒)"))
    add("browser_lib  : %s" % BROWSER_LIB)
    add("headless     : %s" % config.HEADLESS)
    add("bind host    : %s" % os.getenv("SLICE_HOST", "127.0.0.1"))
    add("profile_root : %s" % config.PROFILE_ROOT)
    add("accounts_dir : %s" % accounts.ACCOUNTS_DIR)
    add("")

    add("=== 2. 桌面会话与浏览器进程（有头启动需要交互式会话）===")
    try:
        r = _sp.run(["query", "session"], capture_output=True, text=True, timeout=10)
        add((r.stdout or r.stderr or "").strip() or "(无输出)")
    except Exception as exc:
        add("query session 失败: %s" % exc)
    try:
        rows = list_our_browsers()
        if rows and rows[0].get("error"):
            add("我们自己启动的浏览器: (清点失败) %s" % rows[0]["error"])
        elif not rows:
            add("我们自己启动的浏览器: (没有)")
        else:
            add("我们自己启动的浏览器: %d 个进程" % len(rows))
            for b in rows:
                add("    pid %-7s 端口 %-7s %s  %s" % (
                    b.get("pid"), b.get("port") or "-",
                    "在线" if b.get("alive") else "★僵尸(端口不响应)",
                    b.get("user_data_dir") or ""))
    except Exception as exc:
        add("清点浏览器失败: %s" % exc)
    try:
        r = _sp.run(["tasklist", "/FI", "IMAGENAME eq msedge.exe",
                     "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=15)
        txt = (r.stdout or "").strip()
        add("msedge 进程总数: %s" % (len(txt.splitlines()) if txt and
                                     "INFO:" not in txt else 0))
    except Exception as exc:
        add("tasklist 失败: %s" % exc)
    add("")

    add("=== 3. 账号档案 ===")
    items = accounts.list_accounts()
    if not items:
        add("(还没有账号)")
    for a in items:
        add("- %s" % a["email"])
        add("    dir        : %s" % a["dir"])
        add("    dola CK    : %s" % ("有" if a["has_dola_ck"] else "没有"))
        add("    最近状态   : %s" % (a["last_state"] or "—"))
        add("    最近消息   : %s" % (a["last_message"] or ""))
        add("    历史条数   : %s" % a["history_lines"])
        hp = Path(a["dir"]) / "history.jsonl"
        if hp.exists():
            try:
                for ln in hp.read_text(encoding="utf-8").splitlines()[-8:]:
                    add("      | %s" % ln[:400])
            except Exception:
                pass
    add("")

    add("=== 4. 服务日志末尾 ===")
    for name in ("server.err.log", "server.log"):
        add("--- %s ---" % name)
        try:
            p = config.WORKSPACE_ROOT / ".tmp" / name
            add(p.read_text(encoding="utf-8", errors="replace")[-2500:])
        except Exception:
            add("(读不到)")
    return JSONResponse({"text": "\n".join(out)})

@app.get("/api/jobs")
def api_jobs():
    with JOBS_LOCK:
        items = sorted(JOBS.values(), key=lambda j: j["created_at"], reverse=True)
        return {"jobs": [dict(j) for j in items[:50]]}

@app.get("/api/progress")
def api_progress():
    """面板上「登录进度 / 自动测活 / 视频任务」三块进度栏用的**聚合数据**。

    ★ 纯读本地状态：不发任何网络请求、不花钱、不动账号。
    ★ 字段确认键用 api_ok —— 别再用 "ok"（那个名字会盖掉业务计数字段）。
    """
    st = config.load_settings()
    with JOBS_LOCK:
        jobs = [dict(j) for j in JOBS.values()]
    counts = {"queued": 0, "running": 0, "success": 0, "failed": 0, "canceled": 0}
    for j in jobs:
        s = str(j.get("state") or "")
        if s in counts:
            counts[s] += 1
    total = len(jobs)
    done = counts["success"] + counts["failed"] + counts["canceled"]

    video_ok, video_blocked, reasons = 0, 0, {}
    for a in accounts.list_accounts_runtime():
        key = a.get("email") or a.get("dir_name") or ""
        g = video_gate(key, item=a)
        if g["ok"]:
            video_ok += 1
        else:
            video_blocked += 1
            why = str(g.get("why") or "其它原因").split("（")[0].strip()[:18]
            reasons[why] = reasons.get(why, 0) + 1
    return {
        "api_ok": True,
        "login": {"total": total, "done": done, "pct": int(done * 100 / total)
                  if total else 0, "pending_queue": len(_login_pending()),
                  **counts},
        # 兼容旧面板/脚本的数据形状；测活已经停用。
        "alive": {"enabled": False, "note": "测活功能已停用", "items": []},
        # ★ 视频任务：2026-10-02 接上了出片队列（OpenAI 风格 /v1/videos）。
        #   数字全部来自 video.JOBS（真实任务），不是摆着好看的。
        "video": {"concurrency": int(st.get("video_concurrency") or 1),
                  "workers": int(getattr(VIDEO_POOL, "_max_workers", 1)),
                  "can_video": video_ok, "blocked": video_blocked,
                  "reasons": reasons,
                  **_video_counts(),
                  "has_runner": True},
        "at": time.time(),
    }

def _video_counts() -> dict:
    """视频任务计数（给 /api/progress 和面板用）。"""
    try:
        rows = video.list_jobs(200)
    except Exception:
        rows = []
    n = {"queue": 0, "running": 0, "done": 0, "failed": 0}
    for j in rows:
        s = j.get("status")
        if s == "queued":
            n["queue"] += 1
        elif s == "in_progress":
            n["running"] += 1
        elif s == "completed":
            n["done"] += 1
        elif s == "failed":
            n["failed"] += 1
    return n

# ---------------- 【新增】视频任务：OpenAI 风格对外接口 ----------------
# 用户要的：下游发来「附件(图片) + 文本提示词 + 比例 + 时长(5/10/30)」。
# 形状照 OpenAI 那套（下游最好对接）：POST /v1/videos → 轮询 → /content 拿 mp4。
# ★ multipart 需要 python-multipart。**缺了不能定义带 Form 的路由**（FastAPI 会在
#   定义时就抛，整个服务起不来）—— 所以这里先探测，没有就注册一个说人话的 503，
#   保证服务照样能启动。
try:
    import multipart as _mp_check          # noqa: F401
    _HAS_MULTIPART = True
except Exception:
    try:
        import python_multipart as _mp_check   # noqa: F401
        _HAS_MULTIPART = True
    except Exception:
        _HAS_MULTIPART = False

if _HAS_MULTIPART:
    from fastapi import File, Form, UploadFile

    @app.post("/v1/videos", status_code=201)
    async def api_create_video(
            prompt: str = Form(""),
            seconds: str = Form("5"),
            size: str = Form(""),
            ratio: str = Form(""),
            model: str = Form("dola-web"),
            account_key: str = Form(""),
            dry_run: str = Form(""),
            input_reference: UploadFile | None = File(None)):
        """提交一个出片任务（multipart/form-data）。

        字段：prompt(文本) / input_reference(图片附件，可选) /
              seconds(5|10|30) / size 或 ratio(1:1 3:4 4:3 9:16 16:9 21:9) /
              model(随便写，只记录) / account_key(指定用哪个号，可选) /
              dry_run(1/true：只把界面操作全走一遍，**停在点提交之前**，不花额度)
        """
        prompt = (prompt or "").strip()
        if not prompt:
            raise HTTPException(400, "prompt（文本提示词）不能为空")
        try:
            secs = video.parse_seconds(seconds)
            rt, sz = video.parse_size(size, ratio)
        except video.JobError as exc:
            raise HTTPException(400, str(exc))

        want_acct = (account_key or "").strip()
        if want_acct and not accounts.load_dola_ck(want_acct):
            raise HTTPException(400, "指定的号没有 dola CK：%s" % want_acct)

        job = video.new_job(prompt, rt, sz, secs, account_key=want_acct,
                            model=(model or "dola-web").strip(),
                            dry_run=video.parse_bool(dry_run))
        if input_reference is not None:
            try:
                data = await input_reference.read()
                if data:
                    job["ref_image"] = video.save_reference(
                        job["id"], input_reference.filename or "", data)
            except video.JobError as exc:
                raise HTTPException(400, str(exc))
            except Exception as exc:
                raise HTTPException(400, "附件读不出来：%s" % str(exc)[:120])
        video.emit(job, "已入队", "比例 %s（%s）｜时长 %ss%s"
                   % (rt, sz, secs, "｜有参考图" if job.get("ref_image") else ""))
        # ★ 丢进视频池（并发数就是面板上的「视频任务并发数」）
        #   一个号同时只归一个任务（占号在 runner 里做，见 video.claim_account）
        import video_runner
        VIDEO_POOL.submit(video_runner.run_job, job)
        return video.public_view(job)

else:
    @app.post("/v1/videos", status_code=503)
    def api_create_video_no_multipart():
        raise HTTPException(
            503, "服务缺少 python-multipart（OpenAI 风格的视频接口是 multipart 上传）。"
                 "装一下就好了：pip install python-multipart"
                 "（国内网络可以加 -i https://pypi.tuna.tsinghua.edu.cn/simple）")

@app.get("/v1/videos/{video_id}")
def api_get_video(video_id: str):
    """查任务状态（下游轮询这个）。"""
    job = video.get_job(video_id)
    if not job:
        raise HTTPException(404, "找不到这个视频任务：%s" % video_id)
    return video.public_view(job)

@app.get("/v1/videos/{video_id}/content")
def api_get_video_content(video_id: str):
    """完成后直接下 mp4（没完成就 409，把当前状态一并告诉你）。"""
    job = video.get_job(video_id)
    if not job:
        raise HTTPException(404, "找不到这个视频任务：%s" % video_id)
    if job.get("status") != "completed":
        raise HTTPException(409, "任务还没完成（当前 %s）%s"
                            % (job.get("status"),
                               ("：" + (job.get("error") or {}).get("message", ""))
                               if job.get("error") else ""))
    path = video.content_path(job)
    if not path:
        raise HTTPException(404, "任务标了 completed，但文件不在了（%s）" % job.get("output"))
    return FileResponse(str(path), media_type="video/mp4",
                        filename="%s.mp4" % video_id,
                        headers={"Cache-Control": "no-store, max-age=0"})

@app.get("/v1/videos")
def api_list_videos(limit: int = 50):
    """任务列表（OpenAI 那种 {object:'list', data:[...]}）。"""
    rows = video.list_jobs(limit)
    return {"object": "list", "data": [video.public_view(j) for j in rows],
            "count": len(rows)}

@app.get("/api/jobs/{job_id}")
def api_job(job_id: str):
    job = snapshot(job_id)
    if not job:
        return JSONResponse({"error": "job not found"}, status_code=404)
    return job

@app.post("/api/jobs/{job_id}/cancel")
def api_cancel(job_id: str):
    j = snapshot(job_id)
    if not j:
        raise HTTPException(404, "job not found")
    CANCELED.add(job_id)
    state = j.get("state")
    if state == "queued":
        # ★ 还没轮到它：立刻标成已取消 —— 否则界面上点「取消」看起来完全没反应，
        #   要等到单线程执行器一个个轮过来才变（十几个任务时会等很久）。
        #   真轮到它时 _run_auto 第一件事也是看到 CANCELED 直接退出。
        update_job(job_id, state="canceled", ended_at=time.time(),
                   message="已取消（还没轮到它）")
        return {"ok": True, "note": "已取消（它还在排队，没开始跑）"}
    if state == "running":
        return {"ok": True, "note": "已请求取消，正在跑的会在这轮循环里退出"}
    return {"ok": True, "note": "这个任务已经是「%s」了" % state}
