# -*- coding: utf-8 -*-
"""核心环节：注入 Google 登录态 -> 用谷歌登录 dola -> 抓 dola 的 sessionid。

这版脚本的唯一目的，是把「注入 cookie 之后 Google 会不会要求二次验证」这个未知打掉。
所以它极力把「现在屏幕上是什么」回报出来（url / 标题 / 截图 / 命中的提示词），
而不是急着断言成功或失败 —— 因为这一步的结论需要人来判断。

优先用 patchright（反检测补丁版）；没装则退回 playwright。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import json
import os
import random
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from config import (BROWSER_PATH, CAPTURE_DIR, DOLA_HOME,
                    INCOGNITO, LOGIN_TIMEOUT_SEC, POLL_INTERVAL_SEC,
                    PROFILE_ROOT, SESSIONID_NAME, SESSIONID_URL, SETTLE_SEC,
                    SHOT_DIR, sanitize)

try:
    from patchright.sync_api import sync_playwright

    BROWSER_LIB = "patchright"
except Exception:  # pragma: no cover
    from playwright.sync_api import sync_playwright

    BROWSER_LIB = "playwright"

import accounts  # noqa: E402  （账号档案：一个号一个文件夹）


# 文案表：先关 Cookie 提示 → 再点「登录」入口 → 再点「Google」
# （实测 dola 的首屏是「ログイン」，Google 在下一层）
CONSENT_TEXTS = ["OK", "同意", "Accept", "同意する", "了解", "Got it",
                 "我知道了", "知道了", "接受"]
LOGIN_ENTRY_TEXTS = ["ログイン", "登录", "Log in", "Sign in",
                     "ログイン/新規登録", "ログイン / 新規登録", "ログイン・新規登録"]
GOOGLE_TEXTS = [
    "使用 Google 账号登录", "使用 Google 登录", "谷歌登录",
    "Sign in with Google", "Sign up with Google", "Continue with Google",
    "Google 登录", "用 Google 继续",
]

# 命中这些 = 大概率需要人工（本次要判断的关键现象）
NEED_HUMAN_MARKERS = [
    "输入您的密码", "请输入密码", "确认是你本人", "验证您的身份",
    "两步验证", "二步验证", "此浏览器或应用可能不安全",
    "Enter your password", "Verify it's you", "2-Step Verification",
    "This browser or app may not be secure", "Couldn't sign you in",
]

# 命中这些 = 登录态被识别了（cookie 生效的正面信号）
GOOD_MARKERS = [
    "选择账号", "Choose an account", "继续前往", "to continue to",
    "欢迎", "Welcome",
]


# ------- Google 前置校验：只回答「Google 认不认这包 cookie」 -------
# 这一关不过，后面的 dola OAuth 必然白跑（实测会被打回「输入邮箱」页）。
# 判据用 myaccount.google.com：未登录时它一定会被 302 到
# accounts.google.com/v3/signin/identifier —— 这是个干净的是/否信号。
GOOGLE_CHECK_URL = "https://myaccount.google.com/"
GOOGLE_SIGNED_IN_HOST = "myaccount.google.com"

GOOGLE_NOT_SIGNED_IN_MARKERS = [
    "メールアドレスまたは電話番号", "Email or phone", "メールアドレスを忘れた場合",
    "Forgot email", "アカウントを作成", "Create account",
    "パスワードを入力", "Enter your password",
]
GOOGLE_SIGNED_IN_MARKERS = [
    "マイアカウント", "My Account", "ようこそ", "Welcome",
    "個人情報", "Personal info", "Manage your Google Account",
]
GOOGLE_CHOOSER_MARKERS = ["アカウントを選択", "Choose an account"]

# 「选账号」/「账号已删除」页上可能出现、需要点的按钮
# （这一页正常是**点你自己那行邮箱**；下面这些是兜底）
# 「选账号 / 授权页 / 账号已删除」这类 Google 自己的中转页要点的按钮。
# ★ 2026-09-30 用户截图：dola 跳 Google 后停在**OAuth 授权页**
#   （accounts.google.com/signin/oauth/...），正文是
#   「Google sẽ cho phép dola.com truy cập…」，右边那个按钮是越南语的
#   「Tiếp tục」（= 继续）—— 这张表以前没有它，所以永远点不到、卡死。
CHOOSER_ADVANCE_TEXTS = ["Use another account", "使用另一个账号",
                         "別のアカウントを使用", "Next", "下一步",
                         "继续", "Continue",
                         "Tiếp tục", "Tiếp theo", "Đồng ý", "Đồng Ý",
                         "続行", "계속", "Continuar", "Weiter", "Continuer",
                         "Продолжить", "Lanjutkan", "Siguiente"]

# dola 自己的弹窗（登录成功后常见：「确认你的年龄 / 请确认你已满18周岁」）。
# ★ 那个弹窗左边是「否」、右边是「确认」—— 这里**只放肯定选项**，
#   绝对不能把「否 / 取消 / 稍后」放进来（不然等于帮用户拒绝）。
DOLA_CONFIRM_TEXTS = ["确认", "确定", "我知道了", "知道了",
                      "我已知晓", "继续", "同意", "好的",
                      "Confirm", "OK", "Yes", "I agree", "Continue"]
# 只有页面上真的出现这些字样，才去点确认（否则怕误点页面上别的「确认」）
DOLA_AGE_MARKERS = ["确认你的年龄", "已满18", "已满 18", "18周岁",
                    "确认年龄", "age verification", "Are you 18"]

# ★★ 测活用的「未登录」标志。
#   实测（.tmp/probe_alive_signals.py，拿一个**无效** CK 注入后打开 dola）：
#     url   = https://www.dola.com/chat
#     title = Dola AI - Your everyday AI assistant      ← 未登录/已登录**一模一样**，没用
#     正文  = “...有什么我能帮你的吗？**登录即代表你同意 Dola 的 用户协议 和 隐私政策。**”
#     可点元素里**没有**「登录」按钮（之前 _page_has_any(LOGIN_ENTRY_TEXTS)
#     命中「登录」命中的就是这句页脚 —— 它不能当判据）。
#   所以：**页脚这句话在 = 未登录**；不在 = 已登录。
#   ⚠ 另一件必须记住的事：判活**不能**拿「cookie 罐里还有 sessionid」当证据 ——
#     那个 sessionid 是我们自己注入的，永远都在，假 CK 也会被判成「活」（真踩过）。
DOLA_LOGGED_OUT_MARKERS = [
    "登录即代表你同意", "登录并同意", "登录即表示",
    "Sign in to continue", "By signing in", "Sign in to agree",
    "ログインすると", "Đăng nhập để", "로그인하면",
]

# ★★ 测活的**正面**证据：dola 的界面真的渲染出来了（实测：未登录时也渲染，
#    所以它不是「已登录」的证据，而是「页面能用」的前提）。
#    光看「没有未登录标志」是不够的 —— 页面没渲染时（正文只有
#    「该页面暂时不可用 刷新页面」）也「没有未登录标志」，那样会误判成活。
DOLA_UI_MARKERS = ["新对话", "AI 创作", "有什么我能帮", "New chat",
                   "AI Creation", "What can I help"]

# 页面没渲染出来时的字样（偶发，遇到过）：这时一律「没得出结论」，不猜
DOLA_UNAVAILABLE_MARKERS = ["该页面暂时不可用", "刷新页面", "Something went wrong",
                            "Please refresh", "页面暂时不可用"]

GOOGLE_CONSENT_MARKERS = [
    "truy cập", "cho phép",                                  # 越南语（实测语种）
    "想要访问", "希望访问", "访问您的 Google 账号", "访问你的 Google 账号",
    "wants to access", "would like to access",
    "access your Google Account", "へのアクセスを求めています",
]

# 一包完整的 Google 登录态该有的关键 cookie。
# 实测常见病因：导出时漏掉了 __Secure-1PSIDTS / __Secure-3PSIDTS（轮转令牌），
# 缺了它，只有 __Secure-1PSID 也照样会被 Google 判为未登录。
GOOGLE_LOGIN_KEYS = (
    "SID", "HSID", "SSID", "SAPISID", "APISID",
    "__Secure-1PSID", "__Secure-3PSID",
    "__Secure-1PAPISID", "__Secure-3PAPISID",
    "__Secure-1PSIDTS", "__Secure-3PSIDTS",
    "__Secure-1PSIDCC", "__Secure-3PSIDCC", "SIDCC",
    "LSID", "OSID", "ACCOUNT_CHOOSER",
)


def cookie_inventory(cookies: list[dict]) -> dict:
    """给提交的 CK 做清单：涉及哪些域、关键项命中了哪些/缺了哪些。"""
    by_domain: dict = {}
    for c in cookies:
        dom = c.get("domain") or "(无 domain)"
        by_domain.setdefault(dom, []).append(str(c.get("name")))
    names = {str(c.get("name")) for c in cookies}
    return {
        "cookie_domains": {d: sorted(ns) for d, ns in sorted(by_domain.items())},
        "google_key_present": [k for k in GOOGLE_LOGIN_KEYS if k in names],
        "google_key_missing": [k for k in GOOGLE_LOGIN_KEYS if k not in names],
    }


def judge_google_state(final_url: str, body: str) -> str:
    """纯函数：只看「最终地址 + 页面文字」判断 Google 登录态。

    ★ 必须按 host 判断，绝不能拿整个 URL 做子串匹配 —— 未登录跳转页的 continue=
      参数里就带着 https://myaccount.google.com/，子串匹配会把它误判成「已登录」。
      （这个假阳性真实发生过一次：验证结果说 signed_in，实际是被踢回登录页。）
    """
    host = ""
    try:
        host = (urlparse(final_url or "").hostname or "").lower()
    except Exception:
        host = ""

    # 「选择账号」页只会出现在「已登录且多账号」时，是最强的正面信号，优先判
    if any(m in body for m in GOOGLE_CHOOSER_MARKERS):
        return "signed_in"

    # ★ 实测：myaccount 对**未登录**的人会把人送到这个营销页
    #   （https://www.google.com/account/about/?hl=zh-CN，标题「享用所有 Google 服务」）。
    #   它就是「没登录」的另一种表现，不归到 not_signed_in 的话会被判成 unknown，
    #   结果白跑一趟 dola 还得等 15 分钟超时。
    if "/account/about" in (final_url or ""):
        return "not_signed_in"

    if host == "accounts.google.com" or host.endswith(".accounts.google.com"):
        return "not_signed_in"
    if host == GOOGLE_SIGNED_IN_HOST or host.endswith("." + GOOGLE_SIGNED_IN_HOST):
        return "signed_in"
    if any(m in body for m in GOOGLE_SIGNED_IN_MARKERS):
        return "signed_in"
    if any(m in body for m in GOOGLE_NOT_SIGNED_IN_MARKERS):
        return "not_signed_in"
    return "unknown"


def google_session_check(page, job_id: str) -> dict:
    """打开 myaccount.google.com，判断注入的 Google 登录态到底有没有被认。

    返回 verdict: signed_in / not_signed_in / unknown，外加 url/title/body/截图。
    """
    info: dict = {"verdict": "unknown", "url": "", "title": "",
                  "body_head": "", "evidence": []}

    try:
        page.goto(GOOGLE_CHECK_URL, timeout=60000, wait_until="domcontentloaded")
    except Exception as exc:
        info["evidence"].append(
            "打开 %s 失败：%s" % (GOOGLE_CHECK_URL, str(exc)[:160]))
        return info

    # 未登录时它会立刻跳走，等跳完再取状态
    final_url = ""
    for _ in range(6):
        try:
            page.wait_for_timeout(1200)
            final_url = page.url
        except Exception as exc:
            info["evidence"].append("读地址失败：%s" % str(exc)[:160])
            return info
        if GOOGLE_SIGNED_IN_HOST in final_url or "accounts.google.com" in final_url:
            break

    info["url"] = final_url
    try:
        host = (urlparse(final_url or "").hostname or "").lower()
    except Exception:
        host = ""
    info["host"] = host
    try:
        info["title"] = page.title()
    except Exception:
        pass
    try:
        body = re.sub(r"\s+", " ", page.inner_text("body"))
    except Exception:
        body = ""
    info["body_head"] = body[:300]

    info["verdict"] = judge_google_state(final_url, body)

    hit = [m for m in GOOGLE_NOT_SIGNED_IN_MARKERS if m in body]
    if hit:
        info["not_signed_in_markers"] = hit
    hit = [m for m in GOOGLE_CHOOSER_MARKERS if m in body]
    if hit:
        info["chooser_markers"] = hit

    if info["verdict"] == "not_signed_in":
        info["evidence"].append(
            "落到了 Google 的登录页（不是「选择账号」页）→ 注入的登录态没被采纳")

    try:
        shot = SHOT_DIR / f"{job_id}_gcheck_{int(time.time())}.png"
        page.screenshot(path=str(shot), full_page=False)
        info["screenshot"] = f"/shots/{shot.name}"
    except Exception:
        pass
    return info


def _sanitize_cookie_for_log(c: dict) -> dict:
    v = str(c.get("value") or "")
    return {**c, "value": (v[:6] + "…" + v[-4:]) if len(v) > 12 else "…"}


def _snapshot(page, job_id: str, tag: str) -> dict:
    """把当前页面状态拍一张，返回可回报的字段。"""
    info: dict = {}
    try:
        info["url"] = page.url
    except Exception:
        pass
    try:
        info["title"] = page.title()
    except Exception:
        pass
    try:
        body = page.inner_text("body")[:4000]
    except Exception:
        body = ""
    if body:
        info["body_head"] = re.sub(r"\s+", " ", body)[:300]
        hit_h = [m for m in NEED_HUMAN_MARKERS if m in body]
        hit_g = [m for m in GOOD_MARKERS if m in body]
        if hit_h:
            info["need_human"] = True
            info["need_human_markers"] = hit_h
        if hit_g:
            info["good_markers"] = hit_g
    try:
        path = SHOT_DIR / f"{job_id}_{tag}_{int(time.time())}.png"
        page.screenshot(path=str(path), full_page=False)
        info["screenshot"] = f"/shots/{path.name}"
    except Exception:
        pass
    return info


def _name_pattern(text: str):
    """短文案（如 OK）要求整词匹配，避免误点其它按钮。"""
    if len(text) <= 3:
        return re.compile(r"^\s*" + re.escape(text) + r"\s*$", re.I)
    return re.compile(re.escape(text), re.I)


def _safe_click(page, loc) -> bool:
    """点击兜底，**坐标优先**。

    为什么坐标优先：dola 是 SPA，「ログイン」不是 button/a 而是普通 div，
    `loc.click()` 既要等 actionability 判定（被 Cookie 条遮住就超时），又常常
    因为命中不到真正的可点元素而无效。直接在该元素的坐标上发真实鼠标事件，
    对 SPA 最有效（毫秒级），且不受遮挡判定影响。
    """
    try:
        box = loc.bounding_box()
        if box and box.get("width") and box.get("height"):
            page.mouse.click(box["x"] + box["width"] / 2,
                            box["y"] + box["height"] / 2)
            return True
    except Exception:
        pass
    try:
        loc.click(timeout=1200)
        return True
    except Exception:
        pass
    try:
        loc.click(timeout=800, force=True)
        return True
    except Exception:
        pass
    try:
        loc.evaluate("el => el.click()")
        return True
    except Exception:
        return False


def _click_first_match(page, texts) -> str:
    """按文案表逐个尝试点击，返回一句说明（没点到就返回空串）。"""
    for text in texts:
        pattern = _name_pattern(text)
        for role in ("button", "link"):
            try:
                loc = page.get_by_role(role, name=pattern)
                if loc.count() > 0 and _safe_click(page, loc.first):
                    return f"已点击「{text}」（{role}）"
            except Exception:
                continue
        try:
            loc = page.get_by_text(pattern)
            if loc.count() > 0 and _safe_click(page, loc.last):
                return f"已点击「{text}」（文本）"
        except Exception:
            continue
    return ""


def _probe_page_elements(page) -> dict:
    """探针：回报页面上到底有哪些可点元素。

    不要靠猜选择器 —— 直接把实际存在的按钮/链接文案打出来。
    """
    out: dict = {}
    for sel in ("button", "a", "[role=button]"):
        try:
            out[sel] = page.locator(sel).count()
        except Exception:
            out[sel] = -1
    try:
        texts = page.locator("button, a, [role=button]").all_inner_texts()
        cleaned = []
        for t in texts:
            t = (t or "").strip().replace("\n", " ")
            if t and t not in cleaned:
                cleaned.append(t[:40])
        out["texts"] = cleaned[:30]
    except Exception as exc:
        out["texts"] = ["<probe failed: %s>" % exc]
    return out


# ---------------- 真浏览器 + CDP 接管 ----------------
# ★ 为什么要绕这一圈（实测教训）：
#   用 Playwright 自己 launch，它会在命令行里塞
#     --no-sandbox / --remote-debugging-pipe / --disable-blink-features=AutomationControlled ...
#   Edge 会顶出一条黄条「你使用的是不受支持的命令行标记: --no-sandbox」，
#   而 Google 据此判「此浏览器或应用可能不安全」，把登录直接打到 /v3/signin/rejected
#   —— cookie 再完整也没用，**连人工登录都过不去**。
#   正确做法：由系统**正常启动**真 Chrome/Edge（只加一个调试端口），我们再通过 CDP 连上去。
#   这样浏览器本身是干净的：UA/语言/插件/扩展全是真的，navigator.webdriver 也是 false。
CDP_BOOT_TIMEOUT_SEC = 40

# ---- 只认我们自己启动的浏览器 --------------------------------------------
# 判定条件（满足任意一条）：命令行里有 --remote-debugging-port=
#                          或者 --user-data-dir= 指向我们的账号/取CK目录
# 你日常用的 Edge 两个都不满足（它的 user-data-dir 在 AppData 下），
# 所以这个清理**永远不会**动到你自己的浏览器。
_NO_WINDOW = 0x08000000
_OUR_ROOTS: list = []


def register_our_roots(*paths) -> None:
    """把我们自己的浏览器数据根目录登记进去（清理时只杀这些）。"""
    for p in paths:
        if not p:
            continue
        s = str(p)
        if s not in _OUR_ROOTS:
            _OUR_ROOTS.append(s)


register_our_roots(PROFILE_ROOT)
try:
    register_our_roots(accounts.ACCOUNTS_DIR, accounts.LEGACY_PROFILE_ROOT)
except Exception:
    pass


def _powershell(script: str, timeout: int = 30) -> str:
    """跑一段 PowerShell。

    ★ 用 -EncodedCommand（base64，UTF-16LE）—— 命令行里不带任何引号，
      中文路径和多行脚本都不会被 shell 吃掉（这是踩过很多次的坑）。
    """
    try:
        enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive",
             "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
            capture_output=True, timeout=timeout, creationflags=_NO_WINDOW)
        out = r.stdout.decode("utf-8", "replace") if r.stdout else ""
        err = r.stderr.decode("utf-8", "replace") if r.stderr else ""
        return out + (("\n" + err) if err.strip() else "")
    except Exception as exc:
        return "__PS_FAIL__ %s: %s" % (type(exc).__name__, exc)


_PS_LIST_BROWSERS = r'''
$roots = @(__ROOTS__)
$me = $PID
Get-CimInstance Win32_Process -Filter "Name='msedge.exe' or Name='chrome.exe'" |
  Where-Object { $_.ProcessId -ne $me -and $_.CommandLine } |
  ForEach-Object {
    $cmd = $_.CommandLine -replace '/', '\'
    $ours = $false
    if ($cmd -match '--remote-debugging-port=') { $ours = $true }
    foreach ($r in $roots) { if ($cmd -like ('*' + $r + '*')) { $ours = $true } }
    if (-not $ours) { return }
    $port = ''
    if ($_.CommandLine -match '--remote-debugging-port=(\d+)') { $port = $Matches[1] }
    $udd = ''
    if ($_.CommandLine -match '--user-data-dir=("[^"]+"|\S+)') {
      $udd = $Matches[1].Trim('"')
    }
    Write-Output ('{0}|{1}|{2}|{3}' -f $_.ProcessId, $port, $udd, $_.Name)
  }
'''


def _roots_literal() -> str:
    return ", ".join("'%s'" % r.replace("'", "''") for r in _OUR_ROOTS)


def _profile_tail(path: str) -> str:
    """取路径里「app\\ 之后」那一截（这段一定是 ASCII，不含仓库名里的中文）。"""
    p = str(path or "").replace("/", "\\").lower().rstrip("\\")
    key = "\\app\\"
    i = p.find(key)
    return p[i + len(key):] if i >= 0 else p


def _same_profile(want: str, udd: str) -> bool:
    """两个 profile 路径是不是指向同一处。

    ★ 为什么不比整串（2026-10-02 实测踩到）：PowerShell 读回来的命令行里，
      **中文路径是乱码**（D:\\dola账号池+… 变成 D:\\dola<乱码>…），
      整串的 startswith/in 永远为假 —— 于是「复用现成窗口」和「收掉占坑的旧窗口」
      **全是空转**（日志里 matched: 0，看着在跑其实一个都没匹配上）。
      仓库路径里的中文我们改不了，所以只比 app\\ 后面那段（账号名是 ASCII）。
    """
    a, b = _profile_tail(want), _profile_tail(udd)
    if not a or not b:
        return False
    return a == b or a in b or b in a


def list_our_browsers() -> list:
    """列出我们启动的浏览器进程（含子进程）。

    返回 [{pid, port, user_data_dir, name, alive(端口是否在响应)}]
    """
    out = _powershell(_PS_LIST_BROWSERS.replace("__ROOTS__", _roots_literal()))
    if out.startswith("__PS_FAIL__"):
        return [{"error": out}]
    rows = []
    seen = set()
    for line in out.splitlines():
        line = line.strip()
        if not line or line.count("|") < 3:
            continue
        pid, port, udd, name = (line.split("|") + ["", "", "", ""])[:4]
        try:
            pid = int(pid)
        except Exception:
            continue
        if pid in seen:
            continue
        seen.add(pid)
        rows.append({"pid": pid, "port": port, "user_data_dir": udd,
                     "name": name, "alive": bool(port) and
                     _cdp_ready("http://127.0.0.1:%s" % port) is not None})
    return rows


def kill_pid_tree(pid: int) -> bool:
    try:
        r = subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                           capture_output=True, creationflags=_NO_WINDOW,
                           timeout=20)
        return r.returncode == 0
    except Exception:
        return False


def sweep_browsers(prefix: str | None = None, only_orphans: bool = False,
                   port: int | None = None, report=None) -> dict:
    """收掉我们启动的浏览器进程。

    prefix      只收这个目录前缀下的（如某个账号的 profile）—— 开新任务前先跑一次，
                避免上一轮的残留进程占着 profile 锁。
    port        只收用这个调试端口的（端口是唯一的，指得很准）。
    prefix/port 同时给 = 满足任意一个就收（它们指向的是同一个浏览器）。
    only_orphans=True 只收「调试端口已经不响应」的僵尸进程。
    ※ prefix/port 都不给 = **所有我们启动的浏览器都收**（这是「关掉所有窗口」
      和开机自清用的路径）。

    ★ 这个「不给过滤就全收」的语义我漏过一次：加了 prefix/port 之后写成
      “两者都没有就不匹配任何东西” —— 于是那个按钮和开机自清**全是空转**，
      看起来在跑、其实一个进程都没杀。
    """
    rows = list_our_browsers()
    if rows and rows[0].get("error"):
        return {"ok": False, "error": rows[0]["error"], "killed": [],
                "found": 0, "matched": 0}
    pre = (str(prefix).rstrip("\\/").lower() if prefix else None)
    want_port = str(port) if port else None
    no_filter = not pre and not want_port
    killed, matched = [], 0
    for r in rows:
        hit = bool(no_filter)
        if pre:
            if _same_profile(pre, r.get("user_data_dir")):
                hit = True
        if want_port and (r.get("port") or "") == want_port:
            hit = True
        if not hit:
            continue
        matched += 1
        if only_orphans and r.get("alive"):
            continue
        if kill_pid_tree(r["pid"]):
            killed.append(r)
    if killed and report:
        try:
            report(event={"step": "清理残留浏览器",
                          "note": "收掉 %d 个进程：%s" % (
                              len(killed),
                              ", ".join("pid %s(端口 %s)" % (
                                  k["pid"], k["port"] or "-") for k in killed))})
        except Exception:
            pass
    return {"ok": True, "found": len(rows), "matched": matched,
            "killed": killed}


# ---- 浏览器自己多开的标签页（Edge 首次启动的同步确认页/msn 新标签页…）----
# 用 DevTools 的 HTTP 端点 /json/list、/json/close 就能关，
# **不需要挂 CDP 客户端** —— 登录期间「不介入」这件事不变。
def _cdp_targets(cdp: str) -> list:
    try:
        with urllib.request.urlopen(cdp + "/json/list", timeout=5) as r:
            data = json.load(r)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _cdp_close_target(cdp: str, tid: str) -> bool:
    """关掉一个标签页。

    ★ 必须用 **PUT**！实测用 GET 调 /json/close/<id> 不报错、看着像成功，
      但标签页根本不会关（我因此差点把「关不掉」当成浏览器的问题）。
    """
    try:
        req = urllib.request.Request(cdp + "/json/close/" + tid, method="PUT")
        with urllib.request.urlopen(req, timeout=5) as r:
            r.read()
        return True
    except Exception:
        return False


def tidy_extra_tabs(cdp: str, keep_host: str = "accounts.google.com",
                    report=None, rounds: int = 6,
                    sleep_sec: float = 1.2) -> list:
    """只留下目标那个页，其余（edge:// 同步确认页、msn 新标签页…）一律关掉。

    ★ 目标页还没出来之前**什么都不关** —— 否则容易把唯一那个页关掉，
      浏览器就自己退了。
    """
    closed: list = []
    for _ in range(max(1, rounds)):
        pages = [t for t in _cdp_targets(cdp) if t.get("type") == "page"]
        keep = [t for t in pages if keep_host in (t.get("url") or "")]
        if not keep:
            time.sleep(sleep_sec)
            continue
        extras = [t for t in pages
                  if t.get("id") not in {k.get("id") for k in keep}]
        if not extras:
            break
        for t in extras:
            if _cdp_close_target(cdp, t["id"]):
                closed.append(t.get("url") or "")
        time.sleep(sleep_sec)
    if closed and report:
        try:
            report(event={"step": "关掉浏览器多开的标签页",
                          "note": "、".join(c[:60] for c in closed)})
        except Exception:
            pass
    return closed


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _cdp_ready(cdp_url: str) -> dict | None:
    try:
        with urllib.request.urlopen(cdp_url + "/json/version", timeout=2) as r:
            return json.load(r)
    except Exception:
        return None


def launch_real_browser(pw, profile_dir, report=None, connect=True,
                        open_url=None, fresh_page=True, also_open=None) -> dict:
    """正常启动一个真 Chrome/Edge；可选地立刻用 CDP 接管。

    connect=False 时**不挂 CDP 客户端** —— 登录场景该用这个：
    浏览器只是开着调试端口（对页面不可见），我们等需要读 cookie 时再连。

    also_open=另一个网址：**一开始就同时开两个标签**（用户提的做法）。
    先在标签 1 登 Google，登完直接切到标签 2（dola，已经加载好了）
    点「登录 → Google 登录」，几十秒就能拿到 dola 的 sessionid ——
    不用「关掉再重开」、也不用把 CK 从 A 窗口交到 B 窗口（CK 是分钟级的）。
    """
    if not BROWSER_PATH:
        raise RuntimeError(
            "没有配置真 Chrome/Edge（SLICE_BROWSER_PATH）。"
            "内置 Chromium 会被 Google 判为不安全浏览器，登录必然失败")

    profile_dir = Path(profile_dir)
    profile_dir.mkdir(parents=True, exist_ok=True)

    port = _free_port()
    cdp = "http://127.0.0.1:%d" % port
    # ★ 只有这几个参数，全是正常参数 —— 不会触发「不受支持的命令行标记」
    args = [BROWSER_PATH,
            "--remote-debugging-port=%d" % port,
            "--user-data-dir=%s" % profile_dir,
            "--no-first-run",
            "--no-default-browser-check",
            "--restore-last-session=false"]
    if INCOGNITO:
        # ★ 无痕：每次开出来都是干净窗口，不会带着上一个号的登录态
        if Path(BROWSER_PATH).name.lower().startswith('msedge'):
            args.append('--inprivate')
        else:
            args.append("--incognito")
    if open_url:
        args.append(open_url)
    # 清缓存和启动串行化，避免清理线程删到正在初始化的 profile。
    with accounts.PROFILE_CACHE_LOCK:
        # 残留进程会占着 profile 锁，导致新实例退出、把窗口交给旧实例。
        sweep_browsers(prefix=str(profile_dir), report=report)
        accounts.clear_profile_cache(profile_dir)
        proc = subprocess.Popen(args, close_fds=True)
    if report:
        report(event={"step": "启动真浏览器", "note": "%s（CDP 端口 %d，%s）"
                      % (os.path.basename(BROWSER_PATH), port,
                         "已接管" if connect else "登录期间不接管")})

    info = None
    deadline = time.time() + CDP_BOOT_TIMEOUT_SEC
    while time.time() < deadline:
        info = _cdp_ready(cdp)
        if info:
            break
        time.sleep(0.4)

    handle = {"playwright": pw, "browser": None, "context": None, "page": None,
              "cdp": cdp, "port": port, "exe": BROWSER_PATH, "pid": proc.pid,
              "profile_dir": str(profile_dir), "report": report,
              "ua": (info or {}).get("User-Agent", ""),
              "browser_version": (info or {}).get("Browser", ""),
              "connected": False}

    if not info:
        _kill_handle_browser(handle)
        raise RuntimeError("真浏览器 CDP 端口没起来（%s）" % cdp)
    if connect:
        try:
            attach_real_browser(pw, handle, fresh_page=fresh_page)
            if also_open:
                # ★ 一开始就把第二个标签开好（dola），但它先不管。
                #   标签 1 留着登 Google；登完切回标签 2 直接用。
                try:
                    tab2 = _new_page_with_retry(handle["context"])
                    tab2.goto(also_open, timeout=60000,
                              wait_until="domcontentloaded")
                    handle["dola_page"] = tab2
                    try:
                        handle["page"].bring_to_front()
                    except Exception:
                        pass
                    if report:
                        report(event={"step": "已先把 dola 也开在一个标签里",
                                      "note": also_open})
                except Exception as exc:
                    if report:
                        report(event={"step": "预开 dola 标签失败（不影响登录）",
                                      "note": "%s: %s" % (type(exc).__name__, exc)})
        except Exception:
            # ★ 这里必须收掉，否则启动失败的浏览器会一直挂着，
            #   下一次跑同一账号时它拿着 profile 锁，全部后续任务一起坏。
            _kill_handle_browser(handle)
            raise
    return handle


def _private_pages(context):
    private_id = getattr(context, '_verified_private_context_id', None)
    if not private_id:
        return list(context.pages)
    pages = []
    for page in context.pages:
        if page.is_closed():
            continue
        session = context.new_cdp_session(page)
        try:
            if session.send('Target.getTargetInfo')['targetInfo'].get('browserContextId') == private_id:
                pages.append(page)
        finally:
            session.detach()
    return pages


def _context_cookies(context, urls=None):
    if not getattr(context, '_verified_private_context_id', None):
        return context.cookies(urls) if urls is not None else context.cookies()
    pages = _private_pages(context)
    if not pages:
        raise RuntimeError('无法从真实无痕页面读取 Cookie')
    session = context.new_cdp_session(pages[0])
    try:
        if urls is None:
            return session.send('Network.getAllCookies').get('cookies', [])
        return session.send('Network.getCookies', {'urls': [urls] if isinstance(urls, str) else urls}).get('cookies', [])
    finally:
        session.detach()


def _context_add_cookies(context, cookies):
    if not getattr(context, '_verified_private_context_id', None):
        return context.add_cookies(cookies)
    pages = _private_pages(context)
    if not pages:
        raise RuntimeError('无法向真实无痕页面注入 Cookie')
    session = context.new_cdp_session(pages[0])
    try:
        session.send('Network.setCookies', {'cookies': cookies})
    finally:
        session.detach()


def _new_page_with_retry(context, fallback=None, tries=3):
    last = None
    for _ in range(max(1, tries)):
        try:
            private_id = getattr(context, '_verified_private_context_id', None)
            if INCOGNITO and private_id:
                browser = context.browser
                marker = 'about:blank#private-%d' % time.time_ns()
                opener = next(iter(_private_pages(context)), None)
                if opener is None:
                    raise RuntimeError('无痕窗口没有可用标签页')
                # 原生 InPrivate 的 context ID 不能交给 Target.createTarget；
                # 从已验证页面打开，浏览器会继承原生无痕会话。
                opener.evaluate("url => { window.open(url, '_blank'); }", marker)
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    for candidate in browser.contexts:
                        for page in candidate.pages:
                            if not page.is_closed() and page.url == marker:
                                check = candidate.new_cdp_session(page)
                                try:
                                    actual = check.send('Target.getTargetInfo')['targetInfo'].get('browserContextId')
                                    if actual != private_id:
                                        page.close()
                                        raise RuntimeError('新标签页没有继承无痕会话，已关闭')
                                finally:
                                    check.detach()
                                candidate._verified_private_context_id = private_id
                                return page
                    time.sleep(.1)
                raise RuntimeError('无痕标签页创建后未能接管')
            return context.new_page()
        except Exception as exc:
            last = exc
            time.sleep(0.6)
    if fallback is not None:
        return fallback
    raise last


def _fresh_or_existing_page(context, fresh_page: bool):
    """拿到一个干净的页。

    ★ 顺序很重要（VPS 上就是这么挂的）：必须先开新页、再关旧页。
      反过来的话 —— 关掉最后一个标签页 = 关掉整个窗口，浏览器开始退出，
      紧接着的 new_page 就报 `Target.createTarget: Failed to open a new tab`。
      而且那时 handle 还没返回给调用方，finally 里的 close 根本不会执行，
      浏览器进程就漏在了后台。
    """
    pages = _private_pages(context)
    if not pages:
        return _new_page_with_retry(context)
    if not fresh_page:
        return pages[0]
    old = pages
    try:
        page = _new_page_with_retry(context, fallback=None)
    except Exception:
        # 开不出新标签页（例：远程桌面断开了、没有可交互桌面）——
        # 退回用现成的页，别把整个任务弄死。
        return old[0]
    for p in old:
        if p is not page:
            try:
                p.close()
            except Exception:
                pass
    return page


def _select_private_context(browser):
    """以 CDP 实际 context ID 验证无痕，不凭配置或页面数量判定。"""
    session = browser.new_browser_cdp_session()
    try:
        info = session.send('Target.getBrowserContexts')
        default_id = info.get('defaultBrowserContextId')
        private_ids = set(info.get('browserContextIds', []))
        for context in browser.contexts:
            for page in context.pages:
                if page.is_closed():
                    continue
                page_session = context.new_cdp_session(page)
                try:
                    target = page_session.send('Target.getTargetInfo')['targetInfo']
                    context_id = target.get('browserContextId')
                    if context_id and (context_id in private_ids or
                                       (default_id and context_id != default_id)):
                        context._verified_private_context_id = context_id
                        return context
                finally:
                    page_session.detach()
        raise RuntimeError('未验证到真实无痕会话，停止接管普通窗口；请检查浏览器无痕启动参数和策略')
    finally:
        session.detach()


def attach_real_browser(pw, handle: dict, fresh_page=True) -> dict:
    """现在才通过 CDP 连上去（可以晚于启动很久）。"""
    if handle is None:
        raise RuntimeError("handle 为空")
    if handle.get("browser") is not None:
        if INCOGNITO:
            verified = _select_private_context(handle['browser'])
            if verified is not handle.get('context'):
                handle['context'] = verified
                handle['page'] = _fresh_or_existing_page(verified, fresh_page)
            handle['incognito'] = True
        return handle
    browser = pw.chromium.connect_over_cdp(handle["cdp"])
    # ★ 必须选「**真的有页面的**那个 context」。
    #   无痕模式（--incognito）下，无痕窗口是一个**独立的 browser context**，
    #   默认那个 context 是空的 —— 写成 contexts[0] 很容易拿到空的那个，
    #   于是后面 new_page() 开出来的其实是**普通窗口**（无痕白开了）。
    if INCOGNITO:
        context = _select_private_context(browser)
    else:
        ctxs = list(browser.contexts or [])
        context = next((c for c in ctxs if c.pages), None)
        if context is None:
            context = ctxs[0] if ctxs else browser.new_context()
    try:
        page = _fresh_or_existing_page(context, fresh_page)
    except Exception as exc:
        raise RuntimeError(
            "连上了浏览器但开不出标签页（%s: %s）。这台机器现在可能没有可交互的"
            "桌面会话（远程桌面断开了），浏览器开不出窗口；保持远程桌面连接，"
            "或执行 tscon 把会话接回控制台后重试。" % (type(exc).__name__, exc))
    handle.update({"browser": browser, "context": context, "page": page,
                   "incognito": INCOGNITO, "connected": True})
    return handle


def _kill_handle_browser(handle: dict) -> list:
    """确保这个 handle 对应的浏览器**真的没了**（含它的一堆子进程）。

    ★ 实测教训：只关掉主进程的端口是不够的 —— Edge 会留下一堆 renderer /
      gpu / utility 子进程（一次实测残留 13 个）。所以这里按
      「profile 目录前缀 **或** 调试端口」反复收，直到真的一个都不剩。
    """
    if not handle:
        return []
    cdp, port, pid = handle.get("cdp"), handle.get("port"), handle.get("pid")
    prof = handle.get("profile_dir")
    try:
        if handle.get("browser") is not None:
            handle["browser"].close()
    except Exception:
        pass
    killed: list = []
    for attempt in range(3):
        time.sleep(0.6 if attempt == 0 else 1.2)
        alive = bool(cdp) and _cdp_ready(cdp) is not None
        res = sweep_browsers(prefix=prof, port=port)
        killed += res.get("killed") or []
        if not alive and not res.get("matched"):
            break
    if not killed and pid:
        kill_pid_tree(int(pid))
    handle.update({"browser": None, "context": None, "page": None,
                   "connected": False})
    return killed


def close_real_browser(handle: dict) -> None:
    """关掉真浏览器（释放 profile 锁）。playwright 实例由调用方自己收。"""
    if not handle:
        return
    killed = _kill_handle_browser(handle)
    profile = handle.get("profile_dir")
    if profile:
        with accounts.PROFILE_CACHE_LOCK:
            rows = list_our_browsers()
            if (not any(r.get("error") for r in rows)
                    and not any(_same_profile(profile, r.get("user_data_dir"))
                                for r in rows)):
                accounts.clear_profile_cache(profile)
    if killed and handle.get("report"):
        try:
            handle["report"](event={"step": "兜底收掉残留进程",
                                    "note": "%d 个" % len(killed)})
        except Exception:
            pass


_FIND_BY_TEXT_JS = r"""
(args) => {
  const texts = args.texts;
  const MAX_EXACT = 160;   // ★ 邮箱本身就有 30+ 字符
  const MAX_LOOSE = 24;    // 「包含」匹配要短，否则容易命中大容器
  const exact = [], loose = [];
  for (const el of document.querySelectorAll('button, a, div[role=button], span, div, p')) {
    const t = (el.innerText || el.textContent || '').trim();
    // ★ 以前这里一刀切 24 字符 —— 后果是「选账号」页那行**邮箱根本进不来**
    //   （正则长度被直接 continue 掉了），于是账号选不了、卡在那一页。
    //   完全相等匹配可以放宽（大容器的文字不会刚好等于一个邮箱）；
    //   「包含」匹配保持 24，避免命中整块容器。
    if (!t || t.length > MAX_EXACT) continue;
    const r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) continue;
    const cs = getComputedStyle(el);
    if (cs.visibility === 'hidden' || cs.display === 'none' || cs.opacity === '0') continue;
    let d = 0, n = el;
    while (n && n.parentElement) { d++; n = n.parentElement; }
    const item = { tag: el.tagName, text: t, x: Math.round(r.x + r.width / 2),
                   y: Math.round(r.y + r.height / 2), w: Math.round(r.width),
                   h: Math.round(r.height), depth: d, kids: el.children.length };
    if (texts.some(k => t.toLowerCase() === k.toLowerCase())) exact.push(item);
    else if (texts.some(k => t.toLowerCase().includes(k.toLowerCase())
                             && t.length <= Math.max(MAX_LOOSE,
                                                     k.length + 40))) loose.push(item);
  }
  return { exact: exact, loose: loose };
}
"""


_SCROLL_INTO_VIEW_JS = r"""
(pt) => {
  // ★ 实测：Google 最后那个「我同意 / 继续」按钮经常在**折叠以下**，
  //   直接按坐标点会点到别的东西（或者点空）——必须先把页面滚过去。
  const y = pt.y, h = window.innerHeight;
  if (y < 70 || y > h - 70) {
    window.scrollBy(0, y - h / 2);
    return true;
  }
  return false;
}
"""


def _click_text_anywhere(page, texts, allow_loose=False) -> str | None:
    """按文字找元素、再按真实坐标点。

    ★ 实测（2026-09-30）踩过三个坑：
      1) dola 是 SPA，用固定选择器 / get_by_text 容易只命中包装层，或点到
         不响应 React 的节点 —— 所以要自己扫 DOM 文字 + 算中心坐标 + mouse.click。
      2) 页脚有一句「登录即代表你同意 Dola 的…」，用“包含登录”匹配会先命中它，
         白点一下、什么都不发生，而头部的真按钮其实只是**还没渲染出来**。
         所以这里**默认只认“完全相等”的文字**；没有就返回 None 让调用方等下一轮。
      3) 元素在**折叠以下**时 rect 的 y 会超出视口，按那个坐标点下去没反应。
         所以先滚过去、重新量一次坐标再点。
    """
    def _find():
        try:
            found = page.evaluate(_FIND_BY_TEXT_JS, {"texts": list(texts)})
        except Exception:
            return None
        pool = found.get("exact") or []
        if not pool and allow_loose:
            pool = found.get("loose") or []
        if not pool:
            return None
        btns = [c for c in pool if c.get("tag") == "BUTTON"]
        pool = btns or pool
        return sorted(pool, key=lambda c: (-c["depth"], c["w"] * c["h"]))[0]

    best = _find()
    if not best:
        # ★ 主文档里根本没有 -> 去 iframe 里找（Google 的劝导页常放在 iframe）
        return _click_in_frames(page, texts)
    try:
        if page.evaluate(_SCROLL_INTO_VIEW_JS, {"x": best["x"], "y": best["y"]}):
            page.wait_for_timeout(400)
            again = _find()
            if again:
                best = again
    except Exception:
        pass
    try:
        # ★ 用带"人手感"的移动+点击，别瞬移 + 正中点下去
        human_move_click(page, best["x"], best["y"],
                         best.get("w"), best.get("h"))
    except Exception:
        return _click_in_frames(page, texts)
    return "%s「%s」@%d,%d" % (best["tag"], str(best["text"])[:16],
                              best["x"], best["y"])


# ★★ 2026-10-15（用户截图：无痕新标签页 / 网页加载出错就"停在那了不能自动那啥"）：
#   页面**空着**（`about:blank` / 无痕新标签页）或落到**网络错误页**
#   （`chrome-error://` / `edge-error://`）时，原来的分支谁都不认这种地址 ——
#   循环于是干等到 15 分钟超时才失败，表现就是"卡住不动了"。
#   这里统一认出来，让循环能**自动重新导航 / 重开授权弹窗**。
_PAGE_IDLE_URL_PREFIXES = ("about:", "chrome-error:", "edge-error:", "chrome://",
                           "edge://")
_PAGE_ERROR_TITLE_MARKERS = (
    "err_", "can't be reached", "can’t be reached", "this site can’t be reached",
    "网页无法加载", "無法載入這個網頁", "无法访问此页面", "无法打开此网页",
    "找不到服务器", "网页走丢了",
    "このページに到達できません", "サーバーが見つかりません",
    "사이트에 연결할 수 없음", "không thể truy cập", "no se puede acceder",
    "impossible d’accéder", "сайт недоступен", "seite nicht erreichbar",
    "tidak dapat diakses", "halaman tidak dapat",
    # ★★ 2026-10-16 用户截图：`STATUS_ACCESS_VIOLATION` 这种**崩溃页**。
    #   关键区别：它**地址还是原网址**（不像 chrome-error:// 那样换地址），
    #   所以靠 URL 前缀/`err_` 全认不出来 → 循环干等到超时。
    #   这里把崩溃页的几种标题/字样都收进来。
    "此页存在问题", "此頁面發生問題", "页面出现问题", "页面崩溃", "崩溃了",
    "status_access_violation", "status_breakpoint", "status_illegal_instruction",
    "status_stack_buffer_overrun", "status_heap_corruption",
    "aw, snap", "aw snap", "out of memory", "内存不足",
    "this page is having a problem", "page crashed", "page isn’t working",
    "重新加载以继续", "出错啦", "错误代码", "錯誤碼",
)
# ★ 崩溃页/错误页的 DOM 特征（Chromium 会在页面里渲染 `#main-frame-error`
#   + 一个「刷新」按钮；正文里带 STATUS_* 字样）
_PAGE_CRASH_PROBE_JS = r"""
() => {
  const marks = ['status_access_violation', 'status_breakpoint',
                 'status_illegal_instruction', 'status_stack_buffer_overrun',
                 'aw, snap', 'out of memory', 'page crashed'];
  try {
    if (document.querySelector('#main-frame-error, #reload-button, .neterror, #error-code'))
      return 'error-page';
  } catch (e) { return ''; }
  let body = '';
  try { body = (document.body ? (document.body.innerText || '') : '').toLowerCase(); }
  catch (e) { body = ''; }
  for (const m of marks) { if (body.indexOf(m) >= 0) return m; }
  return '';
}
"""


def _page_stuck_reason(page) -> str:
    """页面是不是"空白 / 加载出错 / 崩了"（返回原因文案；正常页面返回空串）。

    ★ 2026-10-15 用户："有时候他运行的时候卡在这或者网页无法加载了加载出错
      他就会停在这了不能自动那啥" —— 空标签页和错误页必须能被认出来，
      否则循环只会干等超时（15 分钟）。
    ★ 2026-10-16 补（用户截图 STATUS_ACCESS_VIOLATION）：崩溃页**地址没变**，
      只能靠**标题 + DOM** 认：这里额外查 `#main-frame-error` / 「刷新」按钮 /
      正文里的 STATUS_* 字样。
    ★ 只读地址/标题/正文，**不做任何点击**（这是给循环做恢复判断用的）。
    """
    try:
        url = page.url or ""
    except Exception:
        return ""
    low = url.lower()
    for prefix in _PAGE_IDLE_URL_PREFIXES:
        if low.startswith(prefix):
            return "空白页（%s）" % (url[:60] or "about:blank")
    try:
        title = (page.title() or "").strip()
    except Exception:
        title = ""
    low_title = title.lower()
    for marker in _PAGE_ERROR_TITLE_MARKERS:
        if marker in low_title:
            return "加载出错（标题「%s」）" % title[:40]
    # ★ 崩溃页：地址是正常的 https，但 DOM 是 Chromium 的错误页
    if low.startswith("http"):
        try:
            hit = page.evaluate(_PAGE_CRASH_PROBE_JS)
        except Exception:
            hit = ""
        if hit:
            return "页面崩了（%s）" % str(hit)[:40]
    return ""


def _browser_gone(handle) -> bool:
    """浏览器**整个进程**没了（不是某个标签页出错）。

    ★ 2026-10-16：崩溃（STATUS_ACCESS_VIOLATION）有时直接把浏览器进程带走，
      那时候重新导航也救不回来 —— 必须**快速放弃**（返回失败），
      让池子自动排队下一轮再试（临时故障会自动重试 3 次），
      而不是干等到 15 分钟超时。
    """
    try:
        browser = (handle or {}).get("browser")
    except Exception:
        return False
    if browser is None:
        return False
    try:
        return not browser.is_connected()
    except Exception:
        return True


def _click_in_frames(page, texts, limit_each: int = 4) -> str | None:
    """主文档里找不到时，去**子框架（iframe）里**找着点。

    ★ 为什么必须有这一步：Google 的某些 interstitial（比如那种
      「Đừng để tài khoản bị khóa / Thực hiện sau」劝导页、以及
      two-step-verification 相关页）把内容放在 **iframe** 里。
      我们的扫描（page.evaluate）只看主文档 —— 于是页面上明明有那个按钮，
      我们却「看不到」、永远点不到。用户指着截图说「点这个东西就好了呀明明」
      就是这个原因。
      用 Playwright 的 `frame.get_by_text(...).click()`：它会自己算 iframe 偏移
      并滚进视野，比拿 iframe 内的 getBoundingClientRect 去点顶层坐标靠谱。
    """
    try:
        frames = list(page.frames)[1:]        # [0] 是主框架
    except Exception:
        return None
    for fr in frames:
        for t in [x for x in texts if x]:
            try:
                loc = fr.get_by_text(t, exact=True)
                n = loc.count()
            except Exception:
                continue
            for i in range(min(n, max(1, limit_each))):
                try:
                    el = loc.nth(i)
                    if not el.is_visible():
                        continue
                    try:
                        el.scroll_into_view_if_needed(timeout=2000)
                    except Exception:
                        pass
                    el.click(timeout=3000)
                    return "IFRAME「%s」" % str(t)[:16]
                except Exception:
                    continue
    return None


# 一个「完整登录态」该带上的两条。实测：成功的那个 CK 带了它们，
# 另外几次失败的都缺这两条（落点变成 www.google.com/account/about/）。
CK_CRITICAL = ("LSID", "ACCOUNT_CHOOSER")


def ck_completeness(cookies: list[dict]) -> dict:
    names = {str(c.get("name")) for c in cookies}
    missing = [k for k in CK_CRITICAL if k not in names]
    return {"missing_critical": missing, "complete": not missing}


def _cookies_quietly(context, url: str) -> list:
    """读 cookie，**浏览器被关掉也不抛异常**（返回空列表）。

    ★ 实测踩过：拿 sessionid 后 sleep 再读 cookie，结果这几秒里浏览器被关了，
      BrowserContext.cookies 抛 TargetClosedError，把「已经登录成功」生生变成失败。
    """
    try:
        return list(_context_cookies(context, url))
    except Exception:
        return []


def _sessionid_present(context) -> dict | None:
    try:
        for c in _context_cookies(context, SESSIONID_URL):
            if c.get("name") == SESSIONID_NAME and c.get("value"):
                return c
    except Exception:
        pass
    return None


def login_and_capture(job_id: str, account_key: str, cookies: list[dict],
                      report, should_cancel):
    """执行一次「注入 -> 登录 -> 抓 sessionid」。

    report(**fields) 由调用方提供，用来把进度回写到 job。
    返回 (ok, message)。
    """
    # ★ 浏览器数据放在**账号自己的文件夹**里（app/accounts/<邮箱>/profile）——
    #   cookie 就存在它的 Default/Network/Cookies，这就是账号隔离本身。
    profile_dir = accounts.migrate_legacy_profile(account_key)

    report(step="启动真浏览器", browser_lib=BROWSER_LIB, profile_dir=str(profile_dir),
           browser_exe=BROWSER_PATH)

    with using_engine() as p:
        handle = launch_real_browser(p, profile_dir, report)
        context, page = handle["context"], handle["page"]
        report(browser_version=handle["browser_version"], browser_ua=handle["ua"],
               cdp_port=handle["port"])
        try:
            # ---- 1. 注入登录态（逐条加，隔离出错的那一条）----
            report(step="注入登录态")
            added, failed = 0, []
            for c in cookies:
                if should_cancel():
                    return False, "已取消"
                try:
                    _context_add_cookies(context, [c])
                    added += 1
                except Exception as exc:
                    failed.append(f"{c.get('name')}@{c.get('domain')}: {str(exc)[:120]}")
            report(injected=added, inject_failed=failed)
            if added == 0:
                return False, "一条 cookie 都没注入成功，先看 inject_failed 的原因"

            # ---- 1.2 现场核对：这些 cookie 是不是真进了「这个浏览器」的 cookie 罐 ----
            # 「注入成功」只说明 add_cookies 没报错，不代表 Google 那两个域真的拿到了。
            try:
                jar = sorted({c["name"] for c in
                              _context_cookies(context, "https://accounts.google.com/")})
                report(cookie_jar_google=sorted(
                    n for n in jar if n in GOOGLE_LOGIN_KEYS or "PSID" in n),
                    cookie_jar_google_total=len(jar))
            except Exception as exc:
                report(cookie_jar_read_failed=str(exc)[:200])
            try:
                report(profile_file_count=sum(1 for _ in profile_dir.rglob("*")))
            except Exception:
                pass

            # ---- 1.5 先验 Google：这一关不过，后面的 dola OAuth 必然白跑 ----
            inv = cookie_inventory(cookies)
            report(step="校验 Google 登录态", **inv)

            gcheck = google_session_check(page, job_id)
            report(step="校验 Google 登录态",
                   google_verdict=gcheck.get("verdict"),
                   google_check_url=gcheck.get("url"),
                   google_check_title=gcheck.get("title"),
                   google_check_note="；".join(gcheck.get("evidence") or []),
                   google_screenshot=gcheck.get("screenshot"),
                   google_not_signed_in_markers=gcheck.get("not_signed_in_markers"),
                   google_chooser_markers=gcheck.get("chooser_markers"))

            if gcheck.get("verdict") == "not_signed_in":
                report(step="Google 不认这包 CK，已中止",
                       url=gcheck.get("url"), title=gcheck.get("title"),
                       body_head=gcheck.get("body_head"),
                       screenshot=gcheck.get("screenshot"))
                return False, (
                    "Google 不认这包 CK：注入后打开 myaccount.google.com 被踢回登录页（%s）。"
                    "缺失的关键 cookie：%s。"
                    "请重新导出（务必带 __Secure-1PSIDTS / __Secure-3PSIDTS），"
                    "或先在浏览器里确认 Google 仍是登录状态再导出。"
                    % (str(gcheck.get("url"))[:120],
                       "、".join(inv.get("google_key_missing") or [])
                       or "（清单见任务详情）"))

            # ---- 2. 打开 dola ----
            report(step="打开 dola")
            _dola_stuck_tries = 0

            def _open_dola(tag: str = "打开 dola") -> None:
                """打开 dola，而且**加载失败就重试**（最多 3 次）。

                ★ 2026-10-15 用户：“有时候他运行的时候卡在这或者网页无法加载了
                  加载出错他就会停在这了不能自动那啥” —— 空白页/错误页不重试的话，
                  后面的循环谁都不认那个地址，只会干等到超时。
                """
                nonlocal _dola_stuck_tries
                try:
                    page.goto(DOLA_HOME, timeout=60000,
                              wait_until="domcontentloaded")
                except Exception as exc:
                    report(event={"step": tag, "note": f"导航异常：{exc}"})
                _stuck = _page_stuck_reason(page)
                if not _stuck:
                    return
                if _dola_stuck_tries >= 3:
                    report(event={"step": tag,
                                  "note": "页面还是「%s」，不再重试" % _stuck})
                    return
                _dola_stuck_tries += 1
                report(event={"step": "dola 页卡在「%s」，自动重试（第 %d 次）"
                                      % (_stuck, _dola_stuck_tries)})
                page.wait_for_timeout(2500)
                _open_dola(tag)

            _open_dola()
            # ---- 3. 循环观察 ----
            deadline = time.time() + LOGIN_TIMEOUT_SEC
            consent_tries = 0
            login_tries = 0
            google_tries = 0
            chooser_tries = 0
            probed = False
            hint_given = False

            while time.time() < deadline:
                if should_cancel():
                    return False, "已取消"
                # ★ 2026-10-16：浏览器整个进程崩了（STATUS_ACCESS_VIOLATION 那类）
                #   → 重新导航也救不回来，**快点放弃**，让池子下一轮自动重试，
                #   别在这儿干等 15 分钟。
                if _browser_gone(handle):
                    return False, ("浏览器进程崩了（连接已断），这一步没法继续；"
                                   "已放弃，交给自动排队下一轮重试")
                # ★ 2026-10-15：跑到一半页面空白了/加载出错（无痕新标签页、
                #   ERR_ 错误页）→ **自动重开 dola**，而不是干等到 15 分钟超时。
                if _page_stuck_reason(page):
                    _open_dola("页面卡住，自动重开 dola")
                if _sessionid_present(context):
                    break

                snap = _snapshot(page, job_id, "t")
                snap["step"] = "等待 sessionid"
                snap["elapsed_sec"] = int(LOGIN_TIMEOUT_SEC - (deadline - time.time()))
                report(**snap)

                url = snap.get("url") or ""
                body = snap.get("body_head") or ""

                # 第一轮先“体检”一次：页面上到底有哪些可点元素
                if not probed:
                    probed = True
                    try:
                        report(page_probe=_probe_page_elements(page))
                    except Exception as exc:
                        report(event={"step": "探针失败", "note": str(exc)[:200]})

                # 已经跳到 Google 域：先在 Google 那一侧把该点的点掉
                #   （选账号页 / OAuth 授权页 —— 越南语节点的是「Tiếp tục」；
                #    myaccount 上的「Don't get locked out」要点「Do this later」）。
                #   ★ 以前这里写的是「不要再点任何东西，让它自己走」——
                #     结果授权页上那个「Tiếp tục」永远没人点，白等到超时。
                if ("accounts.google.com" in url
                        or "myaccount.google.com" in url):
                    if snap.get("need_human"):
                        report(event={"step": "疑似需要人工",
                                      "note": "命中：" + "、".join(snap.get("need_human_markers", []))})
                    which2 = (_click_text_anywhere(page, GOOGLE_ESCAPE_TEXTS)
                              or _click_text_anywhere(page, GOOGLE_ADVANCE_TEXTS)
                              or _click_text_anywhere(page, [account_key])
                              or _click_text_anywhere(page, CHOOSER_ADVANCE_TEXTS))
                    if which2:
                        google_tries += 1
                        report(event={"step": "Google 那一侧往下点", "note": which2})
                        page.wait_for_timeout(2500)
                        continue
                    page.wait_for_timeout(int(POLL_INTERVAL_SEC * 1000))
                    continue

                # 先关 Cookie 提示条（会遮住按钮，最多 2 次）
                if consent_tries < 2 and ("クッキー" in body or "Cookie" in body
                                          or "我知道了" in body):
                    consent_tries += 1
                    note = _click_text_anywhere(page, CONSENT_TEXTS)
                    if note:
                        report(event={"step": "关闭 Cookie 提示", "note": note})
                        page.wait_for_timeout(1500)
                        continue

                # 每轮依次尝试：先「Google 登录」（浮层已开时才找得到），
                # 再「登录」入口。两者都是「文字精确匹配 + 真实坐标点」。
                if google_tries < 20:
                    note = _click_text_anywhere(page, GOOGLE_TEXTS)
                    if note:
                        google_tries += 1
                        report(event={"step": "点击 Google 登录", "note": note})
                        page.wait_for_timeout(3000)
                        continue
                if login_tries < 20:
                    note = _click_text_anywhere(page, LOGIN_ENTRY_TEXTS)
                    if note:
                        login_tries += 1
                        report(event={"step": "点击登录入口", "note": note})
                        page.wait_for_timeout(2500)
                        continue
                # ★ dola 点完「Google 登录」之后，Google 还会先来一页
                #   「Choose an account / 选择账号」让你选账号 —— **不选就永远停那儿**
                #   （用户就拿着这页的截图问过我）。那一行的文字是
                #   「姓名\n邮箱」两行、30+ 字符，以前被 24 字符上限挡掉，
                #   所以这一页一直点不动。现在既放宽了长度、也优先点**你自己那行邮箱**。
                if google_tries >= 1 and chooser_tries < 24:
                    note = _click_text_anywhere(page, [account_key])
                    if note:
                        chooser_tries += 1
                        report(event={"step": "选了 Google 账号", "note": note})
                        page.wait_for_timeout(2500)
                        continue
                    # 有的号会先看到「Account deleted / 账号已删除」页，只有一个 Next
                    if chooser_tries < 10:
                        note = _click_text_anywhere(page, CHOOSER_ADVANCE_TEXTS)
                        if note:
                            chooser_tries += 1
                            report(event={"step": "选账号页上的按钮",
                                          "note": note})
                            page.wait_for_timeout(2500)
                            continue

                if not hint_given and login_tries >= 20 and google_tries >= 20:
                    hint_given = True
                    report(event={"step": "没能自动点进登录",
                                  "note": "请在浏览器窗口里手动点「登录」→「Google 登录」，脚本会继续等 sessionid"})

                if snap.get("need_human"):
                    report(event={"step": "疑似需要人工",
                                  "note": "命中：" + "、".join(snap.get("need_human_markers", []))})

                page.wait_for_timeout(int(POLL_INTERVAL_SEC * 1000))

            # ---- 4. 收尾 ----
            # ★ 拿到 sessionid 不等于能用：dola 登录回来常弹「确认你的年龄 /
            #   已满18周岁」，不点「确认」就一直挡在那儿。先点掉再抓 cookie。
            for _ in range(4):
                if not _click_text_anywhere(page, DOLA_CONFIRM_TEXTS):
                    break
                report(event={"step": "点了 dola 的弹窗按钮（确认年龄那种）",
                              "note": "确认"})
                page.wait_for_timeout(1500)
            sid = _sessionid_present(context)
            if not sid:
                snap = _snapshot(page, job_id, "timeout")
                report(step="超时未拿到 sessionid", **snap)
                return False, (f"{int(LOGIN_TIMEOUT_SEC / 60)} 分钟内没等到 {SESSIONID_NAME}；"
                               "页面上是什么请对照截图和 url 判断")

            report(event={"step": "抓到 sessionid",
                          "note": f"值前缀 {str(sid.get('value'))[:6]}…"})

            # ★ 拿到 sessionid 就**立刻**存一版。
            #   早先的写法是先 sleep 4 秒再读 cookie，结果浏览器在那几秒里被关掉，
            #   读 cookie 抛 TargetClosedError —— 明明成功却被记成失败。
            out = CAPTURE_DIR / f"{sanitize(account_key)}.dola-cookies.json"
            all_dola: list = []
            first = _cookies_quietly(context, SESSIONID_URL)
            if first:
                all_dola = first
                out.write_text(json.dumps(all_dola, ensure_ascii=False, indent=2),
                               encoding="utf-8")
                report(step="已拿到 sessionid，先存了一版",
                       dola_cookie_count=len(all_dola), captured_file=str(out),
                       captured_cookie_names=[c.get("name") for c in all_dola])

            # 再等几秒让 session 落盘，然后复读一次补全；浏览器没了就跳过，**不算失败**
            time.sleep(SETTLE_SEC)
            again = _cookies_quietly(context, SESSIONID_URL)
            if len(again) >= len(all_dola):
                all_dola = again
            if all_dola:
                out.write_text(json.dumps(all_dola, ensure_ascii=False, indent=2),
                               encoding="utf-8")

            snap = _snapshot(page, job_id, "done")
            report(step="成功", **snap,
                   captured_cookie_names=[c.get("name") for c in all_dola],
                   captured_file=str(out) if all_dola else "",
                   dola_cookie_count=len(all_dola))
            if all_dola:
                return True, (f"登录成功，dola 域下共 {len(all_dola)} 条 cookie，"
                              f"已存到 {out.name}")
            # sessionid 已经在手上了，就是成功；只是收尾时没读到完整 cookie
            return True, ("登录成功（已拿到 sessionid），但收尾时浏览器被关掉，"
                          "没读到完整 cookie。完成后会自动从 profile 里补捞一次。")
        finally:
            close_real_browser(handle)


# ---------------- 取 CK 用：开浏览器登录 Google → 自动导出 ----------------
# 说明：浏览器（含 Playwright 驱动）会跨请求常驻，所以这三个函数**必须在同一个线程**
# 里调用（main.py 用一个单线程 executor 保证），否则 Playwright 会报 greenlet 错。
GRAB: dict = {"handle": None, "playwright": None, "profile": None}

# ★ 取 CK 用的浏览器**每次都开一个全新的干净窗口**，用完就把 profile 删掉。
#   为什么：profile 一旦常驻，就会一直记着上一个登录的 Google 账号 ——
#   你再点「打开浏览器」，打开的还是上一个号，导出的 CK 当然也是旧号的。
#   「跑某个账号」和这里完全无关：那时候用的是 app/accounts/<邮箱>/profile
#   （那个号自己的目录、自己的 dola CK），两边不会互相影响。
GRAB_PROFILE_PREFIX = "_google_grab_"

GOOGLE_KEY_COOKIES = ("SID", "HSID", "SSID", "SAPISID",
                      "__Secure-1PSID", "__Secure-3PSID", "__Secure-1PSIDTS")
GOOGLE_COOKIE_URLS = ("https://www.google.com",
                      "https://accounts.google.com",
                      "https://myaccount.google.com")


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


# ==================== Playwright 驱动的生命周期（血的教训）====================
# ★★★ 实测结论（patchright 的 sync API 是基于 greenlet 的）：
#   **同一个线程里，把一个驱动 stop 掉、再 start 一个新的 —— 新驱动虽然能创建，
#     但一调用就报 “Event loop is closed! Is Playwright already stopped?”，
#     而且会把整个线程毒化：之后连 `with sync_playwright()` 都进不去，报
#     “It looks like you are using Playwright Sync API inside the asyncio loop.”**
#   2026-09-30 VPS 上真实翻车：Google 已经登进去了（CK 24 条），
#   紧接着「同一个窗口切到 dola」报 Event loop is closed，兜底再开一个驱动时
#   又报 Sync API inside the asyncio loop —— 整个任务直接崩。
#   复现脚本：.tmp/probe_engine.py、.tmp/probe_engine2.py（T2 失败 / T3 全过）。
#
#   所以规矩就两条：
#     ① 一个线程**只创建一个**驱动，全程（登 Google → 切 dola → 兜底登 dola）复用；
#     ② **永远不调用 p.stop()**。浏览器该关就关（关的是窗口，不是驱动）。
_ENGINES: dict = {}          # thread_id -> Playwright
_ENGINE_LOCK = threading.Lock()


def grab_engine():
    """拿这个线程的常驻 Playwright 引擎（没有就建一个，之后一直用它）。"""
    tid = threading.get_ident()
    with _ENGINE_LOCK:
        p = _ENGINES.get(tid)
        if p is None:
            p = sync_playwright().start()
            _ENGINES[tid] = p
        return p


class using_engine:
    """写法上兼容 `with ... as p:`，但**不会**在退出时把驱动停掉。

    存在的意义：历史代码里到处是 `with sync_playwright() as p:`，直接换成
    `p = grab_engine()` 会破坏缩进；换成这个就一行搞定，而且从根上避免“停掉再开”。
    """

    def __enter__(self):
        return grab_engine()

    def __exit__(self, *exc):
        return False


def detect_google_email(cookies: list[dict], tag: str = "detect") -> dict:
    """用这批 cookie 开一个**临时**环境，去 myaccount.google.com 认出这是哪个号。

    ★ 这一下同时就是一次「CK 能不能用」的前置校验 —— 贴完 CK 就不用等跑完才知道。
      测完临时环境直接删掉，不留痕迹。
    """
    profile = PROFILE_ROOT / ("_" + tag + "_probe")
    shutil.rmtree(profile, ignore_errors=True)
    out = {"ok": False, "email": "", "verdict": "unknown", "note": "",
           "injected": 0, "inject_failed": [], "url": "",
           **ck_completeness(cookies)}

    with using_engine() as p:
        handle = launch_real_browser(p, profile, connect=True, fresh_page=True)
        try:
            ctx, page = handle["context"], handle["page"]
            failed = []
            for c in cookies:
                try:
                    _context_add_cookies(ctx, [c])
                    out["injected"] += 1
                except Exception:
                    failed.append(str(c.get("name")))
            out["inject_failed"] = failed

            check = google_session_check(page, tag)
            out["verdict"] = check.get("verdict")
            out["url"] = check.get("url") or ""
            m = EMAIL_RE.search(check.get("body_head") or "")
            if m:
                out["email"] = m.group(0)

            # 没认出来再试一次别的入口（有些账号在 myaccount 上不直接显示邮箱）
            if not out["email"]:
                for alt in ("https://accounts.google.com/",
                            "https://myaccount.google.com/personal-info"):
                    try:
                        page.goto(alt, timeout=45000, wait_until="domcontentloaded")
                        page.wait_for_timeout(2500)
                        m2 = EMAIL_RE.search(page.inner_text("body"))
                        if m2:
                            out["email"] = m2.group(0)
                            break
                    except Exception:
                        continue

            out["ok"] = bool(out["email"]) and out["verdict"] == "signed_in"
            if out["ok"]:
                out["note"] = "已登录：%s" % out["email"]
            elif not out["email"]:
                out["note"] = ("Google 没接受这包 CK（落点 %s）"
                               % (out["url"] or "")[:100])
            else:
                out["note"] = "认到 %s，但登录态判定为 %s" % (out["email"],
                                                          out["verdict"])
        finally:
            close_real_browser(handle)

    shutil.rmtree(profile, ignore_errors=True)
    return out


def harvest_dola_cookies(account_key: str, report=None) -> list:
    """从账号**自己的 profile** 里把 dola cookie 再挖一次。

    用途：收尾时浏览器刚好被关掉，没读到 cookie —— 但 profile 是持久的，
    cookie 已经写在盘上了，重开一次同一个 profile 就能拿到。

    ★ 无痕模式下没有「写到盘上」这回事（cookie 全在内存里，窗口一关就没了），
      所以这条路直接跳过 —— 改成把账号**已存的那份 ck 文件**拿回来用。
      这也正是「跑任务时把 ck 给到那个窗口」的做法。
    """
    if INCOGNITO:
        saved = accounts.load_dola_ck(account_key) or []
        if report:
            report(event={"step": "无痕模式：不补捞 profile，改用已存的 ck 文件",
                          "note": "拿到 %d 条" % len(saved or [])})
        return list(saved or [])
    profile_dir = accounts.profile_dir(account_key)
    if not profile_dir.exists():
        return []
    if report:
        report(event={"step": "从 profile 补捞 dola cookie",
                      "note": str(profile_dir)})
    with using_engine() as p:
        handle = launch_real_browser(p, profile_dir, connect=True, fresh_page=True)
        try:
            return _cookies_quietly(handle["context"], SESSIONID_URL)
        finally:
            close_real_browser(handle)


def _wipe_dir(path, tries: int = 6) -> bool:
    """删目录，失败就等一会儿重试（浏览器刚关掉时文件锁还在）。"""
    path = Path(path)
    for _ in range(tries):
        if not path.exists():
            return True
        try:
            shutil.rmtree(path, ignore_errors=False)
            return True
        except Exception:
            time.sleep(0.8)
    return not path.exists()


def _new_grab_profile() -> Path:
    """给这一次「取 CK」开一个全新的空 profile（所以里面没有任何登录态）。"""
    d = PROFILE_ROOT / ("%s%d" % (GRAB_PROFILE_PREFIX, int(time.time() * 1000)))
    d.mkdir(parents=True, exist_ok=True)
    return d


def _cleanup_grab_profiles(keep=None) -> list:
    """把取 CK 留下的临时 profile 都删掉（用完即删，不让它占地方）。

    也顺手清掉老版本那个**常驻**的 `_google_grab`（就是它让「打开浏览器」
    老是回到上一个账号的，留着没用而且只会添乱）。
    """
    removed = []
    try:
        keep_values = []
        if keep:
            keep_values = [keep] if isinstance(keep, (str, Path)) else list(keep)
        keep_paths = {os.path.normcase(os.path.abspath(str(p))).rstrip("\\/")
                      for p in keep_values if p}
        targets = list(PROFILE_ROOT.glob(GRAB_PROFILE_PREFIX + "*"))
        legacy = PROFILE_ROOT / GRAB_PROFILE_PREFIX.rstrip("_")   # _google_grab
        if legacy.is_dir():
            targets.append(legacy)
        for d in targets:
            path = os.path.normcase(os.path.abspath(str(d))).rstrip("\\/")
            if path in keep_paths:
                continue
            if d.is_dir() and _wipe_dir(d, tries=3):
                removed.append(d.name)
    except Exception:
        pass
    return removed


def google_grab_open() -> dict:
    """开一个**全新的干净窗口**让人工登录 Google。用完（导出或关闭）就把 profile 删掉。

    ★ 已开着就直接切过去 —— 那是你自己刚开的那个干净窗口，不是残留。
    ★ 不能用 launch_persistent_context：Playwright 会塞 --no-sandbox 等参数，
      Google 会判「此浏览器不安全」并拒绝登录（实测连人工登录都过不去）。
    """
    if GRAB.get("handle") is not None:
        try:
            GRAB["handle"]["page"].bring_to_front()
            return {"ok": True, "reused": True, "profile": GRAB.get("profile"),
                    "note": "浏览器已经开着了（就是刚开的这个干净窗口），直接登录即可"}
        except Exception:
            # ★ 上次那个窗口已经被人关掉了 —— 必须把旧 handle / playwright 实例
            #   一起收干净，否则它们会一直挂着（窗口越堆越多就是这么来的）。
            pass
        google_grab_close()

    # 先把以前漏下的旧窗口收掉，再开一个新的
    sweep_browsers(prefix=str(PROFILE_ROOT / GRAB_PROFILE_PREFIX))
    _cleanup_grab_profiles()

    profile_dir = _new_grab_profile()
    p = grab_engine()          # ★ 常驻引擎，不用 with（一停整个线程就废了）
    try:
        # ★ connect=False：登录期间**不挂 CDP 客户端**，
        #   浏览器直接带 URL 启动，全程像你自己手点开的一样。
        #   等点「导出 CK」那一刻我们再连上去读 cookie。
        handle = launch_real_browser(p, profile_dir, connect=False,
                                     open_url="https://accounts.google.com/")
    except Exception as exc:
        # ★ 不要 p.stop()（见文件顶部说明）；窗口该收的由 launch_real_browser 自己收
        _wipe_dir(profile_dir)
        return {"ok": False, "note": "%s: %s" % (type(exc).__name__, exc)}

    GRAB.update({"handle": handle, "playwright": p, "profile": str(profile_dir)})
    # ★ Edge 在一个全新 profile 上会自己多开标签页（实测：edge://sync-confirmation-dialog/
    #   那个同步确认页）。用 DevTools 的 HTTP 端点把多余的关掉，只留 Google 登录页。
    extra = tidy_extra_tabs(handle["cdp"])
    return {"ok": True, "profile": str(profile_dir),
            "browser_version": handle["browser_version"],
            "closed_extra_tabs": extra,
            "note": ("已打开一个**全新的干净窗口**（里面没有任何 Google 登录态）。"
                     "请在里面登录你要加的那个 Google 账号，登完点「导出 CK」")}


def _grab_playwright():
    """拿取 CK 用的 Playwright 引擎 —— 就是**本线程那个常驻引擎**。

    ★ 以前这里是 GRAB["playwright"] / 现开一个 start()，结果就是「同一个线程里
      停掉一个再开一个」，必定报 Event loop is closed / Sync API inside the
      asyncio loop（见文件顶部那段说明 + .tmp/probe_engine2.py 的 T2/T3）。
    """
    return grab_engine()


def google_grab_export() -> dict:
    """从常驻浏览器里把 Google 相关 cookie 导出成 JSON。

    ★ 到这一步才通过 CDP 接管（登录全程都没介入）。
    """
    handle = GRAB.get("handle")
    if not handle:
        return {"ok": False, "note": "浏览器还没打开，先点「打开浏览器登录 Google」"}
    if handle.get("browser") is None:
        try:
            attach_real_browser(_grab_playwright(), handle, fresh_page=False)
        except Exception as exc:
            return {"ok": False,
                    "note": "接管浏览器失败：%s: %s" % (type(exc).__name__, exc)}
    ctx = handle["context"]

    def _collect() -> tuple:
        seen: dict = {}
        errs: list = []
        for url in GOOGLE_COOKIE_URLS:
            try:
                for c in _context_cookies(ctx, url):
                    domain = c.get("domain") or ""
                    if "google" not in domain:
                        continue
                    seen[(c["name"], domain, c.get("path", "/"))] = c
            except Exception as exc:
                # ★ 不要把异常吞掉：以前这里 `except: continue`，
                #   上下文已经死掉时静默返回 0 条，看着像「没登录」，
                #   其实是我们自己读不到 —— 白丢一个号。
                errs.append("%s: %s" % (type(exc).__name__, exc))
        return list(seen.values()), errs

    cookies, read_errors = _collect()
    if not cookies:
        # 一次没读到 -> 等一会儿再读一次（刚登录完 cookie 可能还没落进上下文）
        time.sleep(2.0)
        cookies, read_errors2 = _collect()
        read_errors += read_errors2
        if not cookies and read_errors:
            # 还是读不到，而且有异常 —— 多半是 handle 里的对象已经失效，
            # 那就丢掉旧对象、重新连一次浏览器再读。
            handle.update({"browser": None, "context": None, "page": None})
            try:
                attach_real_browser(_grab_playwright(), handle, fresh_page=False)
                ctx = handle["context"]
                cookies, read_errors3 = _collect()
                read_errors += read_errors3
            except Exception as exc:
                read_errors.append("重连失败 %s: %s" % (type(exc).__name__, exc))

    present = {c["name"] for c in cookies}
    key_names = [n for n in GOOGLE_KEY_COOKIES if n in present]

    email = ""
    try:
        page = handle["page"]
        page.goto("https://myaccount.google.com/", timeout=45000,
                  wait_until="domcontentloaded")
        page.wait_for_timeout(2500)
        body = page.inner_text("body")
        m = re.search(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", body)
        if m:
            email = m.group(0)
    except Exception:
        pass

    ok = bool(key_names)
    result = {
        "ok": ok,
        "cookie_count": len(cookies),
        "key_cookies": key_names,
        "email": email,
        "read_errors": read_errors,
        "cookies_json": json.dumps(cookies, ensure_ascii=False),
        "note": ("已导出 %d 条，关键项：%s" % (len(cookies), "、".join(key_names)))
                if ok else
                ("导出到 %d 条，但**没看到登录 cookie**（SID/HSID/SSID/__Secure-1PSID）"
                 "—— 先在浏览器里确认 Google 登录成功了" % len(cookies)),
    }
    if read_errors and not ok:
        result["note"] += "｜读 cookie 时报错：" + "；".join(read_errors[:2])
    if not ok:
        # ★★ 没导到时**绝对不要关窗口**。以前不管成不成功都关+删临时目录，
        #    结果人工刚点完验证、session 就在这个窗口里，被我们一关就没了。
        result["closed"] = False
        result["note"] += ("（窗口**给你留着**：你可以看一眼它到底停在哪一页，"
                           "点完再回来点「续跑」）")
        return result
    # 导出成功才收掉（登录态已经变成 CK 了，窗口和目录都不需要留着）
    try:
        google_grab_close()
        result["closed"] = True
        result["note"] += "（窗口已自动关闭，临时目录已删除）"
    except Exception:
        result["closed"] = False
    return result


def google_grab_close() -> dict:
    """关掉取 CK 的窗口，并把这个临时 profile 删掉（下次再开又是全新的）。"""
    handle = GRAB.get("handle")
    prof = GRAB.get("profile") or (handle or {}).get("profile_dir")
    close_real_browser(handle)
    # ★ 不 p.stop()：引擎是每线程常驻的（见文件顶部说明）。
    GRAB.update({"handle": None, "playwright": None, "profile": None})
    removed = []
    if prof:
        removed = [Path(prof).name] if _wipe_dir(prof, tries=3) else []
    return {"ok": True, "removed": removed,
            "note": ("已关闭取 CK 的窗口，临时 profile 也删掉了"
                     "（下次点「打开浏览器登录 Google」又是一个全新的干净窗口）")}


def verify_profile(account_key: str, report):
    """开一个窗口、把这个账号的 dola ck 注进去，看能不能直接进 dola。

    ★ 无痕模式下的正确问法不是「profile 还在不在」（cookie 根本不落盘），
      而是「**这个号的 ck 文件还能不能用**」—— 这也是真跑视频任务时走的同一条路。
    """
    saved = accounts.load_dola_ck(account_key) or []
    if INCOGNITO and not saved:
        return False, ("这个账号还没有存下来的 dola ck（app/accounts/<账号>/<名字>.dola.ck.json）——"
                       "先跑一次登录把 ck 存下来")

    profile_dir = accounts.profile_dir(account_key)
    what = ("注入已存的 dola ck（无痕窗口）" if INCOGNITO else "复用 profile 打开")
    report(step=what, profile_dir=str(profile_dir),
           injected_ck=len(saved) if INCOGNITO else 0)
    with using_engine() as p:
        handle = launch_real_browser(p, profile_dir, report)
        context, page = handle["context"], handle["page"]
        try:
            if INCOGNITO:
                added = 0
                for c in saved:
                    try:
                        _context_add_cookies(context, [c])
                        added += 1
                    except Exception:
                        pass
                report(event={"step": "注入 dola ck", "note": "成功 %d 条" % added})
            before = _sessionid_present(context)
            report(profile_sessionid_before=bool(before))
            try:
                page.goto(DOLA_HOME, timeout=60000, wait_until="domcontentloaded")
                page.wait_for_timeout(5000)
            except Exception as exc:
                report(event={"step": "打开 dola", "note": f"导航异常：{exc}"})
            after = _sessionid_present(context)
            snap = _snapshot(page, "verify", "v")
            on_login_page = ("login" in (snap.get("url") or "").lower()
                             or "登录" in (snap.get("title") or ""))
            ok = bool(after) and not on_login_page
            report(step="验证完成", profile_sessionid_after=bool(after),
                   on_login_page=on_login_page, **snap)
            if ok:
                return True, ("dola ck 可用：注入后直接是登录态"
                              if INCOGNITO else "profile 可复用：仍处于登录态")
            return False, "注入后像是未登录 —— 需要看截图确认"
        finally:
            close_real_browser(handle)


# ---------------- 「打开这个账号的 dola / Google 窗口」给人手动看 -------------
# 需求：我想手动点开看一眼这个号现在到底是不是登录状态。
# 做法：开一个干净窗口（无痕）、把这个账号存的 ck 注进去、打开目标站点，
#       **窗口留着不关**，你自己看；看完点「关闭查看窗口」。
#
# ★ 单独用一个常驻 Playwright 实例（main.py 的 VIEW_POOL 单线程）：
#   取 CK 那个槽位（GRAB）可能正开着别的窗口，而且它的临时 profile 用完要删，
#   两者混在一起容易把用户刚登录好的 Google 状态弄没。
VIEW: dict = {"handle": None, "playwright": None, "profile": None,
              "account": None, "target": None}

VIEW_TARGETS = {
    "dola": {"url": DOLA_HOME, "ck": "dola", "label": "dola"},
    "google": {"url": "https://myaccount.google.com/", "ck": "google",
               "label": "Google"},
}


def _view_page_alive(handle: dict) -> bool:
    if not handle:
        return False
    try:
        page = handle.get("page")
        return bool(page) and not page.is_closed()
    except Exception:
        return False


def _inject_cookie_rows(context, cookies: list, url: str) -> dict:
    """注入 cookie 并验证目标 URL 的 cookie jar 确实能读到它们。"""
    cks = cookies or []
    out = {"ok": 0, "added": 0, "total": len(cks),
           "failed": 0, "first_error": "",
           "sessionid_in_ck": any(c.get("name") == SESSIONID_NAME for c in cks),
           "sessionid_visible": False}
    for c in cks:
        try:
            _context_add_cookies(context, [c])
            out["added"] += 1
        except Exception as exc:
            if not out["first_error"]:
                out["first_error"] = "%s: %s" % (type(exc).__name__,
                                                str(exc)[:120])
    # add_cookies 不报错不等于页面实际能用这些 cookie。
    try:
        actual = _context_cookies(context, [url])
        out["sessionid_visible"] = any(
            c.get("name") == SESSIONID_NAME for c in (actual or []))
        remaining = {}
        for c in actual or []:
            key = (c.get("name"), c.get("value"))
            remaining[key] = remaining.get(key, 0) + 1
        for c in cks:
            key = (c.get("name"), c.get("value"))
            if remaining.get(key, 0):
                out["ok"] += 1
                remaining[key] -= 1
        if out["ok"] < out["total"] and not out["first_error"]:
            out["first_error"] = (
                "调用 add_cookies 后，目标页面 cookie jar 只读到 %d/%d 条"
                % (out["ok"], out["total"]))
    except Exception as exc:
        out["first_error"] = "无法验证目标页面 cookie jar：%s: %s" % (
            type(exc).__name__, str(exc)[:120])
    out["failed"] = max(0, out["total"] - out["ok"])
    return out


def _inject_dola_ck(context, account_key: str) -> dict:
    """把这个号的 dola CK 注入当前 context，并验证当前 dola 页确实能看到。

    返回 {"ok": 已验证条数, "added": add_cookies 未抛错条数, "total": 总条数,
          "failed": 未验证条数, "first_error": 第一条错误}。

    ★★ 为什么要有它（2026-10-04，用户指着面板骂）：项目默认 **无痕**（见
      config.INCOGNITO），无痕窗口里 cookie **不落盘、也不加载** —— 账号文件夹的
      profile 里根本没有 dola 的 sessionid。所以在无痕下，**ck 文件是唯一的
      登录来源**，必须现场注入：跑任务、出片、「打开当前 dola 账号」都这么干。
    ★ 为什么要把失败也报出来（同日第二次被骂）：原来这里是 `except: pass`，
      注不进去也静静地什么不说 → 现象就是"测活说没登录，而 ck 明明在"，
      谁都看不出到底是没注、还是注了但 dola 不认。现在两者能分得清清楚楚。
    """
    cks = accounts.load_dola_ck(account_key) or []
    return _inject_cookie_rows(context, cks, DOLA_HOME)


def _inject_summary(info: dict) -> str:
    """把注入结果写成一句人话（直接进面板的理由里）。"""
    info = info or {}
    n, tot, bad = info.get("ok", 0), info.get("total", 0), info.get("failed", 0)
    s = "注入并验证 %d/%d 条 CK" % (n, tot)
    if bad:
        s += "（%d 条失败：%s）" % (bad, info.get("first_error") or "原因未知")
    return s


def _ck_injected_handle(account_key: str, report=None) -> tuple:
    """按“打开当前 dola 账号”的相同方式，开临时窗口并注入 CK。

    不复用账号 profile 的现有浏览器/context：手动查看使用的是全新临时 profile，
    而旧测活走 open_account_window（可能复用另一个 context），两者并非同一条路，
    这正是“手动打开正常、测活却没 CK”的来源。测活也使用独立临时窗口，完成后关闭。
    返回 (handle, "new", why)，并把注入回读验证结果放在 handle["inject_info"]。
    """
    ck = accounts.load_dola_ck(account_key) or []
    if not ck:
        return None, "", "这个号没有保存的 dola CK"
    profile_dir = _new_grab_profile()
    try:
        handle = launch_real_browser(grab_engine(), profile_dir,
                                     report=report, connect=True, fresh_page=True)
    except Exception as exc:
        _wipe_dir(profile_dir)
        return None, "", "%s: %s" % (type(exc).__name__, str(exc)[:160])
    handle["profile_dir"] = str(profile_dir)
    info = _inject_cookie_rows(handle["context"], ck, DOLA_HOME)
    handle["inject_info"] = info
    if report:
        report(event={"step": "测活：按“打开当前 dola 账号”方式注入 CK",
                      "note": _inject_summary(info)})
    return handle, "new", ""


def account_liveness(account_key: str, report=None, screenshot_tag: str = "alive") -> dict:
    """【测活】拿这个号已存的 dola ck，开一个干净窗口去 dola，看**还能不能进**。

    ★ 这是一个**新函数**，没动原来任何一个（`verify_profile` 原样保留）——
      用户明确要求「改了别影响之前的功能」。区别只是：
      测活会把结论写成「活 / 失效 / 没得出结论」+ 原因，方便库存盘点。

    返回 {ok, alive, note, url, title, screenshot, sessionid, sessionid_expires,
          ck_age_hours, injected}
    """
    def _r(**kw):
        if report:
            try:
                report(**kw)
            except Exception:
                pass

    ck = accounts.load_dola_ck(account_key) or []
    age = accounts.dola_ck_age_hours(account_key)
    out = {"ok": False, "alive": None, "note": "", "url": "", "title": "",
           "screenshot": "", "sessionid": False, "injected": 0,
           "sessionid_expires": accounts.dola_sessionid_expiry(ck),
           "ck_age_hours": age}
    if not ck:
        out["note"] = "这个号没有 dola CK，没法测活（先跑一次登录）"
        return out

    # ★ 2026-10-04：测活必须与“打开当前 dola 账号”一致：全新临时 profile、注入该号
    #   保存的 CK、打开 DOLA_HOME 后查 sessionid/页面登录态。不能走 open_account_window，
    #   因为它会复用账号 profile 的现有实例/context；手动查看则用全新临时 profile，
    #   两条路不同正是“手动打开正常、测活却没 CK”的根因。
    handle, src, why = _ck_injected_handle(account_key, report=_r)
    out["inject"] = dict((handle or {}).get("inject_info") or {})
    if handle is None:
        out["note"] = "测活开窗失败：%s" % (why or "未知原因")
        return out
    out["injected"] = int(out.get("inject", {}).get("ok") or 0)
    out["inject_failed"] = int(out.get("inject", {}).get("failed") or 0)
    out["reused_window"] = src == "view"
    out["window_source"] = src
    # ★ 注入结果要**先说出来**（面板上看得见）—— 这样下次就不会再出现
    #   “到底是没注进去、还是注了 dola 不认” 这种分不清的情况。
    out["inject_note"] = _inject_summary(out["inject"])
    _r(event={"step": {"view": "测活：用你正开着的那个 dola 窗口",
                       "new": "测活：开这个号的窗口"}[src],
                            "note": "%s；测完关闭临时窗口" % out["inject_note"]})
    with using_engine():
        try:
            ctx, page = handle["context"], handle["page"]
            _r(event={"step": "测活：用这个号自己的窗口打开 dola",
                      "note": "profile = 账号自己的持久数据（%d 条 CK 在档案里）"
                              % len(ck)})
            def _read_full() -> str:
                try:
                    return " ".join((page.inner_text("body") or "").split())
                except Exception:
                    return ""

            try:
                page.goto(DOLA_HOME, timeout=60000, wait_until="domcontentloaded")
            except Exception as exc:
                _r(event={"step": "测活：打开 dola 异常", "note": str(exc)[:200]})
            page.wait_for_timeout(7000)
            full = _read_full()
            # ★ SPA 偶尔没渲染出来（实测正文只有「该页面暂时不可用 刷新页面」）——
            #   这时候**没有任何信号**，绝不能靠「没看到未登录标志」就判活。
            for _ in range(2):
                if not any(m in full for m in DOLA_UNAVAILABLE_MARKERS):
                    break
                _r(event={"step": "测活：页面没渲染出来，刷新重试",
                          "note": full[:80]})
                try:
                    page.reload(timeout=60000, wait_until="domcontentloaded")
                except Exception:
                    pass
                page.wait_for_timeout(7000)
                full = _read_full()

            # ★ 测活与手动打开同一原理：CK 已在导航前注入，Dola 页面等待渲染后
            #   直接检查当前登录态。不要主动删除 flow_web_has_login 或额外 reload：
            #   手动查看不会这样做，清标志反而可能让 Dola 页面丢掉刚建立的登录态。
            sid = _sessionid_present(ctx)
            out["sessionid"] = bool(sid)
            sess = page_login_state(page)
            full = _read_full()
            snap = _snapshot(page, screenshot_tag, "alive")
            out["url"] = snap.get("url") or ""
            out["title"] = snap.get("title") or ""
            out["screenshot"] = snap.get("screenshot") or ""
            out["body_excerpt"] = full[:300]
            out_dead = [m for m in DOLA_LOGGED_OUT_MARKERS if m in full]
            out_ui = [m for m in DOLA_UI_MARKERS if m in full]
            out_unavailable = [m for m in DOLA_UNAVAILABLE_MARKERS if m in full]
            out["logged_out_markers"] = out_dead
            out["ui_markers"] = out_ui
            # ★ 主判据：**看凭据**（localStorage.flow_web_has_login / 页面上有没有
            #   「登录」按钮）。旧的"正文里有没有未登录标志"只当辅证 ——
            #   实测未登录的聊天页也可能没有那些标志，而页面上的「登录」按钮骗不了人。
            out["login_state"] = {k: sess.get(k) for k in
                                  ("lsLogin", "loginBtn", "lsKeys")}
            # ★ 结论里把「注入情况」写进去（面板上一眼能看到），并且把两种完全
            #   不同的失败分开说（2026-10-04 被骂两次的教训）：
            #     · 注不进去  → CK 没生效，是**我这边的问题**（cookie 形状/上下文）
            #     · 注进去了但 dola 不认 → CK 真的失效了，**去重新登录**
            inj = out.get("inject_note") or ""
            tail = ("；本次 %s" % inj) if inj else ""
            # 用户确认测活口径：就像手动打开窗口一样，等 Dola 页面加载后检查页面登录态。
            # sessionid 留作诊断字段，不能在页面明确显示已登录时反过来否决结果。
            if sess.get("ok"):
                out["alive"] = True
                out["ok"] = True
                out["note"] = ("活着（页面登录态已确认；sessionid %s；%s）%s"
                               % ("存在" if sid else "页面已登录但 cookie 快照未读到",
                                  sess.get("why"), tail))
            elif out_unavailable and not out_ui:
                out["alive"] = None
                out["note"] = ("没得出结论：dola 页面没渲染出来（%s）—— 过一会儿再测%s"
                               % (out_unavailable[0], tail))
            elif not out.get("inject", {}).get("sessionid_in_ck"):
                out["alive"] = None
                out["note"] = ("未确认：保存的 dola CK 不含 sessionid，当前没有可验证的"
                               "登录凭据；这不代表账号失效%s" % tail)
            elif not out.get("inject", {}).get("sessionid_visible"):
                out["alive"] = None
                out["note"] = ("未确认：CK 中有 sessionid，但它没有出现在目标 dola 页的"
                               "cookie jar（%s）；不能据此判账号失效%s"
                               % (out.get("inject", {}).get("first_error") or "注入未验证成功",
                                  tail))
            elif out.get("injected", 0) <= 0:
                out["alive"] = None
                out["note"] = ("未确认：当前没有任何 CK 注入验证成功（%s）；"
                               "不能据此判账号失效%s"
                               % (out.get("inject", {}).get("first_error") or "0 条成功",
                                  tail))
            else:
                out["alive"] = False
                out["note"] = ("失效：%s%s —— CK 已经注进去了但 dola 不认，"
                               "这个 CK 是真失效了（去重新登录这个号）"
                               % (sess.get("why"), tail))
            return out
        finally:
            # ★ 2026-10-04 简化（用户：「留复用是什么意思多此一举」——他说得对）：
            #   测活是低频动作，留着窗口只会多出"复用的到底是哪个窗口"这一堆
            #   不确定性（还得多写一套 LRU/上限/保护逻辑）。现在规则简单到没法错：
            #     · 你正开着的那个 dola 窗口（「打开当前 dola 账号」）→ **不动它**
            #       （测活就是测你面前那个窗口）；
            #     · 测活自己新开的窗口 → **测完就关**（profile 不删，CK 在 ck 文件里）。
            try:
                close_real_browser(handle)
            except Exception:
                pass
            profile_dir = handle.get("profile_dir")
            if profile_dir:
                try:
                    _wipe_dir(profile_dir)
                except Exception:
                    pass
            _r(event={"step": "测活完毕，关掉临时注入窗口",
                      "note": "使用独立临时 profile；不动账号自己的窗口和 profile"})
            out["kept_window"] = False


# 谁在出片（用于"别把正在出片的号窗口关了"）—— main.py 启动时把取函数挂进来，
# 免得 login_flow 反过来 import main（循环依赖）。
BUSY_SOURCE: dict = {"fn": None}


def set_busy_source(fn) -> None:
    BUSY_SOURCE["fn"] = fn


def _busy_protect() -> set:
    fn = BUSY_SOURCE.get("fn")
    if not fn:
        return set()
    try:
        return {str(x) for x in (fn() or [])}
    except Exception:
        return set()


# 账号窗口的"最后一次用"时间（profile 目录 → ts），给下面的 LRU 收尾用
_ACCOUNT_WIN_USE: dict = {}


def close_idle_account_windows(keep: int = 2, protect=()) -> list:
    """关掉"账号自己的窗口"，只留最近用过的 keep 个（**不删 profile / 不动 CK**）。

    ★ 为什么要这个：出片为了快，任务结束**把窗口留着**（下次直接复用）。
      但号一多、跑一天，就会攒一屋子浏览器窗口 —— 几百 MB x N、还占着 profile 锁
      （连重新登录、删号都会被它挡住）。所以：留最近 keep 个，其余关掉。
    protect：不要动的（比如正在出片的号）。返回关掉了哪些。
    """
    closed = []
    try:
        keep = max(0, int(keep))
    except Exception:
        keep = 0
    prot = {str(p) for p in (protect or [])}
    try:
        rows = list_our_browsers()
    except Exception:
        return closed
    # 按 profile 分组（pid 里的路径是乱码，只比 app\ 后面那截）
    groups: dict = {}
    for r in rows:
        if not r.get("alive"):
            continue
        tail = _profile_tail(r.get("user_data_dir"))
        if not tail.startswith("accounts"):
            continue                    # 只管"账号窗口"（临时抓取窗归 temp 那套管）
        groups.setdefault(tail, []).append(r)
    for tail in sorted(groups, key=lambda t: _ACCOUNT_WIN_USE.get(t) or 0):
        if len(groups) <= keep:
            break
        owner = next((p for p in prot if _profile_tail(p) == tail), None)
        if owner:
            continue                    # 正在出片的号，别动
        for r in groups[tail]:
            if kill_pid_tree(r.get("pid")):
                closed.append({"pid": r.get("pid"), "profile": tail})
        groups.pop(tail, None)
        _ACCOUNT_WIN_USE.pop(tail, None)
    return closed


# ---------------- 视频任务：临时窗口（用某个号的 CK）+ 页面侦察 ----------------
# ★ 这批小工具是给「视频任务出片」用的（驱动真浏览器在 dola 网页上提交）。
#   注意：养号那套代码已经按用户要求删掉了，这里是**为视频功能新写的**，
#   名字也换过，别再跟老代码混。真实选择器要等读了真页面才写死 —— 不能猜。
_BODY_TEXT_JS = r"""
(() => {
  const b = document.body ? (document.body.innerText || '') : '';
  return b.replace(/\s+/g, ' ');
})()
"""

# Cookie 同意横幅上的按钮文字（不点掉它，底下的界面点不到）
VIDEO_CONSENT_TEXTS = ("我知道了", "同意", "接受", "我同意", "同意并继续", "知道了",
                       "好", "Accept", "I agree", "Got it", "OK")

# dola 视频页面的入口（聊天页「快速」那一排里就有「视频生成」）
VIDEO_ENTRY_TEXTS = ("视频生成", "生成视频", "AI 视频", "视频", "Video")


def body_text(page) -> str:
    """整页正文（压掉空白）—— 判断登录态/找入口都用它。"""
    try:
        return page.evaluate(_BODY_TEXT_JS) or ""
    except Exception:
        return ""


def dola_logged_out(page) -> list:
    """页面上有没有「未登录」标志（有就返回命中的字）。"""
    txt = body_text(page)
    return [m for m in DOLA_LOGGED_OUT_MARKERS if m in txt]


def dismiss_consent(page, report=None) -> str:
    """点掉 Cookie 同意横幅（只点这一种被动弹出来的东西）。"""
    try:
        hit = _click_text_anywhere(page, list(VIDEO_CONSENT_TEXTS)) or ""
    except Exception:
        hit = ""
    if hit and report:
        try:
            report(step="点掉了 Cookie 同意框", note="点的是「%s」" % hit)
        except Exception:
            pass
    return hit


def open_temp_window_with_ck(account_key: str, url: str = "", report=None,
                             init_script: str = ""):
    """开一个临时窗口 + 注入这个号的 CK → 打开 url（默认 dola 首页）。

    返回 (handle, profile_dir)；失败时 handle=None、第二个值是原因。
    ★ 临时 profile：用完就删（不碰账号自己那份浏览器数据）。
    ★ init_script：要在**页面任何脚本之前**跑的 JS 文件（dola-kit 插件靠这个吃饭，
      goto 之后再装就晚了 —— 它得抢在页面脚本前面包住 fetch/XHR）。
    """
    ck = accounts.load_dola_ck(account_key) or []
    if not ck:
        return None, "这个号没有 dola CK，先跑一次登录"
    profile_dir = _new_grab_profile()
    try:
        handle = launch_real_browser(grab_engine(), profile_dir, connect=True,
                                     fresh_page=True)
    except Exception as exc:
        return None, "%s: %s" % (type(exc).__name__, exc)
    try:
        if init_script:
            # ★ 必须在这里（goto 之前）：context 级 init script 只对“之后加载的文档”生效
            handle["context"].add_init_script(path=init_script)
        for c in ck:
            try:
                _context_add_cookies(handle["context"], [c])
            except Exception:
                pass
        handle["page"].goto(url or DOLA_HOME, timeout=60000,
                            wait_until="domcontentloaded")
    except Exception:
        pass
    if report:
        try:
            report(step="开临时窗口",
                   note="注入 %d 条 CK%s" % (len(ck),
                                          "（已挂插件）" if init_script else ""))
        except Exception:
            pass
    return handle, profile_dir


def close_temp_window(handle, profile_dir=None) -> None:
    """关掉临时窗口 + 删临时 profile（失败也不抛）。"""
    try:
        if handle:
            close_real_browser(handle)
    except Exception:
        pass
    if profile_dir:
        try:
            _wipe_dir(str(profile_dir), tries=3)
        except Exception:
            pass


_VIDEO_DOM_JS = r"""
(() => {
  const vis = (el) => {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    const st = getComputedStyle(el);
    return r.width > 1 && r.height > 1 && st.visibility !== 'hidden'
           && st.display !== 'none';
  };
  const d = (el) => {
    const r = el.getBoundingClientRect();
    return {
      tag: el.tagName.toLowerCase(),
      tid: el.getAttribute('data-testid') || '',
      ph: el.getAttribute('placeholder') || '',
      aria: el.getAttribute('aria-label') || '',
      cls: String(el.className || '').slice(0, 70),
      accept: el.getAttribute('accept') || '',
      txt: (el.innerText || el.value || '').trim().slice(0, 40),
      vis: vis(el),
      rect: [Math.round(r.x), Math.round(r.y), Math.round(r.width), Math.round(r.height)]
    };
  };
  const q = (s) => { try { return [...document.querySelectorAll(s)]; }
                     catch (e) { return []; } };
  const files = q('input[type="file"]').map(d);
  const tas = q('textarea').map(d);
  const ces = q('[contenteditable="true"],[role="textbox"]').map(d);
  const btns = q('button,[role="button"],a').filter(vis).map(d).slice(0, 60);
  const kw = ['比例', '尺寸', '时长', '秒', '1:1', '16:9', '9:16', '21:9',
              '生成', '上传', '图片', '视频', 'aspect', 'ratio', 'duration',
              'seconds', 'upload', 'generate'];
  const hits = [...document.querySelectorAll('div,span,label,li,p')].filter(el => {
    if (!vis(el) || el.children.length > 3) return false;
    const t = ((el.innerText || '') + ' ' + (el.className || '') + ' '
               + (el.getAttribute('data-testid') || '')).toLowerCase();
    return kw.some(k => t.includes(k.toLowerCase()));
  }).slice(0, 60).map(d);
  return {url: location.href, title: document.title,
          files, textareas: tas, contenteditable: ces, buttons: btns,
          keyword_hits: hits,
          n_file: files.length, n_textarea: tas.length, n_ce: ces.length,
          body_tail: (document.body.innerText || '').slice(-1200)};
})()
"""


def video_dom_dump(page) -> dict:
    """把视频页面的候选元素dump出来（上传框 / 提示词框 / 按钮 / 比例时长）。"""
    try:
        return page.evaluate(_VIDEO_DOM_JS) or {}
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}


_READY_JS = r"""
() => {
  const vis = (el) => {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    const st = getComputedStyle(el);
    return r.width > 1 && r.height > 1 && st.display !== 'none'
           && st.visibility !== 'hidden';
  };
  const txt = (document.body ? document.body.innerText : '') || '';
  const q = (s) => { try { return [...document.querySelectorAll(s)].filter(vis); }
                     catch (e) { return []; } };
  return {input: q('textarea,[contenteditable="true"]').length,
          entry: ['视频生成', '生成视频', 'AI 视频'].filter(m => txt.includes(m)),
          quick: txt.includes('快速')};
}
"""


def wait_dola_ready(page, timeout: float = 30.0, report=None) -> dict:
    """等 dola 页面把话说清楚：到底是【已登录（聊天输入框出来了）】还是【未登录】。

    ★ 为什么要等（2026-10-02 实测踩到）：刚 goto 完那一刻 SPA 还没水合 ——
      正文里既没有「登录即代表你同意」也没有输入框，就凭那一眼看会得出
      「登录态正常」的**假结论**，然后后面的步骤全在错误的前提下跑。
    """
    waited, last = 0.0, {}
    while waited < timeout:
        try:
            st = page.evaluate(_READY_JS) or {}
        except Exception as exc:
            st = {"err": str(exc)[:80]}
        dead = [m for m in DOLA_LOGGED_OUT_MARKERS if m in body_text(page)]
        last = {"dead": dead, **st}
        if st.get("input"):
            return {"ok": True, "logged_in": True, "waited": waited, **last}
        # 有未登录标志，但再多等几秒确认输入框真的不会出来（防未水合误判）
        if dead and waited >= 8.0:
            return {"ok": True, "logged_in": False, "waited": waited, **last}
        page.wait_for_timeout(1000)
        waited += 1.0
    return {"ok": False, "logged_in": None, "waited": waited, **last}


def open_dola_video_page(page, report=None) -> dict:
    """打开 dola 的视频生成页面。

    做法：先在聊天页里找「视频生成」这个入口点进去（**从真页面读到的入口名**，
    不是我猜的 URL）。返回 {ok, url, clicked, note}。
    """
    out = {"ok": False, "url": "", "clicked": "", "note": "", "ready": {}}
    try:
        if "dola.com" not in (page.url or ""):
            page.goto(DOLA_HOME, timeout=60000, wait_until="domcontentloaded")
    except Exception as exc:
        out["note"] = "打开 dola 失败：%s" % str(exc)[:120]
        return out
    dismiss_consent(page, report)
    # ★ 先等页面把「登录了没」说清楚（实测：刚打开那一刻会误判）
    ready = wait_dola_ready(page, report=report)
    out["ready"] = ready
    if not ready.get("logged_in"):
        out["note"] = ("页面是未登录状态（命中「%s」）—— 先重新登录这个号"
                       % ((ready.get("dead") or ["?"])[0]))
        return out
    clicked = ""
    for txt in VIDEO_ENTRY_TEXTS:
        try:
            clicked = _click_text_anywhere(page, [txt]) or ""
        except Exception:
            clicked = ""
        if clicked:
            break
    if not clicked and (ready.get("quick") or "快速" in body_text(page)):
        # ★ 「视频生成」常常是「快速」那个展开菜单里的项 —— 先展开再点
        if report:
            try:
                report(step="先展开「快速」菜单", note="视频入口没直接露出来")
            except Exception:
                pass
        try:
            _click_text_anywhere(page, ["快速"])
        except Exception:
            pass
        page.wait_for_timeout(2000)
        for txt in VIDEO_ENTRY_TEXTS:
            try:
                clicked = _click_text_anywhere(page, [txt]) or ""
            except Exception:
                clicked = ""
            if clicked:
                break
    out["clicked"] = clicked
    if clicked:
        page.wait_for_timeout(6000)
    try:
        out["url"] = page.url
    except Exception:
        pass
    out["ok"] = True
    out["note"] = ("点进了「%s」" % clicked) if clicked else \
        "没找到视频入口（页面上没有这些字：%s）" % "、".join(VIDEO_ENTRY_TEXTS)
    if report:
        try:
            report(step="打开视频页面", note=out["note"])
        except Exception:
            pass
    return out


# ---------------- 视频任务：在 dola 网页上提交（**选择器全部来自真页面实测**）----
# 实测记录（2026-10-02，用真账号在视频模式里量的）：
#   进视频模式：button[data-testid="skill_bar_button_17"]（点进去后 chips 会消失）
#   模型按钮  ：没有 testid！→ 在工具栏里找 innerText 含「模型」的那个 button
#   时长按钮  ：button[data-testid="chat_input_action_video-duration"]（文字是 10s/5s）
#   比例按钮  ：button[data-testid="chat_input_action_video-ratio"]（文字是「比例」）
#   发送      ：button[data-testid="chat_input_send_button"]
#   附件      ：input[data-testid="upload-file-input"]（accept 只有图片）
#   提示词    ：div.tiptap.ProseMirror[contenteditable="true"]（**不是 textarea**）
#   ★★ 坑：时长/比例这两个按钮用 JS el.click() **点不开**菜单（模型那个能开），
#      必须用**真实鼠标坐标**点；菜单浮层出现在按钮的**上方**（y 更小）。
VIDEO_CHIP_SEL = 'button[data-testid="skill_bar_button_17"]'
VIDEO_DUR_SEL = 'button[data-testid="chat_input_action_video-duration"]'
VIDEO_RATIO_SEL = 'button[data-testid="chat_input_action_video-ratio"]'
# ★ 复用窗口前先"验活"用：CDP 挂上不代表这个窗口还能用（僵尸实例的
#   /json/version 照样秒回，但页面里 JS 已经不跑了 → 菜单点不弹）。
CDP_CONNECT_MS = 12000          # connect_over_cdp 超时（默认长到 180s，卡着没法查）
CDP_ALIVE_PROBE_MS = 8000       # 在页面里跑一句 JS 的超时
VIDEO_SEND_SEL = 'button[data-testid="chat_input_send_button"]'
VIDEO_FILE_SEL = 'input[data-testid="upload-file-input"]'
VIDEO_PROMPT_SEL = 'div.tiptap.ProseMirror[contenteditable="true"]'
VIDEO_MODEL_TEXT = "Dreamina Seedance 2.5"      # 用户要求：只用 2.5
VIDEO_MODEL_KEY = "seedance_v2.5"               # 给插件强开模型用的键
# dola-kit 插件（用户提供的）：① 强开时长（5/10 之外的 30s）② 强开模型
# ③ 从响应里把**无水印**直链（video_model → video_list[].main_url）解出来
#
# ★ 插件的 state/结果通过 **localStorage 桥**回传（不是 evaluate 读 window）：
#   patchright 的 page.evaluate 在隔离世界，看不见主世界 window.DolaKit。
VENDOR_DIR = Path(__file__).resolve().parent / "vendor"
DOLAKIT_PATH = str(VENDOR_DIR / "dola-kit.js")
DOLA_KIT_LS_KEY = "__dlk_bridge"


# dola 的登录态**不只在 cookie 里**（2026-10-02 实测，别再猜了）：
#   cookie：sessionid / sid_tt / uid_tt / sid_guard / ttwid / oauth_token …
#   localStorage：flow_web_has_login = "true"、msToken、flow_tea_user_id …
#   → 只把 CK 注进一个**全新 profile**，dola 前端照样认为你没登录（页面还是「登录」按钮）；
#     而且档案里那份 CK 可能早就过期（实测 sid_guard/ttwid 09-27 就过期了）。
#   必须用**这个号自己的持久 profile**（里面有完整的 cookie + localStorage）。
LOGIN_STATE_JS = r"""
() => {
  const txt = (e) => (e && e.innerText ? e.innerText : '').trim();
  let lsLogin = null, n = 0;
  try {
    lsLogin = localStorage.getItem('flow_web_has_login');
    n = Object.keys(localStorage).length;
  } catch (e) {}
  const all = [...document.querySelectorAll('button,a')];
  const loginBtn = all.filter(e => ['登录', 'Log in', 'Sign in'].includes(txt(e))).length;
  return {
    url: location.href,
    lsLogin: lsLogin,                      // "true" = 前端认这个会话
    lsKeys: n,
    loginBtn: loginBtn,                    // >0 = 页面上摆着「登录」按钮
    composer: !!document.querySelector('[contenteditable="true"]'),
    hasLoginWord: (document.body ? document.body.innerText : '')
                    .includes('登录即代表你同意'),
    skills: [...document.querySelectorAll('[data-testid^="skill_bar_button"]')]
              .map(txt).filter(Boolean).slice(0, 8),
  };
}
"""


def page_login_state(page) -> dict:
    """这个页面的 dola 登录态到底行不行（**看凭据，不看有没有输入框**）。

    ★ 旧判据（"页面上出现 contenteditable 就算登录"）是错的：未登录的聊天页也有输入框。
    ★ 注意：它只读"当前这一帧"的情况 —— SPA 的登录标志可能是旧的，
      所以真要下结论前应该过一遍 ensure_dola_login()（下面那个）。
    """
    try:
        st = page.evaluate(LOGIN_STATE_JS) or {}
    except Exception as exc:
        return {"ok": False, "why": "%s: %s" % (type(exc).__name__, str(exc)[:100])}
    ls = str(st.get("lsLogin") or "").lower()
    if ls == "true":
        return {"ok": True, "why": "localStorage.flow_web_has_login=true", **st}
    if st.get("loginBtn"):
        return {"ok": False, "why": "页面上摆着「登录」按钮（%d 个）→ 未登录"
                                    % st.get("loginBtn"), **st}
    if st.get("composer") and not st.get("hasLoginWord"):
        return {"ok": True, "why": "没有登录按钮、有输入框（没看到未登录文案）", **st}
    return {"ok": False, "why": "没有登录凭据（flow_web_has_login=%r）" % st.get("lsLogin"),
            **st}


# dola 前端把"我到底登录了没"缓在 localStorage —— **只在打开时写一次**。
# 所以：视频任务/测活里"刚开窗口就注 CK"时，页面认的还是上一次留下的旧值
# （用户 2026-10-04 的原话：「刚打开浏览器然后注入 ck，刷新之后才出来」）。
# 这个 JS 把旧标志清掉，让 SPA 在刷新后重新问一次后端。
CLEAR_LOGIN_LS_JS = r"""
() => {
  try {
    ['flow_web_has_login'].forEach(
      k => { try { localStorage.removeItem(k); } catch (e) {} });
  } catch (e) {}
  return true;
}
"""


def ensure_dola_login(page, report=None, tries: int = 2, wait_ms: int = 6000) -> dict:
    """确认这个页面的 dola 登录态；不行就"清旧标志 + 硬刷新"再看几次。

    返回最后一次 `page_login_state()` 的结果。

    ★★ 为什么必须有（用户 2026-10-04，原话：
       "有效的 dola 还是会被判成失效，原因可能是刚打开浏览器然后注入 ck，
        刷新之后才出来"）：dola 是 SPA，登录态缓在 localStorage
       （`flow_web_has_login`），**只在页面打开时写一次** —— 所以"刚开窗口就注 CK"
       这种顺序下，页面认的还是"未登录"那个旧值，就算 cookie 已经注进去了，
       它也先摆一个「登录」按钮。不刷一次就下结论 = 把好号误判成失效。
    """
    def _r(**kw):
        if report:
            try:
                report(**kw)
            except Exception:
                pass

    sess = page_login_state(page)
    n = 0
    while (not sess.get("ok")) and n < max(0, int(tries)):
        n += 1
        _r(event={"step": "登录态还没出来 → 清旧标志 + 硬刷新（第 %d 次）" % n,
                  "note": ("dola 是 SPA，登录态要刷新后才会重认；"
                           "不刷就下结论会把好号误判成失效")})
        try:
            page.evaluate(CLEAR_LOGIN_LS_JS)
        except Exception:
            pass
        try:
            page.reload(timeout=60000, wait_until="domcontentloaded")
        except Exception as exc:
            _r(event={"step": "刷新失败",
                      "note": "%s: %s" % (type(exc).__name__, str(exc)[:120])})
        try:
            page.wait_for_timeout(wait_ms)
        except Exception:
            pass
        sess = page_login_state(page)
        _r(event={"step": "刷新后重新判：%s" % ("已登录" if sess.get("ok") else "仍未登录"),
                  "note": sess.get("why") or ""})
    return sess


def _add_init_script(context, js: str) -> None:
    """挂 init script（以 'path:' 开头就是文件路径，否则当代码字符串）。"""
    if not js:
        return
    try:
        if js.startswith("path:"):
            context.add_init_script(path=js[5:])
        else:
            context.add_init_script(script=js)
    except Exception:
        pass


def kill_account_window(account_key: str) -> list:
    """收掉占着这个号 profile 的浏览器（只在复用不了、又开不起来时才用）。"""
    want = str(accounts.profile_dir(account_key))
    killed = []
    try:
        for r in list_our_browsers():
            if not r.get("alive"):
                continue
            if not _same_profile(want, r.get("user_data_dir")):
                continue
            try:
                subprocess.run(["taskkill", "/PID", str(r.get("pid")), "/T", "/F"],
                               capture_output=True)
                killed.append(r.get("pid"))
            except Exception:
                pass
    except Exception:
        pass
    return killed


def open_account_window(account_key: str, url: str = "", report=None,
                        init_scripts=(), reuse: bool = True):
    """用**这个号自己的持久 profile** 开窗口（已在跑就直接复用那个窗口）。

    返回 (handle, note)。与 open_temp_window_with_ck 的区别：
      · **复用**来的窗口不注 CK（会话就在内存里，注一份旧的反而可能把活着的会话搞坏）；
      · **新开**的窗口在无痕模式下**会补注这个号的 dola CK**（无痕不加载 profile cookie，
        不注就是"未登录"）；
      · profile = app/accounts/<号>/profile，**用完不删**（那是账号自己的浏览器数据）；
      · reuse=True 时先找已经开着的同 profile 窗口 —— 就是「用现成的那个窗口」。

    ★★ 关于无痕（默认开，见 config.INCOGNITO）：
      无痕窗口里 cookie **不落盘、也不加载**，所以同一个 profile 下次开出来依然是
      "未登录" —— ck 文件是唯一可靠的登录来源，必须现场注入。
      旧注释写过「只注 CK 也没用」（2026-10-02），那句话是**错的**：用户实测
      「打开当前 dola 账号」（临时窗口 + 注 CK）里 dola 就是登录态；而且 2026-10-04
      因为信了它，把测活改成"不注 CK" → 好号全被误判成失效。
    ★ 实测踩到（同一天）：如果那个 profile 已经被一个浏览器占着，**再启一个同
      user-data-dir 的实例是启不来的**（Edge 会把命令交给现有实例就退出，新的
      CDP 端口永远等不到）。所以：先试复用 → 不行就把占坑的收掉再启。
    """
    want = str(accounts.profile_dir(account_key))
    errs = []
    if reuse:
        try:
            for r in list_our_browsers():
                if not (r.get("alive") and r.get("port")):
                    continue
                if not _same_profile(want, r.get("user_data_dir")):
                    continue
                try:
                    br = grab_engine().chromium.connect_over_cdp(
                        "http://127.0.0.1:%s" % r["port"],
                        timeout=CDP_CONNECT_MS)
                    ctx = _select_private_context(br) if INCOGNITO else (br.contexts[0] if br.contexts else br.new_context())
                    pg = _fresh_or_existing_page(ctx, False)
                    # ★ 连得上 ≠ 这个窗口还能用（2026-10-03 实测踩到）：
                    #   僵尸实例的 /json/version 照样秒回、CDP 也能挂上，但
                    #   渲染进程已经卡住 —— connect_over_cdp 会卡满 180s，
                    #   或者页面里 JS 不再跑（现象是"点了比例菜单不弹层"）。
                    #   所以在**复用前**真的在里面跑一句 JS 验活；不活就当它不存在。
                    pg.wait_for_function("() => true", timeout=CDP_ALIVE_PROBE_MS)
                    handle = {"browser": br, "context": ctx, "page": pg,
                              "reused": True, "profile": want, "pid": r.get("pid")}
                    for js in init_scripts:
                        _add_init_script(ctx, js)
                    _ACCOUNT_WIN_USE[_profile_tail(want)] = time.time()
                    if report:
                        try:
                            report(step="复用现成窗口",
                                   note="pid %s（profile 就是这个号的，已验证页面能跑 JS）"
                                        % r.get("pid"))
                        except Exception:
                            pass
                    return handle, ""
                except Exception as exc:
                    errs.append("复用 pid %s 失败：%s: %s"
                                % (r.get("pid"), type(exc).__name__, str(exc)[:90]))
                    # 僵死的实例要收掉：它占着 profile 锁，不收掉新窗口起不来。
                    try:
                        dead = _cdp_ready("http://127.0.0.1:%s" % r["port"])
                        kill_pid_tree(r["pid"])
                        if report:
                            try:
                                report(step="收掉没响应的浏览器窗口",
                                       note="pid %s（调试端口 %s %s）→ 重新开一个"
                                            % (r.get("pid"), r["port"],
                                               "HTTP 还在但页面已卡死" if dead else "已不通"))
                            except Exception:
                                pass
                    except Exception:
                        pass
                    try:
                        sweep_browsers(prefix=want)
                    except Exception:
                        pass
        except Exception as exc:
            errs.append("找现成窗口失败：%s: %s" % (type(exc).__name__, str(exc)[:90]))

    def _launch():
        h = launch_real_browser(grab_engine(), want, connect=True, fresh_page=True)
        h["profile"] = want
        for js in init_scripts:
            _add_init_script(h["context"], js)
        return h
    # ★ 开之前先收掉占着这个 profile 的残留（浏览器实例占着 user-data-dir 时，
    #   新实例会把命令交给旧实例就退出 → 表现就是「CDP 端口没起来」）。
    sw = None
    try:
        sw = sweep_browsers(prefix=want)
    except Exception as exc:
        sw = {"error": "%s: %s" % (type(exc).__name__, str(exc)[:80])}

    try:
        handle = _launch()
    except Exception as exc:
        first = "%s: %s" % (type(exc).__name__, str(exc)[:110])
        # 大概率是旧实例占着这个 profile → 收掉再试一次
        killed = kill_account_window(account_key)
        if killed:
            time.sleep(3)
            try:
                handle = _launch()
                if report:
                    try:
                        report(step="收掉占坑的旧窗口", note="pid %s" % killed)
                    except Exception:
                        pass
            except Exception as exc2:
                return None, ("启动失败：%s；收掉旧窗口 %s 后重试仍失败：%s: %s；%s"
                              % (first, killed, type(exc2).__name__, str(exc2)[:90],
                                 " / ".join(errs)))
        else:
            return None, ("启动失败：%s；清理结果=%s；看到的过程=%s%s"
                          % (first, sw, json.dumps(list_our_browsers()[:3],
                                                   ensure_ascii=False)[:400],
                             ("；" + " / ".join(errs)) if errs else ""))
    # ★★ 2026-10-04：无痕模式下**新开出来的窗口一条 cookie 都没有**（无痕既不加载
    #   也不保存 profile 的 cookie）—— 不注 CK 的话，出片/测活打开 dola 就是「未登录」。
    #   所以在无痕下**新开**的窗口里注一次这个号的 dola CK。
    #   ★ 注入结果一律**说出来**（含失败条数与第一条错误）：以前这里是静默的，
    #     注不进去也什么都不显示 → 现象就是"测活说没登录，ck 明明在"，谁都看不出原因。
    if INCOGNITO:
        info = _inject_dola_ck(handle["context"], account_key)
        handle["inject_info"] = info
        if report:
            try:
                report(step="注入 dola CK（无痕窗口的登录态全靠它）",
                       note=_inject_summary(info))
            except Exception:
                pass
    if report:
        try:
            report(step="开这个号的窗口",
                   note="profile = 账号自己的持久数据")
        except Exception:
            pass
    _ACCOUNT_WIN_USE[_profile_tail(want)] = time.time()
    return handle, ""


def dola_kit_ready() -> dict:
    """插件文件在不在（打包时漏了就早点报，别等任务跑到一半）。"""
    p = Path(DOLAKIT_PATH)
    return {"ok": p.exists(), "path": str(p),
            "size": (p.stat().st_size if p.exists() else 0)}


def dola_kit_boot_js(seconds: int = 0, model_key: str = "") -> str:
    """给插件用的**引导脚本**（在 dola-kit.js 之后注入，在主世界跑）。

    ★ 为什么不能直接在 Python 里调 DolaKit.setup()（2026-10-02 实测）：
      patchright 的 page.evaluate 跑在**隔离世界**里 —— init script 塞的 DOM 节点
      看得见，但主世界上挂的 window.DolaKit 看不见（读到 undefined）。
      所以：让插件**自己**在主世界配好，把状态/结果写进 localStorage；
      localStorage 是同一份存储，Python 读得到。
    """
    return """
(function () {
  var KEY = '%s';
  var CFG = {forceDuration: %d, forceModel: %s,
             injectCameraFixed: true, harvest: true};
  function dump(extra) {
    try {
      var d = window.DolaKit;
      if (!d) {
        localStorage.setItem(KEY, JSON.stringify({ok: false, why: 'no DolaKit', t: Date.now()}));
        return;
      }
      var out = {ok: true, t: Date.now(), extra: extra || null,
                 state: (d.state ? d.state() : null),
                 results: d.results(), unwm: d.unwatermarked()};
      localStorage.setItem(KEY, JSON.stringify(out));
    } catch (e) {
      try { localStorage.setItem(KEY, JSON.stringify({ok: false, why: String(e)})); } catch (e2) {}
    }
  }
  function boot() {
    try {
      if (!window.DolaKit) { setTimeout(boot, 300); return; }
      window.DolaKit.setup(Object.assign({}, CFG,
        {onResult: function () { setTimeout(dump, 120); }}));
      dump('setup-called');
      var n = 0;
      var iv = setInterval(function () { dump(); if (++n > 3600) { clearInterval(iv); } }, 2000);
    } catch (e) { dump('setup-error: ' + e); }
  }
  boot();
})();
""" % (DOLA_KIT_LS_KEY, int(seconds or 0), json.dumps(model_key or ""))


def dola_kit_read(page) -> dict:
    """读插件写下的那桥（localStorage）：state + results + 无水印列表。"""
    try:
        raw = page.evaluate("() => { try { return localStorage.getItem('%s'); }"
                            " catch (e) { return null; } }" % DOLA_KIT_LS_KEY)
    except Exception as exc:
        return {"ok": False, "why": "%s: %s" % (type(exc).__name__, str(exc)[:100])}
    if not raw:
        return {"ok": False, "why": "插件没写桥（init script 没生效？）",
                "state": None, "results": [], "unwm": []}
    try:
        return json.loads(raw)
    except Exception as exc:
        return {"ok": False, "why": "桥里的内容不是 JSON：%s" % str(exc)[:80],
                "state": None, "results": [], "unwm": []}


def dola_kit_setup(page, seconds: int = 0, model_key: str = "") -> dict:
    """确认插件真的在主世界配好了（**从桥里读**，不调 evaluate 碰 window）。"""
    st = dola_kit_read(page)
    cfg = ((st.get("state") or {}).get("config") or {})
    if not st.get("ok"):
        return {"ok": False, "why": st.get("why") or "插件桥读不到", "state": st}
    got_sec = cfg.get("forceDuration")
    got_model = cfg.get("forceModel")
    if int(seconds or 0) and int(got_sec or 0) != int(seconds):
        return {"ok": False, "state": st,
                "why": "插件里强开时长是 %s，不是 %s" % (got_sec, seconds)}
    if model_key and str(got_model or "") != str(model_key):
        return {"ok": False, "state": st,
                "why": "插件里强制模型是 %r，不是 %r" % (got_model, model_key)}
    return {"ok": True, "version": (st.get("state") or {}).get("version") or "?",
            "state": st}


def dola_kit_state(page) -> dict:
    """插件此刻的状态 + 已采集条数（塞进任务事件/失败现场里）。"""
    st = dola_kit_read(page)
    return {"ok": bool(st.get("ok")), "why": st.get("why"),
            "state": st.get("state"),
            "n": len(st.get("results") or []),
            "unwm": len(st.get("unwm") or [])}


def video_btn_center(page, sel: str) -> dict:
    """元素的中心坐标（要用真实鼠标点时先算它）。"""
    return page.evaluate(
        """(sel) => { const el = document.querySelector(sel);
             if (!el) return null; const r = el.getBoundingClientRect();
             if (r.width < 1 || r.height < 1) return null;
             return {x: Math.round(r.x + r.width / 2),
                     y: Math.round(r.y + r.height / 2),
                     txt: (el.innerText || '').replace(/\\s+/g, ' ').trim()}; }""",
        sel)


def video_click(page, sel: str) -> dict:
    """用**真实鼠标坐标**点一个元素（为什么不用 el.click()：见上面的实测记录）。"""
    info = video_btn_center(page, sel)
    if not info:
        return {"ok": False, "why": "找不到元素：%s" % sel}
    try:
        page.mouse.click(info["x"], info["y"])
    except Exception as exc:
        return {"ok": False, "why": "%s: %s" % (type(exc).__name__, exc)}
    return {"ok": True, "clicked": info}


def _find_video_chip(page) -> str:
    """找「视频生成」那条 chip 的选择器：优先 testid，其次**按文字**找。

    ★ 为什么不能只认 testid：`skill_bar_button_17` 里的编号会随页面 skill 列表变化
      （实测拿到过 17，也可能不是）；文字「视频生成」才是稳的。
    """
    if video_btn_center(page, VIDEO_CHIP_SEL):
        return VIDEO_CHIP_SEL
    try:
        return page.evaluate(
            """() => {
                 for (const b of document.querySelectorAll('[data-testid^="skill_bar_button"]')) {
                   const t = (b.innerText || '').replace(/\\s+/g, ' ').trim();
                   if (t.indexOf('视频生成') >= 0) {
                     b.setAttribute('data-dlk-chip', '1');
                     return '[data-dlk-chip="1"]';
                   }
                 }
                 return '';
               }""") or ""
    except Exception:
        return ""


def video_enter_mode(page, report=None, timeout: float = 30.0) -> dict:
    """进视频模式（已经在里面就直接返回）。

    ★ 为什么要轮询等 chip（2026-10-02 实测）：刚 goto 完那一刻，skill bar 还没
      从接口拿到数据 → 页面上根本没有「视频生成」这条 chip，一查就是 null。
      实测要十几秒才出来（等 6s 时 100% 找不到）。所以这里等到 timeout。
    """
    waited = 0.0
    sel = ""
    while waited < timeout:
        if video_btn_center(page, VIDEO_DUR_SEL):
            return {"ok": True, "reused": True, "note": "已经在视频模式里"}
        sel = _find_video_chip(page)
        if sel:
            break
        page.wait_for_timeout(1000)
        waited += 1.0
    if not sel:
        return {"ok": False,
                "note": "等了 %.0fs 也没看到「视频生成」这条 chip（可能还在加载/未登录/页面变了）"
                        % timeout}
    if report:
        try:
            report(step="等到 skill bar", note="%.0fs 后出现「视频生成」" % waited)
        except Exception:
            pass
    hit = video_click(page, sel)
    if not hit.get("ok"):
        try:
            page.evaluate('(s) => { const b = document.querySelector(s); if (b) b.click(); }', sel)
        except Exception as exc:
            return {"ok": False, "note": "点视频生成失败：%s" % str(exc)[:80]}
    waited2 = 0.0
    while waited2 < 15:
        page.wait_for_timeout(500)
        waited2 += 0.5
        if video_btn_center(page, VIDEO_DUR_SEL):
            if report:
                try:
                    report(step="进入视频模式", note="等了 %.1fs" % waited2)
                except Exception:
                    pass
            return {"ok": True, "waited": waited2, "chip": sel}
    return {"ok": False, "note": "点了视频生成，但没出现时长/比例按钮（等了 15s）"}


_POPUP_SCAN_JS = r"""
(arg) => {
  const sel = arg.sel, before = new Set(arg.before || []);
  const b = document.querySelector(sel);
  if (!b) return {rows: [], pops: []};
  const br = b.getBoundingClientRect();
  const near = (r) => {
    if (r.bottom <= br.top + 8) return br.top - r.bottom;     // 在按钮上方
    if (r.top >= br.bottom - 8) return r.top - br.bottom;     // 或翻到按钮下方
    return -1;                                                // 与按钮同一水平带 = 工具栏自己
  };
  const all = [];
  for (const el of document.querySelectorAll('div,li,button,span,a,p')) {
    if (el === b || el.contains(b)) continue;
    const r = el.getBoundingClientRect();
    if (r.height < 12 || r.height > 120) continue;
    if (r.width < 30) continue;
    if (r.x < 200) continue;                                  // 排除侧栏
    const st = getComputedStyle(el);
    if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') continue;
    const t = (el.innerText || '').replace(/\s+/g, ' ').trim();
    if (!t || t.length > 60) continue;
    if (el.children.length > 4) continue;
    const d = near(r);
    if (d < 0 || d > 600) continue;                           // 离得太远的不可能是这个菜单
    all.push({el: el, txt: t, d: Math.round(d),
              x: Math.round(r.x + r.width / 2), y: Math.round(r.y + r.height / 2),
              h: Math.round(r.height),
              sig: t + '@' + Math.round(r.x) + ',' + Math.round(r.y)});
  }
  // ★ 只认**点完之后新出现的**行（差集）。为什么不靠"离按钮近/不在按钮祖先里"：
  //   实测 dola 的菜单就渲染在输入区容器里（用祖先排除 → 真菜单被排掉，误报"没弹出来"），
  //   而按钮上方又永远有工具栏/横幅（不排除 → 一堆垃圾被当成菜单项）。
  //   差集同时解决这两头：点之前就存在的一律不算。
  const fresh = all.filter(function (c) { return !before.has(c.sig); });
  // 浮层容器不是"行"：包含另一个新行的，都是容器
  const rows = fresh.filter(function (c) {
      return !fresh.some(function (o) { return o !== c && c.el.contains(o.el); });
    }).map(function (c) {
      return {txt: c.txt, x: c.x, y: c.y, d: c.d, h: c.h, sig: c.sig,
              above: c.d === (br.top - c.y)};
    });
  const pops = [];
  for (const el of document.querySelectorAll(
         '[role="menu"],[role="listbox"],[role="dialog"],' +
         '[class*="popup"],[class*="Popup"],[class*="dropdown"],[class*="Dropdown"],' +
         '[class*="popover"],[class*="Popover"],[data-radix-popper-content-wrapper]')) {
    const r = el.getBoundingClientRect();
    if (r.width < 20 || r.height < 20) continue;
    const st = getComputedStyle(el);
    if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') continue;
    if (near(r) < 0 || near(r) > 600) continue;
    pops.push({txt: (el.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 60),
               sig: String(el.className || '').slice(0, 40) + '@' +
                    Math.round(r.x) + ',' + Math.round(r.y)});
  }
  return {rows: rows, pops: pops};
}
"""


def _popup_snapshot(page, btn_sel: str) -> dict:
    """点之前快照一次（行 + 浮层容器的签名），用来做"新冒出来的才算"的差集。"""
    d = page.evaluate(_POPUP_SCAN_JS, {"sel": btn_sel, "before": []}) or {}
    return {"rows": [r["sig"] for r in (d.get("rows") or [])],
            "pops": [p["sig"] for p in (d.get("pops") or [])]}


def _video_popup_scan(page, btn_sel: str, before=None) -> dict:
    """扫「这个按钮点开后的浮层」。返回 {rows:[{txt,x,y,d,above}], opened:bool, npops:int}。

    ★ 为什么要差集（2026-10-03 踩了两轮）：按钮在页面最底部 → "在它上方"等于整页，
      于是候选里混进右上角「下载电脑版」和工具栏那行文字；改用"排除按钮的祖先容器"
      之后，dola 的真菜单（它就渲染在输入区容器里）反而被排掉 → 误报"没弹出来"。
      只有"点之前没有、点之后才有"这个判据两头都不误伤。
    ★ opened 单独返回：把「**菜单压根没弹**」和「弹了但没有 16:9」分开报，
      这两种原因的排查方向完全不同（前者是窗口/页面状态，后者是选项文字变了）。
    """
    arg = {"sel": btn_sel, "before": list((before or {}).get("rows") or [])}
    d = page.evaluate(_POPUP_SCAN_JS, arg) or {}
    pops = d.get("pops") or []
    return {"rows": d.get("rows") or [], "opened": bool(pops),
            "npops": len(pops), "pops": pops}


def _video_popup_rows(page, btn_sel: str) -> list:
    """兼容旧签名：只做一次"全量扫描"（不含差集），返回行列表。"""
    return (_video_popup_scan(page, btn_sel) or {}).get("rows") or []


_FIND_MODEL_JS = r"""
() => {
  const txt = (el) => (el.innerText || '').replace(/\s+/g, ' ').trim();
  const cands = [];
  for (const el of document.querySelectorAll('button,[role="button"]')) {
    const t = txt(el);
    const r = el.getBoundingClientRect();
    if (r.width < 30 || r.height < 18 || r.y < 400) continue;
    if (!t) { cands.push('(空)@' + Math.round(r.x)); continue; }
    cands.push(t.slice(0, 20));
    if (t.indexOf('模型') >= 0 || /Seedance/i.test(t)) {
      el.setAttribute('data-dlk-model-btn', '1');
      return {sel: '[data-dlk-model-btn="1"]', txt: t,
              rect: [Math.round(r.x), Math.round(r.y), Math.round(r.width), Math.round(r.height)]};
    }
  }
  return {sel: '', cands: cands.slice(0, 14)};
}
"""


def _find_model_btn(page) -> tuple:
    """找模型按钮（**没有 testid**，只能按文字找）。返回 (selector, info)。

    ★ 只在下半屏找：工具栏在底部；上半屏可能有别的含「模型」字样的元素。
    """
    try:
        info = page.evaluate(_FIND_MODEL_JS) or {}
    except Exception as exc:
        return "", {"why": "%s: %s" % (type(exc).__name__, str(exc)[:80])}
    return (info.get("sel") or ""), info


def video_pick(page, which: str, want: str, report=None) -> dict:
    """点开「模型 / 时长 / 比例」菜单并选中 want（按行文字匹配）。

    which: '模型' | '时长' | '比例'；want: 例如 'Dreamina Seedance 2.5' / '10s' / '16:9'
    返回 {ok, picked, candidates}
    """
    if which == "时长":
        sel = VIDEO_DUR_SEL
    elif which == "比例":
        sel = VIDEO_RATIO_SEL
    else:
        sel, info = _find_model_btn(page)
        if not sel:
            return {"ok": False, "why": "找不到「模型」按钮",
                    "candidates": info.get("cands") or [str(info)[:120]]}
    if not video_btn_center(page, sel):
        return {"ok": False, "why": "找不到按钮：%s" % which}
    # ① 点开之前先快照（差集用），再点（真实鼠标）
    before = _popup_snapshot(page, sel)
    r = video_click(page, sel)
    if not r.get("ok"):
        return {"ok": False, "why": r.get("why")}
    page.wait_for_timeout(1200)
    scan = _video_popup_scan(page, sel, before=before) or {}
    rows = scan.get("rows") or []
    retried = False
    if not rows:
        # ② 救一次：Escape 收掉可能残留的浮层 → 重新快照 → 再点一次 → 等久一点
        #    （复用现成窗口时偶发"点了没弹"；这一步能把偶发救回来）
        retried = True
        try:
            page.keyboard.press("Escape")
        except Exception:
            pass
        page.wait_for_timeout(500)
        before2 = _popup_snapshot(page, sel)
        video_click(page, sel)
        page.wait_for_timeout(2400)
        scan = _video_popup_scan(page, sel, before=before2) or {}
        rows = scan.get("rows") or []
    cand = [x["txt"] for x in rows]
    if report:
        try:
            report(step="%s菜单" % which,
                   note=("选项：" + "、".join(cand[:12])) if cand
                        else "**点了没弹出菜单**（浮层容器 %s；又补点了一次）"
                             % ("出现了" if scan.get("opened") else "也没有"))
        except Exception:
            pass
    if not rows:
        # ★「没弹出来」要和「没有那一项」分开报：这两种原因的排查方向完全不同
        return {"ok": False, "opened": bool(scan.get("opened")), "retried": retried,
                "why": "%s 菜单**没弹出来**（点了两次，一行都没扫到；浮层容器%s）"
                       "—— 通常是这个浏览器窗口状态不对（页面卡了/被复用久了）"
                       % (which, "出现了但里面是空的" if scan.get("opened") else "也没出现"),
                "candidates": []}
    # ② 找要选的那一行：优先精确相等，再退一步用 startsWith。
    #    ★ 同一条文字有多行时取**离按钮最近**的那个（页面别处可能也有「16:9」这种字）。
    def _best(pred):
        hits = [x for x in rows if pred(x["txt"])]
        if not hits:
            return None
        return min(hits, key=lambda x: x.get("d", 999))

    pick = _best(lambda t: t == want)
    if pick is None:
        pick = _best(lambda t: t.startswith(want)
                     or t.replace(" ", "") == want.replace(" ", ""))
    if pick is None and which == "时长":
        # 30s 菜单里可能没有（dola 只给 5/10）→ 退到 10s，真正时长由插件强开
        pick = _best(lambda t: t.startswith("10s"))
    if pick is None:
        try:
            page.keyboard.press("Escape")
        except Exception:
            pass
        return {"ok": False, "opened": True, "retried": retried,
                "why": "%s 菜单里没有「%s」（菜单开了，扫到 %d 行：%s）"
                       % (which, want, len(cand), "、".join(cand[:12])),
                "candidates": cand}
    page.mouse.click(pick["x"], pick["y"])
    page.wait_for_timeout(800)
    return {"ok": True, "picked": pick["txt"], "candidates": cand,
            "retried": retried}


def video_upload(page, path: str) -> dict:
    """把参考图塞进附件框（input 是 hidden，set_input_files 照样能塞）。"""
    for sel in (VIDEO_FILE_SEL, 'input[type="file"]'):
        try:
            if page.query_selector(sel):
                page.set_input_files(sel, path)
                page.wait_for_timeout(2500)      # 等它上传/出缩略图
                return {"ok": True, "sel": sel}
        except Exception:
            continue
    return {"ok": False, "why": "找不到附件框（上传入口）"}


def video_type_prompt(page, text: str) -> dict:
    """在粉板（contenteditable）里输入提示词。★ 不是 textarea，用聚焦 + 逐字敲。

    ★ 先 Ctrl+A + Delete 清空：重提（时长不对重提交）时输入框里可能还留着
      上一遍的文字，直接打就会变成两遍提示词（画面跟着变，白花额度）。
    """
    focus = page.evaluate(
        """() => { const el = document.querySelector('div.tiptap.ProseMirror[contenteditable="true"]')
                       || document.querySelector('[contenteditable="true"]');
             if (!el) return null; el.focus();
             try { el.click(); } catch (e) {}
             return {active: document.activeElement === el}; }""")
    if not focus:
        return {"ok": False, "why": "找不到提示词输入框"}
    try:
        page.keyboard.press("Escape")
        page.keyboard.press("Control+A")
        page.keyboard.press("Delete")
        page.wait_for_timeout(120)
        page.keyboard.type(text, delay=25)
    except Exception as exc:
        return {"ok": False, "why": "打字失败：%s" % str(exc)[:100]}
    page.wait_for_timeout(600)
    got = page.evaluate(
        """() => { const el = document.querySelector('div.tiptap.ProseMirror[contenteditable="true"]');
             return el ? (el.innerText || '') : ''; }""")
    return {"ok": bool(got.strip()), "text": (got or "")[:80]}


def video_send(page) -> dict:
    """点发送。点完确认输入框/附件区确实清掉了（不然不算发出去）。"""
    r = video_click(page, VIDEO_SEND_SEL)
    if not r.get("ok"):
        return r
    page.wait_for_timeout(2500)
    return {"ok": True, "clicked": r.get("clicked")}


def video_composer_state(page) -> dict:
    """工具栏此刻显示成什么样了（dry_run 的取证：界面到底选成什么）。

    ★ 为什么要它：光说「选了 2.5／30s」不算数 —— 得把**界面上写着的字**抓下来，
      跟任务里请求的参数对一遍。30s 这种「界面只给 10s、靠插件强开」的，
      界面文字本来就该是 10s，看不出问题；真正生效与否要看插件 state。
    """
    try:
        return page.evaluate(
            """() => {
                 const txt = (el) => el ? (el.innerText || '').replace(/\\s+/g, ' ').trim() : '';
                 const q = (s) => document.querySelector(s);
                 const dur = q('[data-testid="chat_input_action_video-duration"]');
                 const ratio = q('[data-testid="chat_input_action_video-ratio"]');
                 const send = q('[data-testid="chat_input_send_button"]');
                 const prompt = q('div.tiptap.ProseMirror[contenteditable="true"]');
                 const chips = [];
                 const bar = dur ? dur.closest('div').parentElement : null;
                 if (bar) for (const b of bar.querySelectorAll('button')) {
                   const t = txt(b); if (t) chips.push(t);
                 }
                 return {duration: txt(dur), ratio: txt(ratio), chips,
                         send: {found: !!send,
                                disabled: send ? (!!send.disabled
                                    || send.getAttribute('aria-disabled') === 'true') : null},
                         prompt: txt(prompt),
                         has_attachment: !!q('[data-testid="upload_file_button"] img')
                                         || !!q('.tiptap img'),
                         url: location.href};
               }""") or {}
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, str(exc)[:100])}


def video_results(page) -> list:
    """读插件采集到的结果（有水印/无水印都在里面）—— 从 localStorage 桥里读。"""
    return (dola_kit_read(page).get("results") or [])


def video_wait_result(page, before_keys: set, timeout: float = 600.0,
                      report=None) -> dict:
    """等出片：轮询插件的结果列表，出现**新的、有无水印直链**的就返回。

    ★ 为什么不看页面上的「下载」按钮：那是带水印的那条；插件给的
      video_model → video_list[].main_url 才是无水印的原片。
    """
    waited = 0.0
    while waited < timeout:
        page.wait_for_timeout(5000)
        waited += 5.0
        items = video_results(page)
        fresh = [it for it in items
                 if it.get("key") and it["key"] not in before_keys]
        good = [it for it in fresh if it.get("url")]
        if good:
            it = good[0]
            return {"ok": True, "waited": waited, "item": it,
                    "watermarked_only": [x for x in fresh if not x.get("url")]}
        if report and int(waited) % 30 == 0:
            try:
                report(step="等出片", note="已等 %.0fs（插件结果 %d 条，其中新的 %d 条）"
                       % (waited, len(items), len(fresh)))
            except Exception:
                pass
    return {"ok": False, "waited": waited, "why": "等 %.0fs 还没拿到无水印直链" % timeout}


def video_download(context, url: str, dest: str) -> dict:
    """下载直链（用浏览器自己的会话，带 cookie / referer）。"""
    try:
        resp = context.request.get(url, timeout=180000)
        if resp.ok:
            data = resp.body()
            Path(dest).parent.mkdir(parents=True, exist_ok=True)
            Path(dest).write_bytes(data)
            return {"ok": True, "bytes": len(data), "dest": dest}
        return {"ok": False, "why": "HTTP %s" % resp.status}
    except Exception as exc:
        return {"ok": False, "why": "%s: %s" % (type(exc).__name__, str(exc)[:120])}


def account_open_view(account_key: str, target: str = "dola") -> dict:
    """开窗口 → 注入这个账号的 ck → 打开 dola/Google → 留着给你手动看。"""
    target = (target or "dola").lower()
    spec = VIEW_TARGETS.get(target)
    if spec is None:
        return {"ok": False, "note": "只支持 dola 或 google"}

    # 同一个号的同一个目标已经开着：直接切过去，别重复开
    if (VIEW.get("account") == account_key and VIEW.get("target") == target
            and _view_page_alive(VIEW.get("handle"))):
        try:
            VIEW["handle"]["page"].bring_to_front()
        except Exception:
            pass
        return {"ok": True, "reused": True, "account": account_key,
                "target": target,
                "note": "这个号的 %s 窗口已经开着，已切到前台" % spec["label"]}

    # 换号/换目标：先把上一个查看窗口收掉（同一时间只留一个，免得窗口堆起来）
    if VIEW.get("handle") is not None or VIEW.get("playwright") is not None:
        account_close_view()

    ck = (accounts.load_google_ck(account_key) if spec["ck"] == "google"
          else accounts.load_dola_ck(account_key)) or []
    if not ck:
        return {"ok": False, "account": account_key, "target": target,
                "note": ("这个账号还没有存下 %s 的 ck，没法注入 —— 先跑一次登录"
                         % spec["label"])}

    profile_dir = _new_grab_profile()
    p = grab_engine()          # ★ 常驻引擎（不要 stop，见文件顶部说明）
    try:
        handle = launch_real_browser(p, profile_dir, connect=True,
                                    fresh_page=True)
    except Exception as exc:
        _wipe_dir(profile_dir)
        return {"ok": False, "note": "%s: %s" % (type(exc).__name__, exc)}

    ctx = handle["context"]
    inject_info = {"ok": 0, "added": 0, "total": len(ck),
                   "failed": 0, "first_error": "",
                   "sessionid_in_ck": False, "sessionid_visible": False}
    try:
        page = handle["page"]
        inject_info = _inject_cookie_rows(ctx, ck, spec["url"])
        added, failed = inject_info["ok"], inject_info["failed"]
        page.goto(spec["url"], timeout=60000, wait_until="domcontentloaded")
        page.wait_for_timeout(4000)
        url, title = "", ""
        try:
            url, title = page.url, page.title()
        except Exception:
            pass
    except Exception as exc:
        account_close_view()
        return {"ok": False, "note": "打开 %s 失败：%s: %s"
                % (spec["label"], type(exc).__name__, exc)}

    handle["inject_info"] = inject_info
    VIEW.update({"handle": handle, "playwright": p, "profile": str(profile_dir),
                 "account": account_key, "target": target})
    is_dola = spec["ck"] == "dola"
    sid = bool(_sessionid_present(ctx)) if is_dola else False
    verdict = ("已登录（注入的 ck 生效）" if (sid or not is_dola)
               else "看起来是未登录 —— 你在窗口里确认一下")
    return {"ok": True, "account": account_key, "target": target,
            "injected": added, "inject_failed": failed,
            "inject_info": inject_info,
            "url": url, "title": title, "sessionid": sid,
            "note": ("已打开 %s 窗口（注入并验证 %d/%d 条 ck）—— %s。看完点「关闭查看窗口」"
                 % (spec["label"], added, inject_info["total"], verdict))}


def account_view_status() -> dict:
    return {"open": _view_page_alive(VIEW.get("handle")),
            "account": VIEW.get("account") or "",
            "target": VIEW.get("target") or "",
            "profile": VIEW.get("profile") or ""}


def account_window_count() -> dict:
    """现在开着几个「账号自己的窗口」（给面板显示，回答"会不会越堆越多"）。

    ★ 为什么要有它：用户 2026-10-04 问"留着复用不是会越堆越多吗？" ——
      光说"有 LRU 上限"不够，得让他**在面板上看到这个数**。
      只数 profile 在 app/accounts/ 下的窗口（临时取 CK 窗口不算）。
      上限 = max(2, video_concurrency)（见 close_idle_account_windows）。
    """
    rows = []
    try:
        rows = list_our_browsers()
    except Exception:
        rows = []
    tiles = set()
    for r in rows:
        if not r.get("alive"):
            continue
        tail = _profile_tail(r.get("user_data_dir"))
        if tail.startswith("accounts"):
            # tail 形如 accounts\<邮箱>\profile —— 取邮箱那段当标识
            parts = tail.split("\\")
            tiles.add(parts[1] if len(parts) > 1 else tail)
    try:
        import config as _cfg
        keep = max(2, int(_cfg.load_settings().get("video_concurrency") or 2))
    except Exception:
        keep = 2
    return {"count": len(tiles), "limit": keep, "accounts": sorted(tiles)}


def account_close_view() -> dict:
    """关掉「查看」窗口，并删掉它的临时 profile。"""
    handle = VIEW.get("handle")
    prof = VIEW.get("profile")
    if handle is None and not prof:
        return {"ok": True, "note": "没有开着的查看窗口"}
    close_real_browser(handle)
    # ★ 不 p.stop()：引擎是每线程常驻的（见文件顶部说明）。
    removed = []
    if prof:
        removed = [Path(prof).name] if _wipe_dir(prof, tries=3) else []
    VIEW.update({"handle": None, "playwright": None, "profile": None,
                 "account": None, "target": None})
    return {"ok": True, "removed": removed,
            "note": "已关闭查看窗口（临时目录也删了）"}


def import_login_records(text: str) -> dict:
    """批量录入「账号|密码|辅助邮箱」。**辅助邮箱一律过滤掉**，不作为账号。"""
    added, updated, skipped, filtered = [], [], [], []
    for line in (text or "").splitlines():
        row = accounts.parse_login_line(line)
        if row.get("skip"):
            if (line or "").strip():
                skipped.append(row.get("error") or "无法识别账号行")
            continue
        email = row["email"]
        existed = bool(accounts.load_login_record(email))
        if row.get("provider") == "facebook":
            accounts.save_facebook_record(row)
        else:
            accounts.save_login_record(email, row["password"], row["recovery"])
        (updated if existed else added).append(email)
        if row.get("filtered_recovery"):
            filtered.append({"account": email, "recovery": row["recovery"]})
    return {"ok": True,
            "added": added, "updated": updated,
            "skipped": skipped, "filtered_recovery": filtered,
            "count": len(added) + len(updated),
            "note": ("新增 %d 个、更新 %d 个；跳过 %d 行；"
                     "过滤掉 %d 个辅助邮箱（辅助邮箱不会被当成账号）"
                     % (len(added), len(updated), len(skipped), len(filtered)))}


# ---------------- 用「账号+密码」自动登录 Google（人工只在被拦时才介入）---------
# 完整链路：账号+密码 -> 自动登 Google -> 导出 Google CK -> 自动登 dola -> 存 dola CK
# 前面几步都能自动；Google 有时会弹「确认是你本人 / 两步验证 / 尝试其他方式」——
# 那种情况我们**做不了**（要收验证码），会如实报出来，并把窗口留着让你手动点完。
GOOGLE_SIGNIN_URL = ("https://accounts.google.com/signin/v2/identifier"
                     "?flowName=GlifWebSignIn&flowEntry=ServiceLogin")

# Google 被拦住时页面上会出现的字样（命中就说明需要人工）
# ★ 这里**只能放真正过不去的拦**。踩过的坑：
#   「输入您的密码」是**正常密码页的标题**（Google 就用这句话当 label）——
#   放进来的后果是：密码页一出现就被判成「被拦住」，整轮直接放弃（白跑一个号）。
#   同理「不安全」两个字太泛，一页里随便哪里出现就误判。
GOOGLE_CHALLENGE_TEXTS = [
    # ★★ 千万不要放光秃秃的「两步验证 / 2-Step Verification / 2 段階認証」：
    #   那个词**也出现在 myaccount 的劝导页**上 —— 2026-09-30 用户截图：
    #   myaccount.google.com/interstitials/twosvrequired?hl=en
    #   标题「Don't get locked out」，正文「Your domain will soon enforce
    #   2-Step Verification …」，旁边就有一个「Do this later」可以点掉。
    #   把它们放进硬拦截表，这种「点一下就走」的页面就会被判成「需要人工」。
    #   真实的验证页一定带着下面这些字样（输验证码 / 确认是你本人 / 尝试其他方式）。
    "确认是你本人", "Verify it's you", "输入验证码", "Enter the code",
    "尝试其他方式", "Try another way", "使用您的手机", "恢复电子邮件",
    "无法验证此账号", "Couldn't verify", "此浏览器或应用可能不安全",
    "这个浏览器或应用可能不安全", "使用安全密钥", "验证您的身份",
    "Verify your identity", "为了确保是您本人",
    # 越南语里真正过不去的拦（可跳过的劝导页不放这里）
    "Xác minh danh tính", "Nhập mã", "Thử cách khác",
    "Xác minh 2 bước để tiếp tục", "Không thể xác minh",
]
GOOGLE_BAD_PASSWORD_TEXTS = [
    "密码不正确", "Wrong password", "パスワードが正しくありません",
    "找不到您的 Google 账号", "Couldn't find your Google Account",
    "输入的电子邮件无效",
    # 越南语（实测页面语种）
    "Mật khẩu không đúng", "Không tìm thấy Tài khoản Google",
]

# ★★ 2026-10-24 用户截图（hemcoyyg3@s.vis2.tokyo）：
#   页面是「无法登录 / 您的登录设置不符合您组织的两步验证政策 / 请与您的管理员联系」，
#   地址是 `accounts.google.com/v3/signin/rejected?TL=…`。
#   这是**组织（Workspace）管理员策略**把这次登录拒了 —— 跟密码无关，人工点「重试」
#   也还是这一页，属于**死号**。以前谁都不认这种页面：白等 60 秒，还被判成
#   「需要人工」把窗口留着 → 用户看到的就是“卡在这了、也不跳过下一个号”。
#   ★ 只放**理由**字样，不放光秃秃的「无法登录」—— 那个标题也出现在
#     「此浏览器或应用可能不安全」的页面上，那张还能靠人工过，属于 needs_human。
GOOGLE_REJECTED_TEXTS = [
    "登录设置不符合", "不符合您组织的两步验证政策", "不符合组织的两步验证政策",
    "请与您的管理员联系", "请联系您的管理员", "与您的管理员联系",
    "您的账号已被停用", "账号已被停用", "此账号已停用",
    "sign-in settings don't comply", "sign-in settings don’t comply",
    "not compliant with your organization", "contact your administrator",
    "your account has been disabled", "account disabled",
    "les paramètres de connexion ne sont pas conformes",
]
GOOGLE_NEXT_TEXTS = ["下一步", "Next", "次へ", "继续", "Continue",
                     "Tiếp theo", "Tiếp tục", "다음"]

# ★★ 「以后再说」这一类**逃生按钮**：页面看着像拦截（正文里就有
#    「2-Step Verification」/「别被锁在门外」），其实点一下就过去了 ——
#    它跟「继续/下一步」不是一回事（后者在真的验证页上也会出现），
#    所以单独一张表，而且**在看拦截之前先点它**。
#    2026-09-30 用户截图那张页面的按钮就是英文的 **「Do this later」**——
#    之前英文区里只有 Not now / Later / No thanks，没有这个整句，所以也点不到。
GOOGLE_ESCAPE_TEXTS = [
    "Do this later", "Not now", "Maybe later", "Remind me later", "No thanks",
    "Skip for now", "Skip", "以後再説", "稍後再説", "稍后再说", "以后再说",
    "暂时不用", "不用了", "跳过", "Thực hiện sau", "Để sau", "Bỏ qua",
    "Không phải bây giờ", "後で", "あとで", "今はしない", "나중에", "지금 안 함",
    "ไว้ทีหลัง", "ไว้ก่อน", "Nanti saja", "Lain kali", "Agora não",
    "Mais tarde", "Ahora no", "Más tarde", "Не сейчас", "Позже",
    "ليس الآن", "لاحقًا", "Plus tard", "Später", "Non ora",
    "अभी नहीं", "बाद में", "Şimdi değil", "Daha sonra", "Nie teraz", "Później",
]

# ★ 用户实测反馈：「有的账号输完就好了，有的新账号还要再点」。
#   新号在输完密码后会多出 1~3 个确认页（服务条款 / 保存密码 / 通行密钥 /
#   「Đừng để tài khoản bị khóa」这种两步验证劝导页 / 开始使用…），
#   不点就停在那一页，判定出来就是「没登上」。所以这里循环往下推。
#
# ★ 实测（2026-09-30 截图）：Google 会按出口 IP 给**越南语**页面，
#   那个页面要点的按钮叫「Thực hiện sau」（以后再说），而且在**折叠以下**，
#   所以既要多语言、也要先滚过去再点。
# ★ 注意：**不要**把 ĐĂNG KÝ（= 注册 2FA）/ 启用两步验证 之类的词放进来，
#   那是「帮用户开启两步验证」，不是我们要做的事。
GOOGLE_ADVANCE_TEXTS = [
    # 中文
    "继续", "下一步", "我同意", "同意", "接受", "确认", "完成", "保存",
    "以后再说", "稍后再说", "跳过", "开始使用", "知道了", "不用了", "我了解",
    # 英文
    "Continue", "Next", "I agree", "Agree", "Accept", "Confirm", "Done",
    "Save", "Not now", "Skip", "Get started", "Got it", "No thanks",
    "Remind me later", "Later", "OK", "Do this later", "Maybe later",
    "Skip for now",
    # 越南语（实测遇到的那个页面）
    "Thực hiện sau", "Để sau", "Tiếp theo", "Tiếp tục", "Đồng ý",
    "Tôi đồng ý", "Bỏ qua", "Xong", "Không phải bây giờ", "Đã hiểu",
    "Chấp nhận", "Lưu",
    # 日语
    "次へ", "続行", "同意する", "スキップ", "完了", "後で", "あとで",
    "今はしない", "わかった", "保存",
    # 韩语
    "다음", "계속", "동의", "건너뛰기", "완료", "나중에", "지금 안 함",
    # 泰语
    "ถัดไป", "ดำเนินการต่อ", "ยอมรับ", "ข้าม", "เสร็จสิ้น", "ตกลง",
    "เข้าใจแล้ว", "ไว้ทีหลัง", "ไว้ก่อน",
    # 印尼语
    "Berikutnya", "Lanjutkan", "Setuju", "Lewati", "Selesai", "Oke",
    "Mengerti", "Nanti saja", "Lain kali",
    # 葡萄牙语 / 西班牙语
    "Próximo", "Avançar", "Continuar", "Aceitar", "Pular", "Concluir",
    "Entendi", "Agora não", "Mais tarde",
    "Siguiente", "Aceptar", "Omitir", "Listo", "Entendido", "Ahora no",
    "Más tarde",
    # 俄语
    "Далее", "Продолжить", "Принять", "Пропустить", "Готово", "Понятно",
    "Не сейчас", "Позже",
    # 阿拉伯语
    "التالي", "متابعة", "أوافق", "تخطي", "تم", "حسنًا", "فهمت",
    "ليس الآن", "لاحقًا",
    # 法语 / 德语 / 意大利语
    "Suivant", "Continuer", "J'accepte", "Ignorer", "Terminé",
    "J'ai compris", "Plus tard",
    "Weiter", "Akzeptieren", "Überspringen", "Fertig", "Verstanden",
    "Später",
    "Avanti", "Continua", "Accetto", "Salta", "Fatto", "Ho capito",
    "Non ora",
    # 印地语 / 土耳其语 / 波兰语
    "अगला", "जारी रखें", "सहमत हूँ", "छोड़ें", "हो गया", "समझ गया",
    "अभी नहीं", "बाद में",
    "İleri", "Devam", "Kabul et", "Atla", "Bitti", "Anladım",
    "Şimdi değil", "Daha sonra",
    "Dalej", "Kontynuuj", "Akceptuję", "Pomiń", "Gotowe", "Rozumiem",
    "Nie teraz", "Później",
]
# ★ 输完密码之后，新号/首次登录 Google 还会再来一页让你确认（"我同意"等），
#   而且那个按钮经常在折叠以下 —— 必须滚动后点。这一步少点一下，
#   结果就是「页面停在那儿、CK 也拿不到」。
GOOGLE_CONFIRM_TEXTS = [
    "我同意", "同意", "接受", "同意并继续", "继续", "继续使用",
    "开始使用", "开始吧", "好的", "确认", "完成", "我知道了",
    "I agree", "Agree", "Accept", "Continue", "Got it", "Done",
    "Get started", "确认并继续",
    "同意する", "同意して続行", "続行", "次へ", "はじめる", "完了",
]

# ★ 用户指出的那个坑：**有的账号输完密码就好了，有的新账号还要再点一下**。
#   新号会弹一堆中转页：「继续 / 我了解 / 知道了」、以及让你补手机号/恢复方式的
#   「以后再说 / 稍后再说 / Not now」。这些都得点掉，否则就卡在那里一直转。
#   注意：**不要**加「允许 / Allow」这类授予权限的词 —— 万一遇到授权页会误授。
#   注意：**不要**加 ĐĂNG KÝ（注册 2FA）—— 那是帮用户开启两步验证，不是我们要的。
#   ↑ 上面 GOOGLE_ADVANCE_TEXTS 已经定义了（多语言），这里不再重复定义，
#     否则第二份会**静默覆盖**第一份（我踩过：补了越南语却完全没生效）。
GOOGLE_EMAIL_SELECTORS = [
    "input#identifierId", "input[type=email][name=identifier]",
    "input[type=email]", "input[name=identifier]",
]
GOOGLE_PWD_SELECTORS = [
    "input[type=password][name=Passwd]", "input[name=Passwd]",
    "input[type=password]",
]


def _visible_first(page, selectors):
    """按选择器顺序找第一个**可见**的元素。"""
    for sel in selectors:
        try:
            loc = page.locator(sel)
            n = loc.count()
            for i in range(min(n, 4)):
                el = loc.nth(i)
                try:
                    if el.is_visible():
                        return el
                except Exception:
                    continue
        except Exception:
            continue
    return None


def _fill_into(page, el, value) -> bool:
    """把文本填进输入框 —— **像真人手打一样**：一个字母一个字母敲。

    ★ 为什么不直接用 `el.fill()`：fill 是**一次性把整个字符串塞进去**，
      在页面上只产生一个 input 事件，任何看按键节奏的检测都能一眼看出来
      （真实人打字不会是 0 毫秒输入 30 个字符）。
      所以这里：点进输入框 -> 清空 -> 逐字符发真实按键 + 随机间隔 + 偶尔停顿。
      万一逐字敲失败（元素被遮挡等），再退回 fill 保证把值填进去。
    """
    try:
        el.click(timeout=3000)
    except Exception:
        try:
            box = el.bounding_box()
            if box:
                human_move_click(page, box["x"] + box["width"] / 2,
                                 box["y"] + box["height"] / 2,
                                 box.get("width"), box.get("height"))
        except Exception:
            pass
    # 先清空（Google 的输入框有时带着上次的值）
    if value:
        try:
            page.keyboard.press("Control+A")
            page.keyboard.press("Delete")
        except Exception:
            pass
    ok = human_type(page, value)
    if ok:
        return True
    try:
        el.fill(value, timeout=5000)
        return True
    except Exception:
        pass
    try:
        page.keyboard.type(value, delay=25)
        return True
    except Exception:
        return False


def _advance_google(page, report=None, rounds: int = 7) -> list:
    """把 Google 登录后多出来的确认页一路点下去（新号常要 1~3 次）。

    返回点过的按钮说明列表。每轮先找按钮；找不到就往下滚一屏再找
    （实测最后那个按钮常在折叠以下）。
    """
    done: list = []

    def _r(**kw):
        if report:
            try:
                report(**kw)
            except Exception:
                pass

    for i in range(max(1, rounds)):
        url = ""
        try:
            url = page.url or ""
        except Exception:
            pass
        if "myaccount.google.com" in url:
            break
        hit = _click_text_anywhere(page, GOOGLE_ADVANCE_TEXTS)
        if not hit:
            # 往下滚一屏再找一次（按钮可能在折叠以下）
            try:
                page.mouse.wheel(0, 700)
            except Exception:
                pass
            page.wait_for_timeout(900)
            hit = _click_text_anywhere(page, GOOGLE_ADVANCE_TEXTS)
        if not hit:
            _r(event={"step": "Google 确认页：没有可点的按钮了",
                      "note": "第 %d 轮，页面 %s" % (i + 1, url[:100])})
            break
        done.append(hit)
        _r(event={"step": "Google 确认页：点了一下", "note": hit})
        page.wait_for_timeout(2600)
    return done


# ---------------- 人手感（逐字敲 + 鼠标先移动过去再点）--------------------
# 目的：`fill()` 是**一次性**塞进去的（只产生 1 个 input 事件、0 毫秒打完 30 个字符），
#       鼠标瞬移 + 正中点下去也不像人。这里都补上：
#       · 逐字符发**真实按键事件**，间隔随机、偶尔停顿（长串输入时人会走神）
#       · 鼠标分多步移过去再点，落点在元素内随机偏一点
# 想关掉：set SLICE_HUMAN=0
import random as _random  # noqa: E402

HUMAN = os.getenv("SLICE_HUMAN", "1") not in ("0", "false", "False", "no")


def _u(a: float, b: float) -> float:
    return _random.uniform(a, b)


def human_type(page, text: str, per_char=(0.05, 0.17),
               pause_chance: float = 0.07, pause=(0.25, 0.75)) -> bool:
    """一个字母一个字母地敲（真实按键事件 + 随机节奏）。全敲完返回 True。"""
    if not text:
        return True
    if not HUMAN:
        try:
            page.keyboard.type(text, delay=25)
            return True
        except Exception:
            return False
    try:
        for ch in text:
            page.keyboard.type(ch, delay=0)      # 发真实 keydown/keypress/input
            time.sleep(_u(*per_char))
            if _random.random() < pause_chance:  # 人会偶尔停一下
                time.sleep(_u(*pause))
        return True
    except Exception:
        return False


def human_move_click(page, x: float, y: float, w=None, h=None) -> bool:
    """鼠标先**分步**移到目标附近（不是瞬移），停一下，再带小抖动点下去。"""
    if not HUMAN:
        try:
            page.mouse.click(x, y)
            return True
        except Exception:
            return False
    try:
        page.mouse.move(x + _u(-35, 35), y + _u(-25, 25), steps=6)
        time.sleep(_u(0.04, 0.12))
        page.mouse.move(x, y, steps=_random.randint(8, 18))
        time.sleep(_u(0.05, 0.18))
        # 落点在元素内偏一点（别永远正中）—— 但别偏出元素，否则会点到邻居
        jx = _u(-min(4.0, max(0.0, (w or 40) * 0.12)),
                min(4.0, max(0.0, (w or 40) * 0.12)))
        jy = _u(-min(3.0, max(0.0, (h or 20) * 0.12)),
                min(3.0, max(0.0, (h or 20) * 0.12)))
        page.mouse.click(x + jx, y + jy)
        return True
    except Exception:
        try:
            page.mouse.click(x, y)
            return True
        except Exception:
            return False


def _dump_clickable(page, limit: int = 14) -> list:
    """把页面上能点、但文案我们没认出来的东西列出来。

    ★ 用途：Google 按出口 IP 换语种（实测碰到越南语，用户说「有时候不是越南语」）。
      认不出来时**别只写一句『没有可点的按钮』** —— 把当时的按钮文案打出来，
      下一条消息直接补进 GOOGLE_ADVANCE_TEXTS 就行，不用再猜。
    """
    js = r"""
    (n) => {
      const out = [];
      const seen = new Set();
      for (const el of document.querySelectorAll(
             'button, a, [role=button], input[type=submit], input[type=button]')) {
        const t = (el.innerText || el.value || el.textContent || '').trim();
        if (!t || t.length > 40 || seen.has(t)) continue;
        const cs = getComputedStyle(el);
        if (cs.visibility === 'hidden' || cs.display === 'none') continue;
        seen.add(t); out.push(t);
        if (out.length >= n) break;
      }
      return out;
    }"""
    got: list = []
    try:
        got += list(page.evaluate(js, max(1, int(limit))) or [])
    except Exception:
        pass
    # ★ iframe 里的按钮也带上 —— 不然失败时我看到的清单是空的，
    #   就又变成「明明有按钮却说没有可点的」。
    try:
        for fr in list(page.frames)[1:]:
            try:
                got += list(fr.evaluate(js, max(1, int(limit))) or [])
            except Exception:
                continue
    except Exception:
        pass
    seen2, out2 = set(), []
    for t in got:
        if t not in seen2:
            seen2.add(t)
            out2.append(t)
    return out2


def ride_out_google_post_login(page, report=None, max_wait: float = 60.0,
                               emails=None) -> dict:
    """输完密码之后：等 Google 自己走完，中途把中转页一路点掉。

    返回 {stopped_because, hit, clicked, url, waited}

    ★ 顺序就是这里的全部要点（我在这里犯过一次大错）：
      先把「继续 / 以后再说」点掉，**再看**是不是已经进到 myaccount 主页面。
      反过来的话 —— Google 的劝导页正好挂在
      `myaccount.google.com/interstitials/twosvrequired`，
      于是 `"myaccount.google.com" in url` 立刻命中、当成「已登录」直接跳出，
      那个「Thực hiện sau」**一次都没点**（用户当场指出来的就是这个）。
    """
    def _r(**kw):
        if report:
            try:
                report(**kw)
            except Exception:
                pass

    hit = ""
    waited = 0.0
    clicked: list = []
    why = "timeout"
    while waited < max_wait:
        page.wait_for_timeout(1500)
        waited += 1.5

        # ① ★★ **先找「以后再说」这类逃生按钮**，再判硬拦截。
        #    为什么顺序这么重要（2026-09-30 用户截图 + 一顿骂）：
        #    myaccount.google.com/interstitials/twosvrequired 那一页正文里
        #    就写着「2-Step Verification」，于是先判拦截的那版**直接收工**、
        #    报「需要人工」，根本没去点页面上那个「Do this later」。
        #    它只是个劝导页，点一下就走。
        which = _click_text_anywhere(page, GOOGLE_ESCAPE_TEXTS)
        if which:
            clicked.append(which)
            _r(step="点掉了「以后再说」这类劝导页", note=which)
            continue

        # ② 明确的错误 / 硬拦截？（这时才是真的过不去）
        hit = _page_has_any(page, GOOGLE_BAD_PASSWORD_TEXTS
                            + GOOGLE_CHALLENGE_TEXTS)
        if hit:
            why = "blocked"
            break

        # ②.5 ★ 2026-10-24：组织策略直接拒绝（「登录设置不符合…两步验证政策」）。
        #      这跟账号密码无关、人工点「重试」也过不去 → 当场收工当死号，
        #      不再等满 60 秒、更不留给人工（用户：“也不跳过运行下一个号”）。
        rej = _page_has_any(page, GOOGLE_REJECTED_TEXTS)
        if rej:
            hit = "拒绝登录：" + rej
            why = "rejected"
            break

        u = ""
        try:
            u = page.url or ""
        except Exception:
            why = "page_gone"
            break

        # ② 先点中转页（包括 myaccount 上的 interstitial）
        which = _click_text_anywhere(page, GOOGLE_ADVANCE_TEXTS)
        # ★ 「选账号」页要点**你自己那行邮箱**（点完「Do this later」之后
        #   Google 会把我们送回 accounts.google.com/ServiceLogin?continue=…，
        #   有时就在那里让你选一次账号）。
        if not which and emails and "accounts.google.com" in u:
            which = _click_text_anywhere(page, list(emails))
        if which:
            clicked.append(which)
            _r(step="中转页又点了一下", note=which)
            continue

        # ③ 真的进到 myaccount 主页面（不是 interstitial）才叫成功
        if "myaccount.google.com" in u and "/interstitials/" not in u:
            why = "signed_in"
            break
        if ("accounts.google.com" not in u
                and "myaccount.google.com" not in u):
            why = "left_login_flow"
            break

    u = ""
    try:
        u = page.url or ""
    except Exception:
        pass
    _r(step="密码已提交，观察结果",
       note="等了 %.1fs，停止原因=%s%s%s" % (
           waited, why,
           ("，命中「%s」" % hit) if hit else "",
           ("，中途点了：%s" % "、".join(clicked)) if clicked else ""))
    return {"stopped_because": why, "hit": hit, "clicked": clicked,
            "url": u, "waited": waited}


def dola_login_in_session(job_id: str, account_key: str, handle: dict,
                          report=None, should_cancel=None,
                          new_tab: bool = True) -> dict:
    """**在同一个浏览器会话里**接着登 dola（用户提的做法）。

    ★ 为什么不让它去导 CK / 再开一个浏览器：
      Google 的 CK 是**分钟级**的，一转手就可能过期；
      而且开两次浏览器又慢。直接在同一个窗口新开一个标签去 dola，
      Google 已经是登录态，点一下就能过 —— 整个流程几十秒内完成。

    返回 {ok, note, cookies, url, screenshot, sessionid}
    """
    def _r(**kw):
        if report:
            try:
                report(**kw)
            except Exception:
                pass

    out = {"ok": False, "note": "", "cookies": [], "url": "",
           "screenshot": "", "sessionid": False}
    context = handle["context"]
    page = None
    try:
        pre = handle.get("dola_page")
        alive = False
        if pre is not None:
            try:
                alive = not pre.is_closed()
            except Exception:
                alive = False
        if alive:
            # ★ 复用**启动时就开好的那个 dola 标签**（用户的做法）：
            #   省掉一次导航，也不用关掉再重开。
            page = pre
            _r(step="切到已经开好的 dola 标签")
            try:
                page.bring_to_front()
            except Exception:
                pass
            try:
                cur = page.url or ""
            except Exception:
                cur = ""
            if "dola.com" not in cur:
                page.goto(DOLA_HOME, timeout=60000,
                          wait_until="domcontentloaded")
            else:
                page.reload(timeout=60000, wait_until="domcontentloaded")
        elif new_tab:
            _r(step="新开一个标签，直接去 dola")
            page = _new_page_with_retry(context)
            page.goto(DOLA_HOME, timeout=60000, wait_until="domcontentloaded")
        else:
            page = handle["page"]
            page.goto(DOLA_HOME, timeout=60000, wait_until="domcontentloaded")
        handle["page"] = page
        try:
            tidy_extra_tabs(handle.get("cdp") or "", keep_host="dola.com")
        except Exception:
            pass
        _r(event={"step": "已打开 dola", "note": page.url or DOLA_HOME})
    except Exception as exc:
        out["note"] = "打开 dola 失败：%s: %s" % (type(exc).__name__, exc)
        return out

    deadline = time.time() + LOGIN_TIMEOUT_SEC
    consent_tries = google_tries = login_tries = chooser_tries = 0
    confirm_tries = 0
    last_snap = {}
    while time.time() < deadline:
        if should_cancel and should_cancel():
            out["note"] = "已取消"
            return out
        if _sessionid_present(context):
            # ★ 拿到 sessionid 不等于能用 —— dola 登录回来后常常还会弹一个
            #   「确认你的年龄 / 已满18周岁」的框，不点「确认」就一直挡在那儿。
            #   所以先把它点掉再退出。
            for _ in range(4):
                if not _click_text_anywhere(page, DOLA_CONFIRM_TEXTS):
                    break
                page.wait_for_timeout(1500)
            break
        last_snap = _snapshot(page, job_id, "dola")
        body = last_snap.get("body") or ""

        if consent_tries < 6 and any(t in body for t in CONSENT_TEXTS):
            consent_tries += 1
            note = _click_text_anywhere(page, CONSENT_TEXTS)
            if note:
                _r(event={"step": "关闭 Cookie 提示", "note": note})
                page.wait_for_timeout(1500)
                continue

        # ① dola 自己的弹窗（确认年龄那种）—— 优先点掉，否则后面全被它挡着。
        #   ★ 只在页面上真出现「年龄确认」字样时才点，免得误点页面上别的「确认」。
        if confirm_tries < 12 and any(m in body for m in DOLA_AGE_MARKERS):
            note = _click_text_anywhere(page, DOLA_CONFIRM_TEXTS)
            if note:
                confirm_tries += 1
                _r(event={"step": "点了 dola 的「确认年龄」弹窗", "note": note})
                page.wait_for_timeout(2000)
                continue

        # ⓿ ★ 只要已经跳到 **Google 自己那一侧**（选账号页 / OAuth 授权页 /
        #   myaccount 上的各种 interstitial），就往下点 —— 先点「继续」类的按钮
        #   （多语种，含越南语「Tiếp tục」），再点**你自己那行邮箱**。
        #   用户截图那次就是卡在这个授权页上：循环里以前只用
        #   GOOGLE_TEXTS / LOGIN_ENTRY_TEXTS / CHOOSER_ADVANCE_TEXTS，
        #   而「Tiếp tục」只在 GOOGLE_ADVANCE_TEXTS 里 —— 永远不点。
        #   ★ myaccount 也要算进来：那张「Don't get locked out」就在 myaccount 上。
        if ("accounts.google.com" in (last_snap.get("url") or "")
                or "myaccount.google.com" in (last_snap.get("url") or "")):
            which = (_click_text_anywhere(page, GOOGLE_ESCAPE_TEXTS)
                     or _click_text_anywhere(page, GOOGLE_ADVANCE_TEXTS)
                     or _click_text_anywhere(page, [account_key]))
            if not which and google_tries < 24:
                which = _click_text_anywhere(page, CHOOSER_ADVANCE_TEXTS)
            if which:
                google_tries += 1
                _r(event={"step": "Google 那一侧往下点（选账号/授权页）",
                          "note": which
                                  + ("（这是 dola 要授权的页）"
                                     if any(m in (last_snap.get("body_head") or "")
                                            for m in GOOGLE_CONSENT_MARKERS)
                                     else "")})
                page.wait_for_timeout(2500)
                continue

        # ① 浮层里的「Google 登录」
        if google_tries < 20:
            note = _click_text_anywhere(page, GOOGLE_TEXTS)
            if note:
                google_tries += 1
                _r(event={"step": "点击 Google 登录", "note": note})
                page.wait_for_timeout(3000)
                continue
        # ② dola 头部的「登录」入口
        if login_tries < 20:
            note = _click_text_anywhere(page, LOGIN_ENTRY_TEXTS)
            if note:
                login_tries += 1
                _r(event={"step": "点击登录入口", "note": note})
                page.wait_for_timeout(2500)
                continue
        # ③ Google 的「选账号」页 —— 就点**你自己那行邮箱**
        if google_tries >= 1 and chooser_tries < 24:
            note = _click_text_anywhere(page, [account_key])
            if note:
                chooser_tries += 1
                _r(event={"step": "选了 Google 账号", "note": note})
                page.wait_for_timeout(2500)
                continue
            if chooser_tries < 10:
                note = _click_text_anywhere(page, CHOOSER_ADVANCE_TEXTS)
                if note:
                    chooser_tries += 1
                    _r(event={"step": "选账号页上的按钮", "note": note})
                    page.wait_for_timeout(2500)
                    continue
        page.wait_for_timeout(int(POLL_INTERVAL_SEC * 1000))

    sid = _sessionid_present(context)
    out["sessionid"] = bool(sid)
    last_snap = _snapshot(page, job_id, "dola-done")
    out["url"] = last_snap.get("url") or ""
    out["screenshot"] = last_snap.get("screenshot") or ""
    cookies = _cookies_quietly(context, SESSIONID_URL)
    out["cookies"] = cookies
    if sid:
        out["ok"] = True
        out["note"] = ("同一个窗口直接登 dola 成功，dola 域下 %d 条 cookie"
                       % len(cookies))
    else:
        out["note"] = ("在同一个窗口里没等到 sessionid（%s）；页面 %s"
                       % (SESSIONID_NAME, (out["url"] or "?")[:120]))
    return out


def _click_facebook_entry(page) -> bool:
    """优先语义定位；兼容登录弹窗没有文字的第四个圆形图标。"""
    for selector in ('button[aria-label*="facebook" i]',
                     '[role="button"][aria-label*="facebook" i]',
                     'button:has(img[alt*="facebook" i])',
                     'button:has(svg use[href*="facebook" i])',
                     'a[href*="facebook.com"]'):
        matches = page.locator(selector)
        for i in range(matches.count()):
            if matches.nth(i).is_visible():
                matches.nth(i).click(timeout=3000)
                return True
    if _click_text_anywhere(page, ["Continue with Facebook", "Facebook 登录",
                                   "使用 Facebook 登录", "Facebook"]):
        return True
    # 无文字图标布局：Google 按钮下方同一行恰好四个圆形入口。
    # 不按整个页面的按钮序号点击，布局不符时交给诊断而非误点。
    buttons = page.locator('button, [role="button"], a')
    google_boxes = []
    circles = []
    for i in range(buttons.count()):
        item = buttons.nth(i)
        if not item.is_visible():
            continue
        box = item.bounding_box()
        if not box:
            continue
        if 'google' in (item.inner_text() or '').lower():
            google_boxes.append(box)
        if 30 <= box['width'] <= 65 and 30 <= box['height'] <= 65:
            circles.append((item, box))
    for google in google_boxes:
        row = [(item, box) for item, box in circles
               if google['y'] + google['height'] < box['y'] < google['y'] + google['height'] + 160
               and google['x'] <= box['x'] <= google['x'] + google['width']]
        if len(row) == 4 and max(b['y'] for _, b in row) - min(b['y'] for _, b in row) < 8:
            sorted(row, key=lambda pair: pair[1]['x'])[-1][0].click(timeout=3000)
            return True
    # 部分版本圆形入口是 div/span，既不是 button 也没有 role。
    # 在 Google 登录按钮下方限定四个圆形入口，点击第四个的可见中心。
    point = page.evaluate(r"""() => {
      const visible = el => {
        const r = el.getBoundingClientRect(), s = getComputedStyle(el);
        return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
      };
      const nodes = [...document.querySelectorAll('button,a,div,span')].filter(visible);
      const google = nodes.filter(el => {
        const r = el.getBoundingClientRect(), text = (el.innerText || '').trim();
        return /google/i.test(text) && text.length < 65 && r.width > 150 && r.height >= 35 && r.height <= 85;
      });
      for (const g of google) {
        const gr = g.getBoundingClientRect();
        const circles = [];
        for (const el of nodes) {
          const r = el.getBoundingClientRect(), s = getComputedStyle(el);
          if (r.width < 30 || r.width > 65 || r.height < 30 || r.height > 65) continue;
          if (Math.abs(r.width-r.height) > 8 || r.top <= gr.bottom || r.top > gr.bottom+160) continue;
          if (r.left < gr.left || r.right > gr.right+3) continue;
          if (parseFloat(s.borderRadius) < r.width*0.35 && !s.borderRadius.includes('%')) continue;
          if (!el.querySelector('svg,img') && !el.matches('button,a,[role=button]')) continue;
          if (circles.some(c => Math.abs(c.x-r.left)<3 && Math.abs(c.y-r.top)<3)) continue;
          circles.push({x:r.left,y:r.top,w:r.width,h:r.height});
        }
        if (circles.length !== 4 || Math.max(...circles.map(c=>c.y))-Math.min(...circles.map(c=>c.y))>8) continue;
        circles.sort((a,b)=>a.x-b.x);
        const f=circles[3], x=f.x+f.w/2, y=f.y+f.h/2;
        const hit=document.elementFromPoint(x,y);
        if (!hit) continue;
        const r=hit.getBoundingClientRect();
        if (r.width>65 || r.height>65) continue;
        return {x,y};
      }
      return null;
    }""")
    if point:
        page.mouse.click(point['x'], point['y'])
        return True
    return False


def _inject_facebook_ck(context, page, cookies: list) -> dict:
    """校验目标页面的 cookie jar，必要时通过该页面 CDP 会话补注入。"""
    expected = {c['name']: c['value'] for c in cookies}
    result = {"ok": False, "total": len(expected), "verified": 0,
              "missing_names": [], "method": "page_cdp", "error_type": ""}
    session = None
    try:
        session = context.new_cdp_session(page)
        # 与扩展导入语义一致：只清 Facebook 旧 Cookie，保留 Dola 回调会话。
        existing = session.send('Network.getCookies',
                                {'urls': ['https://www.facebook.com/', 'https://m.facebook.com/']}).get('cookies', [])
        for cookie in existing:
            domain = cookie.get('domain', '')
            if domain.lstrip('.') == 'facebook.com' or domain.endswith('.facebook.com'):
                session.send('Network.deleteCookies', {'name': cookie['name'],
                             'domain': domain, 'path': cookie.get('path', '/')})
        # 清理、写入、回读都使用授权目标页面的同一个 CDP 会话。
        # 避免 BrowserContext 的默认 Cookie 存储与原生 InPrivate 不一致。
        session.send('Network.setCookies', {'cookies': cookies})
        def verify():
            rows = session.send('Network.getCookies',
                                {'urls': ['https://www.facebook.com/']}).get('cookies', [])
            actual = {c['name']: c['value'] for c in rows}
            missing = [name for name, value in expected.items() if actual.get(name) != value]
            result.update(verified=len(expected) - len(missing), missing_names=missing)
            return not missing
        result['ok'] = verify() and bool(expected.get('c_user') and expected.get('xs'))
        return result
    except Exception as exc:
        result['error_type'] = type(exc).__name__
        return result
    finally:
        if session:
            try:
                session.detach()
            except Exception:
                pass


def _reload_facebook_oauth(page) -> dict:
    """仅记录请求是否携带关键 Cookie 和浏览器阻止原因，不记录凭据值。"""
    result = {'request_observed': False, 'key_names_sent': [], 'blocked_names': [], 'blocked_reasons': [],
              'key_names_retained_after_response': []}
    session = page.context.new_cdp_session(page)
    ids = set()
    extras = {}
    def request(event):
        host = urlparse(event.get('request', {}).get('url', '')).hostname or ''
        if event.get('type') == 'Document' and (host == 'facebook.com' or host.endswith('.facebook.com')):
            ids.add(event['requestId'])
    def extra(event):
        # 只保留无敏感值的诊断，绝不保存整个请求头或 cookie 对象。
        sent, blocked, reasons = set(), set(), set()
        for item in event.get('associatedCookies', []):
            name = item.get('cookie', {}).get('name', '')
            why = item.get('blockedReasons', [])
            if why:
                blocked.add(name)
                reasons.update(why)
            elif name in ('c_user', 'xs'):
                sent.add(name)
        extras[event['requestId']] = (sent, blocked, reasons)
    try:
        session.send('Network.enable')
        session.on('Network.requestWillBeSent', request)
        session.on('Network.requestWillBeSentExtraInfo', extra)
        page.reload(timeout=60000, wait_until='domcontentloaded')
        if not page.is_closed():
            page.wait_for_timeout(300)
        result['request_observed'] = bool(ids)
        sent, blocked, reasons = set(), set(), set()
        for request_id in ids:
            found = extras.get(request_id)
            if found:
                sent.update(found[0]); blocked.update(found[1]); reasons.update(found[2])
        result.update(key_names_sent=sorted(sent), blocked_names=sorted(blocked), blocked_reasons=sorted(reasons))
        if not page.is_closed():
            rows = session.send('Network.getCookies', {'urls': ['https://www.facebook.com/']}).get('cookies', [])
            result['key_names_retained_after_response'] = sorted({c['name'] for c in rows if c.get('name') in ('c_user', 'xs')})
        return result
    finally:
        try:
            session.detach()
        except Exception:
            pass


def _facebook_token_identity(context, token: str, uid: str) -> dict:
    """Token 按扩展的 /me 用法核对身份，绝不拼进 URL 或诊断信息。"""
    if not token:
        return {'state': 'absent', 'uid_match': None}
    try:
        response = context.request.get('https://graph.facebook.com/me?fields=id',
                                       headers={'Authorization': 'Bearer ' + token},
                                       timeout=15000)
        data = response.json()
        if response.status == 200 and isinstance(data, dict) and data.get('id'):
            match = str(data['id']) == str(uid)
            return {'state': 'valid' if match else 'uid_mismatch', 'uid_match': match}
        error = data.get('error', {}) if isinstance(data, dict) else {}
        return {'state': 'invalid' if error.get('code') == 190 else 'unavailable',
                'uid_match': None}
    except Exception:
        return {'state': 'unavailable', 'uid_match': None}


def _facebook_totp(secret: str, timestamp=None) -> str:
    normalized = re.sub(r'[\s-]', '', secret).upper().rstrip('=')
    key = base64.b32decode(normalized + '=' * (-len(normalized) % 8))
    counter = int(time.time() if timestamp is None else timestamp) // 30
    digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = digest[-1] & 15
    value = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7fffffff
    return '%06d' % (value % 1000000)


# ---- ★★ Facebook 界面语言**不固定**（2026-10-13 用户："他的语言不是固定的哈"）----
#   同一个程序，账号/出口 IP 不同，Facebook 可能给法语、越南语、泰语、印尼语…
#   （实测见过法语同意页、越南语按钮）。所以下面每组词表都必须够全 ——
#   少一个语言就是"按钮找不着 → 白跑一次登录"。
#   只放**按钮/短语**，不放整句（整句各语言差异太大，维护不起）。
FB_ALLOW_ALL_COOKIES_TEXTS = [
    # 同意弹窗里"允许所有 cookie"那个按钮（用户截图里就是它，法语版）
    "Allow all cookies", "Allow All Cookies", "Accept all cookies",
    "Allow all", "Accept all", "Accept all cookies and continue",
    "Autoriser tous les cookies", "Tout autoriser", "Accepter tous les cookies",
    "Todos los cookies", "Permitir todas las cookies", "Aceptar todas las cookies",
    "Permitir todas", "Aceptar todo", "Aceptar todas",
    "Alle Cookies erlauben", "Alle akzeptieren", "Alle Cookies zulassen",
    "Consenti tutti i cookie", "Accetta tutti i cookie", "Accetta tutto",
    "Permitir todos os cookies", "Aceitar todos os cookies", "Aceitar tudo",
    "Alle cookies toestaan", "Alles accepteren",
    "Tüm çerezleri kabul et", "Tümünü kabul et", "Tüm çerezlere izin ver",
    "Принять все файлы cookie", "Разрешить все файлы cookie", "Принять все",
    "Прийняти всі файли cookie",
    "Zezwól na wszystkie pliki cookie", "Zaakceptuj wszystkie",
    "Povolit všechny soubory cookie", "Povoliť všetky súbory cookie",
    "Tillåt alla cookies", "Acceptera alla",
    "Tillat alle informasjonskapsler", "Godta alle",
    "Tillad alle cookies", "Acceptér alle",
    "Salli kaikki evästeet", "Hyväksy kaikki",
    "Izinkan semua cookie", "Terima semua", "Benarkan semua kuki",
    "Cho phép tất cả cookie", "Chấp nhận tất cả cookie", "Cho phép tất cả",
    "อนุญาตคุกกี้ทั้งหมด", "ยอมรับทั้งหมด",
    "すべての Cookie を許可", "すべて許可", "すべて同意",
    "모든 쿠키 허용", "모두 허용",
    "允许所有 Cookie", "允许全部", "全部允许", "接受全部", "允许所有",
    "允許所有 Cookie", "允許全部", "全部允許",
    "السماح بجميع ملفات تعريف الارتباط", "قبول الكل",
    "אפשר את כל קובצי ה-Cookie",
    "सभी कुकीज़ की अनुमति दें",
    "Να επιτρέπονται όλα τα cookies",
    "Permite toate cookie-urile", "Összes cookie engedélyezése",
    "Разрешаване на всички бисквитки", "Dopusti sve kolačiće",
]
# "继续/下一步/确认" 这一类（2FA 页、登录页、授权页都用得上）
FB_CONTINUE_TEXTS = [
    "Continue", "Next", "Submit", "Confirm", "Send", "OK", "Allow",
    "继续", "繼續", "下一步", "确认", "確認", "提交", "确定", "允许", "允許",
    "Continuer", "Suivant", "Confirmer", "Envoyer", "Valider", "Autoriser",
    "Continuar", "Siguiente", "Confirmar", "Enviar", "Permitir",
    "Próximo", "Continuar", "Confirmar", "Enviar",
    "Weiter", "Bestätigen", "Senden", "Erlauben",
    "Continua", "Avanti", "Conferma", "Invia", "Consenti",
    "Doorgaan", "Volgende", "Bevestigen", "Verzenden", "Toestaan",
    "Devam", "Devam et", "İleri", "Onayla", "Gönder", "İzin ver",
    "Продолжить", "Далее", "Подтвердить", "Отправить", "Разрешить",
    "Tiếp tục", "Tiếp", "Xác nhận", "Gửi", "Cho phép",
    "ดำเนินการต่อ", "ต่อไป", "ถัดไป", "ยืนยัน", "อนุญาต", "ยอมรัม",
    "続行", "次へ", "確認", "送信", "許可",
    "계속", "다음", "확인", "보내기", "허용",
    "Lanjutkan", "Berikutnya", "Konfirmasi", "Kirim",
    "Kontynuuj", "Dalej", "Potwierdź", "Wyślij", "Zezwól",
    "متابعة", "التالي", "تأكيد", "إرسال",
    "Fortsätt", "Nästa", "Bekräfta",
    "Fortsett", "Neste", "Bekreft",
    "Fortsæt", "Næste", "Bekræft",
    "Jatka", "Seuraava", "Vahvista",
    "Συνέχεια", "Επόμενο",
    "Continuă", "Următorul",
    "Tovább", "Megerősítés",
    "Pokračovat", "Další",
    "Напред", "Потвърди",
    "Nastavi", "Dalje",
    # ★ 2026-10-13（用户实拍：2FA 页是印地语，我原来这张表里**没有印地语**）：
    #   2FA/授权页的按钮文字就是本地语言。这里补南亚/东南亚/中东一批 ——
    #   这张表只用于**完全相等**匹配，所以放多少都安全（不会误点别的东西）。
    "जारी रखें", "जारी रखें।", "आगे बढ़ें", "सबमिट करें", "पुष्टि करें",
    "सुरू ठेवा", "पुढे",
    "આગળ વધો", "ચાલુ રાખો",
    "চালিয়ে যান", "পরবর্তী",
    "ਜਾਰੀ ਰੱਖੋ", "ਅੱਗੇ",
    "தொடரவும்", "அடுத்து",
    "కొనసాగించు", "తరువాత",
    "ಮುಂದುವರಿಸಿ", "ಮುಂದೆ",
    "തുടരുക", "അടുത്തത്",
    "ඉදිරියට", "දිගටම",
    "जारी राख्नुहोस्", "अर्को",
    "ဆက်လုပ်ပါ", "ရှေ့သို့",
    "បន្ត", "បន្ទាប់",
    "ادامه", "تأیید کردن",
    "המשך", "אישור",
    "ይቀጥሉ", "ቀጣይ",
]
# 账号密码页的"登录"按钮
FB_LOGIN_BUTTON_TEXTS = [
    "Log in", "Log In", "Login", "Sign in", "Sign In", "Log into Facebook",
    "登录", "登入", "Se connecter", "Connexion",
    "Iniciar sesión", "Entrar", "Iniciar sessão",
    "Anmelden", "Einloggen", "Accedi", "Entra", "Inloggen",
    "Giriş yap", "Giriş Yap", "Войти", "Đăng nhập", "เข้าสู่ระบบ",
    "ログイン", "로그인", "Masuk", "Zaloguj się", "تسجيل الدخول",
    "Logga in", "Logg inn", "Log ind", "Kirjaudu sisään",
    "Σύνδεση", "Conectare", "Bejelentkezés", "Přihlásit se",
    "Prihlásiť sa", "Prijava", "Влизане", "התחברות", "लॉग इन करें",
]
# "密码不对"这类提示（多语言）—— 认出来就别再重复提交
FB_BAD_PASSWORD_TEXTS = [
    "Incorrect password", "Wrong password", "The password you entered is incorrect",
    "密码不正确", "密碼不正確", "密码错误",
    "Mot de passe incorrect", "Mot de passe erroné",
    "Contraseña incorrecta", "Senha incorreta", "Password errata",
    "Falsches Passwort", "Onjuist wachtwoord",
    "Şifre yanlış", "Неверный пароль", "Mật khẩu không đúng",
    "รหัสผ่านไม่ถูกต้อง", "パスワードが正しくありません", "비밀번호가 잘못되었습니다",
    "Kata sandi salah", "Nieprawidłowe hasło", "كلمة السر غير صحيحة",
]
# 同意弹窗的判定：URL 里带这段，或页面上有"同意/必须的 cookie"这类字样
FB_CONSENT_URL_MARKERS = ("/privacy/consent", "cookie_choice", "cookie-consent")

# ★ 授权页那个"继续/允许"按钮的**包含匹配**专用小词表。
#   这里**故意只放 10 个短而准的词**（2026-10-13 教训）：
#   我一度把这个按钮换成上百词的大表 + 包含匹配，结果在 Facebook 授权页上
#   会命中别的元素（"继续使用 Facebook"、菜单项、返回…）→ 授权被取消 →
#   弹回 dola → 又点登录，表现就是"点登录→弹回→再点登录"死循环。
#   大表只能用于**完全相等**匹配（见下面的用法）。
FB_OAUTH_CONFIRM_LOOSE_TEXTS = [
    "Continue", "Continuer", "继续", "繼續", "Continuar",
    "Tiếp tục", "続行", "允许", "Allow", "Autoriser",
]

# ★ 2FA 输入框的**已知特征**（只当线索用，不再是唯一判据）。
#   Facebook 各版本写法不一，历史上见过 approvals_code / verification_code /
#   code / autocomplete=one-time-code / 什么都没有。
_FB_2FA_INPUT = ('input[name="approvals_code"], input[name="verification_code"], '
                 'input[name="code"], input[autocomplete="one-time-code"], '
                 '#approvals_code')
_FB_2FA_MAX_SUBMITS = 3
FB_2FA_MAX_SUBMITS = _FB_2FA_MAX_SUBMITS   # 不带下划线的别名（门禁/外部探针在用它）

# ★★ 2026-10-13 真机事故（用户："控制面板都能获取到这个登录码，自动跑就获取不到了吗？？"）：
#   那个页面是 https://www.facebook.com/two_step_verification/two_factor/?encrypted_context=…
#   验证码框**不一定带 name/id/autocomplete**，我原来那套
#   "input[name=approvals_code]" 选择器在真机上匹配不到 → 循环里判断成
#   "还没出现验证码框" → 一直 continue 等到超时 → 自动跑永远不填码。
#   所以改成**结构化识别**：先认 URL，再按属性/特征挑框，最后才敢用"页面上就这一个输入框"。
_FB_2FA_URL_MARKERS = ("/two_step", "/two_factor", "/checkpoint", "/recover",
                       "/login/device-based", "/save-device")
_FB_2FA_HINT_NAMES = ("approvals_code", "verification_code", "code", "otp",
                      "one_time_code", "security_code", "approvalscode")
_FB_2FA_HINT_AUTOCOMPLETE = ("one-time-code", "otp")
# 明显不是验证码框的：账号 / 密码 / 搜索 / 勾选框…
_FB_NOT_2FA_TYPES = ("hidden", "password", "email", "checkbox", "radio",
                     "submit", "button", "reset", "file", "image", "range",
                     "color", "date", "time", "month", "week", "datetime-local")
_FB_NOT_2FA_NAMES = ("email", "pass", "password", "username", "login", "q",
                     "search", "email_or_phone")


def _is_fb_verify_url(url) -> bool:
    """这个地址是不是 Facebook 的"身份验证/2FA"页。"""
    u = str(url or "").lower()
    return any(m in u for m in _FB_2FA_URL_MARKERS)


def _fb_totp_window(now=None) -> int:
    """当前的 30 秒 TOTP 窗口序号（用来判断该不该换个新码再试）。"""
    return int((time.time() if now is None else now) // 30)


def _facebook_has_2fa(rec: dict) -> bool:
    return bool(rec.get('two_factor_secret') or rec.get('two_factor_code'))


def _facebook_2fa_due(rec: dict, attempts: int, last_window) -> bool:
    """现在还该不该再自动提交一次 2FA。

    ★ 全自动的要求（用户 2026-10-13）：出现 2FA 就自动取码、自动填，
      不要停下来等人。但也不能无脑刷 —— 同一个码反复提交会被 Facebook 当风控：
        · 静态验证码（发货只给 6 位码，不会变）：只提交一次；
        · 真正的密钥：等**下一个 30 秒窗口**（换新码）再试，最多 3 次。
    """
    if attempts <= 0:
        return True
    if not rec.get('two_factor_secret'):
        return False
    if attempts >= _FB_2FA_MAX_SUBMITS:
        return False
    return _fb_totp_window() != last_window


_FB_CONSENT_PROBE_JS = r"""
(texts) => {
  const norm = s => (s || '').replace(/\s+/g, ' ').trim();
  const want = new Set(texts);
  const nodes = document.querySelectorAll('button, div[role=button], a, span[role=button]');
  for (const el of nodes) {
    const t = norm(el.innerText || el.textContent);
    if (t && want.has(t)) return {text: t};
  }
  return null;
}
"""

_FB_CONSENT_SCROLL_JS = r"""
(texts) => {
  // ★ 弹窗里的正文是可以滚动的，而"允许所有 cookie"按钮在最下面 ——
  //   用户实测："要滑到最下面点这个按钮"。不先滚到底经常点不到。
  const norm = s => (s || '').replace(/\s+/g, ' ').trim();
  const want = new Set(texts);
  let el = null;
  for (const node of document.querySelectorAll('button, div[role=button], a, span[role=button]')) {
    const t = norm(node.innerText || node.textContent);
    if (t && want.has(t)) { el = node; break; }
  }
  if (!el) return null;
  let scrolled = false;
  let node = el.parentElement;
  while (node && node !== document.body) {
    let style = null;
    try { style = getComputedStyle(node); } catch (e) { style = null; }
    const overflowY = style ? style.overflowY : '';
    if (node.scrollHeight > node.clientHeight + 20 &&
        ['auto', 'scroll', 'overlay'].indexOf(overflowY) >= 0) {
      node.scrollTop = node.scrollHeight;
      scrolled = true;
      break;
    }
    node = node.parentElement;
  }
  try { el.scrollIntoView({block: 'center'}); } catch (e) {}
  return {text: norm(el.innerText || el.textContent), scrolled: scrolled};
}
"""


def _fb_page_has_password(page) -> bool:
    """页面上有没有可见的密码框（有 = 这是登录页，不是那种"只剩同意弹窗"的页）。"""
    try:
        loc = page.locator('input[type=password], input[name=pass]')
        total = int(loc.count() or 0)
    except Exception:
        return False
    for i in range(min(total, 5)):
        try:
            if loc.nth(i).is_visible():
                return True
        except Exception:
            continue
    return False


def _facebook_accept_cookie_consent(page) -> str | None:
    """把 Facebook 的 Cookie 同意弹窗点掉；返回点到的按钮文字，没点到返回 None。

    ★ 为什么要它（用户 2026-10-13 截图）：
      Facebook 登出态首次访问会弹同意层，**它盖在整页上面** —— 不点掉，
      后面找登录框/授权按钮要么找不到、要么点不动。
    ★ "有时候要滑到最下面点这个按钮"：按钮在弹窗底部，
      所以先把它所在的滚动容器滚到底，再点。
    ★ 语言不固定（用户："全世界的任何一个语言都有可能"）：
      ① 先按约 50 种语言的词表**完全相等**匹配；
      ② 词表漏了那种语言时，退回**纯结构**判据 —— 弹层里那个"实心底色的主按钮"
         就是"允许所有 cookie"（另一个是白底次要按钮），一个字都不用认。
    """
    try:
        probe = page.evaluate(_FB_CONSENT_PROBE_JS,
                              list(FB_ALLOW_ALL_COOKIES_TEXTS))
    except Exception:
        probe = None
    if probe:
        try:
            page.evaluate(_FB_CONSENT_SCROLL_JS, list(FB_ALLOW_ALL_COOKIES_TEXTS))
            page.wait_for_timeout(300)
        except Exception:
            pass
        hit = _click_text_anywhere(page, FB_ALLOW_ALL_COOKIES_TEXTS)
        if not hit:
            hit = _click_in_frames(page, FB_ALLOW_ALL_COOKIES_TEXTS)
        if hit:
            return hit
    # ★ 结构兜底：必须先确认"页面上真的有一个可见弹层"，
    #   而且**不是登录页**（否则会把登录页那个实心蓝按钮当成同意按钮点下去）。
    if _fb_page_has_password(page):
        return None
    try:
        overlay = page.evaluate(_FB_OVERLAY_BTNS_JS)
    except Exception:
        return None
    if not overlay:
        return None
    pick = _pick_submit_button([], overlay)
    if pick is None or not _bg_is_filled(pick.get("bg")):
        return None
    try:
        human_move_click(page, pick["x"], pick["y"], pick.get("w"), pick.get("h"))
    except Exception:
        return None
    return "弹层里的实心主按钮「%s」" % str(pick.get("text"))[:20]


_FB_INPUT_ATTRS = (("type", "type"), ("name", "name"), ("id", "id"),
                   ("autocomplete", "autocomplete"), ("inputmode", "inputmode"),
                   ("maxlength", "maxlength"), ("aria", "aria-label"))


def _fb_visible_inputs(page, limit: int = 30) -> list:
    """页面上可见的输入框 + 关键属性。

    **读不到属性就记 None**：离线假页面（探针/门禁）走这条，此时按"不知道"处理。
    """
    out = []
    try:
        items = page.locator("input, textarea")
        total = int(items.count() or 0)
    except Exception:
        return out
    for i in range(min(total, limit)):
        el = items.nth(i)
        try:
            if not el.is_visible():
                continue
        except Exception:
            continue
        attrs = {"index": i}
        for key, attr in _FB_INPUT_ATTRS:
            try:
                attrs[key] = el.get_attribute(attr) or ""
            except Exception:
                attrs[key] = None
        out.append(attrs)
    return out


def _fb_dump_inputs(items) -> str:
    """把"页面上有哪些输入框"写成一行 —— 远程排错全靠它（用户贴给我就能定位）。"""
    if not items:
        return "（没有可见输入框）"
    bits = []
    for a in list(items)[:8]:
        bits.append("#%s type=%s name=%s id=%s ac=%s maxlen=%s"
                    % (a.get("index"),
                       "?" if a.get("type") is None else (a.get("type") or "-"),
                       a.get("name") or "-", a.get("id") or "-",
                       a.get("autocomplete") or "-", a.get("maxlength") or "-"))
    return "；".join(bits)


def _fb_input_looks_wrong(a: dict) -> bool:
    """这个框明显不是验证码框（账号/密码/搜索…）。**属性读不到时不算 wrong**。"""
    if (a.get("type") or "").lower() in _FB_NOT_2FA_TYPES:
        return True
    n = (a.get("name") or "").lower()
    if n in _FB_NOT_2FA_NAMES:
        return True
    if (a.get("autocomplete") or "").lower() in ("username", "current-password",
                                                   "new-password", "email"):
        return True
    i = (a.get("id") or "").lower()
    return any(k in i for k in ("email", "pass", "login", "search"))


def _fb_input_looks_like_code(a: dict) -> bool:
    n = (a.get("name") or "").lower()
    if n in _FB_2FA_HINT_NAMES or "code" in n or "otp" in n:
        return True
    if (a.get("autocomplete") or "").lower() in _FB_2FA_HINT_AUTOCOMPLETE:
        return True
    if (a.get("inputmode") or "").lower() in ("numeric", "tel"):
        return True
    if (a.get("maxlength") or "") in ("6", "7", "8"):
        return True
    i = (a.get("id") or "").lower()
    return "code" in i or "otp" in i


def _pick_code_field(items):
    """从"可见输入框清单"里挑出该填验证码的那个；**拿不准返回 None**。

    宁可不填也不能把码填进密码框（那会把一次花钱买的号直接搞死）。
    """
    items = list(items or [])
    if not items:
        return None
    cands = [a for a in items if not _fb_input_looks_wrong(a)]
    if not cands:
        return None
    good = [a for a in cands if _fb_input_looks_like_code(a)]
    if good:
        def rank(a):
            n = (a.get("name") or "").lower()
            if n in ("approvals_code", "code", "verification_code"):
                return 0
            if (a.get("autocomplete") or "").lower() == "one-time-code":
                return 1
            return 2
        good.sort(key=rank)
        return good[0]
    if len(cands) == 1:
        # 身份验证页常常就这一个框、什么属性都没有 —— 那就用它。
        return cands[0]
    return None


def _facebook_2fa_field(page):
    return _pick_code_field(_fb_visible_inputs(page))


# ★★ 提交按钮：**一个字都不看文字**（用户 2026-10-13："语言不是固定的，
#   全世界的任何一个语言都有可能"）。结构判据：
#     ① 填完验证码之后**从灰变亮**的那个按钮 —— 最准（"没填码时它不可点"是普遍设计）；
#     ② 实心底色的主按钮（FB 主按钮是实心蓝；"换一种方式"那种是白底/透明）；
#     ③ 剩下的按文档顺序取靠前的。
#   拿不准就**不点**（交给"回车"和上一招），绝不乱点 —— 乱点会把一次花钱买的号搞死。
_FB_BTNS_JS = r"""
(index) => {
  const norm = s => (s || '').replace(/\s+/g, ' ').trim();
  const vis = el => {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    let st = null;
    try { st = getComputedStyle(el); } catch (e) { st = null; }
    if (st && (st.visibility === 'hidden' || st.display === 'none')) return false;
    return true;
  };
  let box = null;
  if (index >= 0) {
    const nodes = document.querySelectorAll('input, textarea');
    const el = nodes[index];
    if (el) {
      box = el.closest('form');
      if (!box) {
        box = el.parentElement;
        for (let up = 0; up < 3 && box && box.parentElement; up++) box = box.parentElement;
      }
    }
  }
  if (!box) box = document;
  const out = [];
  const cands = box.querySelectorAll('button, div[role=button], input[type=submit], input[type=button], a[role=button], span[role=button]');
  let k = 0;
  for (const node of cands) {
    if (!vis(node)) continue;
    const r = node.getBoundingClientRect();
    let st = null;
    try { st = getComputedStyle(node); } catch (e) { st = null; }
    out.push({
      i: k,
      x: r.left + r.width / 2,
      y: r.top + r.height / 2,
      w: r.width,
      h: r.height,
      top: r.top,
      text: norm(node.innerText || node.textContent || node.value).slice(0, 40),
      bg: st ? st.backgroundColor : '',
      disabled: node.getAttribute('aria-disabled') === 'true' || node.disabled === true
    });
    k++;
  }
  return out;
}
"""

# ★ 只看"弹层里"的按钮（Cookie 同意那种盖在整页上的框）。
#   为什么要单独一个：整页扫描会把登录页那个蓝色"登录"按钮也扫进来，点错就提交空表单。
_FB_OVERLAY_BTNS_JS = r"""
() => {
  const norm = s => (s || '').replace(/\s+/g, ' ').trim();
  const vis = el => {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    let st = null;
    try { st = getComputedStyle(el); } catch (e) { st = null; }
    if (st && (st.visibility === 'hidden' || st.display === 'none')) return false;
    return true;
  };
  const boxes = document.querySelectorAll('[role=dialog], [aria-modal=true], [role=alertdialog]');
  let host = null;
  for (const b of boxes) { if (vis(b)) { host = b; break; } }
  if (!host) return null;
  const out = [];
  const cands = host.querySelectorAll('button, div[role=button], input[type=submit], a[role=button]');
  let k = 0;
  for (const node of cands) {
    if (!vis(node)) continue;
    const r = node.getBoundingClientRect();
    let st = null;
    try { st = getComputedStyle(node); } catch (e) { st = null; }
    out.push({i: k, x: r.left + r.width / 2, y: r.top + r.height / 2,
              w: r.width, h: r.height, top: r.top,
              text: norm(node.innerText || node.textContent || node.value).slice(0, 40),
              bg: st ? st.backgroundColor : '',
              disabled: node.getAttribute('aria-disabled') === 'true' || node.disabled === true});
    k++;
  }
  return out;
}
"""


def _fb_buttons(page, index: int = -1) -> list:
    """列出按钮（index>=0 时只看那个输入框所在表单/容器里的）。"""
    try:
        data = page.evaluate(_FB_BTNS_JS, int(index))
    except Exception:
        return []
    return list(data) if isinstance(data, list) else []


def _bg_is_filled(bg) -> bool:
    """按钮底色是不是"实心"的（FB 主按钮实心；次要按钮白底或透明）。"""
    b = str(bg or "").replace(" ", "").lower()
    if not b or b in ("transparent", "rgba(0,0,0,0)"):
        return False
    if b in ("rgb(255,255,255)", "rgba(255,255,255,1)", "#fff", "#ffffff"):
        return False
    return True


def _pick_submit_button(before, after):
    """挑该点的那个提交按钮 —— **只看结构/颜色，不看文字**（语言任意）。

    优先级：填完码后"从不可点变可点" > 实心底色主按钮 > 文档顺序靠前。
    返回 None 表示"拿不准"（调用方就别点，交给别的招）。
    """
    after = [b for b in (after or []) if not b.get("disabled")]
    if not after:
        return None
    was_disabled = {}
    for b in (before or []):
        try:
            was_disabled[int(b.get("i"))] = bool(b.get("disabled"))
        except Exception:
            continue
    best, best_score = None, -999.0
    for order, b in enumerate(after):
        score = 1.0
        try:
            i = int(b.get("i"))
        except Exception:
            i = -1
        if was_disabled.get(i) is True:
            score += 5.0                      # 填完才变亮的 = 十有八九就是它
        if _bg_is_filled(b.get("bg")):
            score += 2.0
        score -= order * 0.01
        if score > best_score:
            best, best_score = b, score
    return best


def _facebook_2fa_fill(page, rec: dict) -> dict:
    """自动取码 → 填进验证码框 → 提交。返回 {ok, how, why, code, fields}。

    提交顺序（从"最准"到"最不精确"，**全程不看按钮文字**）：
      ① 回车 —— 跟语言、按钮文案完全无关；
      ② 填完码之后"从灰变亮"的那个按钮（结构判据，最准的视觉信号）；
      ③ 实心底色的主按钮 / 容器里靠前的那个按钮；
      ④ 兜底：完全相等的多语言"继续"词表（只可能命中，不会误点）。
    每步之后都**核实一下到底提交了没有**（框还在、还留着我们那个码 = 没提交）。
    """
    out = {"ok": False, "how": "", "why": "", "code": "", "fields": ""}
    items = _fb_visible_inputs(page)
    out["fields"] = _fb_dump_inputs(items)
    field = _pick_code_field(items)
    if field is None:
        out["why"] = "页面上找不到验证码输入框"
        return out
    if rec.get("two_factor_secret"):
        try:
            code = _facebook_totp(rec["two_factor_secret"])
        except Exception as exc:
            out["why"] = "2FA 密钥算不出码：%s: %s" % (type(exc).__name__, exc)
            return out
    else:
        code = str(rec.get("two_factor_code") or "").strip()
    if not code:
        out["why"] = "发货记录里没有 2FA 密钥或验证码"
        return out
    out["code"] = str(code)
    idx = int(field.get("index") or 0)
    try:
        box = page.locator("input, textarea").nth(idx)
    except Exception as exc:
        out["why"] = "拿不到输入框：%s" % type(exc).__name__
        return out
    btns_before = _fb_buttons(page, idx)        # ★ 填之前先量一次"哪些按钮是灰的"
    try:
        box.fill(str(code), timeout=5000)
    except Exception:
        try:
            box.click(timeout=3000)
            page.keyboard.type(str(code), delay=60)
        except Exception as exc:
            out["why"] = "验证码填不进去：%s: %s" % (type(exc).__name__, exc)
            return out

    def settled() -> bool:
        """等一会儿看结果：框没了/被清空 → 提交成功了；框还在且还是我们那个码 → 没提交。"""
        try:
            page.wait_for_timeout(2500)
        except Exception:
            return True
        try:
            if _pick_code_field(_fb_visible_inputs(page)) is None:
                return True
        except Exception:
            return True
        try:
            now = box.input_value(timeout=1500) or ""
        except Exception:
            return True
        return now.strip() != str(code).strip()

    # ① 回车（最省事、跟语言无关）
    try:
        box.press("Enter", timeout=3000)
        out["how"] = "回车"
    except Exception:
        out["how"] = ""
    if out["how"] and settled():
        out["ok"] = True
        return out
    out["how"] = ""

    # ② 填完码"从灰变亮"的那个按钮（结构判据；点不点它不看文字）
    btns_after = _fb_buttons(page, idx)
    pick = _pick_submit_button(btns_before, btns_after)
    if pick is not None:
        try:
            human_move_click(page, pick["x"], pick["y"], pick.get("w"), pick.get("h"))
            out["how"] = ("填完才变亮的按钮「%s」" if bool(_bg_is_filled(pick.get("bg")))
                          else "主按钮「%s」") % str(pick.get("text"))[:24]
        except Exception:
            out["how"] = ""
        if out["how"] and settled():
            out["ok"] = True
            return out
        out["how"] = ""

    # ③ 兜底：完全相等的多语言"继续"词表（只可能命中，不会误点）
    hit = _click_text_anywhere(page, FB_CONTINUE_TEXTS)
    if hit:
        out["how"] = "文案按钮「%s」" % str(hit)[:24]
        if settled():
            out["ok"] = True
            return out
        out["how"] = ""

    out["why"] = ("验证码填进去了但没提交成功（按结构找不到可点的提交按钮）：%s"
                  % out["fields"])
    return out


def _facebook_submit_2fa(page, rec: dict) -> bool:
    """兼容旧调用：填码并提交，返回成没成。"""
    return bool(_facebook_2fa_fill(page, rec).get("ok"))


def _facebook_password_login(page, rec: dict) -> dict:
    """在 Facebook 授权页填 UID/密码，仅提交一次，不回报凭据。"""
    username = rec.get('uid') or rec.get('email') or ''
    password = rec.get('password') or ''
    if not username or not password:
        return {'ok': False, 'note': 'Facebook 授权要求登录，但发货记录没有 UID 或密码'}
    def visible(selector):
        items = page.locator(selector)
        for i in range(items.count()):
            if items.nth(i).is_visible():
                return items.nth(i)
        return None
    user_input = visible('input[name="email"], input[type="email"], input[autocomplete="username"], input[id="email"]')
    password_input = visible('input[name="pass"], input[type="password"]')
    if user_input is None or password_input is None:
        return {'ok': False, 'note': 'Facebook 授权窗口尚未找到完整账号密码表单'}
    user_input.fill(username, timeout=5000)
    password_input.fill(password, timeout=5000)
    button = visible('button[name="login"], input[name="login"], button[type="submit"], input[type="submit"]')
    if button is not None:
        button.click(timeout=5000)
    elif not _click_text_anywhere(page, FB_LOGIN_BUTTON_TEXTS):
        return {'ok': False, 'note': '已找到 Facebook 账号密码表单，但未找到登录按钮'}
    return {'ok': True, 'note': '已提交 Facebook 账号密码，等待登录和授权'}


def _facebook_dola_cookies(contexts):
    """先读会话，再直接读取 Dola 回调页面，避免弹窗切换后漏掉 sessionid。"""
    for context in contexts:
        if _sessionid_present(context):
            cookies = _cookies_quietly(context, SESSIONID_URL)
            if any(c.get('name') == SESSIONID_NAME and c.get('value') for c in cookies):
                return cookies
        for tab in _private_pages(context):
            if tab.is_closed():
                continue
            host = urlparse(tab.url).hostname or ''
            if host != 'dola.com' and not host.endswith('.dola.com'):
                continue
            session = None
            try:
                session = context.new_cdp_session(tab)
                cookies = session.send('Network.getCookies', {'urls': [SESSIONID_URL]}).get('cookies', [])
                if any(c.get('name') == SESSIONID_NAME and c.get('value') for c in cookies):
                    return cookies
            except Exception:
                pass
            finally:
                if session:
                    session.detach()
    return []


def facebook_login_to_dola(job_id: str, account_key: str,
                           report=None, should_cancel=None, on_success=None,
                           allow_password_fallback: bool = True) -> dict:
    """CK 优先；真实验证拦截交给人工，不使用 API 令牌代替网页登录。"""
    rec = accounts.load_login_record(account_key)
    out = {"ok": False, "cookies": [], "note": "", "needs_human": False,
           "facebook_login_method": "ck", "facebook_ck_verified": False}
    def emit(**fields):
        if report:
            report(**fields)
    with using_engine() as engine:
        handle = None
        try:
            emit(step="启动无痕浏览器，注入 Facebook CK")
            handle = launch_real_browser(engine, accounts.profile_dir(account_key),
                                         report=report, connect=True, open_url="about:blank")
            page = handle["page"]
            context = page.context
            handle["context"] = context
            token_result = _facebook_token_identity(context, rec.get('token', ''), rec.get('uid', ''))
            out['facebook_token'] = token_result
            emit(event={"step": "Facebook Token 身份核对", "note": token_result['state']})
            if token_result['state'] == 'uid_mismatch':
                out['note'] = 'Facebook Token 对应账号与发货 UID 不一致，请检查发货记录'
                return out
            injection = _inject_facebook_ck(context, page, rec.get("cookies") or [])
            out['facebook_injection'] = injection
            emit(event={"step": "Facebook CK 注入校验",
                        "note": "%d/%d 条，方式 %s" % (injection['verified'], injection['total'], injection['method'])})
            if not injection['ok']:
                if not allow_password_fallback or not rec.get('password'):
                    out['note'] = "Facebook CK 注入失败，且未录入密码，无法使用账号密码兜底"
                    return out
                emit(step="Facebook CK 注入失败，改用授权窗口账号密码登录")
            # 首页出现登录表单不足以认定 CK 失效；直接走 Dola OAuth。
            page.goto(DOLA_HOME, timeout=60000, wait_until="domcontentloaded")
            emit(step="打开 Dola，选择 Facebook 登录")
            clicked = False
            click_time = 0.0
            click_attempts = 0
            oauth_started = False
            entry_deadline = time.monotonic() + 35
            login_seen = {}
            popup_injected = set()
            password_submitted = False
            password_submit_time = 0.0
            two_factor_submitted_at = None
            two_factor_attempts = 0
            two_factor_window = None
            verify_wait_since = None
            # ★ 2026-10-15：页面卡在空白/加载出错时自己救（用户截图那种·
            #   `id(标签页) -> 已经救过几次`；`oauth_url` 是最后一次看到的
            #   授权地址，用它把死掉的弹窗重新打开）。
            stuck_tries: dict = {}
            stuck_since: dict = {}
            oauth_url = ""
            authorized_contexts = [context]
            deadline = time.time() + LOGIN_TIMEOUT_SEC
            while time.time() < deadline:
                if should_cancel and should_cancel():
                    out['note'] = "已取消"
                    return out
                # ★ 2026-10-16：浏览器整个进程崩了（STATUS_ACCESS_VIOLATION 那类）
                #   → 放弃这一次（会被当成临时故障，自动排队下一轮再试）。
                if _browser_gone(handle):
                    out['note'] = ("浏览器进程崩了（连接已断），Facebook 这一步没法继续；"
                                   "已放弃，交给自动排队下一轮重试")
                    return out
                completed_cookies = _facebook_dola_cookies(authorized_contexts)
                if completed_cookies:
                    _click_text_anywhere(page, DOLA_CONFIRM_TEXTS)
                    out.update(ok=True, cookies=completed_cookies,
                               facebook_login_method="password" if password_submitted else "ck",
                               facebook_ck_verified=not password_submitted,
                               note="Facebook 账号密码 → Dola 登录成功（CK 登录未通过）" if password_submitted
                               else "Facebook CK → Dola 登录成功（未提交密码）")
                    if on_success:
                        on_success(out)
                    return out
                # 专属账号浏览器内的授权窗口可能属于另一 context。
                # 不能只枚举 Dola 页原来的 context，也不能只在原页注入。
                contexts = [context]
                browser = handle.get('browser')
                if browser is not None:
                    for candidate in browser.contexts:
                        if candidate not in contexts:
                            contexts.append(candidate)
                tabs = [tab for candidate in contexts for tab in list(candidate.pages)]
                for tab in tabs:
                    if tab.is_closed():
                        continue
                    # ★★ 2026-10-15：空白页 / 加载出错页 —— 谁的分支都不匹配，
                    #   不处理就只会干等到超时（用户：「卡在这…不能自动那啥」）。
                    #   主窗口（dola 那个）重新打开 dola；授权弹窗重新打开
                    #   记下来的授权地址；救不回来的弹窗就关掉，让 dola 那边
                    #   再点一遍 Facebook 入口。全程最多 3 次，不无限循环。
                    _stuck = _page_stuck_reason(tab)
                    if _stuck:
                        # ★ 先给它 12 秒：刚点开的弹窗本来就是 about:blank，
                        #   那会儿还没导航到 facebook.com，不能当成"卡住"。
                        _first = stuck_since.setdefault(id(tab), time.monotonic())
                        if time.monotonic() - _first < 12:
                            continue
                        _try_n = int(stuck_tries.get(id(tab)) or 0) + 1
                        stuck_tries[id(tab)] = _try_n
                        if _try_n <= 3:
                            _target = DOLA_HOME if tab is page else (oauth_url or DOLA_HOME)
                            try:
                                tab.goto(_target, timeout=60000,
                                         wait_until="domcontentloaded")
                            except Exception as _exc:
                                emit(event={"step": "自动重新打开失败",
                                            "note": "%s: %s" % (type(_exc).__name__,
                                                                 str(_exc)[:120])})
                            emit(event={"step": "页面卡在「%s」，已自动重开（第 %d 次）"
                                                % (_stuck, _try_n),
                                        "note": "目标 %s" % str(_target)[:80]})
                            continue
                        # 救 3 次还是空/错：这个标签页没用了，关掉重走一遍入口
                        try:
                            tab.close()
                        except Exception:
                            pass
                        if tab is page:
                            try:
                                page.goto(DOLA_HOME, timeout=60000,
                                          wait_until="domcontentloaded")
                            except Exception:
                                pass
                        oauth_started = False
                        clicked = False
                        emit(event={"step": "这个标签页已经救不回来，关掉重新走一遍授权入口",
                                    "note": "%s" % _stuck})
                        continue
                    stuck_since.pop(id(tab), None)
                    hostname = urlparse(tab.url).hostname or ""
                    if hostname == 'facebook.com' or hostname.endswith('.facebook.com'):
                        oauth_url = tab.url or oauth_url        # 记住授权地址，用于重开
                        if not oauth_started:
                            emit(event={"step": "Facebook 授权已开始", "note": "已检测到 Facebook 授权页面"})
                        oauth_started = True
                        # ★ Cookie 同意弹窗盖在整页上面（语言不固定）：不点掉它，
                        #   后面的登录框/授权按钮全都点不到。
                        #   按钮在弹窗底部，所以函数里会先把它滚到底再点。
                        consent = _facebook_accept_cookie_consent(tab)
                        if consent:
                            emit(step='已点掉 Facebook Cookie 同意弹窗（%s）' % consent)
                            continue
                        path = urlparse(tab.url).path
                        body = tab.locator('body').inner_text(timeout=5000)
                        if any(marker in body for marker in FB_BAD_PASSWORD_TEXTS):
                            handle['page'] = tab
                            out['note'] = 'Facebook 提示账号或密码错误；没有重复提交'
                            return out
                        # ★★ 身份验证页（2FA）：判据是 **URL + 结构化挑框**，
                        #   不是"某个 name 的选择器"。用户 2026-10-13 真机截图：
                        #   页面是 /two_step_verification/two_factor/?encrypted_context=…
                        #   那个验证码框**没有 name/id**，我原来那套固定选择器在真机上
                        #   匹配不到 → 循环里判断成"还没出现验证码框" → 一直等到超时，
                        #   表现就是"面板能取到码、自动跑却从来不去填"。
                        verify_url = _is_fb_verify_url(tab.url)
                        if verify_url or (_facebook_2fa_field(tab) is not None):
                            handle['page'] = tab
                            field = _facebook_2fa_field(tab)
                            if field is None:
                                # 身份验证页刚跳过来、框还没渲染出来 —— 等它一会儿
                                if verify_wait_since is None:
                                    verify_wait_since = time.monotonic()
                                waited = time.monotonic() - verify_wait_since
                                if waited < 30:
                                    emit(event={"step": "Facebook 身份验证页：等验证码框出现",
                                                "note": "已等 %ds；可见输入框：%s"
                                                        % (int(waited),
                                                           _fb_dump_inputs(_fb_visible_inputs(tab)))})
                                    continue
                                out.update(needs_human=True,
                                           note=("Facebook 停在身份验证页 30 秒也没出现验证码输入框"
                                                 "（可见输入框：%s）；%s"
                                                 % (_fb_dump_inputs(_fb_visible_inputs(tab)),
                                                    "手里有 2FA 凭据，疑似页面结构又变了"
                                                    if _facebook_has_2fa(rec)
                                                    else "发货记录里没有 2FA 密钥/验证码")))
                                return out
                            verify_wait_since = None
                            # ★ 全自动：只要发货记录里有 2FA（密钥或 6 位码），
                            #   看见验证码框就自动算、自动填，**不等人工**。
                            if _facebook_2fa_due(rec, two_factor_attempts, two_factor_window):
                                res = _facebook_2fa_fill(tab, rec)
                                if res['ok']:
                                    two_factor_attempts += 1
                                    two_factor_window = _fb_totp_window()
                                    two_factor_submitted_at = time.monotonic()
                                    emit(step='已自动提交 Facebook 2FA 验证码（第 %d 次，%s），等待授权'
                                         % (two_factor_attempts, res['how']))
                                    continue
                                emit(event={"step": "自动填 2FA 没成功",
                                            "note": "%s｜可见输入框：%s"
                                                    % (res['why'], res['fields'])})
                            if two_factor_submitted_at is not None and time.monotonic() - two_factor_submitted_at < 12:
                                continue
                            if _facebook_has_2fa(rec):
                                out.update(needs_human=True,
                                           note='Facebook 2FA 已自动提交 %d 次仍未通过'
                                                '（验证码可能被拒或页面已变）' % two_factor_attempts)
                            else:
                                out.update(needs_human=True,
                                           note='Facebook 需要两步验证，但发货记录里没有 2FA 密钥或验证码')
                            return out
                        if tab.locator('input[name="captcha_response"]').first.is_visible():
                            handle['page'] = tab
                            out.update(needs_human=True, note='Facebook 登录需要验证码或两步验证，请人工处理')
                            return out
                        if any(s in path for s in ('/checkpoint', '/two_step', '/recover')):
                            if two_factor_submitted_at is not None and time.monotonic() - two_factor_submitted_at < 10:
                                continue
                            # ★ 身份验证页**先别急着交人工**：2FA 输入框往往几秒后才渲染出来，
                            #   这一轮看不到不代表没有。手里有 2FA 凭据、也还有重试额度，
                            #   就继续等（外层 deadline 兜底）→ 交给上面的分支自动填。
                            if _facebook_has_2fa(rec) and two_factor_attempts < _FB_2FA_MAX_SUBMITS:
                                continue
                            handle['page'] = tab
                            out.update(needs_human=True, note="Facebook 授权进入身份验证页面；CK 已注入，当前登录需要人工验证")
                            return out
                        if tab not in popup_injected:
                            handle['page'] = tab
                            popup_context = tab.context
                            popup_result = _inject_facebook_ck(popup_context, tab, rec.get('cookies') or [])
                            popup_result['same_context'] = popup_context is context
                            out['facebook_popup_injection'] = popup_result
                            emit(event={"step": "授权新窗口补注入 Facebook CK",
                                        "note": "%d/%d 条；与 Dola %s会话" %
                                        (popup_result['verified'], popup_result['total'],
                                         "同一" if popup_result['same_context'] else "不同")})
                            if not popup_result['ok']:
                                if not allow_password_fallback or not rec.get('password'):
                                    out['note'] = "Facebook 授权窗口 CK 注入失败，且未录入密码"
                                    return out
                                emit(step="授权窗口 CK 注入失败，启用账号密码兜底")
                            popup_injected.add(tab)
                            if popup_context not in authorized_contexts:
                                authorized_contexts.append(popup_context)
                            # 保留原 OAuth 地址的 app_id/next/state，不能改跳 Facebook 首页。
                            if popup_result['ok']:
                                out['facebook_cookie_request'] = _reload_facebook_oauth(tab)
                                emit(event={"step": "Facebook 授权请求 Cookie 检查",
                                            "note": "关键 Cookie %s；被阻止 %s" %
                                            (','.join(out['facebook_cookie_request']['key_names_sent']) or '未捕获',
                                             ','.join(out['facebook_cookie_request']['blocked_names']) or '未捕获')})
                                emit(step="已向授权窗口注入 CK，重新加载当前授权地址")
                            continue
                        # OAuth 可经过 /login.php，不能仅凭地址判失败。
                        if tab.locator('input[name="pass"], input[type="password"]').first.is_visible():
                            first = login_seen.setdefault(tab, time.monotonic())
                            if not password_submitted and time.monotonic() - first >= 2:
                                handle['page'] = tab
                                if not allow_password_fallback:
                                    out['note'] = '纯 CK 验证未通过：授权页仍要求登录，未填写或提交密码'
                                    return out
                                submitted = _facebook_password_login(tab, rec)
                                if not submitted['ok']:
                                    out['note'] = submitted['note']
                                    return out
                                password_submitted = True
                                password_submit_time = time.monotonic()
                                emit(step=submitted['note'])
                                continue
                            if password_submitted and time.monotonic() - password_submit_time >= 30:
                                handle['page'] = tab
                                out.update(needs_human=True, note="Facebook 账号密码已提交，但登录表单仍未通过；请检查账号或身份验证")
                                return out
                            continue
                        login_seen.pop(tab, None)
                        emit(step="确认 Facebook 对 Dola 的授权")
                        # ★ 先按**完全相等**匹配（大词表在这里是安全的）；
                        #   没有再退回"包含"匹配，但只用那一小桌短词。
                        if not _click_text_anywhere(tab, FB_CONTINUE_TEXTS):
                            _click_text_anywhere(tab, FB_OAUTH_CONFIRM_LOOSE_TEXTS,
                                                 allow_loose=True)
                    elif hostname == 'dola.com' or hostname.endswith('.dola.com'):
                        if clicked and not oauth_started and time.monotonic() - click_time >= 8:
                            if click_attempts >= 3:
                                out['note'] = "已点击 Dola Facebook 图标，但未检测到授权跳转或弹窗；请检查入口与弹窗拦截"
                                return out
                            clicked = False
                        if not clicked and not oauth_started:
                            clicked = _click_facebook_entry(tab)
                            if clicked:
                                click_attempts += 1
                                click_time = time.monotonic()
                                emit(step="已点击 Facebook 登录，等待授权回调")
                            else:
                                opened = _click_text_anywhere(tab, LOGIN_ENTRY_TEXTS)
                                if opened:
                                    emit(step="已打开 Dola 登录弹窗，定位 Facebook 图标")
                                    # ★ 用户 2026-10-13："弹出来了就点脸书呗"。
                                    #   弹窗一开就**马上**点里面的 Facebook 图标，
                                    #   别等下一轮循环（中间那 1.5 秒弹窗可能已经被关掉，
                                    #   于是又去点登录 → 看着就像在死循环）。
                                    tab.wait_for_timeout(600)
                                    if _click_facebook_entry(tab):
                                        clicked = True
                                        click_attempts += 1
                                        click_time = time.monotonic()
                                        emit(step="已点击弹窗里的 Facebook 图标，等待授权回调")
                                        continue
                                if time.monotonic() >= entry_deadline:
                                    out['note'] = "未找到 Dola 登录弹窗中的 Facebook 图标；CK 已注入，但尚未开始授权"
                                    return out
                        _click_text_anywhere(tab, DOLA_CONFIRM_TEXTS)
                page.wait_for_timeout(1500)
            out['note'] = "未等到 Dola sessionid；请检查 Facebook 登录入口或授权页面"
            return out
        except Exception as exc:
            # 不输出 Cookie/令牌及可能携带授权码的异常 URL。
            out['note'] = "Facebook 登录流程异常：" + type(exc).__name__
            return out
        finally:
            if handle:
                try:
                    snap = _snapshot(handle['page'], job_id, 'facebook-dola')
                    out['screenshot'] = snap.get('screenshot', '')
                except Exception:
                    pass
                try:
                    close_real_browser(handle)
                except Exception:
                    emit(event={"step": "Facebook 浏览器关闭失败", "note": "请检查残留浏览器进程"})


def rescue_grab(texts: list | None = None) -> dict:
    """【现场救火】在**还开着的那个窗口**里按文案点东西，然后回报现状。

    用途：跑自动登录时卡在某个没见过的页面（不同语种、不同中转页），
    不想再等改代码重发号 —— 直接把该点的文字传进来，当场点掉，
    看一眼截图确认，然后接着导 CK / 登 dola。

    返回 {ok, clicked, url, title, screenshot, body_excerpt, buttons}
    """
    handle = GRAB.get("handle")
    if not handle:
        return {"ok": False, "note": "现在没有开着的窗口（可能已经关了）"}
    if handle.get("browser") is None:
        try:
            attach_real_browser(_grab_playwright(), handle, fresh_page=False)
        except Exception as exc:
            return {"ok": False, "note": "接管窗口失败：%s: %s"
                    % (type(exc).__name__, exc)}
    page = handle.get("page")
    out = {"ok": True, "clicked": [], "url": "", "title": "",
           "screenshot": "", "body_excerpt": "", "buttons": []}
    if page is None:
        out["ok"] = False
        out["note"] = "窗口在，但拿不到页面对象"
        return out

    for t in (texts or []):
        t = str(t).strip()
        if not t:
            continue
        hit = _click_text_anywhere(page, [t])
        if hit:
            out["clicked"].append(hit)
            page.wait_for_timeout(2600)
        else:
            out["clicked"].append("（没找到「%s」）" % t)

    snap = _snapshot(page, "rescue", "r")
    out["url"] = snap.get("url") or ""
    out["title"] = snap.get("title") or ""
    out["screenshot"] = snap.get("screenshot") or ""
    out["body_excerpt"] = (snap.get("body") or "").replace("\n", " ")[:600]
    out["buttons"] = _dump_clickable(page, 20)
    return out


def _page_has_any(page, texts) -> str:
    """页面上有没有这些字样，返回命中的那个（便于写进日志）。

    ★ 连 **iframe 里的正文** 一起看：Google 的 interstitial 常在 iframe 里，
      只看主文档会漏掉（以前就因此误判成「页面没变化」）。
    """
    chunks = []
    try:
        chunks.append(page.inner_text("body"))
    except Exception:
        pass
    try:
        for fr in list(page.frames)[1:]:
            try:
                chunks.append(fr.inner_text("body"))
            except Exception:
                continue
    except Exception:
        pass
    blob = "\n".join(chunks)
    for t in texts:
        if t in blob:
            return t
    return ""


def google_login_with_password(account_key: str, report=None,
                               should_cancel=None,
                               keep_open_on_challenge: bool = True,
                               keep_open: bool = False,
                               also_open_dola: bool = True) -> dict:
    """用录入的账号+密码自动登录 Google，成功后把 cookie 导出来。

    keep_open=True：**成功后也不关窗口**，把 handle 交回去给调用方接着用。
    ★ 为什么要这个：Google 的 CK 是**分钟级**的。原来的流程是
      「A 窗口登 Google → 导 CK → 另开 B 窗口注入 CK → 登 dola」，
      中间一转手 CK 就可能过期，而且开两次浏览器很慢。
      用户提的做法更好：**在同一个窗口里新开一个标签直接去 dola**，
      根本不用交 CK，也快很多。

    返回 {ok, note, cookies, email, needs_human, url, screenshot, handle}
    """
    def _r(**kw):
        if report:
            try:
                report(**kw)
            except Exception:
                pass

    rec = accounts.load_login_record(account_key) or {}
    email = (rec.get("email") or account_key or "").strip()
    password = (rec.get("password") or "").strip()
    out = {"ok": False, "cookies": [], "email": email, "needs_human": False,
           "note": "", "url": "", "screenshot": ""}
    if not email or "@" not in email:
        out["note"] = "这个账号没有可用的邮箱 —— 先在「批量录入 Google 账号」里填一下"
        return out
    if not password:
        out["note"] = ("这个账号没有录入密码，没法自动登录 —— "
                       "用「账号|密码|辅助邮箱」格式录一次即可")
        return out

    profile_dir = _new_grab_profile()
    _r(step="自动登录 Google：开一个干净窗口", browser_lib=BROWSER_LIB,
       profile_dir=str(profile_dir))
    # ★ 用这个线程的常驻引擎，而且**全程不退出、不 stop**：
    #   登完 Google 还要用**同一个引擎**接管同一个窗口去登 dola。
    #   （之前用 `with sync_playwright()`，一步退出驱动就停了，
    #     下一步要么报 Event loop is closed，要么在毒化了的线程里
    #     报 Sync API inside the asyncio loop —— VPS 上就这么崩的。）
    with using_engine() as p:
        handle = None
        try:
            handle = launch_real_browser(p, profile_dir, connect=True,
                                         fresh_page=True,
                                         also_open=DOLA_HOME if also_open_dola
                                         else None)
            context, page = handle["context"], handle["page"]
            tidy_extra_tabs(handle["cdp"])
            _r(step="打开 Google 登录页")
            # ★ 2026-10-15：Google 登录页也会加载失败/停在空白页。看一眼，
            #   卡住就重试（最多 3 次）—— 不重试的话后面只会“没找到邮箱输入框”，
            #   看着像账号坏了，实际只是那次没加载出来。
            for _try in range(3):
                try:
                    page.goto(GOOGLE_SIGNIN_URL, timeout=60000,
                              wait_until="domcontentloaded")
                except Exception as exc:
                    _r(event={"step": "打开 Google 登录页失败",
                              "note": "%s: %s" % (type(exc).__name__, str(exc)[:120])})
                page.wait_for_timeout(2500)
                _stuck = _page_stuck_reason(page)
                if not _stuck:
                    break
                _r(event={"step": "Google 登录页卡在「%s」，自动重试（第 %d 次）"
                                  % (_stuck, _try + 1)})

            el = _visible_first(page, GOOGLE_EMAIL_SELECTORS)
            if not el:
                hit = _page_has_any(page, GOOGLE_CHALLENGE_TEXTS)
                out["needs_human"] = bool(hit)
                out["note"] = ("没找到邮箱输入框" +
                               ("（页面是「%s」，已被 Google 拦住）" % hit if hit
                                else "，页面可能变了"))
            else:
                _r(step="填 Google 邮箱", note=email)
                _fill_into(page, el, email)
                _click_text_anywhere(page, GOOGLE_NEXT_TEXTS)
                page.wait_for_timeout(3000)

                pwd = None
                for _try in range(4):
                    pwd = _visible_first(page, GOOGLE_PWD_SELECTORS)
                    if pwd:
                        break
                    # ★ 有些账号输完邮箱后不是直接出密码框，而是先弹一个中转页
                    which = _click_text_anywhere(page, GOOGLE_ADVANCE_TEXTS)
                    if not which:
                        # ★ 认不出来就把「当时页面上能点的按钮」打出来。
                        #   Google 会按出口 IP 换语种（越南语、印尼语…），
                        #   有了这份清单，下次直接补词表就行，不用再靠猜。
                        try:
                            _u = page.url or ""
                        except Exception:
                            _u = ""
                        btns = _dump_clickable(page)
                        out["url"] = _u
                        # ★ 2026-10-24：先看是不是组织策略拒绝（死号，跳过），
                        #   剩下的 /v3/signin/rejected 才是「浏览器被判不受支持」。
                        _rej = _page_has_any(page, GOOGLE_REJECTED_TEXTS)
                        if _rej:
                            out["needs_human"] = False
                            out["hard_fail"] = True
                            out["note"] = (
                                "Google 拒绝登录（账号侧策略，跟密码无关）：「%s」"
                                "—— 已跳过这个号（不再自动重试），换下一个。" % _rej)
                        elif "/v3/signin/rejected" in _u:
                            out["needs_human"] = True
                            out["note"] = (
                                "Google 直接**拒绝了这个浏览器**（/v3/signin/rejected）——"
                                "注意这跟账号密码无关：它把我们的自动化浏览器判成"
                                "不受支持。页面上能点的按钮：" + "、".join(btns[:10]))
                        else:
                            _r(event={"step": "认不出要点的按钮",
                                      "note": "页面 %s ｜ 按钮：%s"
                                              % (_u[:100], "、".join(btns[:12]))})
                        break
                    _r(step="邮箱后中转页又点了一下", note=which)
                    page.wait_for_timeout(2500)
                if pwd:
                    _r(step="填 Google 密码")
                    _fill_into(page, pwd, password)
                    _click_text_anywhere(page, GOOGLE_NEXT_TEXTS)
                    # ★ 点完「下一步」**等它自己走完，千万别急着跳走**。
                    #   之前固定 sleep 6 秒就 goto(myaccount) —— VPS 慢一点，
                    #   登录还在进行中，被我们这一跳打断，最后落到
                    #   google.com/account/about 那个「未登录」营销页，
                    #   连 Google 的报错都没来得及看（截图里只有营销页）。
                    _ride = ride_out_google_post_login(page, report,
                                                       emails=[email])
                    pre = _snapshot(page, "glogin-afterpw", "gp")
                    out["url"] = pre.get("url") or ""
                    out["screenshot"] = pre.get("screenshot") or ""
                    out["ride"] = _ride
                    body = (pre.get("body") or "").replace("\n", " ")
                    out["body_excerpt"] = body[:400]
                    # ★ 这里必须用 _ride["hit"]，不能再用 hit ——
                    #   hit 现在是 ride_out_google_post_login 内部的局部变量，
                    #   在外面读它就是 UnboundLocalError（抽函数时漏改，
                    #   结果「登录已经成功」那一步直接崩掉、白费一个号）。
                    # ★ 2026-10-24：组织策略拒绝 → **死号**，不当“需要人工”、不留窗口
                    if _ride.get("stopped_because") == "rejected":
                        out["needs_human"] = False
                        out["hard_fail"] = True
                        out["note"] = (
                            "Google 拒绝登录（账号侧策略，跟密码无关）：「%s」"
                            "—— 人工点「重试」也还是这一页；已跳过这个号"
                            "（不再自动重试），换下一个。"
                            % str(_ride.get("hit") or "").replace("拒绝登录：", ""))
                    elif _ride.get("hit"):
                        out["needs_human"] = ("密码不正确" not in _ride["hit"]
                                              and "Wrong password" not in _ride["hit"])
                        out["note"] = ("Google 回了「%s」—— %s"
                                       % (_ride["hit"],
                                          "需要你手动完成验证" if out["needs_human"]
                                          else "密码不对，换成正确的密码再录一次"))
                    elif "accounts.google.com" in (out["url"] or ""):
                        # ★ 2026-10-24：这里以前一律判“需要人工”并把窗口留着 ——
                        #   组织策略拒绝那种页面根本没有人工可做的事
                        #   （用户：“这样子就停在这了也不跳过运行下一个号”）。
                        _rej = _page_has_any(page, GOOGLE_REJECTED_TEXTS)
                        if _rej:
                            out["needs_human"] = False
                            out["hard_fail"] = True
                            out["note"] = (
                                "Google 拒绝登录（账号侧策略，跟密码无关）：「%s」"
                                "—— 已跳过这个号（不再自动重试），换下一个。" % _rej)
                        else:
                            out["needs_human"] = True
                            out["note"] = ("提交密码后仍停在 Google 登录页（%s）——"
                                           "页面正文：%s"
                                           % ((out["url"] or "")[:120], body[:200]))
                else:
                    hit = _page_has_any(page, GOOGLE_CHALLENGE_TEXTS)
                    bad = _page_has_any(page, GOOGLE_BAD_PASSWORD_TEXTS)
                    # ★ 光说「页面可能变了」没用 —— 把当时到底长什么样记下来
                    snap = _snapshot(page, "glogin-nopwd", "gp")
                    out["url"] = snap.get("url") or ""
                    out["screenshot"] = snap.get("screenshot") or ""
                    body = (snap.get("body") or "").replace("\n", " ")
                    out["body_excerpt"] = body[:400]
                    if hit:
                        out["needs_human"] = True
                        out["note"] = "输完邮箱后 Google 要求「%s」—— 需要你手动完成" % hit
                    elif bad:
                        out["note"] = "Google 说「%s」" % bad
                    elif ("challenge" in (out["url"] or "")
                          or "signin/v2/challenge" in (out["url"] or "")):
                        out["needs_human"] = True
                        out["note"] = ("被 Google 转到验证页（%s）—— 需要你手动完成"
                                       % out["url"][:120])
                    else:
                        out["note"] = ("没找到密码输入框；当时页面是 %s｜正文片段：%s"
                                       % ((out["url"] or "无地址")[:120],
                                          body[:200]))
                if not out["note"]:
                    # ★ 输完密码后，**新号 / 首次登录** Google 还会再来一页让你
                    #   点「我同意 / 继续」之类的确认，而且按钮常在折叠以下。
                    #   以前少了这一步：页面就停在那儿，CK 自然也拿不到。
                    #   所以这里循环点几轮，直到离开 accounts.google.com。
                    for rnd in range(6):
                        if should_cancel and should_cancel():
                            out["note"] = "已取消"
                            break
                        try:
                            cur = page.url or ""
                        except Exception:
                            cur = ""
                        if "accounts.google.com" not in cur:
                            break
                        hit = _page_has_any(page, GOOGLE_CHALLENGE_TEXTS)
                        if hit:
                            out["needs_human"] = True
                            out["note"] = ("被 Google 拦住：「%s」—— 需要你手动完成"
                                           % hit)
                            break
                        clicked = _click_text_anywhere(page, GOOGLE_CONFIRM_TEXTS)
                        _r(event={"step": "点确认按钮（第 %d 轮）" % (rnd + 1),
                                  "note": clicked or "没找到可点的确认按钮"})
                        if not clicked:
                            break
                        page.wait_for_timeout(3500)
                if not out["note"]:
                    # 判定最终状态
                    try:
                        page.goto(GOOGLE_CHECK_URL, timeout=45000,
                                  wait_until="domcontentloaded")
                        page.wait_for_timeout(3000)
                    except Exception:
                        pass
                    snap = _snapshot(page, "glogin", "g")
                    out["url"] = snap.get("url") or ""
                    out["screenshot"] = snap.get("screenshot") or ""
                    verdict = judge_google_state(out["url"],
                                                 snap.get("body") or "")
                    if verdict == "signed_in":
                        seen: dict = {}
                        for u in GOOGLE_COOKIE_URLS:
                            try:
                                for c in _context_cookies(context, u):
                                    if "google" in (c.get("domain") or ""):
                                        seen[(c["name"], c["domain"],
                                              c.get("path", "/"))] = c
                            except Exception:
                                continue
                        out["cookies"] = list(seen.values())
                        out["ok"] = bool(out["cookies"])
                        out["note"] = ("自动登录成功，拿到 %d 条 Google cookie"
                                       % len(out["cookies"]))
                    else:
                        hit = _page_has_any(page, GOOGLE_CHALLENGE_TEXTS)
                        bad = _page_has_any(page, GOOGLE_BAD_PASSWORD_TEXTS)
                        rej = _page_has_any(page, GOOGLE_REJECTED_TEXTS)
                        out["needs_human"] = bool(hit) and not rej
                        if rej:
                            out["hard_fail"] = True
                            out["note"] = ("Google 拒绝登录（账号侧策略，跟密码无关）：「%s」"
                                           "—— 已跳过这个号（不再自动重试），换下一个。"
                                           % rej)
                        elif hit:
                            out["note"] = "被 Google 拦住：「%s」—— 需要你手动完成" % hit
                        elif bad:
                            out["note"] = "Google 说「%s」" % bad
                        else:
                            out["note"] = ("自动填完账号密码后像是没登上（%s）—— "
                                           "打开窗口看一眼" % (out["url"] or "无地址"))
        except Exception as exc:
            out["note"] = "自动登录出错：%s: %s" % (type(exc).__name__, exc)
        finally:
            if handle is not None:
                # ★ 两种「故意不关」：① 需要人工接手（把验证码点完）
                #   ② keep_open 且登录成功（调用方要拿这个窗口接着登 dola，
                #      免得 CK 在转手之间过期）。
                if ((out.get("needs_human") and keep_open_on_challenge)
                        or (out.get("ok") and keep_open)):
                    # ★★ 必须把 browser/context/page 置空，让接手的人**重新 attach**：
                    #    这样「谁在前台/哪个 context 有页面」都会按当时的真实情况重算，
                    #    不会在一个过期的页对象上操作（异常还会被吞掉 —— 实测就这样
                    #    白丢过一个号）。引擎本身现在不会停了（每线程常驻），
                    #    所以重新 attach 一定连得上：.tmp/probe_engine2.py 的 T3 全过。
                    handle.update({"browser": None, "context": None, "page": None,
                                   "connected": False})
                    GRAB.update({"handle": handle, "playwright": None,
                                 "profile": str(profile_dir)})
                    out["handle"] = handle
                    if not out.get("needs_human"):
                        out["keep_open"] = True
                    else:
                        out["note"] += "（窗口给你留着了：点完验证再按「我已登完，继续」）"
                else:
                    close_real_browser(handle)
                    _wipe_dir(profile_dir)
    return out
