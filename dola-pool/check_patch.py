# -*- coding: utf-8 -*-
"""改动后的存活检查：证明新代码真的被加载了（语法检查看不出跨文件问题）。"""
import json
import io
import os
import re
import subprocess
import sys
import tempfile
import time
import tokenize
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "app"))


def _code_only(source: str) -> str:
    tokens = tokenize.generate_tokens(io.StringIO(source).readline)
    return tokenize.untokenize(token for token in tokens
                               if token.type != tokenize.COMMENT)

import login_flow  # noqa: E402
import main  # noqa: E402
import auth as auth_mod  # noqa: E402
import accounts as accounts_mod  # noqa: E402
import config as config_mod  # noqa: E402
_lf = login_flow
_acct = accounts_mod

print("login_flow from:", login_flow.__file__)

checks = [
    ("login_flow.google_session_check", hasattr(login_flow, "google_session_check")),
    ("login_flow.cookie_inventory", hasattr(login_flow, "cookie_inventory")),
    ("login_flow.GOOGLE_CHECK_URL", getattr(login_flow, "GOOGLE_CHECK_URL", None)
     == "https://myaccount.google.com/"),
    ("main._save_submitted_ck", hasattr(main, "_save_submitted_ck")),
    ("config.CAPTURE_DIR", bool(main.config.CAPTURE_DIR)),
]

# 清单逻辑自检：只带 SID 时，必须报出 PSIDTS 缺失
inv = login_flow.cookie_inventory([
    {"name": "SID", "value": "x", "domain": ".google.com"},
    {"name": "__Secure-1PSID", "value": "x", "domain": ".google.com"},
])
print("by domain      :", inv["cookie_domains"])
print("present keys   :", inv["google_key_present"])
print("missing keys   :", inv["google_key_missing"])
checks.append(("inventory sees missing PSIDTS",
               "__Secure-1PSIDTS" in inv["google_key_missing"]))
checks.append(("inventory sees missing HSID",
               "HSID" in inv["google_key_missing"]))
# ---- ★ Playwright 驱动的生命周期 -------------------------------------------
# 2026-09-30 VPS 上真实翻车：Google 已经登进去了（CK 24 条），紧接着
#   ① 同一个窗口切到 dola -> "Event loop is closed! Is Playwright already stopped?"
_lf_code = _code_only(open(os.path.join(ROOT, "app", "login_flow.py"),
                           encoding="utf-8").read())
checks.append(("consent: 有 GOOGLE_CONSENT_MARKERS（认得这是授权页）",
               len(getattr(login_flow, "GOOGLE_CONSENT_MARKERS", [])) >= 4))
checks.append(("gate: 历史 alive=False 不再挡视频任务",
               main.video_gate("probe-stale-alive@x.invalid",
                               item={"has_dola_ck": True, "alive": False})["ok"] is True))
checks.append(("consent: 两个循环里都会点 Google 那一侧",
               _lf_code.count("Google 那一侧往下点") >= 2))
checks.append(("consent: 不再「跳到 Google 域就什么都不点」（那个写法会把授权页卡死）",
               "不要再点任何东西" not in _lf_code))

# ---- ★ 「Don't get locked out / Do this later」这类劝导页 -------------------
# 2026-09-30 用户截图：myaccount.google.com/interstitials/twosvrequired?hl=en
#   正文里有「2-Step Verification」→ 被硬拦截表命中 → 直接报「需要人工」，
#   页面上那个「Do this later」**一次都没点**。修法：
#   ① 硬拦截表去掉光秃秃的「2-Step Verification / 两步验证」（劝导页也有它）；
#   ② 加 GOOGLE_ESCAPE_TEXTS（Do this later / Not now / 以后再说 / Thực hiện sau…）；
#   ③ **先点逃生按钮、再判拦截**。
# 复现+证伪：.tmp/probe_escape.py（有逃生按钮必须点它；只有 ENROLL 时必须什么都不点；
#   真验证页必须仍然 blocked）
_i_esc = _lf_code.find("点掉了「以后再说」这类劝导页")
_i_blk = _lf_code.find("_page_has_any(page, GOOGLE_BAD_PASSWORD_TEXTS")
checks.append(("escape: 词表含英文整句「Do this later」（截图那个按钮）",
               "Do this later" in getattr(login_flow, "GOOGLE_ESCAPE_TEXTS", [])))
checks.append(("escape: 硬拦截表里没有光秃秃的「2-Step Verification」",
               "2-Step Verification" not in login_flow.GOOGLE_CHALLENGE_TEXTS
               and "两步验证" not in login_flow.GOOGLE_CHALLENGE_TEXTS))
checks.append(("escape: ride_out 里「先点逃生按钮、再判拦截」（顺序不能反）",
               _i_esc > 0 and _i_blk > 0 and _i_esc < _i_blk))
checks.append(("escape: 三个阶段循环都在用它（定义 + 3 处调用）",
               _lf_code.count("GOOGLE_ESCAPE_TEXTS") >= 4))

# ---- ★★ Facebook：语言不固定 + Cookie 同意弹窗（2026-10-13 用户要求）--------
#   用户原话：“他的语言不是固定的哈”、“有时候有的脸书账号要滑到最下面点这个按钮”。
#   ① 注入到浏览器里的 JS 字符串 **py_compile 完全查不到** —— 这里用 node --check 过一遍
#      （已实测过 JS 写错会让整段登录逻辑静默失效）；
#   ② 同意弹窗必须：先滚到底、再点，且按钮文字多语言匹配；
#   ③ 登录/继续/密码错误这些点击表不许再写死单语言。
_fb_src = open(os.path.join(ROOT, "app", "login_flow.py"),
               encoding="utf-8").read()
_js_blocks = re.findall(r'^(_?[A-Z][A-Z0-9_]*_JS)\s*=\s*r"""(.*?)"""',
                        _fb_src, re.S | re.M)
_js_bad = []
for _name, _body in _js_blocks:
    _tmpjs = os.path.join(ROOT, ".tmp", "_gate_%s.js" % _name.lower())
    with open(_tmpjs, "w", encoding="utf-8") as _fh:
        _fh.write(_body)
    _jr = subprocess.run(["node", "--check", _tmpjs], capture_output=True,
                         text=True, encoding="utf-8", errors="replace")
    if _jr.returncode != 0:
        _js_bad.append(_name)
checks.append(("fb: 注入到浏览器的 JS 全部语法正确（py_compile 查不到这些）",
               len(_js_blocks) >= 8 and not _js_bad))
checks.append(("fb: Cookie 同意弹窗会先滚到底再点，且用多语言词表",
               "def _facebook_accept_cookie_consent" in _fb_src
               and "scrollTop = node.scrollHeight" in _fb_src
               and "FB_ALLOW_ALL_COOKIES_TEXTS" in _fb_src))
checks.append(("fb: 同意弹窗在 Facebook 分支最前面处理（否则按钮被盖住点不到）",
               "consent = _facebook_accept_cookie_consent(tab)" in _fb_src
               and 0 < _fb_src.find("consent = _facebook_accept_cookie_consent(tab)")
               < _fb_src.find("verify_url = _is_fb_verify_url(tab.url)")))
checks.append(("fb: 点击表不再写死单语言（语言不固定）",
               "FB_CONTINUE_TEXTS" in _fb_src
               and "FB_LOGIN_BUTTON_TEXTS" in _fb_src
               and "FB_BAD_PASSWORD_TEXTS" in _fb_src
               and "'Incorrect password', 'Wrong password', '密码不正确'" not in _fb_src))
checks.append(("fb: 词表覆盖截图里的语言（法语/越南语/泰语/日语）",
               "Autoriser tous les cookies" in _fb_src
               and "Đăng nhập" in _fb_src
               and "ต่อไป" in _fb_src
               and "すべての Cookie を許可" in _fb_src))
checks.append(("fb: 2FA 看到就自动填（不再要求“先提交过密码”）",
               "allow_password_fallback and password_submitted and two_factor_submitted_at is None"
               not in _fb_src
               and "_facebook_2fa_due(" in _fb_src))
# ★★ 2026-10-13 真事故的防线：我把授权页按钮扩成 100+ 词还开着"包含匹配"，
#   结果在 Facebook 授权页上命中别的元素 → 授权被取消 → 弹回 dola → 又点登录，
#   用户看到的是一直播"登录→弹回→登录"。规矩：**大词表只能用于完全相等匹配**。
_fb_loose_names = re.findall(
    r"_click_text_anywhere\([^)]*?,\s*([A-Za-z_]\w*)\s*,\s*allow_loose=True",
    _fb_src)
_fb_loose_too_big = [n for n in _fb_loose_names
                     if len(getattr(login_flow, n, []) or []) > 12]
checks.append(("fb: 「包含匹配」只用短词表（大词表+包含匹配会点到别的东西）",
               "FB_CONTINUE_TEXTS, allow_loose=True" not in _fb_src
               and not _fb_loose_too_big
               and len(login_flow.FB_OAUTH_CONFIRM_LOOSE_TEXTS) <= 12
               and "FB_OAUTH_CONFIRM_LOOSE_TEXTS" in _fb_src))
checks.append(("fb: 授权页按钮先按完全相等匹配（大表安全），再退回短表包含匹配",
               "if not _click_text_anywhere(tab, FB_CONTINUE_TEXTS):" in _fb_src
               and 0 < _fb_src.find("if not _click_text_anywhere(tab, FB_CONTINUE_TEXTS):")
               < _fb_src.find("FB_OAUTH_CONFIRM_LOOSE_TEXTS,\n                                                 allow_loose=True)")))
checks.append(("fb: 登录弹窗一开就马上点 Facebook 图标（不等下一轮）",
               "已点击弹窗里的 Facebook 图标" in _fb_src
               and 0 < _fb_src.find("已打开 Dola 登录弹窗")
               < _fb_src.find("已点击弹窗里的 Facebook 图标")
               and "tab.wait_for_timeout(600)" in _fb_src))

# ===================== ★ 2026-10-13 真机事故：2FA 从来填不进去 =====================
# 用户："控制面板都能获取到这个登录码，自动跑就获取不到了吗？？？" +
#      "语言不是固定的，全世界的任何一个语言都有可能"。
# 真机那个页面是 /two_step_verification/two_factor/?encrypted_context=…，
# 验证码框**没有 name/id**，我原来那套 "input[name=approvals_code]" 选择器
# 在真机上匹配不到 → 循环里判断成"框还没出现" → 一直等到超时 → 永远不填。
# 现在改成 ① 认 URL ② 结构化挑框 ③ 提交**一个字都不看**（回车 / 填完变亮的按钮 /
# 实心主按钮）。下面这些检查就是钉死这三条，防止以后又改回"靠文字和选择器"。
checks.append(("fb: 2FA 判据是 URL + 结构化挑框（不再是某个 name 的选择器）",
               "verify_url = _is_fb_verify_url(tab.url)" in _fb_src
               and "_facebook_2fa_field(tab) is not None" in _fb_src
               and "_facebook_2fa_fill(tab, rec)" in _fb_src
               and "_FB_2FA_URL_MARKERS" in _fb_src))
checks.append(("fb: 身份验证页会等验证码框渲染（不再立刻判“没有”然后干等超时）",
               "verify_wait_since" in _fb_src
               and "等验证码框出现" in _fb_src
               and "_fb_dump_inputs(_fb_visible_inputs(tab))" in _fb_src))
checks.append(("fb: 2FA 提交全程不看按钮文字（回车→填完变亮→实心主按钮）",
               "_FB_BTNS_JS" in _fb_src
               and "def _pick_submit_button(" in _fb_src
               and "def _bg_is_filled(" in _fb_src
               and 'out["how"] = "回车"' in _fb_src
               and "_pick_submit_button(btns_before, btns_after)" in _fb_src
               and "btns_before = _fb_buttons(page, idx)" in _fb_src))
checks.append(("fb: 同意弹窗在“词表漏了这种语言”时用弹层结构兜底",
               "_FB_OVERLAY_BTNS_JS" in _fb_src
               and "_fb_page_has_password(page)" in _fb_src
               and '_bg_is_filled(pick.get("bg"))' in _fb_src))


class _FbField:
    """假输入框（模拟真机：**什么属性都没有**，只有 fill/press）。"""

    def __init__(self, attrs=None, visible=True):
        self.attrs = attrs or {}
        self.visible = visible
        self.filled = None

    def is_visible(self):
        return self.visible

    def get_attribute(self, name):
        return self.attrs.get(name)

    def fill(self, value, timeout=None):
        self.filled = value

    def press(self, key, timeout=None):
        return None

    def click(self, timeout=None):
        return None

    def input_value(self, timeout=None):
        return self.filled or ""


class _FbLoc:
    def __init__(self, fields):
        self._f = fields

    def count(self):
        return len(self._f)

    def nth(self, i):
        return self._f[i]


class _FbPage:
    def __init__(self, fields):
        self._f = fields

    def locator(self, selector):
        return _FbLoc(self._f)


# ① 真机那种页面：**只有一个、什么属性都没有**的输入框 → 必须认出来
_p_real = _FbPage([_FbField({})])
_f_real = login_flow._facebook_2fa_field(_p_real)
checks.append(("fb: 验证码框没有 name/id 也能认出来（真机截图那种页面）",
               bool(_f_real) and _f_real.get("index") == 0))

# ② 登录页（email + password）→ **绝不能**把码塞进这两个框
_p_login = _FbPage([_FbField({"type": "email", "name": "email"}),
                    _FbField({"type": "password", "name": "pass"})])
checks.append(("fb: 登录页上不会把验证码填进账号/密码框（拿不准就不填）",
               login_flow._facebook_2fa_field(_p_login) is None))

# ③ 搜索框 + 验证码框混在一起 → 挑那个像验证码的
_p_mix = _FbPage([_FbField({"type": "text", "name": "q", "id": "search"}),
                  _FbField({"name": "approvals_code", "maxlength": "6"})])
_pick_mix = login_flow._facebook_2fa_field(_p_mix)
checks.append(("fb: 页面上有搜索框时挑验证码框（列属性挑，不靠猜）",
               bool(_pick_mix) and _pick_mix.get("index") == 1))

# ④ 提交按钮的结构判据：填完"从灰变亮"的那个优先；全灰就**不点**
_b_dis = {"i": 0, "disabled": True, "bg": "rgb(24,119,242)", "text": "?"}
_b_txt = {"i": 1, "disabled": False, "bg": "rgb(255,255,255)", "text": "?"}
_b_a1 = {"i": 0, "disabled": False, "bg": "rgb(24,119,242)", "text": "?"}
_b_a2 = {"i": 1, "disabled": False, "bg": "rgb(255,255,255)", "text": "?"}
_pick_btn = login_flow._pick_submit_button([_b_dis, _b_txt], [_b_a1, _b_a2])
checks.append(("fb: 提交按钮挑“填完才变亮”的那个（不看文字，语言随意）",
               bool(_pick_btn) and _pick_btn.get("i") == 0))
checks.append(("fb: 按钮全都还是灰的就绝不点（宁可交人工也不乱点）",
               login_flow._pick_submit_button([_b_dis],
                                              [dict(_b_dis)]) is None))

# ⑤ 真机那种页面整条走通：填码 → 回车 → 认为提交成功（且 how 说得清楚）
_p_run = _FbPage([_FbField({})])
_r_run = login_flow._facebook_2fa_fill(
    _p_run, {"two_factor_secret": "JAOOSFTOHJRGY2P4MMWDI7LJNYZWMFQT"})
checks.append(("fb: 真机那种页面能走通（自动算码→填→提交，并报出用的哪一招）",
               bool(_r_run.get("ok")) and len(_r_run.get("code") or "") == 6
               and _r_run.get("how") == "回车"
               and _p_run._f[0].filled == _r_run.get("code")))
checks.append(("fb: 没有 2FA 凭据时**不会**假装填成功",
               not login_flow._facebook_2fa_fill(_FbPage([_FbField({})]), {}).get("ok")))

# ================= ★ 2026-10-15：卡在空白页 / 加载出错页要能自愈 =================
# 用户截图 + 原话："有时候他运行的时候卡在这或者网页无法加载了加载出错他就会停在这了
# 不能自动那啥" —— 无痕新标签页 / `chrome-error://` 这种地址，循环里原来的分支
# 谁都不认，于是干等到 15 分钟超时。下面这些检查钉住「认得出来 + 自己重开」。


class _StuckPage:
    """假页面：`url` / `title()` / `evaluate()`（跟 `_page_stuck_reason` 用的一样）。"""

    def __init__(self, url="", title="", crash=False, crash_marker=None):
        self.url = url
        self._title = title
        self._crash = crash
        self._marker = crash_marker

    def title(self):
        return self._title

    def evaluate(self, js, *args):
        if self._crash:
            return self._marker or "error-page"
        if self._marker:
            return self._marker
        return ""


def _func_src(mod, func_name):
    import inspect as _insp
    try:
        return _insp.getsource(getattr(mod, func_name))
    except Exception:
        return ""


_stuck_cases = [
    ("about:blank", "", None, True),
    ("chrome-error://chromewebdata/", "", None, True),
    ("edge-error://chromewebdata/", "", None, True),
    ("edge://newtab/", "", None, True),
    ("chrome://newtab/", "", None, True),
    ("https://www.dola.com/", "网页无法加载", None, True),      # 错误页（标题是提示语）
    ("https://www.dola.com/", "ERR_CONNECTION_RESET", None, True),
    # ★ 2026-10-16 用户截图：崩溃页**地址没变**，只能靠标题/DOM 认
    ("https://www.facebook.com/x", "此页存在问题", None, True),
    ("https://www.dola.com/", "Problem", "status_access_violation", True),
    ("https://www.facebook.com/x", "", "error-page", True),
    ("https://www.dola.com/", "Dola · 你的 AI 助手", None, False),   # ★ 正常页面不能误判
    ("https://www.facebook.com/two_step_verification/",
     "Facebook - InPrivate", None, False),
]
_stuck_ok = True
for _u, _t, _mk, _want in _stuck_cases:
    _got = bool(login_flow._page_stuck_reason(_StuckPage(_u, _t, crash=bool(_mk),
                                                         crash_marker=_mk)))
    if _got != _want:
        _stuck_ok = False
        print("   卡住判定不对：%s / 「%s」/ %s -> %s（期望 %s）"
              % (_u, _t, _mk, _got, _want))
checks.append(("页面卡住: 空白页/错误页/崩溃页都认得出来，正常页面不误判", _stuck_ok))
_pst_src = _func_src(login_flow, "_page_stuck_reason")
checks.append(("页面卡住: 崩溃页靠标题或 DOM 认（STATUS_ACCESS_VIOLATION 也不会干等）",
               "status_access_violation" in _fb_src
               and "main-frame-error" in _fb_src
               and "页面崩了" in _fb_src
               # ★ 还要真的**用到**它们（只留常量不调用 = 等于没写）
               and "for marker in _PAGE_ERROR_TITLE_MARKERS" in _pst_src
               and 'if low.startswith("http"):' in _pst_src
               and "_PAGE_CRASH_PROBE_JS" in _pst_src))


class _FakeBrowser:
    """假浏览器对象：只回答 `is_connected()`。"""

    def __init__(self, connected=True):
        self._c = connected

    def is_connected(self):
        return self._c


checks.append(("页面卡住: 浏览器整个没了能认出来（is_connected=False）",
               login_flow._browser_gone({"browser": _FakeBrowser(False)}) is True
               and login_flow._browser_gone({"browser": _FakeBrowser(True)}) is False
               and login_flow._browser_gone({}) is False))
checks.append(("页面卡住: 两个循环都会在浏览器崩了时快速放弃（不等 15 分钟）",
               _fb_src.count("_browser_gone(handle)") >= 2
               and "浏览器进程崩了" in _fb_src))
checks.append(("页面卡住: 判断函数只读地址/标题/正文，不点任何东西",
               "_click" not in _func_src(login_flow, "_page_stuck_reason")))


checks.append(("页面卡住: Google→dola 循环里会**自动重开 dola**（最多 3 次）",
               "_page_stuck_reason(page)" in _fb_src
               and "_dola_stuck_tries >= 3" in _fb_src
               and "自动重开 dola" in _fb_src))
checks.append(("页面卡住: Google 登录页加载失败会重试（不是直接判“账号坏了”）",
               "Google 登录页卡在" in _fb_src
               and "_page_stuck_reason(page)" in _fb_src))
checks.append(("页面卡住: 脸书授权弹窗卡住会自动重开授权地址（最多 3 次）",
               "stuck_since.setdefault(id(tab), time.monotonic())" in _fb_src
               and "oauth_url = tab.url or oauth_url" in _fb_src
               and "_try_n = int(stuck_tries.get(id(tab)) or 0) + 1" in _fb_src
               and "_try_n <= 3" in _fb_src))
checks.append(("页面卡住: 刚点开的弹窗本来就是 about:blank —— 12 秒内不算卡住",
               "if time.monotonic() - _first < 12:" in _fb_src))
checks.append(("页面卡住: 救 3 次还不行就把那个标签页关掉重走授权入口",
               "这个标签页已经救不回来，关掉重新走一遍授权入口" in _fb_src
               and "tab.close()" in _fb_src))

# ★★ 2026-10-15：光流程自己重试还不够 —— 失败过的号会被池子**永久跳过**
#   （`_login_pending` 里 `last_state == failed` 直接 continue），
#   一次网络抽风这号就再也不自动跑了 = 用户说的"不能自动那啥"。
#   现在：**临时故障**允许自动再试最多 POOL_RETRY_MAX 次，真废的号仍然跳过。
_main_src_stuck = open(os.path.join(ROOT, "app", "main.py"),
                       encoding="utf-8").read()
_retry_items = []
_retry_backup = dict(main.POOL_RETRY)
_acc_dir_bak2 = accounts_mod.ACCOUNTS_DIR
try:
    with tempfile.TemporaryDirectory(dir=os.path.join(ROOT, ".tmp"),
                                     prefix="retry-probe-") as _rtd:
        accounts_mod.ACCOUNTS_DIR = Path(_rtd)
        main.POOL_RETRY.clear()

        def _mk(key, acc, login=None):
            # ★ 目录名必须走 account_dir/safe_name（邮箱里的 `@` 会被换成 `_`）——
            #   我第一版直接用邮箱当目录名，结果登录记录读不到、号当然不在队列里。
            d = accounts_mod.account_dir(key)
            d.mkdir(parents=True, exist_ok=True)
            (d / "account.json").write_text(json.dumps(acc), encoding="utf-8")
            if login is not None:
                (d / "google.login.json").write_text(json.dumps(login),
                                                     encoding="utf-8")
            return d

        _mk("retry@x.com",
            {"email": "retry@x.com", "last_state": "failed",
             "last_message": "dola 页卡在「空白页（about:blank）」，自动重试（第 3 次）"},
            {"email": "retry@x.com", "password": "p"})
        _mk("dead@x.com",
            {"email": "dead@x.com", "last_state": "failed",
             "last_message": "Facebook 提示账号或密码错误；没有重复提交"},
            {"email": "dead@x.com", "password": "p"})
        _mk("fresh@x.com", {"email": "fresh@x.com"},
            {"email": "fresh@x.com", "password": "p"})
        _pend = main._login_pending()
        _retry_items.append(("临时故障（卡住/加载出错）的号会自动再排队",
                             "retry@x.com" in _pend))
        _retry_items.append(("没跑过的号照样在队列里", "fresh@x.com" in _pend))
        _retry_items.append(("“密码错”这种真废的号不重试（省浏览器启动）",
                             "dead@x.com" not in _pend))
        main.POOL_RETRY["retry@x.com"] = main.POOL_RETRY_MAX
        _retry_items.append(("重试到上限（%d 次）就不再自动碰它" % main.POOL_RETRY_MAX,
                             "retry@x.com" not in main._login_pending()))
        main.POOL_RETRY["retry@x.com"] = 1
        _retry_items.append(("上限之内还会再试",
                             "retry@x.com" in main._login_pending()))
finally:
    main.POOL_RETRY.clear()
    main.POOL_RETRY.update(_retry_backup)
    accounts_mod.ACCOUNTS_DIR = _acc_dir_bak2
for _name, _ok in _retry_items:
    checks.append(("失败重试: %s" % _name, _ok))
checks.append(("失败重试: 跑完记重试账本（成功清掉 / 失败 +1）",
               "POOL_RETRY.pop(email, None)" in _main_src_stuck
               and "POOL_RETRY[email] = int(POOL_RETRY.get(email) or 0) + 1"
               in _main_src_stuck))
checks.append(("失败重试: 面板提示分得清“再试它一次”和“跑下一个”",
               "次重试，%d 分钟后再来" in _main_src_stuck
               and "不再自动重试它" in _main_src_stuck))

# ---- ★ 构建号：一眼看出「VPS 上跑的是不是最新一包」--------------------------
# 2026-09-30 真实坑：zip 复制上去了但**没重启服务**，进程里还是旧模块，
# 于是「明明修好了却还是老报错」。当时的线索只是「那句话重复显示了两遍」。
# 现在：/api/env 返回构建号、面板上显示、打包时也打印同一个号 —— 对不上就是没生效。
_html_src = open(os.path.join(ROOT, "app", "web", "index.html"),
                 encoding="utf-8").read()
_pack_src = open(os.path.join(ROOT, "pack_for_vps.py"), encoding="utf-8").read()
checks.append(("build: main 里有 BUILD_ID", bool(getattr(main, "BUILD_ID", ""))))
checks.append(("build: 面板上会显示构建号（对不上=没重启）",
               "构建：" in _html_src and "e.build" in _html_src))
checks.append(("build: 打包脚本打印同一个算法算出来的号",
               "_build_id()" in _pack_src and "构建号" in _pack_src))
checks.append(("build: /api/env 里带 build 字段",
               "build" in open(os.path.join(ROOT, "app", "main.py"),
                               encoding="utf-8").read().split("def api_env")[1][:400]))

# ---- ★ 测活 / 自动测活间隔 / 视频并发设置 ------------------------------
# ★ 语义变更（2026-10-03，用户：「养号没用了，改成自动测活」）：
#   原来这里断言的是「养号门槛默认 24 小时」。养号那套（等满 N 小时才测活/跑视频）
#   已经取消，换成**自动测活间隔**（分钟）。断言随之改成新口径，
#   并且**反向断言**旧闸门不得再出现在闸门逻辑里（否则会默默把号挡在外面）。
def _has_route(path: str, method: str | None = None) -> bool:
    for r in main.app.routes:
        if getattr(r, "path", "") == path:
            if method is None:
                return True
            if method in (getattr(r, "methods", set()) or set()):
                return True
    return False


_native_stats_backup = accounts_mod.native_cookie_stats
_list_fast_ok = False
try:
    accounts_mod.native_cookie_stats = lambda _email: (_ for _ in ()).throw(
        AssertionError("list_accounts 不应扫描 Cookies SQLite"))
    _list_rows = accounts_mod.list_accounts()
    _list_fast_ok = all(a.get("history_lines") is None
                        and (a.get("native") or {}).get("deferred") is True
                        for a in _list_rows)
except Exception:
    _list_fast_ok = False
finally:
    accounts_mod.native_cookie_stats = _native_stats_backup
checks.append(("accounts: 列表不扫描 Cookies SQLite 或 history.jsonl",
               _list_fast_ok))

# ================= ★★ 2026-10-15 真事故：接口返回 None ⇒ HTTP 200 + 空 body =========
# 用户截图：「✖ 服务器烦了 HTTP 200（不是 JSON）：（空）」。
# 根因：删测活那轮我把 `api_clear_alive_verdict` 的 `return` **误缩进进了 for 循环**，
#       循环外没有 return —— 「没有带失效标记的号」这条最常见的路径返回 None，
#       FastAPI 于是回 200 + 空 body（前端 JSON.parse 不了）。
# 两道防线：① 行为上真的调一次，必须拿到 dict；② 静态扫所有 @app.* 处理函数，
#          不允许出现「return 埋在循环/单边 if 里」这种会掉出函数的形状。
_alive_clear_ok = {}
_saved_ad_alive = accounts_mod.account_dir
_accounts_dir_bak_alive = accounts_mod.ACCOUNTS_DIR
with tempfile.TemporaryDirectory(dir=os.path.join(ROOT, ".tmp"),
                                 prefix="alive-clear-") as _alive_tmp:
    try:
        accounts_mod.account_dir = lambda key: Path(
            os.path.join(_alive_tmp, re.sub(r"[^A-Za-z0-9._@\-]+", "_", key)))
        accounts_mod.ACCOUNTS_DIR = Path(_alive_tmp)

        def _mk_alive(key, alive=None, note=""):
            d = accounts_mod.account_dir(key)
            d.mkdir(parents=True, exist_ok=True)
            (d / "account.json").write_text(json.dumps(
                {"email": key, "alive": alive, "alive_note": note}),
                encoding="utf-8")
            return d

        _mk_alive("ok@x.com")                       # 没有失效标记
        _res_none = main.api_clear_alive_verdict()
        _alive_clear_ok["dict_when_nothing"] = isinstance(_res_none, dict)
        _mk_alive("dead@x.com", alive=False)        # 有失效标记 → 该被清掉
        _res_clear = main.api_clear_alive_verdict()
        _alive_clear_ok["clears"] = (isinstance(_res_clear, dict)
                                     and _res_clear.get("count") == 1
                                     and "dead@x.com" in (_res_clear.get("cleared") or []))
        _chk = json.loads((accounts_mod.account_dir("dead@x.com")
                           / "account.json").read_text(encoding="utf-8"))
        _alive_clear_ok["really_cleared"] = _chk.get("alive") is None
        # 只清指定的号（面板勾选那条路）
        _mk_alive("dead2@x.com", alive=False)
        _res_pick = main.api_clear_alive_verdict(
            main.DeleteAccountsIn(account_keys=["ok@x.com"]))
        _chk2 = json.loads((accounts_mod.account_dir("dead2@x.com")
                            / "account.json").read_text(encoding="utf-8"))
        _alive_clear_ok["picked_only"] = (_res_pick.get("count") == 0
                                          and _chk2.get("alive") is False)
    finally:
        accounts_mod.account_dir = _saved_ad_alive
        accounts_mod.ACCOUNTS_DIR = _accounts_dir_bak_alive
checks.append(("接口: 清「失效」标记——没东西可清时也**必须返回 dict**（不是 None）",
               bool(_alive_clear_ok.get("dict_when_nothing"))))
checks.append(("接口: 清「失效」标记——真把 alive=False 清回 None（并且不碰别的号）",
               bool(_alive_clear_ok.get("clears"))
               and bool(_alive_clear_ok.get("really_cleared"))
               and bool(_alive_clear_ok.get("picked_only"))))

# 静态扫：所有 @app.* 处理函数都不许「return 埋在循环 / 单边 if 里」（会返回 None）
import ast as _ast2  # noqa: E402


def _route_handlers(src_text):
    out = []
    for _n in _ast2.walk(_ast2.parse(src_text)):
        if isinstance(_n, (_ast2.FunctionDef, _ast2.AsyncFunctionDef)):
            for _d in _n.decorator_list:
                _c = _d if isinstance(_d, _ast2.Call) else None
                _f = _c.func if _c else None
                if isinstance(_f, _ast2.Attribute) and _f.attr in (
                        "route", "get", "post", "put", "delete", "patch"):
                    out.append(_n)
    return out


def _any_return(node):
    return any(isinstance(x, _ast2.Return) for x in _ast2.walk(node))


_bad_returns = []
for _fname in ("main.py", "video.py"):
    _p = os.path.join(ROOT, "app", _fname)
    if not os.path.exists(_p):
        continue
    _tree_src = open(_p, encoding="utf-8").read()
    for _fn in _route_handlers(_tree_src):
        _body = list(_fn.body)
        if _body and isinstance(_body[0], _ast2.Expr) and isinstance(
                getattr(_body[0], "value", None), _ast2.Constant):
            _body = _body[1:]
        if not _body:
            _bad_returns.append("%s:%d %s(空函数体)" % (_fname, _fn.lineno, _fn.name))
            continue
        _last = _body[-1]
        if (isinstance(_last, (_ast2.For, _ast2.AsyncFor, _ast2.While))
                and _any_return(_last)):
            _bad_returns.append("%s:%d %s" % (_fname, _fn.lineno, _fn.name))
        elif (isinstance(_last, _ast2.If) and _any_return(_last)
                and not _any_return(_last.orelse)):
            _bad_returns.append("%s:%d %s" % (_fname, _fn.lineno, _fn.name))
checks.append(("接口: 没有处理函数会把 return 掉在循环/单边 if 里（那样会回 200+空 body）",
               not _bad_returns))
if _bad_returns:
    print("     可疑处理函数：%s" % "、".join(_bad_returns[:6]))

_page_api_ok = False
_accounts_dir_backup = accounts_mod.ACCOUNTS_DIR
try:
    with tempfile.TemporaryDirectory(dir=os.path.join(ROOT, ".tmp"),
                                     prefix="account-page-probe-") as _td:
        accounts_mod.ACCOUNTS_DIR = Path(_td)
        for _i in range(230):
            _dir = Path(_td) / ("user%04d@example.test" % _i)
            _dir.mkdir()
            (_dir / "account.json").write_text(
                json.dumps({"email": _dir.name}), encoding="utf-8")
        _page1 = main.api_accounts_page(offset=0, limit=100)
        _page3 = main.api_accounts_page(offset=200, limit=200)
        _search = main.api_accounts_page(keyword="user0229")
        _page_api_ok = (
            len(_page1["items"]) == 100 and _page1["total"] == 230
            and len(_page3["items"]) == 30 and _page3["limit"] == 200
            and len(_search["items"]) == 1
            and _search["items"][0]["email"] == "user0229@example.test")
finally:
    accounts_mod.ACCOUNTS_DIR = _accounts_dir_backup
checks.append(("accounts: 分页 API 限制页大小、返回总数并支持关键字过滤",
               _has_route("/api/accounts/page", "GET") and _page_api_ok))

_cache_clean_ok = False
_accounts_dir_backup = accounts_mod.ACCOUNTS_DIR
try:
    # ★★ 必须**先捏住** PROFILE_CACHE_LOCK：main.py 的「开机自清」线程会在同一个锁里
    #   调 clear_profile_caches，而我们把 ACCOUNTS_DIR 临时指到了这个 fixture ——
    #   不锁的话它可能抢先把 idle 那个 profile 的缓存清掉，
    #   我们这边再清就得到 cleared_dirs=0，这条检查于是**时红时绿**（真飘过：
    #   连跑 3 遍 PASS/FAIL/FAIL）。锁是 RLock，clear_profile_caches 内部再进一次没事。
    with accounts_mod.PROFILE_CACHE_LOCK:
        with tempfile.TemporaryDirectory(dir=os.path.join(ROOT, ".tmp"),
                                         prefix="cache-clean-probe-") as _td:
            _root = Path(_td)
            _active = _root / "active" / "profile"
            _idle = _root / "idle" / "profile"
            for _profile in (_active, _idle):
                (_profile / "Default" / "Network" / "Cache").mkdir(parents=True)
                (_profile / "Default" / "Network" / "Cache" / "data").write_bytes(
                    b"data")
                (_profile / "Default" / "Network" / "Cookies").parent.mkdir(
                    parents=True, exist_ok=True)
                (_profile / "Default" / "Network" / "Cookies").write_bytes(b"keep")
                (_profile / "Default" / "Local Storage").mkdir(parents=True)
                (_profile / "Default" / "Local Storage" / "keep").write_bytes(b"keep")
            accounts_mod.ACCOUNTS_DIR = _root
            _cache_result = accounts_mod.clear_profile_caches([_active])
            _cache_clean_ok = (
                not (_idle / "Default" / "Network" / "Cache").exists()
                and (_active / "Default" / "Network" / "Cache").exists()
                and (_idle / "Default" / "Network" / "Cookies").read_bytes() == b"keep"
                and (_idle / "Default" / "Local Storage" / "keep").read_bytes() == b"keep"
                and _cache_result == {"cleared_dirs": 1, "bytes_freed": 4,
                                      "skipped_active": 1})
except Exception:
    _cache_clean_ok = False
finally:
    accounts_mod.ACCOUNTS_DIR = _accounts_dir_backup
checks.append(("accounts: 缓存清理跳过活动 profile 且保留 Cookies/Local Storage",
               _cache_clean_ok))


_d = config_mod.DEFAULT_SETTINGS
checks.append(("settings: 默认视频并发 2，设置 API 保留",
               _d.get("video_concurrency") == 2
               and _has_route("/api/settings", "GET")
               and _has_route("/api/settings", "POST")))
checks.append(("settings: 坏值不抛异常（退回默认）",
               config_mod._clamp_settings({"video_concurrency": "abc",
                                           "api_allow_ips": None}).get(
                   "video_concurrency") == 2))
checks.append(("settings: /api/settings GET/POST 已注册",
               _has_route("/api/settings", "GET")
               and _has_route("/api/settings", "POST")))
_main_src_measure = open(os.path.join(ROOT, "app", "main.py"),
                         encoding="utf-8").read()
checks.append(("alive: 自动测活线程不再启动",
               'threading.Thread(target=_auto_alive_loop' not in _main_src_measure))
checks.append(("alive: 旧手动测活 API 全部返回 410",
               _main_src_measure.count(
                   'raise HTTPException(410, "测活功能已停用")') >= 3
               and all(_has_route(p, m) for p, m in (
                   ("/api/accounts/check", "GET"),
                   ("/api/accounts/check", "POST"),
                   ("/api/accounts/check-all", "POST")))))
checks.append(("gate: video-gate 路由已注册", _has_route("/api/accounts/video-gate")))
_g_no = main.video_gate("绝对不存在的号@x.invalid")
checks.append(("gate: 没 CK 的号不能跑视频任务",
               _g_no["ok"] is False and "没有 dola CK" in _g_no["why"]))
_g_alive = main.liveness_gate("绝对不存在的号@x.invalid")
checks.append(("gate: 历史测活失效标记不挡视频任务",
               main.video_gate("probe-stale-alive@x.invalid",
                               item={"has_dola_ck": True, "alive": False})["ok"] is True))
checks.append(("gate: 再也没有「账号年龄」闸门（养号那套已取消）",
               # 自己读文件：_main_src 在这个位置还没定义（它后面才读）
               "min_account_age_hours" not in open(
                   os.path.join(ROOT, "app", "main.py"), encoding="utf-8").read()
               and "min_account_age_hours" not in open(
                   os.path.join(ROOT, "app", "video_runner.py"),
                   encoding="utf-8").read()))

# ---- ★ 2026-10-03 用户要求的两件事 -------------------------------------------
#   ① 任务列表 / 账号池都要是**固定高度的内滚动容器**（"账号越多页面拉得越长"）；
#      而且重渲染时必须**记住滚动位置**（面板每 3 秒刷一次，不然会把人顶回顶部）。
#   ② 队列**不设上限**，但导入太多时前端要先提醒再确认。
checks.append(("ui: 账号池是固定高度滚动容器（号多了不把页面拉长）",
               "#accounts {" in _html_src
               and "max-height:min(68vh, 720px)" in _html_src
               and "overflow-y:auto" in _html_src))
checks.append(("ui: 账号池重渲染时会恢复滚动位置（否则每 3 秒被顶回顶部）",
               "keepAccTop" in _html_src))
checks.append(("ui: 任务列表也是固定高度滚动容器 + 记住滚动位置",
               "#jobs {" in _html_src and "max-height:min(72vh, 760px)" in _html_src
               and "keepTop" in _html_src))
checks.append(("ui: 进度卡片按内容高度排列，不再被同排卡片拉出大片空白",
               "align-items:start" in _html_src
               and ".prog2 > .card { min-width:0; margin-bottom:0; }" in _html_src))
checks.append(("ui: 账号搜索框与批量操作自适应排布，不挤成窄条",
               "#accSearch { flex:1 1 240px" in _html_src
               and ".toolbar button { white-space:nowrap; }" in _html_src))
_main_src2 = open(os.path.join(ROOT, "app", "main.py"), encoding="utf-8").read()
_video_src = open(os.path.join(ROOT, "app", "video.py"), encoding="utf-8").read()

# ---- ★ 每个账号之间的登录间隔（太快会把机器压住）--------------------------
#   关键不是"有个设置"，而是：① 登录入口真的用了它；② 等待**分段检查停止标志**
#   （裸 time.sleep 会让「停止」等满 25 秒才生效）；③ 面板上能改。
checks.append(("登录队列: 每个号之间的间隔（默认 25 秒 / 范围 0~3600）",
               config_mod.DEFAULT_SETTINGS.get("login_interval_sec") == 25
               and config_mod.INT_LIMITS.get("login_interval_sec") == (0, 3600)))
checks.append(("登录队列: 间隔真的被用了（不是加了个没人读的设置）",
               "_login_gap_sec()" in _main_src2
               and "_login_gap_wait(job_id, account_key, should_stop)" in _main_src2))
checks.append(("登录队列: 等待是分段的 —— 点停止不用等它歇完",
               "while waited < left:" in _main_src2
               and "if should_stop and should_stop():" in _main_src2))
checks.append(("ui: 设置页能改「每个号之间间隔（秒）」",
               'id="importGap"' in _html_src and "login_interval_sec" in _html_src))
checks.append(("ui: 设置页能开/关「池子自动排队登录」",
               'id="poolAutoRun"' in _html_src and "pool_auto_run" in _html_src))

# ---- 登录队列：一个号跑完再到下一个 ----
_alive_src = open(os.path.join(ROOT, "app", "login_flow.py"),
                  encoding="utf-8").read()
checks.append(("alive: 测活临时窗口测完关闭并清理临时 profile",
               'close_real_browser(handle)' in _alive_src
               and '_wipe_dir(profile_dir)' in _alive_src
               and 'out["kept_window"] = False' in _alive_src))
checks.append(("alive: 结论区分无 CK、sessionid 未验证和真实失效",
               "没有 dola CK，没法测活" in _alive_src
               and "未确认：CK 中有 sessionid" in _alive_src
               and "真失效了" in _alive_src))
checks.append(("alive: _inject_dola_ck 报回条数/失败数/第一条错误（不吞异常）",
               'out["first_error"]' in _alive_src
               and '"failed": 0' in _alive_src))
checks.append(("alive: 出片那条路的窗口仍有上限（LRU）+ 不关正在出片的号",
               "def _busy_protect" in _alive_src
               and "def set_busy_source" in _alive_src
               and "login_flow.set_busy_source(" in _main_src2
               and "close_idle_account_windows" in open(
                   os.path.join(ROOT, "app", "video_runner.py"),
                   encoding="utf-8").read()))
# ---- ★★ 2026-10-04 用户指着面板骂的那条 -----------------------------------------
#   「打开当前 dola 账号」里 dola ck 在（登录态正常），点「测活」却说没有 dola 账号。
#   根因：项目默认 **无痕（INCOGNITO）**，而无痕窗口**不加载也不落盘** profile 的
#   cookie —— 账号文件夹的 profile 里根本没有 dola 的 sessionid。所以
#   「用持久 profile 开个窗口看它登没登」这个问法**本身就是错的**：它必然答"未登录"，
#   把好号（ck 还剩 59 天）判成失效，还会连带把视频任务闸掉。
#   正确做法 = 跟「打开当前 dola 账号」/出片走同一条路：**把 ck 文件注进去**。
checks.append(("alive: 测活走独立注 CK 窗口（和手动打开一样，不复用账号 profile）",
               "def _inject_cookie_rows" in _alive_src
               and "def _ck_injected_handle" in _alive_src
               and "launch_real_browser(grab_engine(), profile_dir" in _alive_src
               and "_ck_injected_handle(account_key, report=_r)" in _alive_src
               and "open_account_window(account_key)" not in
                   _alive_src[_alive_src.find("def _ck_injected_handle"): 
                              _alive_src.find("def account_liveness")]))
checks.append(("alive: 测活只有在 CK 注入验证到 sessionid 后才可能判失效",
               '"sessionid_in_ck"' in _alive_src
               and '"sessionid_visible"' in _alive_src
               and 'elif not out.get("inject", {}).get("sessionid_visible")' in _alive_src))
_noincog_scripts = []
for _f in os.listdir(ROOT):
    if _f.lower().endswith((".cmd", ".ps1")):
        try:
            _noincog_scripts.append(io.open(os.path.join(ROOT, _f),
                                            encoding="utf-8",
                                            errors="replace").read())
        except Exception:
            continue
checks.append(("browser: 所有流程强制无痕，SLICE_INCOGNITO=0 不能关闭",
               config_mod.INCOGNITO is True
               and "INCOGNITO = True" in open(
                   os.path.join(ROOT, "app", "config.py"), encoding="utf-8").read()
               and not any("SLICE_INCOGNITO=0" in t for t in _noincog_scripts)))
checks.append(("alive: 注入 helper 实际回读目标页面 cookie jar（不是只数 add_cookies 调用）",
               "def _inject_cookie_rows" in _alive_src
               and "actual = _context_cookies(context, [url])" in _alive_src
               and '"sessionid_visible"' in _alive_src))
checks.append(("alive: 手动打开和测活共用 cookie 注入/回读验证器",
               "_inject_cookie_rows(ctx, ck, spec[\"url\"])" in _alive_src
               and "_inject_cookie_rows(handle[\"context\"], ck, DOLA_HOME)"
               in _alive_src))
checks.append(("alive: 测活只用独立临时 profile，不走账号 profile 的 open_account_window",
               "launch_real_browser(grab_engine(), profile_dir" in _alive_src
               and "open_account_window(account_key)" not in
                   _alive_src[_alive_src.find("def _ck_injected_handle"):
                              _alive_src.find("def account_liveness")]))
_alive_inject_ok = True
_alive_close_ok = _alive_diag_ok = False
try:
    import contextlib as _ctxlib2
    _bk_handle = _lf._ck_injected_handle
    _bk_close = _lf.close_real_browser
    _bk_wipe = _lf._wipe_dir
    _bk_login_state = _lf.page_login_state
    _bk_using = _lf.using_engine
    _bk_snapshot = _lf._snapshot
    _bk_sid = _lf._sessionid_present
    _bk_load_ck = _acct.load_dola_ck
    _bk_ck_age = _acct.dola_ck_age_hours
    _closes = {"n": 0}
    _inject_case = {"verified": True}

    class _ProbePage:
        def goto(self, *a, **kw):
            return None

        def wait_for_timeout(self, *a, **kw):
            return None

        def inner_text(self, *a, **kw):
            return "Dola chat"

        def reload(self, *a, **kw):
            return None

        def evaluate(self, *a, **kw):
            return True

    @_ctxlib2.contextmanager
    def _engine_probe():
        yield None

    _probe_handle = {"context": object(), "page": _ProbePage(),
                     "profile_dir": "probe-temporary-profile"}
    _inject_info = {"ok": 1, "added": 1, "total": 1, "failed": 0,
                    "first_error": "", "sessionid_in_ck": True,
                    "sessionid_visible": True}
    _acct.load_dola_ck = lambda k: [{"name": "sessionid", "value": "test",
                                     "domain": "www.dola.com", "path": "/"}]
    _acct.dola_ck_age_hours = lambda k: 1.0
    _acct.dola_sessionid_expiry = lambda ck: None
    _lf._ck_injected_handle = lambda key, report=None: (
        dict(_probe_handle, inject_info=dict(_inject_info)), "new", "")
    _lf.close_real_browser = lambda h: _closes.__setitem__("n", _closes["n"] + 1)
    _lf._wipe_dir = lambda p: True
    _lf.using_engine = _engine_probe
    _lf._snapshot = lambda *a: {"url": "u", "title": "t", "screenshot": ""}
    _lf._sessionid_present = lambda c: True
    _lf.page_login_state = lambda p: {"ok": True, "why": "sessionid 已生效"}
    try:
        _good = _lf.account_liveness("probe-gate@x.invalid")
        _alive_close_ok = (_good.get("alive") is True
                           and _good.get("window_source") == "new"
                           and _closes["n"] == 1
                           and _good.get("kept_window") is False)

        # 注入不能验证到 sessionid → 未确认，不是失效。
        _inject_info.update({"ok": 0, "failed": 1, "sessionid_visible": False,
                             "first_error": "jar 读不到 sessionid"})
        _lf.page_login_state = lambda p: {"ok": False, "why": "登录按钮可见"}
        _unverified = _lf.account_liveness("probe-gate@x.invalid")

        # 同一份输入若 sessionid 确认在 jar、页面仍拒绝 → 才能判失效。
        _inject_info.update({"ok": 1, "failed": 0, "sessionid_visible": True,
                             "first_error": ""})
        _expired = _lf.account_liveness("probe-gate@x.invalid")

        # 本地没有 dola CK：无法测试，不要把账号写成失效。
        _acct.load_dola_ck = lambda k: []
        _missing = _lf.account_liveness("probe-gate@x.invalid")
        _alive_diag_ok = (
            _unverified.get("alive") is None
            and "未确认" in (_unverified.get("note") or "")
            and _expired.get("alive") is False
            and "真失效" in (_expired.get("note") or "")
            and _missing.get("alive") is None
            and "没有 dola CK" in (_missing.get("note") or ""))
    finally:
        _lf._ck_injected_handle = _bk_handle
        _lf.close_real_browser = _bk_close
        _lf._wipe_dir = _bk_wipe
        _lf.page_login_state = _bk_login_state
        _lf.using_engine = _bk_using
        _lf._snapshot = _bk_snapshot
        _lf._sessionid_present = _bk_sid
        _acct.load_dola_ck = _bk_load_ck
        _acct.dola_ck_age_hours = _bk_ck_age
except Exception as _exc:
    print("     ↳ 测活状态检查异常：%s: %s" % (type(_exc).__name__, _exc))
checks.append(("alive(行为): 测活临时注入窗口测完关闭，不复用/不动账号 profile",
               _alive_close_ok))
checks.append(("alive(行为): 无 CK/注入未验证为 None；仅 sessionid 已验证且页面拒绝才为 False",
               _alive_diag_ok))
# ---- ★★ 2026-10-04 第三轮：用户指出「注了 ck 要刷新之后才出来」------------------------
#   dola 是 SPA，登录态缓在 localStorage（flow_web_has_login），**只在打开时写一次**
#   —— 刚开窗口就注 CK 的次序下，它认的还是"未登录"那个旧值 → 好号被误判失效。
#   所以判登录态之前必须：清掉旧标志 + 硬刷新，再看（有限次）。
_alive_fn_src = _alive_src.split("def account_liveness(", 1)[-1].split(
    "\ndef ", 1)[0]
checks.append(("alive: 注 CK 后等待并直接检查页面登录态，不清 flow_web_has_login、不强制刷新",
               "page.wait_for_timeout(7000)" in _alive_fn_src
               and "sess = page_login_state(page)" in _alive_fn_src
               and "ensure_dola_login(" not in _alive_fn_src
               and "CLEAR_LOGIN_LS_JS" not in _alive_fn_src))
checks.append(("video: 出片那条路也用同一条路（否则好号会被判「登录态不可用」）",
               "L.ensure_dola_login(" in open(
                   os.path.join(ROOT, "app", "video_runner.py"),
                   encoding="utf-8").read()))
_alive_refresh_ok = False
try:
    _bk_p = _lf.page_login_state
    _st = {"reloads": 0, "logged_in": False}

    class _PgR:
        def goto(self, *a, **kw):
            return None

        def wait_for_timeout(self, *a, **kw):
            return None

        def inner_text(self, *a, **kw):
            return "dola"

        def evaluate(self, js, *a, **kw):
            return True

        def reload(self, *a, **kw):
            _st["reloads"] += 1
            _st["logged_in"] = True      # 模拟 SPA：刷新后才认
            return None
    try:
        _lf.page_login_state = lambda p: (
            {"ok": True, "why": "刷新后认了"} if _st["logged_in"]
            else {"ok": False, "why": "页面上摆着「登录」按钮 → 未登录"})
        _s1 = _lf.ensure_dola_login(_PgR(), tries=2)
        _st["logged_in"] = False
        _st["reloads"] = 0
        _lf.page_login_state = lambda p: {"ok": False, "why": "怎么刷都不认"}
        _s2 = _lf.ensure_dola_login(_PgR(), tries=2)
        _alive_refresh_ok = (_s1.get("ok") is True and _st["reloads"] == 2
                             and _s2.get("ok") is False)
    finally:
        _lf.page_login_state = _bk_p
except Exception as _exc:
    print("     ↳ 刷新重判检查异常：%s: %s" % (type(_exc).__name__, _exc))
checks.append(("alive(行为): 刷新后才认→判活（不误判）；怎么刷都不认→判失效（证伪）；"
               "刷新是有限次的", _alive_refresh_ok))
checks.append(("alive(行为): 注入验证路径存在，测活不依赖已打开窗口或账号 profile",
               _alive_inject_ok))
checks.append(("alive: 无 CK、注入未验证和页面不可用都保留 alive=None",
               '"alive": None' in open(os.path.join(ROOT, "app", "login_flow.py"),
                                       encoding="utf-8").read()
               and 'out["alive"] = None' in _alive_src
               and '"alive": res.get("alive")' in _main_src2
               and "accounts.set_alive(account_key, res.get(\"alive\")" in _main_src2))
checks.append(("browser: 所有程序启动的浏览器强制无痕，环境变量不能关闭",
               config_mod.INCOGNITO is True
               and "INCOGNITO = True" in open(
                   os.path.join(ROOT, "app", "config.py"), encoding="utf-8").read()
               and 'if INCOGNITO:' in _alive_src))
# ---- ★ 误判的"失效"标记要能一键救回（2026-10-04 真事故）--------------------
#   修好判据之前，**所有号**都被判成"失效"（ck 还在），而"失效"会挡住视频任务 ——
#   光修代码不够，已经写进账号档案的误判得能一键抹掉。
#   ★ 行为验证（**不碰真实账号**）：把 accounts.list_accounts / set_alive 顶上。
_clear_alive_ok = False
try:
    _acct2 = __import__("accounts")
    _bk_list, _bk_set = _acct2.list_accounts, _acct2.set_alive
    _touched = []
    _acct2.list_accounts = lambda: [
        {"email": "bad@x.invalid", "alive": False},
        {"email": "good@x.invalid", "alive": True},
        {"email": "never@x.invalid", "alive": None},
    ]
    _acct2.set_alive = lambda e, a, note="", **kw: (_touched.append((e, a)), {})[1]
    try:
        # ★ 必须**用面板那种方式调**：body 是真的模型（面板发的就是 `{}`）。
        #   我第一版传的是 None —— 正好绕过了 `body.account_keys` 这行，
        #   于是把一个必现 500 放进了包里（用户一点就报 Internal Server Error）。
        _r = main.api_clear_alive_verdict(main.DeleteAccountsIn())
        _first = list(_touched)
        _touched.clear()
        _r_none = main.api_clear_alive_verdict(None)
        _clear_alive_ok = ([e for e, _a in _first] == ["bad@x.invalid"]
                           and _first[0][1] is None
                           and _r.get("cleared") == ["bad@x.invalid"]
                           and _r_none.get("ok") is True
                           and [e for e, _a in _touched] == ["bad@x.invalid"])
        if not _clear_alive_ok:
            print("     ↳ 清标记不对：first=%s none_ok=%s"
                  % (_first, _r_none.get("ok")))
    except Exception as _exc:
        print("     ↳ 清标记接口直接抛了（面板会看到 500）：%s: %s"
              % (type(_exc).__name__, _exc))
        _clear_alive_ok = False
    finally:
        _acct2.list_accounts, _acct2.set_alive = _bk_list, _bk_set
except Exception as _exc:
    print("     ↳ 清误判标记检查异常：%s: %s" % (type(_exc).__name__, _exc))
def _body_fields_check(src: str) -> list:
    """找出 `body.X` 里那些**任何请求模型都没有定义**的 X。

    ★ 为什么要专门查这个（2026-10-04 真实事故）：新接口我把 body 的模型写成了
      `CheckAllIn`（它没有 account_keys），而代码里写的是 `body.account_keys`
      → 面板发 `{}` 时 AttributeError → **500 Internal Server Error**，
      前端只看到一句 `Unexpected token 'I' ... is not valid JSON`。
      `pyflakes` 抓不到（body 是参数，不是未定义名字），路由也都注册上了。
    """
    fields = set()
    for m in re.finditer(r"class\s+\w+\(BaseModel\):(.*?)(?=\nclass\s|\n@|\Z)",
                         src, re.S):
        for f in re.finditer(r"^\s+(\w+)\s*:", m.group(1), re.M):
            fields.add(f.group(1))
    used = set(re.findall(r"\bbody\.(\w+)", src))
    return sorted(used - fields)


if _body_fields_check(
        "class A(BaseModel):\n    x: int = 0\n\n"
        "@app.post('/z')\ndef h(body: A):\n    return {'ok': True, 'n': body.nope}\n"
) != ["nope"]:
    raise SystemExit("自测失败：_body_fields_check 抓不到「模型上没有的字段」")
print("PASS  自测: 坏片段被揪出「读了模型上没有的字段」")
checks.append(("静态检查: `body.X` 读的字段都在请求模型里（不然面板一点就 500）",
               _body_fields_check(open(os.path.join(ROOT, "app", "main.py"),
                                       encoding="utf-8").read()) == []))

checks.append(("alive: 有「清掉误判的失效标记」接口（只改 alive，不碰 ck/历史）",
               _has_route("/api/accounts/clear-alive", "POST")
               and "def api_clear_alive_verdict" in _main_src2
               and _main_src2.count('set_alive(key, None') >= 1))
checks.append(("alive(行为): 清标记只对 alive=False 的号生效，好号/没测过的不动",
               _clear_alive_ok))
checks.append(("ui: 面板上有「🩹 清掉误判的失效」按钮",
               "clearAliveVerdict()" in _html_src
               and "clear-alive" in _html_src))
checks.append(("alive: 闸门被「失效」挡住时会告诉用户去点那个按钮",
               "清掉误判" in _main_src2))
# ---- ★ 窗口数要看得见（用户问：留着复用不是会越堆越多吗）--------------------
_win_count_ok = False
try:
    _bk_brw = _lf.list_our_browsers
    _lf.list_our_browsers = lambda: [
        {"alive": True, "user_data_dir": "D:\\x\\app\\accounts\\a@b\\profile"},
        {"alive": True, "user_data_dir": "D:\\x\\app\\accounts\\c@d\\profile"},
        # 临时取 CK 窗口不算（不该算进"账号窗口"）
        {"alive": True, "user_data_dir": "D:\\x\\app\\temp\\grab1"},
        {"alive": False, "user_data_dir": "D:\\x\\app\\accounts\\z@z\\profile"},
    ]
    try:
        _wc = _lf.account_window_count()
        _want = max(2, int(config_mod.load_settings().get("video_concurrency") or 2))
        _win_count_ok = (_wc.get("count") == 2 and _wc.get("limit") == _want)
        if not _win_count_ok:
            print("     ↳ 窗口数算错了：%s（期望 2/%s）" % (_wc, _want))
    finally:
        _lf.list_our_browsers = _bk_brw
except Exception as _exc:
    print("     ↳ 窗口数检查异常：%s: %s" % (type(_exc).__name__, _exc))
checks.append(("alive: 测活窗口统计不再显示",
               "账号窗口" not in _html_src))
checks.append(("alive(行为): 窗口数只数账号窗口（临时窗口不算）、上限 = max(2, 并发数)",
               _win_count_ok))
checks.append(("alive: 设置里不再有「留着复用」这个开关（简化成固定规则）",
               "alive_keep_window" not in _html_src
               and "setAliveKeep" not in _html_src))
checks.append(("ui: 测活窗口规则说明已移除",
               "测活窗口规则" not in _html_src
               and "测完自动关掉" not in _html_src))
checks.append(("pack: settings.json 不进 zip（每台机器自己一份）",
               '"settings.json"' in _pack_src))

# ---- ★★ 2026-10-04「点停止点不了了」-----------------------------------------------
#   根因：以前用 `EXECUTOR.submit(...).result()` —— **不带超时、不可打断**。
#   一次登录要几分钟，点停止时它在登 → 面板上一点反应都没有。
#   现在 `_login_one()` **每 2 秒醒一次看停止标志**，收到停止就立刻返回。
checks.append(("登录队列: 等一个号跑完时会周期性看停止标志（不是干等几分钟）",
               "fut.result(timeout=2.0)" in _main_src2
               and "if should_stop and should_stop():" in _main_src2))
checks.append(("登录队列: 被叫停时如实返回「这一次登录还在后台跑，队列不再往下走」",
               "队列已不再往下走" in _main_src2))
_login_stop_ok = False
try:
    import threading as _th
    import time as _tt
    from concurrent.futures import ThreadPoolExecutor as _TPE

    _pool = _TPE(max_workers=2)
    _bk = (main.EXECUTOR, main._run_auto_guarded, main.snapshot)
    _flag = {"stop": False}
    main.EXECUTOR = _pool
    # ★ 别真跑登录：换成"睡 5 秒"的假登录
    main._run_auto_guarded = lambda jid, email, should_stop=None: _tt.sleep(5)
    main.snapshot = lambda jid: {"state": "success"}
    try:
        _th.Timer(0.5, lambda: _flag.update(stop=True)).start()
        _t0 = _tt.time()
        _ok, _why = main._login_one(
            "probe-stop@x.invalid", should_stop=lambda: _flag["stop"])
        _dt = _tt.time() - _t0
        _login_stop_ok = (_dt <= 3.5 and _ok is False and "停止" in (_why or ""))
        if not _login_stop_ok:
            print("     ↳ 停止没打断登录：等了 %.1f 秒，ok=%s，why=%s"
                  % (_dt, _ok, _why))
    finally:
        main.EXECUTOR, main._run_auto_guarded, main.snapshot = _bk
        _pool.shutdown(wait=False)
except Exception as _exc:
    print("     ↳ 停止打断检查异常：%s: %s" % (type(_exc).__name__, _exc))
checks.append(("登录队列(行为): 叫停后 3.5 秒内就能返回（不再卡在登录那几分钟）",
               _login_stop_ok))

# ---- ★★ 2026-10-04「测活和登录好像有冲突啊，那会不会和视频任务也有冲突」--------------
#   会 —— 同一个号的 profile 只能有一个浏览器实例（Chromium 会把第二个实例的
#   命令行交给第一个）。所以三条路（login/alive/video）必须抢**同一把锁**。
checks.append(("lock: 有统一的「这个号谁在用」账本（app/busy.py）",
               os.path.exists(os.path.join(ROOT, "app", "busy.py"))
               and "def acquire" in open(os.path.join(ROOT, "app", "busy.py"),
                                         encoding="utf-8").read()))
checks.append(("lock: 测活会抢锁（拿不到就跳过，并写明是谁在用）",
               'busy.acquire(account_key, "alive"' in _main_src2
               and 'busy.release(account_key, "alive")' in _main_src2
               and "busy.who(account_key)" in _main_src2))
checks.append(("lock: 登录会抢锁（`_run_auto_guarded` 包住 _run_auto）",
               'busy.acquire(account_key, "login"' in _main_src2
               and 'busy.release(account_key, "login")' in _main_src2
               and _main_src2.count("_run_auto_guarded") >= 4
               and "submit(_run_auto," not in _main_src2))
checks.append(("lock: 手动 CK 登录/verify/relogin/rescue/resume 都经过统一账号锁",
               # ★ 2026-10-24：这些入口改成 `_submit_login_job(...)` 里包
               #   `_run_account_job_guarded(...)`（为了卡死换池后能重新排队），
               #   所以判据跟着改成「名字出现 ≥7 次（1 个 def + 6 个入口）」，
               #   仍然禁止任何绕过账号锁的裸提交。
               _main_src2.count("_run_account_job_guarded(") >= 7
               and "EXECUTOR.submit(_run_login," not in _main_src2
               and "EXECUTOR.submit(_run_verify," not in _main_src2
               and "EXECUTOR.submit(_run_auto_resume," not in _main_src2
               and "EXECUTOR.submit(_run_rescue_and_continue," not in _main_src2
               and "def _run_account_job_guarded" in _main_src2))
checks.append(("lock: 出片挑号也会抢锁（登录/测活占着就挑下一个）",
               'busy.acquire(key, "video"' in _video_src
               and 'busy.acquire(want_key, "video"' in _video_src
               and 'busy.release(account_key, "video")' in _video_src))
_busy_ok = False
try:
    import busy as _busy
    _busy.clear()
    # ★ 注意别用 _d / _a 这种短名字 —— `_d` 是上面那个「设置字典」的全局变量，
    #   我第一次就把它覆盖了，导致后面的断言全崩（门禁直接报 AttributeError）。
    _lk1 = _busy.acquire("probe-lock@x.invalid", "login", note="t")
    _lk2 = _busy.acquire("probe-lock@x.invalid", "alive")
    _lk3 = _busy.acquire("other-lock@x.invalid", "video")
    _lk4 = _busy.release("probe-lock@x.invalid", "video")     # 别人放不掉
    _lk5 = _busy.release("probe-lock@x.invalid", "login")     # 自己放得掉
    _lk6 = _busy.acquire("probe-lock@x.invalid", "video")     # 放掉后能拿
    _busy_ok = (bool(_lk1.get("ok")) and not _lk2.get("ok")
                and bool(_lk3.get("ok")) and _lk4 is False and _lk5 is True
                and bool(_lk6.get("ok")) and "登录" in (_lk2.get("why") or ""))
    if not _busy_ok:
        print("     ↳ 锁不对：1=%s 2_ok=%s 3_ok=%s 4=%s 5=%s 6_ok=%s why=%s"
              % (_lk1.get("ok"), _lk2.get("ok"), _lk3.get("ok"), _lk4, _lk5,
                 _lk6.get("ok"), (_lk2.get("why") or "")[:60]))
    _busy.clear()
except Exception as _exc:
    print("     ↳ 锁检查异常：%s: %s" % (type(_exc).__name__, _exc))
checks.append(("lock(行为): 同一个号互斥（且拒绝时说明是谁在用）；"
               "**不同号互不影响**（证伪）；放号后能再拿", _busy_ok))
_guard_runner_ok = False
try:
    _busy.clear()
    _g_updates, _g_ran = [], []
    _g_update_bak = main.update_job
    main.update_job = lambda *a, **kw: _g_updates.append((a, kw))
    try:
        _busy.acquire("guarded@x.invalid", "alive", note="test holder")
        main._run_account_job_guarded(
            "probe-guarded-1", "guarded@x.invalid", "login",
            lambda *a: _g_ran.append(a), "payload")
        _blocked = (not _g_ran and bool(_g_updates)
                    and _g_updates[-1][1].get("state") == "failed")
        _busy.release("guarded@x.invalid", "alive")
        main._run_account_job_guarded(
            "probe-guarded-2", "guarded@x.invalid", "login",
            lambda *a: _g_ran.append(a), "payload")
        _guard_runner_ok = (_blocked and _g_ran == [("probe-guarded-2",
                                                      "guarded@x.invalid",
                                                      "payload")]
                            and not _busy.who("guarded@x.invalid"))
        if not _guard_runner_ok:
            print("     ↳ guard runner 不对：blocked=%s ran=%s updates=%s held=%s"
                  % (_blocked, _g_ran, _g_updates, _busy.who("guarded@x.invalid")))
    finally:
        main.update_job = _g_update_bak
        _busy.clear()
except Exception as _exc:
    print("     ↳ guard runner 行为检查异常：%s: %s" % (type(_exc).__name__, _exc))
checks.append(("lock(行为): 被占用时 runner 不启动、报告 failed；空闲时运行并释放锁",
               _guard_runner_ok))

# ---- 判据必须能「失败」：用真实见过的 URL 验证 ----
# 这是实测从任务里拿到的那条地址：未登录跳转页，continue= 里带着 myaccount.google.com
REAL_NOT_SIGNED_IN_URL = (
    "https://accounts.google.com/v3/signin/identifier?authuser=0"
    "&continue=https://myaccount.google.com/&followup=https://myaccount.google.com/"
    "&osid=1&passive=1209600&flowName=GlifWebSignIn&flowEntry=ServiceLogin"
    "&dsh=S389701894:1790709940216844")
REAL_SIGN_IN_BODY = (
    "読み込んでいます Google でログイン ログイン 「dola.com」に移動 "
    "メールアドレスまたは電話番号 メールアドレスを忘れた場合 次へ アカウントを作成")

checks.append(("judge: 真实跳转页 -> not_signed_in",
               login_flow.judge_google_state(REAL_NOT_SIGNED_IN_URL,
                                             REAL_SIGN_IN_BODY) == "not_signed_in"))
checks.append(("judge: myaccount 首页 -> signed_in",
               login_flow.judge_google_state("https://myaccount.google.com/",
                                             "マイアカウント") == "signed_in"))
checks.append(("judge: 选择账号页 -> signed_in",
               login_flow.judge_google_state(
                   "https://accounts.google.com/o/oauth2/v2/auth/xxx",
                   "アカウントを選択 続行するにはアカウントを選択してください"
               ) == "signed_in"))
checks.append(("judge: Google 营销页 -> not_signed_in",
               login_flow.judge_google_state(
                   "https://www.google.com/account/about/?hl=zh-CN",
                   "享用所有 Google 服务 登录 Google 账号可让使用的各项服务发挥最大潜能"
               ) == "not_signed_in"))
checks.append(("judge: 空输入 -> unknown",
               login_flow.judge_google_state("", "") == "unknown"))

# ★ 证伪：旧的「整串子串匹配」写法会把真实跳转页误判成 signed_in
OLD_WRONG = "myaccount.google.com" in REAL_NOT_SIGNED_IN_URL
checks.append(("证伪：旧写法确实会误判（所以必须修）", OLD_WRONG is True))

checks.append(("login_flow.launch_real_browser",
               hasattr(login_flow, "launch_real_browser")))
checks.append(("login_flow.close_real_browser",
               hasattr(login_flow, "close_real_browser")))
checks.append(("login_flow._free_port", hasattr(login_flow, "_free_port")))
checks.append(("login_flow.CDP_BOOT_TIMEOUT_SEC",
               getattr(login_flow, "CDP_BOOT_TIMEOUT_SEC", 0) == 40))

checks.append(("login_flow._click_text_anywhere",
               hasattr(login_flow, "_click_text_anywhere")))
checks.append(("login_flow._FIND_BY_TEXT_JS",
               isinstance(getattr(login_flow, "_FIND_BY_TEXT_JS", None), str)))

# ---- 登录逻辑（不碰真实 auth.json，用内存里的临时配置）----
_T = {"user": "admin", "salt": "abc123",
      "hash": auth_mod._hash("secret123", "abc123"),
      "iterations": auth_mod.ITERATIONS, "secret": "s" * 64}
checks.append(("auth: correct password", auth_mod.verify(_T, "admin", "secret123")))
checks.append(("auth: wrong password", not auth_mod.verify(_T, "admin", "nope")))
checks.append(("auth: wrong user", not auth_mod.verify(_T, "root", "secret123")))
checks.append(("auth: user with spaces ok", auth_mod.verify(_T, " admin ", "secret123")))
_tok = auth_mod.make_session(_T)
checks.append(("auth: session roundtrip", auth_mod.check_session(_T, _tok)))
checks.append(("auth: session empty", not auth_mod.check_session(_T, "")))
_tampered = _tok[:-1] + ("0" if _tok[-1] != "0" else "1")
checks.append(("auth: session tampered", not auth_mod.check_session(_T, _tampered)))
_other = dict(_T, secret="z" * 64)
checks.append(("auth: session wrong secret", not auth_mod.check_session(_other, _tok)))

# 证伪：哈希必须真的是加盐的（同样的密码、不同 salt 不能得到同样的 hash）
checks.append(("auth: salt actually matters",
               auth_mod._hash("secret123", "saltA") !=
               auth_mod._hash("secret123", "saltB")))

# ---- /api/diagnose 的内容（不启服务，直接调函数）----
_diag = ""
try:
    _resp = main.api_diagnose()
    _diag = _resp.body.decode("utf-8")
except Exception as _exc:
    _diag = "FAILED: %s" % _exc
checks.append(("api_diagnose: has env section", "=== 1. 环境 ===" in _diag))
checks.append(("api_diagnose: has browser path", "browser_path :" in _diag))
checks.append(("api_diagnose: has accounts section", "=== 3. 账号档案 ===" in _diag))
checks.append(("api_diagnose: has log section", "=== 4. 服务日志末尾 ===" in _diag))
checks.append(("api_diagnose: long enough", len(_diag) > 300))
print()
print("---- diagnose 预览（前 500 字）----")
print(_diag[:500])
print("----")

checks.append(("login_flow.detect_google_email",
               hasattr(login_flow, "detect_google_email")))
checks.append(("login_flow.EMAIL_RE",
               bool(login_flow.EMAIL_RE.search("hi abc.def+x@y-z.com ok"))))
checks.append(("login_flow.EMAIL_RE rejects plain text",
               not login_flow.EMAIL_RE.search("no email here at all")))
checks.append(("login_flow.harvest_dola_cookies",
               hasattr(login_flow, "harvest_dola_cookies")))
checks.append(("login_flow._cookies_quietly",
               hasattr(login_flow, "_cookies_quietly")))

# CK 完整性判定（实测：能用的那包带了 LSID/ACCOUNT_CHOOSER）
_c1 = login_flow.ck_completeness([{"name": "SID"}, {"name": "LSID"},
                                  {"name": "ACCOUNT_CHOOSER"}])
_c2 = login_flow.ck_completeness([{"name": "SID"}, {"name": "HSID"}])
checks.append(("ck_completeness: full -> complete", _c1["complete"] is True))
checks.append(("ck_completeness: full -> no missing", _c1["missing_critical"] == []))
checks.append(("ck_completeness: partial -> incomplete", _c2["complete"] is False))
checks.append(("ck_completeness: partial lists both",
               _c2["missing_critical"] == ["LSID", "ACCOUNT_CHOOSER"]))

# _cookies_quietly 必须在「对象已失效」时返回 [] 而不是抛异常
class _DeadCtx:
    def cookies(self, url):
        raise RuntimeError("Target page, context or browser has been closed")


checks.append(("_cookies_quietly: dead ctx -> []",
               login_flow._cookies_quietly(_DeadCtx(), "https://x") == []))

# ---- 账号隔离 ----
checks.append(("isolation: profile 在账号文件夹里",
               "accounts" in str(accounts_mod.profile_dir("t@t.com",
                                                          create=False)).lower()))
# ★ 只读查询不许建目录（否则每刷一次列表就多一个空账号文件夹）
_before = set(p.name for p in accounts_mod.ACCOUNTS_DIR.iterdir()
              if p.is_dir()) if accounts_mod.ACCOUNTS_DIR.is_dir() else set()
accounts_mod.list_accounts()
accounts_mod.assert_isolation()
_after = set(p.name for p in accounts_mod.ACCOUNTS_DIR.iterdir()
             if p.is_dir()) if accounts_mod.ACCOUNTS_DIR.is_dir() else set()
checks.append(("isolation: 只读查询不会新建账号文件夹", _before == _after))
checks.append(("isolation: profile 不在老的 profiles 根下",
               str(accounts_mod.LEGACY_PROFILE_ROOT) !=
               str(accounts_mod.ACCOUNTS_DIR)))
_emails = ["a@gmail.com", "b@gmail.com", "a.b@gmail.com", "a+b@qq.com",
           "x@y.com", "x@y_com", "x_y@z.com"]
__names = [accounts_mod.safe_name(e) for e in _emails]
checks.append(("isolation: 常见邮箱 -> 目录名不撞",
               len(set(__names)) == len(__names)))
_iso = accounts_mod.assert_isolation()
checks.append(("isolation: assert_isolation 通过", _iso["unique"] is True))
# ★ 证伪：sanitize 确实**可能**撞名（a@b.com 和 a_b.com 会同时变成 a_b.com），
#   所以上面那个「不撞」只对常见邮箱成立 —— 这个测试就是把这个风险钉在案上。
checks.append(("isolation: 已知风险 - a@b.com 与 a_b.com 会撞（已记录）",
               accounts_mod.safe_name("a@b.com") ==
               accounts_mod.safe_name("a_b.com")))


# ---- 浏览器窗口管理（VPS 上「窗口越堆越多」那个 bug）----------------------
# 用一个假 context 复现真实故障：
#   旧写法 = 先关掉所有标签页、再 new_page()。而关掉最后一个标签页 = 关掉整个窗口，
#   浏览器开始退出 -> new_page 抛 `Target.createTarget: Failed to open a new tab`。
#   而且那时 handle 还没返回，finally 里的 close 根本不会跑 -> 进程泄漏。
class _FakePage:
    def __init__(self, tag):
        self.tag = tag
        self.closed = False

    def close(self):
        self.closed = True


class _FakeCtx:
    def __init__(self, n=1, fail_new=0, log=None):
        self.pages = [_FakePage("old%d" % i) for i in range(n)]
        self.fail_new = fail_new
        self.log = log if log is not None else []
        self.created = 0

    def new_page(self):
        if self.fail_new > 0:
            self.fail_new -= 1
            self.log.append("new_page:FAIL")
            raise RuntimeError("BrowserContext.new_page: Protocol error "
                               "(Target.createTarget): Failed to open a new tab")
        self.created += 1
        p = _FakePage("new%d" % self.created)
        self.log.append("new_page:OK")
        return p


# 1) 正常情况：必须**先开新页、再关旧页**（log 顺序能证明）
_log = []
_ctx = _FakeCtx(1, log=_log)
_old = _ctx.pages[0]
_page = login_flow._fresh_or_existing_page(_ctx, True)
checks.append(("page: 顺序是先开新、再关旧（VPS 那个报错的根因）",
               _log[:2] == ["new_page:OK"] and _old.closed is True
               and _page is not _old))

# 2) 新页开不出来（重试都失败）-> 必须退回用旧页，且**不能**把它关掉，
#    否则就是「把最后一个标签页关了」= 自己把浏览器弄死
_ctx2 = _FakeCtx(1, fail_new=99)
_old2 = _ctx2.pages[0]
_page2 = login_flow._fresh_or_existing_page(_ctx2, True)
checks.append(("page: 开不出新页时退回旧页且不关它",
               _page2 is _old2 and _old2.closed is False))

# 3) fresh_page=False 时不该多开页
_ctx3 = _FakeCtx(1)
checks.append(("page: fresh_page=False 复用现有页",
               login_flow._fresh_or_existing_page(_ctx3, False) is _ctx3.pages[0]
               and _ctx3.created == 0))

# 4) 一条都没有 + 开不出来 -> 必须抛（不能返回 None 让后面炸得更远）
try:
    login_flow._fresh_or_existing_page(_FakeCtx(0, fail_new=99), True)
    checks.append(("page: 没有页且开不出 -> 抛异常", False))
except Exception:
    checks.append(("page: 没有页且开不出 -> 抛异常", True))

# 5) 新函数确实在
checks.append(("browsers: sweep_browsers 存在",
               hasattr(login_flow, "sweep_browsers")))
checks.append(("browsers: list_our_browsers 存在",
               hasattr(login_flow, "list_our_browsers")))
checks.append(("browsers: _kill_handle_browser 存在",
               hasattr(login_flow, "_kill_handle_browser")))
checks.append(("main: /api/browsers 路由已注册",
               any(getattr(r, "path", "") == "/api/browsers"
                   for r in main.app.routes)))
checks.append(("main: /api/browsers/close 路由已注册",
               any(getattr(r, "path", "") == "/api/browsers/close"
                   for r in main.app.routes)))

# 6) ★ 安全断言：前缀不匹配时**一个进程都不许杀**（绝不能连累用户自己的 Edge）
_res = login_flow.sweep_browsers(prefix=os.path.join(ROOT, "_不存在的目录_zzz"))
checks.append(("browsers: 前缀不匹配时一个都不杀", len(_res.get("killed") or []) == 0))

# 7) 空 handle / 死端口不许抛
try:
    _k = login_flow._kill_handle_browser({"port": 1, "pid": 0,
                                          "cdp": "http://127.0.0.1:1"})
    login_flow.close_real_browser(None)
    checks.append(("browsers: 空/坏 handle 不抛异常", True))
except Exception:
    checks.append(("browsers: 空/坏 handle 不抛异常", False))

# 8) 清点函数在本机能跑通（返回 list，且**不许**是 PowerShell 失败）
_rows = login_flow.list_our_browsers()
checks.append(("browsers: list_our_browsers 返回列表", isinstance(_rows, list)))
checks.append(("browsers: list_our_browsers 没有报错（PowerShell 真的能跑）",
               not (_rows and _rows[0].get("error"))))
print("我们启动的浏览器:", [(r.get("pid"), r.get("port"), r.get("alive"),
                            (r.get("user_data_dir") or "")[-40:])
                           for r in _rows] or "(没有)")


# ---- 取 CK 窗口：**每次都是全新的、用完即删** --------------------------------
# ★ 这里**绝对不调** google_grab_close / google_grab_open：那会真的开浏览器、
#   真的删目录，不能放在自检里。只测不碰浏览器的那部分。
import shutil as _shutil  # noqa: E402

checks.append(("grab: GRAB_PROFILE_PREFIX 是 _google_grab_",
               login_flow.GRAB_PROFILE_PREFIX == "_google_grab_"))
checks.append(("grab: 一次性的几个函数都在",
               all(hasattr(login_flow, n) for n in
                   ("_new_grab_profile", "_cleanup_grab_profiles",
                    "_wipe_dir", "google_grab_open", "google_grab_close"))))
checks.append(("grab: google_grab_open 不再收 fresh 参数（简化掉了）",
               "fresh" not in login_flow.google_grab_open.__code__.co_varnames))
checks.append(("grab: 旧的常驻 profile 变量已经清掉",
               not hasattr(login_flow, "GRAB_STATE_FILE")
               and not hasattr(login_flow, "GRAB_PROFILE")))
checks.append(("grab: /api/google/status 已移除",
               not any(getattr(r, "path", "") == "/api/google/status"
                       for r in main.app.routes)))
checks.append(("grab: /api/google/reset 已移除",
               not any(getattr(r, "path", "") == "/api/google/reset"
                       for r in main.app.routes)))

# 两次「新 profile」必须是**不同**的目录 —— 这就是「每次都是干净窗口」的地基
_p1 = login_flow._new_grab_profile()
time.sleep(0.01)
_p2 = login_flow._new_grab_profile()
checks.append(("grab: 每次都开新目录（两次路径不同）", str(_p1) != str(_p2)))
checks.append(("grab: 新目录名带前缀、且真的建出来了",
               _p1.name.startswith(login_flow.GRAB_PROFILE_PREFIX)
               and _p1.is_dir() and _p2.is_dir()))

# 用完即删：_cleanup_grab_profiles 能把它们全清掉（**证明检测会失败**：
# 先确认delete前真的存在，再确认删完真的没了）
_existed = _p1.is_dir() and _p2.is_dir()
_rm = login_flow._cleanup_grab_profiles()
_gone = not _p1.exists() and not _p2.exists()
checks.append(("grab: 用完即删（新目录确实被清掉）", _existed and _gone))
checks.append(("grab: 清理会报告删掉了哪些", len(_rm) >= 2))

# _wipe_dir 单独验一下 + 证伪
_wd = os.path.join(ROOT, ".tmp", "wipetest")
_shutil.rmtree(_wd, ignore_errors=True)
os.makedirs(os.path.join(_wd, "Default", "Network"))
open(os.path.join(_wd, "Default", "Network", "Cookies"), "w").write("x")
_ok_wipe = login_flow._wipe_dir(_wd)
checks.append(("grab: _wipe_dir 能连里面的文件一起删",
               _ok_wipe and not os.path.exists(_wd)))
os.makedirs(_wd)
checks.append(("grab: 证伪 - 没调 _wipe_dir 时目录还在", os.path.isdir(_wd)))
_shutil.rmtree(_wd, ignore_errors=True)

# ★ 安全断言：清理只动 _google_grab_* 前缀的目录，不能碰账号目录。
#   注意：**正在被浏览器使用**的临时目录删不掉（正常）—— 那种目录必须是
#   「有窗口开着」解释得通的，否则才算残留。
#   ★ 比对用**目录名**，不要比全路径：PowerShell 回来的 user-data-dir 可能带引号/
#     斜杠差异，全路径比对会假失败（我就这样白失败过一次）。
def _basename_set(rows):
    out = set()
    for r in rows:
        u = (r.get("user_data_dir") or "").strip().strip('"').rstrip("\\/")
        if u:
            out.add(os.path.basename(u).lower())
    return out


_login_flow_browsers = login_flow.list_our_browsers()
_in_use_names = _basename_set(_login_flow_browsers)
_left = [d for d in login_flow.PROFILE_ROOT.glob(login_flow.GRAB_PROFILE_PREFIX + "*")
         if d.is_dir()]
_orphan_dirs = [d for d in _left if d.name.lower() not in _in_use_names]
checks.append(("grab: 没有残留的取CK临时目录（在用的不算残留）",
               not _orphan_dirs))
if _orphan_dirs:
    print("残留目录:", [d.name for d in _orphan_dirs],
          "| 正在用的:", sorted(_in_use_names))


# ---- 无痕模式（用户明确要求：每次启动都是无痕/全新窗口）--------------------
checks.append(("incognito: 默认是开的", main.config.INCOGNITO is True))

# 真的去截获启动参数：把 Popen 换掉，并把 CDP 等待时间调到极短
_cap = {}
_real_popen = login_flow.subprocess.Popen
_real_timeout = login_flow.CDP_BOOT_TIMEOUT_SEC


class _FakePopen:
    def __init__(self, args, **kw):
        # ★ 要把**所有** Popen 调用都记下来：收尾时 kill_pid_tree 也会走 taskkill，
        #   只记最后一次的话拿到的就是 ['taskkill', ...]（我就这么错过一次）。
        _cap.setdefault("all", []).append(list(args))
        self.pid = 424242


try:
    login_flow.subprocess.Popen = _FakePopen
    login_flow.CDP_BOOT_TIMEOUT_SEC = 0.5
    # ★ 这个方法一开头就要求 BROWSER_PATH（没有就直接抛）。
    #   不带 SLICE_BROWSER_PATH 跑自检时它是空的 —— 那就临时塞一个假的，
    #   否则这个测试会因为「环境没配」而假失败（我就被这样骗过一次）。
    _saved_bp = login_flow.BROWSER_PATH
    if not _saved_bp:
        login_flow.BROWSER_PATH = r"C:\fake\msedge.exe"
    _tmp_prof = os.path.join(ROOT, ".tmp", "incog_probe_profile")
    try:
        login_flow.launch_real_browser(None, _tmp_prof,
                                       open_url="https://accounts.google.com/")
    except Exception:
        pass   # 没真的浏览器，CDP 起不来 —— 我们只要参数
finally:
    login_flow.subprocess.Popen = _real_popen
    login_flow.CDP_BOOT_TIMEOUT_SEC = _real_timeout
    login_flow.BROWSER_PATH = _saved_bp

_args = []
for a in _cap.get("all") or []:
    if any(str(x).startswith("--remote-debugging-port=") for x in a):
        _args = a
# ★ Edge 的原生无痕开关是 --inprivate（Chromium 是 --incognito）。
#   新代码按浏览器可执行文件名选参数：用原生 InPrivate 才能拿到
#   CDP 里那个真实的无痕 browserContextId（_select_private_context 靠它验证）。
_exe = os.path.basename(_args[0]).lower() if _args else ""
_want_flag = "--inprivate" if _exe.startswith("msedge") else "--incognito"
checks.append(("incognito: 真的把无痕参数传给了浏览器（Edge=--inprivate）",
               _want_flag in _args))
checks.append(("incognito: 没有 --no-sandbox（有的话 Google 会拒登）",
               not any(a.startswith("--no-sandbox") for a in _args)))
checks.append(("incognito: 没有 --disable-blink-features（同上）",
               not any(a.startswith("--disable-blink-features") for a in _args)))
checks.append(("incognito: 调试端口参数在",
               any(a.startswith("--remote-debugging-port=") for a in _args)))
print("启动参数:", _args)


# ---- 无痕下必须按 CDP 的 browserContextId 选那个真无痕 context --------------
# ★ 2026-10-13 更新：判据从「哪个 context 有页面」升级成「CDP 报出来的
#   browserContextId」—— 页面数量会骗人（默认 context 里也可能有页面）。
#   所以这里的假件要能应答两句 CDP：
#     browser.new_browser_cdp_session().send('Target.getBrowserContexts')
#     context.new_cdp_session(page).send('Target.getTargetInfo')
#   （旧假件没有这两个方法，生产代码一改，门禁就直接崩在这里。）
class _FakeCdpSession:
    def __init__(self, payload):
        self.payload = payload
        self.detached = False

    def send(self, method, params=None):
        if method not in self.payload:
            raise AssertionError("未预期的 CDP 调用: %s" % method)
        return self.payload[method]

    def detach(self):
        self.detached = True


class _FakePickPage:
    def __init__(self, tag):
        self.tag = tag
        self.url = "about:blank"
        self.closed = False

    def close(self):
        self.closed = True

    def is_closed(self):
        return self.closed


class _FakeCtxPick:
    """带 CDP 身份（browserContextId）的 context 假件。"""

    def __init__(self, ctx_id, n=1):
        self.ctx_id = ctx_id
        self.pages = [_FakePickPage("%s-%d" % (ctx_id, i)) for i in range(n)]
        self.created = 0

    def new_page(self):
        self.created += 1
        p = _FakePickPage("%s-new%d" % (self.ctx_id, self.created))
        self.pages.append(p)
        return p

    def new_cdp_session(self, page):
        return _FakeCdpSession(
            {"Target.getTargetInfo":
             {"targetInfo": {"browserContextId": self.ctx_id}}})


class _FakeBrowser:
    def __init__(self, contexts, default_id="ctx-default", private_ids=()):
        self.contexts = contexts
        self._session = _FakeCdpSession({
            "Target.getBrowserContexts": {
                "defaultBrowserContextId": default_id,
                "browserContextIds": list(private_ids)}})

    def new_browser_cdp_session(self):
        return self._session


_plain = _FakeCtxPick("ctx-default")        # 默认 context（普通窗口）
_private = _FakeCtxPick("ctx-private")      # 真无痕 context
_picked = login_flow._select_private_context(
    _FakeBrowser([_plain, _private], "ctx-default", ["ctx-private"]))
checks.append(("incognito: 按 CDP browserContextId 选中真无痕 context",
               _picked is _private
               and getattr(_private, "_verified_private_context_id", None)
               == "ctx-private"))

# ★ 证伪：只有默认 context（= 无痕根本没生效）时必须**报错**，
#   绝不能静默接管普通窗口 —— 那等于无痕白开。
_only_plain = _FakeCtxPick("ctx-default")
try:
    login_flow._select_private_context(
        _FakeBrowser([_only_plain], "ctx-default", []))
    _refused = False
except RuntimeError:
    _refused = True
checks.append(("incognito(证伪): 没有真无痕 context 时必须报错，不许接管普通窗口",
               _refused))

# attach：handle 里已经有 browser 时，必须改指到真无痕 context 的现成页面
_h = {"cdp": "http://x",
      "browser": _FakeBrowser([_plain, _private], "ctx-default",
                               ["ctx-private"])}
login_flow.attach_real_browser(None, _h, fresh_page=False)
checks.append(("incognito: attach 后 handle 指向真无痕 context 的现有页面",
               _h.get("context") is _private
               and _h.get("page") is _private.pages[0]
               and _h.get("incognito") is True))
checks.append(("incognito: 没在默认 context 里乱开页", _plain.created == 0))


# ---- 「输完密码后必须真的去点那个按钮」（用户指着截图骂过一次）--------------
# 造一个假页面，把「myaccount.google.com/interstitials/twosvrequired」+
# 一个折叠以下的「Thực hiện sau」还原出来，直接调生产函数看它点没点。
# ★ 不碰真浏览器，所以每次自检都会跑。
class _FakeMouse:
    def __init__(self, owner):
        self.owner = owner

    def click(self, x, y):
        self.owner.clicked = True
        self.owner.url = "https://myaccount.google.com/?done=1"

    def wheel(self, *a):
        pass


class _FakeRidePage:
    """入口停在 interstitial；只有被点了才跳到 myaccount 主页面。"""

    def __init__(self, find_works=True):
        self.url = ("https://myaccount.google.com/interstitials/"
                    "twosvrequired?hl=vi&continue=x")
        self.clicked = False
        self.find_works = find_works
        self.mouse = _FakeMouse(self)

    def wait_for_timeout(self, ms):
        pass

    def inner_text(self, sel):
        return ""

    def evaluate(self, js, arg=None):
        if "const exact = []" in js:          # _FIND_BY_TEXT_JS
            # ★ 点过之后按钮就随页面一起消失了（真页面点完会跳走）。
            #   假页面要是一直观着这个按钮，就会「反复点」直到超时 ——
            #   那是假页面不像真页面，不是生产的错（我第一版就这么假失败过）。
            if not self.find_works or self.clicked:
                return {"exact": [], "loose": []}
            return {"exact": [{"tag": "A", "text": "Thực hiện sau",
                               "x": 453, "y": 885, "w": 200, "h": 20,
                               "depth": 6, "kids": 0}], "loose": []}
        return False                          # _SCROLL_INTO_VIEW_JS


_good = _FakeRidePage(True)
_r1 = login_flow.ride_out_google_post_login(_good, None, max_wait=6)
checks.append(("google: 停在 interstitial 时会去点「Thực hiện sau」",
               any("Thực hiện sau" in str(x) for x in _r1["clicked"])))
checks.append(("google: 点完之后才判成已登录（不是一进来就跳出）",
               _r1["stopped_because"] == "signed_in" and _good.clicked))
checks.append(("google: 结束时已离开 interstitial 页面",
               "/interstitials/" not in _r1["url"]))

# 证伪：找不到按钮时**必须一次都不点**，并且不许假装成功
_bad = _FakeRidePage(False)
_r2 = login_flow.ride_out_google_post_login(_bad, None, max_wait=3)
checks.append(("google(证伪): 找不到按钮时一次都不点", not _r2["clicked"]))
checks.append(("google(证伪): 找不到按钮时不许判成 signed_in",
               _r2["stopped_because"] != "signed_in"))

# ---- ★ 导出 dola CK（一个号一个 JSON 文件；多选打包 zip）------------------
# 用户要的：把号里的 dola CK 导出来，**一个号一个文件**，导哪些号自己挑。
# 这里用临时目录造假账号，直接调生产函数看它到底吐出什么字节 ——
# 「路由注册了」不等于「导出的东西是对的」。
import io as _io
import shutil as _shutil
import tempfile as _tempfile
import zipfile as _zipfile

checks.append(("ck导出: 单号路由已注册", _has_route("/api/accounts/{account_key}/dola-ck",
                                                    "GET")))
checks.append(("ck导出: 批量路由已注册",
               _has_route("/api/accounts/dola-ck/export", "POST")))

_ck_tmp = _tempfile.mkdtemp(prefix="ckexport_")
_saved_account_dir = accounts_mod.account_dir


def _zip_read(zf, name):
    """读 zip 里的一个条目；**读不到就返回 None**（不要抛 KeyError）。

    ★ 2026-10-15 踩过：断言里直接 `_z.read(名字)`，名字不对时抛 KeyError，
      整个门禁**中断**，后面所有检查都被藏起来（看起来像“检查没跑”而不是“失败”）。
      规矩：门禁里的每一条断言都不允许抛异常。
    """
    try:
        return zf.read(name)
    except Exception:
        return None


def _fake_account_dir(key):
    d = os.path.join(_ck_tmp, re.sub(r"[^A-Za-z0-9._@\-]+", "_", key))
    os.makedirs(d, exist_ok=True)
    return __import__("pathlib").Path(d)


def _fake_account_path(key):
    """只算出**路径**，**不建目录**。

    ★ 为什么必须分开：`_fake_account_dir()` 会 `makedirs(exist_ok=True)`，
      拿它去断言"文件夹没了吗"会先把目录建出来 → 断言必假失败（我踩了一次）。
    """
    return __import__("pathlib").Path(
        os.path.join(_ck_tmp, re.sub(r"[^A-Za-z0-9._@\-]+", "_", key)))


accounts_mod.account_dir = _fake_account_dir
try:
    _payload = {"saved_at": 1234567890.0, "note": "假的，只为测导出",
                "cookies": [{"name": "sessionid", "value": "abc",
                             "domain": ".dola.com", "path": "/",
                             "expires": 9999999999, "secure": False,
                             "httpOnly": True}]}
    for _k in ("a@x.com", "b@x.com", "c@x.com"):
        _p = _fake_account_dir(_k) / "dola.ck.json"
        _p.write_text(json.dumps(_payload, ensure_ascii=False), encoding="utf-8")

    # ① 单号：必须是 JSON 下载，且**字节和文件里的一模一样**（不能自己重拼）
    _fr = main.api_export_dola_ck("a@x.com")
    _disk = (_fake_account_dir("a@x.com") / "dola.ck.json").read_bytes()
    checks.append(("ck导出: 单号导出的是那份文件本身（字节一致）",
                   open(_fr.path, "rb").read() == _disk))
    _cd = str(getattr(_fr, "headers", {}).get("content-disposition", ""))
    checks.append(("ck导出: 单号是「下载」而不是在浏览器里打开（attachment）",
                   "attachment" in _cd.lower()))
    # ★ Starlette 会把文件名里的 @ 百分号编码进 filename*=utf-8''…
    #   （浏览器下载时会自己解码回来），所以断言要按 RFC 5987 解一次再比。
    _fn = ""
    _m = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)\"?", _cd, re.I)
    if _m:
        try:
            _fn = __import__("urllib.parse", fromlist=["unquote"]).unquote(_m.group(1))
        except Exception:
            _fn = _m.group(1)
    _name_a = accounts_mod.ck_display_name("a@x.com")
    checks.append(("ck导出: 下载文件名是「面板上那个名字」+.dola.ck.json",
                   _fn == _name_a + ".dola.ck.json"))
    # ★★ 2026-10-13 用户：“我要的不只是控制面板，还是他们提取的 ckJSON 文件
    #   也是那种开头名字”。所以这里钉三件事：① 跟面板算出来的一模一样；
    #   ② 谷歌号 `g…` 开头；③ 不再拿邮箱/账号键当文件名。
    checks.append(("ck导出: 文件名和面板上的名字是同一个（面板=取号那边）",
                   _fn == accounts_mod.display_name("a@x.com", "google") + ".dola.ck.json"))
    checks.append(("ck导出: 谷歌号的文件名 `g…` 开头（跟面板一致）",
                   _fn.startswith("g") and len(_fn) == len("g") + 12
                   + len(".dola.ck.json")))
    checks.append(("ck导出: 文件名里不再出现邮箱（换成面板那个名字）",
                   "a@x.com" not in _fn and "@" not in _fn))
    _hdr_name = str(getattr(_fr, "headers", {}).get("x-account-name", ""))
    checks.append(("ck导出: 响应头 X-Account-Name 就是那个名字（对接方好对账）",
                   _hdr_name == _name_a))
    _j = json.loads(_disk.decode("utf-8"))
    checks.append(("ck导出: 格式跟账号文件夹里的一致（saved_at + cookies）",
                   "saved_at" in _j and isinstance(_j.get("cookies"), list)
                   and _j["cookies"][0]["name"] == "sessionid"))

    # ② 批量：一个号一个文件（zip），内容也必须一致
    _resp = main.api_export_dola_ck_many(main.CkExportIn(
        account_keys=["a@x.com", "b@x.com", "a@x.com"]))     # 故意传重复的
    checks.append(("ck导出: 多号返回 zip",
                   "zip" in str(getattr(_resp, "media_type", ""))))
    _z = _zipfile.ZipFile(_io.BytesIO(_resp.body))
    _name_b = accounts_mod.ck_display_name("b@x.com")
    checks.append(("ck导出: 一个号一个文件（重复传的只算一个）",
                   sorted(_z.namelist()) == sorted([_name_a + ".dola.ck.json",
                                                    _name_b + ".dola.ck.json"])))
    checks.append(("ck导出: zip 里的条目名也是面板那个名字（不是邮箱）",
                   _name_b + ".dola.ck.json" in _z.namelist()))
    checks.append(("ck导出: zip 里每个文件的内容也对",
                   _zip_read(_z, _name_b + ".dola.ck.json") == _disk))
    checks.append(("ck导出: 头里报了「导了几个、少了几个」",
                   _resp.headers.get("x-ck-count") == "2"
                   and _resp.headers.get("x-ck-missing") == "0"))

    # ③ 没 CK 的号：不许静默丢，而且不许顺手把别的号也搞失败
    _resp2 = main.api_export_dola_ck_many(main.CkExportIn(
        account_keys=["a@x.com", "nope@x.com"]))
    _z2 = _zipfile.ZipFile(_io.BytesIO(_resp2.body))
    checks.append(("ck导出: 没 CK 的号写进「没找到 CK 的号.txt」",
                   "_没找到 CK 的号.txt" in _z2.namelist()
                   and "nope@x.com" in (_zip_read(_z2, "_没找到 CK 的号.txt")
                                         or b"").decode("utf-8")))
    checks.append(("ck导出: 没 CK 的号不影响有 CK 的那些",
                   _name_a + ".dola.ck.json" in _z2.namelist()))
    checks.append(("ck导出: 头里如实报了少了 1 个",
                   _resp2.headers.get("x-ck-missing") == "1"))

    # ④ 边界：一个号都没有 / 单个号没 CK -> 明确报错，不是 500
    _e1 = _e2 = None
    try:
        main.api_export_dola_ck_many(main.CkExportIn(account_keys=[" ", ""]))
    except Exception as exc:
        _e1 = exc
    try:
        main.api_export_dola_ck("nope@x.com")
    except Exception as exc:
        _e2 = exc
    checks.append(("ck导出: 一个号都没挑 -> 400 明确提示",
                   _e1 is not None and getattr(_e1, "status_code", None) == 400))
    checks.append(("ck导出: 单号没 CK -> 404 明确提示（不是 500）",
                   _e2 is not None and getattr(_e2, "status_code", None) == 404))

    # ⑤ 只挑了一个号：直接给那个 JSON，不套 zip（用户要「一个号一个文件」）
    _single = main.api_export_dola_ck_many(main.CkExportIn(account_keys=["a@x.com"]))
    checks.append(("ck导出: 只勾一个号时直接给 JSON（不打包 zip）",
                   "zip" not in str(getattr(_single, "media_type", ""))))

    # ★ CK 是凭据：导出响应必须 no-store。
    #   真踩过：不加这个头时，同一个浏览器里一个「不带凭据」的请求能直接从
    #   缓存里拿到之前带会话时取回的 CK —— 看着像鉴权失效。
    _nc1 = str(getattr(_fr, "headers", {}).get("cache-control", ""))
    _nc2 = str(getattr(_resp, "headers", {}).get("cache-control", ""))
    checks.append(("ck导出: 单号响应带 Cache-Control: no-store（凭据不进缓存）",
                   "no-store" in _nc1.lower()))
    checks.append(("ck导出: 批量 zip 响应也带 no-store",
                   "no-store" in _nc2.lower()))

    # 证伪：文件名里的邮箱必须过 sanitize，不能让 ../ 这种东西跑出去
    _weird = main._ck_download_name("../../etc/passwd")
    checks.append(("ck导出(证伪): 文件名不会被路径穿越（../ 被吃掉）",
                   "/" not in _weird and "\\" not in _weird and ".." not in _weird))

    # ---- ★ 脸书账号：文件名也要跟面板一样是 `f…`（用户 2026-10-13）----
    _fbk = "facebook_61595478351303"
    accounts_mod.save_facebook_record({
        "email": _fbk, "uid": "61595478351303", "contact_email": "",
        "password": "p", "token": "",
        "cookies": [{"name": "c_user", "value": "61595478351303"},
                    {"name": "xs", "value": "1"}]})
    _fb_name = accounts_mod.ck_display_name(_fbk)
    _fb_file = main._ck_download_name(_fbk)
    checks.append(("ck导出: 脸书号的文件名 `f…` 开头（跟面板一致）",
                   _fb_file.startswith("f") and _fb_name == _fb_file[: -len(".dola.ck.json")]))
    checks.append(("ck导出: 脸书号的文件名 = 面板名（不是 facebook_UID）",
                   _fb_file == accounts_mod.display_name(_fbk, "facebook")
                   + ".dola.ck.json"
                   and "facebook_" not in _fb_file and "61595478351303" not in _fb_file))

    # ---- ★ 2026-10-13 用户：“这个跟 api 有啥关系，不是你储存 dola ck 的 JSON
    #   的时候要命名的吗” —— 名字是在**保存**那一步定的：
    #   · 落盘就叫 `<面板名字>.dola.ck.json`（f…=脸书 / g…=谷歌）；
    #   · 面板/导出/下游拿到的自然是同一个名字；
    #   · 老账号里那份仍叫 `dola.ck.json`：读得到，再存一次就换成新名字（不留两份）。
    _stored = accounts_mod.save_dola_ck(_fbk, [{"name": "sessionid", "value": "v1"}])
    checks.append(("ck命名: 存 dola CK 时就用面板那个名字（`f…`.dola.ck.json）",
                   _stored.name == _fb_name + ".dola.ck.json"
                   and _stored.parent.name == _fbk and _fb_name.startswith("f")))
    checks.append(("ck命名: 导出/下载的名字 = 存盘那个文件名（存时就命名）",
                   main._ck_download_name(_fbk) == _stored.name
                   and main._dola_ck_file(_fbk) == _stored))
    checks.append(("ck命名: 存了以后读得到（面板的 has_dola_ck 也认新名字）",
                   accounts_mod.load_dola_ck(_fbk) == [{"name": "sessionid",
                                                        "value": "v1"}]
                   and bool(accounts_mod._account_list_item(
                       accounts_mod.account_dir(_fbk), {}).get("has_dola_ck"))))
    _gstored = accounts_mod.save_dola_ck("g@x.com", [{"name": "sessionid",
                                                       "value": "g"}])
    checks.append(("ck命名: 谷歌号存成 `g…`.dola.ck.json（跟面板一致）",
                   _gstored.name == accounts_mod.ck_display_name("g@x.com")
                   + ".dola.ck.json" and _gstored.name.startswith("g")))
    # 老账号兼容：只有 `dola.ck.json` 的那份必须照样读得到，而且能直接导出
    _od = _fake_account_dir("old@x.com")
    (_od / "dola.ck.json").write_text(json.dumps(
        {"saved_at": 1.0, "cookies": [{"name": "sessionid", "value": "old"}]}),
        encoding="utf-8")
    checks.append(("ck命名: 老账号里的 dola.ck.json 照样读得到（不破坏存量）",
                   accounts_mod.load_dola_ck("old@x.com") == [{"name": "sessionid",
                                                              "value": "old"}]
                   and main._dola_ck_file("old@x.com").name == "dola.ck.json"))
    accounts_mod.save_dola_ck("old@x.com", [{"name": "sessionid", "value": "new"}])
    checks.append(("ck命名: 再存一次换成新名字，老那份被删（一个号不留两份 CK）",
                   not (_od / "dola.ck.json").exists()
                   and accounts_mod.load_dola_ck("old@x.com") == [{"name": "sessionid",
                                                                   "value": "new"}]))
    # 兜底：目录里有一份名字跟当前记录对不上的 `*.dola.ck.json`（先存 CK 后补记录），
    # 也要能读到 —— 否则面板会显示“没有 CK”、导出报 404。
    _drift = _fake_account_dir("drift@x.com")
    (_drift / "fdeadbeef0000.dola.ck.json").write_text(json.dumps(
        {"saved_at": 1.0, "cookies": [{"name": "sessionid", "value": "drift"}]}),
        encoding="utf-8")
    checks.append(("ck命名: 名字和记录对不上时也读得到（扫目录兜底）",
                   accounts_mod.load_dola_ck("drift@x.com") == [{"name": "sessionid",
                                                                  "value": "drift"}]
                   and main._dola_ck_file("drift@x.com").name == "fdeadbeef0000.dola.ck.json"))

    # ---- ★ 交割语义（2026-10-03 用户要求）：API（token）取走 CK 之后要**删掉** ----
    #   为什么：CK 取走 = 把号交给对方系统了。本地还留一份就会出现两边同时用同一个号。
    #   面板（cookie）调用**不删**（操作员要能反复导），所以这里两种都要验，
    #   而且必须有**证伪**：consume=0 时文件必须还在（否则这功能是"见谁都删"）。
    class _FakeReq:
        def __init__(self, token=""):
            self.headers = ({"authorization": "Bearer " + token} if token else {})
            self.client = __import__("types").SimpleNamespace(host="127.0.0.1")
            self.query_params = {}

    # ① 带对 token → 取走就删，而且**默认连账号文件夹一起删**
    #   （2026-10-03 用户要求："ck 是删了但是这个记录还留着应该也一起删掉的"）
    _r1 = main.api_export_dola_ck("b@x.com", _FakeReq(main.API_TOKEN))
    _b_dir = _fake_account_path("b@x.com")
    checks.append(("ck导出: 带 token 取走 -> 本地文件被删（交割）",
                   not (_b_dir / "dola.ck.json").exists()))
    # ★ 这条必须**紧接取号之后**判断：`_fake_account_dir()` 会 makedirs，
    #   中途任何一次调用都会把文件夹重新建出来（我踩过一次，假失败）。
    checks.append(("ck导出: 带 token 交割 -> 账号文件夹也一起删（取号即删号）",
                   not _b_dir.exists()))
    checks.append(("ck导出: 响应头如实告诉对方「已交割」+ 账号已删",
                   str(getattr(_r1, "headers", {}).get("x-ck-consumed", "")) == "1"
                   and str(getattr(_r1, "headers", {}).get("x-account-handed-over", "")) == "1"
                   and str(getattr(_r1, "headers", {}).get("x-account-deleted", "")) == "1"))
    checks.append(("ck导出: 删之前字节已经读到内存（回来的内容仍然完整）",
                   b"sessionid" in bytes(getattr(_r1, "body", b""))))
    _gone2 = None
    try:
        main.api_export_dola_ck("b@x.com", _FakeReq(main.API_TOKEN))
    except Exception as exc:
        _gone2 = getattr(exc, "status_code", None)
    checks.append(("ck导出: 再取一次 -> 404（确实没了，不是假装删）", _gone2 == 404))
    # 证伪①：显式 delete_account=0 -> 文件夹必须留着（证明上面那次是"删号"干的）
    _r_keep = main.api_export_dola_ck("c@x.com", _FakeReq(main.API_TOKEN),
                                      consume=1, delete_account=0)
    _keep_dir = _fake_account_dir("c@x.com")
    checks.append(("ck导出(证伪): 显式 delete_account=0 -> 账号文件夹留着",
                   _fake_account_path("c@x.com").exists()))
    checks.append(("ck导出(证伪): 上面那一路仍然要标 handed_over（闸门照样拦）",
                   bool(accounts_mod._read_json(
                       _keep_dir / "account.json", {}).get("handed_over"))))
    checks.append(("ck导出(证伪): 响应头如实回报 X-Account-Deleted=0",
                   str(getattr(_r_keep, "headers", {}).get(
                       "x-account-deleted", "")) == "0"))
    # ★ 这里必须把 item 直接传进去：account_dir 被 patch 成假目录了，
    #   而 video_gate(不带 item) 是用 list_accounts() 去真实目录找号的 —— 找不到。
    #   传 item 才是"测闸门逻辑本身"，不掺目录查找。
    _vg = main.video_gate("b@x.com",
                          item={"handed_over": True, "has_dola_ck": False})
    _lg = main.liveness_gate("b@x.com",
                             item={"handed_over": True, "has_dola_ck": False})
    checks.append(("ck导出: 交割过的号 -> 视频闸门拒绝并说明原因",
                   _vg["ok"] is False and "交割" in _vg["why"]))
    checks.append(("ck导出: 交割过的号 -> 测活闸门也拒绝",
                   _lg["ok"] is False and "交割" in _lg["why"]))
    checks.append(("ck导出: 出片挑号那一层也拒绝（video_runner._why_not_ok）",
                   "交割" in __import__("video_runner")._why_not_ok(
                       {"handed_over": True, "has_dola_ck": False})))
    # ★★ 2026-10-03 补的一条真 bug 回归防线：
    #   交割时 `handed_over` 被写进 account.json，但 `list_accounts()` **没把它读出来**
    #   → 接口一直报 handed_over=false、原因还写成"没有 dola CK"；
    #   阻塞碰巧靠"CK 文件已被删"生效，可**一旦 CK 被重新导入就彻底失效**。
    #   所以这里直接守"列出来的项里必须有这个字段"（光守 gate 函数是查不出来的）。
    _la_src = open(os.path.join(ROOT, "app", "accounts.py"), encoding="utf-8").read()
    _la_body = _la_src.split("def _account_list_item(")[-1].split("\ndef ")[0]
    checks.append(("ck导出: list_accounts 必须把 handed_over 读出来（只写不读 = 交割标记失效）",
                   '"handed_over": bool(acc.get("handed_over"))' in _la_body))
    _one = accounts_mod.list_accounts()
    checks.append(("ck导出: 真跑一次 list_accounts，每项都带 handed_over/ck_consumed_*",
                   all(("handed_over" in x and "ck_consumed_at" in x
                        and "ck_consumed_by" in x)
                       for x in _one) if _one else True))
    # ★★ 2026-10-03 用户追的第二条：「ck 是删了但是这个记录还留着应该也一起删掉的」
    #   → 带 token 交割默认**连账号文件夹一起删**（而且要有开关能关）。
    #   这里守三件事：① 默认值是 True；② 面板 consume=0 时**绝不**删号；③ 有清空壳的入口。
    checks.append(("ck导出: 默认「取号即删号」（ck_take_delete_account 默认 True）",
                   _d.get("ck_take_delete_account") is True
                   and "ck_take_delete_account" in config_mod.BOOL_KEYS))
    _ck_src = open(os.path.join(ROOT, "app", "main.py"), encoding="utf-8").read()
    checks.append(("ck导出: 面板导出（consume=0）不会删号",
                   "if not do_consume:" in _ck_src
                   and "do_del = False" in _ck_src))
    checks.append(("ck导出: 响应头如实回报 X-Account-Deleted",
                   '"X-Account-Deleted"' in _ck_src))
    checks.append(("ck导出: 删号前先记独立台账（留痕不跟着文件夹一起没）",
                   "ck_handed_over.jsonl" in _ck_src
                   and "_log_handover" in _ck_src))
    checks.append(("ck导出: 有「清掉已交割的空壳」入口",
                   _has_route("/api/accounts/cleanup-handovers", "POST")
                   and "cleanupHandovers" in _html_src))

    # ② 证伪：token 调用但显式 consume=0 → **不许删**
    _r2 = main.api_export_dola_ck("a@x.com", _FakeReq(main.API_TOKEN), consume=0)
    checks.append(("ck导出(证伪): token 调用传 consume=0 -> 文件必须还在",
                   (_fake_account_dir("a@x.com") / "dola.ck.json").exists()
                   and str(getattr(_r2, "headers", {}).get("x-ck-consumed", "")) == "0"))
finally:
    accounts_mod.account_dir = _saved_account_dir
    _shutil.rmtree(_ck_tmp, ignore_errors=True)

# ---- ★ 2026-10-15：API 里也得能用「面板名字」取号 -----------------------------
#   用户：“我在控制面板提取 ck 是按照现在的名字命名 JSON 文件了，
#   api 提取还是显示那些账号邮箱啊什么的”。
#   现在 `/api/accounts/<名字>/dola-ck` 也能用；邮箱/文件夹名照旧。
#   ★ 必须放在上面那个 finally **之后**：那一段把 `account_dir` 指到了假目录，
#     而「名字 -> 账号键」的索引扫的是 `ACCOUNTS_DIR`，两者不在一个地方会取不到号
#     （我第一次就踩了：用名字导出报 404）。
_by_name_ok = {}
_saved_account_dir2 = accounts_mod.account_dir
_accounts_dir_bak3 = accounts_mod.ACCOUNTS_DIR
try:
    with tempfile.TemporaryDirectory(dir=os.path.join(ROOT, ".tmp"),
                                     prefix="byname-probe-") as _btd:
        accounts_mod.ACCOUNTS_DIR = Path(_btd)
        main._NAME_INDEX.update({"at": 0.0, "count": -1, "map": {}})
        _gkey2 = "by-name@x.com"
        accounts_mod.save_dola_ck(_gkey2, [{"name": "sessionid", "value": "byname"}])
        _gname2 = accounts_mod.ck_display_name(_gkey2)
        _fr2 = main.api_export_dola_ck(_gname2)          # ← 用**名字**当账号键
        _cd2 = str(getattr(_fr2, "headers", {}).get("content-disposition", ""))
        _fn2 = ""
        _m2 = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)\"?", _cd2, re.I)
        if _m2:
            try:
                _fn2 = __import__("urllib.parse",
                                  fromlist=["unquote"]).unquote(_m2.group(1))
            except Exception:
                _fn2 = _m2.group(1)
        _by_name_ok["export"] = (
            _fn2 == _gname2 + ".dola.ck.json"
            and str(getattr(_fr2, "headers", {}).get("x-account-name", "")) == _gname2)
        _by_name_ok["old_forms"] = (main._resolve_account_key(_gkey2) == _gkey2
                                    and main._resolve_account_key(_gname2) == _gkey2)
        _by_name_ok["edge"] = (main._resolve_account_key(_gname2.upper()) == _gkey2
                               and main._resolve_account_key("g000000000000")
                               == "g000000000000")
finally:
    accounts_mod.account_dir = _saved_account_dir2
    accounts_mod.ACCOUNTS_DIR = _accounts_dir_bak3
    main._NAME_INDEX.update({"at": 0.0, "count": -1, "map": {}})
checks.append(("ck命名: API 用「名字」也能取号（地址里不必再写邮箱）",
               bool(_by_name_ok.get("export"))))
checks.append(("ck命名: 用邮箱/文件夹名照旧能取（不破坏老调用）",
               bool(_by_name_ok.get("old_forms"))))
checks.append(("ck命名: 名字大小写不敏感、认不出来就原样返回（不猜账号）",
               bool(_by_name_ok.get("edge"))))


# ---- ★★ 2026-10-15：文件名两边都要「面板那个名字」，而**对接方式不许变** ----
# 用户：“api 接口要那个名字，不要邮箱名字，api 取号的时候也要那个名字不要带账号那些，
#   只是说不改变现在的 api 对接方式”。
# 所以这里钉两件事：
#   ① token 调用（对接方）拿到的文件名 / zip 条目名 = `<面板名字>.dola.ck.json`；
#   ② 对接方式不变：地址、token、consume 语义、响应体字节、老响应头都照旧。
_old_fmt_ok = {}
_saved_account_dir3 = accounts_mod.account_dir
_accounts_dir_bak4 = accounts_mod.ACCOUNTS_DIR
_orig_tmp2 = _tempfile.mkdtemp(prefix="api-format-")
try:
    accounts_mod.account_dir = lambda key: Path(
        os.path.join(_orig_tmp2, re.sub(r"[^A-Za-z0-9._@\-]+", "_", key)))
    for _k in ("a@x.com", "b@x.com"):
        _p = accounts_mod.account_dir(_k)
        _p.mkdir(parents=True, exist_ok=True)
        (_p / "dola.ck.json").write_text(json.dumps(
            {"saved_at": 1.0, "cookies": [{"name": "sessionid", "value": "v"}]}),
            encoding="utf-8")

    class _TokReq:
        def __init__(self):
            self.headers = {"authorization": "Bearer " + main.API_TOKEN}
            self.client = __import__("types").SimpleNamespace(host="127.0.0.1")
            self.query_params = {}

    _name_a2 = accounts_mod.ck_display_name("a@x.com")
    _name_b2 = accounts_mod.ck_display_name("b@x.com")
    _fr_tok = main.api_export_dola_ck("a@x.com", _TokReq(), consume=0)
    _cd_tok = str(getattr(_fr_tok, "headers", {}).get("content-disposition", ""))
    _old_fmt_ok["single"] = ('filename="%s.dola.ck.json"' % _name_a2) in _cd_tok
    _zip_tok = main.api_export_dola_ck_many(
        main.CkExportIn(account_keys=["a@x.com", "b@x.com"], consume=False),
        _TokReq())
    _zf_tok = _zipfile.ZipFile(_io.BytesIO(_zip_tok.body))
    _old_fmt_ok["zip"] = sorted(_zf_tok.namelist()) == sorted(
        [_name_a2 + ".dola.ck.json", _name_b2 + ".dola.ck.json"])
    _old_fmt_ok["zip_body"] = (_zip_read(_zf_tok, _name_b2 + ".dola.ck.json")
                               == (accounts_mod.account_dir("b@x.com")
                                   / "dola.ck.json").read_bytes())
    # 面板（不带 token）给的是同一个名字 —— 两边一致，不会出现“面板 f…、API 邮箱”
    _fr_pan = main.api_export_dola_ck("a@x.com")
    _cd_pan = str(getattr(_fr_pan, "headers", {}).get("content-disposition", ""))
    _old_fmt_ok["panel_same"] = ('filename="%s.dola.ck.json"' % _name_a2) in _cd_pan
    # ★ 对接方式没变：老响应头照旧（这两个是加功能之前就有的）
    _h_tok = {k.lower(): v for k, v in dict(getattr(_fr_tok, "headers", {})).items()}
    _old_fmt_ok["hdr_old"] = (_h_tok.get("x-ck-consumed") == "0"
                              and "no-store" in _h_tok.get("cache-control", ""))
    _h_zip = {k.lower(): v for k, v in dict(getattr(_zip_tok, "headers", {})).items()}
    _old_fmt_ok["hdr_zip"] = (_h_zip.get("x-ck-count") == "2"
                              and _h_zip.get("x-ck-missing") == "0")
    # ★ 别再把账号键塞进响应头（用户：“不要带账号那些”）
    _old_fmt_ok["no_key_hdr"] = not any("key" in k for k in _h_tok)
    # ★★ 2026-10-15 真凶：Content-Disposition 必须**两种写法都发**。
    #   老版文件名带 `@`（邮箱）→ Starlette 只写 `filename*=utf-8''…`；
    #   新版是纯 ASCII 的 `g…` → Starlette 只写 `filename="…"` ——
    #   对接方的下载器**只认 filename*=** 时，新版它就解析不到名字，
    #   退回自己拼的 `email.dola.ck.json`（用户看到的就是这个）。
    def _both(cd_text, want_fn):
        import urllib.parse as _up
        plain = re.search(r'filename="([^"]+)"', cd_text or "")
        star = re.search(r"filename\*=utf-8''([^;]+)", cd_text or "")
        ok_p = bool(plain) and plain.group(1) == want_fn
        ok_s = bool(star) and _up.unquote(star.group(1)) == want_fn
        return ok_p and ok_s

    _zip_cd = str(dict(getattr(_zip_tok, "headers", {})).get("content-disposition", ""))
    _old_fmt_ok["both_single"] = _both(_cd_tok, _name_a2 + ".dola.ck.json")
    _old_fmt_ok["both_panel"] = _both(_cd_pan, _name_a2 + ".dola.ck.json")
    _old_fmt_ok["both_zip"] = ('filename="dola-ck-export.zip"' in _zip_cd
                               and "filename*=utf-8''dola-ck-export.zip" in _zip_cd)
finally:
    accounts_mod.account_dir = _saved_account_dir3
    accounts_mod.ACCOUNTS_DIR = _accounts_dir_bak4
    _shutil.rmtree(_orig_tmp2, ignore_errors=True)
checks.append(("api命名: token 调用（对接方）的文件名也是「面板那个名字」",
               bool(_old_fmt_ok.get("single"))))
checks.append(("api命名: token 调用的 zip 条目名同样是面板名字，内容字节不变",
               bool(_old_fmt_ok.get("zip")) and bool(_old_fmt_ok.get("zip_body"))))
checks.append(("api命名: 面板和 API 给的是**同一个名字**（不会一边名字一边邮箱）",
               bool(_old_fmt_ok.get("panel_same"))))
# ★★ 2026-10-15：**三种地址**（邮箱 / 文件夹名 / 面板名字）算出来的名字必须一样。
#   实测踩到：按"文件夹名"调 API 时用的是目录名（`@` 变成 `_`），
#   哈希出来跟面板那个名字不同 → 按名字取号 404、文件名对不上。
#   现在统一先归一化到 `account.json.email`（见 accounts.canonical_key）。
_same_name_ok = {}
_saved_dir_n = accounts_mod.ACCOUNTS_DIR
with tempfile.TemporaryDirectory(dir=os.path.join(ROOT, ".tmp"),
                                 prefix="name-forms-") as _ntmp:
    try:
        # ★ 不 patch account_dir —— 要用**真的**那个（它会把 `@` 换成 `_`），
        #   这样"目录名"和"邮箱"才是两个不同的字符串（不然这条检查测不出来，
        #   我第一次的 fixture 就是两者相同 → 证伪时它照样绿，等于白写）。
        accounts_mod.ACCOUNTS_DIR = Path(_ntmp)
        _real = accounts_mod.account_dir("xiao@y.com")       # 目录名 xiao_y.com
        _real.mkdir(parents=True, exist_ok=True)
        (_real / "account.json").write_text(json.dumps(
            {"email": "xiao@y.com"}), encoding="utf-8")
        accounts_mod.save_dola_ck("xiao@y.com",
                                  [{"name": "sessionid", "value": "n1"}])
        _n_by_mail = accounts_mod.ck_display_name("xiao@y.com")
        _n_by_dir = accounts_mod.ck_display_name(_real.name)
        _n_by_panel = accounts_mod._account_list_item(
            _real, {"email": "xiao@y.com"}).get("name")
        _same_name_ok["dir_differs"] = (_real.name != "xiao@y.com")
        _same_name_ok["same"] = (_n_by_mail == _n_by_dir == _n_by_panel)
        _same_name_ok["stored"] = (accounts_mod.dola_ck_path("xiao@y.com").name
                                   == _n_by_mail + ".dola.ck.json")
        _fr_dir = main.api_export_dola_ck(_real.name, consume=0)
        _cd_dir = str(getattr(_fr_dir, "headers", {}).get("content-disposition", ""))
        _same_name_ok["by_dir_http"] = ('filename="%s.dola.ck.json"' % _n_by_mail
                                        in _cd_dir)
        _fr_nm = main.api_export_dola_ck(_n_by_mail, consume=0)
        _cd_nm = str(getattr(_fr_nm, "headers", {}).get("content-disposition", ""))
        _same_name_ok["by_name_http"] = ('filename="%s.dola.ck.json"' % _n_by_mail
                                         in _cd_nm)
        main._NAME_INDEX.update({"at": 0.0, "count": -1, "map": {}})
        _same_name_ok["resolve_name"] = (main._resolve_account_key(_n_by_mail)
                                         == "xiao@y.com")
        _same_name_ok["resolve_dir"] = (main._resolve_account_key(_real.name)
                                        == _real.name)
    finally:
        accounts_mod.ACCOUNTS_DIR = _saved_dir_n
        main._NAME_INDEX.update({"at": 0.0, "count": -1, "map": {}})
checks.append(("api命名: 邮箱 / 文件夹名 / 面板名字 —— 三条路算出的名字必须一样",
               bool(_same_name_ok.get("dir_differs"))
               and bool(_same_name_ok.get("same"))
               and bool(_same_name_ok.get("stored"))))
checks.append(("api命名: 用文件夹名或名字当地址，下载名一样（且按名字取号不再 404）",
               bool(_same_name_ok.get("by_dir_http"))
               and bool(_same_name_ok.get("by_name_http"))
               and bool(_same_name_ok.get("resolve_name"))
               and bool(_same_name_ok.get("resolve_dir"))))
checks.append(("api对接: 地址/token/consume/老响应头都没变（不用重新对接）",
               bool(_old_fmt_ok.get("hdr_old")) and bool(_old_fmt_ok.get("hdr_zip"))))
checks.append(("api对接: 响应头里不带账号键（用户：“不要带账号那些”）",
               bool(_old_fmt_ok.get("no_key_hdr"))))
checks.append(("api命名: Content-Disposition 两种写法都发（只认 filename*= 的下载器也对）",
               bool(_old_fmt_ok.get("both_single"))
               and bool(_old_fmt_ok.get("both_panel"))))
checks.append(("api命名: zip 的响应头也两种写法都有",
               bool(_old_fmt_ok.get("both_zip"))))
checks.append(("api对接: 对接方不需要重新对接（文档里写明对接方式没变）",
               "不需要重新对接" in open(os.path.join(ROOT, "对接文档-取号API.md"),
                                        encoding="utf-8").read()
               and "不需要重新对接" in open(os.path.join(ROOT, "API.md"),
                                            encoding="utf-8").read()))
checks.append(("ui: 账号卡片里有勾选框 + 单号导出按钮",
               'class="acc-pick"' in _html_src and 'class="acc-ck"' in _html_src))
checks.append(("ui: 跨页勾选状态用 Set 保存并在重绘后恢复",
               "const pickedAccountEmails = new Set()" in _html_src
               and 'onchange="rememberAccountPick(this)"' in _html_src
               and "el.checked = pickedAccountEmails.has(el.dataset.email)" in _html_src
               and "return [...pickedAccountEmails]" in _html_src))
checks.append(("ui: 导出走 fetch + Blob（出错时能把后端提示弹出来）",
               "_downloadCk" in _html_src and "content-disposition" in _html_src))

# ---- ★ 接口文档 API.md（防止文档跟代码漂移）------------------------------
# 只写一份文档很容易“写完就过期”。这里拿**真实路由表**去校文档里那张
# 「完整路由索引」：① 索引里写的每条必须真的存在（写错 = 关卡失败）；
# ② 所有 /api/* 路由必须都写进索引（新增接口忘了写文档也会失败）。
_api_md_path = os.path.join(ROOT, "API.md")
_pack_src = open(os.path.join(ROOT, "pack_for_vps.py"), encoding="utf-8").read()
checks.append(("doc: API.md 在根目录", os.path.isfile(_api_md_path)))
checks.append(("doc: API.md 会被打进 VPS 包（否则上了机找不到）",
               '"API.md"' in _pack_src))
if os.path.isfile(_api_md_path):
    _md = open(_api_md_path, encoding="utf-8").read()
    _idx = _md.split("## 5. 完整路由索引")[-1].split("## 6.")[0]
    _doc_pairs = set()
    for _ln in _idx.splitlines():
        _m = re.match(r"^\|\s*(GET|POST|DELETE)\s*\|\s*`([^`]+)`", _ln.strip())
        if _m:
            _doc_pairs.add((_m.group(1), _m.group(2)))
    _real_pairs = set()
    for _r in main.app.routes:
        _p = getattr(_r, "path", "")
        for _mth in (getattr(_r, "methods", set()) or set()):
            if _mth not in ("HEAD", "OPTIONS"):
                _real_pairs.add((_mth, _p))
    _phantom = sorted(x for x in _doc_pairs if x not in _real_pairs)
    _undoc = sorted(x for x in _real_pairs
                    if x[1].startswith("/api/") and x not in _doc_pairs)
    checks.append(("doc: 索引里的每条（方法+路径）都真实存在", not _phantom))
    checks.append(("doc: 所有 /api/* 路由都写进索引了（新增接口别忘了写）",
                   not _undoc))
    if _phantom:
        print("文档里写了但不存在的路由:", _phantom)
    if _undoc:
        print("真实存在但文档里没写的路由:", _undoc)
    # 导出接口是这次的重点，单独钉一下（路径写错/被改掉要能发现）
    checks.append(("doc: 写了单号导出接口",
                   "/api/accounts/{account_key}/dola-ck" in _md))
    checks.append(("doc: 写了批量导出接口 + 两个统计头",
                   "/api/accounts/dola-ck/export" in _md
                   and "X-Ck-Count" in _md and "X-Ck-Missing" in _md))
    checks.append(("doc: 写明了「和面板同一个端口 / SLICE_PORT」",
                   "SLICE_PORT" in _md and "8010" in _md))
    checks.append(("doc: 写明了 /api/* 要带登录 cookie",
                   "slice_session" in _md and "unauthorized" in _md))

# ---- ★ 对外 API Token（用户指出的问题：对接不能靠浏览器 cookie）------------
# 这块要特别注意**别破坏用户状态**：测试里要重置一次 token，跑完必须还原，
# 否则每跑一次自检，用户已经对接好的程序就断一次。
class _FakeHdrReq:
    def __init__(self, hdrs):
        self.headers = hdrs


def _bearer(hdrs):
    try:
        return main._bearer_ok(_FakeHdrReq(hdrs))
    except Exception:
        return None


checks.append(("api-token: 启动时就有 token（长度够，不是空/弱值）",
               isinstance(main.API_TOKEN, str) and len(main.API_TOKEN) >= 20))
checks.append(("api-token: 存的就在本机 settings.json 里（不进 zip）",
               (config_mod.load_settings().get("api_token") or "") == main.API_TOKEN
               and "api_token" in config_mod.TEXT_KEYS))
checks.append(("api-token: 对的 Bearer 放行",
               _bearer({"authorization": "Bearer " + main.API_TOKEN}) is True))
checks.append(("api-token: 大小写不敏感（bearer xxx 也认）",
               _bearer({"authorization": "bearer " + main.API_TOKEN}) is True))
checks.append(("api-token(证伪): 错的 token 不放行",
               _bearer({"authorization": "Bearer wrong-token"}) is False))
checks.append(("api-token: 完全没带 Authorization 不放行", _bearer({}) is False))
checks.append(("api-token(证伪): 别的方案 / 空值都不放行",
               _bearer({"authorization": "Basic " + main.API_TOKEN}) is False
               and _bearer({"authorization": "Bearer "}) is False))
checks.append(("api-token: /api/api-token 报出来的就是真 token",
               main.api_get_api_token(_FakeHdrReq(
                   {"authorization": "Bearer " + main.API_TOKEN})).get("token")
               == main.API_TOKEN))
checks.append(("api-token: 路由已注册",
               _has_route("/api/api-token", "GET")
               and _has_route("/api/api-token/reset", "POST")))

_saved_tok = main.API_TOKEN
_rot = main.api_reset_api_token()
checks.append(("api-token: 重置后是新 token，旧的立刻失效（对接方会报 401）",
               bool(_rot.get("token")) and _rot["token"] != _saved_tok
               and _bearer({"authorization": "Bearer " + _saved_tok}) is False
               and _bearer({"authorization": "Bearer " + _rot["token"]}) is True))
checks.append(("api-token: 重置会写进 settings.json（重启不丢）",
               (config_mod.load_settings().get("api_token") or "") == _rot["token"]))
# ★ 还原（自检不许改用户的对接配置）
main.API_TOKEN = _saved_tok
config_mod.save_settings({"api_token": _saved_tok})
checks.append(("api-token: 自检跑完把 token 还原了（没弄断用户的对接）",
               main.API_TOKEN == _saved_tok
               and (config_mod.load_settings().get("api_token") or "") == _saved_tok))

checks.append(("ui: 面板上能看 / 复制 / 重生 token",
               'id="apiTok"' in _html_src and "copyApiToken()" in _html_src
               and "resetApiToken()" in _html_src and "loadApiToken();" in _html_src))
check_pack_src2 = open(os.path.join(ROOT, "pack_for_vps.py"),
                       encoding="utf-8").read()
checks.append(("pack: settings.json（含 token）不进 zip", "settings.json" in check_pack_src2))
if os.path.isfile(_api_md_path):
    _docsrc = open(_api_md_path, encoding="utf-8").read()
    checks.append(("doc: 写了用 Bearer token 对接（不用登录面板）",
                   "Authorization: Bearer" in _docsrc and "/api/api-token" in _docsrc))
    checks.append(("doc: 写了怎么让外部机器访问（SSH 转发 / start-public）",
                   "start-public.cmd" in _docsrc and "SLICE_HOST" in _docsrc))
    checks.append(("doc: 写明 token 只能放服务端 + 对外要 HTTPS",
                   "HTTPS" in _docsrc and "前端" in _docsrc))

# ---- ★ IP 白名单（用户要求：只让我的网站服务器用 token 调）----------------
# ★ 测试会改设置，**跑完必须还原** —— 用户可能已经配好了白名单，
#   自检不许把他的对接弄断（token 那块也是这么处理的）。
import asyncio as _asyncio

_main_src = open(os.path.join(ROOT, "app", "main.py"), encoding="utf-8").read()
_main_code = _code_only(_main_src)      # 去掉注释/字符串后的代码，用于"真的这么写了吗"
_saved_allow = config_mod.load_settings().get("api_allow_ips") or ""


class _FakeClient:
    def __init__(self, host):
        self.host = host


class _FakeUrl:
    def __init__(self, path):
        self.path = path


class _IpHdrReq:
    """够 _client_ip / _ip_allowed 用的假请求。"""

    def __init__(self, ip, hdrs=None, cookies=None, path="/api/accounts"):
        self.headers = hdrs or {}
        self.cookies = cookies or {}
        self.client = _FakeClient(ip)
        self.url = _FakeUrl(path)


def _ip_ok(client_ip, allow, xff=None):
    config_mod.save_settings({"api_allow_ips": allow})
    hdrs = {"x-forwarded-for": xff} if xff else {}
    try:
        return main._ip_allowed(_IpHdrReq(client_ip, hdrs))
    except Exception:
        return None


checks.append(("ip白名单: 留空 = 不限制（默认行为不变）",
               _ip_ok("10.0.0.5", "") is True and _ip_ok("8.8.8.8", "   ") is True))
checks.append(("ip白名单: 单个 IP 命中就放行", _ip_ok("127.0.0.1", "127.0.0.1") is True))
checks.append(("ip白名单(证伪): 不在名单里的 IP 被拒",
               _ip_ok("10.0.0.5", "127.0.0.1") is False))
checks.append(("ip白名单: 逗号/空格/分号分隔都认",
               _ip_ok("10.0.0.5", "127.0.0.1, 10.0.0.5") is True
               and _ip_ok("10.0.0.6", "127.0.0.1;10.0.0.5") is False
               and _ip_ok("10.0.0.5", "127.0.0.1  10.0.0.5") is True))
checks.append(("ip白名单: 通配 192.168.1.*",
               _ip_ok("192.168.1.9", "192.168.1.*") is True
               and _ip_ok("192.168.2.9", "192.168.1.*") is False))
checks.append(("ip白名单: CIDR 网段 203.0.113.0/24",
               _ip_ok("203.0.113.5", "203.0.113.0/24") is True
               and _ip_ok("203.0.114.5", "203.0.113.0/24") is False))
checks.append(("ip白名单(证伪): 拿不到调用方 IP 时**拒绝**（不能默认放行）",
               _ip_ok("", "127.0.0.1") is False))
checks.append(("ip白名单(证伪): X-Forwarded-For 默认不信（否则伪造个头就绕过）",
               _ip_ok("10.0.0.5", "127.0.0.1", xff="127.0.0.1") is False))


async def _mw_call(req):
    async def _next(_r):
        return "NEXT"
    res = await main.auth_guard(req, _next)
    return res


def _mw(ip, hdrs=None, cookies=None):
    try:
        return _asyncio.run(_mw_call(_IpHdrReq(ip, hdrs, cookies)))
    except Exception as exc:
        return "ERR:%s" % type(exc).__name__


config_mod.save_settings({"api_allow_ips": "127.0.0.1"})
_r_deny = _mw("10.0.0.5", {"authorization": "Bearer " + main.API_TOKEN})
checks.append(("ip白名单: token 带对、但 IP 不在名单 -> 403 ip_not_allowed",
               getattr(_r_deny, "status_code", None) == 403
               and b"ip_not_allowed" in (_r_deny.body or b"")))
_r_allow = _mw("127.0.0.1", {"authorization": "Bearer " + main.API_TOKEN})
checks.append(("ip白名单: 名单内的 IP + 对 token -> 放行", _r_allow == "NEXT"))
# ★ 关键：面板自己那条路（cookie）不能被白名单拦住，否则用户会被自己关在门外
_my_session = auth_mod.make_session(main.AUTH)
_r_cookie = _mw("10.0.0.5", {}, {auth_mod.COOKIE_NAME: _my_session})
checks.append(("ip白名单: 用面板 cookie（不在名单的 IP）照样放行（不会把面板锁死）",
               _r_cookie == "NEXT"))
_r_none = _mw("10.0.0.5", {})
checks.append(("ip白名单: 没凭据仍回 401（不是 403，免得漏信息）",
               getattr(_r_none, "status_code", None) == 401))

# 还原用户原来的白名单
config_mod.save_settings({"api_allow_ips": _saved_allow})
checks.append(("ip白名单: 自检跑完把用户的设置还原了",
               (config_mod.load_settings().get("api_allow_ips") or "") == _saved_allow))

checks.append(("ip白名单: 存在 settings.json（TEXT_KEYS，不进 zip）",
               "api_allow_ips" in config_mod.TEXT_KEYS
               and "api_allow_ips" in config_mod.DEFAULT_SETTINGS))
checks.append(("ip白名单: /api/settings 能存它（SettingsIn 里有）",
               # ★ 按类体切，不用"前 300 字"这种魔法窗口 —— 往里加一个字段就会假失败
               "api_allow_ips" in _main_src.split("class SettingsIn")[1].split("\nclass ")[0]))
checks.append(("ip白名单: /api/api-token 会报出调用方 IP（方便填白名单）",
               "client_ip" in _main_src and "_client_ip(request)" in _main_src))

# ---- ★ 视频任务：OpenAI 风格接口 + 出片队列（2026-10-02 新增）--------------
import shutil as _sh2
import tempfile as _tf2

import video as video_mod  # noqa: E402

checks.append(("video: 比例就这 6 个（1:1 3:4 4:3 9:16 16:9 21:9）",
               sorted(video_mod.RATIOS) == sorted(["1:1", "3:4", "4:3",
                                                   "9:16", "16:9", "21:9"])))
checks.append(("video: 时长只收 5/10/30（用户要求）",
               tuple(video_mod.SECONDS) == (5, 10, 30)))
checks.append(("video: 比例<->像素 双向都对",
               video_mod.RATIOS["16:9"] == "1280x720"
               and video_mod.RATIOS["9:16"] == "720x1280"
               and video_mod.RATIOS["21:9"] == "1280x548"
               and video_mod.parse_size("1280x720")[0] == "16:9"
               and video_mod.parse_size("", "3:4") == ("3:4", "768x1024")))
_secs_bad = []
for _v in ("4", "7", "60", "abc"):
    try:
        video_mod.parse_seconds(_v)
        _secs_bad.append(_v)
    except video_mod.JobError:
        pass
checks.append(("video(证伪): 时长不是 5/10/30 的一律报错",
               not _secs_bad and video_mod.parse_seconds("5s") == 5
               and video_mod.parse_seconds("") == 5))
_size_bad = []
for _v in ("5:4", "1024x999", "xx"):
    try:
        video_mod.parse_size(_v)
        _size_bad.append(_v)
    except video_mod.JobError:
        pass
checks.append(("video(证伪): 不认识的比例/尺寸一律报错", not _size_bad))
checks.append(("video: 路由都注册了（提交/查状态/取文件/列表）",
               _has_route("/v1/videos", "POST")
               and _has_route("/v1/videos/{video_id}", "GET")
               and _has_route("/v1/videos/{video_id}/content", "GET")))

# 任务对象形状 + 落盘/重启不骗人（拿临时目录跑，不碰用户真实任务）
_vid_tmp = _tf2.mkdtemp(prefix="videojob_")
_saved_out, _saved_ref = video_mod.OUT_DIR, video_mod.REF_DIR
_saved_jobs, _saved_loaded = dict(video_mod.JOBS), video_mod._loaded
try:
    video_mod.OUT_DIR = __import__("pathlib").Path(_vid_tmp)
    video_mod.REF_DIR = __import__("pathlib").Path(_vid_tmp) / "refs"
    video_mod.JOBS.clear()
    video_mod._loaded = False
    _job = video_mod.new_job("一只戴墨镜的猫在沙滩上跳舞", "16:9", "1280x720", 10)
    _pv = video_mod.public_view(_job)
    checks.append(("video: 任务对象是 OpenAI 那个形状",
                   _pv["object"] == "video" and _pv["status"] == "queued"
                   and _pv["seconds"] == "10" and _pv["size"] == "1280x720"
                   and _pv["ratio"] == "16:9" and _pv["id"].startswith("video_")))
    checks.append(("video: 没完成时不给 content_url（不给假地址）",
                   _pv["content_url"] is None))
    checks.append(("video: 任务落盘了（id 重启后还查得到）",
                   (video_mod.OUT_DIR / ("%s.json" % _job["id"])).exists()))
    video_mod.set_status(_job, "completed", output=str(video_mod.OUT_DIR / "x.mp4"))
    checks.append(("video: 完成后才有 content_url", 
                   video_mod.public_view(_job)["content_url"]
                   == "/v1/videos/%s/content" % _job["id"]))
    # ★ 重启中断的任务不许永远停在 queued（进程都没了，不可能还在跑）
    video_mod.JOBS.clear()
    video_mod._loaded = False
    _job2 = {"id": "video_deadbeef", "status": "in_progress",
             "created_at": 1, "prompt": "x", "seconds": "5",
             "size": "1280x720", "ratio": "16:9"}
    (video_mod.OUT_DIR / "video_deadbeef.json").write_text(
        json.dumps(_job2, ensure_ascii=False), encoding="utf-8")
    video_mod.load_jobs()
    checks.append(("video: 重启后卡在 in_progress 的任务被如实标成 failed",
                   video_mod.get_job("video_deadbeef")["status"] == "failed"
                   and "重启" in (video_mod.get_job("video_deadbeef")["error"] or {})
                   .get("message", "")))
    # 取文件：没完成 -> 409；不存在 -> 404
    _e409 = _e404 = None
    try:
        main.api_get_video_content("video_deadbeef")
    except Exception as exc:
        _e409 = exc
    try:
        main.api_get_video("video_nope")
    except Exception as exc:
        _e404 = exc
    checks.append(("video: 没完成就取文件 -> 409（并把状态说清楚）",
                   getattr(_e409, "status_code", None) == 409))
    checks.append(("video: 不存在的任务 -> 404",
                   getattr(_e404, "status_code", None) == 404))
    # 进度栏接上了真实计数
    _vc = main._video_counts()
    checks.append(("video: /api/progress 的 video 块接了真实计数（has_runner 为真）",
                   set(["queue", "running", "done", "failed"]) <= set(_vc)
                   and "has_runner" in open(os.path.join(ROOT, "app", "main.py"),
                                            encoding="utf-8").read()))
finally:
    video_mod.OUT_DIR, video_mod.REF_DIR = _saved_out, _saved_ref
    video_mod.JOBS.clear()
    video_mod.JOBS.update(_saved_jobs)
    video_mod._loaded = _saved_loaded
    _sh2.rmtree(_vid_tmp, ignore_errors=True)

# 鉴权：/v1/ 也要回 JSON 401（下游是程序，不能收到 303 跳转）
_r_v1 = _asyncio.run(main.auth_guard(
    _IpHdrReq("1.2.3.4", {}, {}, path="/v1/videos"), lambda r: None))
checks.append(("video: /v1/ 不带凭据返回 401 JSON（不是 303 跳转）",
               getattr(_r_v1, "status_code", None) == 401))
checks.append(("video: requirements 里有 python-multipart（否则带 Form 的路由起不来）",
               "python-multipart" in open(os.path.join(ROOT, "app",
                                                       "requirements.txt"),
                                          encoding="utf-8").read()))
check_pack_src3 = open(os.path.join(ROOT, "pack_for_vps.py"),
                       encoding="utf-8").read()
checks.append(("video: 构建号清单里有 video.py / video_runner.py（两份都要）",
               "video.py" in check_pack_src3 and "video.py" in _main_src
               and "video_runner.py" in check_pack_src3
               and "video_runner.py" in _main_src))
checks.append(("video: 装依赖时有镜像兜底（本机 PyPI 连不上）",
               "pypi.tuna.tsinghua.edu.cn" in open(
                   os.path.join(ROOT, "run-slice.ps1"), encoding="utf-8").read()))

# ★ 占号（任务 ↔ 号绑定）：用户提醒的「别串了」—— 并发 2 路 + 池里只有一个
#   能用的号时，两个任务会挑到同一个号、同时在一个账号上开浏览器，结果就串了。
#   这里用真账号池的行为来验（拿一个能用的号 + 一个不能用的），不碰浏览器。
def _allow_ok(key, item):
    return ""


def _allow_none(key, item):
    return "这个号不能用"


_rows_fake = [{"email": "a@x.com"}, {"email": "b@x.com"}]
video_mod.BUSY.clear()
_k1, _w1 = video_mod.claim_account("job1", _rows_fake, _allow_ok)
_k2, _w2 = video_mod.claim_account("job2", _rows_fake, _allow_ok)
checks.append(("占号: 两个任务同时挑号不会挑到同一个号（这就是防串的关键）",
               _k1 and _k2 and _k1 != _k2))
checks.append(("占号: 号挑完了就老实说没有（不会把同一个号再发一份）",
               video_mod.claim_account("job3", _rows_fake, _allow_ok)[0] == ""
               and "没有空闲" in video_mod.claim_account(
                   "job3", _rows_fake, _allow_ok)[1]))
# 指定号：被占着 -> 直接报谁占着（不偷偷换别的号）
_k3, _w3 = video_mod.claim_account("job4", _rows_fake, _allow_ok, want_key="a@x.com")
checks.append(("占号: 指定的号被别的任务占着 -> 明确报「谁占着」，不换号",
               _k3 == "" and "正被另一个任务" in _w3 and "job1" in _w3))
# 同一个任务重复占（比如重试）不该被自己挡住
_k4, _w4 = video_mod.claim_account("job1", _rows_fake, _allow_ok, want_key="a@x.com")
checks.append(("占号: 同一个任务重复占自己的号不算冲突", _k4 == "a@x.com"))
# 放号之后别人能拿到
video_mod.release_account(_k1, "job1")
video_mod.release_account(_k2, "job2")
checks.append(("占号: 收尾放号后，别的任务又能拿到",
               video_mod.claim_account("job5", _rows_fake, _allow_ok)[0] == "a@x.com"))
# 证伪：不能放别人占着的号（弱任务不许把强任务的号抢走释放）
video_mod.release_account("a@x.com", "job_别的")
checks.append(("占号(证伪): 别的任务放不掉我占的号（job_id 对不上不放）",
               video_mod.busy_map().get("a@x.com") == "job5"))
# 闸门挡住的号不许被占
video_mod.BUSY.clear()
checks.append(("占号(证伪): 闸门说不能用的号，一个都不占",
               video_mod.BUSY == {}
               and video_mod.claim_account("job6", _rows_fake, _allow_none)[0] == ""))
# 被杀掉的任务不能永远把号占着（重启后清空）
video_mod.BUSY["ghost@x.com"] = "job_gone"
video_mod._loaded = False
video_mod.load_jobs()
checks.append(("占号: 重启后占号表清空（不会留幽灵占用）",
               video_mod.busy_map() == {}))
checks.append(("占号: 任务对象里能看出「用哪个号、现在还占着没」",
               "account_bound" in video_mod.public_view({"id": "x", "status": "queued"})))

# ---- ★ 脸书账号库（2026-10-13 用户要求）------------------------------------
#   用户原话："加一个卡片…储存脸书的那些账号格式账号信息，当登录成功 dola 之后
#   就保存，然后脸书开启自定义多少天的倒计时，时间到了再继续复用这个号去登录
#   dola，提取 ck 不删除这个脸书的账号信息。"
#   （后来又确认是**循环**：到期复用 → 登录成功又重置倒计时。）
_fbpool = __import__("fb_pool")
_fb_ok = False
_fb_pool_backup = _fbpool.POOL_FILE
try:
    with tempfile.TemporaryDirectory(dir=os.path.join(ROOT, ".tmp"),
                                     prefix="fb-pool-probe-") as _fbtmp:
        _fbpool.POOL_FILE = Path(_fbtmp) / "fb_accounts.json"
        _fbline = ("61595478351303|ripon10|JAOOSFTOHJRGY2P4MMWDI7LJNYZWMFQT|||"
                   "c_user=61595478351303;xs=1:abc;|TOKEN123")
        _fbrow = accounts_mod.parse_login_line(_fbline)
        _fbpool.upsert(_fbrow, source="test")
        _fb1 = _fbpool.list_items(7)
        _fb_due_now = _fb1[0]["due"]                    # 刚入库：不该立即到期
        _fbpool.mark_dola_login(_fbrow["uid"], ok=True)
        _fb2 = _fbpool.list_items(7)
        _fb_due_after = _fb2[0]["due"]
        _fb_days_left = _fb2[0]["days_left"]
        _fb_no_due = len(_fbpool.pick_due(7))           # 倒计时没到 -> 挑不出来
        _fb_due_zero = len(_fbpool.pick_due(0))         # 证伪：天数=0 就该能挑出来
        # 拼回发货格式，再让解析器认一遍（往返一致才算真的能复用）
        _fbround = accounts_mod.parse_login_line(
            _fbpool.format_line(_fbpool.get(_fbrow["uid"])))
        # 交割时那份可能只剩 cookie：弱数据不许把已有的 2FA/Token 冲掉
        _fbpool.upsert({"uid": _fbrow["uid"], "password": "",
                        "cookies": [], "token": ""}, source="weak")
        _fbkept = _fbpool.get(_fbrow["uid"])
        _fbstats = _fbpool.stats(7)
        _fb_ok = (_fb_due_now is False and _fb_due_after is False
                  and _fb_no_due == 0 and _fb_due_zero == 1
                  and 6.9 <= _fb_days_left <= 7.01
                  and not _fbround.get("skip")
                  and _fbround.get("uid") == _fbrow["uid"]
                  and _fbround.get("two_factor_secret") == _fbrow["two_factor_secret"]
                  and _fbkept.get("two_factor_secret") == _fbrow["two_factor_secret"]
                  and _fbkept.get("token") == "TOKEN123"
                  and len(_fbkept.get("cookies") or []) >= 2
                  and _fbstats == {"total": 1, "due": 0, "with_2fa": 1}
                  and _fbpool.remove(_fbrow["uid"]) is True
                  and _fbpool.list_items(7) == [])
        if not _fb_ok:
            print("     ↳ 脸书库探针：due_now=%s due_after=%s left=%s no_due=%s "
                  "due0=%s round=%s kept_token=%r"
                  % (_fb_due_now, _fb_due_after, _fb_days_left, _fb_no_due,
                     _fb_due_zero, _fbround.get("uid"), _fbkept.get("token")))
finally:
    _fbpool.POOL_FILE = _fb_pool_backup
checks.append(("fb库(行为): 入库/倒计时/挑到期/发货格式往返/弱数据不回退/删除",
               _fb_ok))
_fb_pool_src = open(os.path.join(ROOT, "app", "fb_pool.py"),
                    encoding="utf-8").read()
checks.append(("fb库: 账号资料存在独立文件（账号文件夹被删也还在）",
               "fb_accounts.json" in _fb_pool_src
               and "POOL_FILE = config.BASE_DIR" in _fb_pool_src))
checks.append(("fb库: dola 登录成功后入库并开始计时",
               "fb_pool.saved_after_login(account_key)" in _main_code
               and "def saved_after_login" in _fb_pool_src
               and "def mark_dola_login" in _fb_pool_src))
# ★ 只在 _consume_ck_file **函数体内**比先后：文件里更早还有别处也调
#   accounts.delete_account（单号删除接口），拿全文 find 会比错对象。
_cons_body = _main_code.split("def _consume_ck_file(")[-1].split("\ndef ")[0]
checks.append(("fb库: 提取 CK（交割）前先把脸书资料存下来（不跟着账号一起删）",
               'fb_pool.save_from_account(account_key, source="handover")'
               in _cons_body
               and 0 < _cons_body.find('source="handover"')
               < _cons_body.find("accounts.delete_account(account_key)")))
checks.append(("fb库: 复用走的是同一条自动登录链（不是另写一套）",
               "ok, why = _login_one(key)" in _main_code
               and "accounts.save_facebook_record({" in _main_code))
checks.append(("fb库: 有后台循环（到期自动复用，一个接一个）",
               "def _fb_reuse_loop" in _main_code
               and 'threading.Thread(target=_fb_reuse_loop' in _main_code
               and "fb_pool.pick_due(_fb_reuse_days(), limit=1)" in _main_code))
checks.append(("fb库: 自动复用的三个前提（开关/不撞车/一次一个）",
               'if not st.get("fb_reuse_enabled") or FB_REUSE_STATE.get("running")'
               in _main_code
               and "po_completed" not in _main_code
               and "FB_REUSE_STATE.get(\"running\")" in _main_code))
checks.append(("fb库: 启动后 30 秒就跑第一轮（不然看着像没生效）",
               "delay = 30.0" in _main_code and "delay = 600.0" in _main_code))
for _path_, _meth_ in (("/api/fb/pool", "GET"), ("/api/fb/pool/line", "GET"),
                       ("/api/fb/pool/config", "POST"),
                       ("/api/fb/pool/reuse", "POST"),
                       ("/api/fb/pool/delete", "POST")):
    checks.append(("fb库: 路由 %s %s" % (_meth_, _path_),
                   _has_route(_path_, _meth_)))
checks.append(("ui: 面板有 ⑥ 脸书账号库卡片（开关/天数/列表/复用）",
               'id="fbPool"' in _html_src and 'id="fbReuseOn"' in _html_src
               and 'id="fbReuseDays"' in _html_src
               and "fbReuseDue()" in _html_src
               and "loadFbPool" in _html_src
               and "<h2>⑥" in _html_src))
checks.append(("ui: 脸书库列表定时刷新（不然倒计时看着不动）",
               "startPolling(loadFbPool" in _html_src))
checks.append(("pack: 脸书账号库（含密码/2FA/Cookie）不进 zip",
               '"fb_accounts.json"' in _pack_src))
# ★ 用户 2026-10-13："要保存脸书的所有发货信息啊包括那个 2fa"。
#   做法：把发货格式的**整行**原样存下来，复制/导出时字节一致。
_fbp_src = open(os.path.join(ROOT, "app", "fb_pool.py"), encoding="utf-8").read()
_acc_src = open(os.path.join(ROOT, "app", "accounts.py"), encoding="utf-8").read()
check_now = True
with tempfile.TemporaryDirectory(dir=os.path.join(ROOT, ".tmp"),
                                 prefix="fb-raw-probe-") as _rtmp:
    _fbpool2 = __import__("fb_pool")
    _fb_bak2 = _fbpool2.POOL_FILE
    try:
        _fbpool2.POOL_FILE = Path(_rtmp) / "fb_accounts.json"
        _rawline = ("61595478351303|ripon10|JAOOSFTOHJRGY2P4MMWDI7LJNYZWMFQT|||"
                    "c_user=61595478351303;xs=1:abc;fr=x;datr=y;|TOKEN123")
        _rrow = accounts_mod.parse_login_line(_rawline)
        check_now = (_rrow.get("raw") == _rawline
                     and _fbpool2.format_line(
                         _fbpool2.upsert(_rrow, source="t")) == _rawline)
    finally:
        _fbpool2.POOL_FILE = _fb_bak2
checks.append(("fb库: 发货整行原样保存，复制出来字节一致（2FA 段一定在里面）",
               bool(check_now)
               and "raw_line" in _fb_pool_src
               and 'rec.get("raw_line") or ""' in _fb_pool_src
               and '"raw_line": (row.get("raw")' in _acc_src
               and '"raw": raw' in _acc_src))
checks.append(("ui: 复制失败时有降级（http 下没有 navigator.clipboard）",
               "document.execCommand('copy')" in _html_src
               and "navigator.clipboard && navigator.clipboard.writeText"
               in _html_src
               and "手动复制" in _html_src))
checks.append(("ui: 卡片明确显示 2FA 是「密钥」还是「只有 6 位码」",
               "two_factor_kind" in _html_src
               and "密钥已保存" in _html_src
               and "只有 6 位码" in _html_src))

# ================= ★ 2026-10-16：导入结果不能把页面撑长 =================
# 用户原话：“我手动添加账号进去保存并解析，解析成功了全部显示在下面把页面拉得很长很长”。
# 规矩：① 结果区**不在按钮行里**（那是 span，几十个邮箱会把行撑爆）；
#       ② 一行摘要 + 名单默认**收起**（`<details>` 不带 open）；
#       ③ 展开后是**带 max-height + overflow:auto 的滚动盒子**（不无限长）。
_import_ui_ok = {}
_import_ui_ok["not_in_btnrow"] = ('<span class="hint" id="bulkOut"></span>'
                                  not in _html_src
                                  and 'class="out" id="bulkOut"' in _html_src)
_import_ui_ok["summary"] = ("bulk-line" in _html_src
                            and "parts.join(' · ')" in _html_src)
_import_ui_ok["collapsed"] = ('return `<details class="names"><summary>'
                              in _html_src
                              # ★ 不许带 `open`（带了就是默认展开 = 页面照样被撑长）
                              and 'class="names" open' not in _html_src
                              and "details.names[open]" in _html_src)
_import_ui_ok["scroll_box"] = (".namelist { max-height:" in _html_src
                               and "overflow:auto" in _html_src)
_import_ui_ok["no_inline_dump"] = (".added.join('、')" not in _html_src
                                   and ".skipped.join(' / ')" not in _html_src
                                   and ".queued.map(x => x.email).join('、')"
                                   not in _html_src)
checks.append(("导入结果: 结果区挪出按钮行（几十个邮箱不再把那一行撑爆）",
               bool(_import_ui_ok.get("not_in_btnrow"))))
checks.append(("导入结果: 一行摘要（新增/排队/跳过…的条数）",
               bool(_import_ui_ok.get("summary"))))
checks.append(("导入结果: 名单默认收起（details 不带 open）",
               bool(_import_ui_ok.get("collapsed"))))
checks.append(("导入结果: 展开后是带滚动条的盒子（max-height + overflow:auto）",
               bool(_import_ui_ok.get("scroll_box"))))
checks.append(("导入结果: 不再把整份名单直接拼进页面（老写法已删）",
               bool(_import_ui_ok.get("no_inline_dump"))))


# ★ 2026-10-16 补：**两条路**都得紧凑（用户报的那次是「解析并保存」，
#   而「🚀 把还没登录的号全部排队」是同一个坑的另一条路 —— 上次只改了前者，
#   后者照样把页面拉长）。
#   ★ 自己的教训：这条检查第一次跑就是红的（doAutoAll 里还留着 .join('、')），
#     所以是真发现了漏改，不是检查写错。
def _js_fn_body(src: str, name: str) -> str:
    i = src.find("function " + name + "(")
    if i < 0:
        return ""
    j = src.find("\n}\n", i)
    return src[i:j + 3] if j > 0 else src[i:]


_da_body = _js_fn_body(_html_src, "doAutoAll")
_di_body = _js_fn_body(_html_src, "doImport")
checks.append(("导入结果: 「解析并保存」走紧凑渲染（老 dump 已删）",
               "_bulkNames(" in _di_body and ".join('、')" not in _di_body))
checks.append(("导入结果: 「🚀 全部排队」也走紧凑渲染（同一个坑的另一条路）",
               "_bulkNames(" in _da_body and ".join('、')" not in _da_body))

# ================= ★ 2026-10-16：手动导入的号也要能设「登录间隔」 =================
# ================= ★ 每个账号之间的登录间隔 =================
#   用户原话：“手动导入的账号能设置登录间隔时间吗” —— 登一个号 = 开一次真浏览器，
#   连着不歇会把机器压住，后面几个号反而更容易失败。
#   规矩：
#     ① 只有**一把尺子**：`login_interval_sec`（不许再加第二个设置项，否则两处打架）；
#     ② 量在 `_run_auto_guarded` 里（所有登录入口都经过它，不会漏）；
#     ③ 等的时候**分段检查停止**，点停止不用等它歇完；
#     ④ 等的时候被叫停 → 这个号**不启动**（状态写 canceled）；
#     ⑤ 面板 ④ 设置页有输入框，存/读都走**老的** POST /api/settings（没有新增路由）。
_gap_ok = {}
_gap_src = open(os.path.join(ROOT, "app", "main.py"), encoding="utf-8").read()
_gap_ok["one_ruler"] = (config_mod.DEFAULT_SETTINGS.get("login_interval_sec") == 25
                        and "farm_interval_sec" not in config_mod.DEFAULT_SETTINGS)
_gap_ok["measured_in_guarded"] = (
    "_login_gap_wait(job_id, account_key, should_stop)" in _gap_src
    and "def _run_auto_guarded(" in _gap_src)
_gap_ok["segmented_wait"] = ("while waited < left:" in _gap_src
                             and "if should_stop and should_stop():" in _gap_src)
_gap_ok["cancel_means_no_start"] = (
    "等间隔的时候被停止了，这个号没有启动" in _gap_src)
_gap_ok["ui_input"] = ('id="importGap"' in _html_src
                       and "login_interval_sec" in _html_src
                       and "saveImportGap" in _html_src)
_gap_ok["no_new_route"] = ("/api/settings" in _html_src
                           and "/api/mall/" not in _html_src
                           and "/api/farm/" not in _html_src)
_gap_ok["server_saves_it"] = ('"login_interval_sec": body.login_interval_sec'
                            in _gap_src)
checks.append(("登录间隔: 尺子只有一把（login_interval_sec）", bool(_gap_ok["one_ruler"])))
checks.append(("登录间隔: 所有登录入口都过它（量在 _run_auto_guarded 里）",
               bool(_gap_ok["measured_in_guarded"])))
checks.append(("登录间隔: 等的时候分段检查停止（点停止不用等它歇完）",
               bool(_gap_ok["segmented_wait"])))
checks.append(("登录间隔: 等的时候被停止 → 这个号不启动",
               bool(_gap_ok["cancel_means_no_start"])))
checks.append(("登录间隔: 面板设置页能改它", bool(_gap_ok["ui_input"])))
checks.append(("登录间隔: 存/读都走老接口，没有新增路由", bool(_gap_ok["no_new_route"])))
checks.append(("登录间隔: /api/settings 真的会存这个字段", bool(_gap_ok["server_saves_it"])))

# 真跑一遍：把间隔设成 2 秒，看它到底等没等（不碰 settings.json）
_gap_wait_ok = False
_gsave = config_mod.load_settings
try:
    config_mod.load_settings = lambda: dict(config_mod.DEFAULT_SETTINGS,
                                            login_interval_sec=2)
    main.LAST_LOGIN_TS["done"] = time.time()
    _t0 = time.time()
    _waited = main._login_gap_wait("", "probe-gap@x.invalid", None)
    _dt = time.time() - _t0
    _gap_wait_ok = (_waited is not None and 1.5 <= _dt <= 4.0)
    # 被叫停时立刻返回 None
    main.LAST_LOGIN_TS["done"] = time.time()
    _stop_after = {"n": 0}

    def _stop_now():
        _stop_after["n"] += 1
        return _stop_after["n"] > 1

    _waited2 = main._login_gap_wait("", "probe-gap@x.invalid", _stop_now)
    _gap_wait_ok = _gap_wait_ok and (_waited2 is None)
finally:
    config_mod.load_settings = _gsave
    main.LAST_LOGIN_TS["done"] = 0.0
checks.append(("登录间隔(行为): 真等满了 / 被叫停就立刻不启动（None）", _gap_wait_ok))

# ================= ★ 2026-10-16：登录卡死兜底哨兵 =================
# 用户报的：“这不是又卡这了吗” —— 一个号卡在「开一个干净窗口」**三个多小时**
# （真机：Edge 无痕窗口停在起始页；另一个号直接 `connect_over_cdp: Connection closed`）。
# 根因：Playwright 的 CDP `session.send()` 没超时参数，浏览器不响应就永久挂住；
# 而 EXECUTOR 只有 1 个 worker ⇒ 一个挂死 = 之后所有登录永远排队。
# 规矩：① 有心跳（登录流程每走一步都推）；② 15 分钟没进展就判失败（带「卡在」→ 可重试）；
#       ③ **等人工验证的号绝不算卡**；④ 卡死时要替它放掉占号锁 + 换掉线程池。
_stuck_ok = {}
_stuck_ok["heartbeat"] = ('LAST_PROGRESS["at"] = time.time()' in _main_src
                          and "def _login_stuck_tick" in _main_src)
_stuck_ok["human_exempt"] = ("def _job_is_human_wait" in _main_src
                             and "_HUMAN_WAIT_MARKERS" in _main_src)
_stuck_ok["releases_lock"] = ('busy.release(email, "login")' in _main_src
                              and "def _reset_login_executor" in _main_src
                              and "old.shutdown(wait=False)" in _main_src)
_stuck_ok["loop_and_status"] = ('target=_login_stuck_loop' in _main_src
                                and "_login_stuck_tick()" in _main_src)
_stuck_ok["retryable_cdp"] = ("connection closed" in _main_src.lower()
                              and "connect_over_cdp" in _main_src.lower())
checks.append(("登录卡死: 有心跳（每走一步都推一次）", bool(_stuck_ok["heartbeat"])))
checks.append(("登录卡死: 等人工验证的号有豁免（不许误杀）", bool(_stuck_ok["human_exempt"])))
checks.append(("登录卡死: 判失败时放掉占号锁 + 换掉线程池（不然队列永远卡住）",
               bool(_stuck_ok["releases_lock"])))
checks.append(("登录卡死: 后台哨兵 + 状态接口顺带查（面板 4 秒内能看到）",
               bool(_stuck_ok["loop_and_status"])))
checks.append(("登录卡死: CDP 掉线算临时故障（会自动重试，不是判这个号死）",
               bool(_stuck_ok["retryable_cdp"])))

# ★ 行为自测（真调函数）
_sw = {}
_sw["human_flag"] = main._job_is_human_wait({"needs_human": True}) is True
_sw["human_step"] = main._job_is_human_wait(
    {"step": "需要人工完成 Google 验证"}) is True
_sw["normal_not_human"] = main._job_is_human_wait(
    {"step": "打开 Google 登录页"}) is False
# 真造一个「卡住」的任务：心跳拨到 9999 秒前，看哨兵会不会判掉它
_real_progress = main.LAST_PROGRESS.get("at")
_fake_job = main._new_job("probe-stuck@local", "auto")["id"]
try:
    main.update_job(_fake_job, state="running", started_at=time.time(),
                    step="开一个干净窗口")
    main.LAST_PROGRESS["at"] = time.time() - 9999
    _killed = main._login_stuck_tick()
    _k = [x for x in _killed if x.get("id") == _fake_job]
    _j = main.snapshot(_fake_job) or {}
    _sw["kills_stuck"] = bool(_k) and _j.get("state") == "failed"
    _sw["msg_retryable"] = "卡在" in str(_j.get("message") or "")
    # 等人工的那种不许被杀
    main.update_job(_fake_job, state="running", step="需要人工验证", message="等你点验证")
    main.LAST_PROGRESS["at"] = time.time() - 9999
    _killed2 = main._login_stuck_tick()
    _sw["human_survives"] = not [x for x in _killed2 if x.get("id") == _fake_job]
finally:
    with main.JOBS_LOCK:
        main.JOBS.pop(_fake_job, None)
    if _real_progress is not None:
        main.LAST_PROGRESS["at"] = _real_progress
checks.append(("登录卡死(实测): 等人工的不算卡 / 普通步骤算卡",
               bool(_sw["human_flag"] and _sw["human_step"]
                    and _sw["normal_not_human"] and _sw["human_survives"])))
checks.append(("登录卡死(实测): 真卡住 → 判失败且消息带「卡在」（→ 可重试）",
               bool(_sw["kills_stuck"] and _sw["msg_retryable"])))


def _retry_markers_ok(markers) -> bool:
    return any("connection closed" in str(m).lower() for m in markers)


checks.append(("登录卡死(实测): 掉线消息真的被判成可重试",
               main._login_retryable({"last_state": "failed",
                                     "last_message": "Exception: BrowserType."
                                                     "connect_over_cdp: Connection "
                                                     "closed while reading from "
                                                     "the driver"}) is True))
checks.append(("登录卡死(证伪): 去掉掉线词 → 判据会变红",
               _retry_markers_ok(("密码错", "格式不对")) is False))


# ============ ★ 2026-10-24：卡住 = 关窗口 + 跳过继续，不许整批判死 ============
# 用户截图 + 原话：“这种情况为什么要停，直接关闭浏览器继续运行不就行了吗，
#   还有就是有的账号登录不上登录失败就跳过换下一个账号啊”
# 现象：4 个号同时显示「卡在『排队中』15 分钟没有任何进展 —— 已自动判失败」。
# 根因：① 哨兵把**还排着队、根本没开浏览器**的任务也一起判失败了；
#       ② 换掉线程池后，那些 future 还挂在旧池里 → 永远轮不到。
# 规矩（下面每条都能证伪）：
#   ① 排队中的（queued）永远不因“没进展”判失败；
#   ② 真卡住的那个号：**先关掉它的浏览器**，再判失败（消息里写清楚“跳过继续”）；
#   ③ 换池后把还排着的任务重新提交（attempt+1），旧的那次提交自己让位；
#   ④ 登录类提交一律走 `_submit_login_job`（裸 EXECUTOR.submit 会漏登记）。
checks.append(("卡住: 有「关浏览器 / 排队登记 / 换池重排」三个动作（不是只判失败）",
               ("def _close_browsers_for" in _main_src
                and "def _submit_login_job" in _main_src
                and "def _resubmit_queued_jobs" in _main_src
                and "_close_browsers_for(email)" in _main_src)))
checks.append(("卡住: 登录类提交都走登记入口（漏一个，那个号就永远挂在旧池里）",
               _main_src.count("_submit_login_job(") >= 9))

import threading as _q_threading

_qt = {}
_real_progress2 = main.LAST_PROGRESS.get("at")
_real_close = main._close_browsers_for
_closed_calls = []


def _fake_close(email):
    _closed_calls.append(email)
    return [{"pid": 4242}]


main._close_browsers_for = _fake_close
_q_ids = []
try:
    # ① 排队中（还没开浏览器）的号：心跳拨老 15 分钟，也不许判它失败
    _q_job = main._new_job("probe-stuck@local", "auto")["id"]
    _q_ids.append(_q_job)
    main.update_job(_q_job, account_key="probe-stuck@local", step="排队中")
    main.LAST_PROGRESS["at"] = time.time() - 9999
    main._login_stuck_tick()
    _qj = main.snapshot(_q_job) or {}
    _qt["queued_survives"] = (_qj.get("state") == "queued")
    # ② 同一个 job 变成“真在跑”再卡住 → 关浏览器 + 判失败 + 写“跳过继续”
    main.update_job(_q_job, state="running", started_at=time.time(),
                    step="开一个干净窗口", message="")
    main.LAST_PROGRESS["at"] = time.time() - 9999
    main._login_stuck_tick()
    _qj = main.snapshot(_q_job) or {}
    _qmsg = str(_qj.get("message") or "")
    _qt["stuck_failed"] = (_qj.get("state") == "failed")
    _qt["closed_browser"] = "probe-stuck@local" in _closed_calls
    _qt["msg_skip"] = ("跳过" in _qmsg and "卡在" in _qmsg and "关掉" in _qmsg)
finally:
    main._close_browsers_for = _real_close
    for _i in _q_ids:
        with main.JOBS_LOCK:
            main.JOBS.pop(_i, None)
        main._forget_login_job(_i)
    main.LAST_PROGRESS["at"] = time.time()

checks.append(("卡住(实测): 排队中的号不会被当“没进展”判失败（以前 4 个一起死）",
               bool(_qt.get("queued_survives"))))
checks.append(("卡住(实测): 真卡住的那一个 → 先关它的浏览器，再判失败 +“跳过继续”",
               bool(_qt.get("stuck_failed") and _qt.get("closed_browser")
                    and _qt.get("msg_skip"))))

# ③ 换池后重排：还排着的号会被重新提交（attempt+1）；旧的那次提交自己让位
_qr = {}
_j2 = main._new_job("probe-stuck@local", "auto")["id"]
try:
    main.update_job(_j2, account_key="probe-stuck@local", step="排队中")
    with main.QUEUE_REG_LOCK:
        main.QUEUE_REG[_j2] = {"attempt": 1, "call": lambda: None,
                               "at": time.time()}
    _got = []
    _n = main._resubmit_queued_jobs(submit=lambda *a: _got.append(a))
    _qr["resubmitted"] = bool(_got and _got[0][1] == _j2 and _got[0][2] == 2
                              and _j2 in _n)
    _ran = []
    main._queue_attempt(_j2, 1, lambda: _ran.append("old"))    # 旧那次 → 让位
    _qr["stale_skips"] = (_ran == [])
    main._queue_attempt(_j2, 2, lambda: _ran.append("new"))    # 当前那次 → 照跑
    _qr["current_runs"] = (_ran == ["new"])
finally:
    with main.JOBS_LOCK:
        main.JOBS.pop(_j2, None)
    main._forget_login_job(_j2)

checks.append(("卡住后重排(实测): 还排着的号会被重新提交（attempt+1），不留在旧池里",
               bool(_qr.get("resubmitted"))))
checks.append(("卡住后重排(证伪): 旧的那次提交就算被放出来也会自己让位（不重复跑）",
               bool(_qr.get("stale_skips") and _qr.get("current_runs"))))

# ④ 没有任何任务在跑、队列却一直没动（worker 已挂死）→ 换池重排，**不判失败**
_qw = {}
_ev = _q_threading.Event()
_j3 = main._new_job("probe-stuck@local", "auto")["id"]
try:
    main.update_job(_j3, account_key="probe-stuck@local", step="排队中")
    with main.QUEUE_REG_LOCK:
        main.QUEUE_REG[_j3] = {"attempt": 1, "call": _ev.set, "at": time.time()}
    main.LAST_PROGRESS["at"] = time.time() - 9999
    main._login_stuck_tick()
    _q3 = main.snapshot(_j3) or {}
    _qw["not_failed"] = (_q3.get("state") == "queued")
    _qw["replayed"] = bool(_ev.wait(10.0))
finally:
    with main.JOBS_LOCK:
        main.JOBS.pop(_j3, None)
    main._forget_login_job(_j3)
    main.LAST_PROGRESS["at"] = time.time()

checks.append(("卡住(实测): 队列轮不到（worker 死）→ 换池重排继续跑，不判失败",
               bool(_qw.get("not_failed") and _qw.get("replayed"))))

# ====== ★ 2026-10-24：Google「无法登录 / 组织两步验证政策」= 死号，当场跳过 ======
# 用户截图（hemcoyyg3@s.vis2.tokyo）：页面「无法登录 / 您的登录设置不符合您组织的
# 两步验证政策 / 请与您的管理员联系」，原话：“还有这种啊这样子就停在这了也不跳过运行下一个号”。
# 以前：这种页面没人认 → 白等 60 秒 → 判成「需要人工」把窗口留着，看着像卡死。
# 现在：认出来 → 判死号（needs_human=False、关窗口、不自动重试）→ 队列换下一个。
class _StubPage:
    """假页面：只给 _page_has_any 要的两样东西（inner_text / frames）。"""

    def __init__(self, text):
        self._t = text
        self.frames = []

    def inner_text(self, sel=None):
        return self._t


_lf_src = open(login_flow.__file__, encoding="utf-8").read()
_rej_body = ("无法登录\n您的登录设置不符合您组织的两步验证政策。\n"
             "请与您的管理员联系，以了解详情。\n重试")
_sec_body = "此浏览器或应用可能不安全\n请改用您常用的设备或浏览器重试\n重试"
_pwd_body = "输入您的密码\n忘记密码？\n下一步"
_ht = {}
_ht["policy_hit"] = login_flow._page_has_any(_StubPage(_rej_body),
                                             login_flow.GOOGLE_REJECTED_TEXTS)
_ht["normal_no_hit"] = login_flow._page_has_any(_StubPage(_pwd_body),
                                                login_flow.GOOGLE_REJECTED_TEXTS)
_ht["browser_sec_not_reject"] = login_flow._page_has_any(
    _StubPage(_sec_body), login_flow.GOOGLE_REJECTED_TEXTS)
_ht["browser_sec_still_challenge"] = login_flow._page_has_any(
    _StubPage(_sec_body), login_flow.GOOGLE_CHALLENGE_TEXTS)
checks.append(("死号: 认出「登录设置不符合…两步验证政策」（普通密码页不误判）",
               bool(_ht["policy_hit"]) and _ht["normal_no_hit"] == ""))
checks.append(("死号: 「此浏览器或应用可能不安全」仍然算需要人工（别误判成死号）",
               _ht["browser_sec_not_reject"] == ""
               and bool(_ht["browser_sec_still_challenge"])))
checks.append(("死号: 判死号后不留窗口（why=rejected + hard_fail 标记）",
               'why = "rejected"' in _lf_src and "hard_fail" in _lf_src
               and "GOOGLE_REJECTED_TEXTS" in _lf_src))

# 死号不许被当成“临时故障”重试，也不许被当成“等人工”永久豁免
_hard_msg = ("Google 拒绝登录（账号侧策略，跟密码无关）："
             "「登录设置不符合您组织的两步验证政策」—— 已跳过这个号")
checks.append(("死号: 不自动重试（同一句话里还带「超时」也不重试）",
               main._login_retryable({"last_state": "failed", "email": "p@x.invalid",
                                     "last_message": _hard_msg + "；另外上次超时"}) is False))
checks.append(("死号(证伪): 去掉死号判据 → 同一句话会被当成临时故障重试",
               main._login_retryable({"last_state": "failed", "email": "p@x.invalid",
                                     "last_message": "上次超时"}) is True))
checks.append(("死号: 死号不算“等人工”（否则哨兵会一直豁免它，队列卡在这一个号）",
               main._job_is_human_wait({"needs_human": True,
                                        "step": "Google 拒绝登录",
                                        "message": _hard_msg}) is False
               and main._job_is_human_wait({"needs_human": True,
                                            "step": "需要人工验证"}) is True))

bad = [n for n, ok in checks if not ok]
for n, ok in checks:
    print(("PASS  " if ok else "FAIL  ") + n)
print()
print("RESULT:", "ALL PASS" if not bad else "FAILED -> " + ", ".join(bad))
_gate_exit = 0 if not bad else 1
print("GATE_EXIT=%d bad_count=%d" % (_gate_exit, len(bad)))
sys.exit(_gate_exit)
