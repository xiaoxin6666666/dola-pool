# -*- coding: utf-8 -*-
"""垂直切片配置：全部走环境变量，带默认值。

这一版只做一件事的验证：
    提交 Google CK -> 注入浏览器 -> 用谷歌登录 dola -> 抓 dola 的 sessionid
"""
import json
import os
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
WORKSPACE_ROOT = BASE_DIR.parent

# 本切片要求 Python 3.10+（启动脚本会自动挑一个新版解释器）

# ★ 不往 C 盘写东西：把 Playwright 的浏览器内核也放在工作区里。
# 必须在导入 patchright/playwright **之前**设好，否则它会去 C 盘找内核。
BROWSERS_DIR = Path(os.getenv("SLICE_BROWSERS_DIR", WORKSPACE_ROOT / ".browsers"))
BROWSERS_DIR.mkdir(parents=True, exist_ok=True)
os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(BROWSERS_DIR))

# ---------- 目录 ----------
PROFILE_ROOT = Path(os.getenv("SLICE_PROFILE_ROOT", BASE_DIR / "profiles"))
SHOT_DIR = Path(os.getenv("SLICE_SHOT_DIR", BASE_DIR / "shots"))
CAPTURE_DIR = Path(os.getenv("SLICE_CAPTURE_DIR", BASE_DIR / "captured"))

for _d in (PROFILE_ROOT, SHOT_DIR, CAPTURE_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# ---------- 浏览器 ----------
# 留空 = 用 patchright/playwright 自带的 Chromium
BROWSER_PATH = os.getenv("SLICE_BROWSER_PATH", "").strip()
# 本机试跑默认「有头」——你要能看见屏幕上到底发生了什么，这是本次验证的重点
HEADLESS = os.getenv("SLICE_HEADLESS", "0") == "1"

# ★ 强制无痕：Edge 使用 --inprivate，Chrome 使用 --incognito，并验证实际 context。
#   好处：绝不会带着上一个账号的登录态（正是「我要加新号，结果开出来还是旧号」的根因）。
#   代价：无痕下 cookie **不落盘** —— 所以凭据只存在账号文件夹的 ck 文件里，
#         跑任务时**现场注入**。这跟「一个号一个文件夹、一个号一份 ck」是一件事。
#   旧环境变量 SLICE_INCOGNITO 不再能关闭无痕；无论其值是什么，都强制为 True。
INCOGNITO = True

# 注入 cookie 时，如果 CK 里没有带 domain，就默认填这个
DEFAULT_COOKIE_DOMAIN = os.getenv("SLICE_DEFAULT_COOKIE_DOMAIN", ".google.com")

# ---------- 目标站点 ----------
DOLA_HOME = os.getenv("SLICE_DOLA_HOME", "https://www.dola.com/chat")
SESSIONID_NAME = "sessionid"          # dola 登录成功后下发的 cookie 名
SESSIONID_URL = "https://www.dola.com"

# ---------- 时序 ----------
LOGIN_TIMEOUT_SEC = int(os.getenv("SLICE_LOGIN_TIMEOUT", "900"))   # 最长等 15 分钟
POLL_INTERVAL_SEC = float(os.getenv("SLICE_POLL_INTERVAL", "5"))
SHOT_INTERVAL_SEC = float(os.getenv("SLICE_SHOT_INTERVAL", "5"))
SETTLE_SEC = float(os.getenv("SLICE_SETTLE_SEC", "4"))             # 抓到后再等几秒让 session 落盘

# 登录 worker 并发硬限 1（登录很吃内存，多开浏览器会 OOM）
MAX_LOGIN_CONCURRENCY = 1


def sanitize(name: str) -> str:
    """把邮箱之类变成安全的目录名。"""
    name = re.sub(r'[\\/:*?"<>|\s@]+', "_", (name or "").strip())
    return name or "account"


# ---------- 可调设置（面板上能改）------------------------------------------
# ★ 纯新增，不影响任何既有行为：没这个文件就全用默认值，读写失败也不抛异常。
# 存在 app/settings.json，**不进 zip**（每台机器自己一份，重新部署不会把设置冲掉）。
SETTINGS_FILE = BASE_DIR / "settings.json"
DEFAULT_SETTINGS: dict = {
    # 同时跑几个视频任务
    "video_concurrency": 2,
    # 自动测活间隔（分钟）。到点就挑「最久没测过」的号测一个（一次只测一个）。
    # ★ 取代了原来的「养号门槛小时数」：养号那套（等满 24h 才测活/跑视频）用户说没用
    #   要去掉了，改成定期自动测活 —— 号是不是活着，测一下就知道。
    # 0 = 关掉自动测活（面板上手点「全部测活」仍可用）。
    "alive_check_interval_min": 1440,
    # ★ 登录静默期（小时）：**刚登录的号先不许测活**（用户 2026-10-03 实测：
    #   "我刚登录他就自己测活了"）。判据是 dola CK 的 saved_at（= 上次拿到会话的时间）。
    #   跟已删掉的「养号门槛」不是一回事 —— 那个是按天算的养号，这个只是登录后的静默期。
    #   0 = 关掉静默期（登完就可以测）。
    "alive_quiet_hours": 12,
    # ★ API 取号（交割）时，**连账号文件夹一起删掉**（用户 2026-10-03 报的）：
    #   "vps 那边给 js 的 ck 了，但是没有自动删除已经取走的账号" ——
    #   他期望的效果是：号被取走 → 面板里就不该再留着这个空壳。
    #   打开时：先读出 CK 字节 → 删 CK 文件 → 删 profile → 删整个账号文件夹
    #   （删之前会往 app/ck_handed_over.jsonl 记一条台账，留痕不会跟着一起没）。
    #   ★ 只影响**带 token 的 API 取号**；面板上的「⬇ 导出」按钮（consume=0）不受影响。
    "ck_take_delete_account": True,
    # ★ 测活用完的窗口是不是留着复用（用户 2026-10-04：测活总在另开新窗口）。
    #   true  = 留着（下次测活/出片直接复用，不重复开）；数量由 LRU 兜住。
    #   false = 老行为，用完就关。
    "alive_keep_window": True,
    # ★ 每个账号之间的间隔（秒）：登一个号 = 开一次真浏览器 + 导航 dola，
    #   连着不停地跑会把机器压死、后面几个号反而更容易失败。0 = 不歇（不建议）。
    "login_interval_sec": 25,
    # ---------------- ★ 脸书账号库（2026-10-13 用户要求）----------------
    # 把 Facebook 账号资料（UID/密码/2FA/Cookie/Token）**单独存一份**：
    #   · dola 登录成功后入库；
    #   · 提取 dola CK（交割）**不删**这份 —— 账号文件夹删了它也还在；
    #   · 开了下面的倒计时后，到期就拿这个号**再登一次 dola**（拿新 CK）。
    "fb_reuse_enabled": True,
    # 登录成功后等多少天，才允许复用这个脸书号去再登 dola。
    "fb_reuse_days": 7,
    # ★ 池子里的号**自动排队登录**（2026-10-13 用户："导入账号池为什么不自动跑"）。
    #   商城流水线一停（连续失败/没余额/够数了），池子里剩下的号就没人管了；
    #   这个开关让后台一直把它们往前推，不用再点「把还没登录的号全部排队」。
    "pool_auto_run": True,
    # ---------------- 对外 API（给别的程序对接用，不必登录面板）----------------
    # ★ 为什么需要：面板的登录态是**浏览器 cookie**，别的机器/脚本用起来又难写
    #   又会过期。这个 token 是长期的，带上 `Authorization: Bearer <token>` 就能调
    #   所有 /api/*（和面板权限一样）。面板上能看/能重生。
    # ★ 存在本机 settings.json，**不进 zip** —— 每台机器自己一份。
    "api_token": "",
    # 只用 token 调用时，允许的调用方 IP（留空 = 不限制）。
    # 写法：用逗号/空格分隔，支持单个 IP、通配（192.168.1.*）、网段（203.0.113.0/24）。
    # ★ 只作用于「Bearer token」这条路；面板自己的登录 cookie 不受影响
    #   （否则用 SSH 隧道看面板的人会被自己关在门外）。
    "api_allow_ips": "",
}
# 整数键的范围（越界自动夹回）
INT_LIMITS = {
    "video_concurrency": (1, 10),
    "alive_check_interval_min": (0, 1440),
    "alive_quiet_hours": (0, 168),
    # ★ 登录间隔（秒）。注意：**每个 int 设置项都必须在这张清单里** ——
    #   _clamp_settings 是「按类型清单重建」，不在清单里的键永远拿默认值
    #   （踩过：面板填 5、保存后立刻变回 30）。
    "login_interval_sec": (0, 3600),
    # 脸书号登录成功后多少天可以再复用（1 天 ~ 1 年）
    "fb_reuse_days": (1, 365),
}
# 兼容旧名字（check_patch.py 里用的是 SETTINGS_LIMITS）
SETTINGS_LIMITS = dict(INT_LIMITS)
TEXT_KEYS = ("api_token", "api_allow_ips")
BOOL_KEYS = ("ck_take_delete_account", "alive_keep_window", "fb_reuse_enabled",
             "pool_auto_run")
LIST_INT_KEYS = ()
LIST_MAX_LEN = 20


def _clamp_settings(d: dict) -> dict:
    """按类型把设置值夹到合法范围。写坏的值一律退回默认（绝不抛异常）。"""
    src = d if isinstance(d, dict) else {}
    out = dict(DEFAULT_SETTINGS)
    for k, (lo, hi) in INT_LIMITS.items():
        try:
            n = int(src.get(k, DEFAULT_SETTINGS[k]))
        except Exception:
            n = int(DEFAULT_SETTINGS[k])
        out[k] = max(lo, min(hi, n))
    for k in TEXT_KEYS:
        v = src.get(k, DEFAULT_SETTINGS[k])
        out[k] = str(v)[:200] if isinstance(v, str) else str(DEFAULT_SETTINGS[k])
    for k in BOOL_KEYS:
        v = src.get(k, DEFAULT_SETTINGS[k])
        if isinstance(v, bool):
            out[k] = v
        elif isinstance(v, str):
            out[k] = v.strip().lower() in ("1", "true", "yes", "on", "是")
        elif isinstance(v, (int, float)):
            out[k] = bool(v)
        else:
            out[k] = bool(DEFAULT_SETTINGS[k])
    for k in LIST_INT_KEYS:
        v = src.get(k, DEFAULT_SETTINGS[k])
        if isinstance(v, str):                       # "32979,33549" 也认
            v = [x for x in re.split(r"[\s,;|]+", v) if x.strip()]
        if not isinstance(v, (list, tuple)):
            v = list(DEFAULT_SETTINGS[k])
        ids, seen = [], set()
        for x in v:
            try:
                n = int(x)
            except Exception:
                continue
            if n <= 0 or n in seen:
                continue
            seen.add(n)
            ids.append(n)
        out[k] = (ids or list(DEFAULT_SETTINGS[k]))[:LIST_MAX_LEN]
    return out


def load_settings() -> dict:
    """读设置；文件没有/坏了/值越界，一律退回默认值（绝不抛）。"""
    data = {}
    try:
        data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {}
    return _clamp_settings(data)


def save_settings(patch: dict | None = None) -> dict:
    """合并写入（只认键名在白名单里的），返回写完后的完整设置。"""
    cur = load_settings()
    if isinstance(patch, dict):
        for k in DEFAULT_SETTINGS:
            if k in patch and patch[k] is not None:
                cur[k] = patch[k]
    cur = _clamp_settings(cur)
    try:
        SETTINGS_FILE.write_text(json.dumps(cur, ensure_ascii=False, indent=2),
                                 encoding="utf-8")
    except Exception:
        pass
    return cur
