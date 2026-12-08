# -*- coding: utf-8 -*-
"""把 VPS 端需要的东西打成一个 zip。

不用 PowerShell 做，是因为 .ps1 在 PS 5.1 下必须是纯 ASCII（中文会直接把脚本搞坏），
而且中文路径经命令行容易被吃掉引号。Python 处理这两个问题都干净。

用法： python pack_for_vps.py
"""
import glob
import os
import shutil
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
STAGE = os.path.join(ROOT, ".tmp", "vps-pack")


def _build_id() -> str:
    """和 app/main.py 里的 BUILD_ID 算法保持一致：几个关键源码的 md5 前 8 位。

    用途：用户把 zip 复制上去但没重启服务时，面板上的构建号会和这里打印的不一样 ——
    「明明修好了却还是老报错」就能一眼定位（2026-09-30 真踩过）。
    """
    import hashlib
    h = hashlib.md5()
    # ★ 必须和 app/main.py 的 BUILD_FILES 一模一样（漏一个模块，改它构建号就不变，
    #   拿构建号判断「部署没部署」会得出错误结论）。
    for rel in ("login_flow.py", "main.py", "accounts.py", "config.py", "busy.py",
                "cookie_parse.py", "web/index.html",
                # ★ 视频线（2026-10-02）：跟 app/main.py 那份保持一致
                #   captcha.py = 拼图人机验证的识别 + 抖动拖拽
                "video.py", "video_runner.py", "captcha.py"):
        try:
            with open(os.path.join(ROOT, "app", rel), "rb") as f:
                h.update(f.read())
        except Exception:
            h.update(b"?")
    return h.hexdigest()[:8].upper()

# --with-ck : 把 app/captured/ 里的 dola CK 一起打包（上机第一件事就能验证换 IP）
WITH_CK = "--with-ck" in sys.argv

# app/ 里不要带走的（运行期产物 / 凭据）
APP_KEEP_EXCLUDE = {"profiles", "shots", "captured", "accounts",
                    "__pycache__", ".pytest_cache", ".mypy_cache",
                    "auth.json", "auth.txt",
                    # ★ settings.json（视频并发数 / 对外 API Token / 登录间隔）也不带走：
                    #   它是**每台机器自己一份**的可调设置（里面有对外 API Token），
                    #   重新部署不该把它冲掉，更不该把 Token 打包出去。
                    "settings.json",
                    # ★ 历史版本的购买记录（凭据）如果本机还有，也绝不打包
                    "mall_deliveries", "mall_orders.jsonl",
                    # ★ 脸书账号库（UID/密码/2FA/Cookie/Token）—— 凭据，
                    #   而且它是**每台机器自己一份**的库：重新部署不该把它冲掉。
                    "fb_accounts.json",
                    # ★ 流水线异常堆栈日志（本机排查用的运行期产物，别带进 zip）
                    "farm_errors.log", "videos", "ck_handed_over.jsonl"}

# 根目录要带的
ROOT_SCRIPTS = ["run-slice.ps1", "restart-slice.ps1", "stop-slice.ps1",
                "reset-account.ps1",
                "check-only.cmd", "start.cmd", "restart.cmd", "stop.cmd",
                "stop-all.cmd", "check-ip.cmd", "start-public.cmd"]
ROOT_TOOLS = ["check_patch.py",
              # ★ 接口文档也带上机：在 VPS 上要调接口（比如导 CK）时不用回来找
              #   API.md              = 全量参考（含"为什么这么设计"、排错）
              #   对接文档-总览.md      = 该看哪份 + 公共部分（地址/token/鉴权/错误码）
              #   对接文档-出片API.md   = 只做"出片"的对接方看这份
              #   对接文档-取号API.md   = 只做"取号"的对接方看这份
              "API.md", "对接文档-总览.md", "对接文档-出片API.md", "对接文档-取号API.md"]

README = """dola VPS 端 —— 部署步骤
==================================

1) 装 Python 3.10+（建议 3.13），确认 `py -3.13 -V` 能跑。
2) 装 Microsoft Edge 或 Google Chrome —— **必须有**，程序要调它。
   程序会自动探测常见安装路径，不用手动配。
3) 启动。**推荐直接用这几个 .cmd**（它们自己会切到脚本目录，
   所以在哪个目录、甚至双击都能用；不会出现 “找不到 -.ps1” 之类的错）：

       check-only.cmd   只检查环境（Python / venv / 浏览器），不启动服务
       start.cmd        首次：建 .venv + 装依赖 + 启动服务
       restart.cmd      以后每次启动服务（会先把占用端口的进程停掉）
       stop.cmd         停止服务
       stop-all.cmd     停止服务 **+ 关掉程序开出来的所有浏览器窗口**
       check-ip.cmd     拿 app\\captured 里的 dola CK 验一下换 IP 后还认不认

   如果你习惯手敲命令，**先 cd 到本目录**再跑：
       cd /d <本目录>
       powershell -NoProfile -ExecutionPolicy Bypass -File run-slice.ps1 -CheckOnly
       powershell -NoProfile -ExecutionPolicy Bypass -File run-slice.ps1
       powershell -NoProfile -ExecutionPolicy Bypass -File restart-slice.ps1
       powershell -NoProfile -ExecutionPolicy Bypass -File stop-slice.ps1
       powershell -NoProfile -ExecutionPolicy Bypass -File stop-slice.ps1 -Browsers
4) 用浏览器打开 http://127.0.0.1:8010

必须知道的几件事
----------------
* 本程序用「**系统真 Edge/Chrome 正常启动 + CDP 接管**」。
  绝不要改成用 Playwright 自带的 Chromium —— Google 会把它判为
  「不安全浏览器」并拒绝登录，连人工登录都过不去。
* 所有运行产物都留在这个目录下（.venv / .tmp / app\\profiles），
  不要往 C 盘放东西。
* 收工时用 **stop-all.cmd**：它会停服务，并把程序开出来的浏览器窗口一并关掉。
  它**只关我们开的**（带调试端口 / 用本项目目录当数据目录），
  不会碰你自己日常用的 Edge —— 所以待会儿你还能正常上网。
* VPS 通常没有桌面，而真浏览器需要「有头」跑：
  用 RDP 登录保持一个会话，让浏览器在那个会话里跑。
  断开 RDP 时用 tscon 把会话转回本地控制台
  （见 记忆库/P0-操作清单.md）。不要用「注销」。
* **换 IP 之后一定要重新验证一遍**：dola 的风控按出口 IP 判。
* Google CK 是**分钟级**有效期，必须「导出后立刻提交」，不能囤。
  dola CK 才是长期凭据（cookie 声明约 60 天）。

常见错误
--------
* 报 `-File 形式参数的多余参数` 或 `-File 形式参数的实际参数"xxx"不存在`
  原因：你不在脚本所在的目录里，相对路径找不到文件 —— PowerShell 于是把后面
        的参数（如 -CheckOnly）误报成 "-File 的多余参数"。
  解决：**直接用 check-only.cmd / start.cmd / restart.cmd**（它们自己会切目录）。
        或者用完整路径：
        powershell -NoProfile -ExecutionPolicy Bypass -File "C:\完整路径\run-slice.ps1" -CheckOnly

* 报 `no Python 3.10+ found`
  脚本会依次试：py 启动器 -> PATH -> %LOCALAPPDATA%\\Programs\\Python\\Python3* 等。
  如果都找不到，把这两条的输出发出来：
        py --list
        where.exe python

* `restart-slice.ps1` 报 `!! .venv not found`
  先跑一次 `run-slice.ps1`（它会建 .venv）。

* 装 Python 时建议勾上 "Add python.exe to PATH"。
  注意 VPS 自带的 `py` 可能是新的 Python 安装管理器，它不认 python.org 装的版本，
  所以脚本不会只靠它。

怎么从自己电脑访问这个界面
--------------------------
默认只监听 127.0.0.1 —— 只有 VPS 自己能访问。三种做法：

(A) 最简单：在 RDP 桌面里直接开 Edge 访问 http://127.0.0.1:8010
    什么都不用改，也不暴露任何端口。刚上手就用这个。

(B) 推荐：SSH 端口转发（VPS 得装了 OpenSSH Server）
    在**你自己的电脑**上跑：
        ssh -L 8010:127.0.0.1:8010 Administrator@<VPS_IP>
    然后把本地浏览器打开 http://127.0.0.1:8010
    零暴露，也不用改服务配置。

(C) 开公网：双击 start-public.cmd
    它会把服务绑到 0.0.0.0。还需要：
      - 放通防火墙：
        netsh advfirewall firewall add rule name="dola-slice" dir=in action=allow protocol=TCP localport=8010
      - 云厂商安全组里放通 TCP 8010（阿里云 / 腾讯云 / AWS 控制台）
    然后访问 http://<VPS公网IP>:8010/  —— 会先让你登录。

登录
----
面板有账号密码登录，默认用户名 admin。
首次启动时控制台会打印一个**随机密码**，同时也写到 app\\auth.txt
（看完可以删掉那个文件）。登录后可以在页面右上角「改密码」换成自己的。

想一开始就用自己的密码，设这两个环境变量再启动：
    set SLICE_USER=admin
    set SLICE_PASS=你的密码
凭据存在 app\\auth.json —— 只存 salt + PBKDF2 哈希，不存明文。

端口
----
默认 8010（可用环境变量 SLICE_PORT 改）。监听地址默认 127.0.0.1，
用环境变量 SLICE_HOST 改成 0.0.0.0 才能被外部访问（见上面第 C 种）。
"""


def ignore_factory(base):
    def _ignore(dirpath, names):
        skipped = []
        flat = os.path.normcase(dirpath).replace(os.sep, "/")
        for n in names:
            if n in APP_KEEP_EXCLUDE or n == "__pycache__":
                skipped.append(n)
                continue
            # 浏览器数据目录：永远不打包。几百 MB，而且它跟机器/窗口绑定，
            # 复制到别处本来也没用（cookie 要重新登录才算数）。
            if n == "profile" and "/accounts" in flat:
                skipped.append(n)
                continue
        return skipped
    return _ignore


def main():
    if os.path.isdir(STAGE):
        shutil.rmtree(STAGE, ignore_errors=True)
    os.makedirs(STAGE, exist_ok=True)

    shutil.copytree(os.path.join(ROOT, "app"), os.path.join(STAGE, "app"),
                    ignore=ignore_factory("app"))

    copied, missing = [], []
    for name in ROOT_SCRIPTS + ROOT_TOOLS:
        src = os.path.join(ROOT, name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(STAGE, name))
            copied.append(name)
        else:
            missing.append(name)

    readme_path = os.path.join(STAGE, "VPS-README.txt")
    with open(readme_path, "w", encoding="utf-8") as f:
        f.write(README)

    ck_dir = os.path.join(ROOT, "app", "captured")
    acc_dir = os.path.join(ROOT, "app", "accounts")
    if WITH_CK:
        _ig = ignore_factory("accounts")
        for src, dst in ((ck_dir, os.path.join(STAGE, "app", "captured")),
                         (acc_dir, os.path.join(STAGE, "app", "accounts"))):
            if os.path.isdir(src):
                shutil.copytree(src, dst, ignore=_ig)
        _accs = []
        if os.path.isdir(acc_dir):
            for d in os.listdir(acc_dir):
                dpath = os.path.join(acc_dir, d)
                if not os.path.isdir(dpath):
                    continue
                # ★ 2026-10-13：dola CK 现在叫 `<面板名字>.dola.ck.json`
                #   （f…/g… 开头），老账号里那份仍叫 `dola.ck.json` —— 两个都要数，
                #   否则带 CK 打包时清点不到，警告就成了假的。
                names = ("google.ck.json", "dola.ck.json")
                has_ck = any(os.path.isfile(os.path.join(dpath, name))
                             for name in names)
                if not has_ck:
                    has_ck = bool([f for f in os.listdir(dpath)
                                   if f.endswith(".dola.ck.json")])
                if has_ck:
                    _accs.append(d)
        _dola_captured = (glob.glob(os.path.join(ck_dir, "*.dola-cookies.json"))
                          if os.path.isdir(ck_dir) else [])
        _submitted = (glob.glob(os.path.join(ck_dir, "*.submitted.json"))
                      if os.path.isdir(ck_dir) else [])
        if _accs or _dola_captured or _submitted:
            print("！这个 zip 包含凭据文件（浏览器 profile 不打包）：")
            print("    账号目录 CK: %d 个账号；captured Dola CK: %d 个；"
                  "提交 CK: %d 个"
                  % (len(_accs), len(_dola_captured), len(_submitted)))
        if _accs:
            print("  含账号目录 CK 的账号:")
            for d in _accs:
                print("    app\\accounts\\%s" % d)
        if _accs or _dola_captured or _submitted:
            print("  覆盖到 VPS 前先备份 VPS 上同名的账号文件夹。")
            print()
        with open(os.path.join(STAGE, "HOW-TO-TEST-IP.txt"), "w",
                  encoding="utf-8") as f:
            f.write("上了 VPS 第一件事：验证换 IP 之后 dola CK 还认不认\n"
                    "================================================\n\n"
                    "1) 按 VPS-README.txt 把服务跑起来\n"
                    "2) 在本机开一个终端，进到 VPS 上的这个目录，执行：\n"
                    "     .venv\\Scripts\\python.exe probe_dola_ck.py\n"
                    "   它会拿 app\\captured 里那份 dola CK 注入一个全新环境，\n"
                    "   直接开 dola，并打印判定。\n"
                    "3) 看输出最后那行：\n"
                    "     OK 仍处于登录态  -> 换 IP 没问题，可以往下做\n"
                    "     FAIL 登录态已失效 -> 换 IP 被风控，得重新设计\n\n"
                    "注意：这份 CK 是你的真实凭据，这个 zip 别乱传。\n")

    stamp = time.strftime("%Y%m%d-%H%M")
    suffix = "-with-ck" if WITH_CK else ""
    out_base = os.path.join(ROOT, "vps-pack-%s%s" % (stamp, suffix))
    zip_path = shutil.make_archive(out_base, "zip", STAGE)
    size_mb = os.path.getsize(zip_path) / 1024.0 / 1024.0
    print("打包完成:", os.path.basename(zip_path))
    print("大小    : %.2f MB" % size_mb)
    # ★ 构建号：和面板上显示的那个必须一致（不一致 = 没部署/没重启）
    print("构建号  :", _build_id(), " <- 面板上「构建：」显示同一个号才算部署成功")
    print()
    print("包含:")
    print("  app\\")
    for n in sorted(os.listdir(os.path.join(STAGE, "app"))):
        p = os.path.join(STAGE, "app", n)
        print("    %-28s %s" % (n, "<DIR>" if os.path.isdir(p) else ""))
    for n in sorted(copied):
        print("  %s" % n)
    print("  VPS-README.txt")
    if missing:
        print()
        print("（没找到，已跳过）:", ", ".join(missing))
    print()
    print("完整路径:", zip_path)


if __name__ == "__main__":
    main()
