# -*- coding: utf-8 -*-
"""出片引擎（接到 video.py 的任务上跑）。

调用方：main.py 把任务丢进 VIDEO_POOL，这里负责
 选号 → 用**这个号自己的持久窗口**打开 dola → 进视频模式 → 选项（比例/时长/模型）
 → 上传参考图 → 填提示词 → 提交 → 过拼图人机验证 → 等出片 → 下载无水印直链
 → **核对时长** → 不对就重提（最多 MAX_DURATION_ATTEMPTS 次）→ 收尾放号。

★ 铁律一：**不许假装成功**。任何一步没接上，任务必须落到 failed，并把真实的
  页面结构（dom_recon）、截图、插件计数留在任务里，下一步好接着查。
★ 铁律二（用户 2026-10-03 要求）：**时长对不上就不许交付**。
  界面只给 5s/10s，30s 是插件改**请求体**强开的 —— 所以每出一条片都要量：
  请求的秒数 / 插件自报 / **文件字节里量出来的**（mp4 的 moov→mvhd）。
  不一致 → 那条作废（留成 `<job>_tryN.mp4` 作证）→ 重新给 dola 提交一次；
  连续 MAX_DURATION_ATTEMPTS 次都对不上才失败。
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import video

# 人机验证自动过不了时，留给「人工拖一下」的秒数（0 = 不留，直接失败）
MANUAL_CAPTCHA_SEC = 240

# 等出片的上限。★ dola 提交后会自己说预计多久 —— 实测 2.5 模型/30s 是
# 「预计等待 25 分钟」（原页面文案），所以 20 分钟的上限会误判超时。
WAIT_VIDEO_SEC = 2400

# 时长核对失败时最多重提几次（用户要求：超过 3 次就失败）
MAX_DURATION_ATTEMPTS = 3

# 导航到 dola 聊天页的超时。★ 特意比默认的 60s 短：**复用久了的窗口会"导航卡死"**
#   （实测卡满 60s），而那种窗口"收掉重开一个"就好 —— 卡 30s 足够判断它不行了。
GOTO_SEC = 30

# 界面摆好后等多久让 composer 稳定（dola 进视频模式后工具栏是异步长出来的）
UI_SETTLE_MS = 6000


def _report(job):
    def _r(step: str, note: str = "") -> None:
        video.emit(job, step, note)
    return _r


def _pg(attempt: int, frac: float) -> int:
    """把一个 0~1 的进度摊到「第 attempt 次尝试」这一段的 20~96% 上。

    ★ 为什么要按尝试数分段：重提时进度不能往回跳（下游看着像卡住了）。
      第 1 次 20~75、第 2 次 45~96、第 3 次 70~96，永远是往前的。
    """
    frac = max(0.0, min(1.0, float(frac)))
    return int(min(96, 20 + (attempt - 1) * 25 + frac * 55))


def _pick_why(rt: dict) -> str:
    """把「选比例/时长」失败的细节拼进错误里（含扫到的行）。

    ★ 为什么要把扫到的行写出来（2026-10-03 踩过）：失败信息原来只有
      「菜单里没有「16:9」」，而真因是「菜单压根没弹」—— 两种情况的排查方向
      完全不同。现在失败信息自带证据，看一眼就知道是哪种。
    """
    why = rt.get("why") or "未知"
    cand = rt.get("candidates") or []
    if cand:
        return "%s（扫到的行：%s）" % (why, "、".join(cand[:10]))
    return why


def _setup_ui(page, job: dict, r, seconds: int, attempt: int) -> dict:
    """把界面摆好：进视频模式 → 插件 → 比例 → 时长 → 模型（模型是尽力而为）。

    ★ 抽成一个函数，是为了让这一串步骤有**统一的失败恢复**（见 _ui_with_recovery）：
      实测"点了比例菜单不弹"这种症状，换个页面/换个窗口就好 —— 失败点本身
      不代表业务失败，只代表这个窗口此刻状态不对。
    """
    import login_flow as L

    L.dismiss_consent(page)
    mode = L.video_enter_mode(page, report=r)
    if not mode.get("ok"):
        return {"ok": False, "why": "进视频模式失败：%s" % mode.get("note")}
    r("视频模式", "已就绪" if not mode.get("reused") else "本来就在视频模式里")

    # ---- 插件参数：强开时长（5/10 之外的 30s）+ 强开模型 + 采无水印直链 ----
    #   ★ 从 localStorage 桥确认它真配上了（不靠 evaluate 读 window —— 隔离世界）
    kit = L.dola_kit_setup(page, seconds=seconds, model_key=L.VIDEO_MODEL_KEY)
    r("插件", "v%s：%s（强开 %ss / 模型 %s）"
      % (((kit.get("state") or {}).get("state") or {}).get("version") or "?",
         "ok" if kit.get("ok") else kit.get("why"), seconds, L.VIDEO_MODEL_KEY))
    if not kit.get("ok"):
        return {"ok": False, "why": "插件没接上：%s" % kit.get("why")}

    # ---- 选比例（1:1 / 3:4 / 4:3 / 9:16 / 16:9 / 21:9）----
    ratio = (job.get("ratio") or "16:9").strip()
    rt = L.video_pick(page, "比例", ratio, report=r)
    if not rt.get("ok"):
        return {"ok": False, "why": "选比例「%s」失败：%s" % (ratio, _pick_why(rt))}
    video.set_status(job, "in_progress", progress=_pg(attempt, 0.2),
                     ratio_picked=rt.get("picked"))

    # ---- 选时长：菜单里只有 5s/10s，30s 靠插件在请求体里强开 ----
    du = L.video_pick(page, "时长", "%ds" % seconds, report=r)
    if not du.get("ok"):
        return {"ok": False, "why": "选时长「%ds」失败：%s" % (seconds, _pick_why(du))}
    ui_sec = du.get("picked") or ""
    note = "界面选的是 %s" % ui_sec
    if int(seconds) == 30 and not ui_sec.startswith("30s"):
        note += "（30s 界面没这一项，靠插件强开；这是插件设计的用法）"
    r("时长", note)
    video.set_status(job, "in_progress", progress=_pg(attempt, 0.3),
                     duration_picked=ui_sec)

    # ---- 模型：**尽力点 2.5，点不到不致命** ----
    #   ★ 为什么可以不点：插件 config.forceModel=seedance_v2.5 会把**请求体里**
    #     的模型改成 2.5（它自己会数命中次数 hits.model）。UI 上那个「模型」按钮
    #     没有 testid、结构还不稳定（实测按文字/按 role 都能找不到），
    #     为了不该失败的步骤把任务搞挂不值得。提交后会检查 hits.model 作证。
    m = L.video_pick(page, "模型", L.VIDEO_MODEL_TEXT, report=r)
    video.set_status(job, "in_progress", progress=_pg(attempt, 0.35),
                     model_picked=m.get("picked") if m.get("ok") else "")
    r("模型", ("界面已选 %s" % m.get("picked")) if m.get("ok")
      else "界面上没点到模型按钮（%s）→ 交给插件在请求体里强开 %s"
           % (m.get("why"), L.VIDEO_MODEL_KEY))
    job["model_picked"] = m.get("picked") if m.get("ok") else ""
    return {"ok": True, "ratio_picked": rt.get("picked"), "duration_picked": ui_sec,
            "model_picked": job.get("model_picked")}


def _open_and_login(state: dict, job: dict, r, force_new: bool = False) -> dict:
    """开（或复用）这个号的窗口 → 打开 dola 聊天页 → 确认登录态。

    成功时把 handle/page 更新进 state。返回 {ok, kind, why}；
    kind: "open"（窗口起不来）/"nav"（导航卡住 —— 这个窗口废了，值得换一个）/
          "login"（号的登录态没了 —— 换窗口也没用，得重新登录）
    """
    import login_flow as L

    acct = state["acct"]
    seconds = int(state["seconds"])
    kitfile = L.dola_kit_ready()
    if not kitfile.get("ok"):
        return {"ok": False, "kind": "open", "why": "插件文件不在：%s" % kitfile.get("path")}
    handle, why = L.open_account_window(
        acct, report=r, reuse=not force_new,
        init_scripts=("path:" + L.DOLAKIT_PATH,
                      L.dola_kit_boot_js(seconds, L.VIDEO_MODEL_KEY)))
    if handle is None:
        return {"ok": False, "kind": "open", "why": "开窗口失败：%s" % (why or "未知原因")}
    state["handle"] = handle
    state["page"] = handle["page"]
    page = state["page"]
    try:
        page.goto(L.DOLA_HOME, timeout=GOTO_SEC * 1000, wait_until="domcontentloaded")
    except Exception as exc:
        return {"ok": False, "kind": "nav",
                "why": "打开 dola 失败（%ds 超时或报错）：%s" % (GOTO_SEC, str(exc)[:120])}
    L.dismiss_consent(page)
    page.wait_for_timeout(UI_SETTLE_MS)
    # ★★ 2026-10-04：**不是直接判**，而是先"清旧标志 + 硬刷新"再看几次 ——
    #   dola 是 SPA，登录态缓在 localStorage，只在打开时写一次；刚开窗口就注 CK
    #   的次序下，它认的还是"未登录"那个旧值 → 会把好号当成"登录态不可用"。
    #   （用户原话：「刚打开浏览器然后注入 ck，刷新之后才出来」。）
    sess = L.ensure_dola_login(
        page, tries=2, wait_ms=UI_SETTLE_MS,
        report=lambda **kw: r((kw.get("event") or {}).get("step") or "登录态",
                              (kw.get("event") or {}).get("note") or ""))
    job["login_state"] = {k: sess.get(k) for k in
                          ("lsLogin", "loginBtn", "lsKeys", "url")}
    if not sess.get("ok"):
        return {"ok": False, "kind": "login",
                "why": "号 %s 的 dola 登录态不可用：%s —— 在面板上重新登录这个号再提交"
                       % (acct, sess.get("why"))}
    r("登录态", "正常（%s）" % sess.get("why"))
    return {"ok": True}


def _ui_with_recovery(state: dict, job: dict, r, seconds: int, attempt: int) -> dict:
    """摆界面；失败就自愈：① 刷新页面重来 → ② 收掉窗口重开一个。

    ★ 为什么要有这个（2026-10-03 实测）：复用久了的账号窗口会进入一种状态 ——
      「比例菜单点不开」（于是任务 20 秒就失败），甚至「goto 卡满 60s」；
      而**把窗口收掉重开一个就一切正常**。用户要的是"任务别因为这个失败"，
      所以这里不允许一次 UI 失败就把任务判死。
    """
    import login_flow as L
    import time as _t

    got = _setup_ui(state["page"], job, r, seconds, attempt)
    if got.get("ok"):
        return got

    # ① 最轻的恢复：重新加载这个页面（插件 init script 会重新跑）
    r("界面没摆好", "%s → 刷新页面重来一次" % got.get("why"))
    try:
        state["page"].reload(timeout=GOTO_SEC * 1000, wait_until="domcontentloaded")
        state["page"].wait_for_timeout(UI_SETTLE_MS)
        got2 = _setup_ui(state["page"], job, r, seconds, attempt)
        if got2.get("ok"):
            r("界面已就绪", "刷新页面后好了")
            return got2
        got = got2
    except Exception as exc:
        r("刷新失败", "%s: %s（这个窗口大概率废了）"
          % (type(exc).__name__, str(exc)[:90]))

    # ② 重一点的恢复：收掉这个窗口，重新开一个（profile 不删，登录态还在）
    r("还是不行", "%s → 收掉这个窗口、重新开一个再试" % got.get("why"))
    try:
        L.kill_account_window(state["acct"])
        _t.sleep(4)
        again = _open_and_login(state, job, r, force_new=True)
        if not again.get("ok"):
            return {"ok": False, "why": "换窗口也没成：%s" % again.get("why")}
        got3 = _setup_ui(state["page"], job, r, seconds, attempt)
        if got3.get("ok"):
            r("界面已就绪", "换了一个新窗口后好了")
        return got3
    except Exception as exc:
        return {"ok": False, "why": "恢复失败：%s: %s" % (type(exc).__name__, str(exc)[:110])}


def _attempt_once(state: dict, job: dict, r, attempt: int) -> dict:
    """**一次**完整的出片尝试：进视频模式 → 选项 → 传图 → 提交 → 验证 → 等片 → 下载 → 核对时长。

    返回 {ok, retry, why, dest, item, chk, bytes, kit_state}
      · ok=True              → 时长对上了，文件已改名成 `<job>.mp4`
      · ok=False, retry=True → 时长不对（错的那条留成 `<job>_tryN.mp4` 作证），应当重提
      · ok=False, retry=False→ 硬失败（选项/上传/验证码/没出片/下载失败），重提也没意义
    """
    import captcha as cap
    import login_flow as L

    page = state["page"]
    handle = state["handle"]
    seconds = int(state["seconds"])

    # ---- 摆界面（进视频模式 → 插件 → 比例 → 时长 → 模型），失败会自愈 ----
    video.set_status(job, "in_progress", progress=_pg(attempt, 0.05))
    ui = _ui_with_recovery(state, job, r, seconds, attempt)
    if not ui.get("ok"):
        return {"ok": False, "retry": False,
                "why": "界面摆了三次都不行（刷新/换窗口都试过）：%s" % ui.get("why")}
    page = state["page"]          # ★ 恢复时可能换过窗口/页面
    handle = state["handle"]

    # ---- 上传参考图（有就传；重提也要重新传）----
    ref = (job.get("ref_image") or "").strip()
    if ref:
        up = L.video_upload(page, ref)
        if not up.get("ok"):
            return {"ok": False, "retry": False,
                    "why": "上传参考图失败：%s" % up.get("why")}
        r("上传参考图", "已上传 %s" % Path(ref).name)
    else:
        r("上传参考图", "这个任务没带附件（纯文生视频）")
    video.set_status(job, "in_progress", progress=_pg(attempt, 0.45))

    # ---- 写提示词（★ contenteditable，不是 textarea）----
    prompt = (job.get("prompt") or "").strip()
    tp = L.video_type_prompt(page, prompt)
    if not tp.get("ok"):
        return {"ok": False, "retry": False,
                "why": "写提示词失败：%s" % (tp.get("why") or "输入框还是空的")}
    r("提示词", "已输入 %d 字" % len(prompt))
    video.set_status(job, "in_progress", progress=_pg(attempt, 0.5))

    # ---- 提交（先记一份"提交前插件已有几条"，用来识别新出片）----
    before = set(x.get("key") for x in L.video_results(page) if x.get("key"))
    sd = L.video_send(page)
    if not sd.get("ok"):
        return {"ok": False, "retry": False, "why": "提交失败：%s" % sd.get("why")}
    video.set_status(job, "in_progress", progress=_pg(attempt, 0.55))
    r("已提交", "开始等 dola 出片（用的是插件采集的无水印直链）")

    # ---- 人机验证（拼图）：提交后 dola 很容易弹这个 ----
    #   实测：账号/IP 被盯上时一提交就弹「Verify to continue / Drag the puzzle
    #   piece into place」（字节 rmc-captcha，在 iframe 里）。
    #   策略：先自动（识别缺口 + 人味拖拽），过不了就**停下来等人工拖**
    #   —— 反复瞎拖会把验证会话拖成 "Couldn't load image [5201]"，连手工都救不回。
    solved = {"ok": True, "why": "没弹验证码"}
    waited_cap = 0.0
    while waited_cap < 12.0:
        page.wait_for_timeout(500)
        waited_cap += 0.5
        if cap.captcha_visible(page):
            break
    if cap.captcha_visible(page):
        video.set_status(job, "in_progress", progress=_pg(attempt, 0.58))
        r("人机验证", "弹拼图了 → 先自动过（识别 + 抖动拖拽）")
        solved = cap.solve_captcha(
            page, handle["context"],
            report=lambda **kw: r(kw.get("step") or "验证码", kw.get("note") or ""),
            tries=2, wait_sec=14.0, manual_sec=float(MANUAL_CAPTCHA_SEC))
    job["captcha"] = {k: solved.get(k) for k in
                      ("ok", "how", "attempt", "dx", "why")}
    if not solved.get("ok"):
        return {"ok": False, "retry": False,
                "why": "人机验证没过：%s —— 窗口留着，你可以手动拖一次再重发任务"
                       % (solved.get("why") or "未知")}
    r("人机验证", "已通过（%s）" % (solved.get("how") or "自动"))

    # ---- 等出片 ----
    wr = L.video_wait_result(page, before, timeout=float(WAIT_VIDEO_SEC),
                             report=lambda **kw: r(kw.get("step") or "等出片",
                                                   kw.get("note") or ""))
    job["kit_state"] = L.dola_kit_state(page)
    hits = ((job.get("kit_state") or {}).get("state") or {}).get("hits") or {}
    if hits:
        r("插件改写", "请求体里改到：时长 %s 次／模型 %s 次／请求 %s 个"
                      "（这几个数就是「插件真的干活了」的证据）"
          % (hits.get("duration"), hits.get("model"), hits.get("requests")))
    if not wr.get("ok"):
        return {"ok": False, "retry": False,
                "why": "%s（插件状态：%s）—— 失败原因通常在 dola 侧（额度/审核/网络），"
                       "任务里的 kit_state 能看到插件到底碰到几个响应"
                       % (wr.get("why"), json.dumps(job.get("kit_state"),
                                                    ensure_ascii=False)[:200])}
    item = wr.get("item") or {}
    r("出片了", "等了 %.0fs；%dx%d，%.1fs%s"
      % (wr.get("waited") or 0, item.get("width") or 0, item.get("height") or 0,
         float(item.get("duration") or 0),
         "（无水印直链）" if item.get("unwatermarked") else "（只有带水印那条）"))

    # ---- 下载到本地（用浏览器自己的会话，带 cookie/referer）----
    video.OUT_DIR.mkdir(parents=True, exist_ok=True)
    dest = video.OUT_DIR / ("%s_try%d.mp4" % (job["id"], attempt))
    video.set_status(job, "in_progress", progress=_pg(attempt, 0.85),
                     video_url=item.get("url"))
    dl = L.video_download(handle["context"], item.get("url") or "", str(dest))
    if not dl.get("ok"):
        return {"ok": False, "retry": False,
                "why": "出片了但下载失败：%s（直链：%s）"
                       % (dl.get("why"), (item.get("url") or "")[:120])}
    r("下载完成", "%s（%.2f MB）" % (dest.name, dl.get("bytes", 0) / 1048576.0))

    # ---- 核对时长：请求的 / 插件自报的 / **文件里量出来的** ----
    #   ★ 界面只有 5s/10s，30s 是插件改请求体强开的 —— 所以必须回头验
    #     "真出的是不是请求的那个秒数"，而且以**文件字节**为准（别的都不算证据）。
    chk = video.duration_check(seconds, item.get("duration"),
                               video.mp4_duration_sec(str(dest)))
    job["duration_check"] = chk            # ★ 写回任务对象，下游才读得到
    r("时长核对", "请求 %ss｜插件自报 %ss｜文件实测 %ss → %s"
      % (chk["want"], chk["plugin"], chk["file"],
         "一致 ✓" if chk["ok"] else (chk.get("note") or "对不上")))
    out = {"dest": dest, "item": item, "chk": chk,
           "bytes": dl.get("bytes"), "kit_state": job.get("kit_state"),
           "picked": {"model": job.get("model_picked"),
                      "ratio": job.get("ratio_picked"),
                      "duration": job.get("duration_picked")}}

    if chk.get("ok") is not True:
        # ★ 时长不对 → **不交付**：把这条留成作证文件，交给上层重提
        bad = job.setdefault("bad_attempts", [])
        bad.append({"try": attempt, "want": chk.get("want"),
                    "plugin": chk.get("plugin"), "file": chk.get("file"),
                    "path": str(dest), "at": time.time()})
        return {"ok": False, "retry": True, "why": chk.get("note") or "时长对不上",
                **out}

    # ---- 时长对上了：改名成正式文件（下游按 <job>.mp4 / content 接口取）----
    final = video.OUT_DIR / ("%s.mp4" % job["id"])
    try:
        if final.exists():
            final.unlink()
        dest.replace(final)
        out["dest"] = final
    except Exception:
        pass
    return {"ok": True, **out}


def run_job(job: dict) -> None:
    """跑一个出片任务。

    ★ 号是「占」着的：一个号同时只归一个任务（否则并发跑同一号 = 结果串）。
      拿不到空闲号就**保持 queued 排队等**，超时才失败。
    ★ 无论成功失败，收尾一定放号。
    """
    import login_flow as L

    r = _report(job)
    handle = page = None
    acct = ""
    state = {}                     # 页面/窗口放这里，恢复时能整只换掉
    try:
        # ★ 先占号（拿不到就还在排队，状态不乱改）
        acct, why = pick_and_claim(job, report=r)
        if not acct:
            raise video.JobError("拿不到可用的号：%s" % (why or "未知原因"))
        job["account_key"] = acct
        job["bound_at"] = time.time()
        r("占号", "%s（其它任务不会再用它，收尾自动释放）" % acct)
        video.set_status(job, "in_progress", progress=5, account_key=acct)

        # ---- 用**这个号自己的窗口**（已在跑就复用现成那个）+ 打开 dola ----
        #   ★ 不开空临时 profile + 注 CK：dola 的登录态不只在 cookie 里
        #     （还要 localStorage 的 flow_web_has_login），空 profile 必定是未登录。
        seconds = int(video.parse_seconds(job.get("seconds")) or 5)
        state = {"acct": acct, "seconds": seconds, "handle": None, "page": None}
        got = _open_and_login(state, job, r)
        if not got.get("ok"):
            # ★ 复用来的窗口"导航卡死"是实测过的故障（60s 超时；那个窗口后来连 CDP
            #   都挂了）—— 这种窗口**收掉重开一个就好**，不该让任务失败。
            #   但"登录态没了"是号的问题，换窗口也没用，直接报错让人重新登录。
            if got.get("kind") == "nav":
                r("这个窗口没响应", "%s → 收掉它、重新开一个" % got.get("why"))
                try:
                    killed = L.kill_account_window(acct)
                    r("收掉窗口", "pid %s" % (killed or "-"))
                except Exception:
                    pass
                time.sleep(4)
                got = _open_and_login(state, job, r, force_new=True)
            if not got.get("ok"):
                raise video.JobError(got.get("why") or "打不开 dola")
        handle, page = state["handle"], state["page"]
        video.set_status(job, "in_progress", progress=15)
        video.set_status(job, "in_progress", progress=20)

        # ---- dry_run：只把界面摆好、**不点提交**（不花额度，用来验链路）----
        if job.get("dry_run"):
            got = _dry_run_preview(state, job, r)
            if not got.get("ok"):
                raise video.JobError(got.get("why") or "dry_run 失败")
            return

        # ---- 出片：时长不对就重提（最多 MAX_DURATION_ATTEMPTS 次）----
        last = None
        for attempt in range(1, MAX_DURATION_ATTEMPTS + 1):
            job["attempt"] = attempt
            if attempt > 1:
                r("重新提交", "第 %d/%d 次（上一次出来的时长不对，那张不交付）"
                  % (attempt, MAX_DURATION_ATTEMPTS))
            got = _attempt_once(state, job, r, attempt)
            last = got
            page = state["page"]              # 兜底时留现场要用（可能换过页面）
            if got.get("ok"):
                break
            if not got.get("retry"):
                raise video.JobError(got.get("why") or "出片失败")
            # 时长不对：说清楚这次是多少，还剩几次机会
            bad = (job.get("bad_attempts") or [])[-1:]
            r("时长不符 → 重提",
              "第 %d 次出来的是 %ss（请求 %ss）→ 不交付；%s"
              % (attempt, (bad[0]["file"] if bad else "?"), seconds,
                 ("还有 %d 次机会" % (MAX_DURATION_ATTEMPTS - attempt))
                 if attempt < MAX_DURATION_ATTEMPTS else "这是最后一次了"))
            _dump_failure(job, page)          # 留现场（这次为什么不对）
        else:
            bad = job.get("bad_attempts") or []
            detail = "；".join("第%d次 请求%ss/实测%ss"
                              % (b["try"], b["want"], b["file"]) for b in bad)
            raise video.JobError(
                "连续 %d 次出的片**时长都和请求不一致**，任务失败（不给下游错时长的片）：%s"
                % (MAX_DURATION_ATTEMPTS, detail or "没有记录到具体时长"))

        dest, item, chk = last["dest"], last["item"], last["chk"]
        video.set_status(job, "completed", output=str(dest),
                         video_url=item.get("url"),
                         watermarked=not item.get("unwatermarked"),
                         duration=item.get("duration"),
                         size_bytes=last.get("bytes"),
                         duration_ok=chk.get("ok"),
                         attempts_used=job.get("attempt"),
                         progress=100)
        r("完成", "内容接口：GET /v1/videos/%s/content%s"
          % (job["id"], "" if job.get("attempt", 1) == 1
             else "（重提了 %d 次才拿到对时长的片）" % (job["attempt"] - 1)))
    except video.JobError as exc:
        _dump_failure(job, page)
        r("失败", str(exc)[:180])
        video.set_status(job, "failed", error={"message": str(exc)})
    except Exception as exc:                       # 兜底：不许静默死
        _dump_failure(job, page)
        msg = "%s: %s" % (type(exc).__name__, exc)
        r("异常", msg[:180])
        video.set_status(job, "failed", error={"message": msg})
    finally:
        # ★ 收尾**不一刀切关窗口**：出片留着窗口下次能直接复用（用户要的"用现成那个窗口"）。
        #   但号一多、跑一天就会攒一屋子窗口 → 这里做**LRU 收尾**：
        #   账号窗口只留最近用过的 `keep` 个（= 出片并发数），其余关掉（不删 profile）。
        #   正在出片的号用 protect 保护起来，不会误关。
        if acct:
            video.release_account(acct, job.get("id") or "")
            r("放号", acct)
        try:
            import config as _cfg
            keep = max(1, int(_cfg.load_settings().get("video_concurrency") or 2))
        except Exception:
            keep = 2
        try:
            protect = set(video.busy_map().keys())
            closed = L.close_idle_account_windows(keep=keep, protect=protect)
            if closed:
                r("关掉闲置的账号窗口", "留最近 %d 个，关掉 %d 个（profile 不删，下次照样能用）"
                  % (keep, len(closed)))
        except Exception:
            pass


def _dry_run_preview(state: dict, job: dict, r) -> dict:
    """dry_run：把界面全摆好（选项/附件/提示词），**停在点提交之前**。

    用途：选择器一变就能用它自查，不用真出片（真出片要花号上的额度）。
    也用来验"新提交一单"能不能复用上一条留下的窗口。
    """
    import login_flow as L

    page = state["page"]
    seconds = int(state["seconds"])

    ui = _ui_with_recovery(state, job, r, seconds, 1)
    if not ui.get("ok"):
        return {"ok": False,
                "why": "界面摆了三次都不行（刷新/换窗口都试过）：%s" % ui.get("why")}
    page = state["page"]              # ★ 恢复时可能换过窗口/页面

    ref = (job.get("ref_image") or "").strip()
    if ref:
        up = L.video_upload(page, ref)
        if not up.get("ok"):
            return {"ok": False, "why": "上传参考图失败：%s" % up.get("why")}
        r("上传参考图", "已上传 %s" % Path(ref).name)
    prompt = (job.get("prompt") or "").strip()
    tp = L.video_type_prompt(page, prompt)
    if not tp.get("ok"):
        return {"ok": False, "why": "写提示词失败：%s" % tp.get("why")}

    live = L.video_composer_state(page)
    job["composer"] = live
    try:
        video.OUT_DIR.mkdir(parents=True, exist_ok=True)
        shot = video.OUT_DIR / ("%s.dryrun.png" % job["id"])
        page.screenshot(path=str(shot))
        job["screenshot"] = str(shot)
    except Exception:
        pass
    job["kit_state"] = L.dola_kit_state(page)
    video.set_status(job, "dry_run", progress=100, video_url="", output="")
    r("dry_run 结束", "界面已摆好（模型 %s／比例 %s／时长 %s）但没点提交，没花额度；"
                      "现场见 composer 字段 + 截图 %s"
      % (job.get("model_picked"), job.get("ratio_picked"),
         job.get("duration_picked"), job.get("screenshot") or "无"))
    return {"ok": True}


def _dump_failure(job: dict, page) -> None:
    """失败时把现场留下来（页面结构 + 截图 + 插件状态）。

    ★ 为什么失败才抓：成功时这些字段就是噪声；失败时它是唯一能查的东西
      （选择器变了 / 号被风控 / 额度用完，看 DOM 和插件计数就知道了）。
      这里的报错一律吃掉 —— 别让“抓现场”把真正的失败原因盖掉。
    """
    if page is None:
        return
    try:
        import login_flow as L
        job["dom_recon"] = L.video_dom_dump(page)
    except Exception:
        pass
    try:
        import login_flow as L
        job["kit_state"] = L.dola_kit_state(page)
    except Exception:
        pass
    try:
        video.OUT_DIR.mkdir(parents=True, exist_ok=True)
        shot = video.OUT_DIR / ("%s.page.png" % job["id"])
        page.screenshot(path=str(shot))
        job["screenshot"] = str(shot)
    except Exception:
        pass


def pick_and_claim(job: dict, wait_sec: float = 120.0, report=None) -> tuple:
    """挑号 + 占号（原子）。拿不到空闲号就等一会儿再试，超时才失败。

    ★ 等而不是立即失败：并发 2 路、池子里只有 1 个能用的号时，第二个任务
      应该**排队**，而不是报一个让人看不懂的错。
    """
    import accounts
    import config

    want = (job.get("account_key") or "").strip()

    def allow(key, item):
        return _why_not_ok(item)

    t0 = time.time()
    last = ""
    ticks = 0
    while True:
        key, why = video.claim_account(job.get("id") or "",
                                       accounts.list_accounts_runtime(), allow, want)
        if key:
            return key, ""
        last = why
        # 指定了某个号：不可用就直说，不在那傻等
        if want and "正被另一个任务" not in why:
            return "", why
        if time.time() - t0 >= wait_sec:
            return "", "等空闲号超时（%.0fs）：%s" % (wait_sec, why)
        # ★ 每 15 秒才记一条（不然事件日志会被「等空闲号」刷满，看不到别的）
        ticks += 1
        if report and ticks % 5 == 1:
            report("等空闲号", why or "号都被占着")
        time.sleep(3.0)


def pick_account_default(want_key: str = "") -> tuple:
    """只挑不占（给别的调用方用；出片走 pick_and_claim）。"""
    import accounts
    import config

    st = config.load_settings()
    _ = st                     # 已经没有"养号小时数"这个闸门了（2026-10-03 取消）
    busy = video.busy_map()
    rows = accounts.list_accounts_runtime()
    if want_key:
        for a in rows:
            if (a.get("email") or a.get("dir_name")) == want_key:
                why = _why_not_ok(a)
                return (want_key, "") if not why else ("", why)
        return "", "账号池里没有这个号：%s" % want_key
    for a in rows:
        key = a.get("email") or a.get("dir_name") or ""
        if not key or key in busy:
            continue
        if not _why_not_ok(a):
            return key, ""
    return "", "池子里没有满足条件的号"


def _why_not_ok(a: dict) -> str:
    """这个号现在能不能跑视频任务。

        只看账号是否有 dola CK、是否已交割，以及是否被出片任务占用。
        历史测活状态不再参与选号。
    """
    if not a.get("has_dola_ck"):
        if a.get("handed_over"):
            return "这个号的 CK 已被 API 取走（交割），本机不再用它出片"
        return "这个号没有 dola CK"
    if a.get("handed_over"):
        return "这个号的 CK 已被 API 取走（交割），本机不再用它出片"
    return ""
