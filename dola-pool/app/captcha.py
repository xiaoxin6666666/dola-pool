# -*- coding: utf-8 -*-
"""过 dola 的拼图人机验证（字节 rmc-captcha，在 iframe 里）。

结构（2026-10-02 实测，从真页面读的）：
  iframe  src = sf-rc.yhgfb-static.com/.../rmc-captcha-abroad/<ver>/bdcaptcha.html
  背景图  img.captcha-verify-image        显示 340x212（原图 552x344）
  拼图块  img.captcha-verify-image-slide  显示 68x68 （原图 110x110，带 alpha）
  拖动条  .captcha-slider-box / .captcha-slider-btn（要按下去拖的那个）
  提示    "Drag the puzzle piece into place"

识别思路（不猜、可复核）：
  1. 背景图里那块**偏暗的区域**就是缺口：按列求均值，取显著偏暗的连续段；
  2. 拼图块原图**左边界**（alpha bbox）→ 换算成显示坐标；
  3. 拖拽距离 = 缺口左边界 - 拼图块左边界 - 当前块位置；
  4. 拖的时候**闭环**：中途读一次块的真实位置纠偏（不依赖"1:1"这种假设）。

通过与否看**验证码是不是没了**（iframe/图片元素消失），不看自己"觉得拖对了"。
"""
from __future__ import annotations

import io
import math
import random
import time

from PIL import Image, ImageFilter

SEC_IMG = "img.captcha-verify-image"
PIECE_IMG = "img.captcha-verify-image-slide"
HANDLE = ".captcha-slider-btn"

# 缺口判据：比整图中位暗多少，才算缺口的一部分
DARK_DELTA = 18
MIN_SEG_W = 12


def _frame_of(page):
    """找到装着验证码的那个 frame（没有就 None）。"""
    try:
        frames = list(page.frames)
    except Exception:
        return None
    for f in frames:
        try:
            if f.query_selector(SEC_IMG):
                return f
        except Exception:
            continue
    return None


def captcha_visible(page) -> bool:
    """页面上还有没有验证码（轮询用，顺手也能当"过没过"的判据）。"""
    return _frame_of(page) is not None


def _geom(frame) -> dict | None:
    """把验证码各元素的几何/原始尺寸读出来。"""
    try:
        return frame.evaluate(
            """() => {
                 const g = (s) => { const e = document.querySelector(s);
                     if (!e) return null; const r = e.getBoundingClientRect();
                     return {x: r.x, y: r.y, w: r.width, h: r.height,
                             nw: e.naturalWidth || 0, nh: e.naturalHeight || 0,
                             src: e.getAttribute('src') || ''}; };
                 const h = document.querySelector('.captcha-slider-btn')
                        || document.querySelector('.dragger-item');
                 let hc = null;
                 if (h) { const r = h.getBoundingClientRect();
                          hc = {x: r.x, y: r.y, w: r.width, h: r.height}; }
                 return {bg: g('img.captcha-verify-image'),
                         piece: g('img.captcha-verify-image-slide'),
                         handle: hc};
               }""")
    except Exception:
        return None


def _col_means(im, y0: int, y1: int) -> list:
    """每列在 [y0,y1) 上的平均灰度（用显示尺度的小图算，快）。"""
    w, h = im.size
    y1 = max(y0 + 1, min(int(y1), h))
    px = im.load()
    out = []
    n = y1 - y0
    for x in range(w):
        s = 0
        for y in range(int(y0), y1):
            s += px[x, y]
        out.append(s / n)
    return out


def _grad_energy(im) -> list:
    """每列的横向梯度能量（缺口左右边界是竖直线 → 会出峰）。"""
    w, h = im.size
    px = im.load()
    out = []
    for x in range(w - 1):
        s = 0
        for y in range(h):
            s += abs(px[x + 1, y] - px[x, y])
        out.append(s)
    return out


def find_notch_matched(bg_png: bytes, piece_png: bytes,
                       piece_w: float = None, piece_h: float = None,
                       coarse: int = 4) -> dict:
    """用**拼图块自己的形状当模板**在背景里找缺口（对"偏亮/偏暗"都成立）。

    ★ 为什么不能只看"偏暗段"（2026-10-02 实测）：缺口的明暗**跟着背景走** ——
      云图那张缺口是暗的（灰蒙蒙），夕阳那张缺口是**发白的**。按"暗"去找，
      第二张直接找不到（日志：没找到偏暗段，中位 123）。
    ★ 坐标尺度（同样踩到过）：bg_png 是**元素截图（显示尺度 340x212）**，
      而拼图块原图是 110x110 —— 不把模板缩到显示尺度，匹配到的位置
      换算出来就是错的（上一版就是这么"没对上"的）。
      piece_w/piece_h 给了就把模板缩到那个尺寸，返回值就是**截图内的像素坐标**。
    """
    import numpy as np
    from numpy.lib.stride_tricks import sliding_window_view

    bg_im = Image.open(io.BytesIO(bg_png)).convert("L")
    W, H = bg_im.size
    blur = bg_im.filter(ImageFilter.BoxBlur(max(6, W // 26)))
    D = (np.asarray(bg_im, dtype=np.float32) - np.asarray(blur, dtype=np.float32))

    pm = Image.open(io.BytesIO(piece_png)).convert("RGBA")
    alpha = pm.split()[-1]
    if piece_w and piece_h:
        alpha = alpha.resize((max(8, int(round(piece_w))), max(8, int(round(piece_h)))),
                             Image.BILINEAR)
    pw, ph = alpha.size
    if pw >= W or ph >= H:
        return {"ok": False, "why": "模板比背景还大（%dx%d vs %dx%d）" % (pw, ph, W, H)}

    def score_map(Ds, ms):
        inside = (ms > 0.5).astype(np.float32)
        n_in = float(inside.sum())
        n_all = float(inside.size)
        if n_in < 20 or n_in >= n_all - 5:
            return None
        win = sliding_window_view(Ds, inside.shape)
        s_in = (win * inside).sum(axis=(2, 3)) / n_in
        s_all = win.sum(axis=(2, 3)) / n_all
        s_out = (win.sum(axis=(2, 3)) - (win * inside).sum(axis=(2, 3))) / (n_all - n_in)
        return s_in - s_out          # 形状内 比 形状外 亮/暗多少

    # ---- 粗找：缩到 1/coarse 先扫一遍 ----
    ws, hs = max(8, W // coarse), max(8, H // coarse)
    Ds = np.asarray(Image.fromarray(np.clip(D + 128, 0, 255).astype(np.uint8)).resize(
        (ws, hs), Image.BILINEAR)).astype(np.float32) - 128.0
    ms = np.asarray(alpha.resize((max(4, pw // coarse), max(4, ph // coarse)),
                                 Image.BILINEAR)).astype(np.float32) / 255.0
    sm = score_map(Ds, ms)
    if sm is None:
        return {"ok": False, "why": "模板太小/太大，算不了"}
    iy, ix = np.unravel_index(int(np.argmax(np.abs(sm))), sm.shape)
    guess_x, guess_y = ix * coarse, iy * coarse

    # ---- 精找：在粗结果附近用小窗口 + **原尺寸模板**逐个试 ----
    full = (np.asarray(alpha, dtype=np.float32) / 255.0 > 0.5).astype(np.float32)
    n_in = float(full.sum())
    n_all = float(full.size)
    best = None
    for x in range(max(0, guess_x - coarse), min(W - pw, guess_x + coarse) + 1):
        for y in range(max(0, guess_y - coarse), min(H - ph, guess_y + coarse) + 1):
            patch = D[y:y + ph, x:x + pw]
            if patch.shape != (ph, pw):
                continue
            s_in = float((patch * full).sum()) / n_in
            s_out = (float(patch.sum()) - float((patch * full).sum())) / (n_all - n_in)
            v = s_in - s_out
            if best is None or abs(v) > abs(best[0]):
                best = (v, x, y)
    if best is None:
        return {"ok": False, "why": "精找失败"}
    v, x, y = best
    return {"ok": True, "left": int(x), "top": int(y), "score": round(float(v), 2),
            "coarse_left": int(guess_x), "coarse_top": int(guess_y),
            "piece": (pw, ph), "size": (W, H), "method": "matched-filter"}


def find_notch_by_edges(bg_png: bytes, piece_w: float,
                        band_ratio=(0.2, 0.8), strong: float = 8.0) -> dict:
    """用**竖直线（梯度峰）**找缺口左边界 —— 这是主判据。

    ★ 为什么梯度比"明暗"和"模板匹配"都稳（2026-10-02，三张图实测）：
      · "偏暗段"：缺口明暗跟着背景走（云图是暗的、夕阳图是发白的）→ 有一张直接找不到；
      · "形状模板匹配"：会匹配到**云朵**那类强纹理（实测给 183，真值 115，差了 68px）；
      · 竖直线：缺口是块形状的**直边**，在列梯度上出孤峰 ——
        实测 115(47×中位) / 165(39×中位)，而第三名只有 9×中位，信噪比高得很。
    ★ 判据：两个强峰、**间隔≈块身宽**（0.5~1.05 倍），左边那个就是缺口左边界。
    """
    import numpy as np
    im = Image.open(io.BytesIO(bg_png)).convert("L")
    a = np.asarray(im).astype(np.float32)
    H, W = a.shape
    y0, y1 = int(H * band_ratio[0]), int(H * band_ratio[1])
    band = a[max(0, y0):max(1, y1), :]
    if band.shape[0] < 8:
        return {"ok": False, "why": "y 带太窄"}
    g = np.abs(np.diff(band, axis=1)).sum(axis=0)
    med = float(np.median(g)) or 1.0
    peaks = []
    for x in range(1, len(g) - 1):
        if g[x] >= g[x - 1] and g[x] > g[x + 1] and g[x] > med * strong:
            peaks.append((int(x), float(g[x])))
    peaks.sort(key=lambda kv: -kv[1])
    top = peaks[:8]
    x_lo = W * 0.16
    for x1, v1 in top:
        if x1 < x_lo:
            continue
        for x2, v2 in top:
            if x2 == x1 or x2 < x_lo:
                continue
            sep = abs(x2 - x1)
            if 0.5 * piece_w <= sep <= 1.05 * piece_w and v2 > med * 4:
                left, right = min(x1, x2), max(x1, x2)
                return {"ok": True, "left": left, "right": right,
                        "width": right - left, "median": round(med),
                        "peaks": [[x, round(v / med, 1)] for x, v in top],
                        "method": "edges-pair"}
    if top and top[0][0] >= x_lo:
        return {"ok": True, "left": top[0][0], "right": None, "width": None,
                "median": round(med),
                "peaks": [[x, round(v / med, 1)] for x, v in top],
                "method": "edges-single", "note": "只找到一个强峰（没配成对）"}
    return {"ok": False, "why": "没找到够强的竖直线（中位 %.0f，最强 %.0f）"
                                % (med, top[0][1] if top else 0),
            "peaks": [[x, round(v / med, 1)] for x, v in top]}


def find_notch_left(bg_png: bytes, band_ratio=(0.20, 0.66)) -> dict:
    """在背景图里找缺口左边界（返回**原始图片坐标**）。

    ★ 为什么用"偏暗段 + 梯度峰"两个证据：单靠亮度阈值怕背景本来就暗；
      加上"这一段左边有一条强竖直线"就能互证 —— 两个都同意才算数。
    """
    im = Image.open(io.BytesIO(bg_png)).convert("L")
    w, h = im.size
    y0 = int(h * band_ratio[0])
    y1 = int(h * band_ratio[1])
    means = _col_means(im, y0, y1)
    base = sorted(means)[len(means) // 2]          # 中位数
    dark = [m < base - DARK_DELTA for m in means]
    segs, start = [], None
    for x in range(w):
        if dark[x] and start is None:
            start = x
        elif not dark[x] and start is not None:
            if x - start >= MIN_SEG_W:
                segs.append((start, x))
            start = None
    if start is not None and w - start >= MIN_SEG_W:
        segs.append((start, w))
    # 排除最左边那截（拼图块自己盖在背景上的起始位置）
    segs = [(s, e) for (s, e) in segs if s > w * 0.16]
    if not segs:
        return {"ok": False, "why": "没找到偏暗的缺口段（阈值 %d，中位 %.0f）"
                                    % (DARK_DELTA, base),
                "means": [round(m) for m in means]}
    s, e = segs[-1]                                # 取最右边那个（缺口在右半区）
    grad = _grad_energy(im)
    peak = max(range(max(0, s - 6), min(w - 1, s + 6)), key=lambda i: grad[i])
    return {"ok": True, "left": s, "right": e, "width": e - s,
            "grad_peak": peak, "grad_value": round(grad[peak]),
            "median": round(base), "y_band": (y0, y1), "size": (w, h),
            "segs": segs}


def piece_left_alpha(piece_png: bytes) -> dict:
    """拼图块**真形状**的左边界在原图里的位置（用 alpha 通道）。"""
    im = Image.open(io.BytesIO(piece_png))
    w, h = im.size
    if im.mode not in ("RGBA", "LA"):
        im = im.convert("RGBA")
    alpha = im.split()[-1]
    bbox = alpha.getbbox()
    if not bbox:
        return {"ok": False, "why": "拼图块图没有透明区域（拿不到形状）", "size": (w, h)}
    return {"ok": True, "left": bbox[0], "top": bbox[1], "right": bbox[2],
            "bottom": bbox[3], "size": (w, h)}


def _fetch(context, url: str) -> bytes | None:
    """用浏览器自己的会话去取原图（带 cookie/referer）。"""
    if not url:
        return None
    try:
        r = context.request.get(url, timeout=30000)
        if r.ok:
            return r.body()
    except Exception:
        pass
    return None


def capture_bg(page, frame) -> bytes | None:
    """截一张**干净**的背景图：把拼图块临时藏起来（不额外发请求）。

    ★ 为什么必须藏：元素截图会把盖在上面的东西一起拍进去 —— 不藏的话
      拼图块的起始位置会被当成"缺口"匹配到（然后就永远对不准）。
    """
    try:
        frame.evaluate(
            """() => { const p = document.querySelector('img.captcha-verify-image-slide');
                 if (p) { p.dataset.dlkVis = p.style.visibility; p.style.visibility = 'hidden'; } }""")
        page.wait_for_timeout(200)
        b = frame.locator(SEC_IMG).screenshot()
        frame.evaluate(
            """() => { const p = document.querySelector('img.captcha-verify-image-slide');
                 if (p) { p.style.visibility = p.dataset.dlkVis || ''; } }""")
        return b
    except Exception:
        return None


def piece_visible_left(page, frame, ref_png: bytes, bg: dict, pc: dict):
    """用**像素差分**量出拼图块在画面上真实的左边界（截图坐标）。

    ★ 为什么不能信 DOM（2026-10-02，用户一眼看出来的）：
      我们把块的 `left` 对到缺口上（DOM 读出来误差 <1px），但用户看着
      "就是没对准"。像素差分一对：块画出来比盒子**右偏 4px** ——
      服务端看的是画面，不是我们的 DOM。所以以像素为准。
    做法：同一元素截图（block 可见）与"藏起块那一帧"逐列求绝对差，
      差得最多的那一段的左沿就是块的真实左边界。
    """
    try:
        cur = frame.locator(SEC_IMG).screenshot()
    except Exception:
        return None
    try:
        ia = Image.open(io.BytesIO(ref_png)).convert("L")
        ib = Image.open(io.BytesIO(cur)).convert("L")
    except Exception:
        return None
    if ia.size != ib.size:
        return None
    pa, pb = ia.load(), ib.load()
    w, h = ia.size
    y0 = max(0, int(pc["y"] - bg["y"]))
    y1 = min(h, int(pc["y"] - bg["y"] + pc["h"]))
    if y1 - y0 < 4:
        return None
    cols = []
    for x in range(w):
        s = 0
        for y in range(y0, y1):
            s += abs(pb[x, y] - pa[x, y])
        cols.append(s / float(y1 - y0))
    mx = max(cols) if cols else 0.0
    if mx < 6.0:
        return None                       # 差分太小 = 块没显出来
    thr = max(8.0, mx * 0.35)
    for x in range(w):
        if cols[x] > thr:
            return x
    return None


def piece_x(frame):
    """拼图块元素此刻的左边界（显示坐标）—— 拖拽闭环就靠它。"""
    try:
        return frame.evaluate(
            """() => { const e = document.querySelector('img.captcha-verify-image-slide');
                 if (!e) return null; return e.getBoundingClientRect().x; }""")
    except Exception:
        return None


def _smooth_path(dx: float, dur_ms: int, rnd) -> list:
    """生成一条**丝滑**的拖拽轨迹：慢起 → 快 → 慢收 + 连贯摆动。

    ★ 为什么不用"每步随机 ±3px"（用户原话：抖得不丝滑，还不如不抖）：
      每步独立随机会让轨迹变成锯齿；人手的抖动是**低频连贯**的。
      所以摆动用几个正弦叠加（频率 0.8~2Hz + 谐波，相位随机）——
      看上去是"手在轻微晃"，而不是"抽风"。
    ★ x 不回退（人拖滑块也一样），摆动只加在 y 上。
    """
    steps = max(26, min(90, int(dur_ms / 12)))
    amp = rnd.uniform(1.0, 2.0)
    ph = [rnd.uniform(0, 6.283) for _ in range(3)]
    fr = [rnd.uniform(0.8, 1.6), rnd.uniform(2.2, 3.4), rnd.uniform(4.5, 6.0)]
    pts = []
    for i in range(1, steps + 1):
        t = i / steps
        e = t * t * (3 - 2 * t)                     # smoothstep
        e = 0.18 * t + 0.82 * e                     # 掺一点线性，两端不那么黏
        wob = (amp * math.sin(2 * math.pi * fr[0] * t + ph[0])
               + amp * 0.45 * math.sin(2 * math.pi * fr[1] * t + ph[1])
               + amp * 0.22 * math.sin(2 * math.pi * fr[2] * t + ph[2]))
        # 末段收摆动（对准时手会稳下来 —— 也避免最后一下晃出格）
        wob *= max(0.0, 1.0 - max(0.0, (t - 0.75) / 0.25))
        pts.append((dx * e, wob, rnd.randint(8, 18)))
    return pts


def human_drag(page, x0: float, y0: float, dx: float, frame=None,
               piece_start: float = None, report=None, rnd=None) -> dict:
    """人味拖拽：**一条连贯的轨迹**到头 + 末段小回拉微调；坐标闭环纠偏。

    ★ 轨迹怎么"像人"（2026-10-02 试错后定下来的）：
      · 一条轨迹走完（不要"先标定一段、停一下、再走一段"—— 实测那种
        速度曲线是"走走停停"，比机械匀速还假）；
      · 速度：慢起 → 快 → 慢收（smoothstep 掺线性），总时长按距离给（0.9~1.6s）；
      · 上下**低频摆动**（几个正弦叠加，不是每步随机跳 —— 随机跳会变锯齿）；
      · 末段：**故意差一点点**（undershoot 4~12px）→ 停一下 → 小步补到位
        （带 1~3px 过冲再回拉）—— 人手最后总是这样"微调一下"；
      · 读数闭环：块到底走到哪了从 DOM 读（不假设 1:1，虽然实测是 1:1）。
    """
    rnd = rnd or random.Random()
    t0 = time.time()
    samples = []
    ratio = 1.0

    page.mouse.move(x0 + rnd.uniform(-1.5, 1.5), y0 + rnd.uniform(-1.5, 1.5), steps=3)
    page.wait_for_timeout(rnd.randint(220, 420))
    page.mouse.down()
    page.wait_for_timeout(rnd.randint(60, 140))

    under = min(max(4.0, abs(dx) * rnd.uniform(0.03, 0.08)), 14.0)
    main = dx - under
    dur = int(min(1600, max(900, abs(dx) * rnd.uniform(4.2, 6.0))))
    moved = 0.0
    for (px, py, d) in _smooth_path(main, dur, rnd):
        page.mouse.move(x0 + px, y0 + py)
        page.wait_for_timeout(d)
    moved = main
    page.wait_for_timeout(rnd.randint(110, 240))          # 停一下（人也这样）

    # ---- 微调到位（最多 4 次小步，每次带一点过冲再回拉） ----
    for k in range(4):
        now = piece_x(frame) if frame is not None else None
        if isinstance(now, (int, float)) and piece_start is not None:
            done = now - piece_start
            err = dx - done
            if abs(done) > 8 and abs(dx) > 8:
                ratio = max(0.2, min(5.0, done / max(1.0, abs(moved))))
            samples.append({"step": k, "piece_moved": round(done, 1),
                            "err": round(err, 1)})
            if abs(err) <= 1.5:
                break
            need = err / ratio
        else:
            need = dx - moved
            if abs(need) <= 1.5:
                break
        over = need + (rnd.uniform(1.0, 3.0) if abs(need) > 4 else 0.0)
        n = max(3, int(abs(over) / 2.0))
        for i in range(1, n + 1):
            page.mouse.move(x0 + moved + over * i / n,
                            y0 + rnd.uniform(-1.2, 1.2))
            page.wait_for_timeout(rnd.randint(10, 22))
        moved += over
        page.wait_for_timeout(rnd.randint(80, 170))
        back = rnd.uniform(0.5, 2.0) * (1 if over > 0 else -1)
        page.mouse.move(x0 + moved - back, y0 + rnd.uniform(-0.8, 0.8))
        page.wait_for_timeout(rnd.randint(40, 90))
        moved -= back

    page.wait_for_timeout(rnd.randint(120, 260))          # 对准了再看一眼才松手
    final = None
    if frame is not None and piece_start is not None:
        fx = piece_x(frame)
        if isinstance(fx, (int, float)):
            final = round(fx - piece_start, 1)
    page.mouse.up()
    return {"dx": round(dx, 1), "ratio": round(ratio, 3), "samples": samples,
            "piece_moved": final, "err_left": (None if final is None
                                               else round(dx - final, 1)),
            "sec": round(time.time() - t0, 2)}


def piece_visible_left(page, frame, clean_bg: bytes, pc: dict, bg: dict):
    """块在**画面上**的真实左边界（像素差分）。

    ★ 为什么不信 DOM（2026-10-02 实测）：DOM 里读到块元素 left = 143（正好等于缺口），
      但同一尺度像素差分量出来块**实际画在 147** —— 超了 4px。
      服务端判的是它自己看到的像素，于是"元素对上了、验证还是不过"。
      做法：拿一张「块藏起来」的干净帧，与当前帧在**同一个元素盒子**里做差，
      差值大的那一段就是块自己。
    """
    try:
        now = frame.locator(SEC_IMG).screenshot()
    except Exception:
        return None
    try:
        a = Image.open(io.BytesIO(clean_bg)).convert("L")
        b = Image.open(io.BytesIO(now)).convert("L")
        if a.size != b.size:
            return None
        pa, pb = a.load(), b.load()
        w, h = a.size
        y0 = max(0, int(pc["y"] - bg["y"]))
        y1 = min(h, int(pc["y"] - bg["y"] + pc["h"]))
        if y1 - y0 < 6:
            return None
        cols = []
        for x in range(w):
            s = 0
            for y in range(y0, y1):
                s += abs(pb[x, y] - pa[x, y])
            cols.append(s / (y1 - y0))
        mx = max(cols)
        if mx < 8:
            return None                      # 差分太弱（没块/图变了）
        thr = max(6.0, mx * 0.35)
        for x in range(w):
            if cols[x] > thr:
                return float(x)
    except Exception:
        return None
    return None


def align_to_pixels(page, frame, mouse_x: float, mouse_y: float,
                    clean_bg: bytes, pc: dict, bg: dict, notch_left: float,
                    report=None, rnd=None, rounds: int = 4) -> dict:
    """按**像素**把块对到缺口上（残差 = 块可见左边 - 缺口左边）。"""
    rnd = rnd or random.Random()
    res = None
    for k in range(rounds):
        vis = piece_visible_left(page, frame, clean_bg, pc, bg)
        if vis is None:
            break
        res = vis - notch_left
        if report:
            try:
                report(step="像素对准", note="第 %d 轮：块可见左边 %.0f，缺口 %.0f，"
                                            "残差 %+.1f px" % (k + 1, vis, notch_left, res))
            except Exception:
                pass
        if abs(res) <= 1.5:
            break
        # 小步平移（平滑、带一点抖动；一次不挪太多，像人手微调）
        n = max(4, int(abs(res) / 1.2))
        for i in range(1, n + 1):
            page.mouse.move(mouse_x - res * i / n, mouse_y + rnd.uniform(-0.8, 0.8))
            page.wait_for_timeout(rnd.randint(10, 20))
        mouse_x -= res
        page.wait_for_timeout(rnd.randint(90, 170))
    return {"residual": res, "mouse_x": mouse_x, "rounds": k + 1 if res is not None else 0}


def wait_manual_solve(page, report=None, timeout: float = 300.0) -> dict:
    """自动过不了时，把窗口留给**你手动拖**（任务在这里等，不把会话拖坏）。

    ★ 为什么留这个兜底（2026-10-02）：字节这套验证有行为分析，自动拖得再准
      也可能被判"不像人"。生产里宁可"停下来等人工过一下"，也不要反复瞎拖
      把验证会话拖成 `Couldn't load image [5201]`（拖坏之后连手工都过不了）。
    """
    if report:
        try:
            report(step="等你手动过验证",
                   note="窗口已经开着，你拖一下拼图（最多等 %.0f 秒）" % timeout)
        except Exception:
            pass
    t0 = time.time()
    while time.time() - t0 < timeout:
        page.wait_for_timeout(1000)
        if not captcha_visible(page):
            if report:
                try:
                    report(step="验证过了", note="人工拖的（%.0fs）" % (time.time() - t0))
                except Exception:
                    pass
            return {"ok": True, "how": "manual", "sec": round(time.time() - t0, 1)}
    return {"ok": False, "why": "等 %.0f 秒人工也没拖" % timeout}


def solve_captcha(page, context=None, report=None, tries: int = 3,
                  wait_sec: float = 12.0, manual_sec: float = 0.0) -> dict:
    """过验证码：识别 → 抖动拖拽 → 看它是不是真消失。

    返回 {ok, attempt, notch, dx, drag, tries}
    """
    rnd = random.Random()
    last = None
    for attempt in range(1, max(1, tries) + 1):
        frame = _frame_of(page)
        if frame is None:
            return {"ok": True, "attempt": attempt, "note": "没有验证码（不用过）"}
        g = _geom(frame)
        if not g or not g.get("bg") or not g.get("piece"):
            return {"ok": False, "attempt": attempt, "why": "验证码元素读不到", "geo": g}
        bg, pc = g["bg"], g["piece"]
        bg_bytes = capture_bg(page, frame)
        if not bg_bytes:
            try:
                bg_bytes = frame.locator(SEC_IMG).screenshot()
            except Exception as exc:
                return {"ok": False, "attempt": attempt,
                        "why": "拿不到背景图：%s" % str(exc)[:100]}
        pc_bytes = _fetch(context, pc.get("src")) if context else None
        if not pc_bytes:
            try:
                pc_bytes = frame.locator(PIECE_IMG).screenshot()
            except Exception:
                pc_bytes = None
        if not pc_bytes:
            return {"ok": False, "attempt": attempt, "why": "拿不到拼图块图"}

        # ★ 主判据：竖直线配对（缺口两条直边）；模板匹配只当参考，不作准
        band = (max(0.0, (pc["y"] - bg["y"]) / max(1.0, bg["h"]) - 0.04),
                min(1.0, (pc["y"] - bg["y"] + pc["h"]) / max(1.0, bg["h"]) + 0.04))
        notch = find_notch_by_edges(bg_bytes, pc["w"], band_ratio=band)
        ref = find_notch_matched(bg_bytes, pc_bytes,
                                 piece_w=pc["w"], piece_h=pc["h"])
        if not notch.get("ok"):
            if ref.get("ok"):
                notch = dict(ref)
                notch["note"] = "竖直线没找到，退回模板匹配（不太可靠）"
            else:
                return {"ok": False, "attempt": attempt, "why": notch.get("why"),
                        "notch": notch, "ref": ref}
        notch_x = bg["x"] + notch["left"]        # frame 坐标

        # ★ 量一下"块画出来相对盒子偏多少"（同一个元素截图里差分）
        vis_off = 0.0
        vis0 = piece_visible_left(page, frame, bg_bytes, bg, pc)
        if vis0 is not None:
            vis_off = vis0 - max(0.0, pc["x"] - bg["x"])
        target_x = notch_x - vis_off             # 元素 left 的目标（frame 坐标）
        dx = target_x - pc["x"]
        if report:
            try:
                report(step="识别验证码",
                       note="缺口左边 %s(截图)｜块画面偏移 %+.0fpx｜方法 %s｜"
                            "**要拖 %.1f px**"
                            % (notch.get("left"), vis_off, notch.get("method"), dx))
            except Exception:
                pass
        last = {"notch": notch, "target": target_x, "dx": dx,
                "vis_offset": vis_off}
        if not g.get("handle"):
            return {"ok": False, "attempt": attempt, "why": "找不到拖动条"}
        hx = g["handle"]["x"] + g["handle"]["w"] / 2
        hy = g["handle"]["y"] + g["handle"]["h"] / 2
        # ★★ 坐标坑（2026-10-02 实测踩到）：iframe 里读到的 rect 是**相对 iframe** 的，
        #    而 page.mouse 用的是**页面**坐标 —— 不加这个偏移，拖拽就全落在弹窗外面，
        #    表现是"每次都拖了、每次都不过"（而且离得远得都不会报错）。
        ox = oy = 0.0
        try:
            el = frame.frame_element()
            bb = el.bounding_box() if el else None
            if bb:
                ox, oy = bb["x"], bb["y"]
        except Exception as exc:
            if report:
                try:
                    report(step="iframe 偏移读不到", note=str(exc)[:100])
                except Exception:
                    pass
        if report:
            try:
                report(step="拖动条位置",
                       note="iframe 偏移 (%.0f,%.0f)｜条中心 frame 内 (%.0f,%.0f) → 页面 (%.0f,%.0f)"
                            % (ox, oy, hx, hy, ox + hx, oy + hy))
            except Exception:
                pass
        drag = human_drag(page, ox + hx, oy + hy, dx, frame=frame, piece_start=pc["x"],
                          report=report, rnd=rnd)

        # ★★ 松手**之前**再拿像素复核一次：偏了就小幅修（最多 3 次）
        #    服务端判的是画面；DOM 说对上了不算数。
        fixed = 0
        for _ in range(3):
            vis = piece_visible_left(page, frame, bg_bytes, bg, pc)
            if vis is None:
                break
            err = notch["left"] - vis
            if abs(err) <= 1.5:
                break
            step = max(-14.0, min(14.0, float(err)))
            cur = piece_x(frame)
            if not isinstance(cur, (int, float)):
                break
            n = max(3, int(abs(step) / 2.0))
            for i in range(1, n + 1):
                page.mouse.move(ox + hx + (cur - pc["x"]) + step * i / n,
                                oy + hy + rnd.uniform(-1.0, 1.0))
                page.wait_for_timeout(rnd.randint(12, 26))
            fixed += 1
            page.wait_for_timeout(rnd.randint(80, 160))
        if report and fixed:
            try:
                report(step="像素微调", note="按画面尺寸修了 %d 次" % fixed)
            except Exception:
                pass

        # ★★ 松手后**不能马上判失败**（2026-10-02 实测踩到）：
        #    松手那一刻验证码会显示 "Loading..."（服务端在校验），
        #    我等 2.5s 就断言"没过"→ 又去拖第二遍/第三遍，把会话拖成了
        #    "Couldn't load image [5201]"。看起来像"拖不对"，其实是判早了。
        #    正确判据：① 验证码消失 = 过了；② 背景图换了一张新图（src 变了）= 没过。
        src0 = bg.get("src")
        gone, fresh = False, False
        for _ in range(int(max(2.0, wait_sec) * 2)):
            page.wait_for_timeout(500)
            if not captcha_visible(page):
                gone = True
                break
            g2 = _geom(_frame_of(page))
            if g2 and g2.get("bg") and g2["bg"].get("src") != src0:
                fresh = True
                break
        if gone:
            if report:
                try:
                    report(step="验证通过", note="第 %d 次拖拽（%.1f px，比例 %s）"
                           % (attempt, dx, drag.get("ratio")))
                except Exception:
                    pass
            return {"ok": True, "attempt": attempt, "notch": notch, "dx": dx,
                    "drag": drag}
        if report:
            try:
                report(step="这次没过" if fresh else "验证没结论",
                       note="第 %d 次：缺口 %s，拖了 %.1f px，块实际走 %s px（比例 %s，"
                            "剩 %.1f px）；服务端%s"
                            % (attempt, notch.get("left"), dx, drag.get("piece_moved"),
                               drag.get("ratio"), drag.get("err_left") or 0,
                               "刷新了新图" if fresh else "一直没给结果"))
            except Exception:
                pass
        last = {"notch": notch, "dx": dx, "drag": drag, "fresh_after": fresh}
        page.wait_for_timeout(rnd.randint(600, 1200))       # 等它刷新出新图再试
    if manual_sec:
        m = wait_manual_solve(page, report=report, timeout=manual_sec)
        if m.get("ok"):
            return {"ok": True, "how": "manual", **(last or {}), "manual": m}
    out = {"ok": False, "tries": tries, "why": "拖了 %d 次都没过" % tries}
    out.update(last or {})
    return out
