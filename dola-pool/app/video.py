# -*- coding: utf-8 -*-
"""视频任务：**OpenAI 风格的对外接口** + 出片引擎（驱动真浏览器，用池子里的 dola 账号）。

对外形状（照 OpenAI 视频接口那套，下游最好对接）：

    POST /v1/videos                multipart：prompt(文本) / input_reference(图片附件)
                                             / seconds(5|10|30) / size(见 RATIOS)
       -> {"id": "...", "object": "video", "status": "queued", ...}
    GET  /v1/videos/{id}           任务对象（status: queued|in_progress|completed|failed）
    GET  /v1/videos/{id}/content   完成后直接下 mp4
    GET  /v1/videos                列表

★ 状态只走「轮询」（用户选的）：下游 GET /v1/videos/{id} 看 status，completed 之后
  再 GET .../content 拿文件。

★ 出片引擎（2026-10-02 起）：用池子里的 dola 账号开一个真浏览器，在 dola 网页上
  上传参考图 + 填提示词 + 选比例/时长 → 提交 → 等出片 → 下载 mp4。
  **不能偷懒说"成功了"**：任何一步没接上（比如号的登录态失效、页面结构变了），
  任务都必须落到 failed 并把真实的页面结构记下来（`dom_recon` + 截图），
  这样下一步能接着接，而不是假装出片了。
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from pathlib import Path

import busy

BASE = Path(__file__).resolve().parent
OUT_DIR = BASE / "videos"                    # 成片
REF_DIR = BASE / "videos" / "refs"           # 参考图（附件）
JOB_GLOB = "video_*.json"

# ---------------- 比例 / 时长（用户明确要求的取值）----------------
# 比例 → 像素尺寸（写进 OpenAI 那个 size 字段；下游传哪个都认）
RATIOS = {
    "1:1": "1024x1024",
    "3:4": "768x1024",
    "4:3": "1024x768",
    "9:16": "720x1280",
    "16:9": "1280x720",
    "21:9": "1280x548",
}
SIZE_TO_RATIO = {v: k for k, v in RATIOS.items()}
SECONDS = (5, 10, 30)                        # 只收这三个（用户要求）


class JobError(Exception):
    """出片过程中的「可预期失败」：信息会原样写进 job.error.message。"""


def parse_bool(value) -> bool:
    """表单里的布尔：OpenAI 风格客户端习惯发字符串 "true"/"1"。"""
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("1", "true", "yes", "on", "y", "是")


def parse_seconds(value) -> int:
    """秒数：只认 5 / 10 / 30（兼容 "5" / "5s" / 5）。"""
    if value is None or value == "":
        return 5
    s = str(value).strip().lower().rstrip("s").strip()
    try:
        n = int(float(s))
    except Exception:
        raise JobError("seconds 只能是 %s 之一，收到的是 %r"
                       % ("/".join(str(x) for x in SECONDS), value))
    if n not in SECONDS:
        raise JobError("seconds 只能是 %s 之一，收到的是 %s"
                       % ("/".join(str(x) for x in SECONDS), n))
    return n


def parse_size(size="", ratio="") -> tuple:
    """尺寸：收「1:1 这种比例」也收「1024x1024 这种像素」。返回 (ratio, size)。"""
    for v in (ratio, size):
        v = (v or "").strip()
        if not v:
            continue
        if v in RATIOS:
            return v, RATIOS[v]
        vv = v.replace("*", "x").replace("X", "x").replace("：", ":")
        if vv in SIZE_TO_RATIO:
            return SIZE_TO_RATIO[vv], vv
    raise JobError("比例/尺寸不认识：要 %s（或对应像素，如 %s）"
                   % ("、".join(RATIOS), RATIOS["16:9"]))


# ---------------- 作业存储（落盘，重启不丢）----------------
JOBS: dict = {}
JOBS_LOCK = threading.Lock()
_loaded = False


def _job_file(job_id: str) -> Path:
    return OUT_DIR / ("%s.json" % job_id)


def load_jobs() -> None:
    """启动时把磁盘上的任务读回内存（下游拿到的 id 重启后仍然查得到）。"""
    global _loaded
    with JOBS_LOCK:
        if _loaded:
            return
        _loaded = True
        # ★ 重启后不可能还有任务在跑 → 占号表清空（否则会“号被幽灵任务占着”）。
        with BUSY_LOCK:
            BUSY.clear()
        try:
            OUT_DIR.mkdir(parents=True, exist_ok=True)
            for p in OUT_DIR.glob(JOB_GLOB):
                try:
                    job = json.loads(p.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if isinstance(job, dict) and job.get("id"):
                    # 重启时还在 queued/in_progress 的：**不可能还在跑**（进程都没了），
                    # 如实标成 failed，别让下游一直等一个永远不动的任务。
                    if job.get("status") in ("queued", "in_progress"):
                        job["status"] = "failed"
                        job["error"] = {"message": "服务重启过，这个任务被中断了，请重新提交"}
                    JOBS[job["id"]] = job
        except Exception:
            pass


def _persist(job: dict) -> None:
    try:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        _job_file(job["id"]).write_text(
            json.dumps(job, ensure_ascii=False, indent=1), encoding="utf-8")
    except Exception:
        pass


def public_view(job: dict) -> dict:
    """给下游看的对象（OpenAI 风格 + 几个我们自己有用的扩展字段）。"""
    return {
        "id": job.get("id"),
        "object": "video",
        "created_at": job.get("created_at"),
        "completed_at": job.get("completed_at"),
        "status": job.get("status"),
        "model": job.get("model"),
        "prompt": job.get("prompt"),
        "seconds": job.get("seconds"),
        "size": job.get("size"),
        "ratio": job.get("ratio"),
        "progress": job.get("progress", 0),
        "error": job.get("error"),
        # ★ 这个任务用的是哪个号（下游排查「串了没有」就看它）+ 当前占号的情况
        "account_key": job.get("account_key"),
        "account_bound": bool(job.get("account_key")
                              and busy_map().get(job.get("account_key")) == job.get("id")),
        "content_url": ("/v1/videos/%s/content" % job.get("id")
                        if job.get("status") == "completed" else None),
        "events": job.get("events") or [],
        "dom_recon": job.get("dom_recon"),
        "screenshot": job.get("screenshot"),
        # 实际在界面上选中的东西（排查「我说 30s 结果出来 10s」类问题靠它比对）
        "picked": {"model": job.get("model_picked"),
                   "ratio": job.get("ratio_picked"),
                   "duration": job.get("duration_picked")},
        "video_url": job.get("video_url") or None,
        "kit_state": job.get("kit_state"),
        # 时长核对（请求 / 插件自报 / 文件实测）：下游可以直接读这个判交付
        "duration_check": job.get("duration_check"),
        # 因为时长不对重提了几次 + 每次错时长的记录（没交付的那几张）
        "attempts_used": job.get("attempts_used") or job.get("attempt"),
        "bad_attempts": job.get("bad_attempts") or [],
        "captcha": job.get("captcha"),
        "dry_run": bool(job.get("dry_run")),
    }


def new_job(prompt: str, ratio: str, size: str, seconds: int,
            ref_path: str = "", account_key: str = "",
            model: str = "dola-web", dry_run: bool = False) -> dict:
    load_jobs()
    job = {
        "id": "video_%s" % uuid.uuid4().hex[:16],
        "object": "video",
        "created_at": time.time(),
        "completed_at": None,
        "status": "queued",
        "model": model,
        "prompt": prompt,
        "seconds": str(seconds),
        "size": size,
        "ratio": ratio,
        "progress": 0,
        "error": None,
        "account_key": account_key,
        "ref_image": ref_path,
        "output": "",
        "events": [],
        # ★ dry_run：只把界面操作全走一遍、**停在点提交之前**（不花额度）。
        #   用途：选择器/流程变了的时候能自查，不用真出片（真出片要花号上的额度）。
        "dry_run": bool(dry_run),
    }
    with JOBS_LOCK:
        JOBS[job["id"]] = job
    _persist(job)
    return job


def emit(job: dict, step: str, note: str = "") -> None:
    """给任务记一条进度（下游轮询时能看见每一步）。"""
    with JOBS_LOCK:
        ev = job.setdefault("events", [])
        ev.append({"ts": time.time(), "step": step, "note": note})
        del ev[:-60]
        job["step"] = step
    _persist(job)


def set_status(job: dict, status: str, **kw) -> None:
    with JOBS_LOCK:
        job["status"] = status
        job.update(kw)
        if status in ("completed", "failed"):
            job["completed_at"] = time.time()
            job["progress"] = 100 if status == "completed" else job.get("progress", 0)
    _persist(job)


def get_job(job_id: str) -> dict | None:
    load_jobs()
    with JOBS_LOCK:
        return JOBS.get(job_id)


def list_jobs(limit: int = 50) -> list:
    load_jobs()
    with JOBS_LOCK:
        rows = sorted(JOBS.values(), key=lambda j: j.get("created_at") or 0,
                      reverse=True)
    return rows[:max(1, min(200, int(limit or 50)))]


def mp4_duration_sec(path) -> float | None:
    """从 mp4 文件本身量时长（解析 moov → mvhd 的 timescale/duration）。

    ★ 为什么要动字节（2026-10-02 用户提的「验证时长是不是请求发过来的时长」）：
      时长不是界面上那个下拉框说了算 —— 我们是靠插件**改请求体**强开的
      （界面只有 5s/10s，30s 是插件塞进去的）。所以必须回头验：
        请求 30s → 插件自报多少 → **文件里真的多长**。
      插件自报也可能错/过期，只有文件字节是硬的（别的都不算证据）。
    拿不到就返回 None（不猜）。
    """
    try:
        with open(path, "rb") as fh:
            data = fh.read(4 * 1024 * 1024)      # moov 一般在前几 MB
    except Exception:
        return None

    def boxes(start: int, end: int):
        i = start
        while i + 8 <= end:
            size = int.from_bytes(data[i:i + 4], "big")
            typ = data[i + 4:i + 8]
            hdr = 8
            if size == 1 and i + 16 <= end:
                size = int.from_bytes(data[i + 8:i + 16], "big")
                hdr = 16
            elif size == 0:
                size = end - i
            if size < hdr or i + size > len(data):
                return
            yield typ, i + hdr, i + size
            i += size

    for typ, cs, ce in boxes(0, len(data)):
        if typ != b"moov":
            continue
        for typ2, s, e in boxes(cs, ce):
            if typ2 != b"mvhd" or s + 20 > e:
                continue
            ver = data[s]
            if ver == 1 and s + 32 <= e:
                timescale = int.from_bytes(data[s + 20:s + 24], "big")
                dur = int.from_bytes(data[s + 24:s + 32], "big")
            else:
                timescale = int.from_bytes(data[s + 12:s + 16], "big")
                dur = int.from_bytes(data[s + 16:s + 20], "big")
            if timescale and 0 < dur:
                return round(dur / float(timescale), 3)
            return None
    return None


def duration_check(want_sec, plug_sec, file_sec, tol: float = 1.0) -> dict:
    """核对时长：请求的 / 插件自报的 / 文件里量出来的，三个对不对得上。

    tol：容差（秒）。文件时长会有零点几秒的容器误差，默认 1s 足够。
    """
    out = {"want": want_sec,
           "plugin": (round(float(plug_sec), 3) if plug_sec else None),
           "file": file_sec, "tol": tol, "ok": None}
    if file_sec is None:
        out["note"] = "文件里没量出来（mvhd 没找到）—— 不猜，标成未知"
        return out
    try:
        out["ok"] = abs(float(file_sec) - float(want_sec)) <= float(tol)
    except Exception:
        out["ok"] = None
    if out["ok"] is False:
        out["note"] = ("文件实测 %.2fs，和请求的 %ss 不符"
                       "（差 %.2fs）" % (file_sec, want_sec,
                                       float(file_sec) - float(want_sec)))
    elif out["ok"] is True:
        out["note"] = "文件实测 %.2fs ≈ 请求 %ss ✓" % (file_sec, want_sec)
    return out


def content_path(job: dict) -> Path | None:
    p = (job or {}).get("output") or ""
    if p and Path(p).exists():
        return Path(p)
    return None


# ---------------- 占号：任务 ↔ 账号 的绑定 ----------------
# ★ 为什么要这个（用户提醒的「别串了」）：真会串 ——
#   并发是 2 路，池子里可能只有一个能用的号，两个任务就会**同时挑到同一个号**、
#   在同一个账号上各开一个浏览器：任务 A 的结果可能落到 B 的产物上／dola 那边
#   也会因为同一账号并发提交而夹缠。所以：**一个号同时只归一个任务。**
#   挑号 + 占号必须是**一个原子动作**（同一把锁里做完），否则两个任务还是能同时
#   看到「它是空闲的」。
# ---------------- 测活占用（和出片互斥，2026-10-03 补的）----------------
# ★ 为什么必须有这个：测活和出片用的是**同一个账号的同一个窗口**（同一份 profile）。
#   自动测活到点就去挑"最久没测"的号，如果那个号正在出片：
#     · 测活会把那个窗口 `goto(DOLA_HOME)` → **把出片任务的页面/验证码/等待全打乱**；
#     · 反过来，出片任务如果挑到一个正在测活的号，也会把测活搞成废结论。
#   所以两边互相登记，谁也别碰对方用着的号。
ALIVE_BUSY: set = set()
ALIVE_BUSY_LOCK = threading.Lock()


def alive_begin(account_key: str) -> None:
    if account_key:
        with ALIVE_BUSY_LOCK:
            ALIVE_BUSY.add(account_key)


def alive_end(account_key: str) -> None:
    if account_key:
        with ALIVE_BUSY_LOCK:
            ALIVE_BUSY.discard(account_key)


def alive_busy_keys() -> set:
    with ALIVE_BUSY_LOCK:
        return set(ALIVE_BUSY)


BUSY_LOCK = threading.Lock()
BUSY: dict = {}                      # account_key -> job_id


def busy_map() -> dict:
    """现在哪些号被哪个任务占着（排查用）。"""
    with BUSY_LOCK:
        return dict(BUSY)


def claim_account(job_id: str, rows: list, allow, want_key: str = "") -> tuple:
    """原子地「挑一个空闲的号 + 占住它」。返回 (account_key, why)。

    rows  = accounts.list_accounts() 的结果
    allow = allow(key, item) -> "" 表示可用，否则返回不能用的原因（闸门规则由调用方给）
    want_key = 下游指定了号，就必须用那个（被占或不可用就报错，不换别的号）
    """
    with BUSY_LOCK:
        if want_key:
            holder = BUSY.get(want_key)
            if holder and holder != job_id:
                return "", "这个号正被另一个任务（%s）用着" % holder
            if holder == job_id:
                # ★ 2026-10-04：**同一个任务重复占自己的号** = 幂等操作，直接算成功。
                #   否则下面那句 busy.acquire 会跟自己的锁撞上，变成"自己和自己冲突"。
                return want_key, ""
            item = None
            for a in rows:
                if (a.get("email") or a.get("dir_name")) == want_key:
                    item = a
                    break
            if item is None:
                return "", "账号池里没有这个号：%s" % want_key
            why = allow(want_key, item) or ""
            if why:
                return "", why
            r = busy.acquire(want_key, "video", note="出片任务 %s" % job_id)
            if not r["ok"]:
                return "", r["why"]
            BUSY[want_key] = job_id
            return want_key, ""
        for a in rows:
            key = a.get("email") or a.get("dir_name") or ""
            if not key or key in BUSY:
                continue
            if allow(key, a):
                continue
            # ★ 2026-10-04：登录/测活正在用这个号 → 挑下一个（同一 profile 只能一个浏览器）
            if not busy.acquire(key, "video", note="出片任务 %s" % job_id)["ok"]:
                continue
            BUSY[key] = job_id
            return key, ""
    return "", "池子里没有空闲的号（要么没号、要么都在跑别的任务）"


def release_account(account_key: str, job_id: str = "") -> None:
    """任务收尾时放号（只放自己占的那个）。"""
    if not account_key:
        return
    with BUSY_LOCK:
        holder = BUSY.get(account_key)
        if holder and (not job_id or holder == job_id):
            BUSY.pop(account_key, None)
            busy.release(account_key, "video")


def save_reference(job_id: str, filename: str, data: bytes) -> str:
    """把附件（参考图）存下来 —— 出片时要上传它，留着也方便排查。"""
    ext = os.path.splitext(filename or "")[1].lower()
    if ext not in (".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"):
        raise JobError("参考图只支持 png/jpg/jpeg/webp/gif/bmp，收到的是 %r" % ext)
    if len(data) > 20 * 1024 * 1024:
        raise JobError("参考图太大（%d 字节，上限 20MB）" % len(data))
    REF_DIR.mkdir(parents=True, exist_ok=True)
    path = REF_DIR / ("%s%s" % (job_id, ext))
    path.write_bytes(data)
    return str(path)
