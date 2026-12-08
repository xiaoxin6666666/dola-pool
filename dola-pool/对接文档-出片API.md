# 对接文档 · **视频出片（OpenAI 风格）**

> 面向：**只做"出片"的对接方**（发提示词 → 拿 mp4）。
> 不需要看取 CK 那套，本文自成一体。
> 版本：2026-10-03 ｜ 服务上 `GET /api/env` 的 `build` 能看构建号（对不上说明没重启）

---

## 0. 30 秒看懂

这个服务帮你**驱动真实浏览器在 dola 网页上出片**，把结果给你：

```
        ┌──────────────┐   ①提交(prompt+图+比例+时长)   ┌─────────────┐
你的系统 │  你的后端     │ ─────────────────────────────▶│ 本服务       │
        └──────────────┘                               │ (dola账号池) │
               ▲   ②轮询 GET /v1/videos/{id}            └──────┬──────┘
               │                                               │ 真浏览器
               │   ③取片 GET /v1/videos/{id}/content  ← 无水印 mp4
               │                                               ▼
               └───────────────────────────────────────  dola 网页
```

**只有 3 个接口**是你真正要用的：

| 目的 | 接口 |
|---|---|
| 提交出片 | `POST /v1/videos`（multipart） |
| 查进度 | `GET /v1/videos/{id}` |
| 取成片 | `GET /v1/videos/{id}/content` |

---

## 1. 接入准备

### 1.1 地址

| 场景 | 地址 |
|---|---|
| 同一台机器 | `http://127.0.0.1:8010` |
| 从你自己的电脑 | SSH 隧道：`ssh -L 8010:127.0.0.1:8010 用户@VPS_IP`，然后本地用 `http://127.0.0.1:8010` |
| 对接方是另一台服务器 | 服务端跑 `start-public.cmd`（监听 `0.0.0.0`）+ 放通防火墙 TCP 8010，**强烈建议**再套 nginx/caddy 上 HTTPS |

### 1.2 Token

面板 ⑤ 设置 →「对外 API Token」看/复制。换对接方时点「重新生成」→ **旧 token 立刻失效**。

### 1.3 IP 白名单（建议打开）

面板 ⑤ 设置 →「API 白名单 IP」（逗号/空格分隔，支持 `192.168.1.*` 和网段）。
**只对带 token 的调用生效**，面板登录不受影响。不在名单里 → `403`。

### 1.4 鉴权

```http
Authorization: Bearer <token>
```

没带对凭据时返回 **JSON**（不是跳登录页），方便代码判断：

```json
HTTP/1.1 401 Unauthorized
{"error":"unauthorized","hint":"先登录，或者带上 Authorization: Bearer <token>"}
```

```json
HTTP/1.1 403 Forbidden
{"error":"ip_not_allowed","hint":"这个 IP（1.2.3.4）不在 API 白名单里；在面板 ⑤ 设置里改"}
```

---

## 2. 照着抄：完整接入示例

### 2.1 Python（自带重试/超时，建议直接用）

```python
import time, requests

BASE  = "http://127.0.0.1:8010"
TOKEN = "把面板上的 token 填这里"
H     = {"Authorization": "Bearer " + TOKEN}


def submit(prompt, image_path=None, ratio="16:9", seconds=10, account_key=""):
    """提交一个出片任务，返回任务 id。"""
    files = {}
    if image_path:
        files["input_reference"] = open(image_path, "rb")
    data = {"prompt": prompt, "ratio": ratio, "seconds": str(seconds)}
    if account_key:
        data["account_key"] = account_key
    r = requests.post(BASE + "/v1/videos", headers=H, data=data, files=files,
                      timeout=60)
    if r.status_code == 401:
        raise RuntimeError("token 不对或没带：" + r.text)
    r.raise_for_status()
    return r.json()["id"]


def wait_done(video_id, timeout=2700, interval=8):
    """轮询到出片完成。★ 超时给足：2.5 模型/30s 官方说法是「预计等待 25 分钟」。"""
    t0 = time.time()
    while time.time() - t0 < timeout:
        j = requests.get(f"{BASE}/v1/videos/{video_id}", headers=H,
                         timeout=30).json()
        st = j["status"]
        print(f"  {time.time()-t0:5.0f}s  {st:11s} {j.get('progress')}%  "
              f"{(j.get('events') or [{}])[-1].get('step','')}")
        if st == "completed":
            return j
        if st == "failed":
            raise RuntimeError("出片失败：" + str((j.get("error") or {}).get("message")))
        time.sleep(interval)
    raise TimeoutError("等超时（任务可能还在跑，可以继续轮询）")


def fetch(video_id, out_path):
    r = requests.get(f"{BASE}/v1/videos/{video_id}/content", headers=H,
                     timeout=600, stream=True)
    if r.status_code == 409:
        raise RuntimeError("还没完成：" + r.text)
    r.raise_for_status()
    with open(out_path, "wb") as fh:
        for chunk in r.iter_content(1 << 20):
            fh.write(chunk)
    return out_path


if __name__ == "__main__":
    vid = submit("一只戴墨镜的柴犬在沙滩上玩滑板，日落，电影感",
                 image_path="./cat.png", ratio="16:9", seconds=30)
    print("任务：", vid)
    j = wait_done(vid)
    print("时长核对：", j.get("duration_check"))
    print("成片：", fetch(vid, "out.mp4"))
```

### 2.2 curl

```bash
BASE=http://127.0.0.1:8010
TOKEN=<面板上复制的>

# ① 提交
ID=$(curl -s -H "Authorization: Bearer $TOKEN" \
  -F 'prompt=一只戴墨镜的柴犬在沙滩上玩滑板，日落' \
  -F 'input_reference=@./cat.png' \
  -F 'seconds=30' -F 'ratio=16:9' \
  "$BASE/v1/videos" | python -c "import sys,json;print(json.load(sys.stdin)['id'])")

# ② 轮询
while :; do
  curl -s -H "Authorization: Bearer $TOKEN" "$BASE/v1/videos/$ID" \
    | python -c "import sys,json;j=json.load(sys.stdin);print(j['status'],j.get('progress'))"
  curl -s -H "Authorization: Bearer $TOKEN" "$BASE/v1/videos/$ID" \
    | grep -q '"status":"completed"' && break
  sleep 8
done

# ③ 取片
curl -s -H "Authorization: Bearer $TOKEN" -o out.mp4 "$BASE/v1/videos/$ID/content"
```

### 2.3 时序建议（**照这个设超时，否则你会一直误判超时**）

| 环节 | 现实耗时 | 你的超时该设 |
|---|---|---|
| 提交 | 秒级返回 `queued` | 60s |
| 排队等号 | 池子里号都被占着时要**排队**（最多 120s 才放弃） | — |
| 真出片 | 5s/10s：几分钟；**2.5 模型 / 30s：官方说「预计等待 25 分钟」** | **≥ 45 分钟** |
| 轮询间隔 | — | 5~10 秒（别 1 秒一次） |
| 取片 | 2 MB 左右，很快 | 10 分钟 |

---

## 3. 提交任务

```http
POST /v1/videos
Content-Type: multipart/form-data
```

| 字段 | 必填 | 说明 |
|---|---|---|
| `prompt` | ✅ | 文本提示词 |
| `input_reference` | 可选 | 参考图（png/jpg/jpeg/webp/gif/bmp，≤20MB）。带图 = 图生视频 |
| `seconds` | 可选 | **只收 `5` / `10` / `30`**（默认 5）。传别的 → `400` |
| `ratio` 或 `size` | 可选 | 见下表；两个都传以 `ratio` 为准（默认 `16:9`） |
| `model` | 可选 | 随便写，只做记录（默认 `dola-web`），**不改变服务行为** |
| `account_key` | 可选 | 指定用哪个号出片；不传就自动挑一个空闲的 |
| `dry_run` | 可选 | `1` = **只把界面操作走一遍、停在点提交之前**，不花额度（联调/排错用） |

比例 → 像素：

| ratio | size | | ratio | size |
|---|---|---|---|---|
| `1:1` | `1024x1024` | | `9:16` | `720x1280` |
| `3:4` | `768x1024` | | `16:9` | `1280x720` |
| `4:3` | `1024x768` | | `21:9` | `1280x548` |

成功 → `201`：

```json
{"id":"video_02510ca63ccc49f1","object":"video","status":"queued",
 "model":"dola-web","prompt":"...","seconds":"30","size":"1280x720","ratio":"16:9",
 "progress":0,"error":null,"account_key":null,"account_bound":false,"content_url":null}
```

> **模型**：实际固定走 dola 网页上的 `Dreamina Seedance 2.5`（在请求体里强开）。

---

## 4. 轮询状态

```
GET /v1/videos/{id}
```

状态机：

```mermaid
stateDiagram-v2
    [*] --> queued: 提交
    queued --> in_progress: 占到号了
    in_progress --> in_progress: 进视频页/选项/上传/提交/过验证/等出片
    in_progress --> completed: 出片 + 下载 + 时长核对通过
    in_progress --> failed: 任一步失败（error.message 说明原因）
    queued --> failed: 等空闲号超时 / 没有可用的号
    completed --> [*]
    failed --> [*]
    note right of in_progress
      dry_run=1 时终点是 dry_run 状态（不花额度）
    end note
```

字段表（比 OpenAI 多几个"排错/对账"用的）：

| 字段 | 说明 |
|---|---|
| `status` | `queued` / `in_progress` / `completed` / `failed` / `dry_run` |
| `progress` | 0~100 粗粒度进度 |
| `account_key` | **这个任务用的哪个号**（防串号，一眼看出来） |
| `account_bound` | 现在还占着那个号没（`false` = 已释放） |
| `events` | 每一步（占号 / 登录态 / 插件 / 比例 / 时长 / 模型 / 上传 / 提示词 / 提交 / 验证 / 等出片 / 下载 / 时长核对），带时间戳 |
| `picked` | **界面上实际选中的值**：`{"model":"Dreamina Seedance 2.5","ratio":"16:9","duration":"10s"}` |
| `duration_check` | **时长核对**：`{"want":30,"plugin":30.08,"file":30.080,"tol":1.0,"ok":true,"note":"..."}` —— `file` 从 **mp4 字节里量出来**（解析 `moov/mvhd`） |
| `attempts_used` | 实际提交了几次（时长不对会自动重提，见 §7） |
| `bad_attempts` | 因时长不符被作废的那几条：`[{"try":1,"want":30,"file":10.0,"path":"..."}]`（**不会**交付给你） |
| `captcha` | 人机验证结果：`{"ok":true,"how":"auto"/"manual","attempt":2,"dx":224.0}` |
| `kit_state` | 插件计数（`hits.duration` = 请求体里真改到了几次时长） |
| `video_url` | 出片后的**无水印**直链（临时地址，别长期存） |
| `error.message` | 失败原因（中文，可直接展示给客服） |
| `dom_recon` / `screenshot` | 失败现场（排错用，正常时为空） |

一次真实响应（截取）：

```json
{
  "id": "video_e7ad2296f53b4a5d", "status": "completed", "progress": 100,
  "seconds": "30", "size": "1280x720", "ratio": "16:9",
  "account_key": "isabelalicevhuqkz9832@8edu.org", "account_bound": false,
  "picked": {"model": "Dreamina Seedance 2.5", "ratio": "16:9", "duration": "10s"},
  "duration_check": {"want": 30, "plugin": 30.08, "file": 30.08,
                     "tol": 1.0, "ok": true, "note": "文件实测 30.08s ≈ 请求 30s ✓"},
  "attempts_used": 1, "bad_attempts": [],
  "captcha": {"ok": true, "how": "auto", "attempt": 2, "dx": 224.0},
  "content_url": "/v1/videos/video_e7ad2296f53b4a5d/content"
}
```

---

## 5. 取成片

```http
GET /v1/videos/{id}/content
```

- 完成 → `200`，`Content-Type: video/mp4`，`Cache-Control: no-store`
- 没完成 → `409`，`detail` 里带上当前状态和失败原因（不用再查一次状态）
- 标了 completed 但文件不在了 → `404`

> 拿到的是**无水印原片**（服务端从响应里取的是不带右下角水印的那条直链）。
> 文件名 `{video_id}.mp4`。

---

## 6. 任务列表

```
GET /v1/videos?limit=50
```
→ `{"object":"list","data":[...],"count":N}`（最近的在前）

---

## 7. 时长语义（**请务必读这一节**）

dola 网页上时长只给 **5s / 10s**，`30s` 是插件在**请求体**里强开的。所以每条片子都会**回头核对**：

1. 请求的秒数
2. 插件自报的秒数
3. **从 mp4 字节里量出来的秒数**（解析容器头 —— 这个才是准的）

三者不一致 → 这条**作废、不交付**（留在服务端 `app/videos/<id>_tryN.mp4` 存档），
然后**重新给 dola 提交一次**；连续 **3 次**都对不上才 `failed`。

> ⚠️ **每次重提都会再花一次视频额度**（2.5 模型一条 = 2 个视频额度）。
> 你只要读 `duration_check.ok` 就能判断这条片子能不能用：
> - `true` → 放心交付
> - `false` / `null`（`null` = 量不出来）→ 别当合格品

---

## 8. 人机验证（你不用管，但要给足超时）

提交时 dola 可能弹**拼图验证**。服务会自动识别缺口 + 拟人拖拽去过（实测能过）；
万一自动过不了，会**停下来等人在面板上手动拖**（默认最多等 240 秒）。
这时任务仍是 `in_progress`，`events` 里会写「等你手动过验证」——所以**你的超时别比这个短**。

---

## 9. 额度与并发

- 号从**账号池**里挑：要有 dola CK、没被判「测活失效」、没被交割走、且当前空闲。
- **一个号同时只归一个任务**（防止两个任务用同一个号把结果搞串）。池子里没有空闲号时，
  新任务会**排队**（保持 `queued`，最多等 120s 才失败）。
- 同时跑几个任务 = 面板 ⑤「视频任务并发数」（1~10）。
- 额度是**账号自己的**（dola 按号计），服务不代记账；跑之前确认号上还有额度。

---

## 10. 号从哪来 / 怎么判断某个号能不能用

```http
GET /api/accounts/video-gate            ← 全部（每号能不能出片 + 原因）
GET /api/accounts/video-gate?account_key=a@x.com   ← 单个
```

单个号不能出片时，`why` 会明说原因（没有 CK / 测活失效 / 已被交割 / 正在出片）。
**号池本身是运维的事**（谁登录、谁被取走）——那部分见《对接文档-取号API.md》。

---

## 11. 错误码

| 状态 | 形状 | 含义 / 怎么办 |
|---|---|---|
| `400` | `{"detail":"..."}` | 参数不对（比如 `seconds=7`、`prompt` 为空）—— 看 detail |
| `401` | `{"error":"unauthorized","hint":...}` | 没带/带错 token |
| `403` | `{"error":"ip_not_allowed",...}` | 你的 IP 不在白名单里 |
| `404` | `{"detail":"..."}` | 任务不存在（或已完成但文件没了） |
| `409` | `{"detail":"..."}` | 片子还没完成就去取 content |
| `503` | `{"detail":"服务缺少 python-multipart..."}` | 服务端没装 multipart 依赖（出片接口临时不可用） |
| `500` | `{"detail":"..."}` | 服务端异常 —— 把 `video_id` 或时间点发给我们查日志 |

---

## 12. 常见问题 / 坑

**Q：任务一直 `queued` 不动？**
池子里没有空闲号（都被别的任务占着），或者在等测活结束。看 `GET /api/progress` 的
`video.can_video` / `blocked` + `reasons`；超过 120s 会自己失败并说明原因。

**Q：明明"有 CK"，为什么出不了片？**
"有 CK" ≠ "这个号能出片"。要看：① `alive == false`（测活发现掉线了）→ 不派；
② `handed_over == true`（CK 已被取号方拿走）→ 不派；③ 号正在出片/正在测活 → 排队等。
**问 `video_block_reason` 最直接。**

**Q：`duration_check.file = 30.08`，为什么不是正好 30？**
容器时长有零点几秒误差，容差 1 秒。`ok: true` 就是合格。

**Q：`video_url` 能长期用吗？**
不能，那是 dola 的临时直链（带签名）。要长期保存就把 `/content` 下成文件。

**Q：能同时跑很多吗？**
并发数是面板 ⑤ 设置（1~10），号池够就行。**同一个号永远不会被两个任务同时用。**

**Q：`dry_run=1` 有什么价值？**
联调/排错用：不花额度地验证"界面能不能走通 + 参数有没有被正确选中"，返回 `composer` + 截图。

**Q：`captcha.how = "manual"` 是什么意思？**
自动过拼图失败后，有人在面板上手动拖过去了。任务仍然成功，只是慢了一点。

**Q：想自己指定账号出片？**
传 `account_key`。这个号被别的任务占着时会明确报「谁占着」，**不会**偷偷换成别的号。

---

## 13. 接口索引（出片相关就这些）

| 方法 | 路径 | 用途 |
|---|---|---|
| POST | `/v1/videos` | **提交出片** |
| GET | `/v1/videos/{id}` | **查进度** |
| GET | `/v1/videos/{id}/content` | **取成片** |
| GET | `/v1/videos` | 任务列表 |
| GET | `/api/accounts/video-gate` | 哪个号能出片 / 为什么不能 |
| GET | `/api/progress` | 聚合进度（号池可用数、并发、任务计数） |
| GET | `/api/env` | 构建号（对不上 = 没重启） |

**辅助/运维用（不是给你对接的）**：`/api/accounts*`、`/api/login`、`/api/captured*`、`/api/settings`、
`/api/jobs*`、`/api/diagnose`。全量索引见 `API.md`。

---

## 14. 变更记录

| 日期 | 变更 |
|---|---|
| 2026-10-03 | ① 拆出本文（出片）；② 时长不符**自动重提**（最多 3 次）、`duration_check` 以**文件字节**为准；③ `dry_run` 供联调；④ 无障碍的界面步骤失败会**自愈**（刷新页面 → 换窗口重开），不会一次 UI 抖动就把任务判死；⑤ 出片/测活互相避让 |
