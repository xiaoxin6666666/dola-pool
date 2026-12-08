# 对接文档 · **取 dola CK（取号）**

> 面向：**只做"取号"的对接方**（把 dola 登录态拿到自己那边去用）。
> 不需要看视频出片那套，本文自成一体。
> 版本：2026-10-03 ｜ 服务上 `GET /api/env` 的 `build` 能看构建号（对不上说明没重启）

---

## 0. 30 秒看懂

```
你的系统                          本服务（dola 账号池）              dola
   │                                    │
   │ ① GET /api/accounts                │   列出所有号 + 每个号的状态
   │ ──────────────────────────────────▶│
   │ ② 挑一个能用的（has_dola_ck && !handed_over && alive != false）
   │                                    │
   │ ③ GET /api/accounts/{邮箱}/dola-ck │   读字节 → **删掉本机那份** → 标记交割
   │ ──────────────────────────────────▶│
   │ ◀──── {saved_at, cookies:[...]}    │
   │                                    │  ★ 之后本机不再用这个号
   │ ④ 存进你自己的库，拿去用            │    （不测活、不出片）
```

**只有 3 个接口**是你真正要用的：

| 目的 | 接口 |
|---|---|
| 看有哪些号、能不能取 | `GET /api/accounts` |
| 取一个号的 CK（**默认取走即交割**） | `GET /api/accounts/{邮箱}/dola-ck` |
| 一次取多个（返回 zip） | `POST /api/accounts/dola-ck/export` |

---

## 1. 接入准备

### 1.1 地址

| 场景 | 地址 |
|---|---|
| 同一台机器 | `http://127.0.0.1:8010` |
| 从你自己的电脑 | SSH 隧道：`ssh -L 8010:127.0.0.1:8010 用户@VPS_IP`，然后本地用 `http://127.0.0.1:8010` |
| 对接方是另一台服务器 | 服务端跑 `start-public.cmd`（监听 `0.0.0.0`）+ 放通防火墙 TCP 8010，**强烈建议**再套 nginx/caddy 上 HTTPS |

> CK 是**凭据**（等同登录态）。裸 HTTP 传的时候 `Authorization` 头是明文的，别裸奔。

### 1.2 Token

面板 ⑤ 设置 →「对外 API Token」看/复制。换对接方时点「重新生成」→ **旧 token 立刻失效**（你的程序会开始收 401）。

### 1.3 IP 白名单（建议打开）

面板 ⑤ 设置 →「API 白名单 IP」，填 `1.2.3.4,5.6.7.0/24` 这种（逗号/空格分隔，支持 `192.168.1.*`）。
**只对带 token 的调用生效**（面板登录不受影响）。不在名单里 → `403`。

### 1.4 鉴权

```http
Authorization: Bearer <token>
```

没带对凭据时返回的是 **JSON**（不是跳登录页），你的代码可以直接判断：

```json
HTTP/1.1 401 Unauthorized
{"error":"unauthorized","hint":"先登录，或者带上 Authorization: Bearer <token>"}
```

```json
HTTP/1.1 403 Forbidden
{"error":"ip_not_allowed","hint":"这个 IP（1.2.3.4）不在 API 白名单里；在面板 ⑤ 设置里改"}
```

---

## 2. 最小可跑示例（复制就能跑）

```python
import requests

BASE = "http://127.0.0.1:8010"
TOKEN = "面板上「对外 API Token」那一串"
H = {"Authorization": "Bearer " + TOKEN}      # ★ 漏了 = 401


def take_one(exclude=()):
    """取一个可用的号的 CK（**取走即交割**：服务端会删掉本机那份）。

    挑号规则：有 CK、没交割过、测活结论不是"失效"。
    """
    r = requests.get(BASE + "/api/accounts", headers=H, timeout=30)
    r.raise_for_status()
    for a in r.json().get("items", []):
        key = a.get("email") or ""
        if not key or key in exclude:
            continue
        if not a.get("has_dola_ck"):        # 没 CK 的别取
            continue
        if a.get("handed_over"):            # 已经交割过 → 本机不再用它
            continue
        if a.get("alive") is False:         # 测活结论失效 → 取了也没用
            continue
        resp = requests.get(BASE + "/api/accounts/" + key + "/dola-ck",
                            headers=H, params={"consume": 1}, timeout=60)
        if resp.status_code in (404, 409):  # 没有 CK / 已被交割 / 正在出片 → 换一个
            exclude = tuple(exclude) + (key,)
            continue
        resp.raise_for_status()
        # ★ 别只看 200：删除失败时也回 200，但 X-Ck-Deleted 是 0
        if resp.headers.get("X-Ck-Consumed") == "1" \
                and resp.headers.get("X-Ck-Deleted") != "1":
            raise RuntimeError("服务端没删掉本地 CK，这次不算交割："
                               + str(dict(resp.headers)))
        ck = resp.json()                    # {"saved_at":…, "cookies":[…]}
        assert ck.get("cookies"), "CK 里没有 cookies，别用"
        # ★ 这一行是"本机已经把这个号删了"的凭证（想保留空壳就传 delete_account=0）
        assert resp.headers.get("X-Account-Deleted") == "1", "账号没删干净：" + key
        return key, ck
    return None, None


key, ck = take_one()
print("拿到", key, "cookie 条数 =", len((ck or {}).get("cookies", [])))
```

批量拿走多个（**返回 zip**，一个号一个文件）：

```python
r = requests.post(BASE + "/api/accounts/dola-ck/export", headers=H,
                  json={"account_keys": ["a@x.com", "b@x.com"], "consume": True},
                  timeout=120)
open("dola-ck-export.zip", "wb").write(r.content)
print("成功", r.headers.get("X-Ck-Count"), "个；没取到", r.headers.get("X-Ck-Missing"))
```

curl 版：

```bash
BASE=http://127.0.0.1:8010; TOKEN=<面板上复制的>
# 取一个（注意 ?consume=1，不传带 token 时也是默认交割）
curl -s -H "Authorization: Bearer $TOKEN" -D headers.txt \
     "$BASE/api/accounts/a@x.com/dola-ck?consume=1" -o a.dola.ck.json
grep -i '^x-ck\|^x-account' headers.txt   # 看看到底删没删、号删没删
# ↑ 地址/token/consume 跟以前一样（**没有改对接方式**）；
#   拿到的文件名是面板那个名字（`f…`/`g…`），不再用邮箱名。
```

⚠️ **接之前先记住三条**

1. **`consume` 默认是开着的**（带 token 调的时候）。所以"只想看一眼"一定要显式加 `?consume=0`，
   否则会把这个号**交割掉**（删 CK，**默认连整个账号文件夹一起删**，不可恢复）。
2. **交割过的号本机就不再用了**（号都没了）—— 这是故意的，防两边同时用同一个号互相挤下线。
3. `404` 有两种含义：**没有 CK** 和 **已经交割过**（再取一次就是 404，不是"假装删"）。

---

## 3. 账号池：怎么挑号

```http
GET /api/accounts
Authorization: Bearer <token>
```

→ `{"items":[{...}, ...], "count":N}`

| 字段 | 怎么用 |
|---|---|
| `email` / `dir_name` | 账号标识。**用 `email` 当路径里的 `{邮箱}`** |
| `has_dola_ck` | 有没有 CK 文件。`false` 就别取（取了也是 404） |
| `handed_over` | **是否已经被取走过（交割）**。`true` 就跳过 —— 本机不再持有它的 CK |
| `alive` | 测活结论：`true` 活 / `false` **已失效** / `null` 没测过（`null` 可以取，`false` 别取） |
| `alive_checked_at` | 上次测活时间（判断这个结论新不新） |
| `sessionid_expires` | CK 里 sessionid 声明的到期时间 —— **估这个号还能活多久**（挑新的取） |
| `can_video` / `video_block_reason` | 本机能不能拿它出片（你只取号的话不用管） |

> **一个号你只能取到一次**（交割语义）。想重复用同一个号 → 用 `?consume=0`（见 §7）。

---

## 4. 取 CK（单个）

```http
GET /api/accounts/{邮箱}/dola-ck
Authorization: Bearer <token>
```

| 参数 | 默认 | 说明 |
|---|---|---|
| `consume` | 带 token 调用时 **`1`**；面板 cookie 调用时 `0` | `1` = 取走即删（交割）；`0` = 只下载，本机文件保留 |
| `delete_account` | 按设置 `ck_take_delete_account`（**默认 `1` = 删**） | `1` = 交割时**连整个账号文件夹一起删**（CK / 历史 / 浏览器数据全没，面板上不会留空壳）；`0` = 只删 CK，号还留在列表里（标成「已交割」） |
| `wipe_profile` | `0` | `1` = 连**浏览器数据目录**一起删（`delete_account=1` 已经包含它） |

> **为什么默认删号**：取号=把号交给你们了，本机留个空壳没任何用（用户反馈：
> "ck 是删了但是这个记录还留着应该也一起删掉的"）。想保留空壳就传 `delete_account=0`，
> 或在面板 ⑤ 设置里把「API 取号后 → 连账号一起删」取消勾选。
> 删号前服务会往 `app/ck_handed_over.jsonl` 记一条台账（留痕不会跟着文件夹一起没）。

**响应体 = 账号文件夹里那份 CK 的原样字节**（存盘时就叫 `<面板名字>.dola.ck.json`，
老账号里那份叫 `dola.ck.json`；服务端不重拼 JSON，避免"导出去再导回来不能用"）：

```json
{"saved_at":1759400000.0,"job_id":"auto_9f1c2b3d4e","sessionid_expires":1796932100,
 "source":"same_session",
 "cookies":[{"name":"sessionid","value":"...","domain":".dola.com","path":"/",
             "expires":1796932100,"secure":false,"httpOnly":true}]}
```

- 下载文件名：**`<面板上那个名字>.dola.ck.json`**（`f…` = 脸书 / `g…` = 谷歌）
- 响应头**两种写法都发**：`filename="…"` + `filename*=utf-8''…` —— 只认 `filename*=` 的下载器也不会退回自己拼名字
- `Cache-Control: no-store`（凭据不入缓存/代理）

> ★ 文件名 = 面板列表里显示的那个名字（2026-10-15 用户：“api 接口要那个名字，
> 不要邮箱名字，api 取号的时候也要那个名字不要带账号那些，只是说不改变现在的 api
> 对接方式”）。**对接方式一个字没改**：同样的地址 / token / `consume` 语义 /
> 响应体字节 —— 只是文件名从“邮箱名”换成了“面板那个名字”，
> **不需要重新对接**。如果你自己拼文件名，把 `a["email"]` 换成 `a["name"]`
> （或读响应头 `X-Account-Name`）即可。
> `account_key` 位置**额外**接受面板名字（老调用不受影响）。

**响应头（务必按这个判断，别只看 200）**：

| 头 | 含义 |
|---|---|
| `X-Ck-Consumed` | `1` = 本次是"取走即删"模式 |
| `X-Account-Name` | （新增，可忽略）面板上那个名字（就是文件名去掉 `.dola.ck.json`） |
| `X-Ck-Deleted` | `1` = 文件**真的删了**。**`0` = 删除失败 —— 别当成交割成功**（否则你和本机都会拿这份 CK 用，互相挤下线） |
| `X-Ck-Wiped-Profile` | `1` = 连 profile 一起删了 |
| `X-Account-Handed-Over` | `1` = 该号已被标记"交割出去" |
| `X-Account-Deleted` | `1` = **整个账号文件夹已删**（默认；等于"号从号池里消失了"）<br>`0` = 只在标记层面交割（传了 `delete_account=0` 或设置里关掉了） |

| 状态 | 什么时候出现 |
|---|---|
| `200` | 拿到 CK（**删除失败也是 200**，看 `X-Ck-Deleted`） |
| `404` | 这个号**没有 CK**，或者**已经交割过了**（再取就是 404，不是"假装删"） |
| `409` | 这个号**正在出片**（浏览器正拿着这份 profile）→ 等它跑完再取 |
| `401/403` | token / IP 问题（见 §1.4） |

---

## 5. 交割：取走之后本机就删了

带 token 取走时（`consume` 默认开）服务端做的事：

1. 先把 CK 字节读进内存
2. **删掉本地那份 CK 文件**（`<面板名字>.dola.ck.json`，老账号是 `dola.ck.json`，两个都删）
3. 账号档案写 `handed_over: true` + `ck_consumed_at` / `ck_consumed_by`（你的 IP），
   并在该号的 `history.jsonl` 里记一条 `ck_consumed`
4. 把字节回给你

**标完之后这台机器就彻底不管这个号了**：不再自动测活、不再派视频任务。
而且**默认连账号文件夹一起删掉**（`delete_account` 默认 `1`）—— 面板列表里也会消失，
不会留一个"已交割"的空壳在那儿碍眼。删之前会往 `app/ck_handed_over.jsonl` 记一条台账：

```json
{"ts":1791037058.1,"account_key":"a@x.com","by":"1.2.3.4","ck_deleted":true,
 "wiped_profile":true,"delete_account":true}
```

想保留空壳（比如你自己还想在面板上看到它）→ 传 `?delete_account=0`
（那时 `/api/accounts` 里它会是 `handed_over: true`、`can_video: false`、
原因写着「CK 已被 API 取走（交割）」）。

> 以前留下的空壳（升级前交割的那些）：面板上有个「🧹 清掉已交割的空壳」按钮，
> 或调 `POST /api/accounts/cleanup-handovers` —— **只删已交割的号**，别的号不碰。

**为什么这么设计**：dola 的登录态是**单会话**的。同一个号两边同时用 →
互相把对方挤下线（而且测活会真的开浏览器导航一次）。所以设计成"要么本机用，要么你拿走"，
不给你留一个"看起来还能用、其实会互相掀"的中间态。

> 如果你只是想**临时拿一份看看**（不打算接手这个号），就用 `consume=0`（§7）。

---

## 6. 批量取（一个号一个文件）

```http
POST /api/accounts/dola-ck/export
Content-Type: application/json

{"account_keys": ["a@x.com","b@x.com"], "consume": true}
```

- 传 **1 个号** → 直接回 JSON（等同 §4）
- 传 **≥2 个号** → `application/zip`，文件名 `dola-ck-export.zip`，里面每号一个 **`<面板上那个名字>.dola.ck.json`**（`f…`/`g…`）
- 有号没 CK → **不静默丢**，额外塞一份 `_没找到 CK 的号.txt`
- 头：`X-Ck-Count`（成功几个）、`X-Ck-Missing`（没取到几个）、`X-Ck-Consumed`（交割了几个）、
  `X-Account-Names`（每个 CK 文件叫什么，逗号分隔）、
  `X-Account-Handed-Over`（交割掉的号列表）、`X-Account-Deleted`（**连文件夹一起删掉的号列表**）
- body 里同样可以传 `"delete_account": false` 保留账号壳
- 某个号正在出片 → 那一个跳过（其余照常）

---

## 7. 只想下载、不交割

```http
GET /api/accounts/a@x.com/dola-ck?consume=0
```

本机那份 CK **不会删**，也不打交割标记 —— 面板上的「⬇ 导出 dola CK」按钮就是这个模式
（操作员要能反复导）。**你只是想看/备份时用这个**。

---

## 8. 和"测活"的关系（取号方需要知道的就这两句）

- `alive == false` 的号**别取**（测活已经发现它掉线了；这种号的 CK 拿回去也进不去）。
- 服务有**自动测活**（默认一天一次）+ **登录静默期**（默认 12 小时：刚登录的号不会被测活碰）。
  这两件事**不影响你取号**（只是让 `alive` 字段变准）。

---

## 9. 错误码

| 状态 | 形状 | 含义 / 怎么办 |
|---|---|---|
| `400` | `{"detail":"..."}` | 参数不对（比如 `account_keys` 是空的） |
| `401` | `{"error":"unauthorized","hint":...}` | 没带/带错 token |
| `403` | `{"error":"ip_not_allowed",...}` | 你的 IP 不在白名单里 |
| `404` | `{"detail":"..."}` | 这个号没有 CK，**或者已经交割过了** |
| `409` | `{"detail":"..."}` | 这个号正在出片（窗口拿着 profile）→ 等它跑完 |
| `500` | `{"detail":"..."}` | 服务端异常 —— 把时间点/账号发给我们查日志 |

---

## 10. 常见问题 / 坑

**Q：取回来 200，但本地文件好像没删？**
看 `X-Ck-Deleted`。`0` = 删除失败（文件被占用），**这次不算交割** —— 重试一次，或先在面板上关掉这个号的窗口。

**Q：取完之后面板上那个号怎么没了？**
这是故意的（默认 `delete_account=1`）：号已经交给你们了，本机留着空壳没意义。
想保留 → 传 `?delete_account=0`，或在面板 ⑤ 设置里取消「API 取号后 → 连账号一起删」。

**Q：怎么确认"号真被本机删了"？**
看响应头 `X-Account-Deleted: 1`（`0` = 只删了 CK、壳还在）。
留痕在服务端 `app/ck_handed_over.jsonl`（账号文件夹删了也不影响它）。

**Q：为什么第二次取同一个号是 404？**
第一次已经是"取走即交割"，本机那份删了。想反复取 → 用 `?consume=0`。

**Q：我能同时用两个号取到的 CK 吗？**
可以，一个号一份 CK、互不影响；但**一个号不要两边同时用**（会互相挤下线）。

**Q：`cookies` 里哪些是关键的？**
`sessionid` 是核心（`sessionid_expires` 就是它的到期时间）；`sid_tt` / `uid_tt` / `ttwid` 等配套。
不要只挑一个 `sessionid` 用 —— 建议**整份 cookies 原样注入**你的浏览器上下文。

**Q：取到之后多久会失效？**
看 `sessionid_expires`。dola 的会话还会因为异地登录/风控提前失效，所以**取到就尽快用**。

**Q：`wipe_profile` 该开吗？**
只有你确定**这台机器再也不碰这个号**（要腾磁盘/要彻底断干净）时才开。默认别开。


---

## 11. 接口索引（取号相关就这些）

| 方法 | 路径 | 用途 |
|---|---|---|
| GET | `/api/accounts` | 账号池列表（挑号） |
| GET | `/api/accounts/{邮箱}/dola-ck` | **取 CK（默认交割）** |
| POST | `/api/accounts/dola-ck/export` | **批量取 CK（zip）** |
| GET | `/api/accounts/video-gate` | （可选）本机能不能拿它出片 |
| POST | `/api/accounts/cleanup-handovers` | （运维）一次清掉"已交割"的残留空壳 |
| GET/POST | `/api/accounts/check` · POST `/api/accounts/check-all` | （可选）手动测活，让 `alive` 更新 |
| GET | `/api/env` | 构建号（对不上 = 没重启） |
| GET | `/api/api-token` | 看 token（需面板登录） |

**辅助/运维用（不是给你对接的）**：`/api/accounts/import`、`/api/accounts/delete`、`/api/accounts/auto-login*`、
`/api/login`、`/api/captured*`、`/api/progress`、`/api/settings`、`/api/jobs*`、`/api/diagnose`。
全量索引见 `API.md`。

---

## 12. 变更记录

| 日期 | 变更 |
|---|---|
| 2026-10-03 | ① 拆出本文（取号）；② **取走即交割**（`consume` 带 token 时默认开）+ 响应头如实回报 `X-Ck-Deleted`；③ `wipe_profile` 可连浏览器数据一起删；④ 交割过的号本机不再测活/出片（防两边同时用同一个号互敷）；⑤ **交割默认连整个账号文件夹一起删**（`delete_account`，带 `X-Account-Deleted` 头），并留有独立台账 `ck_handed_over.jsonl`；⑥ 新增「清掉已交割的空壳」入口 |
