# dola 账号池 · HTTP 接口文档

> 适用范围：本地服务 `app/main.py`（FastAPI）暴露的这些接口。
> 主要文档化的是 **导出 dola CK** 这一组；另外附上脚本常用的几个接口和**完整路由索引**。
> 文档里的每条路径都由自检脚本 `check_patch.py` 对着真实路由表核对（写错路径 = 关卡失败）。
>
> **给对接方（外部程序接入）看的是那三份，别让他们翻这份：**
> - `对接文档-总览.md` —— 该看哪份 + 公共部分（地址 / token / 鉴权 / 错误码）
> - `对接文档-出片API.md` —— 视频出片（`POST /v1/videos` → 轮询 → `/content`）
> - `对接文档-取号API.md` —— 取 dola CK（**取走即交割**）
>
> 这一份是**运维/排错用**的全量参考（含"为什么这么设计"）。

---

## 1. 地址与端口

**没有单独的端口** —— 所有接口（包含本文档的导出接口）都在**同一个服务、同一个端口**上，
和网页面板共用。默认：

| 项目 | 值 |
|---|---|
| 默认监听 | `127.0.0.1:8010`（只有本机能访问） |
| 改端口 | 环境变量 `SLICE_PORT`（默认 `8010`） |
| 改监听地址 | 环境变量 `SLICE_HOST`（默认 `127.0.0.1`；`start-public.cmd` 会设成 `0.0.0.0`） |
| 本机访问 | `http://127.0.0.1:8010/` |
| 从自己电脑访问 VPS | `http://<VPS_IP>:8010/`（走 `start-public.cmd`，还要放通防火墙/安全组的 TCP 8010） |
| 网页面板 | `GET /`（HTML） |
| 截图等静态文件 | `/shots/<文件名>` |

---

## 2. 鉴权（所有 `/api/*` 都要）

服务支持**两种**鉴权，按调用方选：

| 调用方 | 用什么 | 怎么拿 |
|---|---|---|
| 浏览器网页面板 | 登录会话 cookie | `POST /api/auth/login`，种下 `slice_session`（HttpOnly / SameSite=Lax / 30 天） |
| **别的程序 / 别的机器（对接）** | **`Authorization: Bearer <token>`** | 面板 ⑤ 设置里直接看/复制；或 `GET /api/api-token`（见 2.2） |

两者都没带 → `401` + `{"error":"unauthorized","hint":"先登录，或者带上 Authorization: Bearer <token>"}`。

### 2.1 面板账号密码（浏览器登录用）

服务启动时会打印面板账号密码，并写到 `app/auth.txt`（用户名默认 `admin`，
可用环境变量 `SLICE_USER` / `SLICE_PASS` 指定）。

```bash
# 把 cookie 存进 jar.txt，后面的请求都 -b jar.txt
curl -c jar.txt -H "Content-Type: application/json" \
     -d '{"user":"admin","password":"你的面板密码"}' \
     http://127.0.0.1:8010/api/auth/login
```

### 2.2 对外 API Token（**程序对接用这个**）

浏览器 cookie 那套不适合对接：外部程序得先登录、cookie 还会过期。
所以另有一个**长期 token**，直接当请求头发就行：

```
GET /api/accounts/isabelalicevhuqkz9832@8edu.com/dola-ck
Authorization: Bearer <token>
```

| 接口 | 说明 |
|---|---|
| `GET /api/api-token` | 看当前 token + 当前白名单 + **你自己的调用方 IP**（`{"api_ok":true,"token":"...","allow_ips":"","client_ip":"127.0.0.1"}`）—— 需要已登录（cookie 或 token 都行） |
| `POST /api/api-token/reset` | 重新生成（**旧的立刻失效**，对接方要换成新的） |

- token 第一次启动时**自动生成**并存在本机 `app/settings.json`（**不进 zip**，每台机器自己一份）。
- 验证用的是定长比较（`secrets.compare_digest`），不会被时序攻击套出字符。
- ⚠️ **权限等同面板**：能删账号、能启动登录队列（会占用浏览器和出口流量）。
  别外传；向外暴露时建议只允许白名单 IP，并加一层 HTTPS/反代。

### 2.2.1 IP 白名单（**建议对外时打开**）

光有 token 还不够：万一 token 泄露，别人在任何机器上都能调。所以可以限定
「**只有这些 IP 能用 token**」：

| 位置 | 怎么设 |
|---|---|
| 面板 | ⑤ 设置 →「**API 白名单 IP**」→ 保存 |
| 接口 | `POST /api/settings`，body 加 `"api_allow_ips": "1.2.3.4,5.6.7.0/24"` |
| 文件 | `app/settings.json` 里的 `api_allow_ips`（留空 = 不限制） |

写法（逗号/空格/分号分隔，三种都支持）：

```
1.2.3.4              # 单个 IP（最常用：你网站服务器的出口 IP）
192.168.1.*          # 整段（通配）
203.0.113.0/24       # CIDR 网段
*                    # 全部（等同不限制）
```

- 不在名单里 → `403` + `{"error":"ip_not_allowed","hint":"这个 IP（x.x.x.x）不在 API 白名单里…"}`
  （**不是 401**：凭据是对的、只是来源不允许，这样对接方能一眼分清）
- ⚠️ **只作用于「带 token 调用」这条路径**；面板自己的登录 cookie **不受影响**
  （否则你用 SSH 隧道看面板会被自己关在门外）。
- `X-Forwarded-For` **默认不信**（那个头能随便伪造）—— 只有在你确实放在自己可信的
  反代后面、并设了环境变量 `SLICE_TRUST_PROXY=1` 时才取它里面的第一个 IP。
  放在本机反代后面时，真实来源就是 `127.0.0.1`，白名单里要加上它。
- 想知道对接方的 IP 是多少：面板上那段提示会直接显示「你当前这个调用方 IP」，
  或者调 `GET /api/api-token` 看 `client_ip` 字段。

错误统一格式：`{"detail": "<中文说明>"}`（FastAPI 的 `HTTPException`）——
即 `detail` 字段就是你该看的那句话。注意鉴权失败是另一套字段（`error` / `hint`）。

---

### 2.3 怎么让**别的机器**访问到这个服务（对接第一步）

默认 `SLICE_HOST=127.0.0.1`：只有 VPS 自己能访问（最安全）。
外部程序要对接，三选一：

| 做法 | 命令 / 配置 | 适用 |
|---|---|---|
| **（推荐）SSH 端口转发** | 在**自己的机器**上：`ssh -L 8010:127.0.0.1:8010 用户@VPS_IP` → 本地用 `http://127.0.0.1:8010` | 不暴露任何端口，对接方也在你自己机器上 |
| **开着端口** | VPS 上：`start-public.cmd`（= `SLICE_HOST=0.0.0.0`）<br>+ `netsh advfirewall firewall add rule name="dola-slice" dir=in action=allow protocol=TCP localport=8010`<br>+ 云厂商安全组放通 8010 | 对接方是**另一台**服务器/容器 |
| 反代加 HTTPS | nginx/caddy 把 `https://api.你的域名` → `127.0.0.1:8010` | 要正经对接、不想裸奔 |

> 只要绑了 `0.0.0.0`，**token 就是唯一门锁**（面板密码也是），所以这几件事必须做：
> 别把 token 写进前端代码/公开仓库；只放白名单 IP；尽量走 HTTPS。

外部机器调用的完整例子：

```bash
BASE=http://<VPS_IP>:8010
TOKEN=<面板上复制的 token>

# 看看共有几个号（先验证鉴权通不通）
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/api/accounts" | head -c 300

# 把一个号的 dola CK 拉下来存成文件
# 文件名 = 面板上那个名字（`f…`/`g…`）；也可以直接用**名字**当账号键：
#   "$BASE/api/accounts/g945b81667263/dola-ck"
NAME="g945b81667263"
curl -s -D /tmp/ck.h -H "Authorization: Bearer $TOKEN" \
     -o "$NAME.dola.ck.json" \
     "$BASE/api/accounts/$NAME/dola-ck"
# ↑ 地址/token/consume 跟以前一样（**没有改对接方式**），只是文件名不再用邮箱。

# 批量（一个号一个文件，zip）
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -d '{"account_keys":["a@x.com","b@x.com"]}' \
     -o dola-ck-export.zip "$BASE/api/accounts/dola-ck/export"
```

```python
# 对接方（另一台机器）—— 只需要一个 token，不用管 cookie
import requests

BASE, TOKEN = "http://<VPS_IP>:8010", "<token>"
H = {"Authorization": f"Bearer {TOKEN}"}

ids = [a["email"] for a in requests.get(f"{BASE}/api/accounts",
                                       headers=H, timeout=20).json()["items"]]
for mail in ids:
    r = requests.get(f"{BASE}/api/accounts/{mail}/dola-ck", headers=H, timeout=30)
    if r.status_code == 200:
        # ★ 文件名跟面板一致（`f…`/`g…`）：用响应头那个名字。
        #   （老代码用 `open(f"{mail}.dola.ck.json")` 会存成邮箱名，换一行就行。）
        name = r.headers.get("X-Account-Name") or "account"
        open(f"{name}.dola.ck.json", "wb").write(r.content)
```

---

## 3. 导出 dola CK（本文档重点）

背景：每个账号一个文件夹 `app/accounts/<账号键>/`，里面那份 **`<面板上那个名字>.dola.ck.json`**
（例：`f22cc58aa3895.dola.ck.json`；老账号里那份还叫 `dola.ck.json`，两边都认）就是它的
dola 登录态（`saved_at` / `job_id` / `sessionid_expires` / `source` / `cookies`）。
导出接口把**这份文件的原样字节**发给你 —— 不重新拼 JSON，避免字段顺序或新增字段
导致「导出去再导回来不能用」。

### 3.1 导出单个号

```
GET /api/accounts/{account_key}/dola-ck
```

| | |
|---|---|
| `account_key` | 账号标识（就是邮箱；也可以传文件夹名）。建议对 `@` 做 URL 编码 |
| `consume` | **取走即交割**（见 3.1.1）。不传 = **按调用方式定**：带 `Bearer token` 的默认 `1`（删），面板 cookie 的默认 `0`（不删） |
| `wipe_profile` | `1` = 连浏览器数据（profile）一起删。默认 `0`（只删 CK 文件） |
| 成功 | `200`，`Content-Type: application/json` |
| 文件名 | 响应头 `Content-Disposition: attachment; filename="<面板上那个名字>.dola.ck.json"; filename*=utf-8''<同名>`（**两种写法都发**，例 `g945b81667263.dola.ck.json`） |
| 响应头 `X-Account-Name` | （新增，可忽略）面板上那个名字 —— 就是文件名去掉 `.dola.ck.json` |
| 响应体 | 那份 `<面板名字>.dola.ck.json` 的原样内容 |

> ★ **文件名 = 面板上显示的那个名字**（2026-10-15 用户：“api 接口要那个名字，
> 不要邮箱名字，api 取号的时候也要那个名字不要带账号那些，只是说不改变现在的 api
> 对接方式”）。**对接方式一个字没改**：
> · 同样的地址 / token / `consume` 语义 / 响应体字节；
> · **只是**拿到的文件名从“邮箱名”变成了“面板那个名字”（API 和面板给的是同一个）；
> · 对接方**不需要重新对接**。如果你自己拼文件名，把 `a["email"]` 换成
>   `a["name"]`（或读响应头 `X-Account-Name`）即可 —— 列表接口里一直都有 `name` 字段。
> · 存盘文件名也是它（`app/accounts/<账号键>/<名字>.dola.ck.json`）；
>   老账号里那份仍叫 `dola.ck.json`，读的时候两边都认。
> · 文件名响应头**两种写法都发**（`filename="…"` 和 `filename*=utf-8''…`）：
>   只认 `filename*=` 的下载器也能拿到名字（否则它会退回自己拼的邮箱名 ——
>   2026-10-15 就是这里卡了很久）。

#### 3.1.1 ⚠️ 交割语义（`consume`）：API 取走 CK 之后本地就删了

这是**为了对接方**加的（对方拿走一份 CK 去自己跑，本地不能再留 —— 否则两边同时
用同一个号，会互抢登录态/互把对方挤下线）：

1. 先把文件字节读进内存；
2. **删掉本地那份 CK 文件**（`<面板名字>.dola.ck.json`，老账号是 `dola.ck.json`，两个都删）；
3. 在账号档案里标 `handed_over: true` + `ck_consumed_at` / `ck_consumed_by`（调用方 IP），
   并在 `history.jsonl` 里记一条 `ck_consumed`；
4. 然后把字节回给你。

**标完这个号本机就彻底不管它了**：不再自动测活、不再派视频任务
（`/api/accounts` 里会看到 `handed_over: true`，`can_video` / `can_check_alive` 都变 false，
原因写着一句「CK 已被 API 取走（交割）」）。

响应头会如实告诉你交割发生了什么：

| 头 | 含义 |
|---|---|
| `X-Ck-Consumed` | `1` = 确实是"取走即删"模式 |
| `X-Ck-Deleted` | `1` = 文件真的删掉了（`0` = 删除失败，此时**不要**当真交割掉了） |
| `X-Ck-Wiped-Profile` | `1` = 连 profile 一起删了 |
| `X-Account-Handed-Over` | `1` = 这个号已被标记为交割出去 |

| 状态 | `detail` | 什么时候 |
|---|---|---|
| `409` | `这个号正在出片（任务 xxx），现在取走 CK 会把它弄断 —— 等它跑完再取` | 这个号正在出片（窗口拿着这份 profile） |
| 再取一次 | `404` | 已经交割过了（文件真没了，不是假装） |

> 想只下载不交割？带 token 也可以显式传 `?consume=0`（比如你自己做备份）。
> 面板上的「⬇ 导出 dola CK」按钮就是 `consume=0`（操作员要能反复导）。
> 想连浏览器数据一起删（彻底不留）：再加 `&wipe_profile=1`。

错误：

| 状态 | `detail` | 什么时候 |
|---|---|---|
| `400` | `要指定账号（account_key=邮箱）` | 路径里的账号是空的 |
| `404` | `这个号没有 dola CK 文件（先登录一次再导出）：<账号>` | 这个号还没登录过 dola / 已被删 / **已经交割过了** |

响应体结构：

```json
{
  "saved_at": 1759400000.0,
  "job_id": "auto_9f1c2b3d4e",
  "sessionid_expires": 1796932100,
  "source": "same_session",
  "cookies": [
    {"name": "sessionid", "value": "...", "domain": ".dola.com", "path": "/",
     "expires": 1796932100, "secure": false, "httpOnly": true}
  ]
}
```

错误：

| 状态 | `detail` | 什么时候 |
|---|---|---|
| `400` | `要指定账号（account_key=邮箱）` | 路径里的账号是空的 |
| `404` | `这个号没有 dola CK 文件（先登录一次再导出）：<账号>` | 这个号还没登录过 dola / 已被删 |

### 3.2 批量导出（一个号一个文件）

```
POST /api/accounts/dola-ck/export
Content-Type: application/json

{"account_keys": ["a@x.com", "b@x.com"], "consume": true}
```

| | |
|---|---|
| 传了 1 个号 | **等同于 3.1**，直接给那个 JSON（不套 zip） |
| 传了 ≥2 个号 | `200`，`Content-Type: application/zip`，文件名 `dola-ck-export.zip` |
| 重复传同一个号 | 只算一个（去重） |
| 空白项 | 自动跳过 |
| `consume` | 同 3.1.1：不传 = 带 token 默认删、面板默认不删；`"consume": false` = 只下载 |
| `wipe_profile` | `true` = 连浏览器数据一起删（默认 false）|

zip 里装什么：

- 每个号一个文件：**`<面板上那个名字>.dola.ck.json`**（`f…` = 脸书 / `g…` = 谷歌；内容同样是那份文件的原样字节）
- 如果有号没有 CK：**不会静默丢掉**，额外放一份 `_没找到 CK 的号.txt` 写明是哪几个（里面写的是账号键）

响应头（脚本里可以直接读）：

| 头 | 含义 |
|---|---|
| `X-Ck-Count` | 真的导出成功的号数 |
| `X-Ck-Missing` | 没取到 CK 的号数（包括"正在出片所以没删"的） |
| `X-Ck-Consumed` | 这一批里**已经交割（本地删了）**的号数 |
| `X-Account-Names` | 每个 CK 文件叫什么（逗号分隔，顺序同 `X-Account-Handed-Over`）|
| `X-Account-Handed-Over` | 交割掉的号列表（逗号分隔）|

错误：

| 状态 | `detail` |
|---|---|
| `400` | `至少要挑一个号`（`account_keys` 全是空 / 没传） |
| `404` | 只挑了一个号，而它没有 CK 文件（同 3.1） |

文件名的清洗规则：只保留 `A-Za-z0-9._@-`，其它字符换成 `_`；连续的点收成一个、
去掉首尾的点（因为这个名字还会当 zip 条目名，防解压时的路径穿越）。

### 3.3 调用示例

```bash
# 单号：-OJ 让 curl 用服务端给的文件名
curl -b jar.txt -OJ "http://127.0.0.1:8010/api/accounts/a%40x.com/dola-ck"

# 多号：一个号一个文件，打包 zip
curl -b jar.txt -X POST -H "Content-Type: application/json" \
     -d '{"account_keys":["a@x.com","b@x.com"]}' \
     -o dola-ck-export.zip \
     http://127.0.0.1:8010/api/accounts/dola-ck/export

# 只看统计（不存文件）
curl -b jar.txt -s -D - -o /dev/null -X POST -H "Content-Type: application/json" \
     -d '{"account_keys":["a@x.com","nope@x.com"]}' \
     http://127.0.0.1:8010/api/accounts/dola-ck/export | grep -i x-ck
```

```python
# Python（只用到 requests；服务端本身是纯 HTTP，没有别的依赖）
import requests

base = "http://127.0.0.1:8010"
s = requests.Session()
s.post(f"{base}/api/auth/login",
       json={"user": "admin", "password": "面板密码"}, timeout=10)

# 单号（地址里用**面板名字**或邮箱都行；文件名用响应给的名字）
r = s.get(f"{base}/api/accounts/g945b81667263/dola-ck", timeout=30)
name = r.headers.get("X-Account-Name") or "account"
open(f"{name}.dola.ck.json", "wb").write(r.content)

# 多号 -> zip
r = s.post(f"{base}/api/accounts/dola-ck/export",
           json={"account_keys": ["a@x.com", "b@x.com"]}, timeout=60)
print(r.headers.get("X-Ck-Count"), r.headers.get("X-Ck-Missing"))
open("dola-ck-export.zip", "wb").write(r.content)
```

面板上的两个入口（同一个接口）：账号卡片里的「**⬇ 导出 dola CK**」＝单号；
工具栏「**⬇ 导出勾选的 dola CK**」＝把勾选的号批量导出（勾 1 个就是单号）。

---

## 4. 脚本常用的其它接口

| 接口 | 说明 |
|---|---|
| `GET /api/env` | 运行环境：`build`（**构建号**，对不上就是没重启）、浏览器路径、无痕开关等 |
| `GET /api/api-token` | 当前对外 API Token（外部程序对接用；面板上也显示） |
| `GET /api/accounts` | 账号池列表。每项含 `email` / `dir_name` / `has_dola_ck` / `sessionid_expires` / `dola_age_hours` / `alive` / `can_video` / `video_block_reason` / `can_check_alive` 等 |
| `GET /api/accounts/video-gate?account_key=<邮箱>` | 这个号现在能不能跑视频任务（不带参数则报全部） |
| `GET /api/progress` | 面板进度带的数据：`login` / `video`；兼容字段 `alive.enabled=false` |
| `GET /api/settings` | 读设置（视频并发、API 白名单等；测活设置已移除） |
| `POST /api/settings` | 改设置（视频并发、CK 交割策略、API 白名单；旧测活字段忽略） |
| `GET /api/jobs` | 任务列表（登录/自动登录等） |
| `GET /api/jobs/{job_id}` | 单个任务详情（含事件流、截图路径） |
| `POST /api/jobs/{job_id}/cancel` | 取消任务 |
| `GET /api/diagnose` | 环境诊断（Python / 浏览器 / 账号数 / 日志），排查用 |

---

## 4.5 视频任务（**OpenAI 风格**，方便下游对接）

下游发来：**附件（图片）+ 文本提示词 + 比例 + 时长**。形状照 OpenAI 视频接口那一套：
提交 → 轮询 → 取文件（用户选的「只要轮询」，没有 webhook）。

鉴权同上面：`Authorization: Bearer <token>`（或面板 cookie）。

### 4.5.1 提交任务

```
POST /v1/videos        Content-Type: multipart/form-data
```

| 字段 | 必填 | 说明 |
|---|---|---|
| `prompt` | ✅ | 文本提示词 |
| `input_reference` | 可选 | 附件（参考图）。png/jpg/jpeg/webp/gif/bmp，≤ 20MB |
| `seconds` | 可选 | **只收 5 / 10 / 30**（默认 5）。传别的 → `400` |
| `size` 或 `ratio` | 可选 | 见下表；两个都传时以 `ratio` 为准（默认 `16:9`）|
| `model` | 可选 | 随便写，只记录（默认 `dola-web`）|
| `account_key` | 可选 | 指定用哪个号出片；不传就自动从池子里挑一个空闲的 |
| `dry_run` | 可选 | `1` / `true` = **只把界面操作走一遍、停在点提交之前**（不花额度，用来验链路/排错）。这时任务会停在 `dry_run` 状态，并带上界面实况 `composer` + 截图 |

比例 → 像素（`size` 字段就是 OpenAI 那个尺寸）：

| ratio | size |
|---|---|
| `1:1` | `1024x1024` |
| `3:4` | `768x1024` |
| `4:3` | `1024x768` |
| `9:16` | `720x1280` |
| `16:9` | `1280x720` |
| `21:9` | `1280x548` |

成功后 `201`，返回任务对象（**里面的 `id` 就是下游后面刷状态、取文件要用的**）：

```json
{
  "id": "video_02510ca63ccc49f1",
  "object": "video",
  "status": "queued",
  "model": "dola-web",
  "prompt": "一只戴墨镜的柴犬在沙滩上滑板",
  "seconds": "10",
  "size": "1280x548",
  "ratio": "21:9",
  "progress": 0,
  "error": null,
  "account_key": null,
  "account_bound": false,
  "content_url": null
}
```

### 4.5.2 轮询状态

```
GET /v1/videos/{id}
```

`status`：`queued`（排队/等空闲号）→ `in_progress` → `completed` / `failed`。
比 OpenAI 多几个字段，方便排查：

| 字段 | 含义 |
|---|---|
| `account_key` | **这个任务用的是哪个号**（防串：一眼看出用的是谁）|
| `account_bound` | 现在还占着那个号没（`false` = 已释放）|
| `events` | 每一步（占号 / 打开窗口 / 登录态 / …），带时间戳 |
| `progress` | 0~100 的粗粒度进度 |
| `error.message` | 失败原因（中文，能直接给下游看）|
| `dom_recon` | （出片引擎用）抓到的页面结构，接新页面时排错看它 |
| `screenshot` | 失败时的页面截图路径 |
| `picked` | **界面上实际选中的值**：`{model, ratio, duration}`（例：`{"model":"Dreamina Seedance 2.5","ratio":"16:9","duration":"10s"}`）|
| `video_url` | 出片后的**无水印**直链（`video_model → video_list[].main_url`）|
| `duration_check` | **时长核对**：`{want, plugin, file, ok, note}`——`want` 是你请求的秒数，`plugin` 是插件自报，`file` 是**从 mp4 字节里量出来的**（解析 `moov/mvhd`）。`ok:false` 时任务底下会多一条「时长不符」事件 |
| `captcha` | 人机验证（拼图）结果：`{ok, how, attempt, dx, why}`，`how` = `manual` 表示是**人工拖过**的 |
| `kit_state` | 插件状态：`hits.duration` / `hits.model` 是它在请求体里**真改到了几次**（0 次就是没改到）|

> ★ **占号（任务 ↔ 号绑定）**：一个号同时**只归一个任务**。并发跑两个任务时，
> 会各自占一个号；池子里只有一个可用号时，第二个任务会**排队等**（保持 `queued`，
> 超时 120s 才失败）。指定 `account_key` 而它正被别的任务用着 → 直接 `400`/失败
> 并报「正被另一个任务（xxx）用着」，**不会偷偷换号**。任务结束（成功/失败都
> 一样）自动放号；服务重启会清空占用表。

### 4.5.3 取成片

```
GET /v1/videos/{id}/content
```

- 完成 → `video/mp4` 直接下发（带 `Cache-Control: no-store`）
- 没完成 → `409`，`detail` 里带上当前状态和失败原因（不用再去刷一次状态）

### 4.5.4 列表

```
GET /v1/videos?limit=50
```

`{"object":"list","data":[...],"count":N}`（最近的在前）。

### 4.5.5 下游怎么调（完整例子）

```bash
BASE=http://<VPS_IP>:8010
TOKEN=<面板上复制的 token>

# 1) 提交（附件跟着一起 POST）
ID=$(curl -s -H "Authorization: Bearer $TOKEN" \
  -F 'prompt=一只戴墨镜的柴犬在沙滩上滑板，日落' \
  -F 'input_reference=@./cat.png' \
  -F 'seconds=10' -F 'ratio=21:9' \
  "$BASE/v1/videos" | python -c "import sys,json;print(json.load(sys.stdin)['id'])")
echo "任务：$ID"

# 2) 轮询
until curl -s -H "Authorization: Bearer $TOKEN" "$BASE/v1/videos/$ID" \
      | grep -q '"status":"completed"'; do sleep 5; done

# 3) 取片
curl -s -H "Authorization: Bearer $TOKEN" -o out.mp4 \
     "$BASE/v1/videos/$ID/content"
```

> **并发**：同时跑几个任务 = 面板 ⑤ 设置里的「视频任务并发数」（1~10）。
> **哪些号能用**：要有 dola CK，且未被标记为已交割。历史 `alive=False` 不再阻挡视频任务。
> 测活已停用；面板按钮只用于清除旧误判标记，不会删除 CK、账号或登录历史。
>
> ⚠️ **一点关于时间的实话**：dola 自己在对话里会说预期多久 —— 实测 2.5 模型 / 30s 是
> 「**预计等待 25 分钟**」（30s 比 5s/10s 慢得多，而且 2.5 是 5 倍消耗）。服务这边
> 等出片的上限是 **40 分钟**，比它说的宽松。`poll` 的间隔建议 5~10 秒。
>
> ⚠️ **中间可能停下来等人**：dola 会弹**拼图人机验证**（字节 rmc-captcha）。程序会先
> 自动过（识别缺口 + 人味拖拽，实测能过）；**自动过不了就会停下来等你手动拖**
> （`MANUAL_CAPTCHA_SEC`，默认 240 秒）—— 这时任务还挂在 `in_progress`（事件流里
> 会写「等你手动过验证」），所以下游的**超时别设得比这个短**。
>
> ✅ **已验证的端到端结果**（2026-10-03 实测一条真活）：提交 → 弹拼图（自动过）→
> 出片 → 下载。同一条视频的两个源对照：
> 无水印 `2,076,856` 字节 / 右下角**无水印**；带水印 `2,084,609` 字节 / 右下角「Dola AI」；
> 两条 md5 不同（不是同一份文件）。时长：请求 `30` 秒、界面只有 `10s`（30 秒是插件
> 在**请求体**里强开的）、**文件实测 `30.080` 秒** —— `duration_check.ok = true`。
> 出片用的是 `Dreamina Seedance 2.5`（dola 对话里自己写的）。
>
> ⚠️ **时长不对会自动重提（最多 3 次）** —— 这是硬要求：出片后程序拿**文件字节**量时长
> （解析 mp4 的 `moov → mvhd`），和请求的秒数不一致 → 那张片**作废、不交付**
> （留在 `app/videos/<job>_tryN.mp4` 作证，并记进 `bad_attempts`），
> 重新给 dola 提交一次；**连续 3 次都对不上才 `failed`**（错误信息里会列出三次的
> 请求/实测时长）。`attempts_used` 能看出实际用了几次。
> · 每次重提都要**再花一次视频额度**（2.5 模型一条 = 2 额度）；
>   额度紧张就把 `app/video_runner.py` 的 `MAX_DURATION_ATTEMPTS` 调小。
> · 选择器选不到 / 上传失败 / 验证码没过这类**硬失败不会重提**（重提也没用，白烧额度）。

---

## 5. 完整路由索引

（由 `check_patch.py` 对着真实路由表核对，这里列的都是实际存在的）

### 页面 / 鉴权

| 方法 | 路径 | 用途 |
|---|---|---|
| GET | `/` | 主面板（HTML，`no-store`） |
| GET | `/login` | 面板登录页 |
| POST | `/api/auth/login` | 登录，种 cookie |
| POST | `/api/auth/logout` | 退出 |
| GET | `/api/auth/me` | 当前登录用户 |
| POST | `/api/auth/change-password` | 改面板密码 |
| GET | `/api/api-token` | **看对外 API Token（对接方用）** |
| POST | `/api/api-token/reset` | **重新生成 API Token** |

### 账号池

| 方法 | 路径 | 用途 |
|---|---|---|
| GET | `/api/accounts` | 轻量账号池列表（Cookie 库与历史行数按需读取） |
| GET | `/api/accounts/page` | 面板账号分页（`offset`、`limit`、`keyword`；最多 200 条） |
| GET | `/api/accounts/details` | 展开单个账号时读取原生 Cookie 统计与历史行数（查询参数 `email`） |
| POST | `/api/accounts/{account_key}/2fa-code` | **取该账号当前的 Facebook 2FA 登录验证码**（用本地保存的密钥现算） |
| POST | `/api/accounts/cleanup-cache` | 清理闲置 profile 的 Chromium 缓存；跳过运行中 profile，不动 Cookie/CK/Local Storage/历史 |
| POST | `/api/accounts/import` | 批量录入「账号\|密码\|辅助邮箱」 |
| DELETE | `/api/accounts/{account_key}` | 删除账号（连文件夹） |
| POST | `/api/accounts/delete` | **批量删号（勾几个删几个）** |
| POST | `/api/accounts/cleanup-handovers` | **清掉已交割的空壳账号**（早期只删 CK 留下的残留） |
| GET | `/api/accounts/{account_key}/dola-ck` | **导出该号 dola CK** |
| POST | `/api/accounts/dola-ck/export` | **批量导出 dola CK（zip）** |
| GET | `/api/accounts/video-gate` | 能不能跑视频任务 |

### 脸书账号库

把 Facebook 账号资料（`UID|密码|2FA|Cookie|Token`）**单独存一份**：dola 登录成功后入库；
按「自定义多少天」倒计时；到期拿同一个号**再登一次 dola**（拿新 CK），登录成功又重新计时。
**提取 dola CK 不会删除这里的脸书资料**，所以能一直循环用下去。

**2FA 全自动**：登录时只要 Facebook 出现身份验证页，程序就用本地保存的密钥**自动算码、自动填入、自动提交**，
不需要人工点任何东西；面板上那个「获取登录验证码」只是给人看的备用入口。
提交时不依赖按钮文字（Facebook 的语言是任意一种），按结构判定提交按钮（先回车 → 再点"填完才变亮/实心"的主按钮）。

| 方法 | 路径 | 用途 |
|---|---|---|
| GET | `/api/fb/pool` | 库列表 + 倒计时（`due`/`days_left`）+ 开关状态 |
| GET | `/api/fb/pool/line` | 取回该号发货格式的那一行（查询参数 `uid`） |
| POST | `/api/fb/pool/config` | 改「开启倒计时复用」和「多少天」（`enabled` / `days`） |
| POST | `/api/fb/pool/reuse` | 拿库里的号再登一次 dola（`uid` 留空=挑一个到期的） |
| POST | `/api/fb/pool/delete` | 从库里删掉一个号（只删库，dola 账号池不动） |

### 登录 / CK

| 方法 | 路径 | 用途 |
|---|---|---|
| POST | `/api/parse` | 解析粘贴的 cookie 文本（不需要登录也能调） |
| POST | `/api/login` | 提交 Google CK，跑登录链（建任务） |
| POST | `/api/verify` | 校验某账号的 profile |
| POST | `/api/detect-email` | 从 CK 里认出邮箱 |
| GET | `/api/captured` | 存档的 CK 列表 |
| POST | `/api/captured/relogin` | 用某份存档 CK 发起登录 |
| POST | `/api/jobs/{job_id}/relogin` | 用该任务存档的 CK 再跑一次 |
| POST | `/api/accounts/auto-login` | 一个号自动登 Google → dola |
| POST | `/api/accounts/auto-login-all` | 所有该登的号排队 |
| POST | `/api/accounts/auto-login/resume` | 人工过验证后继续 |
| POST | `/api/accounts/rescue` | 现场按文案点按钮 |
| POST | `/api/accounts/rescue/status` | 看当前窗口状态 |

### 浏览器窗口 / 取 CK

| 方法 | 路径 | 用途 |
|---|---|---|
| POST | `/api/google/open` | 开一个干净窗口人工登 Google |
| POST | `/api/google/export` | 从那个窗口导出 Google CK |
| POST | `/api/google/close` | 关掉那个窗口 |
| GET | `/api/browsers` | 我们启动的浏览器列表（含僵尸） |
| POST | `/api/browsers/close` | 一键收掉所有我们启动的浏览器 |
| GET | `/api/accounts/view` | 查看窗口状态 |
| POST | `/api/accounts/view` | 开查看窗口（注入该号 CK，留着给人看） |
| POST | `/api/accounts/view/close` | 关查看窗口 |

### 测活 / 任务 / 设置

| 方法 | 路径 | 用途 |
|---|---|---|
| GET | `/api/accounts/check` | 已停用，返回 HTTP 410 |
| POST | `/api/accounts/check` | 已停用，返回 HTTP 410 |
| POST | `/api/accounts/check-all` | 已停用，返回 HTTP 410 |
| POST | `/api/accounts/clear-alive` | **清掉旧测活的「失效」标记**（改回未确认；只动 `alive`，不碰 ck 和历史） |
| GET | `/api/jobs` | 任务列表 |
| GET | `/api/jobs/{job_id}` | 任务详情 |
| POST | `/api/jobs/{job_id}/cancel` | 取消任务 |
| GET | `/api/progress` | 登录与视频进度聚合；`alive` 兼容字段标记为停用 |
| GET | `/api/settings` | 读设置 |
| POST | `/api/settings` | 改设置 |
| GET | `/api/env` | 运行环境 + 构建号 |
| GET | `/api/diagnose` | 环境诊断 |

### 视频任务（OpenAI 风格）

| 方法 | 路径 | 用途 |
|---|---|---|
| POST | `/v1/videos` | **提交出片任务**（multipart：prompt / input_reference / seconds / ratio）|
| GET | `/v1/videos/{video_id}` | 查任务状态（下游轮询这个）|
| GET | `/v1/videos/{video_id}/content` | 取成片 mp4（没完成给 409）|
| GET | `/v1/videos` | 任务列表 |


## 6. 你的网站要怎么对接（安全姿势）

**核心一句：token 只能放在你网站的「服务端」，绝不能写进前端 JS / 小程序 / App 里。**
放在前端 = 任何人 F12 打开 Network 面板就能看到，等于把面板权限（能删号、能跑登录队列）公开。

```
✅ 对的做法（你的网站后端转发）
   浏览器 → 你的网站后端 → (带 Bearer token) → 这个服务
   ① token 存在你后端的配置文件/环境变量里
   ② 浏览器只知道你的网站，永远看不到 token
   ③ 还能顺手做权限控制（谁能看哪些号）

❌ 错的做法（前端直连）
   浏览器 → (带 Bearer token) → 这个服务
   谁都能从源码/网络面板里把 token 拿走
```

**关于「请求头里放 token 会不会被别人看到」：**

| 场景 | 谁能看到 token |
|---|---|
| `http://` 明文（不管放 header 还是 URL） | 同一网络路径上的人（抓包/中间设备）**都能看到** → 对外必须 **HTTPS** |
| `https://`（反代加证书） | 只有你的服务器和这台服务能看到；中间只看到域名和流量大小 |
| 只在本机 / SSH 隧道内 | 出不了这台机器（最安全） |
| 放在 URL 的 `?token=` | **更差**：会进浏览器历史、nginx access log、Referer 头 —— 所以这里用的是请求头 |

反代加 HTTPS 的最小例子（Caddy，自动签证书）：

```
# Caddyfile
api.你的域名.com {
    reverse_proxy 127.0.0.1:8010
}
```

> 只要绑了 `0.0.0.0`，**token 和面板密码就是唯一门锁**。建议至少做两件事：
> ① 只放通**你网站服务器**的 IP（防火墙/安全组/Caddy 的 `@allow` 规则）；
> ② 走 HTTPS。要更严的话，可以给 token 加「只允许某些 IP」和「只读」两种限制（还没做，需要就说）。

---

## 7. 坑（都是真踩过的）

1. **不用开新端口**：导出接口和面板同端口。VPS 上改动端口只影响 `SLICE_PORT`。
2. **一定带凭据**：不带就 `401 {"error":"unauthorized","hint":"先登录，或者带上 Authorization: Bearer <token>"}`
   —— 注意这个错误格式和业务错误（`{"detail": "..."}`）**不一样**，脚本里两个字段都看一下。
3. **别在已登录的页面里验证鉴权**：实测踩过 —— 在面板页面里 `fetch` 一个导出接口，
   即使用 `credentials:'omit'`，**浏览器缓存**也可能把之前带会话时拿到的响应直接还给你，
   看起来像「鉴权失效了」，其实是从缓存来的。验证鉴权一律**从浏览器外面**打
   （curl / 脚本），或者加 `cache: 'no-store'` + cache-buster。
   （导出响应本身已经带 `Cache-Control: no-store`，CK 不会留在缓存里。）
4. **路径里的邮箱建议编码**：`@` 在路径里合法，但有些客户端/代理会折腾它；
   用 `%40` 或 `urllib.parse.quote` 更稳。
5. **下载文件名是 RFC 5987 编码的**（`filename*=utf-8''...`），自己解析响应头时要
   `unquote` 一次，否则会拿到 `%40`。
6. **「没有 CK」不是错误**（批量导出时）：它只体现在 `X-Ck-Missing` 和 zip 里的
   `_没找到 CK 的号.txt`。想严格报错就用单号接口（会返回 `404`）。
7. **导出的是文件原样字节**：别用「自己拼 JSON」的方式替代 —— 那样一旦字段有变，
   导出的东西可能导不回去。
8. **token 换了要同步**：面板上点「重新生成」后，**旧的立刻失效**，对接方要换成新的
   （否则报 401）。
9. **`403 ip_not_allowed` 不是 token 错了**：说明白名单打开着，而调用方 IP 不在名单里。
   要么把对方 IP 加进「API 白名单 IP」，要么清空它表示不限制。
   （放在本机反代后面时，看到的来源是 `127.0.0.1`，别忘了把它也加进白名单。）
10. **白名单不影响面板**：它只作用于「带 token 调用」。用 SSH 隧道看面板不会被拦。
11. **视频任务的 `id` 就是订单号**：提交返回的 `id` 要存下来 —— 轮询、取片全靠它；
    一个任务只会用**一个号**（`account_key` 字段可查），不会两个任务混到一起。
12. **`/v1/` 也回 JSON 401**（不是 303 跳转）：下游是程序，收到跳转没法办。
