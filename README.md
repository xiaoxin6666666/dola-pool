# Dola 账号池 + 异步视频任务（开源版） <a href="https://www.mxlg.cn">AI视频生成官网交流地</a>
该项目需一台windos服务器服务器购买👉
<a href="https://www.rainyun.com/MTMyNDYxNw==_">服务器购买</a>
<a href="https://www.rainyun.com/MTMyNDYxNw==_">住宅IP服务器</a>
一个跑在自己电脑 / VPS 上的**本地 Web 面板 + 后台流水线**：把 dola 账号的登录态（CK）批量化地
拿下来、管起来，并对外提供一套 **OpenAI / 火山 Ark 风格**的视频生成接口。

>
> 接手改代码前先读 [`AGENTS.md`](./AGENTS.md)：项目全貌、硬约束、验证方式、哪些东西不许碰。

---

## 它做什么

| 能力 | 说明 |
|---|---|
| **登录 Google / Facebook → 换 dola CK** | 用录入的账号密码，开**系统真 Chrome/Edge 的无痕窗口**自动登录 Google，然后在**同一个窗口**新开标签登 dola（Google SSO），把 dola 的 `sessionid` 存成 CK 文件 |
| **号池管理** | 一个号一个文件夹（档案 / CK / 登录历史 / profile 缓存）；CK 文件名 = 面板上那个名字（`g…` / `f…`），老的 `dola.ck.json` 也认 |
| **CK 导出 / 交割** | 单个导出、批量打 zip；带 token 调用默认「取走即删」（本地不再留，避免两边同时用一个号） |
| **出片线** | `POST /v1/videos` → `GET /v1/videos/{id}` 轮询 → `/content` 取 mp4；带占号、额度、时长核对、拼图验证码处理 |
| **对外接入** | 面板 cookie，或长期 `Authorization: Bearer <token>`（可只放行白名单 IP） |
| **自愈** | 页面空白/加载出错/崩溃页自动重开；浏览器卡死 15 分钟自动关窗口、跳过这个号继续下一个；Google 判死号当场跳过 |

面板四块：① 导入 / 排队登录 · ② 任务进度 · ③ 账号池 · ④ 设置（另有脸书账号库、说明页）。

---

## 环境要求

- **Windows 10 / 11**（脚本是 `.cmd` + PowerShell 5.1；`.ps1` 一律纯 ASCII）
- **Python 3.13**（装的时候勾上 *Add python.exe to PATH*）
- **系统里的真 Chrome 或 Edge** —— 必须有。Playwright 自带的 Chromium 会被 Google 判成
  「不安全的浏览器」直接拒绝登录（连人工登录都过不去）
- 能访问 Google / dola.com；dola 对出口 IP 敏感（**日/韩出口**通常可用）

依赖只有 6 个，写在 `app/requirements.txt`：`fastapi` `uvicorn[standard]` `patchright`
`python-multipart` `pillow` `numpy`。

---

## 快速开始

```powershell
# 首次：建 .venv + 装依赖 + 启动（面板 http://127.0.0.1:8010）
start.cmd

# 以后每次启动
restart.cmd
```

- 面板账号密码：首次启动随机生成，写在 `app\auth.txt`（也可用环境变量 `SLICE_USER` / `SLICE_PASS` 固定）
- 想给别的机器访问：`start-public.cmd`（绑 `0.0.0.0:8010`，记得放通防火墙 / 安全组 TCP 8010）
- 收工：`stop.cmd`；**连程序开出来的浏览器一起关**用 `stop-all.cmd`（只关我们自己开的窗口，不碰你日常用的浏览器）
- 只体检不启动：`check-only.cmd`
- 换 IP 后想确认 dola CK 还认不认：`check-ip.cmd`

> 直接用 `uvicorn main:app` 手敲启动**不行**：`run-slice.ps1` / `restart-slice.ps1` 会替你设好
> `SLICE_BROWSER_PATH`（真浏览器路径）；手敲起服务时它是空的，登录必然失败。

---

## 目录

```
app\                后端（FastAPI）
  main.py           全部路由 + 登录队列 + 后台自愈哨兵 + 构建号
  login_flow.py     真浏览器自动化（无痕启动 / CDP 接管 / Google & Facebook 登录 / 页面救火）
  accounts.py       账号文件夹模型、CK 命名、profile 缓存清理
  config.py         路径 / 常量 / DEFAULT_SETTINGS + INT_LIMITS
  busy.py           同账号互斥锁（登录 / 出片 / 测活共用）
  video.py video_runner.py   出片线：占号、额度、/v1/videos*
  fb_pool.py        脸书账号库（交割不删，可循环复用）
  captcha.py cookie_parse.py auth.py
  web\index.html    整个面板（HTML+CSS+JS 单文件，无构建步骤）
check_patch.py      门禁（**394 条**自动检查）= 这个项目的验收标准
pack_for_vps.py     打部署包（会打印构建号）
.tmp\               探针 / 门禁辅助脚本
记忆库\             设计来源与踩坑记录（含「本项目运行不变量」，改代码前必读）
API.md              接口契约（含完整路由索引）
对接文档-*.md        给对接方的三份（总览 / 出片 API / 取号 API）
```

---

## 验证（改完代码必须跑）

```powershell
# ① 门禁：394 项全绿，必须看到 GATE_EXIT=0 bad_count=0（约 1~2 分钟）
.venv\Scripts\python.exe check_patch.py

# ② 改了 app\web\index.html 就必须跑（语法 / onclick / 元素 id）
.venv\Scripts\python.exe .tmp\check_index_js3.py

# ③ 打部署包，会打印**构建号**；面板「构建：」要和它一致
.venv\Scripts\python.exe pack_for_vps.py
```

**新增门禁必须能证伪**：先把代码故意改坏，确认新检查会变红，再改回来 —— 否则等于没写。

---

## 配置

设置存在 `app\settings.json`（每台机器一份，**不进包、不进 git**），面板 ④ 设置里可视化修改：

| 键 | 默认 | 说明 |
|---|---|---|
| `video_concurrency` | 2 | 同时跑几个出片任务（1~10） |
| `login_interval_sec` | 25 | 两个号之间至少隔多少秒（0 = 不歇；连着跑会把机器压住） |
| `pool_auto_run` | true | 池子里「还没登录好」的号自动排队跑 |
| `ck_take_delete_account` | true | 带 token 取号时连账号文件夹一起删（交割） |
| `api_allow_ips` | 空 | 只允许这些 IP 用 token（留空 = 不限制；支持 `1.2.3.4` / `192.168.1.*` / CIDR） |
| `fb_reuse_enabled` / `fb_reuse_days` | true / 7 | 脸书号到期自动复用再登 dola |

环境变量（`app/config.py` / `app/main.py` / 启动脚本里读）：`SLICE_PORT`（8010）、`SLICE_HOST`、`SLICE_BROWSER_PATH`、
`SLICE_HEADLESS`（默认 0 = 有头）、`SLICE_LOGIN_TIMEOUT`（900 秒）、
`SLICE_PROFILE_ROOT` / `SLICE_SHOT_DIR` / `SLICE_CAPTURE_DIR`、`SLICE_DOLA_HOME`、
`SLICE_USER` / `SLICE_PASS`、`SLICE_TRUST_PROXY`。

---

## 接口

- 全量参考：[`API.md`](./API.md)（含「5. 完整路由索引」）
- 给对接方看的三份：[`对接文档-总览.md`](./对接文档-总览.md)、
  [`对接文档-出片API.md`](./对接文档-出片API.md)、[`对接文档-取号API.md`](./对接文档-取号API.md)

出片三步：

```bash
BASE=http://127.0.0.1:8010
TOKEN=<面板 ④ 设置里那个 token>

ID=$(curl -s -H "Authorization: Bearer $TOKEN" \
  -F 'prompt=一只戴墨镜的柴犬在沙滩上滑板' -F 'seconds=10' -F 'ratio=21:9' \
  "$BASE/v1/videos" | python -c "import sys,json;print(json.load(sys.stdin)['id'])")

curl -s -H "Authorization: Bearer $TOKEN" "$BASE/v1/videos/$ID"          # 轮询
curl -s -H "Authorization: Bearer $TOKEN" -o out.mp4 "$BASE/v1/videos/$ID/content"
```

---

## 数据与凭据（**重要**）

下面这些都是**本机凭据**，`.gitignore` 已经排掉，永远不要提交 / 打进公开包：

```
app/settings.json        对外 API Token、白名单、各项设置
app/accounts/            每个号的密码、Google/dola CK、登录历史
app/fb_accounts.json     脸书账号库（明文密码 + 2FA 密钥 + Cookie）
app/auth.json  auth.txt  面板登录会话 / 面板密码
app/captured/  app/profiles/  app/shots/  app/videos/   运行期产物
```

---

## 已知限制（都是实测踩过的）

- **卡死阈值 15 分钟**：`LOGIN_STUCK_SEC = 900`。浏览器卡死时不会立刻跳号，要等这个时间；
  想更快就把它做成设置项（记得同时进 `DEFAULT_SETTINGS` 和 `INT_LIMITS`）。
- **必须有桌面会话**：真浏览器是「有头」跑的。VPS 上用 RDP 保持一个会话；断开用 `tscon`
  把会话转回控制台，**不要注销**。
- **Google CK 是分钟级**：导出后要立刻用；长期凭据是 dola 的 CK（cookie 声明约 60 天）。
- **换出口 IP 后要重新验证**：dola 的风控按 IP 判。
- **测活功能已停用**：手动测活接口返回 HTTP 410，面板保留「清掉误判的失效标记」按钮。
- **死号救不回来**：Google 回「无法登录 / 登录设置不符合组织两步验证政策」属于账号侧策略，
  程序只会跳过它，不会反复重试。

---

## 贡献 / 许可

- 改动前请先读 [`AGENTS.md`](./AGENTS.md) 和 [`记忆库/本项目运行不变量.md`](./记忆库/本项目运行不变量.md)，
  并保证 `check_patch.py` 全绿。
- 许可证：**待作者填写**（尚未附加 LICENSE 文件）。
