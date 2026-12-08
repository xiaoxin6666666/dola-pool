# AGENTS.md · 给任何 AI 编程助手的入口

> **这个文件就是「项目全貌」。** 你（任何 harness / 任何模型）接手这个仓库时，先读它，
> 再按第 2 节去读另外 3 个文件，就有完成工作所需的全部上下文 —— 不需要先跑一遍去猜。
>
> 技术栈：Python 3.13 + FastAPI + Pydantic + patchright/playwright（驱动**真 Edge/Chrome**）
> + 单文件前端 `app/web/index.html`（内联 CSS/JS，无构建步骤）。Windows 机器上跑。

---

## 1. 这个项目是什么

**dola 账号池 + 异步视频任务**：一个本地 Web 面板 + 后台流水线，干两件事：

1. **登录 Google/Facebook → 换 dola 的 CK**：用录入的账号密码，开**无痕真浏览器**自动登录
   Google，然后在**同一个窗口**里新开标签登 dola（dola 用 Google SSO），把 dola 的
   cookie（`sessionid`）存成 **CK 文件**，供下游按号取用。
2. **出片线**：把号池包成 OpenAI/Ark 兼容的视频接口（`/v1/videos*`），带占号/额度/防串。

> 这个版本**不包含**「自动买号 / 商城对接」那一套（源码里没有 `mall.py`，也没有
> `/api/mall*`、`/api/farm*` 路由）。号从哪来由你自己决定：面板导入、或你写脚本调
> `POST /api/accounts/import` 灌进来。

面板：① 导入/排队登录 · ② 任务进度 · ③ 账号池 · ④ 设置 · ⑤ 脸书账号库 · 说明。
左侧导航切换，一次只显示一块（`body[data-pane]` 控制）。

---

## 2. 开工前**必须**读的 3 个文件（按顺序）

| 文件 | 为什么 |
|---|---|
| `记忆库/本项目运行不变量.md` | **硬约束与回归教训**（无痕、测活已停用、同账号互斥、门禁/打包一致性…）。违反它 = 直接出错 |
| `API.md` | 对外接口契约（含「5. 完整路由索引」，**新增路由必须补进这张表**，门禁会查） |
| `check_patch.py`（跑一遍比读更快） | **394 条自动检查**，就是这个项目的“验收标准”。它绿 = 没把老功能弄坏 |

上表的 `记忆库/本项目运行不变量.md` 就是唯一的“必读”文档；其余设计讨论留在开发分支，不随源码发布。

---

## 3. 代码地图（`app/`）

| 文件 | 职责 |
|---|---|
| `main.py` | FastAPI 全部路由 + 登录队列 + 后台循环（含各种自愈哨兵）+ 构建号 |
| `login_flow.py` | **真浏览器自动化**：启动无痕浏览器、CDP 接管、Google/Facebook 登录、多语言按钮词表、2FA 自动填、页面卡住/崩溃识别、dola 注入 |
| `accounts.py` | 账号文件夹模型：`app/accounts/<安全名>/`（档案/CK/历史/profile 缓存），**CK 文件命名**，profile 缓存清理 |
| `config.py` | 路径、常量、**`DEFAULT_SETTINGS` + `INT_LIMITS`**（设置项的范围/类型白名单）、`save_settings()` |
| `fb_pool.py` | 脸书账号库（UID/密码/2FA/Cookie/Token 单独存一份，交割不删） |
| `busy.py` | **同账号互斥锁**（登录/出片都走它） |
| `video.py` / `video_runner.py` | 出片线：占号、额度、`/v1/videos*` 兼容接口 |
| `auth.py` | 面板登录会话 |
| `cookie_parse.py` / `captcha.py` | cookie 解析 / 验证码辅助 |
| `web/index.html` | **整个面板**（HTML+CSS+JS 单文件，约 5000 行）。改它之后必须跑 `.tmp/check_index_js3.py` |

数据都在 `app/`：`settings.json`（含对外 API Token，**不进 zip**）、`accounts/`、
`profiles/`、`shots/`、`captured/`、`auth.json`。

---

## 4. 怎么跑 / 怎么验证

```powershell
# 解释器（已装好依赖的虚拟环境）
<项目目录>\.venv\Scripts\python.exe

# 跑起来（面板默认 127.0.0.1:8010；对外用 start-public.cmd 绑 0.0.0.0）
start.cmd / stop.cmd / restart.cmd      # 另有一堆 *-slice.ps1 是分步脚本

# ★ 改完代码必须做的三件事
.venv\Scripts\python.exe check_patch.py        # 全量门禁（394 条），要看到 GATE_EXIT=0 bad_count=0
.venv\Scripts\python.exe .tmp\check_index_js3.py   # 改了 index.html 就必须跑（语法/onclick/元素 id）
.venv\Scripts\python.exe pack_for_vps.py       # 打包，会打印**构建号**；面板「构建：」要和它一致
```

`.tmp/` 里是门禁辅助与回归探针：`check_index_js3.py`（前端门禁）、`gate_stability.py`（连跑 3 遍验稳定）、`probe_stuck_resume.py` / `probe_google_reject.py`（卡死跳号 / 死号跳过）。

> **Windows 上的工具坑**：`run_in_terminal` 经常无输出/吃引号；优先用
> `create_and_run_task`（标签带版本号，否则会复用旧命令）。`.ps1` 只能是 ASCII。

---

## 5. 用户红线（**不许自作主张改**）

1. **对外 API 契约不能变，也不要新增 `/api` 路由**。要加能力就在**老接口上加可选字段**
   （例：登录间隔 = `POST /api/settings` 传 `{"login_interval_sec": 25}`）。
2. **CK 文件名 = 面板上的号名**（`f…` / `g…`），命名必须发生在**保存阶段**；
   老的 `dola.ck.json` 仍要能读（三种 key 形式：邮箱 / 目录名 / 面板名 都要算出同一个名字）。
3. **浏览器全程无痕**（`INCOGNITO=True`，`--inprivate/--incognito`）；别恢复 profile 里的持久 cookie。
4. **测活已停用**，别恢复测活线程/按钮/设置。
5. **队列被叫停时不能强杀正在跑的登录**，但还排在 `EXECUTOR` 队列里的必须 `future.cancel()`。
6. **同账号互斥**：任何登录/出片入口都要 `busy.acquire`，`finally` 里 release。
7. **新设置项必须同时进 `DEFAULT_SETTINGS` 和 `INT_LIMITS`** —— `_clamp_settings()` 是“按类型清单
   重建”的，只加前者会被**默认值静默覆盖**（用户填 5 秒，存下来变 30 秒，踩过）。
8. UI 只改外观时：**保留所有 DOM id / onclick / API 调用**，别动行为。

---

## 6. 已知的结构性风险 + 现在靠什么自愈

| 风险 | 现在的兜底 |
|---|---|
| 线程挂在 Playwright CDP 调用上（`session.send()` **没有超时参数**） | `_login_stuck_tick()`：**15 分钟没进展**才判失败（消息带「卡在」→ 可重试）；判之前先 `_close_browsers_for()` **关掉那个号的浏览器**，再放占号锁 + **换掉整个 `EXECUTOR`**，然后 `_resubmit_queued_jobs()` 把还排队中的号重排进新池（旧提交 attempt 对不上自动让位）。**排队中的号永远不因“没进展”被判失败**。后台 45 秒跑一次，`GET /api/progress` 里也顺手跑 |
| 后台任务死了但状态还写 running | 看 future 有没有结束（`done()`），**不猜原因** |
| 临时故障（加载出错/空白页/掉线/CDP `Connection closed`…） | `_TRANSIENT_FAIL_MARKERS` + `POOL_RETRY`：自动重试最多 3 次 |
| Google 回「无法登录 / 登录设置不符合组织两步验证政策」这类**死号** | 判死号：当场关窗口、`needs_human=False`、**不自动重试**、不算“等人工”，队列立刻换下一个（`_HARD_FAIL_MARKERS`） |
| HTML 里出现 `</script>` | 会把整页 JS 从那里截断，`php -l`/`node --check` 都查不出来 → 改 `index.html` 后必须跑 `check_index_js3.py` |

---

## 7. 验证方法论（这个项目最值钱的经验，别退化成“跑绿就算对”）

- **门禁必须能证伪**：新加的检查要先喂一个**故意坏的输入**，确认它会变红；否则等于没写。
- **证明测到的是新代码**：探针要打印**加载的文件路径 + mtime**（同步/缓存会让你测到旧文件还以为通过）。
- **看像素，不看 DOM 文本**：说“渲染正常”之前必须截图；量坐标/高度，别只看 innerHTML。
- **截图可能是旧帧**：内置浏览器标签页被遮挡时 `screenshot` 返回上次绘制的画面。可靠组合：
  `setViewportSize` → `reload()` → 等 ~2s → `screenshot({fullPage:true})`。
- **别用固定 sleep 断言**：后台标签页的定时器会被节流，改用轮询等待。
- **涉及 `settings.json` 的探针**：先备份字节，跑完还原并比对。

---

## 8. 跟这个用户沟通的方式

- 中文、**短**、先给结论/构建号，再给必要细节；不要长篇铺垫。
- 他明确说过的事**照做**（“全程全自动”“语言不固定”“api 不动”“文件名要那个名字”）；不确定就先问一句，别猜着改。
- 改完要报告：**门禁多少项全绿 + 构建号 + 要不要重启/覆盖**。
- 花钱/删号/删数据这类动作，**必须他点**；你不代他做。

---

## 9. 换机器 / 换 harness 的交接清单

1. 拷整个仓库（**别拷** `vps-pack-*.zip` 里没有的东西：`app/settings.json` 含对外 API Token、
   `app/accounts/`、`app/profiles/`、`app/auth.json` 都是本机凭据，按需单独拷、别进 git/压缩包）。
2. 装 Python 3.13 + `pip install -r app/requirements.txt`（要离线就在旧机器
   `pip download -r app/requirements.txt -d wheels\` 再 `--no-index --find-links wheels`；
   ⚠️ `app/vendor/` 里只有出片用的 `dola-kit.js`，**没有 Python 离线包**）。
   浏览器用 `patchright install` 或系统 Edge/Chrome，并用 `SLICE_BROWSER_PATH` 指向它
   （`run-slice.ps1` / `restart-slice.ps1` 会自动探测，别直接手敲 uvicorn）。
3. 起来后先跑 `check_patch.py` 确认环境 OK（**394 项**全绿，`GATE_EXIT=0`），再动业务代码。
4. 让新 harness **先读这个文件**，再读第 2 节那三份。一句话指令可以直接粘：

```
请先完整读仓库根目录的 AGENTS.md，再读 记忆库/本项目运行不变量.md 和 API.md，
然后跑一遍 check_patch.py 看基线是否全绿。之后所有改动都要：
① 不改对外 API 契约、不新增 /api 路由；② 改完跑 check_patch.py +
（如动了前端）.tmp/check_index_js3.py；③ 最后用 pack_for_vps.py 打包并报告构建号。
```
