# Hiro

[![CI](https://github.com/SyngUp/Hiro/actions/workflows/ci.yml/badge.svg)](https://github.com/SyngUp/Hiro/actions/workflows/ci.yml)

[English](README.md)

**纯 Python 媒体密钥获取与样本解密工具集。** 在纯 Python 环境下完成媒体链接解析、
本地设备档案管理、账号与商店会话登录以及流媒体解密输出。

## 特性概览

- **自包含 Python 包。** 链接解析、设备标识派生、容器密钥处理、媒体分片下载与
  解密链路均以 Python 实现，运行时仅依赖 `cryptography` 与 `kotone`。
- **完整命令行工作流。** 通过单一 `hiro` 入口覆盖设备管理（`hiro device`）、
  账号登录（`hiro login`）与曲目获取解密（`hiro run`）。
- **内置环境诊断。** `hiro doctor` 检查本地组件就绪状态，并支持通过 `--net`
  探测网络连通性。
- **独立模块子命令。** 提供 `identity`、`link`、`spc`、`ckc` 等子命令，可脱离
  完整在线链路单独构建或解析相关产物。

## 安装

需要 Python 3.10+、`git`、`cryptography>=41.0`、`httpx[http2]>=0.27` 与 `kotone`
（`kotone` 不在 PyPI 上，通过 PEP 508 Git 直接引用从 `https://github.com/SyngUp/Kotone.git`
自动拉取安装，需要本机可用 `git` 及 `SyngUp/Kotone` 仓库访问权限）。

```bash
python -m venv .venv
# Windows PowerShell（安装时自动从 Git 拉取 kotone）
.venv\Scripts\python.exe -m pip install -e .
# Linux / macOS
.venv/bin/python -m pip install -e .
```

如使用 `--no-deps` 安装离线 wheel 或需提前单独安装 `kotone`：

```bash
pip install git+https://github.com/SyngUp/Kotone.git
```

可选加速 AES 与系统证书信任依赖：

```bash
pip install -e ".[fast-aes,system-ca]"
```

验证安装：

```bash
hiro --version
python -m hiro --help
```

版本变更见 [`CHANGELOG.md`](CHANGELOG.md)，最小 Python 公开 API 示例脚本见 [`examples/`](examples/)（`single_track.py`、`album_batch.py`、`session_check.py`）。

## 快速上手

### 1. 检查本地环境

```bash
hiro doctor
```

`hiro run` 在缺证书时会自动拉取并缓存 FPS 证书包到 `state/fps_cert.der`（或 `<state>/fps_cert.der`），
无需手工放置；如需使用本地自定义证书，可通过 `--cert <path>` 显式覆盖。本仓库不随附任何证书或账号凭据。

### 2. 创建或检查设备档案

在 `state/`（或 `--state <dir>` 指定目录）创建本地设备档案、列举或校验其完整性，
并可查询或解绑账号远端设备槽位（用于排查和解除 `3058` 槽位已满上限）：

```bash
hiro device new --username you@example.com
hiro device list
hiro device verify

# 查询账号已绑定的远端设备槽位（建议配合新鲜登录态；默认输出脱敏 GUID 摘要）
hiro device slots --state state/store_dev --email you@example.com --password-file pw.txt

# 预演或解绑可移除的远端槽位（--remote + --dry-run 预演，确认移除需加 --yes）
hiro device unbind --remote --index 9 --dry-run --state state/store_dev --email you@example.com --password-file pw.txt
hiro device unbind --remote --guid <slot-guid-or-prefix> --yes --state state/store_dev --email you@example.com --password-file pw.txt
```

### 3. 登录并生成会话

**默认路径（密码直连 Android native，无需主设备 GSA 档案）：**

```bash
hiro login --email you@example.com --store-state state/store_dev --state state --password-file pw.txt --two-factor file:code.txt
```

`hiro login` 默认采用密码直连 Android native（`--no-pet` 保留为兼容别名），使用完整 111B
`guid` 直接签发 Android 域 `session.json`。已登记的商店设备可 0 次 2FA 直出会话；
新设备收到 `-22947` 挑战后会自动提示输入 6 位验证码并以 `attempt=2` 完成验证。
省略 `--password-file` 时通过终端安全提示输入密码；省略 `--two-factor` 时改为交互式输码。

**可选加速（GSA + PET，需主设备档案，适用于免 2FA 加速或新设备批量场景）：**

```bash
hiro login --use-pet --email you@example.com --platform auto --state state/gsa --store-state state/store_dev --password-file pw.txt
```

### 4. 获取密钥并解密输出

**单曲下载：**

```bash
hiro run "<song-link>" --quality alac -o out.m4a
```

**专辑、歌单与批量下载：** 支持直接传入专辑或歌单链接、多个 URL，或 `--batch-file <urls.txt>`
清单文件（每行一个 URL，自动忽略空行与 `#` 注释）。使用 `-o <dir>` 指定输出目录（默认 `out/`，
默认按 `{artist} - {title}` 模板命名，元数据缺失时回退 `<adamId>.m4a`），并可通过 `--tracks` 选择 1-based 曲目子集。
下载完成的 `.m4a` 文件会自动执行纯 Python MP4 标签写入（标题/艺人/专辑/曲目号/碟片号/发行日期/流派/作曲）、
封面图片（JPEG/PNG）嵌入与 faststart 重封装（`moov` 前置至 `mdat` 之前）。`--quality` 仅接受枚举值
`alac`、`hi-res`、`atmos`、`ac3`、`aac`、`auto`（非法档位在联网前即清晰报错）。对 `music-video` 链接与 Classic 非分片资产（`sinf2` + `.m4v`/`.m4p`），Hiro 自动调用内置纯 Python Classic `sinf2` VM 推导视频/音频/字幕密钥、校验分段 MD5、完成非分片多轨解密（视频偏移 16 / 步长 512 / 块 32 连续 CBC，音频/字幕整样本 CBC）与盒修补（`drms`→`mp4a`、`drmi`→`avc1`、`sinf`→`free`），支持 `--video-quality best|1080p|720p|480p|sd`（别名 `hdmv`/`sdmv`）选择清晰度。
TTML 歌词默认通过 `apiToken` → `createMusicToken` 令牌链自动获取并缓存 `Media-User-Token` 至 `session.json`（`--lyrics` 默认开启，可用 `--no-lyrics` 关闭；`hiro session show` 仅输出脱敏状态），写入 `©lyr`；无歌词曲目标注 `unavailable` 跳过，令牌不可用时自动跳过不阻塞主流程。批量中单曲失败不会中断整批，
默认输出简洁人类可读完成摘要（传入 `--json` 时输出包含 `succeeded` / `failed` 清单的完整 JSON），并在存在失败项时返回非零退出码。

```bash
# 下载整张专辑/歌单，或通过 --tracks 选择子集
hiro run "<album-or-playlist-link>" --quality alac --tracks 1,3,5-7 -o downloads/

# 多 URL 与清单文件批量下载
hiro run "<url-1>" "<url-2>" --batch-file urls.txt --quality alac -o downloads/
```

首次运行时会自动拉取并缓存 FPS 证书至 `<state>/fps_cert.der`；如需显式指定状态目录、会话文件或覆盖本地证书路径：

```bash
hiro run "<media-link>" \
  --quality alac \
  --state state \
  --session state/session.json \
  --cert /path/to/custom_fps_cert.der \
  -o out.m4a
```

**分片并发下载与会话过期自动重登：** 分片拉取默认使用 4 并发线程池（`--concurrency 1`–`8` 可调），
支持幂等 Range 分片失败重试，并按片号顺序重组写入 `.part` 原子提交。若运行过程中检测到会话失效
（HTTP 401 或特定 `failureType`），默认输出清晰报错与一键 `hiro login` 指引；传入 `--relogin --email <email>`
并配合 `--password-file <path>`（或交互式终端输入密码，密码绝不缓存或落盘）可自动重登一次并继续下载：

```bash
hiro run "<song-link>" --quality alac --concurrency 4 --relogin --email <email> --password-file password.txt -o out.m4a
```

**订阅预检与产物一致性校验：** 在发起 `subPlaybackDispatch` 之前，`hiro run` 会执行轻量订阅预检
（优先读取 `session.json` 中脱敏保存的 `subscriptionStatus` 实现 0 额外请求，缺失时轻量探测订阅状态/
`account-flags` 端点），若账号无有效订阅、已过期或状态受限则提前中止并给出清晰报错（区别于 `3058` / `5113`），
可通过 `--skip-precheck` 跳过。下载解密完成后，Hiro 会以纯 Python 检查输出 MP4/M4A 的实际时长、采样率与大小，
与 dispatch/catalog/清单声明比对，存在显著偏差时输出告警而不删除已落盘文件。

**订阅租约生命周期（Python API 与批量模式）：** `hiro.subplayback` 提供
`lease_start`（`sync_type=308` JSON `lease-start`）、`lease_renew`（`lease-renew`，可选传 `salableAdamId`）
与 `lease_stop`（幂等本地租约与 keybag 状态清理；经协议实证服务端无远端 `lease-stop` HTTP 动作）。
`Runtime.run(..., lease=True)` 与 `Runtime.run_batch(..., lease=True)` 可在单曲/批量下载中自动执行
`start → 逐曲（临期自动 renew）→ finally stop`，异常中断也会确定性释放本地租约状态。

## CLI 参考

| 命令 | 用途 |
|---|---|
| `hiro run [url ...]` | 解析单曲、专辑、歌单或批量链接（`--batch-file`、`--tracks 1,3,5-7`）、支持仅解析规划不下载（`--dry-run`）与列出可用流变体后退出（`--list-variants`）、发起前执行轻量订阅预检（可 `--skip-precheck` 跳过）、缺证书时自动拉取缓存、获取密钥、并发拉取分片（`--concurrency 1-8`，默认 `4`）、会话过期时给出重登指引或可选自动重登（`--relogin --email` + `--password-file`/交互输入，不缓存密码）、自动交换并缓存 `Media-User-Token`（`--lyrics`/`--no-lyrics`）写入 TTML `©lyr`、输出含 MP4 标签/封面与 faststart 的解密媒体并校验产物时长/采样率/大小（`--quality alac|hi-res|atmos|ac3|aac|auto`、`-o/--out` 文件或目录、`--overwrite`、`--state`、`--store-state`、`--session`、`--cert`、`--timeout`、`--retries`）。 |
| `hiro login` | 登录账号并保存可复用会话文件（默认密码直连，可选 `--use-pet` 经 GSA PET 加速、`--no-pet` 兼容别名、`--email`、`--platform auto|android|macos`、`--password-file`、`--two-factor`、`--state`、`--store-state`、`--session-out`、`--timeout`、`--retries`）。 |
| `hiro device <subcmd>` | 管理本地设备目录（`new`、`import`、`list`、`show`、`verify`、`export`、`remove`）与账号远端设备槽位（`slots`、`unbind --remote`，支持 `--email`/`--password-file` 现场认证、`--dry-run` 预演与 `--yes` 确认，用于排查/解除 `3058`）。 |
| `hiro session <subcmd>` | 查看本地 `session.json` 脱敏摘要（`show`：storefront、GUID 形态、cookie 数量与域，零凭据值输出）或在线轻量验证会话有效性（`check`：`<=2` 次请求，支持 `--session`、`--state`、`--store-state`、`--timeout`、`--retries`）。 |
| `hiro doctor` | 检查本地能力就绪状态；`--state <dir>` / `--cert <path>` 检查工作区就绪；`--net` 探测五个远端端点（bag、GSA lookup、AMP web、播放主机、证书 CDN；支持 `--timeout`、`--retries`）。 |
| `hiro identity` | 根据 `--username` 或 `--android-id` 离线派生设备标识。 |
| `hiro link <url>` | 解析媒体链接中的资源标识。 |
| `hiro spc` | 构建 SPC v2 请求消息与会话材料（`--cert`、`--key-uri`、`--adam-id`、`-o/--out`）。 |
| `hiro ckc` | 使用已保存的 SPC 材料解包 CKC 载荷（`--ckc`、`--materials`）。 |
| `hiro classic <subcmd>` | 离线 Classic `sinf2` VM 密钥推导（`derive --sinf2 <file> --track audio\|video\|subtitle`）与非分片 `.m4p`/`.m4v`/`.mp4` 多轨解密（`decrypt <in> -o <out>`，支持 `--keys-json`、`--<track>-sinf2` 或 `--<track>-key/--<track>-iv`）。 |

联网命令（`run`、`login`、`session check`、`doctor --net`、`device new`、`device import`、`device slots`、`device unbind`）
均支持 `--proxy <url>`、`--cacert <pem>` 与 `--insecure` 选项；
`run`、`login`、`session check`、`doctor`、`device slots`、`device unbind` 另支持 `--timeout <秒>` 与 `--retries <次数>`。

所有命令均支持全局输出与日志选项（过程日志统一输出至 `stderr`，`stdout` 仅输出最终结果）：
- **输出策略（`--json`）：** 操作型命令（`run`、`login`、`spc`、`ckc`、`classic derive`/`decrypt`、
  `device new`/`import`/`remove`/`unbind`）默认向 `stdout` 输出简洁的人类可读摘要；传入 `--json` 时
  输出完整结构化 JSON。查询型命令（`identity`、`link`、`doctor`、`session show`/`check`、
  `device list`/`show`/`verify`/`export`/`slots`、`run --dry-run`、`run --list-variants`、
  `device unbind --dry-run`）保持默认输出 JSON。
- **日志级别（`-v`/`--verbose`、`-q`/`--quiet`）：** 默认输出简洁单行阶段进度（`INFO`）；
  `-v`/`--verbose` 开启 `DEBUG` 并显示脱敏后的逐请求 HTTP 摘要；`-q`/`--quiet` 静默进度与人类可读
  完成摘要，仅保留错误输出（脚本场景可组合 `-q --json` 获取纯净 JSON）。

### 全局配置文件（`hiro.toml`）

Hiro 会自动读取当前工作目录下的 `./hiro.toml`（若存在），也可通过 `--config <path>`
显式指定 TOML 配置文件（支持全局或各子命令位置；`spc` 子命令自身的 `--config` 仍表示
十六进制设备配置 ID，与 `spc` 联用时请将 `--config <file>` 写在 `spc` 之前）。
命令行显式传入的参数始终优先于配置文件。

```toml
# 全局默认项（可直接写在顶层，或放在 [defaults] / [network] 段）
state = "state"
store-state = "state/store"
quality = "alac"
concurrency = 4
proxy = "http://127.0.0.1:7890"
cacert = "certs/ca.pem"
timeout = 30.0
retries = 2

# 按子命令覆盖（[run]、[login]、[doctor]、[session]、[device]）
[run]
lyrics = true
name-template = "{track:02d} - {title}"
```

执行 `hiro <command> --help` 可查看完整参数说明。

## 目录结构

```text
Hiro/
  hiro/             核心 Python 包（CLI、运行时、媒体/密钥链路与认证子包）
  tests/            单元测试套件
  examples/         最小 Python 公开 API 示例脚本
  dev/              开发文档、历史任务记录与内部工程工具
  pyproject.toml    包元数据与 CLI 入口定义
  README.md         英文说明文档
  README.zh-CN.md   中文说明文档
  LICENSE           GNU AGPL v3.0 协议全文
```

## 使用边界

本工具仅处理你自行提供的输入、证书与账号凭据。请妥善保管本地状态目录
（`state/`、`device.json`、`session.json`、密码文件等），切勿提交至版本库。
你是否有权访问或处理特定媒体流取决于所在地区法律及相关服务条款。

## 开发

开发环境搭建、单测跑法与仓库内部资料索引请参阅 [`dev/README.md`](dev/README.md)
与 [`dev/DEVELOPMENT.md`](dev/DEVELOPMENT.md)。

CI 在 Python 3.11–3.13 矩阵上运行 `python -m unittest discover -s tests -t .`（安装测试与构建依赖：`pip install -e ".[dev]"`），并通过 `python -m build` 构建 wheel/sdist 产物。

## 许可协议

GNU Affero General Public License v3.0（`AGPL-3.0-only`）—— 详见 [`LICENSE`](LICENSE)。
