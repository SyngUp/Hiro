# Hiro

[![CI](https://github.com/SyngUp/Hiro/actions/workflows/ci.yml/badge.svg)](https://github.com/SyngUp/Hiro/actions/workflows/ci.yml)

[English](README.md) | 简体中文

Hiro 是一款纯 Python 实现的命令行工具，用于通过 Apple Music 订阅账号，将单曲、专辑、歌单、音乐视频及直播电台保存为本地可播放的音频或视频文件。

项目名来自 [Hiro Shinosawa (篠澤広)](https://bangumi.tv/character/153582)

> **使用声明：** 本工具仅用于用户在个人合法订阅账号权限范围内对授权媒体内容进行本地保存。使用本工具时，应自行遵守 Apple 服务条款及相关适用法律法规。

## 功能特性

- **多类型媒体下载**：支持单曲、专辑、歌单与音乐视频链接，支持同时传入多个链接以及通过清单文件批量处理。
- **多档位音频质量**：支持 ALAC 无损（默认）、Hi-Res 无损、Dolby Atmos、AC3 与 AAC。
- **音乐视频下载**：支持多档清晰度选择，保留音频、视频及字幕多轨道。
- **直播电台录制**：支持按电台标识符或链接指定录制时长，输出为本地音频文件。
- **完整元数据与歌词**：自动写入标题、艺人、专辑、曲目编号等标准标签，嵌入封面图像及同步歌词（适用于提供歌词的曲目）。
- **标准流式封装**：默认对 M4A 输出执行流式优化（faststart），兼容主流本地媒体播放器。

## 功能索引

- [安装与环境检查](#安装)
- [创建设备与登录](#快速上手)
- [下载与预演](#下载)
- [上传本地音频与生成指纹包](#上传本地音频)
- [查看会话、备份设备与恢复](#会话管理与设备管理)
- [配置文件](#配置文件)、[故障排查](#故障排查)与[命令参考](#命令参考)

## 安装

先安装 Python 3.11 及以上版本和 Git，安装后重新打开终端。依次执行 `python --version`、`python -m pip --version`、`git --version`。如果找不到命令，请启用安装器的 PATH 选项，或把安装位置加入 PATH。Windows 也可在下列命令中用 `py -3.11`（或已安装的更新版本）代替 `python`。

建议使用独立虚拟环境：

```bash
python -m venv .venv
# macOS/Linux：source .venv/bin/activate
# Windows PowerShell：.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install git+https://github.com/SyngUp/Hiro.git
```

仓库安装和一个 Python 依赖需要 Git。`pip` 会安装 Python 依赖，但不会安装 `ffmpeg`、`ffprobe` 等外部程序。帮助、会话摘要、登录和普通内置媒体处理不需要它们；通用音频解码、上传转码或指纹提取通常需要把这两个程序加入 PATH。`--muxer auto` 可使用 ffmpeg 回退，`--ffmpeg-verify` 会请求外部解码检查。需要时执行 `ffmpeg -version` 和 `ffprobe -version` 确认。

安装完成后，检查版本与本地运行环境：

```bash
hiro --version
hiro doctor
```

`hiro doctor` 检查本地运行环境；附加 `--net` 可同时按所给代理、CA、TLS 校验和超时设置探测远端端点，也可同时使用 `--selftest`。加上 `--strict` 后，就绪条件或所选检查失败时退出码为 1；默认报告模式即使包含失败项也退出 0。

## 快速上手

首次使用需依次完成设备身份初始化、账号登录与媒体下载三个步骤。示例均使用默认状态目录 `state/`（可用 `--state` 更改）。

1. **初始化设备身份**

   ```bash
   hiro device new --username <email>
   ```

   该命令在默认状态目录 `state/` 中生成本地设备身份文件。同一账号可长期复用同一状态目录，无需重复创建。

   > **注意：** 单个账号可关联的设备数量存在上限。若后续出现设备槽位已满的提示，请参阅 [设备槽位管理](#设备槽位管理)。

2. **账号登录**

   执行前请知悉：Hiro 默认先保存登录会话，再联网初始化上传所需的云资料库，这可能启用或更新云资料库状态。如果只想保存会话，请加 `--no-library-init`。密码和验证码在你自己的终端输入。

   ```bash
   hiro login --email <email>
   ```

   - 默认通过终端交互方式输入密码；亦可使用 `--password-file <password-file>` 从文本文件读取密码（文件内仅包含单行密码）。
   - 新设备首次登录通常需要双重认证。所有认证命令均支持 `--two-factor 123456`、`file:<code-file>` 或 `cmd:<command>`。文件在读取时必须已存在，读取一次且不会删除；命令来源应仅向 stdout 输出 6 位验证码。交互提示写入 stderr，不污染 JSON stdout。密码文件为单行，保留首尾空格，仅去掉末尾换行。
   - 登录成功后，会话信息默认保存至 `state/session.json`（可通过 `--session-out <path>` 自定义输出路径）。后续执行下载命令时将自动读取并复用该会话，无需重复登录。
   - 账号登录与云资料库初始化分别报告：`library=initialized` 表示资料库已初始化；`library=not initialized (session saved)` 表示账号登录成功、会话已保存，但资料库尚未就绪；`library=skipped` 表示按 `--no-library-init` 跳过。资料库失败保留登录成功及退出码 0，不必仅为此重新登录；检查网络和云资料库设置，先做上传预演，再明确执行上传以重试初始化。

3. **下载媒体**

   ```bash
   hiro run "https://music.apple.com/cn/song/example-song/1440000000" -o song.m4a
   ```

   下载完成后，终端将输出产物路径、文件大小与时长等摘要信息。生成的媒体文件可直接通过本地播放器打开。

## 下载

### 专辑与歌单

下载整张专辑或歌单时，指定输出目录路径。专辑默认文件命名为 `{disc}-{track:02d} {title}`；省略 `-o` 时专辑/艺人输出至 `downloads/<album_artist>/<album>/`。歌单默认输出至 `downloads/playlists/<歌单名>/`，命名格式为 `{playlist_index:02d}. {artist} - {title}`（`playlist_index` 为歌单内从 1 开始的位置）；单曲直链保持 `downloads/` 平铺：

```bash
# 下载整张专辑至指定目录
hiro run "https://music.apple.com/cn/album/example-album/1440000000" -o <out-dir>/

# 仅下载歌单中第 1、3 及第 5 至 7 首曲目
hiro run "<URL>" -o <out-dir>/ --tracks 1,3,5-7
```

批量下载期间若个别曲目失败，其余曲目仍会继续执行，任务结束时统一汇总成功与失败条目。

### 多链接与清单文件

支持在命令行一次传入多个链接，或通过 `--batch-file` 读取批量清单文件（每行一个 URL，自动忽略空行及 `#` 开头的注释行）：

```bash
hiro run "<URL1>" "<URL2>" "<URL3>" -o <out-dir>/

# 从清单文件批量读取链接
hiro run --batch-file <batch-file> -o <out-dir>/
```

### 音质选项

通过 `--quality` 指定首选音频档位（`hiro run` 默认为 `alac`）：

```bash
hiro run "<URL>" --quality alac
hiro run "<URL>" --quality hi-res
hiro run "<URL>" --quality atmos
hiro run "<URL>" --quality aac
hiro run "<URL>" --quality audio-alac-stereo-192000-24   # 直接指定 HLS GROUP-ID
hiro run "<URL>" --quality audio-HE-stereo-64
```

`--quality` 也可直接传入 HLS 音频 GROUP-ID（例如 `audio-alac-stereo-192000-24`、`audio-HE-stereo-64`、`audio-stereo-256`）；组名不存在时会报错并列出可用组名。

| 取值 | 说明 |
|---|---|
| `alac` | ALAC 无损音频（`hiro run` 默认值） |
| `hi-res` | 高解析度 ALAC 无损音频 |
| `atmos` | Dolby Atmos 空间音频 |
| `ac3` | Dolby Digital (AC-3) 音频 |
| `aac` | AAC 有损音频，文件体积较小 |
| `auto` | 自动选择可用最佳档位（`hiro radio` 默认值） |

当目标曲目不提供所选档位时，程序将自动回退至该曲目可用的最佳替代档位。

### 音乐视频

通过 `--video-quality` 指定首选视频清晰度（默认值为 `best`）：

```bash
hiro run "https://music.apple.com/cn/music-video/example-video/1270000000" --video-quality 1080p -o mv.m4v
```

可选清晰度包括：`best`（默认）、`1080p`、`720p`、`480p`、`sd`、`hdmv`、`sdmv`。省略 `-o` 时视频默认输出至 `downloads/music-videos/`。

### 电台与广播节目

可通过 `hiro radio`（传入电台 ID 或电台链接）或直接向 `hiro run` 传入 `ra.` 链接，程序会自动按电台类型分发处理：

- **广播单集（点播 VOD，音频或视频）**：未指定 `--duration` 时默认并发下载**整期完整节目**（音频保存为 `.m4a`，视频保存为 `.mp4` 并自动合流，写入所属节目与播出日期标签）；如需截取前 N 秒可显式传入 `--duration <sec>`。
- **直播电台（Live）**：从直播前沿按 `--duration` 录制指定时长（未指定时默认 `30` 秒）；不要求付费订阅的官方直播台会自动跳过订阅预检。
- **个人 / 风格 / 艺人电台（`tracks` 队列）**：通过 `next-tracks` 批量拉取曲目并走常规单曲下载流程，可用 `--limit <N>` 指定拉取首数（默认 `10`）。

```bash
# 下载整期点播广播单集（默认下载完整时长）
hiro radio "https://music.apple.com/cn/station/matchbox/ra.6822043553"

# 使用电台 ID 录制 Apple Music 1 直播，时长 60 秒
hiro radio ra.978194965 --duration 60 -o am1.m4a

# 从风格/个人电台拉取 5 首歌曲下载到指定目录
hiro radio ra.985484943 --limit 5 -o <out-dir>/
```

`hiro radio` 与传入单个电台 URL 的 `hiro run` 在未显式配置或指定音质时均默认 `--quality auto`，并共用歌词/封面输出、外挂文件、音质回退、播放列表导出、校验、fsync 和并发控制。曲目文件名默认 `{disc}-{track:02d} {title}`。视频清晰度默认 `best`，分段并发数默认 `4`；`radio` 的 `--storefront <code2>` 可选择目录地区，默认沿用会话地区。

`--muxer python`（默认）使用内置合流器，`--muxer auto` 允许回退至 ffmpeg。续传仅适用于大型单文件/Classic 下载，progressive 转换适用于下载的歌曲文件；直播录制始终从当前直播位置开始，并保留分片 MP4 结构。

当视频电台单集/直播发布 HLS `SUBTITLES` 字幕轨时，会同时在媒体文件旁保存 `.vtt` 字幕 sidecar（与媒体同名同基名；存在多条字幕轨时追加 `.<语言>` 后缀）。可用 `--subtitles off|embed|sidecar` 控制（默认 `sidecar`；`embed` 目前回退为 sidecar，因为内置纯 Python muxer 暂不支持 `mov_text`）。

### 输出命名与元数据

用 `--output-dir <目录>` 明确指定目录，用 `--output-file <文件>` 明确指定单项文件，两者与 `-o/--out` 互斥。单曲的 `--out` 无扩展名路径默认解释为目录，无论目录是否已存在；有扩展名的路径默认解释为文件，已存在的目录或尾斜杠仍表示目录。要输出无扩展名文件，请使用 `--output-file`；目录名包含点时可用 `--output-dir`。专辑、歌单和批次始终使用目录。`--dry-run` 的 `output_interpretation` 给出类型、解释原因，各计划项同时给出最终路径，预演不会创建目标目录。

批量或目录输出时，可通过 `--name-template` 自定义文件命名格式（默认：`{disc}-{track:02d} {title}`）。可用占位字段包括：`artist`、`title`、`album`、`album_artist`、`track`、`disc`、`year`、`adam_id`、基于实际选中流解析的 `codec`（如 `ALAC`、`Atmos`、`AAC`）与 `quality`（如 `24-bit 96kHz`、`16-bit 44.1kHz`、`256kbps`），以及内容标记 `tag`（自动组合 Apple Digital Master / Explicit / Clean 徽标如 `[M] [E]`、`[E]`、`[C]`，可通过 `--explicit-tag`、`--clean-tag`、`--apple-master-tag` 自定义或置空关闭）。歌单下载则使用 `--playlist-name-template`（默认：`{playlist_index:02d}. {artist} - {title}`，其中 `playlist_index` 为歌单内从 1 开始的位置，另可使用 `playlist`/`playlist_artist`），除非显式指定 `--name-template`。可通过 `--dir-template` 自定义专辑/艺人目录布局（默认：`{album_artist}/{album}`，支持按专辑汇总的 `{codec}`、`{quality}` 与 `{tag}`，同一专辑内音轨位深/采样率或分级不同时仍统一归入单个目录）；歌单存放于 `downloads/playlists/<歌单名>/`，单曲直链保持 `downloads/` 平铺。

```bash
hiro run "<URL>" -o <out-dir>/ --name-template "{track:02d} - {title}"
hiro run "<ALBUM_URL>" --dir-template "{album_artist}/{album} [{codec} {quality}]"
hiro run "<PLAYLIST_URL>" --playlist-name-template "{playlist_index:02d} - {title}"
```

| 选项 | 说明 |
|---|---|
| `--artwork-size <px>` | 方形封面边长像素值（默认：`5000`） |
| `--artwork-format <fmt>` | 封面图像格式：`jpg`（默认，兼容别名 `jpeg`）或 `png`（同时作用于内嵌 `covr` 与外挂 `cover.<ext>`） |
| `--artwork` / `--no-artwork` | 开启封面获取（默认），或关闭封面获取、内嵌和外置文件 |
| `--no-lyrics` | 不获取歌词，同时关闭内嵌歌词和外置歌词 |
| `--no-sidecars` | 同时关闭外置歌词和外置封面，保留内嵌设置 |
| `--no-metadata` | 跳过写入常规 MP4 元数据标签 |
| `--no-faststart` | 禁用 M4A `faststart` 流式优化重封装 |

#### 元数据语言

用 `hiro run --language en-US "<URL>"` 或 `hiro radio --language ja-JP "<STATION_URL>"` 指定元数据语言。返回的本地化名称会用于生成输出路径和写入标签。可在 `hiro.toml` 中设置 `language`。默认跟随商店地区，忽略粘贴链接中的 `?l=`。传入 `--language ""` 可让本次命令恢复默认。

可用语言取决于 Apple Music。AMP 查询失败并回退到 iTunes Lookup 时，名称可能沿用商店默认语言。内嵌和外挂的 LRC、卡拉 OK 歌词会选用匹配的译文，找不到时保留原文。纯文本只输出原文，原始 TTML 保留完整文档。

#### 单独控制歌词和封面

`hiro run` 下载歌曲时，以下四项默认开启。关闭其中一项不影响其他三项。上表的总开关优先。如果在 `hiro.toml` 中关闭了封面或歌词获取，可以用 `--artwork` 或 `--lyrics` 重新开启。

HLS 和 Classic 音频共用这四项设置。Classic 音乐视频不生成外置歌词或封面。歌单只保存歌单自身的封面，JSON 结果在 `collection.artwork_sidecar` 中记录路径，多链接任务则在 `collections` 对应条目中记录。每首歌生成的外置文件路径记录在 `lyrics_sidecar` 和 `artwork_sidecar` 中。只保存外置歌词时，若已获取歌词却无法写入文件，`lyrics_status` 会显示 `sidecar_failed`。

| 输出 | 开启 | 关闭 |
|---|---|---|
| 音频中的歌词 | `--embed-lyrics` | `--no-embed-lyrics` |
| 独立歌词文件 | `--lyrics-sidecar` | `--no-lyrics-sidecar` |
| 音频中的封面 | `--embed-artwork` | `--no-embed-artwork` |
| 独立封面文件（含歌单封面） | `--artwork-sidecar` | `--no-artwork-sidecar` |

```bash
# 歌词只内嵌，同时保留内嵌封面和 cover.jpg
hiro run "<URL>" --no-lyrics-sidecar

# 歌词只保存为 .lrc，封面只内嵌
hiro run "<URL>" --no-embed-lyrics --no-artwork-sidecar
```

### 预演与档位查询

下载前可查询可用流媒体档位或执行空运行预演：

```bash
# 列出目标曲目可用的音频/视频档位信息后退出
hiro run "<URL>" --list-variants

# 解析链接与匹配结果，不下载或写入媒体
# 仍可能创建状态目录、更新会话和 token 缓存
hiro run "<URL>" -o <out-dir>/ --dry-run
```

### 常用运行选项

| 选项 | 说明 |
|---|---|
| `-o, --out <path>` | 单项按扩展名判定文件或目录；集合/批量为目录（默认目录：`downloads`） |
| `--output-file <path>` | 明确指定单项输出文件，支持无扩展名文件 |
| `--output-dir <path>` | 明确指定输出目录，支持带点的目录名 |
| `--dir-template <tmpl>` | 专辑/艺人/单曲目录输出的子目录模板（默认：`{album_artist}/{album}`） |
| `--playlist-dir-template <tmpl>` | 歌单独立的子目录模板（默认：`playlists/{playlist}`） |
| `--disc-dir-template <tmpl>` | 多碟专辑（`disc_total > 1`）可选子目录模板（如 `CD{disc}`、`Disc {disc}`） |
| `--name-template <tmpl>` | 专辑/艺人/单曲文件名模板（默认：`{disc}-{track:02d} {title}`） |
| `--playlist-name-template <tmpl>` | 歌单曲目文件名模板（默认：`{playlist_index:02d}. {artist} - {title}`） |
| `--explicit-tag <text>` / `--clean-tag <text>` / `--apple-master-tag <text>` | 自定义 `{tag}` 中的 Explicit（`[E]`）、Clean（`[C]`）与 Apple Digital Master（`[M]`）标记文本；传入 `""` 可单独禁用 |
| `--overwrite` | 覆盖已存在的输出文件（默认拒绝覆盖） |
| `--concurrency <N>` | 单曲分段下载并发数，取值范围 `1`–`8`（默认：`4`） |
| `--song-concurrency <N>` | 单个专辑、歌单或艺人链接及多链接批量下载时的并发曲目数，取值范围 `1`–`8`（默认 `4`）。设为 `1` 时逐首下载，开启 `--lease` 时始终逐首下载。按 Ctrl+C 后不再启动新曲目，等待正在下载的曲目结束。 |
| `--no-alac-repair` | 跳过无损曲目下载后的 ALAC 受损帧自动扫描、修复及受损轨道 `----:com.apple.iTunes:AlacBroken` 标签写入 |
| `--ffmpeg-verify` | 若本机安装 `ffmpeg`，对成品文件执行一次解码校验 |
| `--lyrics-format <fmt>` | 内嵌歌词标签与外挂歌词格式：`lrc`（默认）、`plain`、`karaoke` 或 `ttml` |
| `--save-sidecars` / `--no-sidecars` | 在音轨旁写出歌词与封面文件（默认开启） |
| `--relogin` | 会话过期时自动重新登录一次（需配合 `--email` 与 `--password-file`，不缓存密码） |

## 上传本地音频

上传使用已保存的登录会话。首次使用请先登录，选择处理模式，并按下文确认外部工具。先用你自己的本地文件预演，检查准备结果后再明确提交：

```bash
hiro upload audio/song.m4a --mode file --dry-run
# 确认预演结果后移除 --dry-run，才会联网提交到云资料库
hiro upload audio/song.m4a --mode file
```

`--state` 默认是 `state`；设备在另一目录时用 `--store-state`，自定义会话用 `--session`。上传命令不会重新询问账号登录。预演只做本地准备，可能转码并占用临时磁盘空间，不联网、不更改云资料库。

模式约定：

- `--mode auto`（默认）：先提取指纹并尝试匹配，服务需要音频时可回退为文件上传。**本地指纹提取本身失败时会停止该项，不会隐式上传音频**；检查原因后，可明确选择 `--mode file`。
- `--mode file`：首次处理时直接使用文件，不新做指纹匹配。缓存键不含模式；同一状态目录、准备后字节及元数据相同，且已有条目仍可查询时，可复用先前 auto 匹配的目录条目。因此 file 是首次处理策略，**不保证强制重新传输，也不会撤销先前的目录匹配**。
- `--mode fingerprint`：只提交指纹，可直接读取已生成的指纹包，不发送音频。未匹配且服务需要音频时结果含 `needs_audio: true`，退出 1；允许上传音频时请明确改用 auto 或 file。提交指纹不代表已匹配，应查看匹配和验证结果。

单文件可用 `--fingerprint-file <bundle>` 提供预计算指纹包；不能与 file 模式或多文件批次组合。上传可用 `--title`、`--artist`、`--album`、`--album-artist`、`--track-number`、`--track-count`、`--year` 覆盖本地标签。标题及曲号覆盖只接受一个文件。

```bash
hiro upload audio/first.m4a audio/second.flac --artist "示例艺人" --album "示例专辑"
hiro upload audio/song.flac --title "示例歌曲" --track-number 1 --track-count 8 --year 2026
hiro upload audio/song.fingerprint.json --mode fingerprint
```

兼容的 AAC/M4A 或 MP4 可直接处理；FLAC、MP3、WAV 等格式可能需要转码，实际取决于探测到的容器和编码。`--transcode auto` 默认按需转码，`always` 强制转码，`never` 拒绝需要转码的文件。转码需要 PATH 中的 `ffmpeg` 和 `ffprobe`；`--bitrate` 范围 8–512 kbps，默认 256。准备后的音频文件上限为 512 MiB，源文件不会原地改写。

本地生成指纹包不需要登录，也不联网：

```bash
hiro upload fingerprint audio/song.flac -o audio/song.fingerprint.json --duration 120
```

默认输出为源路径追加 `.fingerprint.json`，已有输出需显式 `--overwrite`。`--duration` 范围 1–120 秒，默认 120；`--output`、`--duration`、`--overwrite` 是本地 fingerprint 子命令选项。NumPy 是自动安装的 Python 依赖；普通音频的指纹解码需要 `ffmpeg`，探测需要 `ffprobe`。只有 16 kHz 单声道 PCM WAV 可完全由 Python 解码。`fingerprint` 是首个位置参数的保留字；同名文件可写为 `./fingerprint`。本地计算选项见 `hiro upload fingerprint --help`，上传选项见 `hiro upload --help`。

结果分开报告工单完成、资料库条目验证和媒体回读验证。默认等待完成并验证；`--no-verify` 只跳过媒体回读，仍检查条目可用性。目录匹配不传音频，验证范围是 `library-only`。上传始终验证 TLS 证书；自定义 CA 用 `--cacert`，代理用 `--proxy`。默认请求超时 30 秒、重试 0 次、完成期限 300 秒，分别用 `--timeout`、`--retries`、`--deadline` 调整。指纹提交功能不保证官方目录一定匹配；不支持部分指纹和 Cantametrix 指纹。

单项失败后继续其余文件；全部成功退出 0，任一失败退出 1，选项或全局会话错误退出 2。`--json` 提供每项结果和计数；预演的 mode 为 `upload-dry-run`。中断与阶段恢复请以实际结果中的已完成事实为准。

```toml
[upload]
state = "state"
mode = "auto"
transcode = "auto"
bitrate = 256
verify = true
timeout = 30.0
retries = 0
deadline = 300.0
```

## 配置文件

可将 [`hiro.toml.example`](hiro.toml.example) 复制为当前工作目录下的 `hiro.toml`，或通过 `--config <config-file>` 指定路径，以统一管理目录命名、文件名模板与常用参数：

```toml
[defaults]
state = "state"
out = "downloads"
language = ""                             # 默认跟随商店地区，也可填 "zh-Hans_CN"

[run]
quality = "alac"
quality_priority = ["alac", "aac"]
dir_template = "{album_artist}/{year} - {album}"
playlist_dir_template = "playlists/{playlist}"
disc_dir_template = "CD{disc}"            # 仅在 disc_total > 1 时自动插入
name_template = "{disc}-{track:02d} {title}"
playlist_name_template = "{playlist_index:02d}. {artist} - {title}"
lyrics_format = "lrc"                     # plain | lrc | karaoke | ttml
save_sidecars = true
embed_lyrics = true
lyrics_sidecar = true
embed_artwork = true
artwork_sidecar = true
concurrency = 4
song_concurrency = 4

[network]
# proxy = "http://127.0.0.1:7890"
```

支持的模板占位符：`{title}`、`{artist}`、`{album}`、`{album_artist}`、`{track}`、`{track_total}`、`{disc}`、`{disc_total}`、`{year}`、`{release_date}`、`{genre}`、`{label}`（别名 `{record_label}`、`{publisher}`）、`{copyright}`、`{upc}`、`{isrc}`、`{id}` / `{adam_id}`、`{album_id}`、`{artist_id}`、`{playlist}`、`{playlist_artist}` 以及 `{playlist_index}`（仅文件名模板）。数字字段支持 Python 格式说明符（如 `{track:02d}`、`{disc:02d}`）。完整带注释配置项详见 [`hiro.toml.example`](hiro.toml.example)。

命令行显式参数优先于配置，包括互斥的检查模式。可配置的布尔设置提供反向开关，例如 `--no-dry-run` 和 `--no-overwrite` 可覆盖配置中启用的预演和覆盖设置。`--no-config` 跳过默认配置文件，配置损坏也不影响帮助和版本查询。长选项不接受缩写，请使用 `--config` 而非 `--conf`；`run` 的多个 URL 之间可以穿插选项。

使用 `--explain-config` 查看生效配置及来源，不执行命令；默认输出可读文本，附加 `--json` 才输出结构化结果，敏感值会隐藏。JSON 输出只能通过命令行显式启用，不支持在 TOML 中设置。

```bash
hiro doctor --explain-config
hiro doctor --explain-config --json
```

## 会话管理与设备管理

### 会话管理

```bash
# 查看本地会话元数据摘要（不显示任何凭据内容）
hiro session show

# 在线检查当前会话是否仍然有效
hiro session check
```

非默认会话文件可用 `--session <path>` 指定。`session show` 的就绪状态仅表示本地凭据满足使用条件，不证明在线有效。`session check` 最多进行两次逻辑调用，HTTP 重试和重定向另计；设备槽位已满等业务拒绝会与认证过期分开报告。

### 本地设备目录管理

```bash
hiro device list      # 列出状态目录下的设备
hiro device show      # 查看设备目录摘要
hiro device verify    # 校验设备文件完整性
```

可通过 `hiro device import`、`hiro device export`（`--include-sessions` 包含默认的 `session.json`）与 `hiro device remove --yes` 导入、导出及备份后移除设备。创建和导入默认拒绝已有身份或会话状态，确认替换时使用 `--overwrite`。新状态先在临时目录校验，再替换目标，原目录保留为 `.replaced-*` 备份。导入和导出成套替换已知身份/会话文件，保留目标中的其他文件。导出的 `--include-sessions` 还包括有效的 Classic 账号材料（`IC-Info.sids`、`media_d80.bin`）；导入前会校验这些文件，替换时清除目标中旧账号的材料。

`hiro device restore-backup --list` 列出设备档案备份，`--from <backup>` 选择指定备份；省略时按时间戳和数字后缀选择最新备份。恢复前校验候选档案并保留当前版本，同时清除可能属于其他设备的缓存会话。

### 迁移 Wrapper 数据目录

```bash
hiro device migrate-wrapper <wrapper-data-dir> --state state-migrated
hiro device verify --state state-migrated
hiro run <song-url> --state state-migrated --dry-run
```

仅支持完整源目录：必须包含 `ANDROID_ID`、`STOREFRONT_ID`、`DEV_TOKEN`、另一个媒体 `*_TOKEN`、`adi.pb`、`IC-Info.sids` 与 `mpl_db/{accounts,cookies,kvs}.sqlitedb`；`token_cache.json` 可选。迁移生成 `device.json`、`identity.json`、`session.json`、`store.json` 和 `IC-Info.sids`，不复制 `adi.pb`。GUID 使用 Kotone 默认全零 F2。目标目录已存在时必须传 `--overwrite`，校验通过后替换整个目标目录；`--json` 输出脱敏摘要。源目录只读，POSIX 上含 token 的 JSON 文件权限为 `0600`。

开发者 token 过期会警告并继续，token 与账号 DSID 不一致则报错。迁移将缓存订阅状态推断为 Enabled，并在会话及摘要中明确标注；这并非服务器实时订阅校验。默认运行预检查会自动读取迁移会话，无需传 `--session` 或 `--skip-precheck`。

### 设备槽位管理

单个账号可关联的远端设备数量有限。槽位已满时，新设备无法正常下载媒体内容，可通过以下步骤查询并解绑闲置设备：

```bash
# 1. 查看当前账号已关联的远端设备槽位列表
hiro device slots

# 2. 预览待解绑的远端设备（支持 --guid <guid> 或 --index <N>）
hiro device unbind --remote --guid <guid> --dry-run

# 3. 确认解绑（不可逆操作，需同时指定 --remote 与 --yes）
hiro device unbind --remote --guid <guid> --yes
```

> **注意：** 槽位序号对应当前服务器列表，两次调用间可能变化。优先使用 `--guid`；使用序号时可通过 `--index N --expect-guid GUID` 校验预期完整 GUID。指定 `--email` 后必须提供非空密码，不会回退到其他账号的缓存会话。部分槽位有冷却期，列表会标注，期间暂不能解绑。

## 网络配置

支持通过 `--proxy` 指定 HTTP/HTTPS 代理，并使用 `hiro doctor --net` 探测远端关键端点的连通性：

```bash
hiro run "<URL>" --proxy http://127.0.0.1:7890
hiro doctor --net --proxy http://127.0.0.1:7890
```

- **TLS 证书信任**：在使用自签名证书代理的环境中，Hiro 默认信任操作系统受信任的根证书库；亦可通过 `--cacert <ca-bundle>` 指定自定义 CA 证书文件，或使用 `--insecure` 禁用 TLS 证书校验。
- **超时与重试**：可通过 `--timeout <sec>` 与 `--retries <N>` 调整 HTTP 超时时间与幂等请求自动重试次数（`run`/`login`/`radio` 默认超时 `30.0` 秒、重试 `8` 次；`doctor`/`session check` 默认超时 `15.0` 秒、重试 `8` 次；`device slots`/`unbind` 默认超时 `25` 秒、重试 `1` 次）。

## 故障排查

- **登录时提示输入 6 位验证码**：新设备首次登录需完成账号双重认证，按提示输入受信设备收到的 6 位验证码完成验证；自动化场景可通过 `--two-factor file:<code-file>` 传入。
- **提示设备槽位已满**：账号关联设备数量达到上限。执行 `hiro device slots` 查看已绑定设备，并使用 `hiro device unbind --remote --guid <guid> --yes` 释放闲置槽位。
- **请求或下载出现 TLS 证书错误**：参阅 [网络配置](#网络配置)，先执行 `hiro doctor --net` 定位连通性及证书问题，并按需通过 `--cacert <ca-bundle>` 指定根证书。
- **会话过期**：重新执行 `hiro login` 刷新本地会话，或在执行 `hiro run` / `hiro radio` 时附加 `--relogin --email <email> --password-file <password-file>` 自动重新登录。
- **批量任务中部分曲目失败**：批量下载不会因单曲异常而中断整批任务，结束时将汇总各曲目的执行状态；排查具体曲目时可附加 `-v` 查看详细日志。
- **提示输出文件已存在**：工具默认拒绝覆盖已有文件以避免数据误删；确认替换时请附加 `--overwrite`。

## 本地 ALAC 修复与 Classic 工具

```bash
# 仅检查受损情况，不修改源文件
hiro repair-alac track.m4a --dry-run
# 写出修复副本；目标已存在时需要 --overwrite
hiro repair-alac track.m4a -o fixed.m4a
# 省略 -o 表示明确请求原地修复
hiro repair-alac track.m4a
# 完整显示静态 Classic seed；省略 --show 时只显示缩略摘要
hiro classic media-d80 --state state --show
```

指定 `-o` 时，即使输入未损坏也会生成副本。修复先在临时文件进行，失败时保留原文件和已有目标。`--order` 与 `--half-window` 必须为正整数。Classic `derive`、`decrypt` 为离线工具，密钥输入方式参见各自的 `--help`。

## 命令参考

| 命令 | 用途 |
|---|---|
| `hiro device new \| import \| list \| show \| verify \| export \| remove \| restore-backup \| migrate-wrapper` | 本地设备身份管理 |
| `hiro device slots \| unbind` | 账号远端设备槽位查询与解绑 |
| `hiro login` | 登录并保存会话，默认初始化云资料库；可用 `--no-library-init` 跳过 |
| `hiro upload FILE` | 上传本地音频、匹配指纹，或用 `--dry-run` 本地预演 |
| `hiro upload fingerprint FILE` | 本地生成指纹包，不登录、不联网 |
| `hiro run <URL>...` | 下载单曲、专辑、歌单、音乐视频或电台链接 |
| `hiro radio <station>` | 按电台 ID 或链接录制直播电台 |
| `hiro session show \| check` | 本地会话摘要查看与在线有效性校验 |
| `hiro doctor [--net] [--selftest] [--strict]` | 合并环境检查、网络探测与离线自检报告 |
| `hiro repair-alac <input> [-o <output>]` | 检查或修复本地 ALAC 曲目 |
| `hiro classic media-d80 \| derive \| decrypt` | Seed 查询、密钥推导与 Classic 离线解密（进阶） |

通用选项：`--config <config-file>`（默认加载当前目录 `hiro.toml`）、`--no-config`、`--explain-config`、`-v` / `--verbose`、`-q` / `--quiet`、`--json`、`--version`、`-h` / `--help`。直接运行 `hiro` 显示英文欢迎、默认设备/会话文件存在情况及下一步，不读取文件内容或配置，也不联网。使用 `hiro --help` 或 `hiro COMMAND --help` 查看完整帮助，包括分组选项、示例与默认值；命令专属选项排在 Common options 之前。会话报告示例默认只报告；执行 `python examples/session_check.py --strict` 时，本地准备未完成、会话缺失或所选在线检查失败会返回 1，在线客户端会在检查后关闭。脚本也可使用 `hiro session check` 的退出码，或 `hiro doctor --strict` 检查准备情况。

CLI 帮助、状态、错误和交互提示始终使用英语。音乐标题、艺人名、歌词及其他用户或目录元数据保留其语言；`--language` 只选择目录元数据语言，不改变 CLI 界面语言。stdout 输出结果，stderr 输出进度、错误和交互提示。所有命令（包括查询和预演）默认输出可读文本；只有显式传入 `--json` 才输出 JSON，选项可放在命令前或后。解析结果的脚本必须显式请求 JSON：

```bash
hiro doctor --json | python -m json.tool
hiro --json session show
```

`-q` 保留结果输出。退出码 0 表示动作成功；1 表示检查失败、批量任务部分失败或运行异常；2 表示输入无效或已知领域错误。Doctor 仅在指定 `--strict` 时因检查失败返回 1。

## 致谢

本项目的实现得益于以下开源项目提供的参考：

- [apple-auth/apple-auth](https://github.com/apple-auth/apple-auth) — 账号认证流程的参考。
- [jannuary/orchestrator](https://github.com/jannuary/orchestrator) — 直播电台密钥交付的参考。

本项目的开发由 Deepseek V4.1 Flash、Qwen4-Max 与 Gemini-4-Neon 模型在 Deepseek Harness 环境驱动完成。

## 许可证

[AGPL-3.0](LICENSE)