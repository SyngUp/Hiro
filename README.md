# Hiro

[![CI](https://github.com/SyngUp/Hiro/actions/workflows/ci.yml/badge.svg)](https://github.com/SyngUp/Hiro/actions/workflows/ci.yml)

English | [简体中文](README.zh-CN.md)

Hiro is a pure-Python command-line tool that saves songs, albums, playlists, music videos, and live radio stations as locally playable audio or video files using an Apple Music subscription account.

The project is named after [Hiro Shinosawa (篠澤広)](https://bangumi.tv/character/153582).

> **Usage notice:** This tool is intended solely for saving authorized media locally within the scope of a personal, valid subscription account. Users are responsible for complying with the Apple Terms of Service and all applicable laws.

## Features

- **Multiple media types**: songs, albums, playlists, artist pages, and music videos; multiple links per invocation, batch lists via a manifest file, and `isrc:<CODE>` lookups.
- **Selectable audio quality**: ALAC lossless (default), Hi-Res lossless, Dolby Atmos, AC3, and AAC.
- **Music videos**: multiple resolution options, preserving audio, video, and subtitle tracks.
- **Live radio recording**: record a station by ID or link for a specified duration to a local audio file.
- **Complete metadata and lyrics**: standard tags (title, artist, album, track number, and more), embedded cover artwork, synchronized lyrics, and optional cover/lyrics sidecar files (`--save-sidecars`).
- **Streaming-friendly output**: M4A files are faststart-optimized by default and play in mainstream local media players.
- **Batch ergonomics**: configurable codec fallback chains (`--quality-priority`), catalog metadata pre-warming with in-flight de-duplication, and `.m3u8` playlist export (`--save-playlist`).

## Task Index

- [Install and check the environment](#installation)
- [Create a device and sign in](#quick-start)
- [Download and preview media](#downloading)
- [Upload local audio or create a fingerprint bundle](#uploading-local-audio)
- [Inspect sessions, back up devices, or recover a backup](#session-and-device-management)
- [Configuration](#configuration-file), [troubleshooting](#troubleshooting), and [command reference](#command-reference)

## Installation

Install Python 3.11 or later and Git first. Open a new terminal after installation and check `python --version`, `python -m pip --version`, and `git --version`. If a command is missing, add the installed program to PATH or enable the installer's PATH option. On Windows, `py -3.11` (or a newer installed version) may replace `python` in the commands below.

Use a separate virtual environment:

```bash
python -m venv .venv
# macOS/Linux: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install git+https://github.com/SyngUp/Hiro.git
```

Git is required by the repository install and a Python dependency. `pip` installs Python dependencies, but it does not install external programs such as `ffmpeg` or `ffprobe`. These are unnecessary for help, session summaries, login, and ordinary built-in media processing. Install both on PATH for general audio decoding, upload conversion, or fingerprint extraction; `--muxer auto` can use ffmpeg fallback, and `--ffmpeg-verify` requests an external decode check. Check them with `ffmpeg -version` and `ffprobe -version` when those tasks need them.

Verify the installation and local environment with:

```bash
hiro --version
hiro doctor
```

`hiro doctor` inspects the local environment; add `--net` to also probe remote endpoints using the supplied proxy, CA, TLS verification, and timeout settings. `--selftest` can be combined with `--net`. Add `--strict` for exit status 1 when readiness or a selected check fails; the default report command exits 0 even when the report contains failed checks.

## Quick Start

First-time use consists of three steps: initialize a device identity, sign in, and download media. All examples use the default state directory `state/` (override with `--state`).

1. **Initialize a device identity**

   ```bash
   hiro device new --username <email>
   ```

   This creates local device identity files in the default state directory `state/`. The same state directory can be reused for the account indefinitely; there is no need to recreate it.

   > **Note:** Each account can associate only a limited number of devices. If you later encounter a device-slot-limit error, see [Device Slot Management](#device-slot-management).

2. **Sign in**

   Before signing in: Hiro saves the session and then contacts the cloud service to initialize the upload library by default. This can enable or update cloud-library state. To save only the login session, append `--no-library-init`. Enter the password and verification code in your terminal.

   ```bash
   hiro login --email <email>
   ```

   - The password is entered interactively by default; alternatively, use `--password-file <password-file>` to read it from a text file containing a single line.
   - The first sign-in on a new device usually requires two-factor authentication. All authentication commands accept `--two-factor 123456`, `file:<code-file>`, or `cmd:<command>`. A file source must already exist when read; it is read once and never deleted. A command source must write only the six-digit code to stdout. Interactive prompts go to stderr, preserving JSON stdout. Password files contain one line; spaces are preserved and a final line ending is removed.
   - On success, the session is saved to `state/session.json` (customize with `--session-out <path>`). Subsequent downloads reuse this session automatically without signing in again.
   - After saving the session, Hiro initializes the cloud library for uploads. The summary reports `library=initialized`, or `library=not initialized (session saved)` if initialization fails. A temporary library failure produces a warning and preserves the successful login and exit status 0. Use `--no-library-init` to skip this step explicitly.

3. **Download media**

   ```bash
   hiro run "https://music.apple.com/us/song/example-song/1440000000" -o song.m4a
   ```

   On completion, a summary with the output path, file size, and duration is printed. The resulting file opens directly in any local media player.

## Downloading

### Albums and Playlists

To download an entire album or playlist, specify an output directory. Default album file naming is `{disc}-{track:02d} {title}`; without `-o`, albums/artists go to `downloads/<album_artist>/<album>/`. Playlists default to `downloads/playlists/<playlist name>/` with naming `{playlist_index:02d}. {artist} - {title}` (the 1-based position within the playlist); single links stay flat under `downloads/`:

```bash
# Download a full album into a directory
hiro run "https://music.apple.com/us/album/example-album/1440000000" -o <out-dir>/

# Download only tracks 1, 3, and 5 through 7 of a playlist
hiro run "<URL>" -o <out-dir>/ --tracks 1,3,5-7
```

If individual tracks fail during a batch, the remaining tracks continue; a summary of successes and failures is reported at the end.

### Multiple Links and Manifest Files

Pass multiple links in one invocation, or read a batch manifest with `--batch-file` (one URL per line; blank lines and `#` comments are ignored):

```bash
hiro run "<URL1>" "<URL2>" "<URL3>" -o <out-dir>/

# Read links from a manifest file
hiro run --batch-file <batch-file> -o <out-dir>/
```

### Audio Quality

Select the preferred audio tier with `--quality` (`hiro run` defaults to `alac`):

```bash
hiro run "<URL>" --quality alac
hiro run "<URL>" --quality hi-res
hiro run "<URL>" --quality atmos
hiro run "<URL>" --quality aac
hiro run "<URL>" --quality audio-alac-stereo-192000-24   # exact HLS GROUP-ID
hiro run "<URL>" --quality audio-HE-stereo-64
```

Any HLS audio GROUP-ID (e.g. `audio-alac-stereo-192000-24`, `audio-HE-stereo-64`, `audio-stereo-256`) may also be passed to `--quality`; an unknown group fails with the list of available group ids.

| Value | Description |
|---|---|
| `alac` | ALAC lossless audio (default for `hiro run`) |
| `hi-res` | Hi-Res ALAC lossless audio |
| `atmos` | Dolby Atmos spatial audio |
| `ac3` | Dolby Digital (AC-3) audio |
| `aac` | AAC lossy audio, smaller files |
| `auto` | Best available tier selected automatically (default for `hiro radio`) |

When the requested tier is unavailable for a track, the best available alternative is selected automatically.

### Music Videos

Select the preferred video resolution with `--video-quality` (default: `best`):

```bash
hiro run "https://music.apple.com/us/music-video/example-video/1270000000" --video-quality 1080p -o mv.m4v
```

Available resolutions: `best` (default), `1080p`, `720p`, `480p`, `sd`, `hdmv`, `sdmv`. Without `-o`, video downloads default to `downloads/music-videos/`.

### Radio & Broadcast Shows

Use `hiro radio` (station ID or link) or pass any `ra.` station link directly to `hiro run`. Hiro automatically dispatches by station kind:

- **Radio Episodes (VOD, audio or video)**: Downloads the **full episode** concurrently when `--duration` is omitted (`.m4a` for audio, muxed `.mp4` for video, tagged with show name and air date). Pass `--duration <sec>` explicitly to cap the download.
- **Live Radio Streams**: Records from the live edge for `--duration` seconds (defaults to `30` when omitted). Free stations declaring `requiresSubscription: false` bypass the subscription precheck automatically.
- **Personal / Editorial / Seeded Stations (`tracks` queues)**: Fetches upcoming tracks via `next-tracks` and downloads them through the standard song pipeline; control the count with `--limit <N>` (default: `10`).

```bash
# Download a full on-demand radio episode
hiro radio "https://music.apple.com/cn/station/matchbox/ra.6822043553"

# Record Apple Music 1 live for 60 seconds by station ID
hiro radio ra.978194965 --duration 60 -o am1.m4a

# Fetch and download 5 tracks from an editorial or personal station
hiro radio ra.985484943 --limit 5 -o <out-dir>/
```

`hiro radio` and `hiro run` with a single station URL default to `--quality auto` unless quality was explicitly configured or supplied. Both accept the same output controls, including lyrics/artwork destinations, sidecars, codec fallback, playlist export, verification, fsync, and concurrency. The default track filename is `{disc}-{track:02d} {title}`. Video quality defaults to `best`, segment concurrency to `4`, and `--storefront <code2>` on `radio` selects a catalog region (default: session region).

Use `--muxer python` (default) for the built-in muxer or `--muxer auto` for ffmpeg fallback. Resume applies to large single-file/Classic downloads; progressive conversion applies to downloaded song files. Live radio recordings always start at the current stream position and remain fragmented MP4.

Video radio episodes/streams that publish an HLS `SUBTITLES` rendition also save a `.vtt` sidecar next to the media file, using the same base name (a `.<language>` suffix is appended when several subtitle tracks exist). Control this with `--subtitles off|embed|sidecar` (default: `sidecar`; `embed` currently falls back to a sidecar because the built-in pure-Python muxer has no `mov_text` support).

### Output Naming and Metadata

Use `--output-dir <directory>` for a directory or `--output-file <file>` for one exact file; these options are mutually exclusive with `-o/--out`. For one track, an extensionless `--out` path consistently means a directory, whether it exists yet or not. A filename extension means a file unless the path is an existing directory or ends in a separator. Use `--output-file` for an extensionless file and `--output-dir` for a directory containing a dot. Albums, playlists, and batches always require a directory. Dry runs include `output_interpretation` with the type and reason, and each planned entry includes its final path, without creating target directories.

For batch or directory output, customize file naming with `--name-template` (default: `{disc}-{track:02d} {title}`). Available fields include `artist`, `title`, `album`, `album_artist`, `track`, `disc`, `year`, `adam_id`, `codec` (e.g. `ALAC`, `Atmos`, `AAC`), `quality` (e.g. `24-bit 96kHz`, `16-bit 44.1kHz`, `256kbps`), and `tag` (combined Apple Digital Master / Explicit / Clean badges such as `[M] [E]`, `[E]`, `[C]`, customizable via `--explicit-tag`, `--clean-tag`, `--apple-master-tag`). Playlist downloads instead use `--playlist-name-template` (default: `{playlist_index:02d}. {artist} - {title}`, where `playlist_index` is the 1-based track position and `playlist`/`playlist_artist` are also available) unless `--name-template` is given explicitly. Customize the album/artist directory layout with `--dir-template` (default: `{album_artist}/{album}`, also supporting album-level `{codec}`, `{quality}`, and `{tag}` so tracks with mixed bit depths, sample rates, or ratings stay in one folder); playlists are stored under `downloads/playlists/<playlist name>/` and single links stay flat under `downloads/`.

```bash
hiro run "<URL>" -o <out-dir>/ --name-template "{track:02d} - {title}"
hiro run "<ALBUM_URL>" --dir-template "{album_artist}/{album} [{codec} {quality}]"
hiro run "<PLAYLIST_URL>" --playlist-name-template "{playlist_index:02d} - {title}"
```

| Option | Description |
|---|---|
| `--artwork-size <px>` | Square cover artwork edge length in pixels (default: `5000`) |
| `--artwork-format <fmt>` | Cover artwork image format: `jpg` (default, alias `jpeg`) or `png` (affects embedded `covr` and `cover.<ext>` sidecar) |
| `--artwork` / `--no-artwork` | Enable artwork (default) or skip artwork retrieval, embedding and cover files |
| `--no-lyrics` | Skip lyrics retrieval, embedding and lyrics files |
| `--no-sidecars` | Disable both lyrics and cover files while keeping the embedding settings |
| `--no-metadata` | Skip standard MP4 metadata tags |
| `--no-faststart` | Disable M4A faststart remuxing |

#### Metadata language

Use `hiro run --language en-US "<URL>"` or `hiro radio --language ja-JP "<STATION_URL>"` to request localized names for output paths and tags. Set `language` in `hiro.toml` for a persistent preference. By default Hiro follows the storefront and ignores `?l=` in pasted links. Pass `--language ""` to reset the preference for one command.

Apple Music determines which names are available. If AMP falls back to iTunes Lookup, the result may use the storefront language. Embedded and sidecar LRC and karaoke lyrics use a matching translation when available, otherwise they keep the original lyrics. Plain text keeps the original lines and raw TTML preserves the full document.

#### Choosing lyrics and artwork outputs

For song downloads, `hiro run` enables all four outputs by default. Turn off any one independently. The master switches above take precedence. Use `--artwork` or `--lyrics` to re-enable retrieval if it was disabled in `hiro.toml`.

HLS and Classic audio use the same settings. Classic music videos do not write separate lyrics or cover files. A playlist uses its own cover instead of individual track covers. The JSON summary reports the playlist cover under `collection.artwork_sidecar` (or each entry in `collections` for multiple URLs). Track results include `lyrics_sidecar` and `artwork_sidecar` paths when written. For file-only lyrics, `lyrics_status` is `sidecar_failed` if Hiro retrieved lyrics but could not save them.

| Output | Enable | Disable |
|---|---|---|
| Embedded lyrics | `--embed-lyrics` | `--no-embed-lyrics` |
| Separate lyrics file | `--lyrics-sidecar` | `--no-lyrics-sidecar` |
| Embedded cover | `--embed-artwork` | `--no-embed-artwork` |
| Separate cover file (including playlist covers) | `--artwork-sidecar` | `--no-artwork-sidecar` |

```bash
# Embed lyrics without a separate lyrics file. Keep both the embedded cover and cover.jpg.
hiro run "<URL>" --no-lyrics-sidecar

# Save lyrics only as .lrc and keep artwork only in the audio file.
hiro run "<URL>" --no-embed-lyrics --no-artwork-sidecar
```

### Preview and Variant Listing

Inspect available tiers or preview a download before running it:

```bash
# List available audio/video tiers for the target and exit
hiro run "<URL>" --list-variants

# Resolve links and matches without downloading or writing media
# State directories and session/token caches may still be updated
hiro run "<URL>" -o <out-dir>/ --dry-run
```

### Run Options

| Option | Description |
|---|---|
| `-o, --out <path>` | Infer a file from a filename extension for one item; otherwise a directory (default directory: `downloads`) |
| `--output-file <path>` | Exact output file for one item, including an extensionless filename |
| `--output-dir <path>` | Explicit output directory, including a directory name containing a dot |
| `--dir-template <tmpl>` | Subdirectory template for album/artist/single-track directory output (default: `{album_artist}/{album}`) |
| `--playlist-dir-template <tmpl>` | Independent subdirectory template for playlists (default: `playlists/{playlist}`) |
| `--disc-dir-template <tmpl>` | Optional multi-disc subfolder template when `disc_total > 1` (e.g. `CD{disc}`, `Disc {disc}`) |
| `--name-template <tmpl>` | Filename template for album/artist/single-track output (default: `{disc}-{track:02d} {title}`) |
| `--playlist-name-template <tmpl>` | Filename template for playlist tracks (default: `{playlist_index:02d}. {artist} - {title}`) |
| `--explicit-tag <text>` / `--clean-tag <text>` / `--apple-master-tag <text>` | Customize `{tag}` badges for Explicit (`[E]`), Clean (`[C]`), and Apple Digital Master (`[M]`); pass `""` to disable any badge |
| `--overwrite` | Overwrite existing output files (refused by default) |
| `--concurrency <N>` | Segment download concurrency, `1`–`8` (default: `4`) |
| `--song-concurrency <N>` | Concurrent tracks for a single collection URL or a multi-URL batch, `1`–`8` (default: `4`). Use `1` for serial downloads. `--lease` always runs tracks serially. Ctrl+C stops scheduling new tracks and waits for active tracks to finish. |
| `--no-alac-repair` | Skip the automatic ALAC damaged-frame scan, repair, and `----:com.apple.iTunes:AlacBroken` diagnostic tag applied to damaged lossless tracks |
| `--ffmpeg-verify` | Decode the finished file once with `ffmpeg` (when installed) to prove it plays |
| `--lyrics-format <fmt>` | Lyrics tag and sidecar format: `lrc` (default), `plain`, `karaoke`, or `ttml` |
| `--save-sidecars` / `--no-sidecars` | Write lyrics and cover sidecar files next to each downloaded track (default: enabled) |
| `--relogin` | Re-authenticate once automatically when the session expires (requires `--email` and `--password-file`; the password is not cached) |

## Uploading Local Audio

Use an existing login session to upload local audio to your cloud library. Start with a file you own: sign in, choose `--mode file` for direct file handling or `--mode auto` for matching first, check the external tools required below, then preview locally:

```bash
hiro upload audio/song.m4a --mode file --dry-run
# Review preparation results, then explicitly submit:
hiro upload audio/song.m4a --mode file
```

A dry run may convert audio locally and use temporary disk space, but does not contact the service. Other examples:

```bash
hiro upload audio/song.m4a
hiro upload audio/song.m4a --mode file
hiro upload audio/song.fingerprint.json --mode fingerprint
hiro upload audio/first.m4a audio/second.flac --artist "Example Artist" --album "Example Album"
hiro upload audio/song.flac --title "Example Song" --track-number 1 --track-count 8 --year 2026
hiro upload audio/song.flac --dry-run --json
```

Uploads reuse `--state` (default: `state`) and the saved session. Use `--store-state` for a separate store profile or `--session` for an explicit session file. No new sign-in is requested by `upload`.

Within the same state directory, Hiro can reuse a completed upload with exactly the same source bytes and metadata when its library entry is still available, avoiding another upload. Changed content or metadata requires a new upload. The maximum supported audio file size is 512 MiB.

Choose `--mode auto` (default) to try fingerprint matching with file-upload fallback, `--mode file` to upload the user-provided audio directly, or `--mode fingerprint` to send only a fingerprint for matching. Fingerprint-only mode also accepts a saved fingerprint bundle as its input. `--fingerprint-file <bundle>` supplies a precomputed bundle for a single source; it cannot be combined with `--mode file` or a multi-file batch. For a source without a usable cached entry, file mode does not perform acoustic matching against the catalog. The cache is shared across modes: the same state, prepared bytes, and metadata can reuse a still-available entry created by an earlier auto match. Thus `--mode file` selects the initial processing strategy; it does not force retransmission or undo an earlier catalog match. If local fingerprint extraction fails in auto mode, that item stops without implicitly uploading audio; inspect the error and explicitly choose `--mode file` if you want to upload the file instead. Computing or sending a fingerprint does not itself prove a match; use the returned match and verification status to determine the outcome.

Fingerprint-only mode never sends the audio file. If the service needs audio because no match was found, the result reports `needs_audio: true` and exits 1; use `--mode auto` or `--mode file` to allow audio upload. Direct uploads and automatic file fallback have been verified against the service. Fingerprint submission is available, but a positive match against the official catalog has not yet been verified. Partial fingerprints and Cantametrix fingerprints are not supported.

Compute an acoustic fingerprint locally without signing in or making network requests:

```bash
hiro upload fingerprint audio/song.flac
hiro upload fingerprint audio/song.flac -o audio/song.fingerprint.json --duration 120 --overwrite --json
```

The default output is the source path with `.fingerprint.json` appended. Existing output files require `--overwrite`. `--duration` limits the analyzed audio duration to 1–120 seconds (default: 120). `fingerprint` is reserved as the first positional word; use `./fingerprint` to upload a file with that literal name. The calculation options `--output`, `--duration`, and `--overwrite` apply only to the local `upload fingerprint` command. Use `hiro upload fingerprint --help` for local calculation options and `hiro upload --help` for upload options.

Acoustic fingerprint extraction uses NumPy, which is installed as a required Python dependency. Ordinary audio requires `ffmpeg` for decoding and `ffprobe` for media probing, both on PATH. Only 16 kHz mono PCM WAV input can be decoded entirely in Python. These requirements also apply when `--mode auto` or `--mode fingerprint` computes a fingerprint from an audio file.

Compatible AAC audio uploads directly with the default `--transcode auto`; other formats require `ffmpeg` and `ffprobe` on PATH for AAC conversion and media probing. `--transcode always` forces conversion, while `--transcode never` refuses media that needs conversion. Set the conversion bitrate with `--bitrate <kbps>` (8–512, default: 256). Compatible AAC in M4A/MP4 can be handled directly; formats such as FLAC, MP3, and WAV may need conversion, and actual acceptance depends on the probed container and codec. `--dry-run` prepares and inspects media locally, including conversion when needed, without making network requests or uploading. Dry runs and local preparation of precomputed fingerprint bundles do not change the cloud library; submitting a bundle with `upload` can add a library entry.

Metadata defaults to the local media tags. Overrides include `--title`, `--artist`, `--album`, `--album-artist`, `--track-number`, `--track-count`, and `--year`. Artist and album overrides can be shared across a batch; title and track-number overrides require exactly one file.

By default, Hiro waits for upload completion and verifies both the library entry and uploaded media. The summary and `--json` result distinguish work completion, library verification, and media verification. `--no-verify` skips media verification and leaves `media_verified` false, while Hiro still checks that the library entry is available after completion. A fingerprint match that adds an existing catalog item uses `verification: "library-only"`; no audio is uploaded and media verification is skipped. Uploads always verify TLS certificates. Use `--cacert <ca-bundle>` for a custom CA and `--proxy <url>` for a proxy. Upload defaults are a 30-second request timeout, 0 retries, and a 300-second completion deadline; change them with `--timeout`, `--retries`, and `--deadline`.

Individual file failures do not stop the remaining batch. Exit status is 0 when all files succeed, 1 when any file fails, and 2 for invalid options or a known global error such as an unusable login session. With `--json`, the final result contains per-file results and success/failure counts; dry runs use `mode: "upload-dry-run"` and include preparation details.

Upload defaults can also be set in `hiro.toml`; explicit command-line options take precedence:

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

## Configuration File

Copy [`hiro.toml.example`](hiro.toml.example) to `hiro.toml` in the working directory, or pass `--config <config-file>`, to manage output layout, naming templates, and common options:

```toml
[defaults]
state = "state"
out = "downloads"
language = ""                             # storefront default, or e.g. "zh-Hans_CN"

[run]
quality = "alac"
quality_priority = ["alac", "aac"]
dir_template = "{album_artist}/{year} - {album}"
playlist_dir_template = "playlists/{playlist}"
disc_dir_template = "CD{disc}"            # inserted only when disc_total > 1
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

Supported template placeholders: `{title}`, `{artist}`, `{album}`, `{album_artist}`, `{track}`, `{track_total}`, `{disc}`, `{disc_total}`, `{year}`, `{release_date}`, `{genre}`, `{label}` (aliases `{record_label}`, `{publisher}`), `{copyright}`, `{upc}`, `{isrc}`, `{id}` / `{adam_id}`, `{album_id}`, `{artist_id}`, `{playlist}`, `{playlist_artist}`, and `{playlist_index}` (filename templates only). Numeric placeholders accept Python format specs such as `{track:02d}` or `{disc:02d}`. See [`hiro.toml.example`](hiro.toml.example) for the complete annotated reference.

Precedence: explicit command-line arguments override configuration values, including mutually exclusive inspection modes. Configurable boolean settings have reverse flags: use `--no-dry-run` or `--no-overwrite` to override enabled settings, for example. Use `--no-config` to ignore the default file. Help and version work even when a configuration is invalid. Long option abbreviations are rejected; use `--config`, not `--conf`. Options can be interspersed with multiple `run` URLs.

Inspect effective configuration and value sources without executing the command. Results are readable text by default; add `--json` for structured output. Sensitive values are redacted. JSON output must be requested on the command line and cannot be enabled in TOML.

```bash
hiro doctor --explain-config
hiro doctor --explain-config --json
```

## Session and Device Management

### Sessions

```bash
# Show a local session metadata summary (no credential values are printed)
hiro session show

# Check online whether the current session is still valid
hiro session check
```

To use a session file at a non-default path, pass `--session <path>`. `session show` reports local credential readiness, not proof of online validity. `session check` makes at most two logical calls; HTTP retries and redirects are additional. Business refusals such as a device-slot limit are reported separately from expired authentication.

### Local Device Directories

```bash
hiro device list      # List devices under the state directory
hiro device show      # Show a device directory summary
hiro device verify    # Verify device file integrity
```

Device directories can also be imported (`hiro device import`), exported (`hiro device export`, with `--include-sessions` including `session.json`), and removed after backup (`hiro device remove --yes`). New devices and imports refuse existing identity/session state unless `--overwrite` is given. Replacement is staged and verified, and the previous directory is retained as a `.replaced-*` backup. Import and export replace known identity/session files as a set, while preserving unrelated destination files. `--include-sessions` on export also includes available validated Classic account material (`IC-Info.sids`, `media_d80.bin`); imports validate those files before carrying them over, and replacement clears stale target account material.

Use `hiro device restore-backup --list` to inspect profile backups, or `--from <backup>` to select one; otherwise the newest timestamp/numeric suffix is selected. Restore validates the candidate, preserves the current profile, and clears cached sessions that may belong to a different device.

### Migrate a Wrapper Data Directory

```bash
hiro device migrate-wrapper <wrapper-data-dir> --state state-migrated
hiro device verify --state state-migrated
hiro run <song-url> --state state-migrated --dry-run
```

The source must contain `ANDROID_ID`, `STOREFRONT_ID`, `DEV_TOKEN`, one other media `*_TOKEN`, `adi.pb`, `IC-Info.sids`, and `mpl_db/{accounts,cookies,kvs}.sqlitedb`. `token_cache.json` is optional. Migration writes `device.json`, `identity.json`, `session.json`, `store.json`, and `IC-Info.sids`; it does not copy `adi.pb`. The GUID uses Kotone's default zero F2. Existing targets require `--overwrite`, which replaces the target directory after validation; `--json` returns a sanitized summary. Source files are read only. Token-bearing JSON files use mode `0600` on POSIX.

An expired developer token produces a warning; a token/account DSID mismatch is an error. Cached subscription status is inferred as Enabled during migration and is explicitly marked in the session and summary; it is not a fresh server entitlement check. The default run precheck reads this session automatically, without `--session` or `--skip-precheck`.

### Device Slot Management

Each account can associate only a limited number of remote devices. When all slots are occupied, new devices cannot download media. Query and unbind idle devices as follows:

```bash
# 1. List the remote device slots associated with the account
hiro device slots

# 2. Preview the device to unbind (supports --guid <guid> or --index <N>)
hiro device unbind --remote --guid <guid> --dry-run

# 3. Confirm the unbind (irreversible; requires both --remote and --yes)
hiro device unbind --remote --guid <guid> --yes
```

> **Note:** Slot indices refer to the current server list and may change between calls. Prefer `--guid`, or bind an index to the expected full GUID using `--index N --expect-guid GUID`. Supplying `--email` selects fresh authentication and requires a nonempty password; it never falls back to another saved account. Some slots have a cooldown period, shown in the listing, and cannot yet be unbound.

## Network Configuration

Use `--proxy` to specify an HTTP/HTTPS proxy, and `hiro doctor --net` to probe connectivity to key remote endpoints:

```bash
hiro run "<URL>" --proxy http://127.0.0.1:7890
hiro doctor --net --proxy http://127.0.0.1:7890
```

- **TLS certificate trust**: in environments with self-signed certificate proxies, Hiro trusts the operating system's trusted root store by default; alternatively, specify a custom CA bundle with `--cacert <ca-bundle>`, or disable TLS verification with `--insecure`.
- **Timeouts and retries**: adjust the HTTP timeout and automatic retry count for idempotent requests with `--timeout <sec>` and `--retries <N>` (defaults: `run`/`login`/`radio` 30.0 s and 8 retries; `doctor`/`session check` 15.0 s and 8 retries; `device slots`/`unbind` 25 s and 1 retry).

## Troubleshooting

- **A 6-digit verification code is requested at sign-in**: the first sign-in on a new device requires two-factor authentication; enter the code received on a trusted device. For automation, supply it via `--two-factor file:<code-file>`.
- **Device slot limit reached**: the account has reached its device association limit. Run `hiro device slots` to review associated devices and `hiro device unbind --remote --guid <guid> --yes` to release an idle slot.
- **TLS certificate errors during requests or downloads**: see [Network Configuration](#network-configuration); run `hiro doctor --net` to isolate connectivity or certificate issues, and specify a root certificate with `--cacert <ca-bundle>` as needed.
- **Session expired**: run `hiro login` again to refresh the local session, or add `--relogin --email <email> --password-file <password-file>` to `hiro run` / `hiro radio` for automatic re-authentication.
- **Some tracks fail in a batch**: a batch is not interrupted by individual track failures; per-track status is summarized at the end. Add `-v` to inspect detailed logs for a specific track.
- **Output file already exists**: existing files are never overwritten by default to prevent accidental data loss; add `--overwrite` to confirm replacement.

## Local ALAC Repair and Classic Tools

```bash
# Inspect damage without changing the source
hiro repair-alac track.m4a --dry-run
# Write a repaired copy (an existing destination requires --overwrite)
hiro repair-alac track.m4a -o fixed.m4a
# Omitting -o explicitly requests an in-place repair
hiro repair-alac track.m4a
# Show a static Classic seed in full hex; omit --show for a shortened summary
hiro classic media-d80 --state state --show
```

A clean input is still copied when `-o` is given. Repair uses a staging file so a failure preserves the original and an existing destination. `--order` and `--half-window` require positive integers. Classic `derive` and `decrypt` remain offline tools; see their `--help` for key inputs.

## Command Reference

| Command | Purpose |
|---|---|
| `hiro device new \| import \| list \| show \| verify \| export \| remove \| restore-backup \| migrate-wrapper` | Local device identity management |
| `hiro device slots \| unbind` | Remote device slot listing and unbinding |
| `hiro login` | Sign in and save the session; initialize the cloud library unless `--no-library-init` is given |
| `hiro upload <FILE>...` | Upload local audio using an existing login session |
| `hiro upload fingerprint <FILE>` | Compute a local acoustic fingerprint bundle |
| `hiro run <URL>...` | Download songs, albums, playlists, music videos, or station links |
| `hiro radio <station>` | Record a live radio station by ID or link |
| `hiro session show \| check` | Local session summary and online validity check |
| `hiro doctor [--net] [--selftest] [--strict]` | Combined environment, connectivity, and offline self-test report |
| `hiro repair-alac <input> [-o <output>]` | Scan or repair local ALAC tracks |
| `hiro classic media-d80 \| derive \| decrypt` | Seed inspection, key derivation, and offline Classic decryption (advanced) |

Common options: `--config <config-file>` (loads `hiro.toml` from the current directory by default), `--no-config`, `--explain-config`, `-v` / `--verbose`, `-q` / `--quiet`, `--json`, `--version`, `-h` / `--help`. Run `hiro` without arguments for an English welcome, default device/session file presence, and a next step; it does not read their contents, load configuration, or contact the network. Use `hiro --help` or `hiro COMMAND --help` for the full help, including grouped options, examples, and defaults. Command-specific options appear before Common options. The session-report example defaults to report-only exit status; add `--strict` to `python examples/session_check.py` to fail on incomplete local readiness, a missing session, or a failed selected online check. Its online HTTP client is closed after the check. Scripts can also use `hiro session check`, or `hiro doctor --strict` for readiness.

CLI help, status text, errors, and prompts are always in English. Track titles, artist names, lyrics, and other user or catalog metadata retain their language; `--language` selects catalog metadata, not the CLI language. Results use stdout; progress, errors, and interactive prompts use stderr. All commands, including queries and inspections, default to readable text. Only an explicit `--json` emits JSON; it can appear before or after the command. Scripts that parse results must request it:

```bash
hiro doctor --json | python -m json.tool
hiro --json session show
```

`-q` retains result output. Exit status is 0 for successful actions, 1 for failed checks/partial batches or runtime failures, and 2 for invalid inputs or known domain errors. Doctor only uses failed-check exit status with `--strict`.

## Acknowledgments

This project benefited from the following open-source references:

- [apple-auth/apple-auth](https://github.com/apple-auth/apple-auth) — reference for the account authentication flow.
- [jannuary/orchestrator](https://github.com/jannuary/orchestrator) — reference for live radio key delivery.

Development was carried out by the Deepseek V4.1 Flash, Qwen4-Max, and Gemini-4-Neon models within the Deepseek Harness environment.

## License

[AGPL-3.0](LICENSE)
