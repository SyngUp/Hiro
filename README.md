# Hiro

[![CI](https://github.com/SyngUp/Hiro/actions/workflows/ci.yml/badge.svg)](https://github.com/SyngUp/Hiro/actions/workflows/ci.yml)

[中文](README.zh-CN.md)

**Pure Python key acquisition and sample decryption toolkit.** Resolve media links,
manage local device identities, sign in to obtain a reusable store session, and
decrypt audio streams in pure Python.

## Highlights

- **Self-contained Python package.** Core link parsing, identity derivation,
  container key handling, media segment processing, and stream decryption are
  implemented in Python with `cryptography` and `kotone` as runtime dependencies.
- **Complete CLI workflow.** Manage device profiles (`hiro device`), sign in to
  create reusable session files (`hiro login`), and resolve/decrypt tracks
  (`hiro run`) from a single `hiro` entry point.
- **Built-in diagnostics.** `hiro doctor` inspects local capability availability
  and can optionally probe endpoint connectivity (`--net`).
- **Modular subcommands.** Standalone helpers (`identity`, `link`, `spc`, `ckc`)
  support offline inspection and building blocks independently of the full pipeline.

## Install

Requires Python 3.10+, `git`, `cryptography>=41.0`, `httpx[http2]>=0.27`, and `kotone`
(fetched automatically via PEP 508 Git direct dependency from
`https://github.com/SyngUp/Kotone.git`; requires access to the `SyngUp/Kotone` repository).

```bash
python -m venv .venv
# Windows PowerShell (automatically installs kotone from Git)
.venv\Scripts\python.exe -m pip install -e .
# Linux / macOS
.venv/bin/python -m pip install -e .
```

If you install from a wheel with `--no-deps` or want to pre-install `kotone` first:

```bash
pip install git+https://github.com/SyngUp/Kotone.git
```

Optional accelerated AES and system CA trust support:

```bash
pip install -e ".[fast-aes,system-ca]"
```

Check the installation:

```bash
hiro --version
python -m hiro --help
```

See [`CHANGELOG.md`](CHANGELOG.md) for release notes and [`examples/`](examples/) for minimal Python API scripts (`single_track.py`, `album_batch.py`, `session_check.py`).

## Quick start

### 1. Check local environment

```bash
hiro doctor
```

`hiro run` automatically fetches and caches the FPS certificate bundle at `state/fps_cert.der`
(or `<state>/fps_cert.der`) when absent; pass `--cert <path>` to override with a local DER file.
This repository does not ship certificates or credentials.

### 2. Create or inspect a device profile

Create a local device profile under `state/` (or pass `--state <dir>`), list or verify it,
and inspect or unbind remote account device slots (useful when hitting error `3058` slot limit):

```bash
hiro device new --username you@example.com
hiro device list
hiro device verify

# Inspect remote account device slots (fresh sign-in recommended; masked GUIDs by default)
hiro device slots --state state/store_dev --email you@example.com --password-file pw.txt

# Preview or unbind a removable remote slot (--remote + --dry-run, or --yes to confirm)
hiro device unbind --remote --index 9 --dry-run --state state/store_dev --email you@example.com --password-file pw.txt
hiro device unbind --remote --guid <slot-guid-or-prefix> --yes --state state/store_dev --email you@example.com --password-file pw.txt
```

### 3. Sign in to obtain a session

**Default (direct Android native login, no GSA device profile required):**

```bash
hiro login --email you@example.com --store-state state/store_dev --state state --password-file pw.txt --two-factor file:code.txt
```

`hiro login` defaults to direct Android native password login (`--no-pet` is kept as a
compatibility alias), using the full 111-byte store `guid` and writing `session.json` directly.
Registered store devices sign in with 0 2FA prompts; new devices prompt for a 6-digit code
(`-22947`) and retry automatically with `attempt=2`. If `--password-file` or `--two-factor` is
omitted, Hiro prompts interactively.

**Optional acceleration (GSA + PET):** pass `--use-pet` together with a main GSA device profile
in `--state` for optional 2FA-reduction acceleration or bulk new-device provisioning workflows:

```bash
hiro login --use-pet --email you@example.com --platform auto --state state/gsa --store-state state/store_dev --password-file pw.txt
```

### 4. Acquire key and decrypt media

**Single track:**

```bash
hiro run "<song-link>" --quality alac -o out.m4a
```

**Album, playlist, and batch downloads:** pass an album or playlist URL, multiple URLs, or a
`--batch-file <urls.txt>` manifest (one URL per line, `#` comments ignored). Use `-o <dir>`
for the output directory (default: `out/`, naming tracks with `{artist} - {title}` by default,
falling back to `{adamId}.m4a` when metadata is absent) and `--tracks` to pick a 1-based subset.
Downloaded `.m4a` files automatically receive pure-Python MP4 tags (title, artist, album, track,
disc, date, genre, composer), embedded JPEG/PNG cover artwork, and faststart (`moov` before `mdat`).
Valid `--quality` choices are `alac`, `hi-res`, `atmos`, `ac3`, `aac`, and `auto` (invalid values
fail fast before network requests). For `music-video` links and Classic non-fragmented assets (`sinf2` + `.m4v`/`.m4p`), Hiro automatically runs the bundled pure-Python Classic `sinf2` VM for video/audio/subtitle tracks, verifies chunk MD5 hashes, decrypts all tracks in place (video offset-16/stride-512/chunk-32 CBC, audio/subtitle full-sample CBC), patches codec boxes (`drms`→`mp4a`, `drmi`→`avc1`, `sinf`→`free`), and selects resolution via `--video-quality best|1080p|720p|480p|sd` (aliases `hdmv`/`sdmv`). Lyrics (TTML) are
fetched automatically via the `apiToken` → `createMusicToken` chain (`--lyrics` enabled by default;
disable with `--no-lyrics`), cached in `session.json` (summarized without secrets by `hiro session show`),
and embedded into `©lyr` (tracks without lyrics are marked `unavailable` and skipped gracefully). Individual track failures do not abort
the rest of the batch; Hiro prints a concise human-readable summary by default (or the full
JSON summary with `succeeded`/`failed` lists when `--json` is passed) and exits non-zero if any item failed.

```bash
# Download an entire album or a track subset into a directory
hiro run "<album-or-playlist-link>" --quality alac --tracks 1,3,5-7 -o downloads/

# Download multiple URLs and/or a manifest file
hiro run "<url-1>" "<url-2>" --batch-file urls.txt --quality alac -o downloads/
```

The FPS certificate is fetched and cached automatically under `<state>/fps_cert.der` on first run.
To override the state directory, session file, or certificate path explicitly:

```bash
hiro run "<media-link>" \
  --quality alac \
  --state state \
  --session state/session.json \
  --cert /path/to/custom_fps_cert.der \
  -o out.m4a
```

**Concurrent segments and session relogin:** segment downloads use a bounded `ThreadPoolExecutor`
(default `--concurrency 4`, configurable `1`–`8`) with idempotent Range retries and in-order `.part`
atomic assembly. If the saved store session expires mid-run (HTTP 401 or rejection `failureType`),
`hiro run` reports a clear relogin command; pass `--relogin --email <email>` with `--password-file <path>`
(or enter the password interactively; passwords are never cached or written to disk) to re-authenticate once automatically:

```bash
hiro run "<song-link>" --quality alac --concurrency 4 --relogin --email <email> --password-file password.txt -o out.m4a
```

**Subscription precheck and post-download verification:** before issuing `subPlaybackDispatch`,
`hiro run` performs a lightweight subscription precheck (using cached `subscriptionStatus` in
`session.json` with 0 extra requests, or probing the lightweight subscription status / account-flags
endpoints when absent) and fails fast with a clear diagnosis if the account has no active
subscription or is expired/restricted (distinct from `3058` / `5113`). Pass `--skip-precheck` to
bypass this check. After decryption and remuxing, Hiro inspects the written MP4/M4A duration,
sample rate, and size against dispatch/catalog/playlist metadata and logs warnings on mismatches
without deleting the file.

**Subscription lease lifecycle (Python API & batch runs):** `hiro.subplayback` provides
`lease_start` (`sync_type=308` JSON `lease-start`), `lease_renew` (`lease-renew`, with optional
`salableAdamId`), and `lease_stop` (idempotent local lease/keybag cleanup, matching the protocol
where `subPlaybackDispatch` has no remote `lease-stop` HTTP action). `Runtime.run(..., lease=True)`
and `Runtime.run_batch(..., lease=True)` manage `start -> track loop (auto-renew near expiry) -> finally stop`
deterministically even on mid-batch errors.

## CLI reference

| Command | Purpose |
|---|---|
| `hiro run [url ...]` | Resolve song, album, playlist, or batch links (`--batch-file`, `--tracks 1,3,5-7`), preview execution without downloading (`--dry-run`) or inspect available stream variants (`--list-variants`), run lightweight subscription precheck (skippable via `--skip-precheck`), auto-fetch/cache FPS cert if missing, acquire keys, download segments concurrently (`--concurrency 1-8`, default `4`), optionally auto-relogin on expired session (`--relogin --email` + `--password-file`/prompt, never cached), exchange & cache `Media-User-Token` (`--lyrics`/`--no-lyrics`) to embed TTML `©lyr`, write decrypted faststart `.m4a` with MP4 tags & cover art, and verify output duration/sample rate/size (`--quality alac|hi-res|atmos|ac3|aac|auto`, `-o/--out` file or directory, `--overwrite`, `--state`, `--store-state`, `--session`, `--cert`, `--timeout`, `--retries`). |
| `hiro login` | Sign in and save reusable session files (direct Android native login by default; optional `--use-pet` for GSA + PET acceleration, `--no-pet` compatibility alias, `--email`, `--platform auto|android|macos`, `--password-file`, `--two-factor`, `--state`, `--store-state`, `--session-out`, `--timeout`, `--retries`). |
| `hiro device <subcmd>` | Manage local device directories (`new`, `import`, `list`, `show`, `verify`, `export`, `remove`) and remote account device slots (`slots`, `unbind --remote`; supports `--email`/`--password-file` fresh auth, `--dry-run`, and `--yes` to resolve error `3058`). |
| `hiro session <subcmd>` | Inspect local `session.json` summary (`show`: storefront, GUID shape, cookie count/domains without secrets) or verify validity online (`check`: `<=2` requests, `--session`, `--state`, `--store-state`, `--timeout`, `--retries`). |
| `hiro doctor` | Inspect local capabilities; `--state <dir>` / `--cert <path>` check workspace readiness; `--net` probes five remote endpoints (bag, GSA lookup, AMP web, play host, certificate CDN; supports `--timeout`, `--retries`). |
| `hiro identity` | Derive device identifiers offline from `--username` or `--android-id`. |
| `hiro link <url>` | Parse a media URL into resource identifiers. |
| `hiro spc` | Build an SPC v2 message and matching session materials (`--cert`, `--key-uri`, `--adam-id`, `-o/--out`). |
| `hiro ckc` | Unwrap a CKC payload using saved SPC materials (`--ckc`, `--materials`). |
| `hiro classic <subcmd>` | Offline Classic `sinf2` VM key derivation (`derive --sinf2 <file> --track audio\|video\|subtitle`) and non-fragmented `.m4p`/`.m4v`/`.mp4` multi-track decryption (`decrypt <in> -o <out>` with `--keys-json`, `--<track>-sinf2`, or `--<track>-key/--<track>-iv`). |

Common network flags supported by online commands (`run`, `login`, `session check`, `doctor --net`,
`device new`, `device import`, `device slots`, `device unbind`): `--proxy <url>`, `--cacert <pem>`, `--insecure`;
`run`, `login`, `session check`, `doctor`, `device slots`, and `device unbind` also accept `--timeout <seconds>` and `--retries <n>`.

Global output and logging flags supported by all commands (progress logs are emitted to `stderr`,
leaving `stdout` clean for results):
- **Output policy (`--json`):** action commands (`run`, `login`, `spc`, `ckc`, `classic derive`/`decrypt`,
  `device new`/`import`/`remove`/`unbind`) print a concise human-readable summary to `stdout` by default;
  pass `--json` to print the full structured JSON payload. Inspection/query commands (`identity`, `link`,
  `doctor`, `session show`/`check`, `device list`/`show`/`verify`/`export`/`slots`, `run --dry-run`,
  `run --list-variants`, `device unbind --dry-run`) print JSON by default.
- **Logging (`-v`/`--verbose`, `-q`/`--quiet`):** default shows concise single-line stage progress (`INFO`);
  `-v`/`--verbose` enables `DEBUG` with sanitized per-request HTTP summaries; `-q`/`--quiet` suppresses
  progress output and human-readable completion summaries (errors only; combine `-q --json` for pure JSON).

### Global configuration (`hiro.toml`)

Hiro automatically reads `./hiro.toml` from the current working directory when present, or an
explicit TOML file via `--config <path>` (supported globally and on subcommands other than `spc`,
where `--config` remains the hex device config ID; pass `--config <file>` before `spc`).
Explicit CLI options always take precedence over values in `hiro.toml`.

```toml
# Optional global defaults (top-level or under [defaults] / [network])
state = "state"
store-state = "state/store"
quality = "alac"
concurrency = 4
proxy = "http://127.0.0.1:7890"
cacert = "certs/ca.pem"
timeout = 30.0
retries = 2

# Optional per-command overrides ([run], [login], [doctor], [session], [device])
[run]
lyrics = true
name-template = "{track:02d} - {title}"
```

Run `hiro <command> --help` for full option details.

## Project layout

```text
Hiro/
  hiro/             Core package (CLI, runtime, media/key pipeline, auth subpackage)
  tests/            Unit test suite
  examples/         Minimal public Python API usage scripts
  dev/              Development documentation, task history, and internal tools
  pyproject.toml    Package metadata and console entry point
  README.md         English documentation
  README.zh-CN.md   Chinese documentation
  LICENSE           GNU AGPL v3.0
```

## Usage boundaries

This toolkit only operates on inputs, certificates, and credentials you supply
yourself. Keep local state directories (`state/`, `device.json`, `session.json`,
password files) private and out of version control. Whether you may access or
process specific media streams depends on your local laws and applicable terms
of service.

## Development

Development setup, test execution, and internal repository documentation live in
[`dev/README.md`](dev/README.md) and [`dev/DEVELOPMENT.md`](dev/DEVELOPMENT.md).

CI runs `python -m unittest discover -s tests -t .` across Python 3.11–3.13 (install test and build extras with `pip install -e ".[dev]"`) and builds wheel/sdist artifacts via `python -m build`.

## License

GNU Affero General Public License v3.0 (`AGPL-3.0-only`) — see [`LICENSE`](LICENSE).
