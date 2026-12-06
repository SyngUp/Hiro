# Hiro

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

## Quick start

### 1. Check local environment

```bash
hiro doctor
```

`hiro run` automatically fetches and caches the FPS certificate bundle at `state/fps_cert.der`
(or `<state>/fps_cert.der`) when absent; pass `--cert <path>` to override with a local DER file.
This repository does not ship certificates or credentials.

### 2. Create or inspect a device profile

Create a local device profile under `state/` (or pass `--state <dir>`), then list
or verify it:

```bash
hiro device new --username you@example.com
hiro device list
hiro device verify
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
fail fast before network requests; music-video stream muxing is not supported). Lyrics (TTML) are
skipped gracefully when no `Media-User-Token` is available. Individual track failures do not abort
the rest of the batch; Hiro prints a JSON summary with `succeeded`/`failed` lists and exits
non-zero if any item failed.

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

## CLI reference

| Command | Purpose |
|---|---|
| `hiro run [url ...]` | Resolve song, album, playlist, or batch links (`--batch-file`, `--tracks 1,3,5-7`), auto-fetch/cache FPS cert if missing, acquire keys, write decrypted faststart `.m4a` with MP4 tags & cover art (`--quality alac|hi-res|atmos|ac3|aac|auto`, `-o/--out` file or directory, `--overwrite`, `--state`, `--store-state`, `--session`, `--cert`, `--timeout`, `--retries`). |
| `hiro login` | Sign in and save reusable session files (direct Android native login by default; optional `--use-pet` for GSA + PET acceleration, `--no-pet` compatibility alias, `--email`, `--platform auto|android|macos`, `--password-file`, `--two-factor`, `--state`, `--store-state`, `--session-out`, `--timeout`, `--retries`). |
| `hiro device <subcmd>` | Manage device directories: `new`, `import`, `list`, `show`, `verify`, `export`, `remove`. |
| `hiro session <subcmd>` | Inspect local `session.json` summary (`show`: storefront, GUID shape, cookie count/domains without secrets) or verify validity online (`check`: `<=2` requests, `--session`, `--state`, `--store-state`, `--timeout`, `--retries`). |
| `hiro doctor` | Inspect local capabilities; `--state <dir>` / `--cert <path>` check workspace readiness; `--net` probes five remote endpoints (bag, GSA lookup, AMP web, play host, certificate CDN; supports `--timeout`, `--retries`). |
| `hiro identity` | Derive device identifiers offline from `--username` or `--android-id`. |
| `hiro link <url>` | Parse a media URL into resource identifiers. |
| `hiro spc` | Build an SPC v2 message and matching session materials (`--cert`, `--key-uri`, `--adam-id`, `-o/--out`). |
| `hiro ckc` | Unwrap a CKC payload using saved SPC materials (`--ckc`, `--materials`). |

Common network flags supported by online commands (`run`, `login`, `session check`, `doctor --net`,
`device new`, `device import`): `--proxy <url>`, `--cacert <pem>`, `--insecure`;
`run`, `login`, `session check`, and `doctor` also accept `--timeout <seconds>` and `--retries <n>`.

Global logging flags supported by all commands (emitted to `stderr`, keeping `stdout`
pure JSON): default shows concise single-line stage progress (`INFO`), `-v`/`--verbose`
enables `DEBUG` with sanitized per-request HTTP summaries, and `-q`/`--quiet` suppresses
progress output (errors only).

Run `hiro <command> --help` for full option details.

## Project layout

```text
Hiro/
  hiro/             Core package (CLI, runtime, media/key pipeline, auth subpackage)
  tests/            Unit test suite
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

## License

GNU Affero General Public License v3.0 (`AGPL-3.0-only`) — see [`LICENSE`](LICENSE).
