# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project aims
to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Added live-radio decryption and recording over the Android native session path (`hiro/radio.py`, `Runtime.run_radio`, `hiro radio <station> --duration <sec>`, and `hiro run <station-url>` support including `--list-variants` and `--dry-run`): station discovery, CMAF asset/certificate resolution with licence server allowlist validation, `skd://linear/` FPS SPC/CKC unwrapping via `kotone`, multi-DRM `#EXT-X-KEY` filtering, automatic key-rotation handling, and fMP4 `tfdt`/`sidx` timestamp rebasing.

- Added automatic ALAC damaged-frame repair to the download pipeline: `hiro run` scans and repairs finished lossless tracks (`--no-alac-repair` disables it), `--ffmpeg-verify` adds an optional full decode check, and `hiro repair-alac <file> [--dry-run] [-o <out>]` scans or repairs a local file. The scanner now streams with bounded reads instead of loading whole files.
- Added `--lyrics-format plain|lrc|karaoke|ttml` and `--save-sidecars` to `hiro run`, wired to the TTML renderer and sidecar naming helpers.
- Made the finished-download commit use a cross-platform no-replace atomic rename (`renameat2` / `renamex_np` / Windows `os.rename`) so concurrent writers cannot clobber an existing output, and switched tag/faststart rewrites to fixed 8 KiB streaming copies with a `moov` size guard.
### Deprecated
- Deprecated and archived the GrandSlam (GSA) SRP and PET store login stack (`hiro/auth/gsa.py`,
  `hiro/auth/srp.py`, `hiro/login_flow.py`, and PET-only helpers extracted from `hiro/auth/store.py`,
  `hiro/backends/port.py`, and `hiro/auth_types.py`) into `hiro/deprecated/` with regression tests
  under `tests/deprecated/`. Device provisioning service discovery (`GSA_LOOKUP` in `hiro/auth/profile.py`)
  remains active.

### Removed
- Removed GSA + PET login entrypoints from the active CLI, config, runtime, and backend protocol:
  `--use-pet` / `use_pet`, `--platform` / `platform`, `AuthBackend.account_login`, `StoreClient.login_with_pet`,
  and `doctor` top-level `sms_verification` (direct Android native password login is now the sole login flow).
- Removed standalone research subcommands (`hiro identity`, `hiro link`, `hiro spc`, `hiro ckc`);
  underlying `hiro.identity`, `hiro.spc`, and `hiro.ckc` modules remain available for the `run` pipeline and library callers.
- Removed legacy CLI flags and config keys: `--no-pet` / `no_pet`, `--sms`, `--sms-phone`,
  `--backend` / `backend`, `subplayback-dispatch` playback source alias, and `store_login` `mode='auto'|'password'` aliases.
- Removed the external WSL `native` auth backend (`hiro.backends.native`, `hiro.backends.wsl`);
  authentication now uses the single pure-Python `port` backend.
- Removed deprecated compatibility and offline probe modules (`hiro.auth.amp_token`,
  `hiro.auth.gsa_provisioning`, `hiro.auth.state_probe`) as well as the `pycryptodome` fallback
  and `DEFAULT_TLV*` constant aliases in `hiro.sbsync`.

## [0.1.1] - 2026-12-10

### Fixed
- The store device profile now follows the account storefront: `backend()`/`backend_for()` pass the persisted session storefront into provisioning, first-boot bootstrap uses the storefront from the native login response, and login reconciles `device.json` when it disagrees with the session.
- `5113`/`3077`/`3046` playback-authorization codes are no longer misread as an expired session. The subscription precheck now surfaces a clear authorization/service error (no forced relogin, no batch abort), and the non-existent `getSubscriptionStatusSrv` probe was removed so only `account-flags` is queried.

## [0.1.0] - 2026-12-06

### Added
- Pure Python `hiro` CLI and `Runtime` pipeline (`run`, `login`, `device`, `session`,
  `doctor`, `identity`, `link`, `spc`, `ckc`) with structured JSON stdout output and
  sanitized `stderr` logging (`-v`/`--verbose`, `-q`/`--quiet`).
- Device identity and ADI state management (`hiro device new|import|list|show|verify|export|remove`),
  plus remote account device slot inspection and removal (`hiro device slots`, `hiro device unbind --remote`).
- Direct Android native store login (`hiro login`) and optional GSA + PET acceleration (`--use-pet`),
  interactive/file/command 2FA handling, SMS verification support, and automatic `--relogin` on `hiro run`.
- Local session inspection (`hiro session show`) and lightweight online validity verification
  (`hiro session check`).
- Key acquisition and media decryption pipeline supporting `subplayback` (with pure-Python `sbsync`)
  and `enhanced-hls`, `kotone`-backed SPC v2 construction/inspection, CKC unwrapping, FPS certificate
  auto-fetching/caching, and `alac`, `hi-res`, `atmos`, `ac3`, `aac`, and `auto` quality selection.
- Single-track, album, playlist, and `--batch-file` downloads with `--tracks` selection,
  concurrent segment downloads (`--concurrency`), lightweight subscription precheck (`--skip-precheck`),
  pure-Python MP4 metadata tagging, artwork embedding, TTML lyrics fetching, faststart remuxing,
  and post-write MP4/fMP4 output verification.
- Local capability, state readiness, and endpoint TLS/connectivity diagnostics (`hiro doctor` / `--net`),
  plus `kotone` offline SPC inspection (`hiro.spc.inspect_spc`) and self-test integration
  (`hiro.doctor.run_kotone_selftest`).
- Single-source package version alignment between `pyproject.toml` and `hiro.__version__`.
- GitHub Actions CI matrix across Python 3.11–3.13 with `unittest` regression suite and
  wheel/sdist build checks.
