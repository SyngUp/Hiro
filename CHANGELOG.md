# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project aims
to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Removed
- Removed standalone research subcommands (`hiro identity`, `hiro link`, `hiro spc`, `hiro ckc`);
  underlying `hiro.identity`, `hiro.spc`, and `hiro.ckc` modules remain available for the `run` pipeline and library callers.
- Removed legacy CLI flags and config keys: `--no-pet` / `no_pet`, `--sms`, `--sms-phone`,
  `--backend` / `backend`, `subplayback-dispatch` playback source alias, and `store_login` `mode='auto'|'password'` aliases.
- Removed the external WSL `native` auth backend (`hiro.backends.native`, `hiro.backends.wsl`);
  authentication now uses the single pure-Python `port` backend.
- Removed deprecated compatibility and offline probe modules (`hiro.auth.amp_token`,
  `hiro.auth.gsa_provisioning`, `hiro.auth.state_probe`) as well as the `pycryptodome` fallback
  and `DEFAULT_TLV*` constant aliases in `hiro.sbsync`.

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
