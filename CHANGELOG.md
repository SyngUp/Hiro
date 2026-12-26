# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project aims
to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- Applied TLS protocol bounds through delegated truststore properties so wrapped contexts retain the requested minimum and maximum versions without weakening certificate or hostname verification.
- Restored CI checks for the explicit-JSON CLI contract, report-directory output, public-module documentation coverage, and cross-platform type annotations; typecheck failures now fail CI.
- Fixed fragmented MP4 decryption to inherit each track's `moov/mvex/trex` default sample size when `trun` omits per-sample sizes and `tfhd` omits its default.
- Added track, fragment, and size-source context to fragmented MP4 sample-size errors, with separate diagnostics for malformed box metadata and unavailable initialization defaults.
- Fixed CLI account selection so an explicit email with an empty password cannot fall back to another saved account. Unified input validation, non-consuming 2FA file reads, password whitespace preservation, stderr prompts, and safe path quoting in recovery commands.
- Protected device creation, imports, backup restore, and ALAC repairs with staged validation/replacement and backups or no-overwrite commits. Device exports include the default session file; identity checks reject unusable profiles, and remote unbind rejects malformed success responses.
- Corrected configuration precedence for inspection modes and boolean reverse flags, enabled missing command sections, rejected option abbreviations, and made help/version independent of invalid configuration. Multiple run URLs can be interspersed with options.
- Unified station URL and radio output controls, including sidecars, lyrics format, verification, fsync, codec fallback, playlist export, track concurrency, and explicit stream naming templates.
- Corrected session error classification/readiness, certificate usability checks, and doctor networking to honor configured TLS/proxy/timeout/retries. Doctor combines local/network/self-test reports and supports strict failure status.

### Changed
- Python package metadata now requires Python 3.11, matching runtime imports and documentation.
- Grouped media command help with examples and template fields; synchronized English/Chinese references and retry defaults. `--muxer python` is the documented default. Quiet controls stderr logs while retaining result stdout; inspection help discloses state/cache updates.
- CLI text is consistently English while track metadata retains its language. All commands default to readable text and emit JSON only with an explicit `--json`, before or after the command. Configuration inspection follows the same output rules; TOML cannot enable JSON output.
- Full command help is available through `--help`, with command-specific options before Common options. Removed redundant output/help switches and the obsolete muxer alias; uploads always verify TLS certificates.
- Inspection summaries group each track compactly, retain specific output-check failures, and keep detailed transport data behind `--json`.

### Added
- Added `--no-config`, boolean reverse flags, `doctor --strict`, and device backup listing/selection plus expected-GUID checks for indexed remote unbinding.
- Added `hiro device migrate-wrapper <wrapper-data-dir>` with `--state`, `--overwrite`, and `--json` to migrate complete wrapper data into verified Hiro state using pure Python. Migration preserves account cookies and tokens, warns on expiry, rejects DSID mismatches, protects existing targets, and explicitly marks the inferred cached subscription status used by the default precheck.
- Classic MV key derivation can now derive the per-account 384-byte media VM seed in pure Python from the state directory's `IC-Info.sids`, the account Android ID, the device profile MID, and the sinf2 descriptor metadata (lifted semantic IR; no native library at runtime), covering video (`TT=0x25`), audio (`TT=0x24`), and closed-caption subtitle (`TT=0x23`) tracks. `Runtime.create` binds this account material automatically when `IC-Info.sids` is present, `hiro classic media-d80 --set/--show` manages the captured-seed fallback `<state>/media_d80.bin`, and `hiro classic derive/decrypt` accepts `--state <dir>` or `--d80 <file>`. Also fixed Classic `sinf2` IV extraction via ASN.1 DER metadata parsing (avoiding false `04 10` hits in encrypted payloads) and `p608` -> `c608` codec box patching for Classic CEA-608 subtitles. Classic media seed bindings are instance-scoped per `Runtime` (no embedded account seed and no cross-instance global state), optional corrupt account inputs are ignored with diagnostics instead of blocking runtime creation, and codec box patching only rewrites sample entries for tracks that were actually decrypted. Accounts without a pre-existing `IC-Info.sids` can now bootstrap a full subscription key bag through the 628-byte bootstrap sbsync and derive `(x16, C384)` directly from the decrypted h3 record2 in pure Python, with the 23 missing `classic_sids` semantic-IR blocks merged. The subKeyBag `Traw` derivation now follows the native mid18/K26/TLV#8 stages, the seed-expansion static data pages are complete, and fresh JP/CN accounts were verified end-to-end against live Classic MV assets.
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
