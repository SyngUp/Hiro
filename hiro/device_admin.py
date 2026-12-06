"""Local device identity directory management (list, show, verify, export, import, remove)."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile

from .backends.port import (
    DEFAULT_STOREFRONT,
    DeviceProfile,
    describe_profile_kind,
    import_state_directory,
)
from .errors import ConfigError
from .identity import (
    DEVICE_ID_LEN,
    GUID_LEN,
    STORE_GUID_LEN,
    android_id_from_username,
    device_id_from_android_id,
    f4_from_android_id,
    hardware_hash_from_android_id,
)

DEVICE_FILE = "device.json"
IDENTITY_NAME = "identity.json"
STATE_NAME = "adi.pb"
STORE_IDENTITY_FILE = "store-identity.json"
SESSION_FILES = frozenset({"account.json", "store.json"})
REMOVED_MARKER = ".removed-"
SUPPORTED_IDENTITY_VERSIONS = (1, 3, 4)
SUPPORTED_ADI_VERSIONS = (1, 3)
PROFILE_STORE = 0xFFFFFFFFFFFFFFFF
PROFILE_GRANDSLAM = 0xFFFFFFFFFFFFFFFE

_HEX12_RE = re.compile(r"^[0-9a-fA-F]{12}$")
_HEX16_LOWER_RE = re.compile(r"^[0-9a-f]{16}$")
_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_UUID36_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_ADI_FILE_RE = re.compile(r"^adi(?:-[0-9a-fA-F]{8})?\.pb$")


def is_adi_state_filename(name: str) -> bool:
    return bool(_ADI_FILE_RE.match(name))


def is_identity_root_filename(name: str) -> bool:
    return name in (DEVICE_FILE, IDENTITY_NAME, STORE_IDENTITY_FILE) or is_adi_state_filename(name)


def classify_guid_shape(value: str | None) -> str:
    if not value:
        return "absent"
    if len(value) == GUID_LEN and value.count(".") == 5:
        return "wrapper-111"
    if len(value) == STORE_GUID_LEN and _HEX12_RE.match(value):
        return "store-12hex"
    if len(value) == DEVICE_ID_LEN and _UUID36_RE.match(value):
        return "device-id-36"
    return f"unknown(len={len(value)})"


def _mask_identifier(value: str | None) -> str:
    if not value:
        return ""
    if len(value) <= 8:
        return value[:2] + "..." + value[-2:] if len(value) > 4 else "***"
    if len(value) <= 16:
        return value[:4] + "..." + value[-4:]
    return value[:6] + "..." + value[-4:]


def _sha256_prefix(path: Path, length: int = 8) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()[:length]


def _file_role(name: str) -> str:
    if is_identity_root_filename(name):
        return "identity-root"
    if name in SESSION_FILES:
        return "session"
    return "other"


def _read_json_dict(path: Path) -> tuple[dict | None, str | None]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"cannot read {path.name}: {exc}"
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        return None, f"invalid JSON in {path.name}: {exc}"
    if not isinstance(parsed, dict):
        return None, f"{path.name} must contain a JSON object"
    return parsed, None


def _find_adi_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(
        (p for p in directory.iterdir() if p.is_file() and is_adi_state_filename(p.name)),
        key=lambda p: p.name,
    )


def _is_reference_identity_dict(data: dict) -> bool:
    return "version" in data or "hardware_hash" in data


def _is_hiro_identity_dict(data: dict) -> bool:
    return any(k in data for k in ("username", "android_id")) and not _is_reference_identity_dict(data)


def _profile_kind(profile_value: int | None) -> str:
    if profile_value == PROFILE_STORE:
        return "store"
    if profile_value == PROFILE_GRANDSLAM:
        return "grandslam"
    if profile_value is None:
        return "unknown"
    return hex(profile_value)


def _derive_store_guid(device_id: str) -> str:
    return hashlib.sha1(("hiro:store-guid:v1:" + device_id).encode("utf-8")).hexdigest()[:12].upper()


def _parse_reference_identity_fields(data: dict) -> dict:
    version = data.get("version")
    if not isinstance(version, int) or version not in SUPPORTED_IDENTITY_VERSIONS:
        raise ValueError("unsupported store identity version")
    device_id = data.get("device_id")
    if not isinstance(device_id, str) or len(device_id) != DEVICE_ID_LEN:
        raise ValueError("store identity device_id must be a UUID string")
    raw_hw = data.get("hardware_hash")
    if not isinstance(raw_hw, str):
        raise ValueError("store identity lacks hardware_hash")
    hw = bytes.fromhex(raw_hw)
    if len(hw) != 20:
        raise ValueError("store identity hardware_hash must be 20 bytes")
    guid = data.get("guid")
    if guid is None:
        guid = _derive_store_guid(device_id)
    elif not isinstance(guid, str) or not _HEX12_RE.match(guid):
        raise ValueError("store identity guid must be 12 hex characters")
    return {
        "version": version,
        "device_id": device_id,
        "guid": guid.upper(),
        "hardware_hash": hw,
    }


def _parse_adi_envelope(data: bytes) -> dict:
    """Validate ADI state file framing: version (1 or 3), length, prefix boundary, and 16B block alignment."""
    minimum = 8 + 16 + 16 + 20
    if len(data) < minimum:
        raise ValueError("truncated ADI state file")
    version = int.from_bytes(data[0:4], "big")
    if version not in SUPPORTED_ADI_VERSIONS:
        raise ValueError("unsupported ADI state file version")
    prefix_size = int.from_bytes(data[4:8], "big")
    if prefix_size > len(data) - minimum:
        raise ValueError("ADI state prefix exceeds the file boundary")
    ciphertext_offset = 8 + prefix_size + 16
    tag_offset = len(data) - 20
    ciphertext_size = tag_offset - ciphertext_offset
    if ciphertext_size <= 0 or ciphertext_size % 16 != 0:
        raise ValueError("ADI ciphertext is not a complete sequence of blocks")
    return {
        "version": version,
        "prefix_len": prefix_size,
        "ciphertext_len": ciphertext_size,
        "total_len": len(data),
    }


def _authenticate_adi_via_port(
    adi_path: Path,
    *,
    hardware_hash: bytes,
    device_id: str,
    guid: str | None,
    native_dir: Path | None = None,
):
    """Delegate ADI tag verification (data[4:-20]) and decryption through backends.port."""
    if native_dir is not None:
        profile, _identity = import_state_directory(native_dir, adi_path.name)
        return profile.state
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp)
        effective_dev = device_id if _UUID36_RE.match(device_id or "") else "00000000-0000-0000-0000-000000000000"
        effective_guid = guid.upper() if guid and _HEX12_RE.match(guid) else _derive_store_guid(effective_dev)
        (staging / IDENTITY_NAME).write_text(
            json.dumps(
                {
                    "version": 1,
                    "guid": effective_guid,
                    "device_id": effective_dev,
                    "hardware_hash": hardware_hash.hex(),
                }
            ),
            encoding="utf-8",
        )
        shutil.copy2(adi_path, staging / adi_path.name)
        profile, _identity = import_state_directory(staging, adi_path.name)
        return profile.state


def is_device_directory(path: Path) -> bool:
    if not path.is_dir():
        return False
    if (path / DEVICE_FILE).is_file() or (path / IDENTITY_NAME).is_file() or (path / STORE_IDENTITY_FILE).is_file():
        return True
    return bool(_find_adi_files(path))


def detect_directory_layout(directory: Path) -> str:
    has_device = (directory / DEVICE_FILE).is_file()
    has_adi = bool(_find_adi_files(directory))
    has_ref_identity = False
    ident_path = directory / IDENTITY_NAME
    if ident_path.is_file():
        ident_data, err = _read_json_dict(ident_path)
        if err is None and ident_data is not None:
            has_ref_identity = _is_reference_identity_dict(ident_data)
    if has_device and (has_adi or has_ref_identity):
        return "hybrid"
    if has_device:
        return "hiro"
    if has_adi or has_ref_identity:
        return "reference"
    if ident_path.is_file() or (directory / STORE_IDENTITY_FILE).is_file():
        return "hiro"
    return "unknown"


def show_device(device_dir: Path | str) -> dict:
    """Return a sanitized summary of a device state directory without exposing secret plaintext."""
    target = Path(device_dir).expanduser()
    if not target.exists():
        raise ConfigError(f"device directory does not exist: {device_dir}")
    if not target.is_dir():
        raise ConfigError(f"device path is not a directory: {device_dir}")

    layout = detect_directory_layout(target)
    files_info: list[dict] = []
    adi_files: list[str] = []
    session_files: list[str] = []

    for entry in sorted(target.iterdir(), key=lambda p: p.name):
        if not entry.is_file():
            continue
        role = _file_role(entry.name)
        if is_adi_state_filename(entry.name):
            adi_files.append(entry.name)
        if entry.name in SESSION_FILES:
            session_files.append(entry.name)
        files_info.append({
            "name": entry.name,
            "size": entry.stat().st_size,
            "sha256_prefix": _sha256_prefix(entry),
            "role": role,
        })

    android_id = ""
    guid = ""
    store_guid = ""
    device_id = ""
    storefront = ""
    platform = ""
    profile_kind = "unknown"
    has_state_body = False
    has_hardware_hash = False
    has_username = False
    parse_warnings: list[str] = []

    device_path = target / DEVICE_FILE
    if device_path.is_file():
        dev_data, err = _read_json_dict(device_path)
        if err is not None:
            parse_warnings.append(err)
        elif dev_data is not None:
            android_id = str(dev_data.get("android_id") or "")
            guid = str(dev_data.get("guid") or "")
            store_guid = str(dev_data.get("store_guid") or "")
            device_id = str(dev_data.get("device_id") or "")
            storefront = str(dev_data.get("storefront") or "")
            platform = str(dev_data.get("platform_name") or "")
            try:
                profile = DeviceProfile.from_dict(dev_data)
                has_state_body = True
                profile_kind = describe_profile_kind(profile)
                if not store_guid:
                    try:
                        store_guid = profile.store_id
                    except ValueError:
                        pass
                if not device_id:
                    try:
                        device_id = profile.store_device_id
                    except ValueError:
                        pass
            except (KeyError, TypeError, ValueError) as exc:
                parse_warnings.append(f"device.json profile invalid: {exc}")

    ident_path = target / IDENTITY_NAME
    if ident_path.is_file():
        ident_data, err = _read_json_dict(ident_path)
        if err is not None:
            parse_warnings.append(err)
        elif ident_data is not None:
            if ident_data.get("hardware_hash"):
                has_hardware_hash = True
            if ident_data.get("username"):
                has_username = True
            if not android_id and isinstance(ident_data.get("android_id"), str):
                android_id = ident_data["android_id"]
            if not device_id and isinstance(ident_data.get("device_id"), str):
                device_id = ident_data["device_id"]
            if not platform and isinstance(ident_data.get("platform"), str):
                platform = ident_data["platform"]
            raw_guid = ident_data.get("guid")
            if isinstance(raw_guid, str) and raw_guid:
                if not guid:
                    guid = raw_guid
                if not store_guid and len(raw_guid) == STORE_GUID_LEN:
                    store_guid = raw_guid.upper()

    store_ident_path = target / STORE_IDENTITY_FILE
    if store_ident_path.is_file():
        si_data, err = _read_json_dict(store_ident_path)
        if err is not None:
            parse_warnings.append(err)
        elif si_data is not None:
            if si_data.get("hardware_hash"):
                has_hardware_hash = True
            if not store_guid and isinstance(si_data.get("guid"), str):
                store_guid = si_data["guid"].upper()
            if not device_id and isinstance(si_data.get("device_id"), str):
                device_id = si_data["device_id"]

    if not store_guid and len(guid) == STORE_GUID_LEN and _HEX12_RE.match(guid):
        store_guid = guid.upper()

    return {
        "state_dir": str(device_dir),
        "layout": layout,
        "platform": platform,
        "profile_kind": profile_kind,
        "storefront": storefront,
        "android_id": android_id,
        "guids": {
            "guid_shape": classify_guid_shape(guid),
            "guid_length": len(guid),
            "guid_preview": _mask_identifier(guid),
            "store_guid_shape": classify_guid_shape(store_guid),
            "store_guid_preview": _mask_identifier(store_guid),
            "device_id_shape": classify_guid_shape(device_id),
            "device_id_preview": _mask_identifier(device_id),
        },
        "has_state_body": has_state_body,
        "has_hardware_hash": has_hardware_hash,
        "has_username": has_username,
        "adi_files": adi_files,
        "session_files": session_files,
        "files": files_info,
        "warnings": parse_warnings,
    }


def list_devices(state_root: Path | str) -> list[dict]:
    """Scan state_root for device state directories (skipping .removed-* backups)."""
    root = Path(state_root).expanduser()
    if not root.exists():
        return []
    if not root.is_dir():
        raise ConfigError(f"state root is not a directory: {state_root}")

    candidates: list[tuple[str, Path]] = []
    if is_device_directory(root):
        candidates.append((root.name or ".", root))

    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if not entry.is_dir():
            continue
        if REMOVED_MARKER in entry.name:
            continue
        if is_device_directory(entry):
            candidates.append((entry.name, entry))

    results: list[dict] = []
    for name, path in candidates:
        summary = show_device(path)
        guids = summary["guids"]
        results.append({
            "name": name,
            "path": str(path),
            "layout": summary["layout"],
            "platform": summary["platform"],
            "profile_kind": summary["profile_kind"],
            "storefront": summary["storefront"],
            "android_id": summary["android_id"],
            "guid_shape": guids["guid_shape"],
            "store_guid_shape": guids["store_guid_shape"],
            "device_id_shape": guids["device_id_shape"],
            "has_adi_pb": bool(summary["adi_files"]),
            "files_count": len(summary["files"]),
        })
    return results


def verify_device(device_dir: Path | str, *, adi_name: str | None = None) -> dict:
    """Verify device directory integrity: adi.pb tag/length/version + device.json & identity.json consistency."""
    target = Path(device_dir).expanduser()
    checks: list[dict] = []
    errors: list[str] = []
    warnings: list[str] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})
        if not ok:
            errors.append(f"{name}: {detail}")

    if not target.exists() or not target.is_dir():
        record("directory", False, f"not an existing directory: {device_dir}")
        return {
            "ok": False,
            "state_dir": str(device_dir),
            "layout": "unknown",
            "checks": checks,
            "errors": errors,
            "warnings": warnings,
        }

    layout = detect_directory_layout(target)
    if not is_device_directory(target):
        record("directory", False, "no device identity files found")
        return {
            "ok": False,
            "state_dir": str(device_dir),
            "layout": layout,
            "checks": checks,
            "errors": errors,
            "warnings": warnings,
        }

    profile: DeviceProfile | None = None
    ref_identity: dict | None = None
    hiro_identity: dict | None = None
    store_identity_data: dict | None = None
    hardware_hash_bytes: bytes | None = None
    hardware_hash_source = ""

    # 1. Verify device.json if present
    device_path = target / DEVICE_FILE
    if device_path.is_file():
        dev_data, err = _read_json_dict(device_path)
        if err is not None or dev_data is None:
            record("device.json", False, err or "unreadable")
        else:
            try:
                profile = DeviceProfile.from_dict(dev_data)
                record(
                    "device.json",
                    True,
                    f"valid {_profile_kind(profile.state.profile)} profile (platform={profile.platform_name})",
                )
            except (KeyError, TypeError, ValueError) as exc:
                record("device.json", False, f"invalid DeviceProfile/StateBody: {exc}")

            if profile is not None:
                if profile.android_id and not _HEX16_LOWER_RE.match(profile.android_id):
                    record("device.android_id", False, "android_id must be 16 lowercase hex characters")
                if profile.store_guid and not _HEX12_RE.match(profile.store_guid):
                    record("device.store_guid", False, "store_guid must be 12 hex characters")
                if profile.device_id and not _UUID36_RE.match(profile.device_id):
                    record("device.device_id", False, "device_id must be a 36-character UUID")
                if (
                    profile.android_id
                    and classify_guid_shape(profile.guid) == "wrapper-111"
                    and profile.guid.split(".")[3] != f4_from_android_id(profile.android_id)
                ):
                    record("device.guid_f4", False, "wrapper GUID segment 4 does not match android_id")

    # 2. Verify identity.json if present
    ident_path = target / IDENTITY_NAME
    if ident_path.is_file():
        ident_data, err = _read_json_dict(ident_path)
        if err is not None or ident_data is None:
            record("identity.json", False, err or "unreadable")
        elif _is_reference_identity_dict(ident_data):
            try:
                ref_identity = _parse_reference_identity_fields(ident_data)
                hardware_hash_bytes = ref_identity["hardware_hash"]
                hardware_hash_source = IDENTITY_NAME
                record(
                    "identity.json",
                    True,
                    f"valid reference identity (version={ref_identity['version']})",
                )
            except ValueError as exc:
                record("identity.json", False, f"invalid reference identity: {exc}")
        elif _is_hiro_identity_dict(ident_data):
            hiro_identity = ident_data
            aid = ident_data.get("android_id")
            iguid = ident_data.get("guid")
            idev = ident_data.get("device_id")
            uname = ident_data.get("username")
            sub_errors: list[str] = []
            if not isinstance(aid, str) or not _HEX16_LOWER_RE.match(aid):
                sub_errors.append("android_id must be 16 lowercase hex characters")
            if not isinstance(iguid, str) or classify_guid_shape(iguid) not in ("wrapper-111", "store-12hex"):
                sub_errors.append("guid has unexpected shape")
            if idev is not None and (not isinstance(idev, str) or not _UUID36_RE.match(idev)):
                sub_errors.append("device_id must be a 36-character UUID")
            if isinstance(aid, str) and _HEX16_LOWER_RE.match(aid):
                if isinstance(uname, str) and uname and android_id_from_username(uname) != aid:
                    sub_errors.append("username does not derive android_id")
                if isinstance(idev, str) and idev and idev.lower() != device_id_from_android_id(aid).lower():
                    sub_errors.append("device_id does not match android_id derivation")
                if isinstance(iguid, str) and classify_guid_shape(iguid) == "wrapper-111":
                    if iguid.split(".")[3] != f4_from_android_id(aid):
                        sub_errors.append("wrapper guid f4 does not match android_id")
            if sub_errors:
                record("identity.json", False, "; ".join(sub_errors))
            else:
                record("identity.json", True, "valid Hiro identity")
        else:
            record("identity.json", False, "unrecognized identity.json schema")

    # 3. Verify store-identity.json if present
    si_path = target / STORE_IDENTITY_FILE
    if si_path.is_file():
        si_data, err = _read_json_dict(si_path)
        if err is not None or si_data is None:
            record("store-identity.json", False, err or "unreadable")
        else:
            store_identity_data = si_data
            si_errors: list[str] = []
            sguid = si_data.get("guid")
            sdev = si_data.get("device_id")
            shw = si_data.get("hardware_hash")
            if not isinstance(sguid, str) or not _HEX12_RE.match(sguid):
                si_errors.append("guid must be 12 hex characters")
            if not isinstance(sdev, str) or not _UUID36_RE.match(sdev):
                si_errors.append("device_id must be a 36-character UUID")
            if not isinstance(shw, str) or not _HEX40_RE.match(shw):
                si_errors.append("hardware_hash must be 20 bytes (40 hex characters)")
            elif hardware_hash_bytes is None:
                hardware_hash_bytes = bytes.fromhex(shw)
                hardware_hash_source = STORE_IDENTITY_FILE
            if si_errors:
                record("store-identity.json", False, "; ".join(si_errors))
            else:
                record("store-identity.json", True, "valid store-identity metadata")

    # 4. Cross-file consistency between device.json and identity files
    if profile is not None and hiro_identity is not None:
        mismatches: list[str] = []
        if hiro_identity.get("android_id") and profile.android_id != hiro_identity.get("android_id"):
            mismatches.append("android_id mismatch")
        if hiro_identity.get("guid") and profile.guid != hiro_identity.get("guid"):
            mismatches.append("guid mismatch")
        if hiro_identity.get("device_id") and profile.device_id and (
            profile.device_id.lower() != str(hiro_identity.get("device_id")).lower()
        ):
            mismatches.append("device_id mismatch")
        record(
            "consistency.hiro_identity",
            not mismatches,
            "matches device.json" if not mismatches else "; ".join(mismatches),
        )

    if profile is not None and ref_identity is not None:
        mismatches = []
        if profile.device_id and profile.device_id.lower() != ref_identity["device_id"].lower():
            mismatches.append("device_id mismatch")
        try:
            if profile.store_id.upper() != ref_identity["guid"].upper():
                mismatches.append("store_guid mismatch")
        except ValueError:
            mismatches.append("device.json cannot resolve store_id")
        record(
            "consistency.reference_identity",
            not mismatches,
            "matches device.json" if not mismatches else "; ".join(mismatches),
        )

    if profile is not None and store_identity_data is not None:
        mismatches = []
        sdev = store_identity_data.get("device_id")
        sguid = store_identity_data.get("guid")
        if isinstance(sdev, str) and profile.device_id and profile.device_id.lower() != sdev.lower():
            mismatches.append("device_id mismatch")
        if isinstance(sguid, str):
            try:
                if profile.store_id.upper() != sguid.upper():
                    mismatches.append("store_guid mismatch")
            except ValueError:
                mismatches.append("device.json cannot resolve store_id")
        record(
            "consistency.store_identity",
            not mismatches,
            "matches device.json" if not mismatches else "; ".join(mismatches),
        )

    # 5. Verify adi.pb / adi-XXXXXXXX.pb envelope, tag, decryption, and state body
    adi_paths: list[Path] = []
    if adi_name is not None:
        explicit = target / adi_name
        if not explicit.is_file():
            record(f"adi:{adi_name}", False, "specified ADI state file not found")
        else:
            adi_paths.append(explicit)
    else:
        adi_paths = _find_adi_files(target)

    for adi_path in adi_paths:
        check_prefix = f"adi:{adi_path.name}"
        if not is_adi_state_filename(adi_path.name):
            record(f"{check_prefix}.name", False, "invalid ADI state-file name")
            continue

        try:
            raw = adi_path.read_bytes()
        except OSError as exc:
            record(f"{check_prefix}.read", False, str(exc))
            continue

        try:
            env = _parse_adi_envelope(raw)
            record(
                f"{check_prefix}.envelope",
                True,
                f"version={env['version']}, prefix={env['prefix_len']}B, ciphertext={env['ciphertext_len']}B, total={env['total_len']}B",
            )
        except ValueError as exc:
            record(f"{check_prefix}.envelope", False, str(exc))
            continue

        hw_candidate = hardware_hash_bytes
        hw_src = hardware_hash_source
        if hw_candidate is None and profile is not None and profile.android_id:
            hw_candidate = hardware_hash_from_android_id(profile.android_id)
            hw_src = "derived(android_id)"
        elif hw_candidate is None and hiro_identity is not None and isinstance(hiro_identity.get("android_id"), str):
            aid = hiro_identity["android_id"]
            if _HEX16_LOWER_RE.match(aid):
                hw_candidate = hardware_hash_from_android_id(aid)
                hw_src = "derived(identity.android_id)"

        if hw_candidate is None:
            record(f"{check_prefix}.tag", False, "missing hardware_hash (identity.json/store-identity.json) to authenticate adi state file")
            continue

        try:
            if ref_identity is not None:
                decoded_state = _authenticate_adi_via_port(
                    adi_path,
                    hardware_hash=hw_candidate,
                    device_id=ref_identity["device_id"],
                    guid=ref_identity["guid"],
                    native_dir=target,
                )
            else:
                dev_id_hint = (store_identity_data or {}).get("device_id") or (profile.device_id if profile else "")
                guid_hint = (store_identity_data or {}).get("guid") or (profile.store_guid if profile else "")
                decoded_state = _authenticate_adi_via_port(
                    adi_path,
                    hardware_hash=hw_candidate,
                    device_id=str(dev_id_hint),
                    guid=str(guid_hint) if guid_hint else None,
                )
            record(f"{check_prefix}.tag", True, f"tag verified (key source={hw_src})")
            record(
                f"{check_prefix}.body",
                True,
                f"decoded {_profile_kind(decoded_state.profile)} state body (secondary={len(decoded_state.secondary)}B)",
            )
        except ValueError as exc:
            msg = str(exc)
            if "authentication" in msg.lower():
                record(f"{check_prefix}.tag", False, f"ADI authentication tag mismatch (key source={hw_src}): {msg}")
            else:
                record(f"{check_prefix}.body", False, f"state body decode/validation failed: {msg}")
            continue

        if profile is not None:
            same_state = profile.state == decoded_state
            record(
                f"{check_prefix}.consistency",
                same_state,
                "state body matches device.json" if same_state else "decoded adi state differs from device.json",
            )

    # Minimum sufficiency check: must have either device.json or (reference identity + adi file)
    if not device_path.is_file() and not (ref_identity is not None and adi_paths):
        record(
            "sufficiency",
            False,
            "incomplete device directory: requires device.json or both reference identity.json and adi*.pb",
        )

    return {
        "ok": len(errors) == 0 and len(checks) > 0,
        "state_dir": str(device_dir),
        "layout": layout,
        "checks": checks,
        "errors": errors,
        "warnings": warnings,
    }


def export_device(
    source_dir: Path | str,
    dest_dir: Path | str,
    *,
    include_sessions: bool = False,
    overwrite: bool = False,
) -> dict:
    """Export device identity root files from source_dir into dest_dir."""
    src = Path(source_dir).expanduser()
    dst = Path(dest_dir).expanduser()

    verification = verify_device(src)
    if not verification["ok"]:
        raise ConfigError("cannot export invalid device directory: " + "; ".join(verification["errors"]))

    src_resolved = src.resolve()
    dst_resolved = dst.resolve()
    if dst_resolved == src_resolved or src_resolved in dst_resolved.parents:
        raise ConfigError("export destination must not be inside or equal to the source directory")

    if dst.exists():
        if not dst.is_dir():
            raise ConfigError(f"export destination exists and is not a directory: {dest_dir}")
        if any(dst.iterdir()) and not overwrite:
            raise ConfigError(f"export destination is not empty (pass overwrite=True / --overwrite): {dest_dir}")

    dst.mkdir(parents=True, exist_ok=True)

    copied: list[dict] = []
    for entry in sorted(src.iterdir(), key=lambda p: p.name):
        if not entry.is_file():
            continue
        if is_identity_root_filename(entry.name) or (include_sessions and entry.name in SESSION_FILES):
            target_file = dst / entry.name
            shutil.copy2(entry, target_file)
            copied.append({
                "name": entry.name,
                "size": target_file.stat().st_size,
                "sha256_prefix": _sha256_prefix(target_file),
                "role": _file_role(entry.name),
            })

    if not copied:
        raise ConfigError("source directory contains no exportable device files")

    post_check = verify_device(dst)
    if not post_check["ok"]:
        raise ConfigError("exported device failed verification: " + "; ".join(post_check["errors"]))

    return {
        "source_dir": str(source_dir),
        "dest_dir": str(dest_dir),
        "include_sessions": include_sessions,
        "files": copied,
        "verified": True,
    }


def import_device_dir(
    source_dir: Path | str,
    target_state_dir: Path | str,
    *,
    adi_name: str = STATE_NAME,
    storefront: str | None = None,
    overwrite: bool = False,
) -> dict:
    """Import either a reference ADI directory or a Hiro device/export directory without modifying the source."""
    src = Path(source_dir).expanduser()
    dst = Path(target_state_dir).expanduser()

    if not src.exists() or not src.is_dir():
        raise ConfigError(f"source device directory does not exist: {source_dir}")

    src_resolved = src.resolve()
    dst_resolved = dst.resolve()
    if dst_resolved == src_resolved or src_resolved in dst_resolved.parents:
        raise ConfigError("target state directory must not be inside or equal to the source directory")

    if dst.exists():
        if not dst.is_dir():
            raise ConfigError(f"target state path is not a directory: {target_state_dir}")
        if not overwrite and (dst / DEVICE_FILE).exists():
            raise ConfigError(f"target state directory already contains device.json (use --overwrite): {target_state_dir}")

    has_device = (src / DEVICE_FILE).is_file()
    has_adi = (src / adi_name).is_file()
    ident_path = src / IDENTITY_NAME
    is_ref_source = False
    if ident_path.is_file() and has_adi:
        ident_data, err = _read_json_dict(ident_path)
        if err is None and ident_data is not None and _is_reference_identity_dict(ident_data):
            is_ref_source = True

    if not has_device and not is_ref_source:
        ver = verify_device(src, adi_name=adi_name if has_adi else None)
        raise ConfigError("cannot import state directory: " + "; ".join(ver["errors"] or ["unsupported layout"]))

    dst.mkdir(parents=True, exist_ok=True)

    if has_device:
        ver = verify_device(src)
        if not ver["ok"]:
            raise ConfigError("source device directory failed verification: " + "; ".join(ver["errors"]))
        dev_data, err = _read_json_dict(src / DEVICE_FILE)
        if err is not None or dev_data is None:
            raise ConfigError(err or "cannot read device.json")
        profile = DeviceProfile.from_dict(dev_data)
        if storefront is not None:
            dev_data = dict(dev_data)
            dev_data["storefront"] = storefront
            profile = DeviceProfile.from_dict(dev_data)
        (dst / DEVICE_FILE).write_text(json.dumps(profile.to_dict(), indent=2), encoding="utf-8")
        for entry in sorted(src.iterdir(), key=lambda p: p.name):
            if not entry.is_file() or entry.name == DEVICE_FILE:
                continue
            if is_identity_root_filename(entry.name):
                shutil.copy2(entry, dst / entry.name)
        source_layout = ver["layout"]
    else:
        try:
            effective_storefront = storefront or DEFAULT_STOREFRONT
            profile, identity = import_state_directory(src, adi_name, storefront=effective_storefront)
        except (OSError, ValueError) as exc:
            raise ConfigError(f"state directory rejected: {exc}") from exc
        (dst / DEVICE_FILE).write_text(json.dumps(profile.to_dict(), indent=2), encoding="utf-8")
        (dst / STORE_IDENTITY_FILE).write_text(
            json.dumps(
                {
                    "guid": identity.guid,
                    "device_id": identity.device_id,
                    "hardware_hash": identity.hardware_hash.hex(),
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        source_layout = "reference"

    post_ver = verify_device(dst)
    if not post_ver["ok"]:
        raise ConfigError("imported state failed verification: " + "; ".join(post_ver["errors"]))

    return {
        "state": str(target_state_dir),
        "source_layout": source_layout,
        "guid_shape": classify_guid_shape(profile.guid),
        "storefront": profile.storefront,
        "profile": hex(profile.state.profile),
        "verified": True,
    }


def remove_device(
    device_dir: Path | str,
    *,
    yes: bool = False,
    now: datetime | None = None,
) -> dict:
    """Remove a device directory after backing it up to <dir>.removed-<ts>. Requires yes=True."""
    if not yes:
        raise ConfigError("removing a device directory requires --yes confirmation")

    target = Path(device_dir).expanduser()
    if not target.exists():
        raise ConfigError(f"device directory does not exist: {device_dir}")
    if not target.is_dir():
        raise ConfigError(f"device path is not a directory: {device_dir}")
    if not is_device_directory(target):
        raise ConfigError(f"refusing to remove directory without device identity files: {device_dir}")

    moment = now or datetime.now(timezone.utc)
    stamp = moment.strftime("%Y%m%d_%H%M%S")
    resolved_target = target.resolve()
    base_backup = resolved_target.parent / f"{resolved_target.name}{REMOVED_MARKER}{stamp}"
    backup = base_backup
    suffix = 1
    while backup.exists():
        backup = resolved_target.parent / f"{resolved_target.name}{REMOVED_MARKER}{stamp}-{suffix}"
        suffix += 1

    src_files = [p for p in target.rglob("*") if p.is_file()]
    shutil.copytree(target, backup)
    backed_files = [p for p in backup.rglob("*") if p.is_file()]
    if len(backed_files) != len(src_files):
        raise ConfigError("backup verification failed: file count mismatch before deletion")

    shutil.rmtree(target)

    display_backup = target.parent / backup.name
    return {
        "removed": str(device_dir),
        "backup": str(display_backup),
        "files_backed_up": len(backed_files),
    }
