import os
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent


def fixture(*parts: str) -> pathlib.Path | None:
    # Fixtures live outside the repo by design (session material is sensitive).
    base = os.environ.get('HIRO_FIXTURES')
    if not base:
        return None
    path = pathlib.Path(base).joinpath(*parts)
    return path if path.exists() else None


def make_sids_blob(tag: bytes = b'synthetic-sids') -> bytes:
    """Build a synthetic snapshot with valid 0x000a0002 outer framing."""
    body = tag[:16].ljust(16, b'\x00')
    return b'\x00\x0a\x00\x02\x01' + body + b'\x01' + bytes(20)


def make_device_state_doc(
    mid: bytes,
    *,
    android_id: str = '0123456789abcdef',
) -> dict:
    """Build a synthetic device.json document carrying a 60-byte MID/profile_data."""
    return {
        'android_id': android_id,
        'device_id': '1f788e6a-9b00-193f-544d-5f36cacfc25f',
        'store_guid': '0E6E8140F1FC',
        'guid': '74e4d24196058574da1415f7bf6756b77f0d.00000000000000.00000000000000.dc64a4be645f85.00000000000000.00000000000000',
        'storefront': '143441-1,29',
        'local_user_hash': '',
        'routing_info': '',
        'platform_name': 'store',
        'state': {
            'profile': 18446744073709551615,
            'profile_data': mid.hex(),
            'secondary': (b'\x00' * 272).hex(),
            'encrypted_seed': (b'\x00' * 32).hex(),
            'extra_data': (b'\x00' * 8).hex(),
            'option': None,
        },
        'user_agent': 'Music/6.0 Android/14 model/Pixel 8 build/UQ1A.240205.004 (dt:66)',
    }
