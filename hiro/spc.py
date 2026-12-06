"""FairPlay Streaming SPC construction, material extraction, and inspection helpers."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from .crypto import cbc_decrypt
from .errors import SpcError

TAG_AR = 0x89C90F12204106B2
TAG_ASSET = 0x1BF7F53F5D5D5A1F
TAG_MEDIA_PLAYBACK = 0xEB8EFDF2B25AB3A0
TAG_SKR1 = 0x3D1A10B8BFFAC2EC
TAG_SKR1_INTEGRITY = 0xB349D4809E910687
TAG_R2 = 0x71B5595AC1521133

R1_LEN = 44


@dataclass(frozen=True)
class SpcMaterials:
    """Cryptographic session materials extracted from a generated SPC payload."""

    # Everything needed to open the CKC the server returns for this SPC.
    spck: bytes
    data_iv: bytes
    anti_replay_seed: bytes
    r2: bytes
    dask: bytes
    sk: bytes
    hu: bytes
    r1: bytes
    r1_integrity: bytes
    asset_id: str
    media_playback_hex: str

    def to_dict(self) -> dict:
        """Serialize fields to a JSON-friendly dictionary with hex-encoded byte fields."""
        data = asdict(self)
        out = {}
        for key, value in data.items():
            out[key] = value.hex() if isinstance(value, (bytes, bytearray)) else value
        return out

    @classmethod
    def from_dict(cls, data: dict) -> 'SpcMaterials':
        """Reconstruct an :class:`SpcMaterials` instance from :meth:`to_dict` output."""
        fields = {}
        for key, value in data.items():
            if key in ('asset_id', 'media_playback_hex'):
                fields[key] = value
            else:
                fields[key] = bytes.fromhex(value)
        return cls(**fields)


@dataclass(frozen=True)
class SpcArtifact:
    """Generated SPC message paired with extracted session materials and summary metadata."""
    data: bytes
    materials: SpcMaterials
    summary: dict


def _require_len(value: bytes, size: int, name: str) -> bytes:
    if len(value) != size:
        raise SpcError(name + ' must be ' + str(size) + ' bytes')
    return value


_KOTONE_INSTALL_HINT = (
    'install it with `pip install git+https://github.com/SyngUp/Kotone.git` '
    '(requires git and access to the SyngUp/Kotone repository)'
)


def _kotone_missing_error(action: str) -> SpcError:
    return SpcError(f'kotone is required to {action}; {_KOTONE_INSTALL_HINT}')


def build_spc(
    cert_der: bytes,
    key_uri: str,
    adam_id: int,
    *, 
    config: str | None = None,
    spck: bytes | None = None,
    seed: int | None = None,
    now: int | None = None,
) -> SpcArtifact:
    """Build an SPC v2 message via ``kotone`` and extract its CKC decryption materials."""
    # Delegates container construction to kotone, then extracts the session
    # material from the finished message so nothing has to be assumed.
    try:
        from kotone import SpcRequest, generate
        from kotone import tllv as kotone_tllv
        from kotone import session_key as kotone_session_key
    except ImportError as error:
        raise _kotone_missing_error('build an SPC') from error

    # The SPC key must be known after the fact to open the CKC the server
    # returns, so it is always chosen here rather than inside kotone.
    import os
    import random
    if spck is not None:
        spck_bytes = _require_len(bytes(spck), 16, 'spck')
    elif seed is not None:
        spck_bytes = random.Random(int(seed) ^ 0x5350434B).randbytes(16)
    else:
        spck_bytes = os.urandom(16)

    request = SpcRequest(
        cert_der=bytes(cert_der),
        key_uri=key_uri,
        adam_id=int(adam_id),
        config=config,
        spck=spck_bytes,
        seed=seed,
        now=now,
    )
    result = generate(request)
    data = result.data
    summary = dict(result.summary)
    parsed = _parse_with_materials(data, spck_bytes)
    return SpcArtifact(data=data, materials=parsed, summary=summary)


def inspect_spc(
    spc_bytes: bytes,
    *,
    expected_cert_der: bytes | None = None,
    spck: bytes | None = None,
    private_key: Any | None = None,
) -> dict[str, Any]:
    """Inspect an SPC v2 message via kotone, optionally decrypting its TLLV payload."""
    try:
        from kotone import inspect_spc as _kotone_inspect_spc
    except ImportError as error:
        raise _kotone_missing_error('inspect an SPC') from error

    spck_bytes = _require_len(bytes(spck), 16, 'spck') if spck is not None else None
    cert_bytes = bytes(expected_cert_der) if expected_cert_der is not None else None
    return _kotone_inspect_spc(
        bytes(spc_bytes),
        expected_cert_der=cert_bytes,
        spck=spck_bytes,
        private_key=private_key,
    )


def _parse_with_materials(spc_bytes: bytes, spck: bytes | None) -> SpcMaterials:
    try:
        from kotone import container as kotone_container
        from kotone import session_key as kotone_session_key
        from kotone import tllv as kotone_tllv
    except ImportError as error:
        raise _kotone_missing_error('parse an SPC') from error

    if spck is None:
        raise SpcError('SPCK is required to read back the SPC payload')
    parse_kwargs: dict[str, Any] = {'spck': spck}
    parsed = kotone_container.parse_spc(bytes(spc_bytes), **parse_kwargs)
    if not parsed.get('valid'):
        raise SpcError('SPC failed kotone container validation', checks=parsed.get('checks'))
    plain = parsed.get('plaintext_tllv')
    if plain is None:
        raise SpcError('SPC payload did not decrypt')

    blocks = kotone_tllv.parse_tllv_stream(plain)
    semantic = {b['tag']: b['value'] for b in blocks if b.get('is_semantic')}
    for tag, name in (
        (TAG_AR, 'AntiReplaySeed'),
        (TAG_SKR1, 'SessionKeyR1'),
        (TAG_R2, 'R2'),
        (TAG_SKR1_INTEGRITY, 'SessionKeyR1Integrity'),
    ):
        if tag not in semantic:
            raise SpcError('SPC is missing a required TLV', block=name)

    anti_replay_seed = semantic[TAG_AR]
    skr1 = semantic[TAG_SKR1]
    r2 = semantic[TAG_R2]
    r1_integrity = semantic[TAG_SKR1_INTEGRITY]
    if len(skr1) != 112:
        raise SpcError('SessionKeyR1 has unexpected length', length=len(skr1))

    dask = kotone_session_key.dfunc(r2)
    plaintext96 = cbc_decrypt(dask, skr1[:16], skr1[16:112])
    sk, hu = plaintext96[0:16], plaintext96[16:36]
    r1, integrity = plaintext96[36:80], plaintext96[80:96]
    if integrity != r1_integrity:
        raise SpcError('SessionKeyR1 integrity does not match its own TLV')
    if len(r1) != R1_LEN:
        raise SpcError('R1 has unexpected length', length=len(r1))

    asset = semantic.get(TAG_ASSET, b'')
    media = semantic.get(TAG_MEDIA_PLAYBACK, b'')
    return SpcMaterials(
        spck=bytes(spck),
        data_iv=bytes(parsed['data_iv']),
        anti_replay_seed=anti_replay_seed,
        r2=r2,
        dask=dask,
        sk=sk,
        hu=hu,
        r1=r1,
        r1_integrity=integrity,
        asset_id=asset.decode('utf-8', 'replace'),
        media_playback_hex=media.hex(),
    )