"""subPlaybackDispatch: plist request carrying a locally generated sbsync packet."""
from __future__ import annotations

import base64

from . import sbsync as sbsync_mod
from .live import (
    dispatch_ckc,
    dispatch_playlist_url,
    request_sub_playback_dispatch,
)

SYNC_TYPE_TRACK = 302
SYNC_TYPE_LEASE = 308


def build_sbsync(
    profile,
    dsid,
    sync_type: int = SYNC_TYPE_TRACK,
    *,
    machine_id18: bytes | None = None,
    context: bytes | None = None,
    timestamp: int | None = None,
    nonce4: bytes | None = None,
    tlv8: bytes | None = None,
    tlv9: bytes | None = None,
    tlv10: bytes | None = None,
    tlv11: bytes | None = None,
) -> bytes:
    """Return a 708-byte sbsync packet bound to this profile and dsid."""
    if dsid is None or str(dsid).strip() == '':
        raise ValueError('dsid is required for sbsync generation')
    effective_mid18 = (
        bytes(machine_id18)
        if machine_id18 is not None
        else sbsync_mod.machine_id18_from_guid(getattr(profile, 'guid', ''))
    )
    extra = {}
    for key, val in (
        ('context', context),
        ('timestamp', timestamp),
        ('nonce4', nonce4),
        ('tlv8', tlv8),
        ('tlv9', tlv9),
        ('tlv10', tlv10),
        ('tlv11', tlv11),
    ):
        if val is not None:
            extra[key] = val
    return sbsync_mod.generate_sbsync(
        dsid=int(dsid),
        sync_type=int(sync_type),
        in60=bytes(profile.state.profile_data),
        machine_id18=effective_mid18,
        **extra,
    )


def dispatch_document(store_client, session, profile, adam_id, *,
                      sync_type: int = SYNC_TYPE_TRACK, kbsync: bytes = b'',
                      guid: str | None = None) -> dict:
    """POST the plist form of subPlaybackDispatch and return the decoded document."""
    packet = build_sbsync(profile, session.dsid, sync_type)
    effective_guid = guid or getattr(profile, 'guid', None) or session.guid
    return request_sub_playback_dispatch(
        store_client,
        session,
        adam_id,
        kbsync=kbsync,
        sbsync=base64.b64encode(packet).decode('ascii'),
        guid=effective_guid,
        require_items=False,
    )

def playlist_url(document: dict) -> str:
    return dispatch_playlist_url(document)


def content_key(document: dict) -> bytes | None:
    return dispatch_ckc(document)


def key_bag(document: dict) -> bytes | None:
    for source in (document, (document.get('songList') or [{}])[0]):
        for key in ('subKeyBag', 'sub-key-bag', 'subscription-key-bag'):
            value = source.get(key) if isinstance(source, dict) else None
            if isinstance(value, bytes) and value:
                return value
    return None
