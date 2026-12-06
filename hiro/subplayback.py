"""subPlaybackDispatch: plist track dispatch and JSON subscription lease lifecycle."""
from __future__ import annotations

import base64
import time
from dataclasses import dataclass, field

from . import sbsync as sbsync_mod
from .errors import PlaylistError, service_error_hint
from .live import (
    dispatch_ckc,
    dispatch_playlist_url,
    request_lease_dispatch,
    request_sub_playback_dispatch,
)

SYNC_TYPE_TRACK = 302
SYNC_TYPE_LEASE = 308

LEASE_ACTION_START = 'lease-start'
LEASE_ACTION_RENEW = 'lease-renew'
LEASE_ACTION_DOWNLOAD = 'lease-download'
DEFAULT_LEASE_RENEW_BUFFER_SECONDS = 60.0


@dataclass
class LeaseState:
    """Tracked state for an active or stopped subscription playback lease."""

    guid: str
    active: bool = True
    started_at: float = 0.0
    renewed_at: float = 0.0
    duration_seconds: int = 0
    expires_at: float = 0.0
    offline_slot_available: bool | None = None
    renew_count: int = 0
    stopped_at: float | None = None
    stop_mode: str | None = None
    sub_key_bag: bytes | None = field(default=None, repr=False)
    sub_key_bag_bytes: int = 0
    last_document: dict | None = field(default=None, repr=False)

    def is_expired(self, now: float | None = None) -> bool:
        """Return True when the lease is inactive or past its expiration timestamp."""
        if not self.active or self.expires_at <= 0.0:
            return True
        current = time.time() if now is None else float(now)
        return current >= self.expires_at

    def needs_renew(
        self,
        now: float | None = None,
        *,
        buffer_seconds: float = DEFAULT_LEASE_RENEW_BUFFER_SECONDS,
    ) -> bool:
        """Return True when an active lease is within the renewal buffer of expiry."""
        if not self.active or self.duration_seconds <= 0 or self.expires_at <= 0.0:
            return False
        current = time.time() if now is None else float(now)
        effective_buffer = min(max(0.0, float(buffer_seconds)), self.duration_seconds / 2.0)
        return current >= (self.expires_at - effective_buffer)

    def to_summary(self) -> dict:
        """Return a credential-free summary dict suitable for run reports and logs."""
        return {
            'active': bool(self.active),
            'duration_seconds': int(self.duration_seconds),
            'started_at': round(self.started_at, 3) if self.started_at else None,
            'renewed_at': round(self.renewed_at, 3) if self.renewed_at else None,
            'expires_at': round(self.expires_at, 3) if self.expires_at else None,
            'stopped_at': round(self.stopped_at, 3) if self.stopped_at else None,
            'renew_count': int(self.renew_count),
            'offline_slot_available': self.offline_slot_available,
            'has_sub_key_bag': self.sub_key_bag_bytes > 0,
            'sub_key_bag_bytes': int(self.sub_key_bag_bytes),
            'stop_mode': self.stop_mode,
        }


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
    return sbsync_mod.generate_sbsync(
        dsid=int(dsid),
        sync_type=int(sync_type),
        in60=bytes(profile.state.profile_data),
        machine_id18=effective_mid18,
        context=context,
        timestamp=timestamp,
        nonce4=nonce4,
        tlv8=tlv8,
        tlv9=tlv9,
        tlv10=tlv10,
        tlv11=tlv11,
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


def _validate_lease_document(document: dict, action: str) -> tuple[int, bool | None, bytes | None]:
    failure_type = document.get('failureType')
    m_allowed = document.get('m-allowed')
    if (failure_type is not None and str(failure_type).strip() != '') or m_allowed is False:
        code_str = str(failure_type or '').strip()
        customer_msg = str(document.get('customerMessage') or '').strip()
        hint = service_error_hint(document.get('errorCode'), failure_type, document.get('status'))
        parts = [f'subPlaybackDispatch {action} rejected']
        if code_str:
            parts.append(f'failureType={code_str}')
        if customer_msg:
            parts.append(customer_msg)
        message = ': '.join(parts)
        if hint:
            message = f'{message} — {hint}'
        raise PlaylistError(
            message,
            action=action,
            failure_type=code_str or None,
            customer_message=customer_msg or None,
        )
    raw_duration = document.get('leaseDurationInSeconds')
    if isinstance(raw_duration, bool) or not isinstance(raw_duration, (int, float)) or int(raw_duration) <= 0:
        raise PlaylistError(
            f'subPlaybackDispatch {action} returned no valid leaseDurationInSeconds',
            action=action,
        )
    duration = int(raw_duration)
    offline_slot = document.get('offlineSlotAvailable')
    if not isinstance(offline_slot, bool):
        offline_slot = None
    return duration, offline_slot, key_bag(document)


def lease_start(
    store_client,
    session,
    profile,
    *,
    sync_type: int = SYNC_TYPE_LEASE,
    guid: str | None = None,
    now: float | None = None,
) -> LeaseState:
    """Start a subscription playback lease via subPlaybackDispatch (sync_type=308 JSON)."""
    packet = build_sbsync(profile, session.dsid, sync_type)
    effective_guid = guid or getattr(profile, 'guid', None) or session.guid
    document = request_lease_dispatch(
        store_client,
        session,
        LEASE_ACTION_START,
        sbsync=base64.b64encode(packet).decode('ascii'),
        guid=effective_guid,
    )
    duration, offline_slot, bag = _validate_lease_document(document, LEASE_ACTION_START)
    ts = time.time() if now is None else float(now)
    return LeaseState(
        guid=effective_guid,
        active=True,
        started_at=ts,
        renewed_at=ts,
        duration_seconds=duration,
        expires_at=ts + duration,
        offline_slot_available=offline_slot,
        renew_count=0,
        stopped_at=None,
        stop_mode=None,
        sub_key_bag=bag,
        sub_key_bag_bytes=len(bag) if bag else 0,
        last_document=document,
    )


def lease_renew(
    store_client,
    session,
    profile,
    lease: LeaseState | None = None,
    *,
    adam_id: str | int | None = None,
    sync_type: int = SYNC_TYPE_LEASE,
    guid: str | None = None,
    now: float | None = None,
) -> LeaseState:
    """Renew an active subscription playback lease via subPlaybackDispatch (sync_type=308 JSON)."""
    packet = build_sbsync(profile, session.dsid, sync_type)
    effective_guid = (
        guid
        or (lease.guid if lease is not None and lease.guid else None)
        or getattr(profile, 'guid', None)
        or session.guid
    )
    document = request_lease_dispatch(
        store_client,
        session,
        LEASE_ACTION_RENEW,
        sbsync=base64.b64encode(packet).decode('ascii'),
        guid=effective_guid,
        adam_id=adam_id,
    )
    duration, offline_slot, bag = _validate_lease_document(document, LEASE_ACTION_RENEW)
    ts = time.time() if now is None else float(now)
    if lease is None:
        return LeaseState(
            guid=effective_guid,
            active=True,
            started_at=ts,
            renewed_at=ts,
            duration_seconds=duration,
            expires_at=ts + duration,
            offline_slot_available=offline_slot,
            renew_count=1,
            stopped_at=None,
            stop_mode=None,
            sub_key_bag=bag,
            sub_key_bag_bytes=len(bag) if bag else 0,
            last_document=document,
        )
    lease.active = True
    lease.renewed_at = ts
    lease.duration_seconds = duration
    lease.expires_at = ts + duration
    if offline_slot is not None:
        lease.offline_slot_available = offline_slot
    lease.renew_count += 1
    lease.stopped_at = None
    lease.stop_mode = None
    if bag is not None:
        lease.sub_key_bag = bag
        lease.sub_key_bag_bytes = len(bag)
    lease.last_document = document
    return lease


def lease_stop(
    lease: LeaseState | None = None,
    *,
    now: float | None = None,
) -> LeaseState:
    """Release local subscription lease state and drop cached keybag material.

    Protocol note: subPlaybackDispatch only accepts 'lease-start', 'lease-renew',
    and 'lease-download'; there is no server-side lease-stop HTTP action. Matching
    the native client's endLease() lifecycle, stopping clears local lease timing
    and keybag references deterministically with zero network requests.
    """
    ts = time.time() if now is None else float(now)
    if lease is None:
        return LeaseState(
            guid='',
            active=False,
            started_at=0.0,
            renewed_at=0.0,
            duration_seconds=0,
            expires_at=0.0,
            offline_slot_available=None,
            renew_count=0,
            stopped_at=ts,
            stop_mode='local',
            sub_key_bag=None,
            sub_key_bag_bytes=0,
            last_document=None,
        )
    if lease.active or lease.stopped_at is None:
        lease.stopped_at = ts
    lease.active = False
    lease.expires_at = 0.0
    lease.stop_mode = 'local'
    lease.sub_key_bag = None
    lease.last_document = None
    return lease


def playlist_url(document: dict) -> str:
    """Extract the HLS playlist URL from a ``subPlaybackDispatch`` response document."""
    return dispatch_playlist_url(document)


def content_key(document: dict) -> bytes | None:
    """Extract and decode the inline CKC payload from a dispatch document, if present."""
    return dispatch_ckc(document)


def key_bag(document: dict) -> bytes | None:
    """Extract and base64-decode the subscription key bag from a dispatch document, if present."""
    for source in (document, (document.get('songList') or [{}])[0]):
        for key in ('subKeyBag', 'sub-key-bag', 'subscription-key-bag'):
            value = source.get(key) if isinstance(source, dict) else None
            if isinstance(value, bytes) and value:
                return value
            if isinstance(value, str) and value.strip():
                try:
                    decoded = base64.b64decode(value.strip())
                except Exception:
                    continue
                if decoded:
                    return decoded
    return None
