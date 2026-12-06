"""GrandSlam (MidService) provisioning.

The store channel writes a 260-byte CPIM and yields a 272-byte secondary area.
The GrandSlam channel writes a 276-byte CPIM and yields a secondary area whose
size follows the platform: 400 bytes for macOS, 384 for Android, 208 for Windows.
"""
from __future__ import annotations

from .adi_state import StateBody
from .provisioning import (
    decode_response_key,
    decode_spim_material,
    decrypt_authenticated_end_packet,
)
from .provisioning_messages import (
    BodyEntropy,
    assemble_cpim,
    decrypt_digest_parameter,
    encrypt_response_body,
    make_payload,
)
from .provisioning_session import (
    _end_packet_parameters,
    make_selector_input,
    make_start_body,
    parse_end_parameters,
    parse_selector_source,
    parse_start_parameters,
    read_challenge_fields,
    take_selector_entropy,
    verify_challenge,
)

PROFILE_GRANDSLAM = 0xFFFFFFFFFFFFFFFE
PLATFORM_MAC = 1
PLATFORM_WINDOWS = 2
PLATFORM_ANDROID = 4
SECONDARY_SIZES = {PLATFORM_MAC: 400, PLATFORM_ANDROID: 384, PLATFORM_WINDOWS: 208}
START_BODY_LEN = 160


def _word(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 4], "big")


def make_provisioned_profile(start_body: bytes, payload: bytes) -> StateBody:
    """Turn a finished GrandSlam exchange into a state body.

    `start_body` is the 160-byte body sent in the CPIM and `payload` is what
    the finish packet decrypts to. Both sides carry the session random so a
    reply that belongs to another session is rejected instead of stored.
    """
    if len(start_body) != START_BODY_LEN:
        raise ValueError("start body must be 160 bytes")
    platform = _word(start_body, 144)
    if platform not in SECONDARY_SIZES:
        raise ValueError("unsupported ADI provisioning platform")
    secondary_size = SECONDARY_SIZES[platform]
    if (len(payload) != secondary_size + 48
            or _word(start_body, 0) != 32
            or _word(start_body, 36) != 32
            or int.from_bytes(start_body[132:140], "big") != PROFILE_GRANDSLAM
            or _word(payload, 0) != secondary_size
            or _word(payload, secondary_size + 4) != 32):
        raise ValueError("unsupported fresh GrandSlam profile fields")
    difference = 0
    for index in range(32):
        difference |= start_body[40 + index] ^ payload[secondary_size + 8 + index]
    if difference:
        raise ValueError("provisioning response belongs to a different start session")
    return StateBody(
        profile=PROFILE_GRANDSLAM,
        profile_data=bytes(start_body[72:132]),
        secondary=bytes(payload[4:4 + secondary_size]),
        encrypted_seed=bytes(start_body[4:36]),
        extra_data=bytes(8),
    )


class GrandSlamProvisioningSession:
    """One GrandSlam provisioning exchange: challenge in, CPIM out, PTM in."""

    def __init__(self, challenge: bytes, selector_random: bytes, hardware_hash: bytes,
                 entropy: BodyEntropy, nonce: bytes, seconds: int, platform: int) -> None:
        if len(nonce) != 16 or len(hardware_hash) != 20:
            raise ValueError("nonce must be 16 bytes and the hardware hash 20 bytes")
        if platform not in SECONDARY_SIZES:
            raise ValueError("unsupported ADI provisioning platform")
        start = parse_start_parameters()
        end = parse_end_parameters()
        if not verify_challenge(challenge, end.authentication_key):
            raise ValueError("SPIM challenge framing or authentication is invalid")
        source_key, source_iv = parse_selector_source()
        selected = take_selector_entropy(selector_random)
        selector_input = make_selector_input(selected, source_key, source_iv,
                                            start.selector.input_mask)
        self.challenge = bytes(challenge)
        self.start_body = make_start_body(selector_input, hardware_hash, entropy, -2,
                                         seconds, start, platform)
        fields = read_challenge_fields(self.challenge)
        material = decode_spim_material(fields.encrypted_material, start.spim)
        response_key = decode_response_key(material, start.response_key)
        parameter = decrypt_digest_parameter(fields.encrypted_digest_parameter, start.digest_key)
        response = make_payload(
            encrypt_response_body(self.start_body, response_key, bytes(nonce)),
            parameter, start.hash_suffix)
        self.packet = assemble_cpim(bytes(nonce), response, fields.echoed_server_field)

    def request(self) -> bytes:
        """Return the assembled CPIM start packet to post to the provisioning endpoint."""
        return self.packet

    def finish(self, ptm: bytes, trust_key: bytes) -> StateBody:
        """Verify the PTM finish packet using ``trust_key`` and return the provisioned ``StateBody``."""
        if len(trust_key) != 16:
            raise ValueError("the trust key must be 16 bytes")
        end = parse_end_parameters()
        payload = decrypt_authenticated_end_packet(
            self.challenge[8:248], ptm, trust_key, _end_packet_parameters(end))
        return make_provisioned_profile(self.start_body, payload)
