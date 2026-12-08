"""Offline golden and round-trip tests for Windows GrandSlam ADI provisioning."""

from __future__ import annotations

import base64
import hashlib
import plistlib
import unittest
from types import SimpleNamespace

from hiro.auth.adi_core import aes_block_decrypt, aes_block_encrypt
from hiro.auth.adi_state import PROFILE_GRANDSLAM, StateBody
from hiro.auth.adi_windows import (
    decode_windows_device_key,
    decode_windows_secondary,
    generate_windows_otp,
    mix_windows_key_state,
    windows_gsa_hash,
    windows_machine_guid,
)
from hiro.auth.backend import expand_aes128_key
from hiro.auth.profile import DeviceProfile, provision_windows_device
from hiro.auth.provisioning import (
    PTM_MARKER,
    apply_linear,
    compute_end_packet_tag,
    decode_response_input_matrices,
    decode_response_key,
    decode_spim_material,
    derive_end_payload_key,
    invert_provisioning_byte_map,
    transform_end_digest,
)
from hiro.auth.provisioning_messages import BodyEntropy
from hiro.auth.provisioning_session import (
    GSA_PACKET_LEN,
    PLATFORM_ANDROID,
    PLATFORM_MAC,
    PLATFORM_WINDOWS,
    GrandSlamProvisioningSession,
    _end_packet_parameters,
    parse_end_parameters,
    parse_start_parameters,
    read_challenge_fields,
)


def _find_invertible_tail64(seed_prefix: str = "win-spim-tail") -> bytes:
    params = parse_start_parameters().response_key
    for idx in range(5000):
        tail = hashlib.sha512(f"{seed_prefix}-{idx}".encode()).digest()
        matrices = decode_response_input_matrices(tail, params)
        try:
            for m in matrices:
                invert_provisioning_byte_map(m)
            return tail
        except ValueError:
            continue
    raise AssertionError("failed to locate invertible SPIM tail")


def _make_signed_spim(target_key: bytes, seed_prefix: str = "win-spim-tail") -> bytes:
    sp = parse_start_parameters()
    end = parse_end_parameters()
    params = sp.response_key
    tail64 = _find_invertible_tail64(seed_prefix)
    matrices = decode_response_input_matrices(tail64, params)
    inv_dec = [invert_provisioning_byte_map(m) for m in params.decoded_key_maps]
    inv_enc = [invert_provisioning_byte_map(m) for m in params.encoded_key_maps]
    sched = expand_aes128_key(target_key)
    material = bytearray(240)
    for pos in range(176):
        want = sched[pos // 16][pos % 16]
        row = pos % 4
        v = apply_linear(inv_dec[row], want)
        v = apply_linear(matrices[row], v)
        v = (v ^ params.round_key_masks[pos]) & 0xFF
        material[pos] = apply_linear(inv_enc[row], v)
    material[176:240] = tail64
    prev = sp.spim.iv
    enc_mat = bytearray(240)
    for off in range(0, 240, 16):
        blk = bytes(material[off + i] ^ prev[i] for i in range(16))
        prev = aes_block_encrypt(sp.spim.key, blk)
        enc_mat[off:off + 16] = prev
    body = bytearray(347)
    body[0:4] = (4).to_bytes(4, 'big')
    body[4:8] = (240).to_bytes(4, 'big')
    body[8:248] = enc_mat
    body[248:264] = bytes((i * 11 + 3) & 0xFF for i in range(16))
    body[264:268] = (52).to_bytes(4, 'big')
    body[268:272] = (4).to_bytes(4, 'big')
    body[272:320] = bytes((i * 13 + 7) & 0xFF for i in range(48))
    body[320:324] = PTM_MARKER.to_bytes(4, 'big')
    tag = transform_end_digest(hashlib.sha1(bytes(body[4:324])).digest(), end.authentication_key)
    body[324:344] = tag
    return bytes(body)


def _make_signed_ptm(spim: bytes, trust_key: bytes, payload: bytes, iv: bytes) -> bytes:
    end = parse_end_parameters()
    params = _end_packet_parameters(end)
    payload_key = derive_end_payload_key(spim[8:248], trust_key, params.payload)
    assert len(payload) % 16 == 0
    prev = iv
    cipher = bytearray(len(payload))
    for off in range(0, len(payload), 16):
        blk = bytes(payload[off + i] ^ prev[i] for i in range(16))
        prev = aes_block_encrypt(payload_key, blk)
        cipher[off:off + 16] = prev
    size = len(cipher) + 55
    packet = bytearray(size)
    packet[0:4] = (4).to_bytes(4, 'big')
    packet[4:20] = iv
    packet[20:24] = len(cipher).to_bytes(4, 'big')
    packet[24:24 + len(cipher)] = cipher
    packet[size - 31:size - 27] = PTM_MARKER.to_bytes(4, 'big')
    tag = compute_end_packet_tag(bytes(packet), end.authentication_key)
    packet[size - 27:size - 7] = tag
    return bytes(packet)


class WindowsAdiMathTests(unittest.TestCase):
    def test_windows_gsa_hash_is_deterministic_and_32_bytes(self) -> None:
        d1 = windows_gsa_hash(b'')
        d2 = windows_gsa_hash(b'hello windows adi')
        d3 = windows_gsa_hash(bytes(range(80)))
        self.assertEqual(len(d1), 32)
        self.assertEqual(len(d2), 32)
        self.assertEqual(len(d3), 32)
        self.assertNotEqual(d1, d2)
        self.assertEqual(d2, windows_gsa_hash(b"hello windows adi"))

    def test_windows_208b_secondary_key_and_otp_generation(self) -> None:
        secondary = bytes((i * 17 + 3) & 0xFF for i in range(208))
        decoded = decode_windows_secondary(secondary)
        mixed = mix_windows_key_state(decoded)
        key = decode_windows_device_key(secondary)
        self.assertEqual(len(decoded), 208)
        self.assertEqual(len(mixed), 208)
        self.assertEqual(len(key), 16)
        seed = bytes((i * 5 + 1) & 0xFF for i in range(32))
        otp = generate_windows_otp(seed, 56666666, key)
        self.assertEqual(len(otp), 16)
        self.assertEqual(otp, generate_windows_otp(seed, 56666666, key))
        self.assertNotEqual(otp, generate_windows_otp(seed, 56666667, key))

    def test_windows_machine_guid_format(self) -> None:
        g1 = windows_machine_guid(b'test-seed')
        g2 = windows_machine_guid(b'test-seed')
        self.assertEqual(g1, g2)
        parts = g1.split('.')
        self.assertEqual(len(parts), 7)
        self.assertEqual(len(g1), 62)
        for part in parts:
            self.assertEqual(len(part), 8)
            int(part, 16)


class WindowsGrandSlamProvisioningTests(unittest.TestCase):
    def test_windows_provisioning_session_roundtrip_and_otp_envelope(self) -> None:
        spim = _make_signed_spim(bytes(range(16)), seed_prefix="win-rt")
        selector = bytes((i + 1) & 0xFF for i in range(64))
        hardware = bytes((i * 7 + 9) & 0xFF for i in range(20))
        entropy = BodyEntropy(
            session_random=bytes((i + 1) for i in range(32)),
            first_nonce=bytes((i + 33) for i in range(20)),
            second_nonce=bytes((i + 53) for i in range(20)),
            padding=bytes((i + 73) for i in range(12)),
        )
        nonce = bytes((i * 3 + 5) & 0xFF for i in range(16))
        session = GrandSlamProvisioningSession(
            spim, selector, hardware, entropy, nonce, 1700000000,
            platform=PLATFORM_WINDOWS,
        )
        cpim = session.request()
        self.assertEqual(len(cpim), GSA_PACKET_LEN)
        self.assertEqual(cpim[3], 5)
        self.assertEqual(cpim[23], 160)
        self.assertEqual(cpim[4:20], nonce)
        self.assertEqual(cpim[216:276], spim[264:324])

        secondary = bytes((i * 29 + 11) & 0xFF for i in range(208))
        echoed_nonce = session.start_body[40:72]
        payload = (
            (208).to_bytes(4, 'big')
            + secondary
            + (32).to_bytes(4, 'big')
            + echoed_nonce
            + bytes(8)
        )
        trust_key = bytes((i * 19 + 7) & 0xFF for i in range(16))
        iv = bytes((i * 13 + 3) & 0xFF for i in range(16))
        ptm = _make_signed_ptm(spim, trust_key, payload, iv)
        self.assertEqual(len(ptm), 311)
        state = session.finish(ptm, trust_key)
        self.assertEqual(state.profile, PROFILE_GRANDSLAM)
        self.assertEqual(len(state.secondary), 208)
        self.assertEqual(state.secondary, secondary)
        self.assertEqual(len(state.profile_data), 60)
        self.assertEqual(len(state.encrypted_seed), 32)

        profile = DeviceProfile(
            android_id='',
            guid=windows_machine_guid(hardware),
            state=state,
            device_id='11111111-2222-3333-4444-555555555555',
            local_user_hash='AB' * 32,
            routing_info='17106176',
            platform_name='windows',
        )
        otp_b64 = profile.otp_header(1700000000)
        otp_env = base64.b64decode(otp_b64)
        self.assertEqual(len(otp_env), 28)
        self.assertEqual(int.from_bytes(otp_env[0:4], 'big'), 5)
        self.assertEqual(int.from_bytes(otp_env[4:8], 'big'), 16)
        self.assertEqual(int.from_bytes(otp_env[24:28], 'big'), PLATFORM_WINDOWS)

        hdrs = profile.anisette_headers(1700000000)
        self.assertEqual(hdrs['X-Apple-I-MD'], otp_b64)
        self.assertEqual(hdrs['X-Apple-I-MD-M'], profile.machine_id_header())
        self.assertEqual(hdrs['X-Apple-I-MD-RINFO'], '17106176')
        self.assertIn('AuthKitWin/1', hdrs['X-MMe-Client-Info'])

    def test_provision_windows_device_mock_http(self) -> None:
        target_key = bytes((i * 5 + 1) & 0xFF for i in range(16))
        spim = _make_signed_spim(target_key, seed_prefix="win-http")
        seen = []

        def fake_http(url: str, body: bytes, headers: dict, method: str):
            seen.append((method, url, dict(headers), body))
            if 'lookup' in url:
                resp = {
                    'urls': {
                        'midStartProvisioning': 'https://gsa.example/start',
                        'midFinishProvisioning': 'https://gsa.example/finish',
                    }
                }
                return SimpleNamespace(status=200, body=plistlib.dumps(resp))
            if url.endswith('/start'):
                resp = {'Response': {'Status': {'ec': 0}, 'spim': base64.b64encode(spim).decode('ascii')}}
                return SimpleNamespace(status=200, body=plistlib.dumps(resp))
            if url.endswith('/finish'):
                req_doc = plistlib.loads(body)
                cpim = base64.b64decode(req_doc['Request']['cpim'])
                self.assertEqual(len(cpim), 276)
                sp = parse_start_parameters()
                fields = read_challenge_fields(spim)
                mat = decode_spim_material(fields.encrypted_material, sp.spim)
                rkey = decode_response_key(mat, sp.response_key)
                self.assertEqual(rkey, target_key)
                prev = cpim[4:20]
                plain = bytearray(160)
                for off in range(0, 160, 16):
                    blk = cpim[24 + off:40 + off]
                    dec = aes_block_decrypt(rkey, blk)
                    for j in range(16):
                        plain[off + j] = dec[j] ^ prev[j]
                    prev = blk
                secondary = bytes((i * 7 + 3) & 0xFF for i in range(208))
                payload = (
                    (208).to_bytes(4, 'big')
                    + secondary
                    + (32).to_bytes(4, 'big')
                    + bytes(plain[40:72])
                    + bytes(8)
                )
                tk = bytes(range(16))
                ptm = _make_signed_ptm(spim, tk, payload, bytes(range(16, 32)))
                resp = {
                    'Response': {
                        'Status': {'ec': 0},
                        'ptm': base64.b64encode(ptm).decode('ascii'),
                        'tk': base64.b64encode(tk).decode('ascii'),
                        'X-Apple-I-MD-RINFO': '50660608',
                    }
                }
                return SimpleNamespace(status=200, body=plistlib.dumps(resp))
            raise AssertionError('unexpected url: ' + url)

        profile = provision_windows_device(fake_http, now=1700000000)
        self.assertEqual(len(seen), 3)
        self.assertEqual(profile.platform_name, 'windows')
        self.assertEqual(profile.routing_info, '50660608')
        self.assertEqual(len(profile.state.secondary), 208)
        self.assertEqual(len(profile.device_key()), 16)
        self.assertEqual(len(base64.b64decode(profile.otp_header(1700000000))), 28)
        self.assertEqual(len(profile.guid), 62)
        with self.assertRaises(ValueError):
            GrandSlamProvisioningSession(
                spim, bytes(range(1, 65)), bytes(20),
                BodyEntropy(bytes(32), bytes(20), bytes(20), bytes(12)),
                bytes(16), 1700000000, platform=99,
            )
        self.assertIn(PLATFORM_MAC, (1, 2, 4))
        self.assertIn(PLATFORM_ANDROID, (1, 2, 4))


if __name__ == '__main__':
    unittest.main()
