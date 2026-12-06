"""Store 档案 arithmetic_hash 与 generate_store_otp 单元测试。"""
from __future__ import annotations

import base64
import unittest

from hiro.auth.adi_arithmetic import (
    arithmetic_hash,
    arithmetic_hash_compress,
    arithmetic_hash_round,
    arithmetic_hash_schedule_word,
    derive_arithmetic_hash_material,
    generate_store_otp,
)
from hiro.auth.adi_core import (
    android_hash,
    generate_android_otp,
    otp_header as encode_otp_header,
    time_counter,
)
from hiro.auth.adi_state import PROFILE_GRANDSLAM, PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile


class ArithmeticHashTests(unittest.TestCase):
    def test_empty_and_abc_digests_are_32_bytes_and_distinct(self) -> None:
        # 空消息与短消息摘要均为 32 字节且互不相同
        empty_digest = arithmetic_hash(b'')
        abc_digest = arithmetic_hash(b'abc')
        self.assertEqual(len(empty_digest), 32)
        self.assertEqual(len(abc_digest), 32)
        self.assertNotEqual(empty_digest, abc_digest)
        self.assertEqual(abc_digest, arithmetic_hash(b'abc'))

    def test_multi_block_and_boundary_padding(self) -> None:
        # 覆盖 55/56/64/200 字节等填充边界与多分组消息
        for length in (55, 56, 64, 200):
            digest = arithmetic_hash(bytes(range(length)))
            self.assertEqual(len(digest), 32)
            self.assertEqual(digest, arithmetic_hash(bytes(range(length))))

    def test_compress_rejects_non_64_byte_block(self) -> None:
        with self.assertRaises(ValueError):
            arithmetic_hash_compress((0,) * 8, bytes(63))

    def test_arithmetic_hash_differs_from_android_hash(self) -> None:
        self.assertNotEqual(arithmetic_hash(b'abc'), android_hash(b'abc'))

    def test_round_and_schedule_wrap_to_32_bits(self) -> None:
        # 确认 32 位显式回绕不会产生负数或超 32 位整数
        state = arithmetic_hash_round((0xFFFFFFFF,) * 8, 0xFFFFFFFF, 0xFFFFFFFF)
        self.assertEqual(len(state), 8)
        for word in state:
            self.assertGreaterEqual(word, 0)
            self.assertLessEqual(word, 0xFFFFFFFF)
        scheduled = arithmetic_hash_schedule_word(0xFFFFFFFF, 0x12345678, 0, 0x87654321)
        self.assertGreaterEqual(scheduled, 0)
        self.assertLessEqual(scheduled, 0xFFFFFFFF)


class StoreOtpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.seed = bytes(range(32))
        self.device_key = bytes(range(16))
        self.counter = 56666666

    def test_generate_store_otp_is_16_bytes_and_deterministic(self) -> None:
        first = generate_store_otp(self.seed, self.counter, self.device_key)
        second = generate_store_otp(self.seed, self.counter, self.device_key)
        self.assertEqual(len(first), 16)
        self.assertEqual(first, second)

    def test_derive_material_returns_three_32_byte_digests(self) -> None:
        material = derive_arithmetic_hash_material(self.seed, self.counter)
        self.assertEqual(len(material), 3)
        for digest in material:
            self.assertEqual(len(digest), 32)

    def test_store_otp_differs_from_android_otp(self) -> None:
        store_otp = generate_store_otp(self.seed, self.counter, self.device_key)
        android_otp = generate_android_otp(self.seed, self.counter, self.device_key)
        self.assertNotEqual(store_otp, android_otp)

    def test_profile_store_and_384_byte_otp_headers_diverge(self) -> None:
        # 构造相同加密 seed 与相同时间戳的 Store（272B）和 Android GSA（384B）档案
        now = 1700000000.0
        encrypted_seed = bytes(range(32))
        profile_data = bytes(60)
        extra_data = bytes(40)

        store_state = StateBody(
            profile=PROFILE_STORE,
            profile_data=profile_data,
            secondary=bytes(272),
            encrypted_seed=encrypted_seed,
            extra_data=extra_data,
        )
        android_state = StateBody(
            profile=PROFILE_GRANDSLAM,
            profile_data=profile_data,
            secondary=bytes(384),
            encrypted_seed=encrypted_seed,
            extra_data=extra_data,
        )

        store_profile = DeviceProfile(
            android_id='0123456789abcdef',
            guid='0123456789AB',
            state=store_state,
        )
        android_profile = DeviceProfile(
            android_id='0123456789abcdef',
            guid='0123456789AB',
            state=android_state,
        )

        store_header = store_profile.otp_header(seconds=now)
        android_header = android_profile.otp_header(seconds=now)
        self.assertNotEqual(store_header, android_header)

        # 确认 Store 档案确实走了 generate_store_otp 且封装为非 GrandSlam 的 24 字节信封
        expected_store_payload = generate_store_otp(
            store_state.seed(),
            time_counter(int(now)),
            store_profile.device_key(),
        )
        self.assertEqual(
            store_header,
            encode_otp_header(expected_store_payload, grandslam=False, platform=1),
        )
        self.assertEqual(len(base64.b64decode(store_header)), 24)
        self.assertEqual(len(base64.b64decode(android_header)), 28)

    def test_reference_sdk_vector_case_a(self) -> None:
        # 向量来自参考 SDK 探针实测（docs/store-otp-vectors.md CASE A）
        seed = bytes.fromhex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')
        device_key = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
        counter = 56666666
        seed_hash, expanded_hash, counter_hash = derive_arithmetic_hash_material(seed, counter)
        self.assertEqual(
            seed_hash.hex(),
            'd9a9fc1a9856ce095dc0bd918967db7ea5d2d8628a22b63d84f434db37c0ab69',
        )
        self.assertEqual(
            expanded_hash.hex(),
            '9b9e5a7cf50817f75bf9087b87570caf3a79dc43f0b6e95e2aafc9e3c71038ea',
        )
        self.assertEqual(
            counter_hash.hex(),
            'e80887ca10b634ed17d83929295bf92b8e5cb2da7d0e98a69c35418b93fc7717',
        )
        payload = generate_store_otp(seed, counter, device_key)
        self.assertEqual(payload.hex(), '97870f2ff71d6b30435d9e21c59534ab')
        self.assertEqual(base64.b64encode(payload).decode('ascii'), 'l4cPL/cdazBDXZ4hxZU0qw==')

    def test_reference_sdk_vector_case_b(self) -> None:
        # 向量来自参考 SDK 探针实测（docs/store-otp-vectors.md CASE B）
        seed = bytes.fromhex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')
        device_key = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
        counter = 0
        seed_hash, expanded_hash, counter_hash = derive_arithmetic_hash_material(seed, counter)
        self.assertEqual(
            seed_hash.hex(),
            'd9a9fc1a9856ce095dc0bd918967db7ea5d2d8628a22b63d84f434db37c0ab69',
        )
        self.assertEqual(
            expanded_hash.hex(),
            '9b9e5a7cf50817f75bf9087b87570caf3a79dc43f0b6e95e2aafc9e3c71038ea',
        )
        self.assertEqual(
            counter_hash.hex(),
            'a9cddedf488741ca380549a1bfddf5368d9904bdd54db434789e424b0bcfaf2a',
        )
        payload = generate_store_otp(seed, counter, device_key)
        self.assertEqual(payload.hex(), '3499a98eb5bf427e332f11afe56aa2d3')
        self.assertEqual(base64.b64encode(payload).decode('ascii'), 'NJmpjrW/Qn4zLxGv5Wqi0w==')

    def test_reference_sdk_vector_case_c(self) -> None:
        # 向量来自参考 SDK 探针实测（docs/store-otp-vectors.md CASE C）
        seed = bytes.fromhex('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff')
        device_key = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
        counter = 12345678
        seed_hash, expanded_hash, counter_hash = derive_arithmetic_hash_material(seed, counter)
        self.assertEqual(
            seed_hash.hex(),
            '92fca992c547df911578f983d2c3349203c69f3daa4ef6a2f4ff941641de0e82',
        )
        self.assertEqual(
            expanded_hash.hex(),
            'ec37ce234cd8f79e9af9c0f4e3a49d1fb81504eb1500c5868f6a621c1b17edfd',
        )
        self.assertEqual(
            counter_hash.hex(),
            '8bfcb591818c6d2951e45e46ed598e791ee85200ceb90a416347112738e03be3',
        )
        payload = generate_store_otp(seed, counter, device_key)
        self.assertEqual(payload.hex(), '8e51a6d059e36b72b7e07292c5f7f105')
        self.assertEqual(base64.b64encode(payload).decode('ascii'), 'jlGm0Fnja3K34HKSxffxBQ==')


if __name__ == '__main__':
    unittest.main()
