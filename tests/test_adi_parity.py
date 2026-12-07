"""ADI / aauth 数学实现与参考实现 ($HOME/ref-amauth) 的离线一致性测试。

所有期望向量均由参考实现 C++20 静态库在离线确定性输入下生成，不依赖网络或外部扩展。
通过用例覆盖全部逐字节一致的原语与端到端链条；
标记 ``@unittest.expectedFailure`` 的用例固定当前已证实的实现差异（见 docs/aauth-math-diff.md）。
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hiro.auth.adi_arithmetic import arithmetic_hash, generate_store_otp
from hiro.auth.adi_core import (
    android_hash,
    expand_arithmetic_digest,
    generate_android_otp,
    otp_envelope,
    otp_header,
    store_counter_message,
    time_counter,
)
from hiro.auth.adi_device import decode_android_device_key
from hiro.auth.adi_mac import decode_mac_device_key, generate_mac_otp, mac_hash
from hiro.auth.adi_state import PROFILE_STORE
from hiro.auth.adi_store import decode_store_device_key, decode_store_secondary
from hiro.auth.file_key import derive_file_key_digest
from hiro.auth.gsa_provisioning import (
    PLATFORM_ANDROID,
    PLATFORM_MAC,
    PLATFORM_WINDOWS,
    GrandSlamProvisioningSession,
)
from hiro.auth.profile import DeviceProfile
from hiro.auth.provisioning import derive_end_payload_key
from hiro.auth.provisioning_hardware import (
    make_provisioning_hardware_digest,
    make_provisioning_hardware_seed,
    mix_provisioning_hardware_seed,
)
from hiro.auth.provisioning_messages import BodyEntropy
from hiro.auth.provisioning_session import (
    StoreProvisioningSession,
    _end_packet_parameters,
    hardware_tag,
    parse_end_parameters,
    parse_start_parameters,
    verify_challenge,
)
from tests._fixtures_auth import encode_bound_state_file, native_state_binding, serialize_state_body
from hiro.auth.state_file import (
    decode_bound_state_file,
    parse_state_body,
    parse_state_file,
    state_file_profile_hash,
)
from hiro.auth.state_import import load_state_directory


def _pattern(length: int, seed: int, step: int) -> bytes:
    return bytes((seed + i * step) & 0xFF for i in range(length))


# 确定性测试输入（与参考实现 C++ Oracle 完全一致）
COUNTER = 58123456
PROV_SECONDS = 1743703500
SEED = _pattern(32, 0x10, 0x03)
DKEY = _pattern(16, 0xA0, 0x05)
MSG_56 = _pattern(56, 0x01, 0x07)
MSG_64 = _pattern(64, 0x02, 0x0B)
HW_HASH = _pattern(20, 0x61, 0x07)
FILE_PREFIX = _pattern(32, 0x81, 0x0B)
FILE_IV = _pattern(16, 0x91, 0x03)
STORE_SEC_RAW = _pattern(272, 0x21, 0x1D)
ANDROID_SEC_RAW = _pattern(384, 0x33, 0x17)
MAC_SEC_RAW = _pattern(400, 0x45, 0x13)
WIN_SEC_RAW = _pattern(208, 0x57, 0x19)
TRUST_KEY = _pattern(16, 0xE1, 0x03)
ENT_NONCE = _pattern(16, 0xC0, 0x03)
ENT_BODY_RAW = _pattern(84, 0x30, 0x05)
ENT_BODY = BodyEntropy(
    ENT_BODY_RAW[:32],
    ENT_BODY_RAW[32:52],
    ENT_BODY_RAW[52:72],
    ENT_BODY_RAW[72:84],
)
ENT_SELECTOR = bytes.fromhex(
    "050c001a21282f363d4400525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7be"
)

# 由参考实现构造并通过认证校验的合成 SPIM (347B) 与 PTM 向量
REF_SPIM = bytes.fromhex(
    "00000004000000f03ea2f4301b83567fe95f547db9efbfbe3469df821bcb33a10f792796f813c50e3ad0da465d682a191f8d81ad5a3ee4fdbcf97073bcf887e9bec4bfd976fa01d015b02b4e41be97b059acfbf69e1bf6146215c7259170758868c3178777d0053fbcec8cbbe9ffef573c1d7254126ba4a5eace963902fe1e314ce8c160c0a89aa3ed88603bc04ee00758bff7795d878fb2df56203bf0c9f8fa852a473726695953c4abc7f4b22062087823c5cc3c4cb360032ae54125b6330a2c932da1118a5ce8e2eddb51e60e0ab1851bbfda47c6d035a9597de9cf18e8534fa41e574037ba32af251e870365ca54f7b26af45bb0415c44494e53585d62676c71767b80858a8f00000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8896f603cf15dcb7461b423f2c6070ac5a9838a16aabbcc"
)
REF_STORE_CPIM = bytes.fromhex(
    "00000004c0c3c6c9cccfd2d5d8dbdee1e4e7eaed00000090162556ff5d7674d8e1d9af045b4f86d7e39b37a9649bbd8508916f4f302781ce1de1c7fa08a3fbb74865dc8d2d7d564f2df374268f7e0c7d194d187d48028814c8d251b6cd677b1aa343e98a90ceff3f0bd689b4e0aa765006560bf33800ccc4c0dc2385007cd99652b43ecb751f561974a9212979e73bc7cdff9cbe7fd227d88f71c92d096c2aca191254e55c631f0d5a9a1d5fd14daed212464968a243857d24f2dc3cb4e493d194bf1d78f81c207600000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8"
)
REF_STORE_PTM = bytes.fromhex(
    "00000004b1b6bbc0c5cacfd4d9dee3e8edf2f7fc000001400e447b6ed068030790ee636c7ce50a6784011c52726a6de417e022c4641259fb6fb844fd741c64e37817e5d259589e88ac7b0dd606da826f957e3d3a69329a639f1c7143504ed026d79525b30315498a893e228fb0ace2cba69f531ea2462f46b14d6a5b13e97aea77fe099ac2b51e160b51e62eb5ebcfb17f114589aa6df535f45e4a6fba1eaa580d4d530f08aa6a6ce2e1c110bdb6bed63ed24801b19090a7b576b91e1494459d781138ce233c50bf3d390bd8ff863995b715b1bd1ee4c8dfa89cfed6c4edbb093e36a316e250f00982f90eeff1e04f114a883c87c296d022521ac5deb7c8c318b97819b409a58c56fe95cd100cc5201ed622f13762405cfe4258a4dd3e3a88ebe9235379d37aae68c7b8a3673cccb73fa5a316ce38114a0da49864a2f37a282654229ce2682c845f3ae7e311976d792afda1263f291287afed9281d83ae7b4e259ef8b06e0265b542a2f7d2890a5743e50515253545556"
)
REF_STORE_ADI_PB = bytes.fromhex(
    "0000000300000020818c97a2adb8c3ced9e4effa05101b26313c47525d68737e89949faab5c0cbd69194979a9da0a3a6a9acafb2b5b8bbbe69731dc703005108049f66d1404131310ff49304b00b75ffece0bd8ce6672d9c1d57a5b903bf2fdde03c860fc45395eba777f7e35ce156332ae5319f6f9475192e8abcafdceb29a2850900d28eb8aed2c0d3d0f748949abc16aac4d96cbfdfd0557cf791445b9c78d504090e55fd21e8fc1632dcc5f64301aca98a7ce4c5a378beabd9f34f4070fba6661976e7dce07dbaf7ed11b1f544a2363b7f46463a298d34f934c6056e79dbda8f58ffba113dd72c815be529cec76cecdbcdaf194b2a8cc5a0c94e06aa288fa6c280aa96fedabe7932a2885bd5669b897cb006007fe5e37853f3bed7542cbefe2da335ba7b05eee93c55bcb139261b0a46d5ca8ee2980e42128ac699bd59a6d55de57e1d44f97c4d619df1b071a63d5e9aeaae11731ea23e91e18084f852384b7b1dc18f941dedf0c10c748a017fd1b7a0bd53e9570612adb602ff8690ecd5230e830ad165777860e23d2c8096acf0e563c8c83870bef57b8d0757a2311904eab1c793a2f35670dd6a5db3de192d178599454386d790a1f9fe8c9fd02f64f8b1be166dea8fa21238ec42a3d872bf3fc58e1433835360391e1b7313108b8cd52b0fc414a65fb6dd3dd6a5d28d1600c6aa389983d133aaa88fa95ef1"
)
REF_ANDROID_CPIM = bytes.fromhex(
    "00000005c0c3c6c9cccfd2d5d8dbdee1e4e7eaed000000a0162556ff5d7674d8e1d9af045b4f86d7e39b37a9649bbd8508916f4f302781ce1de1c7fa08a3fbb74865dc8d2d7d564f2df374268f7e0c7d194d187d48028814c8d251b6cd677b1aa343e98a90ceff3f0bd689b4e0aa765006560bf33800ccc4c0dc2385007cd99652b43ecb751f561974a9212979e73bc7cdff9cbe7fd227d850170e1f306977cc1c65810ef3e51ea7b02cda6e8ae54ab90b0d6193e8844e4b27a31c071866071e8b62e4e99487753214e65516f368e8173abf9869ffa7ddf400000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8"
)
REF_ANDROID_PTM = bytes.fromhex(
    "00000004b1b6bbc0c5cacfd4d9dee3e8edf2f7fc000001b01f0bd2904191dddcb1de516ddd12aad53133f51996d3f2a6f7f909ea4a9f7c6733bf2fd072639a074bc4264cbfe869ee83b2498cf27c4e33f73180ecfd71e40900f67a4b034b085888dc6b9217ebfc47b38dd36ed79e4b4a97a2fbf5f64f5c9906dd68272831dd8b1743952ebc9ab77e4dbe45700b97ecda3baa014ccfd2be2a28ec68829971a12122068a620b64b71da0f13cdb03a57eb2d70b0f9c892da018ff29675bfc1ad284c0d4b3ae825ea774a4acf11aa08957aa40635cf365d3dc530434d50aab6d084e3cc2d10445b4cef03eb81d2f7fe47ce8fac0d06a56b1e228a08ee59d601aa5f6732153581f2922ccf3d9477941dbe684db4abaf03f2fdc19cc813ad1d74542b4c067ad9bc2d677dd3b6a0e0a86f7738ce2025966532cfc1fa0920e4f064e7b727cfefe7d09d6545a4bca4887b1c5b289c4b31539b2bc6d936323883b4421c58a79827769326c854efaf5c23c96a9ea58938142c9be524dd4618838729474eadceff33282be78daaf5a75acac9135792098ed44fe5788794de6129b4fe77ac270136ca1e8cbb26d2a53c826e1f10cbfac1ed26d8de6d87ad621722c01651dc87051ec7a3e40a93c0ded9281d823b1b750b7e2237a688d6d640c86004f4b28a45f50515253545556"
)
REF_MAC_CPIM = bytes.fromhex(
    "00000005c0c3c6c9cccfd2d5d8dbdee1e4e7eaed000000a0162556ff5d7674d8e1d9af045b4f86d7e39b37a9649bbd8508916f4f302781ce1de1c7fa08a3fbb74865dc8d2d7d564f2df374268f7e0c7d194d187d48028814c8d251b6cd677b1aa343e98a90ceff3f0bd689b4e0aa765006560bf33800ccc4c0dc2385007cd99652b43ecb751f561974a9212979e73bc7cdff9cbe7fd227d850170e1f306977cc1c65810ef3e51ea7e2233e583711be9fc313bdac60e53e09f0f29a63ae6c46b929c674e4d742bf047894e2bf052b7141bc4cba5d0558108500000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8"
)
REF_MAC_PTM = bytes.fromhex(
    "00000004b1b6bbc0c5cacfd4d9dee3e8edf2f7fc000001c09bb490c4122d99ec9980749aac79cc38d0cad62e8e49f7305a625ea9c40e871563a92e8ed37e01296f5ebe66c91ae1eddd23f060b911b10a388e5af47eab1a0b88dab96b98c8e8bcc967d6900d41a6101291e4df0f185bc87c82b34307cf053d2996dc42098bb6774882647c755c94c1835f36a847eed7365340e896e31c9d6ccf4bfb749e4172dfae1b58ec9ce1bf70851ceb44194b087e889b28a4778e00718487eaa86a93f6bcd199b148d0cbdd9804c6778a924d61c5e21a50bbbaa259f83277e9fdb85568d18de44d3b1061df12d9f03759bfabe2cd17474a42e9ec88ad2a25e89e577e8f26ff6d42a4341ee9e1f98ea0d6a8f39b46cdc46de01ad87863a1038a814ba3cd7c3f5aed87e6ff209304323b2224689ee7621456db715fa2a2c1ce098e4eeacd44d403f598ac4764c2850c03f8ef6f8d0b6715ca80915f53f44e2267a05c99be4cd4abaa1ec57f6575c280afecc3323cb43dd1823ac434680c68ba8ae81135d679aae55992c08e9167dbb69cc0887fa8a97f9a49046c7f9810e6cb32a81a8303ceb1c19b71b91a7e856bda621da10f19a5604ba0cb231804d6a84b27718b68f031c7a4f95333e7d17afeede62f10b3ab737657e0c11081f815ed9281d8772338c83d41681655b46ea707d080533617bc9150515253545556"
)
REF_WIN_CPIM = bytes.fromhex(
    "00000005c0c3c6c9cccfd2d5d8dbdee1e4e7eaed000000a0162556ff5d7674d8e1d9af045b4f86d7e39b37a9649bbd8508916f4f302781ce1de1c7fa08a3fbb74865dc8d2d7d564f2df374268f7e0c7d194d187d48028814c8d251b6cd677b1aa343e98a90ceff3f0bd689b4e0aa765006560bf33800ccc4c0dc2385007cd99652b43ecb751f561974a9212979e73bc7cdff9cbe7fd227d850170e1f306977cc1c65810ef3e51ea774a68487ab401b290424eb8fa851d5f1126b891b26e5accd867aea687643e23eb3d599ebd44dd4305144485f74e4468200000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8"
)
REF_WIN_PTM = bytes.fromhex(
    "00000004b1b6bbc0c5cacfd4d9dee3e8edf2f7fc000001003fc38d99854e25f41ccb5f82522d1dc585300daa3e8e4df6b32986d7bdf870a173966e263e6d45eca775f900e3073bdedd51fc00698c150df6e057a89d1562a4bbfb53164ed90b83b141dc625fa8cf9fa8810dcc8f40d764c4bbc9d90fb21b8357578c0cf3375097598439fb90f7fc23da65f68a7057d0bfdf63f5bfe9d9c25da995cf6cca557286064b0925f139b415ba422a25ffd8e1afeeb2838fd4b8efb827a43a8af8f5f0f8df2b58ac8d21ac1212e49cfbeed863078fe0c504bbbffe5507bcfe826d6fb6961ad7bc5e7dd09f457ce1a9998d85e047b4b09afcc81e6a0a48a37f54dad07fbd0b9d0eac26fd48679525a4f11841ba16a0154412170af07fed9281d8a797a4076e9e635a04c892baee7ccd78f437aa0d50515253545556"
)


class AdiMathParityTests(unittest.TestCase):
    """与 $HOME/ref-amauth 逐字节一致的离线数学向量。"""

    def test_store_arithmetic_hash_and_otp_primitives(self) -> None:
        self.assertEqual(arithmetic_hash(b"").hex(), "39c6d81acbf53b6ff64dc92d84ba3a89b7f1f3964ac65dda8d41998e71c05b1c")
        self.assertEqual(arithmetic_hash(SEED).hex(), "2aa746edbee390a8543afe5a49f8e6919373c19abecaab83150c1e3ec5398fc6")
        self.assertEqual(arithmetic_hash(MSG_56).hex(), "b8f8e82aef4973994274e0db580c3e9a645d27b76a807e84982a50f65a00cce3")
        self.assertEqual(arithmetic_hash(MSG_64).hex(), "0195e5ed57a6acece41b6d241547d93453715237d3b373bdaecd67b6e6a20568")
        self.assertEqual(
            expand_arithmetic_digest(arithmetic_hash(SEED)).hex(),
            "cc59107e08908047f5076f35db819bd1e7d5c4456c29a9a7a207595cacc05a56cc59107e08908047f5076f35db819bd1e7d5c4456c29a9a7a207595cacc05a56",
        )
        self.assertEqual(
            store_counter_message(SEED, COUNTER).hex(),
            "42f40e58daec66f6ea56d2b65ab652564a1652f6da76d236ea56d2b65ab652564a1652f6da76d236ea56d2b65ab65256946a886e8c8200",
        )
        self.assertEqual(
            generate_store_otp(SEED, COUNTER, DKEY).hex(),
            "06d0ea6c539a983abae5fe6d490ff293",
        )
        self.assertEqual(time_counter(COUNTER * 30), COUNTER)

    def test_store_secondary_and_device_key_primitives(self) -> None:
        decoded = decode_store_secondary(STORE_SEC_RAW)
        self.assertEqual(decoded.hex(), "70ed10510be50c1b4b528e25a5afa2c42d21b5a10e18270b59f123202ed954767caee47eeef8bfd52367e4706f2c9fffefcbfcc636ce2093ca5e2dbefed578ca95a6203b6ce5bf6c156c865f9482579b64b86d486db71f202ad09ccd9eb835fa702bcbace78afca7de17ee9772eea5d25a979142ede823991190f7c6d253636c87cf45b0f770b42347e7e516adc3d0eb10482e19c89e76270e69b174573e98945a5e45bbb3c5318796fc59b05861b1d742b029543c0e082c33f3b75c593fb0a97687ecd36912db91245f25b8558afe122b046a4311cdf3646e2c54fb887b3837be2bd7812272824483a4310a49f29abcb0b80368a5e9ebd1e25849c567f01f1cdc6fdbd74cb4760b14a16439061f0a7f")
        self.assertEqual(
            decode_store_device_key(decoded).hex(),
            "a1d9fe8fa1e80a73cc8a4069f30d0d15",
        )
        # 单独对原始密文调用 decode_store_device_key 与参考实现直接调用同函数一致
        self.assertEqual(
            decode_store_device_key(STORE_SEC_RAW).hex(),
            "0283dd82796277f00d824a258b403cc8",
        )

    def test_android_and_mac_gsa_primitives(self) -> None:
        self.assertEqual(android_hash(b"").hex(), "7f687a5423b2726f8c71a5ca6526a811dcf58b70a8f0c87b21ac983c51cddf13")
        self.assertEqual(android_hash(SEED).hex(), "1cc71e58d36d2b5d1ce43700c5e7415c80cfbd386fc471718c71848a9ee36c5f")
        self.assertEqual(android_hash(MSG_56).hex(), "386f3b76226b980e092e9ebfcad4193ea8ad94325ae41abd00beda09e63c43fd")
        self.assertEqual(generate_android_otp(SEED, COUNTER, DKEY).hex(), "03a391c4b08c8abfd959d057ef95e1c0")
        self.assertEqual(decode_android_device_key(ANDROID_SEC_RAW).hex(), "e32031b11bebd23803c08d45ae7a6087")

        self.assertEqual(mac_hash(b"").hex(), "c3ffca58138e34d09f315a83223c1e3fd1de82be822dd28dc219eaf126ec2721")
        self.assertEqual(mac_hash(SEED).hex(), "7e071fe2157504f8e767597a1d69cfb0edc03bbe9e689b1113d97b544dd8d300")
        self.assertEqual(mac_hash(MSG_56).hex(), "4676ed8ef250fcbda9b3f4317bbe4fe0658ed450f58b6dacde3a9ff39e84ea9c")
        self.assertEqual(generate_mac_otp(SEED, COUNTER, DKEY).hex(), "a1dd793815ed3b413ba86acaffa28f8f")
        self.assertEqual(decode_mac_device_key(MAC_SEC_RAW).hex(), "edd791a11e609a65610751c52f8c42f2")

    def test_file_key_and_state_file_roundtrip(self) -> None:
        binding_none = state_file_profile_hash("adi.pb")
        self.assertIsNone(binding_none)
        fk = derive_file_key_digest(HW_HASH, FILE_PREFIX, binding_none)
        self.assertEqual(fk.hex(), "11c73cce521bc5afdf4015f0b86188b1")

        # 命名状态文件显式应用 native_state_binding 后与参考实现一致
        named_hash = state_file_profile_hash("adi-12345678.pb")
        self.assertEqual(named_hash, 0x12345678)
        self.assertEqual(native_state_binding(named_hash), 0x7F848D84)
        self.assertEqual(
            derive_file_key_digest(HW_HASH, FILE_PREFIX, native_state_binding(named_hash)).hex(),
            "fb53ccca5ec6b1745c3ce495c2dfc0cf",
        )

        # 导入并重新编码参考实现导出的 adi.pb 逐字节一致
        env = parse_state_file(REF_STORE_ADI_PB)
        body_bytes = decode_bound_state_file(fk, REF_STORE_ADI_PB)
        sb = parse_state_body(body_bytes)
        self.assertEqual(sb.profile, PROFILE_STORE)
        self.assertEqual(sb.profile_data.hex(), "c5200925a754ce4f7efd2ed1d20d1af0a020d9d8d0d5dadfe4e9eef3f8fd02070c11161b20252a2f34393e43484d52575c61666b70757a7f84898e93")
        self.assertEqual(sb.encrypted_seed.hex(), "f58bdb1dab9aecd327e9ada54111ca77323a3d8a2ce0254e891cf5e0c1a215d7")
        self.assertEqual(sb.seed().hex(), "d580bc475fa1bb8e8eca86945b22d5ef9607d1f17d64c9788bccc2612f38a72b")
        self.assertEqual(sb.secondary, STORE_SEC_RAW)
        reencoded = encode_bound_state_file(
            fk, serialize_state_body(sb, b""), env.version, env.prefix, FILE_IV
        )
        self.assertEqual(reencoded, REF_STORE_ADI_PB)

    def test_store_provisioning_handshake_and_fixed_otp_chain(self) -> None:
        start_p = parse_start_parameters()
        end_p = parse_end_parameters()
        hw_seed = make_provisioning_hardware_seed(HW_HASH, start_p.hardware[:128])
        self.assertEqual(hw_seed.hex(), "e15ef2a6d58535cd75495a801c3600e8fe6fa3628e1a94acc77a59284190324597c1cff5b49327bdad11910001d1fb8b4616f95580bd703668bafab18d9474145a16e3ba90960904bef184f91274d0052b07018509a01ffbea1d4b06526430fe")
        hw_mix = mix_provisioning_hardware_seed(hw_seed, start_p.hardware[128:256])
        self.assertEqual(hw_mix.hex(), "7ed2c0fa820eaa5fad496d500b73126d9e758fdf88c8d5b6cf6a8bceba1055515c198fc6512c01fe4d4b")
        hw_digest = make_provisioning_hardware_digest(HW_HASH, start_p.hardware[:256])
        self.assertEqual(hw_digest.hex(), "c7a914d6a50ed54b0f581eb7d9670720a020d9d8")
        self.assertEqual(hardware_tag(HW_HASH, start_p.hardware).hex(), "c5200925a754ce4f7efd2ed1d20d1af0a020d9d8")

        self.assertTrue(verify_challenge(REF_SPIM, end_p.authentication_key))
        tampered = bytearray(REF_SPIM)
        tampered[324] ^= 0xFF
        self.assertFalse(verify_challenge(bytes(tampered), end_p.authentication_key))
        self.assertEqual(
            derive_end_payload_key(
                REF_SPIM[8:248], TRUST_KEY, _end_packet_parameters(end_p).payload
            ).hex(),
            "c91dcf754fe8dc9233d466bf4be228e2",
        )

        session = StoreProvisioningSession(
            REF_SPIM, ENT_SELECTOR, HW_HASH, ENT_BODY, ENT_NONCE, PROV_SECONDS
        )
        self.assertEqual(session.request(), REF_STORE_CPIM)
        state = session.finish(REF_STORE_PTM, TRUST_KEY)
        self.assertEqual(state.profile_data.hex(), "c5200925a754ce4f7efd2ed1d20d1af0a020d9d8d0d5dadfe4e9eef3f8fd02070c11161b20252a2f34393e43484d52575c61666b70757a7f84898e93")
        self.assertEqual(state.encrypted_seed.hex(), "f58bdb1dab9aecd327e9ada54111ca77323a3d8a2ce0254e891cf5e0c1a215d7")
        self.assertEqual(state.seed().hex(), "d580bc475fa1bb8e8eca86945b22d5ef9607d1f17d64c9788bccc2612f38a72b")
        self.assertEqual(state.secondary, STORE_SEC_RAW)

        prof = DeviceProfile(android_id="", guid="AABBCCDDEEFF", state=state)
        self.assertEqual(prof.machine_id_header(), "xSAJJadUzk9+/S7R0g0a8KAg2djQ1drf5Onu8/j9AgcMERYbICUqLzQ5PkNITVJXXGFma3B1en+EiY6T")

        # 补上 decode_store_secondary 后，Store OTP 负载与请求头与参考实现逐字节一致
        fixed_dk = decode_store_device_key(decode_store_secondary(state.secondary))
        self.assertEqual(fixed_dk.hex(), "a1d9fe8fa1e80a73cc8a4069f30d0d15")
        fixed_payload = generate_store_otp(state.seed(), COUNTER, fixed_dk)
        self.assertEqual(fixed_payload.hex(), "e6b7c8e949a6c07a7c311b21bfad32c4")
        self.assertEqual(
            otp_envelope(fixed_payload, grandslam=False, platform=1).hex(),
            "0000000400000010e6b7c8e949a6c07a7c311b21bfad32c4",
        )
        self.assertEqual(
            otp_header(fixed_payload, grandslam=False, platform=1),
            "AAAABAAAABDmt8jpSabAenwxGyG/rTLE",
        )

    def test_grandslam_android_and_mac_e2e_parity(self) -> None:
        and_sess = GrandSlamProvisioningSession(
            REF_SPIM, ENT_SELECTOR, HW_HASH, ENT_BODY, ENT_NONCE, PROV_SECONDS, PLATFORM_ANDROID
        )
        self.assertEqual(and_sess.request(), REF_ANDROID_CPIM)
        and_state = and_sess.finish(REF_ANDROID_PTM, TRUST_KEY)
        and_prof = DeviceProfile(android_id="", guid="AABBCCDDEEFF", state=and_state, platform_name="android")
        self.assertEqual(and_prof.device_key().hex(), "e32031b11bebd23803c08d45ae7a6087")
        self.assertEqual(and_prof.otp_header(COUNTER * 30), "AAAABQAAABAYv0F1GhSq9JfawJpgxEbRAAAABA==")

        mac_sess = GrandSlamProvisioningSession(
            REF_SPIM, ENT_SELECTOR, HW_HASH, ENT_BODY, ENT_NONCE, PROV_SECONDS, PLATFORM_MAC
        )
        self.assertEqual(mac_sess.request(), REF_MAC_CPIM)
        mac_state = mac_sess.finish(REF_MAC_PTM, TRUST_KEY)
        mac_prof = DeviceProfile(android_id="", guid="AABBCCDDEEFF", state=mac_state, platform_name="mac")
        self.assertEqual(mac_prof.device_key().hex(), "edd791a11e609a65610751c52f8c42f2")
        self.assertEqual(mac_prof.otp_header(COUNTER * 30), "AAAABQAAABBfCw2qlYMJKnca0IW4GEHrAAAAAQ==")

        win_sess = GrandSlamProvisioningSession(
            REF_SPIM, ENT_SELECTOR, HW_HASH, ENT_BODY, ENT_NONCE, PROV_SECONDS, PLATFORM_WINDOWS
        )
        self.assertEqual(win_sess.request(), REF_WIN_CPIM)
        win_state = win_sess.finish(REF_WIN_PTM, TRUST_KEY)
        self.assertEqual(win_state.secondary, WIN_SEC_RAW)


    def test_store_profile_device_key_and_otp_matches_reference(self) -> None:
        """Store 置备产出的 StateBody 经 DeviceProfile.device_key()/otp_header() 与参考实现逐字节一致。"""
        session = StoreProvisioningSession(
            REF_SPIM, ENT_SELECTOR, HW_HASH, ENT_BODY, ENT_NONCE, PROV_SECONDS
        )
        state = session.finish(REF_STORE_PTM, TRUST_KEY)
        prof = DeviceProfile(android_id="", guid="AABBCCDDEEFF", state=state)
        self.assertEqual(prof.device_key().hex(), "a1d9fe8fa1e80a73cc8a4069f30d0d15")
        self.assertEqual(prof.otp_header(COUNTER * 30), "AAAABAAAABDmt8jpSabAenwxGyG/rTLE")


class AdiKnownDivergenceTests(unittest.TestCase):
    """以 xfail 记录当前 Hiro Python 移植与参考实现仍存在的 3 处已证实差异。"""

    @unittest.expectedFailure
    def test_state_import_named_profile_applies_native_state_binding(self) -> None:
        """P1: state_import.py:86 未对非 None 的 state_file_profile_hash 应用 native_state_binding。"""
        env = parse_state_file(REF_STORE_ADI_PB)
        fk_plain = derive_file_key_digest(HW_HASH, FILE_PREFIX, None)
        raw_body = decode_bound_state_file(fk_plain, REF_STORE_ADI_PB)
        profile_hash = state_file_profile_hash("adi-12345678.pb")
        assert profile_hash is not None
        fk_bound = derive_file_key_digest(HW_HASH, FILE_PREFIX, native_state_binding(profile_hash))
        named_pb = encode_bound_state_file(fk_bound, raw_body, env.version, env.prefix, FILE_IV)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "identity.json").write_text(
                json.dumps({
                    "version": 1,
                    "guid": "AABBCCDDEEFF",
                    "device_id": "11111111-2222-3333-4444-555555555555",
                    "hardware_hash": HW_HASH.hex(),
                }),
                encoding="utf-8",
            )
            (root / "adi-12345678.pb").write_bytes(named_pb)
            _, loaded = load_state_directory(root, "adi-12345678.pb", require_store=True)
            self.assertEqual(loaded.secondary, STORE_SEC_RAW)

    @unittest.expectedFailure
    def test_store_provisioning_session_rejects_tampered_spim_mac(self) -> None:
        """P1: provisioning_session.py:203-233 未调用 verify_challenge 校验 SPIM MAC。"""
        tampered = bytearray(REF_SPIM)
        tampered[324] ^= 0xFF
        with self.assertRaises(ValueError):
            StoreProvisioningSession(
                bytes(tampered), ENT_SELECTOR, HW_HASH, ENT_BODY, ENT_NONCE, PROV_SECONDS
            )

    @unittest.expectedFailure
    def test_windows_gsa_208b_profile_otp_matches_reference(self) -> None:
        """P2: profile.py:100-109,121-127 未实现 Windows 208B GSA 密钥解密与 OTP 生成。"""
        win_sess = GrandSlamProvisioningSession(
            REF_SPIM, ENT_SELECTOR, HW_HASH, ENT_BODY, ENT_NONCE, PROV_SECONDS, PLATFORM_WINDOWS
        )
        win_state = win_sess.finish(REF_WIN_PTM, TRUST_KEY)
        win_prof = DeviceProfile(android_id="", guid="AABBCCDDEEFF", state=win_state, platform_name="windows")
        self.assertEqual(win_prof.device_key().hex(), "f68038e276ce9c9d26982549c22ea0b7")
        self.assertEqual(win_prof.otp_header(COUNTER * 30), "AAAABQAAABA1gYcYYelksbxHsKr1HAd1AAAAAg==")


if __name__ == "__main__":
    unittest.main()
