from __future__ import annotations

import unittest

from hiro.deprecated.login_flow import build_store_call, extract_credentials


class TestLoginFlow(unittest.TestCase):
    """验证 login_flow 纯数据提取与参数组装函数。"""

    def test_extract_credentials_flat_success(self) -> None:
        """真实形状 t.<服务键>.token 能取出 (账号 id, 令牌)。"""
        payload = {
            'DsPrsId': 123456789,
            't': {
                'other.key': {'token': 'ignored'},
                'com.apple.gs.idms.pet': {'token': 'pet-token-abc', 'expiry': 1767225600000},
            },
        }
        self.assertEqual(extract_credentials(payload), ('123456789', 'pet-token-abc'))

    def test_extract_credentials_accepts_nested_pet_wrapper(self) -> None:
        """令牌多包一层 pet 时同样能取出。"""
        payload = {
            'DsPrsId': '55',
            't': {'com.example': {'pet': {'token': 'wrapped'}}},
        }
        self.assertEqual(extract_credentials(payload), ('55', 'wrapped'))

    def test_extract_credentials_multiple_com_keys_takes_first(self) -> None:
        """t 下有多个 com. 键时取第一个。"""
        payload = {
            'DsPrsId': '987654321',
            't': {
                'com.first.service': {'token': 'first-token'},
                'com.second.service': {'token': 'second-token'},
            },
        }
        self.assertEqual(extract_credentials(payload), ('987654321', 'first-token'))

    def test_extract_credentials_missing_dsid_returns_none(self) -> None:
        """缺 DsPrsId 返回 None。"""
        payload = {'t': {'com.apple.gs.idms.pet': {'token': 'pet-token-abc'}}}
        self.assertIsNone(extract_credentials(payload))

    def test_extract_credentials_incomplete_t_structure_returns_none(self) -> None:
        """t 结构不完整或类型不符时返回 None。"""
        cases = [
            {'DsPrsId': '100'},
            {'DsPrsId': '100', 't': 'not-a-dict'},
            {'DsPrsId': '100', 't': {'org.example': {'token': 'x'}}},
            {'DsPrsId': '100', 't': {'com.example': 'not-a-dict'}},
            {'DsPrsId': '100', 't': {'com.example': {}}},
            {'DsPrsId': '100', 't': {'com.example': {'pet': 'not-a-dict'}}},
            {'DsPrsId': '100', 't': {'com.example': {'pet': {}}}},
        ]
        for idx, payload in enumerate(cases):
            with self.subTest(case=idx):
                self.assertIsNone(extract_credentials(payload))

    def test_extract_credentials_empty_token_returns_none(self) -> None:
        """令牌为空串返回 None。"""
        payload = {'DsPrsId': '100', 't': {'com.apple.gs.idms.pet': {'token': ''}}}
        self.assertIsNone(extract_credentials(payload))

    def test_build_store_call_normal_and_empty_guid(self) -> None:
        """build_store_call 正常与 guid 为空两种分支。"""
        payload = {'DsPrsId': 42, 't': {'com.apple.gs.idms.pet': {'token': 'tok-42'}}}
        self.assertEqual(
            build_store_call(payload, 'device-guid-01'),
            {'dsid': '42', 'pet': 'tok-42', 'guid': 'device-guid-01'},
        )
        self.assertIsNone(build_store_call(payload, ''))
        self.assertIsNone(build_store_call({}, 'device-guid-01'))


if __name__ == '__main__':
    unittest.main()