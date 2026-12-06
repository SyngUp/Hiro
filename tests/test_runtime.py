import unittest
from unittest import mock
import base64
import json
import plistlib
import tempfile
from pathlib import Path

from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile
from hiro.auth.store import STORE_BAG_URL, CookieJar, StoreSession
from hiro.backends.port import MACOS_BAG_URL
from hiro.ckc import build_ckc_for_test
from hiro import spc as spc_mod
from hiro.live import _join
from hiro.media import strip_protection
from hiro.media_pipeline import build_init, build_segment
from hiro.runtime import Runtime
from hiro.identity import build_identity

SPCK = bytes(range(1, 17))
SEED = 7
CONTENT_KEY = bytes(range(16, 32))
CONTENT_IV = bytes(range(32, 48))


class FakeSap:
    def sign(self, body: bytes) -> bytes:
        return b'SIG'


class FakeResponse:
    def __init__(self, status, body=b'', headers=None):
        self.status = status
        self.body = body
        self.headers = headers or []
        self.text = lambda: body.decode('utf-8', 'replace')


class FakeHttp:
    # Minimal stand-in for HttpClient: dispatch is delegated to a handler.

    def __init__(self, handler):
        self.handler = handler

    def request(self, method, url, headers=None, body=None):
        return self.handler(url, body or b'', headers or {}, method)

    def get(self, url, **kwargs):
        return self.request('GET', url, **kwargs)


class FakeWorld:
    def __init__(self, cert_der):
        self.init = build_init()
        self.samples = [bytes((i * 5) & 0xFF for i in range(48))]
        self.segment = build_segment(self.samples, CONTENT_KEY)
        self.media = '\n'.join(['#EXTM3U', '#EXT-X-MAP:URI="init.mp4"',
                                 '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://amp-api.example/p1/c1"',
                                 'seg1.m4s'])
        self.master = '\n'.join(['#EXTM3U',
                                 '#EXT-X-STREAM-INF:BANDWIDTH=100,CODECS="alac",AUDIO="audio-alac-stereo-48000-24"',
                                 'v.m3u8'])
        self.materials = spc_mod._parse_with_materials(
            spc_mod.build_spc(cert_der, 'skd://amp-api.example/p1/c1', 1234, spck=SPCK, seed=SEED).data,
            SPCK)
        self.requests = []

    def __call__(self, url, body, headers, method):
        self.requests.append((url, body, headers, method))
        if method == 'GET' and url.rstrip('/').endswith('music.apple.com'):
            return FakeResponse(200, b'<html><script src="/assets/index~a.js"></script></html>')
        if 'index~a.js' in url:
            return FakeResponse(200, b'var t="eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJhbXAifQ.c2ln";')
        if url.endswith('master.m3u8'):
            return FakeResponse(200, self.master.encode())
        if url.endswith('v.m3u8'):
            return FakeResponse(200, self.media.encode())
        if url.endswith('seg1.m4s'):
            return FakeResponse(200, self.segment)
        if url.endswith('init.mp4'):
            return FakeResponse(200, self.init)
        if 'create' in url and 'Token' in url:
            return FakeResponse(200, json.dumps({'token': 'media-token'}).encode())
        if url.endswith('/subPlaybackDispatch'):
            doc = {'status': 0, 'songList': [{'songId': 1234, 'mp-hls-playlist-url': 'https://cdn.example/master.m3u8'}]}
            return FakeResponse(200, plistlib.dumps(doc))
        if url.endswith('/webPlayback'):
            return FakeResponse(200, json.dumps({'data': [{'attributes': {'hls': 'https://cdn.example/master.m3u8'}}]}).encode())
        if url.endswith('/fps'):
            blob = build_ckc_for_test(r1=self.materials.r1,
                                       anti_replay_seed=self.materials.anti_replay_seed,
                                       sk=self.materials.sk, content_key=CONTENT_KEY,
                                       content_iv=CONTENT_IV)
            return FakeResponse(200, json.dumps({'version': 1, 'status': 0,
                                                 'ckc': base64.b64encode(blob).decode()}).encode())
        return FakeResponse(404)


class TestRuntime(Runtime):
    def open_sap(self, client, platform: str = 'android'):
        self.last_sap_platform = platform
        return FakeSap()

    def store_session(self, client):
        return StoreSession(guid='g', user_agent='ua', machine_id='mid',
                            storefront='sf', cookies=CookieJar(),
                            account={'dsPersonId': '1', 'passwordToken': 'pt'})


class RuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.state = Path(self.folder.name)
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        import datetime
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'fps')])
        now = datetime.datetime(2024, 1, 1)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1)
                .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
                .sign(key, hashes.SHA256()))
        self.cert_der = cert.public_bytes(serialization.Encoding.DER)
        (self.state / 'fps_cert.der').write_bytes(self.cert_der)
        self.identity = build_identity('4b83c5e60a33f2d6')
        profile = DeviceProfile(android_id=self.identity.android_id, guid=self.identity.guid,
                                state=StateBody(profile=PROFILE_STORE, profile_data=bytes(60),
                                                secondary=bytes(272), encrypted_seed=bytes(32),
                                                extra_data=bytes(8)))
        (self.state / 'device.json').write_text(json.dumps(profile.to_dict()), encoding='utf-8')
        self.store_state = Path(self.folder.name) / 'store_state'
        self.store_state.mkdir()
        (self.store_state / 'device.json').write_text(json.dumps(profile.to_dict()), encoding='utf-8')
        (self.state / 'store.json').write_text(json.dumps({'guid': 'g', 'user_agent': 'ua',
                                                            'machine_id': 'mid', 'storefront': 'sf',
                                                            'cookies': [], 'account': {}}), encoding='utf-8')

    def tearDown(self) -> None:
        self.folder.cleanup()

    def _runtime(self) -> TestRuntime:
        world = FakeWorld(self.cert_der)
        runtime = TestRuntime.create(self.state, http=FakeHttp(world), clock=lambda: 1700000000.0,
                                     user_agent='ua', store_state=self.store_state)
        runtime.world = world
        return runtime

    def test_missing_state_raises(self) -> None:
        runtime = TestRuntime.create(self.state, http=FakeHttp(lambda *a: None), clock=lambda: 0.0)
        self.assertIsNotNone(runtime.device())
        with self.assertRaises(Exception):
            runtime.load_json('nope.json')

    def test_run_produces_plaintext(self) -> None:
        runtime = self._runtime()
        out = self.state / 'out.mp4'
        summary = runtime.run('https://music.apple.com/us/song/x/1234', 'alac', str(out),
                              spck=SPCK, seed=SEED)
        self.assertTrue(out.exists())
        data = out.read_bytes()
        self.assertTrue(data.startswith(strip_protection(runtime.world.init)))
        self.assertTrue(data.endswith(b''.join(runtime.world.samples)))
        self.assertEqual(summary['quality'], 'alac')
        self.assertEqual(summary['source'], 'subplayback')
        self.assertIn('key_uri', summary)
        self.assertFalse(any('/webPlayback' in req[0] for req in runtime.world.requests))

    def test_run_enhanced_hls_source_preserved(self) -> None:
        runtime = self._runtime()
        out = self.state / 'out-hls.mp4'
        summary = runtime.run('https://music.apple.com/us/song/x/1234', 'alac', str(out),
                              spck=SPCK, seed=SEED, source='enhanced-hls')
        self.assertTrue(out.exists())
        self.assertEqual(summary['source'], 'enhanced-hls')
        self.assertTrue(any('/webPlayback' in req[0] for req in runtime.world.requests))
    def test_save_and_load_json(self) -> None:
        runtime = self._runtime()
        runtime.save_json('probe.json', {'value': 7})
        self.assertEqual(runtime.load_json('probe.json'), {'value': 7})

    def test_imported_device_login_uses_the_store_device_id(self) -> None:
        from tests.test_aauth_state_import import DEVICE_ID, write_state_directory

        with tempfile.TemporaryDirectory() as folder:
            device = Path(folder) / 'device'
            device.mkdir()
            write_state_directory(device)
            state = Path(folder) / 'state'
            state.mkdir()
            seen = []

            def handler(url, body, headers, method):
                seen.append((url, headers))
                return FakeResponse(200, plistlib.dumps({'Response': {}}))

            store_state = Path(folder) / 'store'
            store_state.mkdir()
            store_profile = DeviceProfile(
                android_id='', guid='ABCDEF123456', store_guid='ABCDEF123456',
                device_id='3f2504e0-4f89-11d3-9a0c-0305e82c3301',
                state=StateBody(profile=PROFILE_STORE, profile_data=bytes(60),
                                secondary=bytes(272), encrypted_seed=bytes(32),
                                extra_data=bytes(8)),
            )
            (store_state / 'device.json').write_text(json.dumps(store_profile.to_dict()), encoding='utf-8')
            runtime = Runtime.create(state, http=FakeHttp(handler),
                                     clock=lambda: 1700000000.0, user_agent='ua',
                                     store_state=store_state)
            runtime.import_device(device)
            with self.assertRaises(Exception):
                runtime.login('user@example.com', 'hunter2', use_pet=True)
            self.assertTrue(seen)
            headers = seen[0][1]
            device_id = headers['X-Mme-Device-Id']
            self.assertEqual(device_id, DEVICE_ID)
            self.assertEqual(len(device_id), 36)
            encoded = headers['X-Apple-I-MD-LU']
            self.assertEqual(base64.b64decode(encoded).decode('ascii'), DEVICE_ID)

    def test_login_writes_structured_account_session_dict(self) -> None:
        from hiro.auth.gsa import LoginResult

        runtime = self._runtime()
        session_data = {
            'DsPrsId': '42',
            'GsIdmsToken': 'tok-123',
            't': {'com.example.gs.idms.pet': {'token': 'pet-1'}},
            'nested': {'scope': 'store', 'flags': [1, True]},
            'raw': b'\x01\x02\x03',
        }
        fake_account = LoginResult(session=session_data, adsid='adsid-1', pet='pet-1')
        fake_store_session = StoreSession(
            guid='g', user_agent='ua', machine_id='mid',
            storefront='sf', cookies=CookieJar(),
            account={'dsPersonId': '42', 'passwordToken': 'pt'},
        )
        fake_store_client = mock.Mock()
        fake_store_client.login_with_pet.return_value = fake_store_session
        with mock.patch('hiro.backends.port.GrandSlamClient') as gsa_cls, \
             mock.patch.object(runtime, 'store_client', return_value=fake_store_client):
            gsa_cls.return_value.login.return_value = fake_account
            result = runtime.login('user@example.com', 'secret', use_pet=True)

        self.assertEqual(result['adsid'], 'adsid-1')
        on_disk = json.loads((self.state / 'account.json').read_text(encoding='utf-8'))
        self.assertEqual(on_disk['email'], 'user@example.com')
        self.assertEqual(on_disk['adsid'], 'adsid-1')
        self.assertIsInstance(on_disk['session'], dict)
        loaded = runtime.load_json('account.json')
        self.assertIsInstance(loaded['session'], dict)
        self.assertEqual(loaded['session'], {
            'DsPrsId': '42',
            'GsIdmsToken': 'tok-123',
            't': {'com.example.gs.idms.pet': {'token': 'pet-1'}},
            'nested': {'scope': 'store', 'flags': [1, True]},
            'raw': base64.b64encode(b'\x01\x02\x03').decode('ascii'),
        })

    def test_load_account_json_parses_legacy_plist_strings(self) -> None:
        runtime = self._runtime()
        original = {
            'GsIdmsToken': 'legacy-tok',
            'nested': {'k': 'v', 'n': 7},
            'raw': b'\xaa\xbb',
        }
        expected = {
            'GsIdmsToken': 'legacy-tok',
            'nested': {'k': 'v', 'n': 7},
            'raw': base64.b64encode(b'\xaa\xbb').decode('ascii'),
        }
        xml_b64 = base64.b64encode(plistlib.dumps(original, fmt=plistlib.FMT_XML)).decode('ascii')
        bin_b64 = base64.b64encode(plistlib.dumps(original, fmt=plistlib.FMT_BINARY)).decode('ascii')
        raw_xml = plistlib.dumps(original, fmt=plistlib.FMT_XML).decode('utf-8')

        for legacy_value in (xml_b64, bin_b64, raw_xml):
            runtime.save_json('account.json', {
                'email': 'legacy@example.com',
                'adsid': 'adsid-legacy',
                'session': legacy_value,
            })
            loaded = runtime.load_json('account.json')
            self.assertIsInstance(loaded['session'], dict)
            self.assertEqual(loaded['session'], expected)

        runtime.save_json('account.json', {
            'email': 'legacy@example.com',
            'adsid': 'adsid-legacy',
            'session': 'not-a-valid-plist',
        })
        fallback = runtime.load_json('account.json')
        self.assertEqual(fallback['session'], 'not-a-valid-plist')

    def test_login_uses_the_second_state_directory(self) -> None:
        from hiro.auth.gsa import LoginResult

        store_state = Path(self.folder.name) / 'store'
        store_state.mkdir()
        store_profile = DeviceProfile(
            android_id='', guid='ABCDEF123456', store_guid='ABCDEF123456',
            device_id='3f2504e0-4f89-11d3-9a0c-0305e82c3301',
            state=StateBody(profile=PROFILE_STORE, profile_data=bytes(60),
                            secondary=bytes(272), encrypted_seed=bytes(32),
                            extra_data=bytes(8)),
        )
        (store_state / 'device.json').write_text(json.dumps(store_profile.to_dict()),
                                                 encoding='utf-8')
        runtime = self._runtime()
        runtime.store_state_dir = store_state
        account = LoginResult(session={'DsPrsId': '12345',
                                       't': {'com.example.gs.idms.pet': {'token': 'pet-token'}}},
                                 adsid='12345', pet='pet-token')
        store_session = StoreSession(guid='ABCDEF123456', user_agent='ua', machine_id='mid',
                                     storefront='sf', cookies=CookieJar(),
                                     account={'dsPersonId': '12345', 'passwordToken': 'pt'})
        fake_client = mock.Mock()
        fake_client.login_with_pet.return_value = store_session
        with mock.patch('hiro.backends.port.GrandSlamClient') as gsa_cls, \
             mock.patch.object(runtime, 'store_client', return_value=fake_client):
            gsa_cls.return_value.login.return_value = account
            result = runtime.login('user@example.com', 'secret', use_pet=True)

        fake_client.login.assert_not_called()
        _, kwargs = fake_client.login_with_pet.call_args
        self.assertEqual(kwargs['guid'], 'ABCDEF123456')
        args = fake_client.login_with_pet.call_args.args
        self.assertEqual(args[0], 'user@example.com')
        self.assertEqual(args[1], '12345')
        self.assertEqual(args[2], 'pet-token')
        self.assertEqual(result['dsid'], '12345')
        self.assertEqual(kwargs.get('platform'), 'android')
        self.assertNotIn('extra_headers', kwargs)

        fake_client.login_with_pet.reset_mock()
        with mock.patch('hiro.backends.port.GrandSlamClient') as gsa_cls, \
             mock.patch.object(runtime, 'store_client', return_value=fake_client):
            gsa_cls.return_value.login.return_value = account
            runtime.login('user@example.com', 'secret', use_pet=True, platform='macos')
        _, mac_kwargs = fake_client.login_with_pet.call_args
        self.assertTrue(callable(mac_kwargs['extra_headers']))
        pet_headers = mac_kwargs['extra_headers']()
        self.assertIn('X-Apple-Locale', pet_headers)
        self.assertNotIn('X-Apple-I-Locale', pet_headers)
        self.assertNotIn('X-Apple-Client-App-Name', pet_headers)
        self.assertNotIn('X-Mme-Device-Id', pet_headers)

    def test_open_sap_strips_amd_and_storefront_headers(self) -> None:
        runtime = Runtime.create(self.state, http=FakeHttp(lambda *a: FakeResponse(404)), clock=lambda: 1700000010.0)
        fake_client = mock.Mock()
        fake_client.load_bag.return_value = {'sign-sap-setup-cert': 'https://a', 'sign-sap-setup': 'https://b'}
        fake_client.base_headers.return_value = {
            'User-Agent': 'ua',
            'Content-Type': 'application/x-apple-plist',
            'Accept-Language': 'en-US',
            'X-Apple-Store-Front': '143441',
            'X-Apple-AMD-M': 'mid',
            'X-Apple-AMD': 'otp',
        }
        with mock.patch('hiro.backends.port.open_sap_session', return_value=FakeSap()) as open_sap_mock:
            runtime.open_sap(fake_client)
        passed_headers = open_sap_mock.call_args.args[2]
        self.assertNotIn('X-Apple-AMD', passed_headers)
        self.assertNotIn('X-Apple-AMD-M', passed_headers)
        self.assertNotIn('X-Apple-Store-Front', passed_headers)
        self.assertEqual(passed_headers['User-Agent'], 'ua')
        self.assertEqual(open_sap_mock.call_args.kwargs.get('platform'), 'android')

    def test_open_sap_forwards_platform(self) -> None:
        runtime = Runtime.create(self.state, http=FakeHttp(lambda *a: FakeResponse(404)), clock=lambda: 1700000010.0)
        fake_client = mock.Mock()
        fake_client.load_bag.return_value = {'sign-sap-setup-cert': 'https://a', 'sign-sap-setup': 'https://b'}
        fake_client.base_headers.return_value = {'User-Agent': 'ua'}
        for platform in ('android', 'macos'):
            with self.subTest(platform=platform):
                with mock.patch('hiro.backends.port.open_sap_session', return_value=FakeSap()) as open_sap_mock:
                    runtime.open_sap(fake_client, platform=platform)
                self.assertEqual(open_sap_mock.call_args.kwargs.get('platform'), platform)

    def test_login_use_pet_false_skips_gsa_and_uses_password_path(self) -> None:
        auth_url = 'https://buy.example/WebObjects/MZFinance.woa/wa/authenticate'
        seen = []

        def handler(url, body, headers, method):
            seen.append((method, url, dict(headers), body))
            if method == 'GET' and url == STORE_BAG_URL:
                return FakeResponse(200, plistlib.dumps({
                    'authenticateAccount': auth_url,
                    'storeFrontId': '143441',
                    'storefront-header-suffix': '-1,29',
                }))
            if method == 'POST' and url == auth_url:
                return FakeResponse(
                    200,
                    plistlib.dumps({
                        'm-allowed': True,
                        'action': {'kind': 'SetUserAndReset'},
                        'dsPersonId': '99001',
                        'passwordToken': 'pwd-token-1',
                    }),
                    headers=[('x-set-apple-store-front', '143441-1,29')],
                )
            raise AssertionError(f'unexpected request to {url}')

        (self.state / 'store.json').unlink(missing_ok=True)
        runtime = TestRuntime.create(self.state, http=FakeHttp(handler),
                                     clock=lambda: 1700000000.0, user_agent='ua',
                                     store_state=self.store_state)
        with mock.patch('hiro.backends.port.login_flow.build_store_call',
                        side_effect=AssertionError('build_store_call must not be called')):
            result = runtime.login('user@example.com', 'secret', use_pet=False)

        urls = [url for _, url, _, _ in seen]
        self.assertEqual(urls, [STORE_BAG_URL, auth_url])
        for url in urls:
            lower = url.lower()
            self.assertNotIn('gsa', lower)
            self.assertNotIn('grandslam', lower)
            self.assertNotIn('idmsa', lower)
        _, _, auth_headers, auth_body = seen[1]
        payload = plistlib.loads(auth_body)
        self.assertEqual(payload['why'], 'signIn')
        self.assertEqual(payload['password'], 'secret')
        self.assertNotIn('credentialSource', payload)
        self.assertNotIn('X-DSID', auth_headers)
        self.assertFalse((self.state / 'account.json').exists())
        self.assertTrue((self.state / 'store.json').exists())
        self.assertTrue((self.state / 'session.json').exists())
        self.assertEqual(result, {'adsid': '', 'dsid': '99001', 'storefront': '143441-1,29',
                                  'session': str(self.state / 'session.json')})
        self.assertEqual(runtime.last_sap_platform, 'android')

    def test_login_use_pet_true_uses_pet_path(self) -> None:
        from hiro.auth.gsa import LoginResult

        auth_url = 'https://buy.example/WebObjects/MZFinance.woa/wa/authenticate'
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'state'
            state.mkdir()
            (state / 'device.json').write_text(
                (self.state / 'device.json').read_text(encoding='utf-8'), encoding='utf-8')
            seen = []

            def handler(url, body, headers, method):
                seen.append((method, url, dict(headers), body))
                if method == 'GET' and url == STORE_BAG_URL:
                    return FakeResponse(200, plistlib.dumps({
                        'authenticateAccount': auth_url,
                        'storeFrontId': '143462',
                        'storefront-header-suffix': '-1,31',
                    }))
                if method == 'POST' and url == auth_url:
                    return FakeResponse(
                        200,
                        plistlib.dumps({
                            'status': -128,
                            'm-allowed': True,
                            'action': {'kind': 'SetUserAndReset'},
                            'dsPersonId': '12345',
                            'passwordToken': 'pet-store-token',
                        }),
                        headers=[('x-set-apple-store-front', '143462-1,31'),
                                 ('Set-Cookie', 'amp=tok-amp; Path=/; Domain=.itunes.apple.com')],
                    )
                raise AssertionError(f'unexpected request to {url}')

            account = LoginResult(
                session={'DsPrsId': '12345',
                         't': {'com.example.gs.idms.pet': {'token': 'pet-token'}}},
                adsid='12345',
                pet='pet-token',
            )
            runtime = TestRuntime.create(state, http=FakeHttp(handler),
                                         clock=lambda: 1700000000.0, user_agent='ua',
                                         store_state=self.store_state)
            with mock.patch('hiro.backends.port.GrandSlamClient') as gsa_cls:
                gsa_cls.return_value.login.return_value = account
                result = runtime.login('user@example.com', 'secret', use_pet=True)

            gsa_cls.return_value.login.assert_called_once()
            self.assertEqual([url for _, url, _, _ in seen], [STORE_BAG_URL, auth_url])
            _, _, auth_headers, auth_body = seen[1]
            payload = plistlib.loads(auth_body)
            self.assertEqual(payload['credentialSource'], 5)
            self.assertEqual(payload['password'], 'pet-token')
            self.assertEqual(payload['why'], 'signIn')
            self.assertEqual(payload['guid'], self.identity.guid)
            self.assertEqual(auth_headers['X-DSID'], '12345')
            self.assertIn('X-Apple-Store-Front', auth_headers)
            self.assertNotIn('X-Apple-Client-Application', auth_headers)
            self.assertTrue((state / 'account.json').exists())
            self.assertTrue((state / 'store.json').exists())
            self.assertTrue((state / 'session.json').exists())
            self.assertEqual(result, {'adsid': '12345', 'dsid': '12345', 'storefront': '143462-1,31',
                                      'session': str(state / 'session.json')})
            self.assertEqual(runtime.last_sap_platform, 'android')

    def test_login_default_none_and_false_use_direct_even_with_main_device(self) -> None:
        auth_url = 'https://buy.example/auth/v1/native'
        for label, kwargs in (('default', {}), ('none', {'use_pet': None}), ('false', {'use_pet': False})):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                state = Path(tmp) / 'state'
                state.mkdir()
                # 即使主状态目录存在 device.json，默认与 --no-pet 也必须直连而非走 GSA+PET
                (state / 'device.json').write_text(
                    (self.state / 'device.json').read_text(encoding='utf-8'), encoding='utf-8')
                seen = []

                def handler(url, body, headers, method):
                    seen.append((method, url, dict(headers), body))
                    if method == 'GET' and url == STORE_BAG_URL:
                        return FakeResponse(200, plistlib.dumps({
                            'authenticateAccount': auth_url,
                            'storeFrontId': '143462',
                            'storefront-header-suffix': '-1,31',
                        }))
                    if method == 'POST' and url == auth_url:
                        return FakeResponse(
                            200,
                            plistlib.dumps({
                                'm-allowed': True,
                                'action': {'kind': 'SetUserAndReset'},
                                'dsPersonId': '99002',
                                'passwordToken': 'direct-store-token',
                            }),
                            headers=[('x-set-apple-store-front', '143462-1,31')],
                        )
                    raise AssertionError(f'unexpected request to {url}')

                runtime = TestRuntime.create(state, http=FakeHttp(handler),
                                             clock=lambda: 1700000000.0, user_agent='ua',
                                             store_state=self.store_state)
                with mock.patch('hiro.backends.port.GrandSlamClient') as gsa_cls:
                    result = runtime.login('user@example.com', 'secret', **kwargs)

                gsa_cls.assert_not_called()
                self.assertEqual([url for _, url, _, _ in seen], [STORE_BAG_URL, auth_url])
                _, _, auth_headers, auth_body = seen[1]
                payload = plistlib.loads(auth_body)
                self.assertEqual(payload['password'], 'secret')
                self.assertEqual(payload['guid'], self.identity.guid)
                self.assertNotIn('credentialSource', payload)
                self.assertNotIn('X-DSID', auth_headers)
                self.assertFalse((state / 'account.json').exists())
                self.assertEqual(result['adsid'], '')
                self.assertEqual(result['dsid'], '99002')
                self.assertEqual(runtime.last_sap_platform, 'android')

    def test_login_use_pet_true_errors_without_gsa_profile_or_credentials(self) -> None:
        from hiro.auth.gsa import LoginResult
        from hiro.errors import ConfigError

        with tempfile.TemporaryDirectory() as tmp:
            # 场景 1：缺少主设备 device.json
            missing_state = Path(tmp) / 'no_device'
            missing_state.mkdir()
            seen = []
            rt_missing = TestRuntime.create(
                missing_state, http=FakeHttp(lambda *a: seen.append(a)),
                clock=lambda: 1700000000.0, user_agent='ua', store_state=self.store_state,
            )
            with mock.patch('hiro.backends.port.GrandSlamClient') as gsa_cls:
                with self.assertRaises(ConfigError) as ctx_missing:
                    rt_missing.login('user@example.com', 'secret', use_pet=True)
            gsa_cls.assert_not_called()
            self.assertEqual(seen, [])
            self.assertIn('--use-pet', str(ctx_missing.exception))
            self.assertIn('device.json', str(ctx_missing.exception))

            # 场景 2：主设备存在但 GSA 返回无 PET 凭据，必须报错而非静默回落
            no_pet_state = Path(tmp) / 'no_pet_creds'
            no_pet_state.mkdir()
            (no_pet_state / 'device.json').write_text(
                (self.state / 'device.json').read_text(encoding='utf-8'), encoding='utf-8')
            store_seen = []
            rt_no_creds = TestRuntime.create(
                no_pet_state, http=FakeHttp(lambda *a: store_seen.append(a)),
                clock=lambda: 1700000000.0, user_agent='ua', store_state=self.store_state,
            )
            empty_account = LoginResult(session={'GsIdmsToken': 'only-gs'}, adsid='adsid-no-pet', pet='')
            with mock.patch('hiro.backends.port.GrandSlamClient') as gsa_cls:
                gsa_cls.return_value.login.return_value = empty_account
                with self.assertRaises(ConfigError) as ctx_no_creds:
                    rt_no_creds.login('user@example.com', 'secret', use_pet=True)
            self.assertEqual(store_seen, [])
            self.assertIn('--use-pet', str(ctx_no_creds.exception))
            self.assertIn('PET', str(ctx_no_creds.exception))
    def test_login_explicit_platform_macos_uses_macos_bag(self) -> None:
        from hiro.auth.gsa import LoginResult

        auth_url = 'https://buy.example/auth/v1/native/fast'
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'state'
            state.mkdir()
            (state / 'device.json').write_text(
                (self.state / 'device.json').read_text(encoding='utf-8'), encoding='utf-8')
            seen = []

            def handler(url, body, headers, method):
                seen.append((method, url, dict(headers), body))
                if method == 'GET' and url == MACOS_BAG_URL:
                    return FakeResponse(200, json.dumps({'urlBag': {
                        'authenticateAccount': auth_url,
                        'storeFrontId': '143441',
                        'storefront-header-suffix': '-1,29',
                    }}).encode('utf-8'))
                if method == 'POST' and url == auth_url:
                    return FakeResponse(
                        200,
                        plistlib.dumps({'status': 0, 'dsPersonId': '12345', 'passwordToken': 'mac-pt'}),
                        headers=[('x-set-apple-store-front', '143441-1,29')],
                    )
                raise AssertionError(f'unexpected request to {url}')

            account = LoginResult(
                session={'DsPrsId': '12345',
                         't': {'com.example.gs.idms.pet': {'token': 'pet-token'}}},
                adsid='12345',
                pet='pet-token',
            )
            runtime = TestRuntime.create(state, http=FakeHttp(handler),
                                         clock=lambda: 1700000000.0, user_agent='ua',
                                         store_state=self.store_state)
            with mock.patch('hiro.backends.port.GrandSlamClient') as gsa_cls:
                gsa_cls.return_value.login.return_value = account
                result = runtime.login('user@example.com', 'secret', use_pet=True, platform='macos')

            self.assertEqual([url for _, url, _, _ in seen], [MACOS_BAG_URL, auth_url])
            self.assertEqual(result['storefront'], '143441-1,29')
            self.assertEqual(runtime.last_sap_platform, 'macos')

    def test_login_no_pet_writes_111b_guid_into_session_json_and_handles_2fa(self) -> None:
        auth_url = 'https://buy.example/auth/v1/native'
        seen = []

        def handler(url, body, headers, method):
            seen.append((method, url, dict(headers), body))
            if method == 'GET' and url == STORE_BAG_URL:
                return FakeResponse(200, plistlib.dumps({
                    'authenticateAccount': auth_url,
                    'storeFrontId': '143441',
                    'storefront-header-suffix': ' t:amp31',
                }))
            if method == 'POST' and url == auth_url:
                payload = plistlib.loads(body)
                if payload.get('attempt') == '1':
                    return FakeResponse(200, plistlib.dumps({
                        'failureType': '-5000',
                        'errorCode': '-22947',
                        'customerMessage': 'Check the account information you entered and try again.',
                        'm-allowed': False,
                    }))
                return FakeResponse(
                    200,
                    plistlib.dumps({
                        'status': -128,
                        'm-allowed': True,
                        'action': {'kind': 'SetUserAndReset'},
                        'dsPersonId': '99001',
                        'passwordToken': 'pt-2fa-ok',
                    }),
                    headers=[('x-set-apple-store-front', '143462-1,31')],
                )
            raise AssertionError(f'unexpected request to {url}')

        (self.state / 'store.json').unlink(missing_ok=True)
        (self.state / 'session.json').unlink(missing_ok=True)
        runtime = TestRuntime.create(
            self.state, http=FakeHttp(handler), clock=lambda: 1700000000.0,
            user_agent='ua', store_state=self.store_state,
        )
        result = runtime.login('user@example.com', 'secret', two_factor=lambda: '246810', use_pet=False)
        self.assertEqual(result['dsid'], '99001')
        self.assertEqual(result['storefront'], '143462-1,31')
        p1 = plistlib.loads(seen[1][3])
        p2 = plistlib.loads(seen[2][3])
        self.assertEqual(p1['guid'], self.identity.guid)
        self.assertEqual(len(p1['guid']), 111)
        self.assertEqual(p1['attempt'], '1')
        self.assertEqual(p2['guid'], self.identity.guid)
        self.assertEqual(p2['attempt'], '2')
        self.assertEqual(p2['password'], 'secret246810')
        session_doc = json.loads((self.state / 'session.json').read_text(encoding='utf-8'))
        store_doc = json.loads((self.state / 'store.json').read_text(encoding='utf-8'))
        self.assertEqual(session_doc['guid'], self.identity.guid)
        self.assertEqual(len(session_doc['guid']), 111)
        self.assertEqual(store_doc['guid'], self.identity.guid)

    def test_login_auto_without_main_device_skips_gsa_and_uses_111b_direct(self) -> None:
        from hiro.errors import ConfigError

        auth_url = 'https://buy.example/auth/v1/native'
        seen = []

        def handler(url, body, headers, method):
            seen.append((method, url, dict(headers), body))
            if method == 'GET' and url == STORE_BAG_URL:
                return FakeResponse(200, plistlib.dumps({
                    'authenticateAccount': auth_url,
                    'storeFrontId': '143441',
                    'storefront-header-suffix': ' t:amp31',
                }))
            if method == 'POST' and url == auth_url:
                return FakeResponse(
                    200,
                    plistlib.dumps({
                        'status': -128,
                        'm-allowed': True,
                        'action': {'kind': 'SetUserAndReset'},
                        'dsPersonId': '556677',
                        'passwordToken': 'pt-auto-direct',
                    }),
                    headers=[('x-set-apple-store-front', '143462-1,31')],
                )
            raise AssertionError(f'unexpected request to {url}')

        with tempfile.TemporaryDirectory() as tmp:
            empty_state = Path(tmp) / 'empty_state'
            empty_state.mkdir()
            runtime = TestRuntime.create(
                empty_state, http=FakeHttp(handler), clock=lambda: 1700000000.0,
                user_agent='ua', store_state=self.store_state,
            )
            with mock.patch('hiro.backends.port.GrandSlamClient') as gsa_cls:
                result = runtime.login('user@example.com', 'secret')  # auto (use_pet=None)
            gsa_cls.assert_not_called()
            self.assertEqual(result['adsid'], '')
            self.assertEqual(result['dsid'], '556677')
            payload = plistlib.loads(seen[1][3])
            self.assertEqual(payload['guid'], self.identity.guid)
            session_doc = json.loads((empty_state / 'session.json').read_text(encoding='utf-8'))
            self.assertEqual(session_doc['guid'], self.identity.guid)

            # Explicit use_pet=True must NOT silently skip missing main device.json
            with self.assertRaises(ConfigError):
                runtime.login('user@example.com', 'secret', use_pet=True)

    def test_run_subplayback_dispatch_3058_and_29004_friendly_hints(self) -> None:
        from hiro.errors import PlaylistError

        for code, expected in (('3058', '槽位已满'), ('-29004', '设备状态无效')):
            with self.subTest(code=code):
                def handler(url, body, headers, method, _code=code):
                    if url.endswith('/subPlaybackDispatch'):
                        return FakeResponse(200, plistlib.dumps({'failureType': _code, 'errorCode': _code}))
                    raise AssertionError(f'unexpected request to {url}')

                runtime = TestRuntime.create(
                    self.state, http=FakeHttp(handler), clock=lambda: 1700000000.0,
                    user_agent='ua', store_state=self.store_state,
                )
                with self.assertRaises(PlaylistError) as ctx:
                    runtime.run('https://music.apple.com/jp/song/6833400794',
                                store_state=self.store_state)
                self.assertIn(code, str(ctx.exception))
                self.assertIn(expected, str(ctx.exception))

    def test_fps_cert_cache_hit_skips_network_fetch(self) -> None:
        from hiro.live import FPS_CERT_URL

        runtime = self._runtime()
        out = self.state / 'out-cache.mp4'
        summary = runtime.run(
            'https://music.apple.com/us/song/x/1234', 'alac', str(out),
            spck=SPCK, seed=SEED,
        )
        self.assertTrue(out.exists())
        self.assertEqual(summary['fps_cert'], {'source': 'cache', 'path': str(self.state / 'fps_cert.der')})
        self.assertFalse(any(req[0] == FPS_CERT_URL for req in runtime.world.requests))

    def test_fps_cert_missing_auto_fetches_and_caches_atomically(self) -> None:
        from hiro.live import FPS_CERT_URL

        cache_file = self.state / 'fps_cert.der'
        cache_file.unlink()
        self.assertFalse(cache_file.exists())

        world = FakeWorld(self.cert_der)
        cert_fetches = []

        def handler(url, body, headers, method):
            if url == FPS_CERT_URL:
                cert_fetches.append((method, url, headers))
                return FakeResponse(200, self.cert_der + self.cert_der)
            return world(url, body, headers, method)

        runtime = TestRuntime.create(
            self.state, http=FakeHttp(handler), clock=lambda: 1700000000.0,
            user_agent='ua', store_state=self.store_state,
        )
        out1 = self.state / 'out-fetch1.mp4'
        summary1 = runtime.run(
            'https://music.apple.com/us/song/x/1234', 'alac', str(out1),
            spck=SPCK, seed=SEED,
        )
        self.assertEqual(len(cert_fetches), 1)
        self.assertEqual(cert_fetches[0][0], 'GET')
        self.assertTrue(cache_file.is_file())
        self.assertEqual(cache_file.read_bytes(), self.cert_der + self.cert_der)
        self.assertEqual(list(self.state.glob('*.part')), [])
        self.assertEqual(summary1['fps_cert'], {'source': 'fetched', 'path': str(cache_file)})
        self.assertTrue(
            any(req.get('path', '').endswith('skdtool_2021_certbundle.bin') for req in summary1['control_requests'])
        )

        # Second run hits cache and makes no additional certificate request.
        out2 = self.state / 'out-fetch2.mp4'
        summary2 = runtime.run(
            'https://music.apple.com/us/song/x/1234', 'alac', str(out2),
            spck=SPCK, seed=SEED,
        )
        self.assertEqual(len(cert_fetches), 1)
        self.assertEqual(summary2['fps_cert'], {'source': 'cache', 'path': str(cache_file)})

    def test_fps_cert_auto_fetch_failures_report_manual_guidance(self) -> None:
        from hiro.errors import FpsError, NetError
        from hiro.live import FPS_CERT_URL
        from hiro.runtime import _fps_certificate

        cache_file = self.state / 'fps_cert.der'
        cases = (
            ('http-503', lambda u, b, h, m: FakeResponse(503, b'unavailable')),
            ('empty-body', lambda u, b, h, m: FakeResponse(200, b'')),
            ('non-der-html', lambda u, b, h, m: FakeResponse(200, b'<html>not a cert</html>')),
            ('truncated-der', lambda u, b, h, m: FakeResponse(200, b'\x30\x82\x05\x50abc')),
            ('network-error', lambda u, b, h, m: (_ for _ in ()).throw(NetError('transport failure', url=u))),
        )
        for label, handler in cases:
            with self.subTest(case=label):
                if cache_file.exists():
                    cache_file.unlink()
                runtime = TestRuntime.create(
                    self.state, http=FakeHttp(handler), clock=lambda: 1700000000.0,
                    user_agent='ua', store_state=self.store_state,
                )
                with self.assertRaises(FpsError) as ctx:
                    _fps_certificate(runtime)
                msg = str(ctx.exception)
                self.assertIn('--cert', msg)
                self.assertIn(str(cache_file), msg)
                self.assertIn(FPS_CERT_URL, msg)
                self.assertFalse(cache_file.exists())
                self.assertEqual(list(self.state.glob('*.part')), [])

    def test_fps_cert_explicit_path_takes_priority_and_missing_explicit_errors(self) -> None:
        from hiro.errors import ConfigError
        from hiro.live import FPS_CERT_URL

        cache_file = self.state / 'fps_cert.der'
        # Even if cache holds invalid/different bytes, explicit --cert must win.
        cache_file.write_bytes(b'stale-cache-not-used')
        explicit = Path(self.folder.name) / 'custom_fps.der'
        explicit.write_bytes(self.cert_der)

        world = FakeWorld(self.cert_der)

        def handler(url, body, headers, method):
            if url == FPS_CERT_URL:
                raise AssertionError('explicit --cert must not trigger network fetch')
            return world(url, body, headers, method)

        runtime = TestRuntime.create(
            self.state, http=FakeHttp(handler), clock=lambda: 1700000000.0,
            user_agent='ua', store_state=self.store_state,
        )
        out = self.state / 'out-explicit.mp4'
        summary = runtime.run(
            'https://music.apple.com/us/song/x/1234', 'alac', str(out),
            spck=SPCK, seed=SEED, cert_path=explicit,
        )
        self.assertEqual(summary['fps_cert'], {'source': 'explicit', 'path': str(explicit)})
        self.assertEqual(cache_file.read_bytes(), b'stale-cache-not-used')

        missing_explicit = Path(self.folder.name) / 'does_not_exist.der'
        with self.assertRaises(ConfigError) as ctx:
            runtime.run(
                'https://music.apple.com/us/song/x/1234', 'alac', str(out),
                spck=SPCK, seed=SEED, cert_path=missing_explicit,
            )
        self.assertIn('--cert', str(ctx.exception))
        self.assertEqual(cache_file.read_bytes(), b'stale-cache-not-used')

    def test_fps_cert_auto_fetch_preserves_clock_offset_against_stale_cdn_date(self) -> None:
        from hiro.live import FPS_CERT_URL
        from hiro.net import Clock
        from hiro.runtime import _fps_certificate

        cache_file = self.state / 'fps_cert.der'
        cache_file.unlink()
        clock = Clock(offset=0.0)

        def handler(url, body, headers, method):
            if url == FPS_CERT_URL:
                # Simulate HttpClient.request updating clock from a stale cached CDN Date header.
                clock.update_from_headers({'Date': 'Thu, 01 Jan 2026 00:00:00 GMT'})
                return FakeResponse(200, self.cert_der)
            raise AssertionError(f'unexpected request to {url}')

        runtime = TestRuntime.create(
            self.state, http=FakeHttp(handler), clock=clock,
            user_agent='ua', store_state=self.store_state,
        )
        got = _fps_certificate(runtime)
        self.assertEqual(got, self.cert_der)
        self.assertEqual(clock.offset, 0.0)