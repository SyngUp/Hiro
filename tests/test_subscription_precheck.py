from __future__ import annotations

from tests._fixtures_ckc import with_fixed_spc

import contextlib
import hashlib
import io
import json
import plistlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hiro import cli
from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile
from hiro.auth.store import CookieJar, StoreSession
from hiro.backends.port import load_store_session
from hiro.errors import ConfigError
from hiro.identity import build_identity
from hiro.live import (
    extract_dispatch_metadata,
    extract_dispatch_verification_meta,
    fetch_media_playlist_with_info,
    inspect_mp4_artifact,
    parse_media_playlist_duration_ms,
    verify_chunk_hashes,
    verify_downloaded_artifact,
)
from tests._fixtures_mp4 import build_box
from hiro.net import Response
from hiro.runtime import Runtime
from hiro.session import (
    ACCOUNT_FLAGS_ENDPOINT,
    SUBSCRIPTION_STATUS_ENDPOINT,
    build_run_session,
    evaluate_subscription_status,
    format_subscription_error,
    precheck_subscription,
    summarize_session_file,
    write_run_session,
)
from tests.test_runtime import CONTENT_KEY, FakeHttp, FakeResponse, FakeSap, FakeWorld, SEED, SPCK


def _make_cert_der() -> bytes:
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fps")])
    now = datetime.datetime(2024, 1, 1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def _build_fmp4_sample(
    *,
    timescale: int = 44100,
    sample_rate_16: int = 44100,
    alac_sample_rate: int | None = None,
    sample_durations: tuple[int, ...] = (44100, 44100, 44100),
    mvhd_duration: int = 0,
    codec: str = "alac",
) -> bytes:
    """Construct a minimal valid fMP4 with moov/mvhd/trak/mdhd/stsd + moof/traf/tfhd/trun + mdat."""
    ftyp = build_box("ftyp", b"iso6" + (0).to_bytes(4, "big") + b"iso6mp41")
    # mvhd version 0: 4B ver/flags + 4B create + 4B mod + 4B timescale + 4B duration + 88B rest
    mvhd_payload = struct.pack(">IIIII", 0, 0, 0, timescale, mvhd_duration) + bytes(88)
    mvhd = build_box("mvhd", mvhd_payload)
    # tkhd version 0: 4B ver/flags + 8B times + 4B track_id + 76B rest
    tkhd_payload = struct.pack(">IIII", 0, 0, 0, 1) + bytes(76)
    tkhd = build_box("tkhd", tkhd_payload)
    # mdhd version 0
    mdhd_payload = struct.pack(">IIIII", 0, 0, 0, timescale, 0) + bytes(4)
    mdhd = build_box("mdhd", mdhd_payload)
    hdlr = build_box("hdlr", bytes(8) + b"soun" + bytes(12) + b"Sound\x00")
    # AudioSampleEntry (28 bytes) + optional nested alac box
    ase_prefix = bytes(24) + struct.pack(">I", (sample_rate_16 & 0xFFFF) << 16)
    nested = b""
    if alac_sample_rate is not None:
        alac_cfg = bytes(24) + struct.pack(">I", alac_sample_rate)
        nested = build_box("alac", alac_cfg)
    sample_entry = build_box(codec, ase_prefix + nested)
    stsd = build_box("stsd", struct.pack(">II", 0, 1) + sample_entry)
    stbl = build_box("stbl", stsd)
    minf = build_box("minf", stbl)
    mdia = build_box("mdia", mdhd + hdlr + minf)
    trak = build_box("trak", tkhd + mdia)
    moov = build_box("moov", mvhd + trak)

    tfhd = build_box("tfhd", struct.pack(">II", 0, 1))
    # trun with sample_duration_present (0x100) + sample_size_present (0x200)
    trun_body = bytearray(struct.pack(">II", 0x00000300, len(sample_durations)))
    for dur in sample_durations:
        trun_body += struct.pack(">II", dur, 16)
    trun = build_box("trun", bytes(trun_body))
    traf = build_box("traf", tfhd + trun)
    moof = build_box("moof", traf)
    mdat = build_box("mdat", bytes(16 * len(sample_durations)))
    return ftyp + moov + moof + mdat


class SubscriptionSessionRetentionTests(unittest.TestCase):
    def test_build_and_load_run_session_retains_sanitized_subscription_status(self) -> None:
        session = StoreSession(
            guid="AABBCCDDEEFF",
            user_agent="TestAgent/1.0",
            machine_id="MID-1",
            storefront="143462-1,31",
            cookies=CookieJar(),
            account={
                "dsPersonId": "111222333",
                "passwordToken": "SECRET-PT",
                "subscriptionStatus": {
                    "status": 0,
                    "music": {
                        "status": "Enabled",
                        "expirationDate": "1893456000000",
                        "isAutoRenewEnabled": True,
                        "reason": "Subscribed",
                    },
                    "account": {"studentId": "PRIVATE-STUDENT-ID", "email": "user@example.com"},
                    "family": {"hasFamily": False},
                },
                "accountFlags": {
                    "isDisabledAccount": False,
                    "isRestrictedAccount": False,
                    "identityLastVerified": 1700000000,
                },
            },
        )
        payload = build_run_session(session)
        self.assertIn("subscriptionStatus", payload)
        self.assertEqual(payload["subscriptionStatus"]["music"]["status"], "Enabled")
        # Sensitive sub-fields must be stripped
        dumped = json.dumps(payload)
        self.assertNotIn("PRIVATE-STUDENT-ID", dumped)
        self.assertNotIn("user@example.com", dumped)
        self.assertNotIn("identityLastVerified", dumped)

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "session.json"
            write_run_session(target, session)
            loaded = load_store_session(target)
            self.assertIn("subscriptionStatus", loaded.account)
            self.assertEqual(loaded.account["subscriptionStatus"]["music"]["status"], "Enabled")
            summary = summarize_session_file(target, now=1700000000.0)
            self.assertEqual(summary["subscription"]["state"], "active")
            self.assertTrue(summary["subscription"]["active"])

    def test_evaluate_subscription_status_variants(self) -> None:
        now = 1750000000.0
        active = evaluate_subscription_status(
            {"music": {"status": "Enabled", "expirationDate": str(int((now + 3600) * 1000))}},
            now=now,
            source="getSubscriptionStatusSrv",
        )
        self.assertEqual(active["state"], "active")
        self.assertTrue(active["active"])

        expired = evaluate_subscription_status(
            {"music": {"status": "Enabled", "expirationDate": str(int((now - 60) * 1000))}},
            now=now,
            source="session",
        )
        self.assertEqual(expired["state"], "expired")
        self.assertFalse(expired["active"])
        msg_exp = format_subscription_error(expired)
        self.assertIn("expired", msg_exp)
        self.assertIn("3058", msg_exp)
        self.assertIn("5113", msg_exp)
        self.assertIn("--skip-precheck", msg_exp)

        inactive = evaluate_subscription_status(
            {"music": {"status": "Disabled"}},
            now=now,
            source="getSubscriptionStatusSrv",
        )
        self.assertEqual(inactive["state"], "inactive")
        self.assertFalse(inactive["active"])
        self.assertIn("no active subscription", format_subscription_error(inactive))

        restricted = evaluate_subscription_status(
            {"accountFlags": {"isDisabledAccount": True, "isInBadCredit": False}},
            now=now,
            source="account-flags",
        )
        self.assertEqual(restricted["state"], "restricted")
        self.assertFalse(restricted["active"])
        self.assertIn("restricted", format_subscription_error(restricted))

        unknown = evaluate_subscription_status({"account": {"isMinor": False}, "family": {"hasFamily": False}}, now=now)
        self.assertEqual(unknown["state"], "unknown")
        self.assertIsNone(unknown["active"])


class SubscriptionPrecheckTests(unittest.TestCase):
    def _session(self, account: dict) -> StoreSession:
        return StoreSession(
            guid="g",
            user_agent="ua",
            machine_id="mid",
            storefront="143462-1,31",
            cookies=CookieJar(),
            account={"dsPersonId": "1", "passwordToken": "pt", **account},
        )

    def test_precheck_uses_cached_session_without_network(self) -> None:
        called = []

        class _FailClient:
            def request(self, *args, **kwargs):
                called.append(args)
                raise AssertionError("should not hit network when cached status is active")

        sess = self._session({
            "subscriptionStatus": {"music": {"status": "Enabled", "expirationDate": "1900000000000"}}
        })
        res = precheck_subscription(_FailClient(), sess, now=1700000000.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["state"], "active")
        self.assertEqual(res["requests"], 0)
        self.assertEqual(called, [])

    def test_precheck_online_probes_only_account_flags(self) -> None:
        seen = []

        class _Client:
            def __init__(self, responses):
                self.responses = responses

            def request(self, session, endpoint, body=b"", method="GET", headers=None):
                seen.append(endpoint)
                if endpoint not in self.responses:
                    raise AssertionError("unexpected endpoint " + endpoint)
                return self.responses[endpoint]

        # Active subscription resolved through the real account-flags bag endpoint.
        sess = self._session({})
        client_ok = _Client({
            ACCOUNT_FLAGS_ENDPOINT: FakeResponse(
                200,
                json.dumps({"status": 0, "subscriptionStatus": {"status": "Enabled", "expirationDate": "1900000000000"}}).encode(),
            )
        })
        res = precheck_subscription(client_ok, sess, now=1700000000.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["source"], ACCOUNT_FLAGS_ENDPOINT)
        self.assertEqual(res["requests"], 1)
        # The invalid getSubscriptionStatusSrv endpoint must never be probed.
        self.assertEqual(seen, [ACCOUNT_FLAGS_ENDPOINT])
        self.assertNotIn(SUBSCRIPTION_STATUS_ENDPOINT, seen)

        # Account flags restricted -> clear restricted error from account-flags.
        seen.clear()
        sess2 = self._session({})
        client_restricted = _Client({
            ACCOUNT_FLAGS_ENDPOINT: FakeResponse(
                200,
                json.dumps({"accountFlags": {"isInBadCredit": True}}).encode(),
            ),
        })
        res2 = precheck_subscription(client_restricted, sess2, now=1700000000.0)
        self.assertFalse(res2["ok"])
        self.assertEqual(res2["state"], "restricted")
        self.assertEqual(res2["source"], ACCOUNT_FLAGS_ENDPOINT)
        self.assertEqual(seen, [ACCOUNT_FLAGS_ENDPOINT])

        # HTTP 401 still signals session_expired rather than subscription_inactive.
        seen.clear()
        sess3 = self._session({})
        client_401 = _Client({ACCOUNT_FLAGS_ENDPOINT: FakeResponse(401, b"")})
        res3 = precheck_subscription(client_401, sess3, now=1700000000.0)
        self.assertFalse(res3["ok"])
        self.assertTrue(res3.get("session_expired"))
        self.assertEqual(res3["state"], "session_expired")

        # A 5113 playback refusal is a clear authorization error, never session expiry.
        seen.clear()
        sess4 = self._session({})
        client_5113 = _Client({
            ACCOUNT_FLAGS_ENDPOINT: FakeResponse(
                200,
                json.dumps({"failureType": "5113"}).encode(),
            ),
        })
        res4 = precheck_subscription(client_5113, sess4, now=1700000000.0)
        self.assertFalse(res4["ok"])
        self.assertEqual(res4["state"], "authorization_refused")
        self.assertFalse(res4.get("session_expired"))
        self.assertEqual(res4["source"], ACCOUNT_FLAGS_ENDPOINT)

    def test_precheck_family_member_with_past_expiry_and_cached_recheck(self) -> None:
        now, past = 1796900000.0, str(int((1796900000.0 - 86400) * 1000))

        class _Client:
            def __init__(self, responses):
                self.responses = responses

            def request(self, session, endpoint, body=b"", method="GET", headers=None):
                return self.responses[endpoint]

        def _json_resp(payload: dict) -> FakeResponse:
            return FakeResponse(200, json.dumps(payload).encode())

        # Live Family Sharing member succeeds and caches family flags for 0-request reuse.
        sess = self._session({})
        client = _Client({ACCOUNT_FLAGS_ENDPOINT: _json_resp({
            "music": {"status": "Enabled", "reason": "Member", "isFamilySubscription": True, "isPurchaser": False, "expirationDate": past},
        })})
        first = precheck_subscription(client, sess, now=now)
        second = precheck_subscription(client, sess, now=now)
        self.assertEqual((first["ok"], first["is_family"], second["ok"], second["requests"]), (True, True, True, 0))

        # Stale cached expiry re-verifies online; falls back to expired offline or when account-flags carries no subscription block.
        stale = {"subscriptionStatus": {"music": {"status": "Enabled", "expirationDate": past}}}
        renewed = _Client({ACCOUNT_FLAGS_ENDPOINT: _json_resp({"music": {"status": "Enabled", "expirationDate": past}})})
        self.assertTrue(precheck_subscription(renewed, self._session(stale), now=now)["ok"])

        fallback = _Client({
            ACCOUNT_FLAGS_ENDPOINT: _json_resp({"accountFlags": {"isDisabledAccount": False}}),
        })
        res_fb = precheck_subscription(fallback, self._session(stale), now=now)
        self.assertEqual((res_fb["ok"], res_fb["state"], res_fb["requests"]), (False, "expired", 1))
        res_off = precheck_subscription(fallback, self._session(stale), now=now, allow_online=False)
        self.assertEqual((res_off["ok"], res_off["state"], res_off["requests"]), (False, "expired", 0))

    @with_fixed_spc(SPCK, SEED)
    def test_runtime_run_blocks_inactive_subscription_before_dispatch_and_allows_skip_precheck(self) -> None:
        cert_der = _make_cert_der()
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            (state / "fps_cert.der").write_bytes(cert_der)
            ident = build_identity("4b83c5e60a33f2d6")
            profile = DeviceProfile(
                android_id=ident.android_id,
                guid=ident.guid,
                state=StateBody(
                    profile=PROFILE_STORE,
                    profile_data=bytes(60),
                    secondary=bytes(272),
                    encrypted_seed=bytes(32),
                    extra_data=bytes(8),
                ),
            )
            (state / "device.json").write_text(json.dumps(profile.to_dict()), encoding="utf-8")
            sess_path = state / "session.json"
            sess_path.write_text(
                json.dumps({
                    "dsid": "12345",
                    "passwordToken": "tok",
                    "storefront": "143462-1,31",
                    "userAgent": "ua",
                    "guid": ident.guid,
                    "cookies": [],
                    "subscriptionStatus": {"music": {"status": "Disabled"}},
                }),
                encoding="utf-8",
            )

            world = FakeWorld(cert_der)
            runtime = Runtime.create(state, http=FakeHttp(world), clock=lambda: 1700000000.0, store_state=state)
            out = state / "out.m4a"
            with self.assertRaises(ConfigError) as ctx_err:
                runtime.run(
                    "https://music.apple.com/us/song/x/1234",
                    "alac",
                    str(out),
                    session_path=sess_path,
                )
            self.assertIn("no active subscription", str(ctx_err.exception))
            self.assertIn("3058", str(ctx_err.exception))
            self.assertEqual(ctx_err.exception.detail.get("code"), "subscription_inactive")
            # Must NOT have sent subPlaybackDispatch
            self.assertFalse(any("/subPlaybackDispatch" in r[0] for r in world.requests))

            # With skip_precheck=True, dispatch proceeds normally
            summary = runtime.run(
                "https://music.apple.com/us/song/x/1234",
                "alac",
                str(out),
                session_path=sess_path,
                skip_precheck=True,
            )
            self.assertTrue(out.exists())
            self.assertTrue(summary["precheck"]["skipped"])
            self.assertTrue(any("/subPlaybackDispatch" in r[0] for r in world.requests))

    def test_cli_skip_precheck_flag_forwarded(self) -> None:
        captured = {}

        class _FakeRuntime:
            def run(self, url, quality, out, **kwargs):
                captured.update(kwargs)
                return {"output": "out.m4a", "bytes": 100}

        with patch("hiro.cli.Runtime.create", return_value=_FakeRuntime()):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["run", "https://music.apple.com/us/song/x/1234", "--skip-precheck"])
        self.assertEqual(rc, 0)
        self.assertTrue(captured.get("skip_precheck"))


class ArtifactMetadataAndVerificationTests(unittest.TestCase):
    def test_extract_dispatch_metadata_and_verification_meta_from_assets(self) -> None:
        doc = {
            "status": 0,
            "songList": [{
                "songId": 123456,
                "audioTraits": ["lossy-stereo", "lossless"],
                "assets": [{
                    "flavor": "HQ",
                    "file-size": 6789190,
                    "md5": "0123456789abcdef0123456789abcdef",
                    "chunks": {"chunkSize": 1048576, "hashes": ["0123456789abcdef0123456789abcdef"]},
                    "metadata": {
                        "itemName": "Demo Song",
                        "artistName": "Demo Artist",
                        "duration": 189000,
                        "sampleRate": 44100,
                        "bitRate": 256,
                    },
                }],
            }],
        }
        track = extract_dispatch_metadata(doc, "123456")
        self.assertIsNotNone(track)
        self.assertEqual(track.title, "Demo Song")
        self.assertEqual(track.duration_ms, 189000)
        self.assertEqual(track.sample_rate, 44100)
        self.assertEqual(track.bit_rate, 256)

        vmeta = extract_dispatch_verification_meta(doc)
        self.assertEqual(vmeta["duration_ms"], 189000)
        self.assertEqual(vmeta["sample_rate"], 44100)
        self.assertEqual(vmeta["asset_file_size"], 6789190)
        self.assertEqual(vmeta["chunks"]["chunk_size"], 1048576)
        self.assertEqual(vmeta["chunks"]["hash_count"], 1)
        self.assertEqual(vmeta["chunks"]["source"], "asset")

    def test_parse_media_playlist_duration_and_ranged_bytes(self) -> None:
        text = "\n".join([
            "#EXTM3U",
            "#EXT-X-MAP:URI=\"track.mp4\",BYTERANGE=\"100@0\"",
            "#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://k1\"",
            "#EXTINF:6.000,",
            "#EXT-X-BYTERANGE:500@100",
            "track.mp4",
            "#EXTINF:4.500,",
            "#EXT-X-BYTERANGE:400@600",
            "track.mp4",
        ])
        self.assertEqual(parse_media_playlist_duration_ms(text), 10500)
        media, info = fetch_media_playlist_with_info(
            lambda url, body, hdrs, method: FakeResponse(200, text.encode()),
            "https://cdn.example/v.m3u8",
        )
        self.assertEqual(len(media.parts), 2)
        self.assertEqual(info["playlist_duration_ms"], 10500)
        self.assertEqual(info["expected_ranged_bytes"], 1000)

    def test_inspect_mp4_artifact_standard_and_hires_alac_and_verify_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1) Standard 44.1 kHz, 3.0s
            f1 = Path(tmp) / "ok.m4a"
            f1.write_bytes(_build_fmp4_sample(timescale=44100, sample_rate_16=44100, sample_durations=(44100, 44100, 44100)))
            info1 = inspect_mp4_artifact(f1)
            self.assertEqual(info1["duration_ms"], 3000)
            self.assertEqual(info1["sample_rate"], 44100)
            self.assertEqual(info1["codec"], "alac")

            ver_ok = verify_downloaded_artifact(
                f1,
                declared_duration_ms=3200,
                variant_sample_rate=44100,
                expected_stream_bytes=f1.stat().st_size,
            )
            self.assertTrue(ver_ok["ok"])
            self.assertEqual(ver_ok["warnings"], [])

            # Duration mismatch + sample rate mismatch + truncated size -> warnings emitted, file untouched
            ver_warn = verify_downloaded_artifact(
                f1,
                declared_duration_ms=180000,
                variant_sample_rate=48000,
                expected_stream_bytes=f1.stat().st_size * 10,
            )
            self.assertFalse(ver_warn["ok"])
            self.assertEqual(len(ver_warn["warnings"]), 3)
            self.assertTrue(f1.exists())

            # 2) Hi-Res 96 kHz ALAC (>65535 Hz 16-bit AudioSampleEntry overflow)
            f2 = Path(tmp) / "hires.m4a"
            f2.write_bytes(_build_fmp4_sample(timescale=96000, sample_rate_16=0, alac_sample_rate=96000, sample_durations=(96000, 96000)))
            info2 = inspect_mp4_artifact(f2)
            self.assertEqual(info2["duration_ms"], 2000)
            self.assertEqual(info2["sample_rate"], 96000)

            # 3) 48 kHz HLS AAC/Atmos without variant_sample_rate ignores legacy 44.1 kHz dispatch asset sampleRate;
            #    non-HLS direct downloads still check declared_sample_rate.
            f3 = Path(tmp) / "aac48.m4a"
            f3.write_bytes(_build_fmp4_sample(timescale=48000, sample_rate_16=48000, sample_durations=(48000, 48000)))
            ver_hls_aac = verify_downloaded_artifact(
                f3,
                declared_duration_ms=2000,
                declared_sample_rate=44100,
                variant_sample_rate=None,
                is_hls_stream=True,
            )
            self.assertTrue(ver_hls_aac["ok"])
            self.assertEqual(ver_hls_aac["warnings"], [])
            ver_direct = verify_downloaded_artifact(
                f3,
                declared_duration_ms=2000,
                declared_sample_rate=44100,
                variant_sample_rate=None,
                is_hls_stream=False,
            )
            self.assertFalse(ver_direct["ok"])
            self.assertTrue(any("sample rate" in w.lower() for w in ver_direct["warnings"]))

    def test_verify_chunk_hashes_md5_and_unsupported_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "asset.bin"
            c1 = b"A" * 64
            c2 = b"B" * 32
            p.write_bytes(c1 + c2)
            h1 = hashlib.md5(c1).hexdigest()
            h2 = hashlib.md5(c2).hexdigest()

            ok = verify_chunk_hashes(p, 64, [h1, h2])
            self.assertTrue(ok["applicable"])
            self.assertTrue(ok["ok"])
            self.assertEqual(ok["checked_chunks"], 2)

            bad = verify_chunk_hashes(p, 64, [h1, "0" * 32])
            self.assertTrue(bad["applicable"])
            self.assertFalse(bad["ok"])
            self.assertEqual(len(bad["mismatches"]), 1)

            unsupported = verify_chunk_hashes(p, 64, ["not-an-md5"])
            self.assertFalse(unsupported["applicable"])
            self.assertTrue(unsupported["ok"])


    @with_fixed_spc(SPCK, SEED)
    def test_runtime_run_emits_verification_warning_without_deleting_output(self) -> None:
        cert_der = _make_cert_der()
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            (state / "fps_cert.der").write_bytes(cert_der)
            ident = build_identity("4b83c5e60a33f2d6")
            profile = DeviceProfile(
                android_id=ident.android_id,
                guid=ident.guid,
                state=StateBody(
                    profile=PROFILE_STORE,
                    profile_data=bytes(60),
                    secondary=bytes(272),
                    encrypted_seed=bytes(32),
                    extra_data=bytes(8),
                ),
            )
            (state / "device.json").write_text(json.dumps(profile.to_dict()), encoding="utf-8")
            sess_path = state / "session.json"
            sess_path.write_text(
                json.dumps({
                    "dsid": "12345",
                    "passwordToken": "tok",
                    "storefront": "143462-1,31",
                    "userAgent": "ua",
                    "guid": ident.guid,
                    "cookies": [],
                    "subscriptionStatus": {"music": {"status": "Enabled", "expirationDate": "1900000000000"}},
                }),
                encoding="utf-8",
            )
            world = FakeWorld(cert_der)
            # Keep this warning fixture intentionally different from the 44100 Hz artifact.
            world.master = world.master.replace("audio-alac-stereo-44100-24", "audio-alac-stereo-48000-24")
            # Override dispatch to include declared duration=180000ms & sampleRate=48000
            orig_call = world.__call__
            def custom_world(url, body, headers, method):
                if url.endswith("/subPlaybackDispatch"):
                    doc = {
                        "status": 0,
                        "songList": [{
                            "songId": 1234,
                            "mp-hls-playlist-url": "https://cdn.example/master.m3u8",
                            "assets": [{
                                "flavor": "HQ",
                                "file-size": 5000000,
                                "chunks": {"chunkSize": 0, "hashes": []},
                                "metadata": {"itemName": "Demo", "duration": 180000, "sampleRate": 48000},
                            }],
                        }],
                    }
                    return FakeResponse(200, plistlib.dumps(doc))
                return orig_call(url, body, headers, method)
            runtime = Runtime.create(state, http=FakeHttp(custom_world), clock=lambda: 1700000000.0, store_state=state)
            out = state / "warn.m4a"
            with patch("hiro.live.inspect_mp4_artifact", return_value={"bytes": 272, "duration_ms": 5000, "sample_rate": 44100, "codec": "alac", "moof_count": 1, "boxes": ["ftyp", "moov", "moof", "mdat"]}):
                summary = runtime.run(
                    "https://music.apple.com/us/song/x/1234",
                    "alac",
                    str(out),
                    session_path=sess_path,
                )
            self.assertTrue(out.exists())
            self.assertEqual(summary["precheck"]["state"], "active")
            self.assertEqual(summary["precheck"]["requests"], 0)
            self.assertFalse(summary["verification"]["ok"])
            self.assertTrue(any("duration" in w.lower() for w in summary["verification"]["warnings"]))
            self.assertTrue(any("sample rate" in w.lower() for w in summary["verification"]["warnings"]))


if __name__ == "__main__":
    unittest.main()