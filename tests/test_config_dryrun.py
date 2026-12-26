from __future__ import annotations

import contextlib
import io
import json
import os
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dataclasses import replace

from hiro import cli
from hiro.auth.adi_state import PROFILE_STORE
from hiro.auth.profile import DeviceProfile
from hiro.auth.store import CookieJar, StoreSession
from hiro.config import HiroConfig, extract_config_flag, load_config
from hiro.errors import ConfigError
from hiro.identity import build_identity
from hiro.net import Clock
from hiro.runtime import Runtime
from tests.test_device_admin import _make_state_body


MULTI_VARIANT_MASTER = "\n".join([
    "#EXTM3U",
    '#EXT-X-STREAM-INF:BANDWIDTH=3200000,CODECS="alac",AUDIO="audio-alac-stereo-96000-24"',
    "hires.m3u8",
    '#EXT-X-STREAM-INF:BANDWIDTH=950000,CODECS="alac",AUDIO="audio-alac-stereo-44100-16"',
    "alac.m3u8",
    '#EXT-X-STREAM-INF:BANDWIDTH=768000,CODECS="ec-3",AUDIO="audio-atmos-2768"',
    "atmos.m3u8",
    '#EXT-X-STREAM-INF:BANDWIDTH=384000,CODECS="ac-3",AUDIO="audio-ac3-384"',
    "ac3.m3u8",
    '#EXT-X-STREAM-INF:BANDWIDTH=256000,CODECS="mp4a.40.2",AUDIO="audio-stereo-256"',
    "aac.m3u8",
])


class _FakeResp:
    def __init__(self, status: int, body: bytes = b"", headers=None):
        self.status = status
        self.body = body
        self.headers = headers or []

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


class _FakeHttp:
    def __init__(self, handler):
        self.handler = handler

    def request(self, method, url, headers=None, body=None):
        return self.handler(url, body or b"", headers or {}, method)

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)


class _FakeSap:
    def sign(self, body: bytes) -> bytes:
        return b"SIG"


class _InspectWorld:
    def __init__(self, master_text: str = MULTI_VARIANT_MASTER):
        self.master_text = master_text
        self.requests: list[tuple[str, str]] = []

    def __call__(self, url: str, body: bytes, headers: dict, method: str):
        self.requests.append((str(method).upper(), str(url)))
        if "/v1/catalog/" in url and "/albums/999" in url:
            doc = {
                "data": [{
                    "id": "999",
                    "type": "albums",
                    "attributes": {
                        "name": "Demo Album",
                        "artistName": "Demo Artist",
                        "trackCount": 3,
                    },
                    "relationships": {
                        "tracks": {
                            "data": [
                                {
                                    "id": "101",
                                    "type": "songs",
                                    "attributes": {
                                        "name": "First Song",
                                        "artistName": "Demo Artist",
                                        "albumName": "Demo Album",
                                        "trackNumber": 1,
                                        "discNumber": 1,
                                        "durationInMillis": 180000,
                                    },
                                },
                                {
                                    "id": "102",
                                    "type": "songs",
                                    "attributes": {
                                        "name": "Second Song",
                                        "artistName": "Demo Artist",
                                        "albumName": "Demo Album",
                                        "trackNumber": 2,
                                        "discNumber": 1,
                                        "durationInMillis": 190000,
                                    },
                                },
                                {
                                    "id": "103",
                                    "type": "songs",
                                    "attributes": {
                                        "name": "Third Song",
                                        "artistName": "Demo Artist",
                                        "albumName": "Demo Album",
                                        "trackNumber": 3,
                                        "discNumber": 1,
                                        "durationInMillis": 200000,
                                    },
                                },
                            ]
                        }
                    },
                }]
            }
            return _FakeResp(200, json.dumps(doc).encode("utf-8"))
        if "/v1/catalog/" in url and "/songs/" in url:
            adam_id = url.rstrip("/").split("/")[-1].split("?")[0]
            doc = {
                "data": [{
                    "id": adam_id,
                    "type": "songs",
                    "attributes": {
                        "name": f"Track {adam_id}",
                        "artistName": "Demo Artist",
                        "albumName": "Demo Album",
                        "trackNumber": 1,
                        "discNumber": 1,
                        "durationInMillis": 185000,
                    },
                }]
            }
            return _FakeResp(200, json.dumps(doc).encode("utf-8"))
        if url.rstrip("/").endswith(".com"):
            return _FakeResp(200, b'<html><script src="/assets/index~a.js"></script></html>')
        if "index~a.js" in url:
            return _FakeResp(200, b'var t="eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJhbXAifQ.c2ln";')
        if url.endswith("/subPlaybackDispatch"):
            doc = {
                "status": 0,
                "songList": [{
                    "songId": 1234,
                    "mp-hls-playlist-url": "https://cdn.example/master.m3u8",
                    "metadata": {"itemName": "Dispatch Title", "artistName": "Dispatch Artist"},
                }],
            }
            return _FakeResp(200, plistlib.dumps(doc))
        if url.endswith("/webPlayback"):
            return _FakeResp(200, json.dumps({"data": [{"attributes": {"hls": "https://cdn.example/master.m3u8"}}]}).encode("utf-8"))
        if "create" in url and "Token" in url:
            return _FakeResp(200, json.dumps({"token": "media-token"}).encode("utf-8"))
        if url.endswith("master.m3u8"):
            return _FakeResp(200, self.master_text.encode("utf-8"))
        if any(x in url for x in ("hires.m3u8", "alac.m3u8", "atmos.m3u8", "ac3.m3u8", "aac.m3u8", ".m4s", ".mp4", ".m4a", "/fps", "fps_cert")):
            raise AssertionError(f"forbidden download/key request during inspect: {method} {url}")
        return _FakeResp(404)


def _make_fake_runtime(state_dir: Path, world: _InspectWorld, *, subscription_active: bool = True) -> Runtime:
    ident = build_identity("0123456789abcdef")
    profile = DeviceProfile(
        android_id=ident.android_id,
        guid=ident.guid,
        state=replace(_make_state_body(), profile=PROFILE_STORE),
        storefront="143441-1,29",
    )
    session = StoreSession(
        guid=ident.guid,
        user_agent="HiroTest/1.0",
        machine_id="mid",
        storefront="143441-1,29",
        cookies=CookieJar(),
        account={"dsPersonId": "1", "passwordToken": "pt"},
    )
    session_path = state_dir / "session.json"
    session_path.write_text(json.dumps({
        "guid": ident.guid,
        "user_agent": "HiroTest/1.0",
        "machine_id": "mid",
        "storefront": "143441-1,29",
        "cookies": [],
        "account": {"dsPersonId": "1"},
        "subscriptionStatus": {"active": subscription_active, "status": "Active" if subscription_active else "Disabled"},
        "ampTokens": {"apiToken": "eyJhbGciOiJFUzI1NiJ9.eyJleHAiOjk5OTk5OTk5OTl9.sig", "apiTokenExpiresAt": 9999999999, "mediaUserToken": "mut"},
    }), encoding="utf-8")

    class _StubRuntime(Runtime):
        def _require_store_profile(self, store_state=None):
            return profile

        def store_session(self):
            return session

        def open_sap(self, client, platform: str = "android"):
            return _FakeSap()

    return _StubRuntime(state_dir=state_dir, http=_FakeHttp(world), clock=Clock(), user_agent="HiroTest/1.0")


@contextlib.contextmanager
def _chdir(target: Path):
    prev = Path.cwd()
    os.chdir(target)
    try:
        yield
    finally:
        os.chdir(prev)


class ConfigLoaderTests(unittest.TestCase):
    def test_load_config_auto_discovers_hiro_toml_in_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_path = root / "hiro.toml"
            cfg_path.write_text(
                "state = \"custom-state\"\n"
                "store-state = \"custom-store\"\n"
                "quality = \"hi-res\"\n"
                "concurrency = 6\n"
                "proxy = \"http://127.0.0.1:7890\"\n"
                "cacert = \"ca.pem\"\n",
                encoding="utf-8",
            )
            cfg = load_config(cwd=root)
            self.assertEqual(cfg.path, cfg_path)
            values = cfg.values_for(("run",))
            self.assertEqual(values["state"], "custom-state")
            self.assertEqual(values["store_state"], "custom-store")
            self.assertEqual(values["quality"], "hi-res")
            self.assertEqual(values["concurrency"], 6)
            self.assertEqual(values["proxy"], "http://127.0.0.1:7890")
            self.assertEqual(values["cacert"], "ca.pem")

    def test_load_config_sections_and_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "custom.toml"
            cfg_path.write_text(
                "state = \"top-state\"\n"
                "quality = \"aac\"\n"
                "[defaults]\n"
                "state = \"def-state\"\n"
                "timeout = 45\n"
                "[network]\n"
                "retries = 4\n"
                "insecure = true\n"
                "[run]\n"
                "quality = \"atmos\"\n"
                "lyrics = false\n"
                "metadata = false\n"
                "artwork = false\n"
                "faststart = false\n"
                "[session.check]\n"
                "timeout = 12.5\n",
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            run_vals = cfg.values_for(("run",))
            self.assertEqual(run_vals["state"], "top-state")
            self.assertEqual(run_vals["timeout"], 45.0)
            self.assertEqual(run_vals["retries"], 4)
            self.assertIs(run_vals["insecure"], True)
            self.assertEqual(run_vals["quality"], "atmos")
            self.assertIs(run_vals["fetch_lyrics"], False)
            self.assertIs(run_vals["no_metadata"], True)
            self.assertIs(run_vals["no_artwork"], True)
            self.assertIs(run_vals["no_faststart"], True)
            sess_vals = cfg.values_for(("session", "check"))
            self.assertEqual(sess_vals["timeout"], 12.5)

    def test_load_config_rejects_invalid_toml_keys_types_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ConfigError):
                load_config(root / "missing.toml")

            bad_key = root / "bad_key.toml"
            bad_key.write_text("quailty = \"alac\"\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(bad_key)

            bad_conc = root / "bad_conc.toml"
            bad_conc.write_text("concurrency = true\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(bad_conc)

            conflict = root / "conflict.toml"
            conflict.write_text("lyrics = true\nno-lyrics = true\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(conflict)

            bad_toml = root / "broken.toml"
            bad_toml.write_text("state = [unclosed\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(bad_toml)

    def test_sensitive_config_type_errors_never_keep_original_values(self) -> None:
        for value in ("867530", "[867530]", "true"):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "bad.toml"
                target.write_text("[login]\ntwo_factor = " + value + "\n", encoding="utf-8")
                with self.assertRaises(ConfigError) as caught:
                    load_config(target)
                error = caught.exception
                self.assertNotIn("867530", str(error))
                self.assertNotIn("867530", repr(error.detail))
                self.assertNotIn("value", error.detail)
                self.assertEqual(error.detail["key"], "two_factor")
                self.assertEqual(error.detail["expected_type"], "string")
                self.assertIn("quoted", error.detail["hint"])
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    self.assertEqual(cli.main(["--config", str(target), "doctor"]), 2)
                self.assertNotIn("867530", stderr.getvalue())

    def test_command_config_rejects_known_key_in_wrong_section(self) -> None:
        for section in ("doctor", "session.show", "device.list"):
            with self.subTest(section=section), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "scope.toml"
                target.write_text("[" + section + "]\nconcurrency = 2\n", encoding="utf-8")
                config = load_config(target)
                with self.assertRaises(ConfigError) as caught:
                    cli.build_parser(config=config)
                self.assertEqual(caught.exception.detail["section"], section)
                self.assertIn("run", caught.exception.detail["valid_sections"])
                stderr = io.StringIO()
                with patch("hiro.doctor.build_doctor_report") as report, contextlib.redirect_stderr(stderr):
                    self.assertEqual(cli.main(["--config", str(target), "doctor"]), 2)
                    report.assert_not_called()
                self.assertIn("not supported", stderr.getvalue())

    def test_command_parent_and_global_defaults_remain_reusable(self) -> None:
        config = HiroConfig(global_values={"concurrency": 2}, command_values={
            ("device",): {"state": "local-state"}, ("run",): {"no_metadata": True},
        })
        parser = cli.build_parser(config=config)
        self.assertEqual(parser.parse_args(["device", "list"]).state, "local-state")
        self.assertEqual(parser.parse_args(["run", "one"]).concurrency, 2)
        self.assertTrue(parser.parse_args(["run", "one"]).no_metadata)
        self.assertFalse(hasattr(parser.parse_args(["doctor"]), "concurrency"))

    def test_explain_config_defaults_to_readable_text_without_execution(self) -> None:
        output = io.StringIO()
        with patch.object(Runtime, "create") as create, contextlib.redirect_stdout(output):
            self.assertEqual(cli.main(["--no-config", "run", "--explain-config"]), 0)
        create.assert_not_called()
        text = output.getvalue()
        self.assertIn("quality", text)
        self.assertIn("alac", text)
        self.assertNotRegex(text, "[\u3400-\u9fff]")
        with self.assertRaises(json.JSONDecodeError):
            json.loads(text)

    def test_explain_config_shows_effective_sources_without_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "config.toml"
            target.write_text("quality = \"aac\"\n[network]\ntimeout = 9\n[doctor]\nretries = 2\n", encoding="utf-8")
            out = io.StringIO()
            with patch("hiro.doctor.build_doctor_report") as report, contextlib.redirect_stdout(out):
                result = cli.main(["--config", str(target), "doctor", "--explain-config", "--timeout", "4", "--json"])
                report.assert_not_called()
            self.assertEqual(result, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["settings"]["timeout"], {"value": 4.0, "source": "cli"})
            self.assertEqual(payload["settings"]["retries"], {"value": 2, "source": "config:[doctor]"})
            self.assertEqual(payload["settings"]["deadline"]["source"], "default")
            self.assertIn("quality", payload["not_applicable_defaults"])
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["--config", str(target), "doctor", "--explain-config", "--retries", "100", "--json"]), 0)
            settings = json.loads(out.getvalue())["settings"]
            self.assertEqual(settings["timeout"], {"value": 9.0, "source": "config:[network]"})
            self.assertEqual(settings["retries"]["value"], 2)
            self.assertIn("caps", settings["retries"]["note"])

    def test_explain_config_supports_missing_inputs_and_redacts_sensitive_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "config.toml"
            target.write_text('[login]\ntwo_factor = "867530"\nproxy = "socks5://tester:dummy-pass@proxy.invalid"\n', encoding="utf-8")
            out = io.StringIO()
            with patch.object(Runtime, "create") as create, contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["--json", "--explain-config", "--config", str(target), "login"]), 0)
                create.assert_not_called()
            payload = json.loads(out.getvalue())
            self.assertNotIn("867530", out.getvalue())
            self.assertNotIn("dummy-pass", out.getvalue())
            self.assertNotIn("tester", out.getvalue())
            self.assertEqual(payload["settings"]["two_factor"]["value"], "<redacted>")
            self.assertEqual(payload["settings"]["timeout"]["value"], 30.0)

    def test_explain_config_preserves_boolean_values_and_attached_short_sources(self) -> None:
        out = io.StringIO()
        with patch.object(Runtime, "create") as create, contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["--no-config", "run", "--explain-config", "-oresult", "--json"]), 0)
            create.assert_not_called()
        settings = json.loads(out.getvalue())["settings"]
        self.assertEqual(settings["out"], {"value": "result", "source": "cli"})
        self.assertIs(settings["progressive"]["value"], True)

    def test_explain_config_reverse_flag_preserves_required_execution_inputs(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            cli.main(["--no-config", "--explain-config", "--no-explain-config", "login"])
        self.assertEqual(caught.exception.code, 2)

    def test_extract_config_flag_stops_after_double_dash(self) -> None:
        self.assertIsNone(extract_config_flag(["run", "--", "--config", "ignored.toml"]))
        self.assertEqual(extract_config_flag(["--config", "my.toml", "run", "--", "--config", "other.toml"]), "my.toml")
        self.assertEqual(extract_config_flag(["run", "--config=sub.toml", "https://example.com/song/1"]), "sub.toml")

    def test_cli_precedence_explicit_args_override_hiro_toml(self) -> None:
        captured: list[dict] = []

        def fake_create(cls, state_dir, **create_kwargs):
            captured.append({"state_dir": str(state_dir), **create_kwargs})
            inst = cls(state_dir=Path(state_dir), http=object(), clock=Clock(), user_agent="HiroTest/1.0")
            return inst

        def fake_run(self, url, quality="alac", out=None, **run_kwargs):
            captured[-1].update({"url": url, "quality": quality, "out": out, **run_kwargs})
            return {"ok": True}

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "hiro.toml").write_text(
                "state = \"cfg-state\"\n"
                "store-state = \"cfg-store\"\n"
                "quality = \"aac\"\n"
                "concurrency = 2\n"
                "proxy = \"http://127.0.0.1:7890\"\n"
                "cacert = \"cfg-ca.pem\"\n"
                "timeout = 55\n"
                "retries = 3\n"
                "lyrics = false\n",
                encoding="utf-8",
            )
            with _chdir(root), patch.object(Runtime, "create", classmethod(fake_create)), patch.object(Runtime, "run", fake_run), contextlib.redirect_stdout(io.StringIO()):
                rc1 = cli.main(["run", "https://music.apple.com/us/song/1234"])
                # Explicit CLI args including default-valued flags (--quality alac, --concurrency 4, --lyrics) must override hiro.toml
                rc2 = cli.main([
                    "run",
                    "https://music.apple.com/us/song/1234",
                    "--state", "cli-state",
                    "--store-state", "cli-store",
                    "--quality", "alac",
                    "--concurrency", "4",
                    "--proxy", "http://127.0.0.1:9999",
                    "--cacert", "cli-ca.pem",
                    "--lyrics",
                ])
        self.assertEqual(rc1, 0)
        self.assertEqual(rc2, 0)
        self.assertEqual(captured[0]["state_dir"], "cfg-state")
        self.assertEqual(captured[0]["store_state"], "cfg-store")
        self.assertEqual(captured[0]["quality"], "aac")
        self.assertEqual(captured[0]["concurrency"], 2)
        self.assertEqual(captured[0]["proxy"], "http://127.0.0.1:7890")
        self.assertEqual(captured[0]["cafile"], "cfg-ca.pem")
        self.assertEqual(captured[0]["timeout"], 55.0)
        self.assertEqual(captured[0]["retries"], 3)
        self.assertIs(captured[0]["fetch_lyrics"], False)

        self.assertEqual(captured[1]["state_dir"], "cli-state")
        self.assertEqual(captured[1]["store_state"], "cli-store")
        self.assertEqual(captured[1]["quality"], "alac")
        self.assertEqual(captured[1].get("concurrency", 4), 4)
        self.assertEqual(captured[1]["proxy"], "http://127.0.0.1:9999")
        self.assertEqual(captured[1]["cafile"], "cli-ca.pem")
        self.assertNotIn("fetch_lyrics", captured[1])

    def test_explicit_config_flag_overrides_cwd_and_missing_config_returns_2(self) -> None:
        captured: list[dict] = []

        def fake_run(self, url, quality="alac", out=None, **kwargs):
            captured.append({"state_dir": str(self.state_dir), "quality": quality})
            return {"ok": True}

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "hiro.toml").write_text("state = \"cwd-state\"\nquality = \"aac\"\n", encoding="utf-8")
            alt = root / "alt.toml"
            alt.write_text("state = \"alt-state\"\nquality = \"hi-res\"\n", encoding="utf-8")
            with _chdir(root), patch.object(Runtime, "run", fake_run), contextlib.redirect_stdout(io.StringIO()):
                rc = cli.main(["run", "--config", str(alt), "https://music.apple.com/us/song/1234"])
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc_missing = cli.main(["--config", str(root / "nope.toml"), "run", "https://music.apple.com/us/song/1234"])
        self.assertEqual(rc, 0)
        self.assertEqual(captured, [{"state_dir": "alt-state", "quality": "hi-res"}])
        self.assertEqual(rc_missing, 2)
        self.assertIn("config file not found", err.getvalue())

    def test_login_allows_email_from_config(self) -> None:
        captured: list[dict] = []

        def fake_login(self, email, password, two_factor=None, verification=None, **kwargs):
            captured.append({"email": email, "password": password, "store_state": kwargs.get("store_state")})
            return {"ok": True}

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pw = root / "pw.txt"
            pw.write_text("secret\n", encoding="utf-8")
            cfg = root / "login.toml"
            cfg.write_text(
                f"state = \"{(root / 's').as_posix()}\"\n"
                f"store-state = \"{(root / 'st').as_posix()}\"\n"
                "[login]\n"
                "email = \"cfg@example.com\"\n"
                f"password-file = \"{pw.as_posix()}\"\n",
                encoding="utf-8",
            )
            with patch.object(Runtime, "login", fake_login), patch(
                'hiro.upload.initialize_library', return_value={'initialized': True, 'daap_ready': True},
            ) as library_init, contextlib.redirect_stdout(io.StringIO()):
                rc = cli.main(["--config", str(cfg), "login"])
        self.assertEqual(rc, 0)
        self.assertEqual(captured[0]["email"], "cfg@example.com")
        self.assertEqual(captured[0]["password"], "secret")
        library_init.assert_called_once()
        self.assertEqual(Path(library_init.call_args.args[0].store_state), root / 'st')


class DryRunAndListVariantsTests(unittest.TestCase):
    def test_planned_radio_outputs_share_read_only_conflict_checks(self) -> None:
        from hiro.preflight import inspect_planned_outputs
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'recording.m4a'
            target.write_text('original', encoding='utf-8')
            for plan in ({'planned_output': str(target)}, {'tracks': [{'planned_output': str(target)}]}):
                self.assertEqual(inspect_planned_outputs(plan), 1)
                self.assertEqual(plan['failed_count'], 1)
                self.assertEqual(target.read_text(), 'original')

    def test_inspection_fallback_choice_is_shared_by_list_and_dry_run(self) -> None:
        master = '\n'.join([
            '#EXTM3U',
            '#EXT-X-STREAM-INF:BANDWIDTH=256000,CODECS="mp4a.40.2",AUDIO="audio-stereo-256"',
            'aac.m3u8',
        ])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / 'state'
            state.mkdir()
            world = _InspectWorld(master_text=master)
            runtime = _make_fake_runtime(state, world)
            results = []
            for mode in ('--list-variants', '--dry-run'):
                output = io.StringIO()
                with patch.object(Runtime, 'create', return_value=runtime), contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                    rc = cli.main(['--json', '--no-config', 'run', 'https://music.apple.com/us/song/1234', '--quality', 'alac', '--quality-priority', 'aac', '--state', str(state), '-o', str(root / 'planned.m4a'), mode])
                self.assertEqual(rc, 0)
                results.append(json.loads(output.getvalue())['tracks'][0])
            for item in results:
                self.assertEqual(item['requested_quality'], 'alac')
                self.assertEqual(item['selected_quality'], 'aac')
                self.assertEqual(item['actual_quality'], 'aac')
                self.assertEqual(item['selection_reason'], 'requested_quality_unavailable_using_fallback')
            self.assertTrue(results[0]['variants'][0]['selected'])
            self.assertFalse((root / 'planned.m4a').exists())

    def test_dry_run_reports_create_reject_and_overwrite_without_changing_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / 'state'
            state.mkdir()
            runtime = _make_fake_runtime(state, _InspectWorld())
            target = root / 'planned.m4a'
            for exists, overwrite, expected, exit_code in ((False, False, 'create', 0), (True, False, 'reject', 1), (True, True, 'overwrite', 0)):
                if exists:
                    target.write_text('original', encoding='utf-8')
                output = io.StringIO()
                argv = ['--no-config', 'run', 'https://music.apple.com/us/song/1234', '--state', str(state), '-o', str(target), '--dry-run']
                if overwrite:
                    argv.append('--overwrite')
                with patch.object(Runtime, 'create', return_value=runtime), contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                    rc = cli.main([*argv, "--json"])
                payload = json.loads(output.getvalue())
                self.assertEqual(rc, exit_code)
                self.assertEqual(payload['total'], 1)
                self.assertEqual(payload['planned_count'], int(exit_code == 0))
                self.assertEqual(payload['failed_count'], int(exit_code != 0))
                item = payload['tracks'][0]
                self.assertEqual(item['output_preflight']['action'], expected)
                self.assertIn('reason', item['output_preflight'])
                self.assertIn('Estimate', item['space_estimate_note'])
                self.assertGreater(item['estimated_media_bytes'], 0)
                if exists:
                    self.assertEqual(target.read_text(), 'original')
                else:
                    self.assertFalse(target.exists())

    def test_dry_run_parent_file_and_denied_parent_are_structured_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / 'state'
            state.mkdir()
            runtime = _make_fake_runtime(state, _InspectWorld())
            blocked = root / 'blocked'
            blocked.write_text('original', encoding='utf-8')
            for target, denied, reason in ((blocked / 'song.m4a', False, 'parent_is_not_directory'), (root / 'missing' / 'song.m4a', True, 'parent_not_writable')):
                output = io.StringIO()
                with patch.object(Runtime, 'create', return_value=runtime), patch('hiro.preflight.os.access', return_value=not denied), contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                    rc = cli.main(['--json', '--no-config', 'run', 'https://music.apple.com/us/song/1234', '--state', str(state), '-o', str(target), '--dry-run'])
                payload = json.loads(output.getvalue())
                self.assertEqual(rc, 1)
                self.assertEqual(payload['failed_count'], 1)
                self.assertEqual(payload['failed'][0]['reason'], reason)
                self.assertEqual(blocked.read_text(), 'original')
                self.assertFalse((root / 'missing').exists())

    def test_dry_run_collection_file_as_output_directory_returns_failed_items(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / 'state'
            state.mkdir()
            target = root / 'not-directory'
            target.write_text('original', encoding='utf-8')
            runtime = _make_fake_runtime(state, _InspectWorld())
            output = io.StringIO()
            with patch.object(Runtime, 'create', return_value=runtime) as create, contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main(['--no-config', '--json', 'run', 'https://music.apple.com/us/album/demo/999', '--tracks', '1', '--state', str(state), '--output-dir', str(target), '--dry-run'])
            payload = json.loads(output.getvalue())
            self.assertEqual(rc, 2)
            self.assertEqual(payload['status'], 'failed')
            self.assertIn('directory', payload['error']['message'])
            self.assertIn('existing file', payload['error']['message'])
            create.assert_not_called()
            self.assertEqual(target.read_text(), 'original')

    def test_output_choices_match_dry_run_and_explain_final_interpretation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / 'state'
            state.mkdir()
            config = root / 'options.toml'
            config.write_text('[run]\nout = "configured-output"\n', encoding='utf-8')
            cases = [('-o', 'new-output', 'directory', 'extensionless_directory'),
                     ('--output-dir', 'folder.m4a', 'directory', 'explicit_directory'),
                     ('--output-file', 'no-extension', 'file', 'explicit_file'),
                     ('-o', 'song.m4a', 'file', 'filename_extension')]
            for option, name, mode, reason in cases:
                with self.subTest(option=option, name=name):
                    out = root / name
                    world = _InspectWorld()
                    runtime = _make_fake_runtime(state, world)
                    buf = io.StringIO()
                    with patch.object(Runtime, 'create', return_value=runtime), contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                        rc = cli.main(['--json', 'run', '--config', str(config), 'https://music.apple.com/us/song/1234', '--state', str(state), option, str(out), '--dry-run'])
                    self.assertEqual(rc, 0)
                    payload = json.loads(buf.getvalue())
                    interpretation = payload['output_interpretation']
                    self.assertEqual((interpretation['mode'], interpretation['reason']), (mode, reason))
                    target = Path(payload['tracks'][0]['output'])
                    self.assertEqual(target.parent if mode == 'directory' else target, out)
                    self.assertEqual(payload['tracks'][0]['output_interpretation']['resolved_path'], str(target))
                    self.assertFalse(out.exists())
                    self.assertEqual(payload['media_request_count'], 0)

    def test_explicit_file_rejects_collection_before_runtime_and_options_are_exclusive(self) -> None:
        with patch.object(Runtime, 'create') as create, contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main(['run', 'https://music.apple.com/us/album/demo/999', '--output-file', 'target', '--dry-run'])
        self.assertEqual(rc, 2)
        create.assert_not_called()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli.build_parser().parse_args(['run', '--out', 'one', '--output-dir', 'two'])

    def test_dry_run_single_song_zero_media_requests_and_no_files_written(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir()
            out_file = root / "nested" / "song.m4a"
            world = _InspectWorld()
            stub_rt = _make_fake_runtime(state_dir, world)
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with patch.object(Runtime, "create", return_value=stub_rt), contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = cli.main([
                    '--json',
                    "run",
                    "https://music.apple.com/us/song/1234",
                    "--state", str(state_dir),
                    "--quality", "hi-res",
                    "-o", str(out_file),
                    "--dry-run",
                ])
        self.assertEqual(rc, 0)
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(payload["mode"], "dry-run")
        self.assertIs(payload["dry_run"], True)
        self.assertEqual(payload["media_request_count"], 0)
        self.assertEqual(payload["planned_count"], 1)
        self.assertEqual(payload["failed_count"], 0)
        track = payload["tracks"][0]
        self.assertEqual(track["adam_id"], "1234")
        self.assertEqual(track["output"], str(out_file))
        self.assertEqual(track["selected_variant"]["quality_tier"], "hi-res")
        self.assertEqual(track["selected_variant"]["bitrate_kbps"], 3200)
        self.assertEqual(track["selected_variant"]["sample_rate"], 96000)
        self.assertFalse(out_file.parent.exists())
        self.assertIn("dry-run:", err_buf.getvalue())

    def test_dry_run_album_with_tracks_and_config_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir()
            out_dir = root / "album-out"
            cfg = root / "hiro.toml"
            cfg.write_text("quality = \"aac\"\n", encoding="utf-8")
            world = _InspectWorld()
            stub_rt = _make_fake_runtime(state_dir, world)
            out_buf = io.StringIO()
            with patch.object(Runtime, "create", return_value=stub_rt), contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main([
                    '--json',
                    "run",
                    "--config", str(cfg),
                    "https://music.apple.com/us/album/demo/999",
                    "--tracks", "1,3",
                    "--name-template", "{track:02d} - {title}",
                    "-o", str(out_dir),
                    "--state", str(state_dir),
                    "--dry-run",
                ])
        self.assertEqual(rc, 0)
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(payload["mode"], "dry-run")
        self.assertEqual(payload["quality"], "aac")
        self.assertEqual(payload["media_request_count"], 0)
        self.assertEqual(payload["planned_count"], 2)
        self.assertEqual([t["adam_id"] for t in payload["tracks"]], ["101", "103"])
        self.assertTrue(payload["tracks"][0]["output"].endswith("01 - First Song.m4a"))
        self.assertTrue(payload["tracks"][1]["output"].endswith("03 - Third Song.m4a"))
        self.assertEqual(payload["tracks"][0]["selected_variant"]["quality_tier"], "aac")
        self.assertEqual(payload["tracks"][0]["selected_variant"]["bitrate_kbps"], 256)
        self.assertFalse(out_dir.exists())

    def test_dry_run_enhanced_hls_zero_media_requests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir()
            world = _InspectWorld()
            stub_rt = _make_fake_runtime(state_dir, world)
            out_buf = io.StringIO()
            with patch.object(Runtime, "create", return_value=stub_rt), contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main([
                    '--json',
                    "run",
                    "https://music.apple.com/us/song/1234",
                    "--source", "enhanced-hls",
                    "--quality", "atmos",
                    "--state", str(state_dir),
                    "--dry-run",
                ])
        self.assertEqual(rc, 0)
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(payload["source"], "enhanced-hls")
        self.assertEqual(payload["media_request_count"], 0)
        self.assertEqual(payload["tracks"][0]["selected_variant"]["quality_tier"], "atmos")
        self.assertEqual(payload["tracks"][0]["selected_variant"]["bitrate_kbps"], 768)

    def test_list_variants_prints_all_variants_without_downloading(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir()
            world = _InspectWorld()
            stub_rt = _make_fake_runtime(state_dir, world)
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with patch.object(Runtime, "create", return_value=stub_rt), contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = cli.main([
                    '--json',
                    "run",
                    "https://music.apple.com/us/song/1234",
                    "--state", str(state_dir),
                    "--quality", "alac",
                    "--list-variants",
                ])
        self.assertEqual(rc, 0)
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(payload["mode"], "list-variants")
        self.assertEqual(payload["media_request_count"], 0)
        self.assertEqual(len(payload["tracks"]), 1)
        variants = payload["tracks"][0]["variants"]
        self.assertEqual(len(variants), 5)
        self.assertEqual([v["quality_tier"] for v in variants], ["hi-res", "alac", "atmos", "ac3", "aac"])
        self.assertEqual([v["selected"] for v in variants], [True, False, False, False, False])
        self.assertIn("variants:", err_buf.getvalue())

    def test_dry_run_and_list_variants_mutually_exclusive(self) -> None:
        parser = cli.build_parser()
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                parser.parse_args(["run", "https://music.apple.com/us/song/1234", "--dry-run", "--list-variants"])
        self.assertEqual(ctx.exception.code, 2)

    def test_dry_run_batch_file_handles_invalid_link_without_downloading(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir()
            out_dir = root / "batch-out"
            batch = root / "urls.txt"
            batch.write_text(
                "# comment\n"
                "https://music.apple.com/us/song/1234\n"
                "https://music.apple.com/us/artist/123\n",
                encoding="utf-8",
            )
            world = _InspectWorld()
            stub_rt = _make_fake_runtime(state_dir, world)
            out_buf = io.StringIO()
            with patch.object(Runtime, "create", return_value=stub_rt), contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main([
                    '--json',
                    "run",
                    "--batch-file", str(batch),
                    "-o", str(out_dir),
                    "--state", str(state_dir),
                    "--dry-run",
                ])
        self.assertEqual(rc, 1)
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(payload["mode"], "dry-run")
        self.assertEqual(payload["media_request_count"], 0)
        self.assertEqual(payload["planned_count"], 1)
        self.assertEqual(payload["failed_count"], 1)
        self.assertEqual(payload["tracks"][0]["adam_id"], "1234")
        self.assertFalse(out_dir.exists())

    def test_list_variants_succeeds_when_requested_quality_unavailable(self) -> None:
        aac_only_master = "\n".join([
            "#EXTM3U",
            '#EXT-X-STREAM-INF:BANDWIDTH=256000,CODECS="mp4a.40.2",AUDIO="audio-stereo-256"',
            "aac.m3u8",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir()
            world = _InspectWorld(master_text=aac_only_master)
            stub_rt = _make_fake_runtime(state_dir, world)
            out_buf = io.StringIO()
            with patch.object(Runtime, "create", return_value=stub_rt), contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main([
                    '--json',
                    "run",
                    "https://music.apple.com/us/song/1234",
                    "--state", str(state_dir),
                    "--quality", "alac",
                    "--list-variants",
                ])
        self.assertEqual(rc, 0)
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(payload["media_request_count"], 0)
        variants = payload["tracks"][0]["variants"]
        self.assertEqual(len(variants), 1)
        self.assertEqual(variants[0]["quality_tier"], "aac")
        self.assertIs(variants[0]["selected"], False)

    def test_dry_run_resolves_codec_and_quality_in_dir_template(self) -> None:
        aac_only_master = "\n".join([
            "#EXTM3U",
            '#EXT-X-STREAM-INF:BANDWIDTH=266256,CODECS="mp4a.40.2",AUDIO="audio-stereo-256"',
            "aac.m3u8",
        ])
        cases = [
            ("hi-res", None, MULTI_VARIANT_MASTER, "Demo Artist/Demo Album [ALAC 24-bit 96kHz]/1-01 First Song.m4a"),
            ("atmos", None, MULTI_VARIANT_MASTER, "Demo Artist/Demo Album [Atmos 768kbps]/1-01 First Song.m4a"),
            ("alac", "alac,aac", aac_only_master, "Demo Artist/Demo Album [AAC 256kbps]/1-01 First Song.m4a"),
        ]
        for quality, priority, master_text, expected_rel in cases:
            with self.subTest(quality=quality, priority=priority), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                state_dir = root / "state"
                out_dir = root / "out"
                state_dir.mkdir()
                world = _InspectWorld(master_text=master_text)
                stub_rt = _make_fake_runtime(state_dir, world)
                out_buf = io.StringIO()
                argv = [
                    "run",
                    "https://music.apple.com/us/album/demo/999",
                    "--tracks", "1",
                    "-o", str(out_dir),
                    "--state", str(state_dir),
                    "--quality", quality,
                    "--dir-template", "{album_artist}/{album} [{codec} {quality}]",
                    "--dry-run",
                ]
                if priority is not None:
                    argv.extend(["--quality-priority", priority])
                with patch.object(Runtime, "create", return_value=stub_rt), contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(io.StringIO()):
                    rc = cli.main([*argv, "--json"])
                self.assertEqual(rc, 0)
                payload = json.loads(out_buf.getvalue())
                self.assertEqual(Path(payload["tracks"][0]["output"]), out_dir / Path(expected_rel))
                self.assertFalse(out_dir.exists())

    def test_dry_run_resolves_content_tag_with_custom_badge_flags(self) -> None:
        class _RatedInspectWorld(_InspectWorld):
            def __call__(self, url: str, body: bytes, headers: dict, method: str):
                if "/v1/catalog/" in url and "/albums/999" in url:
                    doc = {
                        "data": [{
                            "id": "999",
                            "type": "albums",
                            "attributes": {
                                "name": "Demo Album",
                                "artistName": "Demo Artist",
                                "trackCount": 2,
                                "contentRating": "explicit",
                                "isMasteredForItunes": True,
                            },
                            "relationships": {
                                "tracks": {
                                    "data": [
                                        {
                                            "id": "101",
                                            "type": "songs",
                                            "attributes": {
                                                "name": "First Song",
                                                "artistName": "Demo Artist",
                                                "albumName": "Demo Album",
                                                "trackNumber": 1,
                                                "discNumber": 1,
                                                "contentRating": "explicit",
                                                "isAppleDigitalMaster": True,
                                            },
                                        },
                                        {
                                            "id": "102",
                                            "type": "songs",
                                            "attributes": {
                                                "name": "Clean Interlude",
                                                "artistName": "Demo Artist",
                                                "albumName": "Demo Album",
                                                "trackNumber": 2,
                                                "discNumber": 1,
                                                "contentRating": "clean",
                                                "isAppleDigitalMaster": False,
                                            },
                                        },
                                    ],
                                },
                            },
                        }],
                    }
                    return _FakeResp(200, json.dumps(doc).encode("utf-8"))
                return super().__call__(url, body, headers, method)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            out_dir = root / "out"
            state_dir.mkdir()
            stub_rt = _make_fake_runtime(state_dir, _RatedInspectWorld())
            out_buf = io.StringIO()
            with patch.object(Runtime, "create", return_value=stub_rt), contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main([
                    '--json',
                    "run",
                    "https://music.apple.com/us/album/demo/999",
                    "-o", str(out_dir),
                    "--state", str(state_dir),
                    "--dir-template", "{album_artist}/{album} {tag} [{codec}]",
                    "--name-template", "{disc}-{track:02d} {title} {tag}",
                    "--apple-master-tag", "",
                    "--dry-run",
                ])
        self.assertEqual(rc, 0)
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(
            Path(payload["tracks"][0]["output"]),
            out_dir / "Demo Artist" / "Demo Album [E] [ALAC]" / "1-01 First Song [E].m4a",
        )
        self.assertEqual(
            Path(payload["tracks"][1]["output"]),
            out_dir / "Demo Artist" / "Demo Album [E] [ALAC]" / "1-02 Clean Interlude [C].m4a",
        )

    def test_dry_run_unifies_mixed_quality_album_folder_and_preserves_track_filenames(self) -> None:
        masters = {
            "101": '#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1500000,CODECS="alac",AUDIO="audio-alac-stereo-44100-24"\nv.m3u8',
            "102": '#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1800000,CODECS="alac",AUDIO="audio-alac-stereo-48000-24"\nv.m3u8',
            "103": '#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1000000,CODECS="alac",AUDIO="audio-alac-stereo-44100-16"\nv.m3u8',
        }

        class _MixedInspectWorld(_InspectWorld):
            def __call__(self, url: str, body: bytes, headers: dict, method: str = "GET"):
                if "amp-api.music.apple.com" in url and "/albums/" in url:
                    doc = {
                        "data": [{
                            "id": "999",
                            "attributes": {
                                "name": "Demo Album",
                                "artistName": "Demo Artist",
                                "contentRating": "explicit",
                            },
                            "relationships": {
                                "tracks": {
                                    "data": [
                                        {"id": "101", "type": "songs", "attributes": {"name": "One", "artistName": "Demo Artist", "albumName": "Demo Album", "trackNumber": 1, "discNumber": 1}},
                                        {"id": "102", "type": "songs", "attributes": {"name": "Two", "artistName": "Demo Artist", "albumName": "Demo Album", "trackNumber": 2, "discNumber": 1}},
                                        {"id": "103", "type": "songs", "attributes": {"name": "Three", "artistName": "Demo Artist", "albumName": "Demo Album", "trackNumber": 3, "discNumber": 1}},
                                    ],
                                },
                            },
                        }],
                    }
                    return _FakeResp(200, json.dumps(doc).encode("utf-8"))
                if url.endswith("/subPlaybackDispatch"):
                    req_doc = plistlib.loads(body)
                    adam_id = str(req_doc.get("salableAdamId"))
                    doc = {
                        "status": 0,
                        "songList": [{
                            "songId": int(adam_id),
                            "mp-hls-playlist-url": f"https://cdn.example/{adam_id}/master.m3u8",
                            "metadata": {"itemName": f"Track {adam_id}", "artistName": "Demo Artist"},
                        }],
                    }
                    return _FakeResp(200, plistlib.dumps(doc))
                if url.endswith("/master.m3u8"):
                    adam_id = url.rstrip("/").split("/")[-2]
                    if adam_id in masters:
                        return _FakeResp(200, masters[adam_id].encode("utf-8"))
                return super().__call__(url, body, headers, method)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            out_dir = root / "out"
            state_dir.mkdir()
            stub_rt = _make_fake_runtime(state_dir, _MixedInspectWorld())
            out_buf = io.StringIO()
            with patch.object(Runtime, "create", return_value=stub_rt), contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main([
                    '--json',
                    "run",
                    "https://music.apple.com/us/album/demo/999",
                    "-o", str(out_dir),
                    "--state", str(state_dir),
                    "--dir-template", "{album_artist}/{album} [{quality}] {tag}",
                    "--name-template", "{disc}-{track:02d} {title} [{quality}]",
                    "--dry-run",
                ])
        self.assertEqual(rc, 0)
        payload = json.loads(out_buf.getvalue())
        expected_dir = out_dir / "Demo Artist" / "Demo Album [24-bit 48kHz] [E]"
        self.assertEqual(Path(payload["output_dir"]), expected_dir)
        self.assertEqual(
            [Path(t["output"]) for t in payload["tracks"]],
            [
                expected_dir / "1-01 One [24-bit 44.1kHz].m4a",
                expected_dir / "1-02 Two [24-bit 48kHz].m4a",
                expected_dir / "1-03 Three [16-bit 44.1kHz].m4a",
            ],
        )

    def test_print_json_roundtrips_legacy_encodings(self) -> None:
        payload = {"title": "é 😀", "nested": ["中文", "\\literal"]}
        for encoding in ("ascii", "gbk", "utf-8"):
            with self.subTest(encoding=encoding):
                raw = io.BytesIO()
                wrapped = io.TextIOWrapper(raw, encoding=encoding, errors="strict")
                with contextlib.redirect_stdout(wrapped):
                    cli.print_json(payload)
                    wrapped.flush()
                decoded = raw.getvalue().decode(encoding)
                self.assertEqual(json.loads(decoded), payload)
                self.assertNotIn("\\U0001f600", decoded)
                self.assertNotIn("\\xe9", decoded)
                wrapped.detach()

    def test_print_json_survives_non_utf8_legacy_stdout(self) -> None:
        raw = io.BytesIO()
        wrapped = io.TextIOWrapper(raw, encoding="gbk", errors="strict")
        payload = {"title": "You Move Me", "artist": "リック・アストリー"}
        with contextlib.redirect_stdout(wrapped):
            cli.print_json(payload)
            wrapped.flush()
        decoded = raw.getvalue().decode("gbk")
        parsed = json.loads(decoded)
        self.assertEqual(parsed["title"], "You Move Me")
        self.assertIn("\\u30fb", decoded)

if __name__ == "__main__":
    unittest.main()
