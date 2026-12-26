"""Unit tests for hiro.log, CLI logging flags, redaction, and stage/HTTP progress logs."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hiro import cli
from hiro.log import (
    REDACTED,
    RedactingFilter,
    format_bytes,
    get_logger,
    mask_dsid,
    redact_text,
    sanitize_url,
    setup_logging,
)
from tests._fixtures_mp4 import build_init, build_segment
from hiro.media_pipeline import (
    segment_progress_context,
    write_plaintext_stream,
)
from hiro.runtime import Runtime
import tests.test_runtime as _rt_tests


class RedactionTests(unittest.TestCase):
    def test_sanitize_url_redacts_sensitive_query_and_userinfo(self) -> None:
        url = (
            "https://alice:s3cr3t@play.example.com/path/track.m3u8"
            "?adamId=12345&token=eyJhbGciOiJFUzI1NiJ9.abcdef1234567890.sig1234567890"
            "&dsid=98765432109&cookie=mz_at0-abc&a=opaque_secret_val&quality=alac#frag=1"
        )
        cleaned = sanitize_url(url)
        self.assertNotIn("alice", cleaned)
        self.assertNotIn("s3cr3t", cleaned)
        self.assertNotIn("eyJhbGci", cleaned)
        self.assertNotIn("98765432109", cleaned)
        self.assertNotIn("mz_at0-abc", cleaned)
        self.assertNotIn("opaque_secret_val", cleaned)
        self.assertNotIn("frag=1", cleaned)
        self.assertIn("adamId=12345", cleaned)
        self.assertIn("quality=alac", cleaned)
        self.assertIn(f"token={REDACTED}", cleaned)
        self.assertIn(f"dsid={REDACTED}", cleaned)

    def test_sanitize_url_redacts_akamai_and_long_opaque_values(self) -> None:
        long_opaque = "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz9988"
        url = f"https://cdn.example.com/hdnts=exp=1700000~hmac=0123456789abcdef0123456789abcdef/a.m4s?sig_v=1&blob={long_opaque}"
        cleaned = sanitize_url(url)
        self.assertNotIn("0123456789abcdef0123456789abcdef", cleaned)
        self.assertNotIn(long_opaque, cleaned)
        self.assertIn(REDACTED, cleaned)

    def test_redact_text_scrubs_tokens_cookies_passwords_and_full_dsid(self) -> None:
        jwt_val = "eyJhbGciOiJFUzI1NiJ9.payload12345678.signature987654"
        sample = (
            f"Authorization: Bearer {jwt_val} | Cookie: mz_at0-123=secretval; X-Dsid=112233445566 "
            'passwordToken="pt_super_secret" dsid=112233445566 adsid=001234-abcd-9999 '
            'media-user-token=Atza|IwEBIsecret pet=PET-9999999999 sbsync=AAAA1111BBBB'
        )
        redacted = redact_text(sample)
        for secret in (jwt_val, "mz_at0-123=secretval", "pt_super_secret", "112233445566",
                       "001234-abcd-9999", "Atza|IwEBIsecret", "PET-9999999999", "AAAA1111BBBB"):
            self.assertNotIn(secret, redacted)
        self.assertIn(REDACTED, redacted)

    def test_mask_dsid_and_filter_preserve_masked_dsid_only(self) -> None:
        masked = mask_dsid("123456789012")
        self.assertEqual(masked, "***9012")
        self.assertNotIn("12345678", masked)
        self.assertEqual(mask_dsid("123"), REDACTED)
        self.assertEqual(mask_dsid(""), "")
        self.assertIn("dsid=***9012", redact_text("login saved dsid=***9012"))
        self.assertNotIn("123456789012", redact_text("login saved dsid=123456789012"))

    def test_redacting_filter_scrubs_log_records_in_place(self) -> None:
        buf = io.StringIO()
        setup_logging(verbose=True, stream=buf)
        self.addCleanup(setup_logging)
        logger = get_logger("test.redaction")
        logger.info("request https://api.example.com/x?token=topsecret123&k=1 password=hunter2 dsid=9988776655")
        out = buf.getvalue()
        self.assertNotIn("topsecret123", out)
        self.assertNotIn("hunter2", out)
        self.assertNotIn("9988776655", out)
        self.assertIn("k=1", out)
        self.assertIn(REDACTED, out)

    def test_format_bytes(self) -> None:
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(2048), "2.00 KiB")
        self.assertEqual(format_bytes(3 * 1024 * 1024), "3.00 MiB")


class LoggingLevelAndCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.addCleanup(setup_logging)

    def test_setup_logging_levels_default_verbose_quiet(self) -> None:
        buf_info = io.StringIO()
        setup_logging(verbose=False, quiet=False, stream=buf_info)
        log = get_logger("leveltest")
        log.debug("debug-line")
        log.info("info-line")
        log.error("error-line")
        text_info = buf_info.getvalue()
        self.assertNotIn("debug-line", text_info)
        self.assertIn("[hiro] info-line", text_info)
        self.assertIn("[ERROR] error-line", text_info)

        buf_dbg = io.StringIO()
        setup_logging(verbose=True, quiet=False, stream=buf_dbg)
        log.debug("debug-line")
        log.info("info-line")
        text_dbg = buf_dbg.getvalue()
        self.assertIn("[hiro] [DEBUG] debug-line", text_dbg)
        self.assertIn("[hiro] info-line", text_dbg)

        buf_q = io.StringIO()
        setup_logging(verbose=True, quiet=True, stream=buf_q)
        log.debug("debug-line")
        log.info("info-line")
        log.warning("warn-line")
        log.error("error-line")
        text_q = buf_q.getvalue()
        self.assertNotIn("debug-line", text_q)
        self.assertNotIn("info-line", text_q)
        self.assertNotIn("warn-line", text_q)
        self.assertIn("[ERROR] error-line", text_q)

    def test_cli_global_and_subcommand_verbose_quiet_flags(self) -> None:
        parser = cli.build_parser()
        args1 = parser.parse_args(["--verbose", "run", "https://example.com/song/1"])
        self.assertTrue(args1.verbose)
        self.assertFalse(args1.quiet)
        args2 = parser.parse_args(["run", "https://example.com/song/1", "--verbose"])
        self.assertTrue(args2.verbose)
        args3 = parser.parse_args(["-q", "login", "--email", "u@example.com"])
        self.assertTrue(args3.quiet)
        args4 = parser.parse_args(["device", "new", "--username", "u@example.com", "--verbose"])
        self.assertTrue(args4.verbose)

        dargs = parser.parse_args(["--quiet", "device", "list"])
        self.assertTrue(dargs.quiet)

    def test_cli_stdout_json_is_pure_across_default_verbose_and_quiet(self) -> None:
        def fake_run(self, *_args, **_kwargs):
            get_logger("runtime").info("stage: synthetic progress")
            get_logger("http").debug("HTTP GET https://cdn.example.com/seg?token=abc -> 200 (10 B, 5ms)")
            return {"ok": True, "fps_cert": {"source": "cache", "path": "state/fps_cert.der"}}

        for flags, expect_info, expect_debug in (
            ([], True, False),
            (["--verbose"], True, True),
            (["--quiet"], False, False),
        ):
            with self.subTest(flags=flags):
                out = io.StringIO()
                err = io.StringIO()
                with patch.object(Runtime, "run", fake_run), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    from hiro.urls import STORE_HOST
                    rc = cli.main(flags + ["run", f"https://{STORE_HOST}/us/song/1", "--json"])
                self.assertEqual(rc, 0)
                parsed = json.loads(out.getvalue())
                self.assertTrue(parsed["ok"])
                self.assertNotIn("[hiro]", out.getvalue())
                stderr_text = err.getvalue()
                if expect_info:
                    self.assertIn("stage: synthetic progress", stderr_text)
                else:
                    self.assertEqual(stderr_text.strip(), "")
                if expect_debug:
                    self.assertIn("[DEBUG]", stderr_text)
                    self.assertNotIn("token=abc", stderr_text)
                    self.assertIn(f"token={REDACTED}", stderr_text)
                else:
                    self.assertNotIn("[DEBUG]", stderr_text)


class PipelineAndRuntimeProgressTests(unittest.TestCase):
    def setUp(self) -> None:
        self.addCleanup(setup_logging)

    def test_write_plaintext_stream_logs_throttled_segment_progress(self) -> None:
        key = bytes(range(16))
        iv = bytes(range(16, 32))
        init = build_init()
        raw_seg = build_segment([b'\x11' * 32], key=key, iv=iv)
        segments = [raw_seg for _ in range(14)]
        buf = io.StringIO()
        setup_logging(verbose=False, quiet=False, stream=buf)
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "track.m4a"
            with segment_progress_context(len(segments)):
                write_plaintext_stream(out_file, init, iter(segments), key, iv)
        lines = [line for line in buf.getvalue().splitlines() if 'segments:' in line]
        self.assertGreaterEqual(len(lines), 3)
        self.assertLessEqual(len(lines), 5)
        self.assertIn("14/14 (100%", lines[-1])

    def test_runtime_http_wrapper_logs_sanitized_requests_at_debug_only(self) -> None:
        url = "https://store.example.com/api?token=secret_tok&dsid=9988776655&item=42"
        http = _rt_tests.FakeHttp(lambda u, b, h, m: _rt_tests.FakeResponse(200, b"ok"))
        with tempfile.TemporaryDirectory() as tmp:
            rt = Runtime.create(Path(tmp), http=http)
            call = rt._http_callable()

            buf_info = io.StringIO()
            setup_logging(verbose=False, quiet=False, stream=buf_info)
            call(url, b"", {}, "GET")
            self.assertEqual(buf_info.getvalue().strip(), "")

            buf_dbg = io.StringIO()
            setup_logging(verbose=True, quiet=False, stream=buf_dbg)
            call(url, b"", {}, "GET")
            dbg = buf_dbg.getvalue()
            self.assertIn("HTTP GET", dbg)
            self.assertIn("-> 200", dbg)
            self.assertIn("item=42", dbg)
            self.assertNotIn("secret_tok", dbg)
            self.assertNotIn("9988776655", dbg)
            self.assertIn(f"token={REDACTED}", dbg)

    def test_runtime_run_emits_stage_progress_and_http_debug_logs(self) -> None:
        rt_test = _rt_tests.RuntimeTests('test_run_produces_plaintext')
        rt_test.setUp()
        try:
            buf_info = io.StringIO()
            setup_logging(verbose=False, quiet=False, stream=buf_info)
            rt_test.test_run_produces_plaintext()
            info_out = buf_info.getvalue()
            for marker in ("link:", "FPS certificate", "dispatch:", "master:", "media:", "ckc:", "segments:", "done:"):
                self.assertIn(marker, info_out)
            self.assertNotIn("[DEBUG]", info_out)

            (rt_test.state / "out.mp4").unlink(missing_ok=True)
            buf_dbg = io.StringIO()
            setup_logging(verbose=True, quiet=False, stream=buf_dbg)
            rt_test.test_run_produces_plaintext()
            dbg_out = buf_dbg.getvalue()
            self.assertIn("[DEBUG] HTTP ", dbg_out)

            (rt_test.state / "out.mp4").unlink(missing_ok=True)
            buf_quiet = io.StringIO()
            setup_logging(verbose=False, quiet=True, stream=buf_quiet)
            rt_test.test_run_produces_plaintext()
            self.assertEqual(buf_quiet.getvalue().strip(), "")
        finally:
            rt_test.tearDown()

    def test_runtime_login_and_provision_emit_stage_logs_without_secrets(self) -> None:
        rt_test = _rt_tests.RuntimeTests('test_login_always_uses_direct_even_with_main_device')
        rt_test.setUp()
        try:
            buf = io.StringIO()
            setup_logging(verbose=False, quiet=False, stream=buf)
            rt_test.test_login_always_uses_direct_even_with_main_device()
            text = buf.getvalue()
            self.assertIn("login: starting direct sign-in", text)
            self.assertIn("login: signing in to store", text)
            self.assertIn("login: session saved to", text)
            self.assertNotIn("secret-pass", text)
            self.assertNotIn("pw-token", text)
        finally:
            rt_test.tearDown()

        buf_dev = io.StringIO()
        setup_logging(verbose=False, quiet=False, stream=buf_dev)
        with tempfile.TemporaryDirectory() as tmp:
            rt = Runtime.create(Path(tmp), http=_rt_tests.FakeHttp(lambda *a: _rt_tests.FakeResponse(200, b'')))
            class _FakeProfile:
                storefront = "143441-1,29"
            class _FakeBackend:
                def provision(self, *args, **kwargs):
                    return None
            with patch.object(rt, 'backend', return_value=_FakeBackend()), patch.object(rt, 'device', return_value=_FakeProfile()):
                rt.provision_device("user@example.com")
        dev_text = buf_dev.getvalue()
        self.assertIn("device: provisioning new profile", dev_text)
        self.assertIn("device: profile ready", dev_text)
        self.assertNotIn("user@example.com", dev_text)


    def test_doctor_tls_report_handles_ssl_cert_error_without_reason_attr(self) -> None:
        import ssl
        from hiro import doctor

        err = ssl.SSLCertVerificationError('self-signed cert rejected')
        self.assertFalse(hasattr(err, 'reason'))
        with patch.object(doctor.socket, 'create_connection', side_effect=err):
            result = doctor.tls_report('gsa.example.com', timeout=1.0)
        self.assertFalse(result['verified'])
        self.assertIn('certificate:', result['error'])
        self.assertIn('self-signed cert rejected', result['error'])


    def test_loguru_tty_colorize_auto_and_literal_tag_safety(self) -> None:
        class _Stream:
            def __init__(self, tty: bool) -> None:
                self.buf = io.StringIO()
                self._tty = tty
            def write(self, data: str) -> int:
                return self.buf.write(data)
            def flush(self) -> None:
                return None
            def isatty(self) -> bool:
                return self._tty

        non_tty = _Stream(False)
        setup_logging(verbose=True, quiet=False, stream=non_tty)
        log = get_logger("ttytest")
        log.info("url https://api.example.com/p?token=secret999 payload={raw_braces}")
        plain = non_tty.buf.getvalue()
        self.assertNotIn("\x1b[", plain)
        self.assertNotIn("secret999", plain)
        self.assertIn(REDACTED, plain)
        self.assertIn("{raw_braces}", plain)

        tty = _Stream(True)
        setup_logging(verbose=False, quiet=False, stream=tty)
        log.info("stage: color check token=secret888")
        colored = tty.buf.getvalue()
        self.assertIn("\x1b[", colored)
        self.assertNotIn("secret888", colored)
        self.assertIn(REDACTED, colored)

    def test_loguru_bridges_stdlib_and_supports_brace_and_printf_formatting(self) -> None:
        import logging
        from hiro.log import format_error

        buf = io.StringIO()
        setup_logging(verbose=True, quiet=False, stream=buf)
        log = get_logger("fmt")
        log.info("brace: {} ({:.0f}ms)", "ok", 12.3)
        log.info("printf: %s (%d%%)", "ok", 100)
        logging.getLogger("hiro.stdlib_bridge").warning("Cookie: sid=topsecret; dsid=123456789012")
        out = buf.getvalue()
        self.assertIn("[hiro] brace: ok (12ms)", out)
        self.assertIn("[hiro] printf: ok (100%)", out)
        self.assertIn("[hiro] [WARN]", out)
        self.assertNotIn("topsecret", out)
        self.assertNotIn("123456789012", out)
        self.assertEqual(format_error("Missing config.", "run `hiro login`"), "Missing config. Next: run `hiro login`")


if __name__ == "__main__":
    unittest.main()
