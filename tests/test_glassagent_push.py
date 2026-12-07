"""Tests for the glassagent-push plugin. Run: python3 -m unittest discover -s tests -v

Keys and secrets below are FAKE TEST ONLY values. The relay is a real HTTP server bound to
127.0.0.1 (no network egress). Set GLASSAGENT_REGEN_VECTORS=1 to rewrite test-vectors.json.
"""

import base64
import hashlib
import importlib
import importlib.util
import json
import logging
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent.parent
VECTORS_PATH = PLUGIN_DIR / "test-vectors.json"
PKG_NAME = "glassagent_push_under_test"


def _load_package():
    if PKG_NAME in sys.modules:
        return sys.modules[PKG_NAME]
    spec = importlib.util.spec_from_file_location(
        PKG_NAME, PLUGIN_DIR / "__init__.py", submodule_search_locations=[str(PLUGIN_DIR)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[PKG_NAME] = mod
    spec.loader.exec_module(mod)
    return mod


PKG = _load_package()
CRYPTO = importlib.import_module(PKG_NAME + "._crypto")
ENV = importlib.import_module(PKG_NAME + "._envelope")
CFG = importlib.import_module(PKG_NAME + "._config")
SND = importlib.import_module(PKG_NAME + "._sender")

# TEST ONLY: fixed fake per-pairing key (bytes 0x40..0x5f). Not a real secret.
TEST_KEY = bytes(range(0x40, 0x60))
TEST_KEY_B64 = base64.urlsafe_b64encode(TEST_KEY).rstrip(b"=").decode("ascii")
TEST_SENDER_ID = "test-sender"
TEST_SENDER_SECRET = "TEST-ONLY-not-a-secret-0001"


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class Relay:
    """Local HTTP relay stub: records POSTs; optional status script; '/hang' prefix sleeps."""

    def __init__(self, statuses=None):
        self.requests = []
        self.statuses = list(statuses or [])
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                with outer.lock:
                    outer.requests.append({
                        "path": self.path,
                        "auth": self.headers.get("Authorization"),
                        "body": json.loads(body.decode("utf-8") or "{}"),
                    })
                    status = outer.statuses.pop(0) if outer.statuses else 200
                if self.path.startswith("/hang"):
                    time.sleep(4.5)
                try:
                    self.send_response(status)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                except OSError:
                    pass

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def base(self, prefix=""):
        return "http://127.0.0.1:%d%s" % (self.port, prefix)

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def hook_kwargs(**over):
    base = dict(
        session_id="sess-1", task_id="task-1", turn_id="turn-1",
        user_message="Hello there", assistant_response="**Done**: wrote the report.",
        conversation_history=[], model="test-model", platform="cli",
        side_question_token=None, review_signals=None,
    )
    base.update(over)
    return base


class PluginTestCase(unittest.TestCase):
    def setUp(self):
        self._saved_env = {k: os.environ.get(k) for k in ("HERMES_HOME", "GLASSAGENT_PUSH_CONFIG")}
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "profiles" / "work"
        self.home.mkdir(parents=True)
        os.environ["HERMES_HOME"] = str(self.home)
        os.environ["GLASSAGENT_PUSH_CONFIG"] = str(Path(self.tmp.name) / "glassagent-push.json")
        PKG.SENDER = SND.PushSender(timeout=3.0, retry_delay=(0.01, 0.02))
        self.relays = []

    def tearDown(self):
        for r in self.relays:
            r.close()
        self.tmp.cleanup()
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def relay(self, statuses=None):
        r = Relay(statuses)
        self.relays.append(r)
        return r

    def configure(self, relay_url, mutes=(), key_b64=TEST_KEY_B64):
        data = {"relay_url": relay_url, "sender_id": TEST_SENDER_ID,
                "sender_secret": TEST_SENDER_SECRET, "encryption_key": key_b64,
                "glassagent.push.mutes": list(mutes)}
        path = Path(os.environ["GLASSAGENT_PUSH_CONFIG"])
        path.write_text(json.dumps(data), encoding="utf-8")
        if os.name == "posix":
            os.chmod(path, 0o600)

    def fire(self, **over):
        PKG._on_post_llm_call(**hook_kwargs(**over))


class RegistrationTests(unittest.TestCase):
    def test_register_hooks_post_llm_call(self):
        calls = []

        class Ctx:
            def register_hook(self, name, cb):
                calls.append((name, cb))

        PKG.register(Ctx())
        self.assertEqual([c[0] for c in calls], ["post_llm_call"])
        self.assertIs(calls[0][1], PKG._on_post_llm_call)

    def test_manifest_declares_hook(self):
        text = (PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8")
        self.assertIn("name: glassagent-push", text)
        self.assertIn("- post_llm_call", text)


class CryptoTests(unittest.TestCase):
    # RFC 8439 section 2.3.2 (ChaCha20 block function)
    def test_chacha20_block_rfc8439(self):
        key = bytes(range(32))
        nonce = bytes.fromhex("000000090000004a00000000")
        block = CRYPTO.chacha20_block(key, 1, nonce)
        self.assertEqual(block[:16].hex(), "10f1e7e4d13b5915500fdd1fa32071c4")

    # RFC 8439 section 2.5.2 (Poly1305)
    def test_poly1305_rfc8439(self):
        key = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        tag = CRYPTO.poly1305_mac(b"Cryptographic Forum Research Group", key)
        self.assertEqual(tag.hex(), "a8061dc1305136c6c22b8baf0c0127a9")

    # RFC 8439 section 2.8.2 (AEAD)
    def test_aead_pure_rfc8439(self):
        key = bytes(range(0x80, 0xA0))
        nonce = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
              b"for the future, sunscreen would be it.")
        sealed = CRYPTO.seal_pure(key, nonce, pt, aad)
        self.assertEqual(sealed[-16:].hex(), "1ae10b594f09e26a7e902ecbd0600691")
        self.assertTrue(sealed.hex().startswith("d31a8d34648e60db"))
        self.assertEqual(CRYPTO.open_pure(key, nonce, sealed, aad), pt)

    def test_backend_matches_pure_python_when_available(self):
        if CRYPTO._CryptoAEAD is None:
            self.skipTest("cryptography not installed; pure-python path already covered")
        key = bytes(range(0x80, 0xA0))
        nonce = bytes.fromhex("070000004041424344454647")
        for n in (0, 1, 15, 16, 17, 63, 64, 65, 300):
            pt = bytes((i * 7) & 0xFF for i in range(n))
            self.assertEqual(CRYPTO.seal(key, nonce, pt, b"aad"),
                             CRYPTO.seal_pure(key, nonce, pt, b"aad"))

    def test_tamper_and_wrong_aad_fail(self):
        nonce = bytes(12)
        sealed = CRYPTO.seal_pure(TEST_KEY, nonce, b"hello", b"aad")
        with self.assertRaises(ValueError):
            CRYPTO.open_pure(TEST_KEY, nonce, sealed, b"other")
        with self.assertRaises(ValueError):
            CRYPTO.open_pure(TEST_KEY, nonce, sealed[:-1] + bytes([sealed[-1] ^ 1]), b"aad")
        with self.assertRaises(ValueError):
            CRYPTO.open_(TEST_KEY, nonce, sealed, b"other")

    def test_bad_lengths_rejected(self):
        with self.assertRaises(ValueError):
            CRYPTO.seal(b"short", bytes(12), b"x")
        with self.assertRaises(ValueError):
            CRYPTO.seal(TEST_KEY, bytes(8), b"x")


class EnvelopeTests(unittest.TestCase):
    def test_thread_id_is_sha256_prefix_hex(self):
        expect = hashlib.sha256(b"work|sess-1").digest()[:16].hex()
        self.assertEqual(ENV.thread_id("work", "sess-1"), expect)
        self.assertEqual(len(expect), 32)

    def test_round_trip_and_aad_binding(self):
        thread = ENV.thread_id("work", "sess-1")
        payload = ENV.make_payload("sess-1", "work", "Hello", "Done.", 1767700000)
        env = ENV.seal_envelope(TEST_KEY, payload, thread)
        self.assertEqual(ENV.open_envelope(TEST_KEY, env, thread), payload)
        self.assertRaises(ValueError, ENV.open_envelope, TEST_KEY, env, ENV.thread_id("work", "sess-2"))
        self.assertRaises(ValueError, ENV.open_envelope, bytes(32), env, thread)

    def test_random_nonce_by_default(self):
        thread = ENV.thread_id("work", "s")
        payload = ENV.make_payload("s", "work", "t", "p", 1)
        a = ENV.b64url_decode(ENV.seal_envelope(TEST_KEY, payload, thread))[:12]
        b = ENV.b64url_decode(ENV.seal_envelope(TEST_KEY, payload, thread))[:12]
        self.assertNotEqual(a, b)

    def test_envelope_size_limit(self):
        payload = ENV.make_payload("s", "work", "t", "x" * 5000, 1)
        with self.assertRaises(ValueError):
            ENV.seal_envelope(TEST_KEY, payload, ENV.thread_id("work", "s"))


class SanitizeTests(unittest.TestCase):
    def test_markdown_stripped(self):
        out = ENV.sanitize_preview("## Title\n**Bold** and *it* and `code` and ~~gone~~\n- item one\n> quoted")
        self.assertEqual(out, "Title Bold and it and code and gone item one quoted")

    def test_links_keep_text_drop_url_and_query(self):
        out = ENV.sanitize_preview("see [docs](https://ex.com/a?token=ZZZ#frag) now")
        self.assertEqual(out, "see docs now")

    def test_bare_url_drops_query_and_fragment(self):
        out = ENV.sanitize_preview("open https://ex.com/a/b?session=ABC#x please")
        self.assertEqual(out, "open https://ex.com/a/b please")

    def test_media_lines_removed(self):
        out = ENV.sanitize_preview("Here it is.\nMEDIA: /Users/alex/out/pic.png\nDone")
        self.assertEqual(out, "Here it is. Done")

    def test_windows_and_posix_paths_removed(self):
        text = (r"Saved C:\Users\alex\notes.txt and D:/data/x.csv then "
                r"/Users/alex/Developer/app/main.swift plus ~/Library/x and /tmp/build/out.log ok")
        out = ENV.sanitize_preview(text)
        for bad in ("Users", "alex", "Developer", "Library", "/tmp", "D:/", "C:\\"):
            self.assertNotIn(bad, out)
        self.assertTrue(out.startswith("Saved"))
        self.assertTrue(out.endswith("ok"))

    def test_length_capped_at_160(self):
        out = ENV.sanitize_preview("word " * 500)
        self.assertLessEqual(len(out), 160)
        self.assertGreater(len(out), 100)

    def test_code_fence_lines_dropped_content_kept(self):
        out = ENV.sanitize_preview("```python\nprint(1)\n```\nafter")
        self.assertEqual(out, "print(1) after")

    def test_snake_case_survives(self):
        self.assertEqual(ENV.sanitize_preview("set my_var_name now"), "set my_var_name now")

    def test_silent_markers(self):
        for t in ("[SILENT]", " NO_REPLY ", "`NO_REPLY`", "[SILENT] nothing to add"):
            self.assertTrue(ENV.is_silent_reply(t), t)
        self.assertFalse(ENV.is_silent_reply("I will not reply"))


class HookTests(PluginTestCase):
    def test_final_reply_posts_exactly_one_decryptable_envelope(self):
        relay = self.relay()
        self.configure(relay.base("/relay"))
        self.fire()
        self.assertTrue(PKG.SENDER.flush(10))
        self.assertEqual(len(relay.requests), 1)
        req = relay.requests[0]
        self.assertEqual(req["path"], "/relay/v1/push")
        self.assertEqual(req["auth"], "Bearer %s.%s" % (TEST_SENDER_ID, TEST_SENDER_SECRET))
        body = req["body"]
        self.assertEqual(set(body), {"thread", "collapse", "envelope"})
        thread = ENV.thread_id("work", "sess-1")
        self.assertEqual(body["thread"], thread)
        self.assertEqual(body["collapse"], thread)
        self.assertLessEqual(len(body["envelope"]), 2048)
        plain = ENV.open_envelope(TEST_KEY, body["envelope"], thread)
        self.assertEqual(set(plain), {"v", "session_id", "profile", "title", "preview", "ts"})
        self.assertEqual(plain["v"], 1)
        self.assertEqual(plain["session_id"], "sess-1")
        self.assertEqual(plain["profile"], "work")
        self.assertEqual(plain["title"], "Hello there")
        self.assertEqual(plain["preview"], "Done: wrote the report.")
        self.assertLess(abs(plain["ts"] - time.time()), 120)
        with self.assertRaises(ValueError):
            ENV.open_envelope(TEST_KEY, body["envelope"], ENV.thread_id("work", "other"))

    def test_skipped_turns_post_nothing(self):
        relay = self.relay()
        self.configure(relay.base())
        cases = {
            "subagent platform": dict(platform="subagent"),
            "subagent parent": dict(parent_session_id="parent-1"),
            "interrupted": dict(interrupted=True),
            "not completed": dict(completed=False),
            "empty": dict(assistant_response=""),
            "whitespace": dict(assistant_response=" \n\t "),
            "none": dict(assistant_response=None),
            "silent": dict(assistant_response="[SILENT]"),
            "no_reply": dict(assistant_response="NO_REPLY"),
            "media only": dict(assistant_response="MEDIA: /Users/alex/a.png"),
            "no session": dict(session_id=""),
        }
        for label, over in cases.items():
            with self.subTest(label):
                self.fire(**over)
                self.assertTrue(PKG.SENDER.flush(5))
        self.assertEqual(relay.requests, [])

    def test_muted_thread_and_session_skipped(self):
        relay = self.relay()
        thread = ENV.thread_id("work", "sess-1")
        self.configure(relay.base(), mutes=[thread])
        self.fire()
        self.configure(relay.base(), mutes=["sess-1"])
        self.fire()
        self.assertTrue(PKG.SENDER.flush(5))
        self.assertEqual(relay.requests, [])
        self.configure(relay.base(), mutes=[ENV.thread_id("work", "sess-2")])
        self.fire()
        self.assertTrue(PKG.SENDER.flush(5))
        self.assertEqual(len(relay.requests), 1)

    def test_unconfigured_is_inert(self):
        relay = self.relay()
        self.fire()  # no config file at all
        self.assertTrue(PKG.SENDER.flush(2))
        bad_configs = [
            dict(relay_url=relay.base(), sender_id=TEST_SENDER_ID, sender_secret=TEST_SENDER_SECRET,
                 encryption_key=b64url(b"short")),
            dict(relay_url="http://example.com/relay", sender_id=TEST_SENDER_ID,
                 sender_secret=TEST_SENDER_SECRET, encryption_key=TEST_KEY_B64),
            dict(relay_url=relay.base(), sender_id="bad.id", sender_secret=TEST_SENDER_SECRET,
                 encryption_key=TEST_KEY_B64),
            dict(relay_url=relay.base(), sender_id=TEST_SENDER_ID, sender_secret="",
                 encryption_key=TEST_KEY_B64),
        ]
        for cfg in bad_configs:
            Path(os.environ["GLASSAGENT_PUSH_CONFIG"]).write_text(json.dumps(cfg), encoding="utf-8")
            self.fire()
        Path(os.environ["GLASSAGENT_PUSH_CONFIG"]).write_text("{not json", encoding="utf-8")
        self.fire()
        self.assertTrue(PKG.SENDER.flush(2))
        self.assertEqual(relay.requests, [])

    def test_relay_refused_does_not_block_or_raise(self):
        self.configure("http://127.0.0.1:9/relay")
        start = time.perf_counter()
        self.fire()
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 0.05, "hook took %.1f ms" % (elapsed * 1000))
        self.assertTrue(PKG.SENDER.flush(10))

    def test_relay_timeout_does_not_block_or_raise(self):
        relay = self.relay()
        self.configure(relay.base("/hang"))
        start = time.perf_counter()
        self.fire()
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 0.05, "hook took %.1f ms" % (elapsed * 1000))
        self.assertTrue(PKG.SENDER.flush(20))
        self.assertLessEqual(len(relay.requests), 2)  # one attempt + one retry, never more

    def test_retry_once_on_5xx_then_success(self):
        relay = self.relay(statuses=[503])
        self.configure(relay.base())
        self.fire()
        self.assertTrue(PKG.SENDER.flush(10))
        self.assertEqual(len(relay.requests), 2)
        self.assertEqual(relay.requests[0]["body"], relay.requests[1]["body"])

    def test_no_retry_on_4xx(self):
        relay = self.relay(statuses=[401])
        self.configure(relay.base())
        self.fire()
        self.assertTrue(PKG.SENDER.flush(10))
        self.assertEqual(len(relay.requests), 1)

    def test_hook_never_raises_on_odd_payloads(self):
        self.configure("http://127.0.0.1:9/x")
        PKG._on_post_llm_call()
        PKG._on_post_llm_call(assistant_response=object(), session_id=None)
        PKG._on_post_llm_call(assistant_response="ok", session_id="s", user_message=["weird"])
        self.assertTrue(PKG.SENDER.flush(10))

    def test_secrets_not_logged(self):
        records = []

        class Grab(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        handler = Grab(level=logging.DEBUG)
        logging.getLogger("glassagent_push").addHandler(handler)
        logging.getLogger("glassagent_push").setLevel(logging.DEBUG)
        try:
            relay = self.relay(statuses=[500, 500])
            self.configure(relay.base())
            self.fire()
            PKG.SENDER.flush(10)
            text = "\n".join(records)
            self.assertNotIn(TEST_SENDER_SECRET, text)
            self.assertNotIn(TEST_KEY_B64, text)
            self.assertNotIn(relay.requests[0]["body"]["envelope"], text)
        finally:
            logging.getLogger("glassagent_push").removeHandler(handler)


class SenderQueueTests(unittest.TestCase):
    def test_bounded_queue_drops_oldest_and_never_blocks(self):
        gate = threading.Event()
        delivered = []

        class Blocking(SND.PushSender):
            def _deliver(self, url, auth, data):
                gate.wait(5)
                delivered.append(url)

        sender = Blocking(max_queue=2)
        t0 = time.perf_counter()
        for i in range(5):
            sender.submit("http://127.0.0.1:1/%d" % i, "a", {"i": i})
        self.assertLess(time.perf_counter() - t0, 0.05)
        self.assertGreaterEqual(sender.dropped, 2)
        gate.set()
        self.assertTrue(sender.flush(5))
        self.assertEqual(len(delivered) + sender.dropped, 5)


class PreviewConfigTests(PluginTestCase):
    def test_profile_name_from_home_layout(self):
        self.assertEqual(CFG.profile_name(Path("/x/hermes/profiles/work")), "work")
        self.assertEqual(CFG.profile_name(Path("/x/hermes")), "default")

    def test_default_config_location_under_hermes_home(self):
        os.environ.pop("GLASSAGENT_PUSH_CONFIG", None)
        self.assertEqual(CFG.config_path(),
                         self.home / "plugin-data" / "glassagent-push" / "glassagent-push.json")

    def test_mutes_normalized(self):
        self.configure(self.relay().base(), mutes=["  ABCDEF  ", "", 7])
        s = CFG.load_settings()
        self.assertEqual(s.mutes, frozenset({"abcdef"}))
        self.assertNotIn(TEST_SENDER_SECRET, repr(s))


class TestVectorFileTests(unittest.TestCase):
    """Writes/checks test-vectors.json: fixed FAKE key and nonce, for the Swift decryptor."""

    def build_cases(self):
        cases = []
        specs = [
            ("plain reply", "work", "sess-1", "Hello there", "Done: wrote the report.",
             bytes(range(12)), 1767700000),
            ("unicode and long preview", "default", "sess-unicode", "Ünïcode ✓",
             ("Résumé: naïve café ✓ " * 12)[:160].rstrip(), bytes(range(0xA0, 0xAC)), 1767700123),
        ]
        for name, profile, session_id, title, preview, nonce, ts in specs:
            thread = ENV.thread_id(profile, session_id)
            payload = ENV.make_payload(session_id, profile, title, preview, ts)
            plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
            envelope = ENV.seal_envelope(TEST_KEY, payload, thread, nonce=nonce)
            cases.append({
                "name": name,
                "fixture_b64url": TEST_KEY_B64,
                "nonce_hex": nonce.hex(),
                "thread": thread,
                "aad_utf8": ENV.AAD_PREFIX + thread,
                "plaintext_utf8": plaintext,
                "envelope": envelope,
            })
        return cases

    def test_vectors_round_trip_and_file_current(self):
        cases = self.build_cases()
        doc = {
            "_comment": "TEST ONLY. Fixed fake fixture material/nonce from tests/test_glassagent_push.py. "
                        "Regenerate with GLASSAGENT_REGEN_VECTORS=1.",
            "cases": cases,
        }
        for case in cases:
            key = ENV.b64url_decode(case["fixture_b64url"])
            nonce = bytes.fromhex(case["nonce_hex"])
            self.assertEqual(ENV.b64url_decode(case["envelope"])[:12], nonce)
            self.assertEqual(ENV.open_envelope(key, case["envelope"], case["thread"]),
                             json.loads(case["plaintext_utf8"]))
            with self.assertRaises(ValueError):
                ENV.open_envelope(key, case["envelope"], "0" * 32)
        if os.environ.get("GLASSAGENT_REGEN_VECTORS") == "1" or not VECTORS_PATH.exists():
            VECTORS_PATH.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n",
                                    encoding="utf-8")
        committed = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(committed["cases"], cases,
                         "test-vectors.json is stale; run with GLASSAGENT_REGEN_VECTORS=1")


if __name__ == "__main__":
    unittest.main()


class CronTurnsAreNotPushed(unittest.TestCase):
    def test_cron_platform_skipped(self):
        self.assertEqual(PKG._skip_reason({"platform": "cron"}, "Job output"), "cron")

    def test_cron_prompt_prefix_skipped(self):
        self.assertEqual(PKG._skip_reason(
            {"platform": "", "user_message": "[IMPORTANT: You are running as a scheduled cron job. x"}, "Out"), "cron")

    def test_normal_reply_not_skipped(self):
        self.assertIsNone(PKG._skip_reason({"platform": "tui", "user_message": "hi"}, "Hello"))
