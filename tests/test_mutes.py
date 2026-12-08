"""Mute keys for glassagent-push 0.1.3: ``session:<id>`` and ``bot:<profile>`` (exact match).

Run: python3 -m unittest discover -s tests -v
Fixture values are FAKE TEST ONLY. The HTTP sender is replaced by a recorder; no network is used.
"""

import importlib
import importlib.util
import json
import logging
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PLUGIN_DIR = Path(__file__).resolve().parent.parent
PKG_NAME = "glassagent_push_mutes_under_test"
if PKG_NAME not in sys.modules:
    _spec = importlib.util.spec_from_file_location(
        PKG_NAME, PLUGIN_DIR / "__init__.py", submodule_search_locations=[str(PLUGIN_DIR)])
    _mod = importlib.util.module_from_spec(_spec)
    sys.modules[PKG_NAME] = _mod
    _spec.loader.exec_module(_mod)
PKG = sys.modules[PKG_NAME]
CFG = importlib.import_module(PKG_NAME + "._config")

KEY_B64 = "A" * 43  # 32 zero bytes, fake
RELAY = "https://relay.example.com"
TEXT = "Final answer text for the mute tests."


def hook_kwargs(**over):
    base = dict(session_id="sess-1", user_message="hi", assistant_response=TEXT, platform="cli",
                completed=True, interrupted=False)
    base.update(over)
    return base


class MuteTestCase(unittest.TestCase):
    def setUp(self):
        self._saved = {k: os.environ.get(k) for k in ("HERMES_HOME", "GLASSAGENT_PUSH_CONFIG")}
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Path(self.tmp.name) / "glassagent-push.json"
        os.environ["GLASSAGENT_PUSH_CONFIG"] = str(self.cfg)
        self.set_profile("work")
        self.submit = mock.Mock(return_value=None)
        self.patch = mock.patch.object(PKG.SENDER, "submit", self.submit)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def set_profile(self, name):
        home = Path(self.tmp.name) / "profiles" / name
        home.mkdir(parents=True, exist_ok=True)
        os.environ["HERMES_HOME"] = str(home)

    def configure(self, mutes):
        data = {"relay_url": RELAY, "sender_id": "sender-fixture", "sender_secret": "secret-fixture",
                "encryption_key": KEY_B64}
        if mutes is not None:
            data["glassagent.push.mutes"] = mutes
        self.cfg.write_text(json.dumps(data), encoding="utf-8")
        if os.name == "posix":
            os.chmod(self.cfg, 0o600)

    def fire(self, **over):
        PKG._on_post_llm_call(**hook_kwargs(**over))

    def assert_sent(self):
        self.submit.assert_called_once()

    def assert_not_sent(self):
        self.submit.assert_not_called()


class MutedSessionAndBotTests(MuteTestCase):
    def test_muted_session_key_skips_relay(self):
        self.configure(["session:sess-1"])
        self.fire()
        self.assert_not_sent()

    def test_muted_bot_key_skips_relay(self):
        self.configure(["bot:work"])
        self.fire()
        self.assert_not_sent()

    def test_unmuted_when_both_lists_non_matching(self):
        self.configure(["session:other-sess", "bot:elsewhere"])
        self.fire()
        self.assert_sent()

    def test_bot_key_matches_only_its_own_profile(self):
        self.configure(["bot:work"])
        self.set_profile("personal")
        self.fire()
        self.assert_sent()

    def test_session_key_is_exact_not_prefix(self):
        self.configure(["session:sess"])
        self.fire()
        self.assert_sent()

    def test_mute_reason_logged_at_debug_without_text(self):
        self.configure(["session:sess-1"])
        with self.assertLogs("glassagent_push", level="DEBUG") as cm:
            self.fire()
        joined = "\n".join(cm.output)
        self.assertIn("muted", joined)
        self.assertNotIn(TEXT, joined)
        self.assertNotIn("sess-1", joined)
        self.assertNotIn("sender-fixture", joined)

    def test_muted_turn_does_not_call_sender_even_with_sender_error(self):
        self.configure(["bot:work"])
        self.submit.side_effect = AssertionError("sender must not be called")
        PKG._on_post_llm_call(**hook_kwargs())  # must not raise, must not submit
        self.assert_not_sent()


class MalformedMuteListTests(MuteTestCase):
    def test_empty_list_mutes_nothing(self):
        self.configure([])
        self.fire()
        self.assert_sent()

    def test_missing_key_mutes_nothing(self):
        self.configure(None)
        self.fire()
        self.assert_sent()

    def test_string_instead_of_list_mutes_nothing(self):
        self.configure("session:sess-1")
        self.fire()
        self.assert_sent()

    def test_string_bot_key_instead_of_list_mutes_nothing(self):
        self.configure("bot:work")
        self.fire()
        self.assert_sent()

    def test_null_and_dict_values_mute_nothing(self):
        for value in (None, {"bot": "work"}, 0, True):
            with self.subTest(value=value):
                self.submit.reset_mock()
                self.configure(value)
                self.fire()
                self.assert_sent()

    def test_non_string_items_ignored_and_valid_items_still_work(self):
        self.configure([7, None, ["bot:work"], {"k": 1}, 1.5, True])
        self.fire()
        self.assert_sent()
        self.submit.reset_mock()
        self.configure([7, None, "bot:work"])
        self.fire()
        self.assert_not_sent()

    def test_settings_mutes_are_a_frozenset_of_strings_only(self):
        self.configure([7, None, "", "  Bot:Work  ", "session:X"])
        settings = CFG.load_settings()
        self.assertIsNotNone(settings)
        self.assertEqual(settings.mutes, frozenset({"bot:work", "session:x"}))



class MuteCapTests(MuteTestCase):
    """Condition 3 from @cybersecurity-local: at most 1000 entries, 256 chars each."""

    def test_only_first_1000_entries_are_read(self):
        filler = ["session:filler-%d" % i for i in range(CFG.MAX_MUTES)]
        self.configure(filler + ["bot:work"])  # entry 1001 is ignored
        self.fire()
        self.assert_sent()
        self.submit.reset_mock()
        self.configure(filler[:-1] + ["bot:work"])  # entry 1000 still counts
        self.fire()
        self.assert_not_sent()

    def test_entries_longer_than_256_chars_are_dropped(self):
        long_key = "session:" + "x" * CFG.MAX_MUTE_LEN
        self.configure([long_key])
        settings = CFG.load_settings()
        self.assertEqual(settings.mutes, frozenset())
        self.fire(session_id="x" * CFG.MAX_MUTE_LEN)
        self.assert_sent()

    def test_cap_keeps_other_settings_usable(self):
        self.configure(["session:a"] * 5000)
        settings = CFG.load_settings()
        self.assertIsNotNone(settings)
        self.assertEqual(settings.relay_url.rstrip("/"), RELAY)
        self.assertEqual(settings.mutes, frozenset({"session:a"}))


class IsMutedUnitTests(unittest.TestCase):
    def test_manifest_version_is_0_1_3(self):
        text = (PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8")
        self.assertIn('version: "0.1.3"', text)
        self.assertIn("## Muted chats (0.1.3)", (PLUGIN_DIR / "README.md").read_text(encoding="utf-8"))

    def test_empty_set_never_mutes(self):
        self.assertFalse(PKG.is_muted(frozenset(), "sess-1", "work"))

    def test_exact_keys(self):
        self.assertTrue(PKG.is_muted(frozenset({"session:sess-1"}), "sess-1", "work"))
        self.assertTrue(PKG.is_muted(frozenset({"bot:work"}), "sess-1", "work"))
        self.assertFalse(PKG.is_muted(frozenset({"bot:work"}), "sess-1", "default"))
        self.assertFalse(PKG.is_muted(frozenset({"session:sess-10"}), "sess-1", "work"))


if __name__ == "__main__":
    unittest.main()
