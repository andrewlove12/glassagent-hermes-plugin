"""Settings sources: JSON file > Hermes plugin settings (ctx.get_config) > env (secrets)."""

import base64
import importlib
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent.parent
PKG_NAME = "glassagent_push_src_under_test"
if PKG_NAME not in sys.modules:
    spec = importlib.util.spec_from_file_location(
        PKG_NAME, PLUGIN_DIR / "__init__.py", submodule_search_locations=[str(PLUGIN_DIR)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[PKG_NAME] = mod
    spec.loader.exec_module(mod)
CFG = importlib.import_module(PKG_NAME + "._config")

KEY_B64 = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
ENV_NAMES = ("GLASSAGENT_PUSH_CONFIG", "GLASSAGENT_PUSH_SENDER_SECRET",
             "GLASSAGENT_PUSH_ENCRYPTION_KEY", "HERMES_HOME")


class SettingsSourceTests(unittest.TestCase):
    def setUp(self):
        self._saved = {k: os.environ.get(k) for k in ENV_NAMES}
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["GLASSAGENT_PUSH_CONFIG"] = str(Path(self.tmp.name) / "missing.json")
        for k in ENV_NAMES[1:]:
            os.environ.pop(k, None)
        self.settings = {}
        CFG.set_settings_source(lambda key, default=None: self.settings.get(key, default))

    def tearDown(self):
        CFG.set_settings_source(None)
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def test_nothing_configured_is_inert(self):
        self.assertIsNone(CFG.load_settings())

    def test_settings_plus_env_secrets_configure_plugin(self):
        self.settings = {"relay_url": "https://push.example.com/", "sender_id": "sid",
                         "glassagent.push.mutes": ["ABC", ""]}
        os.environ["GLASSAGENT_PUSH_SENDER_SECRET"] = "sec"
        os.environ["GLASSAGENT_PUSH_ENCRYPTION_KEY"] = KEY_B64
        s = CFG.load_settings()
        self.assertIsNotNone(s)
        self.assertEqual(s.relay_url, "https://push.example.com")
        self.assertEqual(s.sender_id, "sid")
        self.assertEqual(s.sender_secret, "sec")
        self.assertEqual(len(s.key), 32)
        self.assertEqual(s.mutes, frozenset({"abc"}))

    def test_missing_secret_is_inert(self):
        self.settings = {"relay_url": "https://push.example.com", "sender_id": "sid"}
        os.environ["GLASSAGENT_PUSH_ENCRYPTION_KEY"] = KEY_B64
        self.assertIsNone(CFG.load_settings())

    def test_json_file_wins_over_settings(self):
        path = Path(self.tmp.name) / "cfg.json"
        path.write_text('{"relay_url": "https://file.example.com", "sender_id": "fsid", '
                        '"sender_secret": "fsec", "encryption_key": "%s"}' % KEY_B64)
        os.environ["GLASSAGENT_PUSH_CONFIG"] = str(path)
        self.settings = {"relay_url": "https://settings.example.com", "sender_id": "ssid"}
        s = CFG.load_settings()
        self.assertEqual(s.relay_url, "https://file.example.com")
        self.assertEqual(s.sender_id, "fsid")

    def test_settings_getter_errors_are_ignored(self):
        def boom(key, default=None):
            raise RuntimeError("gateway down")
        CFG.set_settings_source(boom)
        os.environ["GLASSAGENT_PUSH_SENDER_SECRET"] = "sec"
        os.environ["GLASSAGENT_PUSH_ENCRYPTION_KEY"] = KEY_B64
        self.assertIsNone(CFG.load_settings())

    def test_dotenv_secret_read_at_call_time(self):
        import types
        self.settings = {"relay_url": "https://push.example.com", "sender_id": "sid"}
        env = {"GLASSAGENT_PUSH_SENDER_SECRET": "from-file", "GLASSAGENT_PUSH_ENCRYPTION_KEY": KEY_B64}
        fake = types.ModuleType("hermes_cli.config")
        fake.load_env = lambda: dict(env)
        pkg = types.ModuleType("hermes_cli")
        saved = {k: sys.modules.get(k) for k in ("hermes_cli", "hermes_cli.config")}
        sys.modules["hermes_cli"], sys.modules["hermes_cli.config"] = pkg, fake
        try:
            os.environ["GLASSAGENT_PUSH_SENDER_SECRET"] = "stale-process-env"
            s = CFG.load_settings()
            self.assertEqual(s.sender_secret, "from-file")  # .env wins over a stale os.environ copy
            env["GLASSAGENT_PUSH_SENDER_SECRET"] = "rotated"
            self.assertEqual(CFG.load_settings().sender_secret, "rotated")  # no restart needed
        finally:
            for k, v in saved.items():
                if v is None: sys.modules.pop(k, None)
                else: sys.modules[k] = v

    def test_dotenv_unavailable_falls_back_to_environ(self):
        self.settings = {"relay_url": "https://push.example.com", "sender_id": "sid"}
        os.environ["GLASSAGENT_PUSH_SENDER_SECRET"] = "sec"
        os.environ["GLASSAGENT_PUSH_ENCRYPTION_KEY"] = KEY_B64
        self.assertEqual(CFG.load_settings().sender_secret, "sec")

    def test_insecure_settings_url_rejected(self):
        self.settings = {"relay_url": "http://push.example.com", "sender_id": "sid"}
        os.environ["GLASSAGENT_PUSH_SENDER_SECRET"] = "sec"
        os.environ["GLASSAGENT_PUSH_ENCRYPTION_KEY"] = KEY_B64
        self.assertIsNone(CFG.load_settings())


if __name__ == "__main__":
    unittest.main()
