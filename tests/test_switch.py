"""Switching from Open Minis or rootshell (switch.py): their file opened with
its password, everything checked before anything changes, the files put in
place of this store's (IPA paths made this store's, setup done), a file in
a-Shell's folder found and deleted once it worked, and the page's route.

With SWITCH_FILE=<a file made by BariStore 1.2.4 (rootshell) or 1.1.3 (Open
Minis), Options › Switch to a-Shell> and SWITCH_PASSWORD=<its password>, that
file is opened and checked too.

    python3 -I tests/test_switch.py"""

import base64
import hashlib
import http.client
import json
import os
import plistlib
import socket
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from baristore import app as app_mod, crypto, install, state, switch, web  # noqa: E402
from baristore.pairing import identity  # noqa: E402

PASSWORD = "Çok güçlü şifre 2026"


def seal(payload, password=PASSWORD, iterations=switch.ITERATIONS[0], fmt=1):
    """A switch file as switch.rs makes one."""
    salt, nonce = os.urandom(16), os.urandom(12)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations, 32)
    data = AESGCM(key).encrypt(nonce, json.dumps(payload).encode(), switch.AAD)
    b64 = lambda b: base64.b64encode(b).decode()
    return json.dumps({"baristore_switch": fmt, "kdf": "pbkdf2-sha256", "iterations": iterations,
                       "salt": b64(salt), "nonce": b64(nonce), "data": b64(data)})


def old_home():
    """What BariStore 1.2.4 on rootshell keeps, by name (its writers' formats)."""
    record = identity.PairingRecord(identity.HostIdentity.generate(),
                                    identity.Peer("00008110-001A2C3E0E91801E", "PEER-ID", "Test iPhone", "iPhone14,5",
                                                  b"\x03" * 16, b"\x05" * 32))
    account = {"email": "switch@example.com", "adsid": "000123", "GsIdmsToken": "t", "sk": b"\x07" * 32, "c": b"\x09" * 16,
               "firstName": "A", "lastName": "B", "xcodeToken": "x", "xcodeExpiry": 0}
    _, key_pem, _ = helpers.identity()
    from cryptography.hazmat.primitives import serialization
    with open(key_pem, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), None, crypto.BACKEND)
    installed = [{"bundle_id": "com.example.a.TEAM", "original_id": "com.example.a", "name": "A", "version": "1",
                  "source_url": "", "ipa_path": "/.baristore/ipas/0123abcd.ipa", "team": "TEAM", "expires": 1,
                  "installed_at": 1, "options": {"remove_extensions": False, "increased_memory": True, "icon": ""},
                  "icon_url": "ipa:0123abcd.ipa", "ids": {"A.app": "com.example.a.TEAM"}, "increased_memory": True,
                  "kind": "", "cert_serial": "5A3F"}]
    files = {"account.plist": plistlib.dumps(account), "pairing.plist": record.to_xml(),
             "signing-key.der": crypto.rsa_to_der(key), "team": b"TEAM\nTest\nfree", "host-uuid": b"6A1B2C3D-0000-4000-8000-123456789ABC",
             "installed.json": json.dumps(installed).encode(), "settings.json": b'{"theme": "dark", "setup_done": true, "switch_hidden": true}',
             "sources.json": b'[{"url": "https://example.com/s.json", "name": "S"}]',
             "anisette-ani.example-4dada75c.plist": plistlib.dumps({"keychain_identifier": b"\xab" * 16, "adi_pb": b"pb"}),
             "app-icons/0123456789abcdef01234567.png": b"\x89PNG\r\n\x1a\nicon", "icons/0123456789abcdef01234567": b"\x89PNGx",
             "../escape": b"no", "host.plist": b"left out", "app-icons/../../x.png": b"no"}
    return {"from": "rootshell", "version": "1.2.4", "made": 1764600000,
            "files": {k: base64.b64encode(v).decode() for k, v in files.items()}}, record


class Open(unittest.TestCase):
    def test_password_and_damage(self):
        payload, _ = old_home()
        text = seal(payload)
        self.assertEqual(switch.open_file(text, PASSWORD)["version"], "1.2.4")
        with self.assertRaisesRegex(switch.SwitchError, "密码不对"):
            switch.open_file(text, PASSWORD[:-1])
        env = json.loads(text)
        env["data"] = env["data"][:40] + ("A" if env["data"][40] != "A" else "B") + env["data"][41:]
        with self.assertRaisesRegex(switch.SwitchError, "密码不对，或者文件坏了"):
            switch.open_file(json.dumps(env), PASSWORD)
        for broken in ("not json", "{}", '{"something": 1}'):
            with self.assertRaisesRegex(switch.SwitchError, "这不是 BariStore 的切换文件"):
                switch.open_file(broken, PASSWORD)
        with self.assertRaisesRegex(switch.SwitchError, "更新版的 BariStore"):
            switch.open_file(seal(payload, fmt=2), PASSWORD)
        env = json.loads(text)
        env["iterations"] = 10
        with self.assertRaisesRegex(switch.SwitchError, "文件坏了"):
            switch.open_file(json.dumps(env), PASSWORD)

    def test_what_may_come(self):
        payload, _ = old_home()
        files = switch.checked(payload)
        self.assertNotIn("../escape", files)
        self.assertNotIn("host.plist", files)
        self.assertNotIn("app-icons/../../x.png", files)
        self.assertIn("anisette-ani.example-4dada75c.plist", files)
        self.assertIn("icons/0123456789abcdef01234567", files)
        for name in ("/etc/passwd", "a/../b", "anisette-../../x.plist", "icons/../account.plist", "app-icons/x.png"):
            self.assertFalse(switch.allowed(name), name)
        nothing = {"files": {"team": base64.b64encode(b"T").decode()}}
        with self.assertRaisesRegex(switch.SwitchError, "没有配对也没有 Apple ID"):
            switch.checked(nothing)
        bad = dict(payload, files=dict(payload["files"], **{"pairing.plist": base64.b64encode(b"<plist>").decode()}))
        with self.assertRaisesRegex(switch.SwitchError, "配对读不出来"):
            switch.checked(bad)
        bad = dict(payload, files=dict(payload["files"], **{"installed.json": base64.b64encode(b"{}").decode()}))
        with self.assertRaisesRegex(switch.SwitchError, "installed.json"):
            switch.checked(bad)

    @unittest.skipUnless(os.environ.get("SWITCH_FILE"), "SWITCH_FILE: a file made by rootshell's or Open Minis's build")
    def test_a_file_from_the_rust_builds(self):
        with open(os.environ["SWITCH_FILE"], encoding="utf-8") as f:
            payload = switch.open_file(f.read(), os.environ.get("SWITCH_PASSWORD", ""))
        self.assertIn(payload["from"], ("rootshell", "minis"))
        files = switch.checked(payload)
        self.assertTrue({"account.plist", "pairing.plist"} <= set(files))


class Store(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs(state.home(), exist_ok=True)
        cls.app = app_mod.App()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]
        cls.web = web.Web(cls.app, cls.port, "b" * 32, lambda: None)
        cls.web.start()

    @classmethod
    def tearDownClass(cls):
        cls.web.stop()

    def post(self, route, body):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        c.request("POST", "/%s%s" % ("b" * 32, route), json.dumps(body).encode(),
                  {"Host": "127.0.0.1:%d" % self.port, "Content-Type": "application/json"})
        r = json.loads(c.getresponse().read())
        c.close()
        return r

    def test_switch_in(self):
        payload, record = old_home()
        # What setup here made before is replaced.
        with open(state.path("anisette-other-00000000.plist"), "wb") as f:
            f.write(b"x")
        state.save_settings({"oled": True})
        r = self.post("/api/switch", {"text": seal(payload), "password": "wrong password"})
        self.assertFalse(r["ok"])
        self.assertFalse(os.path.exists(state.path("account.plist")))
        docs = os.path.dirname(state.home())
        path = os.path.join(docs, "BariStore-Switch.json")
        with open(path, "w") as f:
            f.write(seal(payload))
        found = self.post("/api/action", {"action": "switch_files"})
        self.assertEqual([f["path"] for f in found["files"]], [path])
        self.assertFalse(self.post("/api/switch", {"path": "/etc/hosts", "password": PASSWORD})["ok"])
        r = self.post("/api/switch", {"path": path, "password": PASSWORD})
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["origin"], r["deleted"], r["done"]), ("rootshell", True, True))
        self.assertIn("已与 Test iPhone 配对", r["what"])
        self.assertFalse(os.path.exists(path))
        s = self.app.snapshot()
        self.assertTrue(s["setup"]["paired"] and s["setup"]["signed_in"])
        self.assertEqual((s["setup"]["team"], s["setup"]["free"], s["setup"]["udid"]), ("TEAM", True, record.peer.udid))
        self.assertEqual((s["settings"]["setup_done"], s["settings"]["theme"]), (True, "dark"))
        self.assertNotIn("switch_hidden", s["settings"])
        e = install.installed()[0]
        self.assertEqual(e.ipa_path, os.path.join(state.path("ipas"), "0123abcd.ipa"))
        self.assertEqual((e.cert_serial, e.increased_memory, e.ids), ("5A3F", True, {"A.app": "com.example.a.TEAM"}))
        self.assertFalse(os.path.exists(state.path("anisette-other-00000000.plist")))
        self.assertTrue(os.path.isfile(state.path("anisette-ani.example-4dada75c.plist")))
        self.assertTrue(os.path.isfile(state.path("app-icons/0123456789abcdef01234567.png")))
        self.assertFalse(os.path.exists(state.path("host.plist")))
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(state.home()), "escape")))
        with open(state.path("pairing.plist"), "rb") as f:
            self.assertEqual(identity.PairingRecord.from_bytes(f.read()).host.seed, record.host.seed)
        # The text pasted instead of a file does the same.
        r = self.post("/api/switch", {"text": seal(payload), "password": PASSWORD})
        self.assertTrue(r["ok"] and not r["deleted"], r)


if __name__ == "__main__":
    unittest.main()
