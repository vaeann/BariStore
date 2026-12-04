"""Signing with an enterprise certificate (no Apple ID): the .p12 and its
profile are checked (password, the profile names the certificate, not
expired, this device), kept, and an app with an extension is signed with the
profile's entitlements under BariStore's identifiers. A profile for one App
ID signs every app with that App ID's application-identifier, each under an
identifier of its own, so they stay side by side as with Feather (1.3.1 and
1.3.2 gave each app the App ID itself: every install replaced the last app).
An app signed by another team is installed anew beside its old copy.

    python3 -I tests/test_enterprise.py"""

import datetime
import os
import plistlib
import sys
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402
from baristore import app as app_mod, enterprise, install  # noqa: E402
from baristore.device import services  # noqa: E402
from baristore.sign import bundle, p12  # noqa: E402

UDID = "00008110-000A1B2C3D4E5F60"


def profile(cert, **change):
    d = {"TeamIdentifier": ["ENTTEAM123"], "TeamName": "Example Corp", "ProvisionsAllDevices": True,
         "DeveloperCertificates": [cert], "ExpirationDate": datetime.datetime.now(datetime.timezone.utc)
         + datetime.timedelta(days=300),
         "Entitlements": {"application-identifier": "ENTTEAM123.*", "keychain-access-groups": ["ENTTEAM123.*"],
                          "get-task-allow": False, "com.apple.developer.team-identifier": "ENTTEAM123"}}
    d.update(change)
    # A .mobileprovision is CMS around this plist; BariStore reads the plist from inside.
    return b"\x30\x80" + plistlib.dumps(d) + b"\x00\x00"


class Enterprise(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ident, _, _ = helpers.identity()
        cls.cert, cls.key = ident.leaf, ident.key
        cls.p12 = p12.pkcs12(cls.cert, cls.key, "secret", "Test")

    def tearDown(self):
        enterprise.forget()

    def test_refused(self):
        other, _, _ = helpers.identity()
        cases = [("wrong", profile(self.cert), "打不开"),
                 ("secret", profile(other.leaf), "不是给这个证书做的"),
                 ("secret", profile(self.cert, ExpirationDate=datetime.datetime(2020, 1, 1)), "过期"),
                 ("secret", profile(self.cert, ProvisionsAllDevices=False, ProvisionedDevices=["other"]),
                  "不包含这台设备"),
                 ("secret", b"not a profile", "这不是描述文件")]
        for password, prof, words in cases:
            with self.assertRaises(enterprise.EnterpriseError) as e:
                enterprise.save(self.p12, password, prof, UDID)
            self.assertIn(words, str(e.exception))
        self.assertIsNone(enterprise.load())
        # A profile that lists this device is fine.
        enterprise.save(self.p12, "secret", profile(self.cert, ProvisionsAllDevices=False,
                                                    ProvisionedDevices=[UDID]), UDID)

    def test_kept_and_signs(self):
        ent = enterprise.save(self.p12, "secret", profile(self.cert), UDID)
        again = enterprise.load()
        self.assertEqual((again.team, again.team_name, again.app_id), ("ENTTEAM123", "Example Corp", "*"))
        self.assertGreater(again.json()["expires"], 0)
        self.assertEqual(oct(os.stat(os.path.join(helpers.os.environ["BARISTORE_HOME"], "enterprise",
                                                  "key.der")).st_mode & 0o777), "0o600")
        info = lambda id_, exe: plistlib.dumps({"CFBundleIdentifier": id_, "CFBundleExecutable": exe,
                                                "CFBundleShortVersionString": "1.0"})
        src = os.path.join(helpers.scratch("ent"), "a.ipa")
        # Its code asks for JIT as StikDebug's universal.js answers (brk #0xf00d); a brk #0x69's bytes off an
        # instruction's boundary are no request.
        code = bytearray(helpers.macho(0x8000))
        code[0x2000:0x2004] = b"\xa0\x01\x3e\xd4"
        code[0x3001:0x3005] = b"\x20\x0d\x20\xd4"
        helpers.make_ipa(src, [("Payload/A.app/Info.plist", info("com.a", "A"), 0o644),
                               ("Payload/A.app/A", bytes(code), 0o755),
                               ("Payload/A.app/PlugIns/W.appex/Info.plist", info("com.a.widget", "W"), 0o644),
                               ("Payload/A.app/PlugIns/W.appex/W", helpers.macho(0x8000), 0o755)])
        prepared = enterprise.prepare_and_sign(again, src, install.Options(False, False, ""), None,
                                               lambda s: None, lambda s, p: None)
        self.assertEqual(prepared.main_id, "com.a.ENTTEAM123")
        self.assertEqual(prepared.ids["Payload/A.app/PlugIns/W.appex"], "com.a.ENTTEAM123.widget")
        self.assertEqual(prepared.cert_serial, ent.serial)
        self.assertEqual(prepared.requests, ["universal"])
        with zipfile.ZipFile(prepared.path) as z:
            self.assertIsNone(z.testzip())
            self.assertIn("Payload/A.app/embedded.mobileprovision", z.namelist())
            plist = plistlib.loads(z.read("Payload/A.app/PlugIns/W.appex/Info.plist"))
            self.assertEqual(plist["CFBundleIdentifier"], "com.a.ENTTEAM123.widget")
            binary = z.read("Payload/A.app/A")
        ents = helpers.blob_at(binary, 5)
        self.assertIn(b"ENTTEAM123.com.a.ENTTEAM123", ents)
        self.assertIn(b"keychain-access-groups", ents)

    def test_requests_read_from_a_kept_ipa(self):
        # Apps 1.3.2 signed: their code is read from the IPA BariStore kept, thin or fat.
        code = bytearray(helpers.macho(0x8000))
        code[0x5000:0x5004] = b"\x20\x0d\x20\xd4"
        info = plistlib.dumps({"CFBundleIdentifier": "com.a", "CFBundleExecutable": "A"})
        for binary, found in ((bytes(code), {"legacy"}), (helpers.fat(bytes(code)), {"legacy"}),
                              (helpers.macho(0x8000), set())):
            src = os.path.join(helpers.scratch("ent-read"), "a.ipa")
            helpers.make_ipa(src, [("Payload/A.app/Info.plist", info, 0o644), ("Payload/A.app/A", binary, 0o755)])
            self.assertEqual(bundle.jit_requests(src), found)

    def test_one_app_id_profile(self):
        ent = enterprise.save(self.p12, "secret", profile(self.cert, Entitlements={
            "application-identifier": "ENTTEAM123.com.example.one"}), UDID)
        self.assertEqual(ent.app_id, "com.example.one")
        info = lambda id_, exe: plistlib.dumps({"CFBundleIdentifier": id_, "CFBundleExecutable": exe})
        src = os.path.join(helpers.scratch("ent1"), "a.ipa")
        helpers.make_ipa(src, [("Payload/A.app/Info.plist", info("com.a", "A"), 0o644),
                               ("Payload/A.app/A", helpers.macho(0x8000), 0o755),
                               ("Payload/A.app/PlugIns/W.appex/Info.plist", info("com.a.widget", "W"), 0o644),
                               ("Payload/A.app/PlugIns/W.appex/W", helpers.macho(0x8000), 0o755)])
        prepared = enterprise.prepare_and_sign(ent, src, install.Options(False, False, ""), None,
                                               lambda s: None, lambda s, p: None)
        self.assertEqual(prepared.main_id, "com.a.ENTTEAM123")
        self.assertEqual(prepared.ids["Payload/A.app/PlugIns/W.appex"], "com.a.ENTTEAM123.widget")
        self.assertEqual(bundle.peek(prepared.path).id, "com.a.ENTTEAM123")
        # Every bundle, the extension too, with the profile in it and its App ID, as Feather and zsign sign.
        with zipfile.ZipFile(prepared.path) as z:
            for d, exe in (("Payload/A.app/", "A"), ("Payload/A.app/PlugIns/W.appex/", "W")):
                self.assertIn(d + "embedded.mobileprovision", z.namelist())
                ents = helpers.blob_at(z.read(d + exe), 5)
                self.assertIn(b"ENTTEAM123.com.example.one", ents)
                self.assertNotIn(b"ENTTEAM123.com.a.ENTTEAM123", ents)
        # Removing them stays the user's choice.
        bare = enterprise.prepare_and_sign(ent, src, install.Options(True, False, ""), None,
                                           lambda s: None, lambda s, p: None)
        with zipfile.ZipFile(bare.path) as z:
            self.assertFalse(any("PlugIns" in n for n in z.namelist()))
        # An app 1.3.2 installed under the App ID itself keeps it (the same application-identifier).
        again = enterprise.prepare_and_sign(ent, src, install.Options(False, False, ""),
                                            ("com.example.one", {"Payload/A.app": "com.example.one"}),
                                            lambda s: None, lambda s, p: None)
        self.assertEqual(again.main_id, "com.example.one")

    def test_prefix_profile(self):
        ent = enterprise.save(self.p12, "secret", profile(self.cert, Entitlements={
            "application-identifier": "ENTTEAM123.com.example.*"}), UDID)
        self.assertFalse(ent.one_app())
        prepared = enterprise.prepare_and_sign(ent, app_ipa("com.a", "A"), install.Options(False, False, ""), None,
                                               lambda s: None, lambda s, p: None)
        self.assertEqual(prepared.main_id, "com.example.com.a.ENTTEAM123")

    def test_one_app_id_profile_installs_side_by_side(self):
        device = {}                      # identifier -> name: iOS keeps one app per identifier
        real = services.install, services.installed_apps
        self.addCleanup(lambda: (setattr(services, "install", real[0]), setattr(services, "installed_apps", real[1]),
                                 install.save_installed([])))
        services.install = lambda session, path, status: device.__setitem__(bundle.peek(path).id,
                                                                            bundle.peek(path).name)
        services.installed_apps = lambda session: [{"CFBundleIdentifier": k, "CFBundleName": v}
                                                   for k, v in device.items()]
        store, asked = app_mod.App(), []
        store.ask = lambda kind, title, message, options: asked.append((title, message))

        def job():
            ent = enterprise.load()
            j = app_mod.Job(None, None, None, UDID, "device", ent)
            j.team = type("Team", (), {"id": ent.team, "name": ent.team_name})()
            return j

        def put(id_, name, j=None):
            entry = next((e for e in install.installed() if e.original_id == id_), None) or \
                install.Installed(original_id=id_, name=name, version="1.0", ipa_path="x")
            return store.sign_and_install(j or job(), app_ipa(id_, name), install.Options(False, False, ""),
                                          install.Reuse(), entry)

        enterprise.save(self.p12, "secret", profile(self.cert, Entitlements={
            "application-identifier": "ENTTEAM123.app.one"}), UDID)
        self.assertIn("信任 Example Corp", put("com.a", "A"))
        done = put("com.b", "B")
        self.assertNotIn("先去「设置", done, "the certificate is trusted already")
        put("com.b", "B")                # the same app again: the same identifier
        self.assertEqual(asked, [])
        self.assertEqual(device, {"com.a.ENTTEAM123": "A", "com.b.ENTTEAM123": "B"})
        self.assertEqual(sorted((x.name, x.bundle_id) for x in install.installed()),
                         [("A", "com.a.ENTTEAM123"), ("B", "com.b.ENTTEAM123")])
        # An app an Apple ID signed (another team): iOS would refuse it under that identifier with another
        # application-identifier, so it is installed anew and its old copy is to be deleted.
        old = install.Installed(original_id="com.c", name="C", version="1.0", ipa_path="x",
                                bundle_id="com.c.APPLETEAM1", team="APPLETEAM1", ids={"Payload/C.app": "com.c.APPLETEAM1"})
        install.save_installed(install.installed() + [old])
        device["com.c.APPLETEAM1"] = "C"
        j = job()
        self.assertIn("删掉它的旧副本。", put("com.c", "C", j))
        self.assertEqual(j.moved, ["C"])
        self.assertEqual(device["com.c.ENTTEAM123"], "C")
        self.assertEqual(sorted(x.bundle_id for x in install.installed()),
                         ["com.a.ENTTEAM123", "com.b.ENTTEAM123", "com.c.ENTTEAM123"])


def app_ipa(id_, name):
    src = os.path.join(helpers.scratch("ent-" + name), name + ".ipa")
    info = plistlib.dumps({"CFBundleIdentifier": id_, "CFBundleExecutable": name, "CFBundleName": name,
                           "CFBundleShortVersionString": "1.0"})
    helpers.make_ipa(src, [("Payload/%s.app/Info.plist" % name, info, 0o644),
                           ("Payload/%s.app/%s" % (name, name), helpers.macho(0x8000), 0o755)])
    return src


if __name__ == "__main__":
    unittest.main()
