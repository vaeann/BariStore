"""main 1.2.3's own unit tests for what the a-Shell build shares with it:
sources and the catalog, install's identifiers and LiveContainer's
certificate URL, App ID labels, anisette claims, the developer portal, the
log's trim, the second factor's menu, the HTTP client.

    python3 -I tests/test_store.py"""

import base64
import io
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.parse
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402
from baristore import app as app_mod, crypto, http, install, log, store  # noqa: E402
from baristore.apple import anisette, gsa, portal  # noqa: E402
from baristore.sign import bundle, p12  # noqa: E402

SRC = {"url": "https://s", "name": "S", "error": ""}


class Store(unittest.TestCase):
    def test_parses_versions_and_legacy(self):
        doc = {"name": "Demo", "apps": [
            {"name": "A", "bundleIdentifier": "a.b", "versions": [{"version": "2", "downloadURL": "https://x/a.ipa",
                                                                   "size": 5}]},
            {"name": "B", "bundleIdentifier": "c.d", "version": "1", "downloadURL": "https://x/b.ipa"},
            {"name": "C", "bundleIdentifier": ""}]}
        name, apps = store.parse_source(doc, SRC)
        self.assertEqual(name, "Demo")
        self.assertEqual(len(apps), 2)
        self.assertEqual(apps[0]["versions"][0]["version"], "2")
        self.assertEqual(apps[1]["versions"][0]["url"], "https://x/b.ipa")

    def test_beta_tracks(self):
        doc = {"apps": [{"name": "S", "bundleIdentifier": "s",
                         "versions": [{"version": "0.6.4", "downloadURL": "https://x/s.ipa"}],
                         "releaseChannels": [
                             {"track": "nightly", "releases": [{"version": "0.7.0-2", "downloadURL": "https://x/n.ipa"}]},
                             {"track": "Alpha", "releases": [{"version": "0.7.0-1", "downloadURL": "https://x/a.ipa"}]},
                             {"track": "stable", "releases": [{"version": "0.6.4", "downloadURL": "https://x/s.ipa"}]},
                             {"track": "empty", "releases": []}]},
                        {"name": "T", "bundleIdentifier": "t", "releaseChannels": [
                            {"track": "stable", "releases": [{"version": "1", "downloadURL": "https://x/t.ipa"}]}]}]}
        _, apps = store.parse_source(doc, SRC)
        self.assertEqual([(v["channel"], v["version"]) for v in apps[0]["versions"]],
                         [("", "0.6.4"), ("nightly", "0.7.0-2"), ("alpha", "0.7.0-1")])
        self.assertTrue(not apps[0]["versions"][0]["warning"] and apps[0]["versions"][1]["warning"])
        self.assertEqual(apps[1]["versions"][0]["channel"], "")

    def test_screenshots_in_every_format(self):
        doc = {"apps": [
            {"name": "A", "bundleIdentifier": "a", "downloadURL": "https://x/a.ipa",
             "screenshots": ["https://s/1.png", {"imageURL": "https://s/2.png", "width": 1, "height": 2}]},
            {"name": "B", "bundleIdentifier": "b", "downloadURL": "https://x/b.ipa",
             "screenshots": {"ipad": [{"imageURL": "https://s/pad.png"}], "iphone": ["https://s/phone.png"]}},
            {"name": "C", "bundleIdentifier": "c", "downloadURL": "https://x/c.ipa", "category": "Games",
             "screenshotURLs": ["https://s/old.png", "file:///etc/passwd"]}]}
        _, apps = store.parse_source(doc, SRC)
        self.assertEqual(apps[0]["screenshots"], ["https://s/1.png", "https://s/2.png"])
        self.assertEqual(apps[1]["screenshots"], ["https://s/phone.png", "https://s/pad.png"])
        self.assertEqual(apps[2]["screenshots"], ["https://s/old.png"])
        self.assertEqual(apps[2]["category"], "games")

    def test_reads_the_zip_directory(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            for name in ("Payload/A.app/Info.plist", "Payload/A.app/A", "Payload/A.app/PlugIns/W.appex/Info.plist",
                         "Payload/A.app/PlugIns/W.appex/W", "Payload/A.app/Frameworks/F.framework/Info.plist",
                         "Payload/A.app/Watch/B.app/Info.plist"):
                z.writestr(name, b"x")
            z.comment = b"a comment"
        data = out.getvalue()
        found = store.zip_directory(data)
        self.assertIsNotNone(found)
        at, size = found[-2], found[-1]
        names = store.directory_names(data[at:at + size])
        self.assertEqual(len(names), 6)
        self.assertEqual(bundle.extension_counts(names), (2, 1))

    def test_a_lost_connection_is_tried_again(self):
        listener = socket.create_server(("127.0.0.1", 0))
        port = listener.getsockname()[1]

        def serve():
            first, _ = listener.accept()
            first.close()
            second, _ = listener.accept()
            second.recv(1024)
            second.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            second.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        started = time.monotonic()
        r = store.get(http.Client(timeout=10), "http://127.0.0.1:%d/apps.json" % port, "application/json")
        self.assertEqual(r.status, 200)
        self.assertGreaterEqual(time.monotonic() - started, 1)
        t.join(5)
        listener.close()
        # Nothing listening at all: an error with its cause, after the tries.
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            closed = s.getsockname()[1]
        with self.assertRaises(http.HttpError) as e:
            store.get(http.Client(timeout=10), "http://127.0.0.1:%d/" % closed, "application/json")
        self.assertIn("被拒绝", str(e.exception))

    def test_livecontainer_copies_in_the_picks(self):
        rel = {"tag_name": "3.8.0", "draft": False, "prerelease": False, "body": "", "name": "3.8.0",
               "assets": [{"name": n, "browser_download_url": "https://x/" + n, "size": 1, "updated_at": "2026-11-27"}
                          for n in ("LiveContainer.ipa", "LiveContainer+SideStore.ipa", "SideStore.ipa", "AltStore.ipa")]}
        nightly = dict(rel, tag_name="nightly", prerelease=True)

        class R:
            ok, status = True, 200

            def json(self):
                return [rel, nightly]

        saved = store.get
        store.get = lambda c, url, accept: R()
        try:
            picked = {a["name"]: a for a in store.picks(None)}
        finally:
            store.get = saved
        for name in ("LiveContainer2", "LiveContainer3"):
            a = picked[name]
            self.assertEqual(a["bundle_id"], "com.kdt." + name)
            self.assertEqual({v["copy"] for v in a["versions"]}, {name})
            self.assertEqual({v["url"] for v in a["versions"]}, {"https://x/LiveContainer.ipa"})
        self.assertEqual({v["copy"] for v in picked["LiveContainer"]["versions"]}, {""})
        self.assertEqual(len({a["key"] for a in picked.values()}), len(picked))

    def test_unusable_and_tags(self):
        self.assertTrue(store.is_unusable({"name": "0.6.4 (DO NOT USE)", "body": ""}))
        self.assertFalse(store.stable_tag("0.7.0-alpha"))
        self.assertTrue(store.stable_tag("3.8.0"))


class Install(unittest.TestCase):
    def test_livecontainer_url_round_trips(self):
        url = install.livecontainer_certificate_url(bytes([0xFB, 0xFF, 0xBF, 0x00, 0x3E]), "a b&c")
        self.assertEqual(url, "livecontainer://certificate?cert=%2B%2F%2B%2FAD4%3D&password=a%20b%26c")
        pw = install.p12_password()
        self.assertEqual(len(pw), 10)
        self.assertTrue(all(c.isascii() and c.isalnum() and c not in "lo01i" for c in pw))

    def test_livecontainer_url_carries_a_usable_p12(self):
        d = helpers.scratch("lc")
        key_path, cert_path = os.path.join(d, "k.pem"), os.path.join(d, "c.der")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj",
                        "/CN=Apple Development: Test/OU=TEAMID1234", "-days", "1", "-outform", "DER",
                        "-keyout", key_path, "-out", cert_path], check=True, capture_output=True)
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        with open(key_path, "rb") as f:
            key = load_pem_private_key(f.read(), None, crypto.BACKEND)
        with open(cert_path, "rb") as f:
            der = f.read()
        password = install.p12_password()
        data = p12.pkcs12(der, key, password, "BariStore")
        url = install.livecontainer_certificate_url(data, password)
        query = url[len("livecontainer://certificate?"):]
        field = lambda name: urllib.parse.unquote(next(kv[len(name) + 1:] for kv in query.split("&")
                                                     if kv.startswith(name + "=")))
        self.assertEqual(field("password"), password)
        self.assertEqual(base64.b64decode(field("cert")), data)
        path = os.path.join(d, "lc.p12")
        with open(path, "wb") as f:
            f.write(data)
        out = subprocess.run(["openssl", "pkcs12", "-in", path, "-passin", "pass:" + password, "-nodes"],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertTrue("OU = TEAMID1234" in out.stdout or "OU=TEAMID1234" in out.stdout)

    def test_new_app_ids_never_take_an_apps_place(self):
        self.assertEqual(install.fresh_identifier("com.a.b", "T1", []), "com.a.b.T1")
        self.assertEqual(install.fresh_identifier("com.a.b", "T1", ["com.x.y.T1"]), "com.a.b.T1")
        self.assertEqual(install.fresh_identifier("com.a.b", "T1", ["com.a.b.T1"]), "com.a.b2.T1")
        self.assertEqual(install.fresh_identifier("com.a.b.T1", "T1", ["com.a.b.T1", "com.a.b2.T1"]), "com.a.b3.T1")

    def test_custom_app_ids(self):
        self.assertEqual(install.custom_identifier(" com.me.app ", "T1"), "com.me.app.T1")
        self.assertEqual(install.custom_identifier("com.me.app.T1", "T1"), "com.me.app.T1")
        for bad in ("app", ".com.me", "com..me", "com.me.", "com.me/app", "com.me app", ""):
            with self.assertRaises(install.InstallError, msg=bad):
                install.custom_identifier(bad, "T1")

    def test_copies_share_livecontainers_group(self):
        install.save_installed([])
        with self.assertRaises(install.InstallError):
            install.livecontainer_group("T1")
        install.save_installed([install.Installed(bundle_id="com.kdt.livecontainer.T1", kind=install.LIVECONTAINER)])
        self.assertEqual(install.livecontainer_group("T1"), "group.com.kdt.livecontainer.T1")
        self.assertEqual(install.group_for("com.kdt.livecontainer", "T1", _NoSideStore()),
                         install.livecontainer_group("T1"))
        install.save_installed([install.Installed(bundle_id="com.kdt.livecontainer.T1",
                                                  kind=install.LIVECONTAINER_SIDESTORE)])
        self.assertEqual(install.livecontainer_group("T1"), "group.com.SideStore.SideStore.T1")
        install.save_installed([])

    def test_kinds_of_old_entries(self):
        e = install.Installed(bundle_id="com.kdt.livecontainer.T", original_id="com.kdt.livecontainer",
                              name="LiveContainer", source_url="https://github.com/LiveContainer/LiveContainer/"
                                                               "releases/download/nightly/LiveContainer.ipa")
        self.assertEqual(install.guess_kind(e), install.LIVECONTAINER)
        e.source_url = e.source_url.replace("LiveContainer.ipa", "LiveContainer+SideStore.ipa")
        self.assertEqual(install.guess_kind(e), install.LIVECONTAINER_SIDESTORE)
        e.original_id = "dev.whetstone.jitprobe"
        self.assertEqual(install.guess_kind(e), "")
        e.original_id = "com.rileytestut.AltStore.Beta"
        self.assertEqual(install.guess_kind(e), "")
        self.assertTrue(not install.reads_pairing_file(install.LIVECONTAINER)
                        and install.reads_pairing_file(install.LIVECONTAINER_SIDESTORE))


class _NoSideStore:
    """An IPA without SideStore's framework, for group_for."""
    files = {}


class Labels(unittest.TestCase):
    def test_app_id_labels(self):
        ids = [portal.AppId(i, i, n, {}, 0) for i, n in (
            ("com.rileytestut.AltStore.T", "AltStore"), ("com.rileytestut.AltStore.T.Widget", "HuskWidget"),
            ("com.kdt.livecontainer.T", "LiveContainer"), ("com.kdt.livecontainer.T.Share", "LCShare"),
            ("com.SideStore.SideStore.T", "SideStore"), ("com.SideStore.SideStore.T.AltWidget", "AltWidget"))]
        apps = [("com.rileytestut.AltStore.T", "Husk"), ("com.kdt.livecontainer.T", "LiveContainer")]
        entries = [install.Installed(bundle_id="com.rileytestut.AltStore.T", original_id="com.leviidev.Husk")]
        rows = [(r["title"], r["note"], r["app"]) for r in app_mod.label_app_ids(ids, apps, entries)]
        self.assertEqual(rows, [("AltStore", "被 Husk 占用", "Husk"),
                                ("Husk", "在 AltStore 的 App ID 下创建", "Husk"),
                                ("LiveContainer", "", "LiveContainer"),
                                ("LiveContainer", "扩展", "LiveContainer"),
                                ("SideStore", "", ""),
                                ("AltWidget", "在 SideStore 名下", "")])


OLD_MAC = "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"


class Anisette(unittest.TestCase):
    def info(self, c, ua):
        return {"client_info": c, "user_agent": ua}

    def test_claims_on_a_macos_library_server(self):
        adv = self.info(OLD_MAC, "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0")
        self.assertEqual(anisette.claim_info(anisette.ADVERTISED, adv), adv)
        self.assertEqual(anisette.claim_info(anisette.CURRENT_MAC, adv)["client_info"],
                         anisette.CURRENT_MAC_CLIENT_INFO)
        for c in anisette.CLAIMS:
            self.assertIsNotNone(anisette.Anisette.for_claim("https://example.invalid", adv, c))

    def test_a_windows_server_is_only_itself(self):
        adv = self.info("<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>",
                        "akd/1.0 CFNetwork/808.1.4")
        self.assertIsNotNone(anisette.Anisette.for_claim("https://example.invalid", adv, anisette.ADVERTISED))
        self.assertIsNone(anisette.Anisette.for_claim("https://example.invalid", adv, anisette.CURRENT_MAC))

    def test_android_library_is_recognised(self):
        self.assertTrue(anisette.android_adi(self.info(
            "<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>", "")))
        self.assertTrue(anisette.android_adi(self.info("<Pixel 6> <Android;12;0> <com.apple.AuthKit/1 (com.apple.akd/1.0)>", "")))
        self.assertFalse(anisette.android_adi(self.info(OLD_MAC, "")))


class Portal(unittest.TestCase):
    def test_csr_verifies_with_openssl(self):
        path = os.path.join(helpers.scratch("csr"), "csr.pem")
        with open(path, "w") as f:
            f.write(portal.build_csr(crypto.rsa_generate()))
        out = subprocess.run(["openssl", "req", "-in", path, "-noout", "-verify", "-subject"], capture_output=True,
                             text=True)
        text = out.stdout + out.stderr
        self.assertIn("verify OK", text)
        self.assertIn("BariStore", text)

    def test_free_and_paid_teams(self):
        team = lambda kind, ms: {"type": kind, "memberships": [{"name": n} for n in ms]}
        self.assertTrue(portal.is_free(team("Individual", ["Xcode Free Provisioning Program"])))
        self.assertTrue(portal.is_free(team("Individual", [])))
        self.assertFalse(portal.is_free(team("Individual", ["Apple Developer Program"])))
        self.assertFalse(portal.is_free(team("Individual", ["Apple Developer Program", "Xcode Free Provisioning Program"])))
        self.assertFalse(portal.is_free(team("Company/Organization", [])))

    def test_names_are_cleaned(self):
        self.assertEqual(portal.clean_name("LiveContainer+SideStore"), "LiveContainer SideStore")
        self.assertEqual(portal.clean_name("!!!"), "BariStore App")


class Small(unittest.TestCase):
    def test_long_logs_keep_their_last_lines(self):
        path = os.path.join(helpers.scratch("log"), "log.txt")
        text = "".join("line %d\n" % n for n in range(300000))
        with open(path, "w") as f:
            f.write(text)
        log.trim(path)
        with open(path) as f:
            kept = f.read()
        self.assertTrue(400000 < len(kept) <= log.TRIMMED)
        self.assertTrue(kept.startswith("line ") and kept.endswith("line 299999\n") and text.endswith(kept))

    def test_second_factor_ways(self):
        listed = {"trustedPhoneNumbers": [{"id": 3, "pushMode": "voice", "numberWithDialCode": "+90 (•••) •••-••12"},
                                          {"id": 2, "pushMode": "sms", "nonFTEU": True}],
                  "authenticationType": "hsa2"}
        ways = gsa.ways_of(listed)
        self.assertEqual(ways.numbers, [(3, "+90 (•••) •••-••12", True), (2, "你的受信任号码", False)])
        self.assertFalse(ways.no_devices)
        nothing = gsa.ways_of({"noTrustedDevices": True})
        self.assertEqual((nothing.numbers, nothing.no_devices), ([], True))
        menu = gsa.prompt(("phone", 2, False), ways, "That code was wrong. Try again.")
        self.assertEqual(menu.message, "That code was wrong. Try again. 输入 Apple 短信发到 你的受信任号码 的验证码。")
        self.assertEqual([v for v, _ in menu.options], ["call:3", "text:2", "call:2", "devices", "again"])
        self.assertEqual(gsa.answer_of("call:3"), ("way", ("phone", 3, True)))
        self.assertEqual(gsa.answer_of("text:2"), ("way", ("phone", 2, False)))
        self.assertEqual(gsa.answer_of("devices"), ("way", gsa.DEVICES))
        self.assertEqual(gsa.answer_of("again"), ("again",))
        self.assertEqual(gsa.answer_of(" 123-456 "), ("code", "123456"))
        refused = {"serviceErrors": [{"code": "-28248", "title": "Verification Failed",
                                      "message": "Verification codes can't be sent to this phone number at this time."}]}
        self.assertEqual(gsa.service_error(refused), (
            "-28248", "Verification Failed: Verification codes can't be sent to this phone number at this time."))
        self.assertIsNone(gsa.service_error(None))

    def test_redirects_chunks_gzip_and_kept_connections(self):
        import gzip
        listener = socket.create_server(("127.0.0.1", 0))
        port = listener.getsockname()[1]

        def serve():
            for connections in (1, 2):
                conn, _ = listener.accept()
                threading.Thread(target=answer, args=(conn, connections), daemon=True).start()

        def answer(conn, connections):
            with conn:
                f = conn.makefile("rb")
                while True:
                    line = f.readline()
                    if not line:
                        break
                    path, length = line.split(b" ")[1].decode(), 0
                    while True:
                        h = f.readline()
                        if h == b"\r\n":
                            break
                        if h.lower().startswith(b"content-length:"):
                            length = int(h.split(b":")[1])
                    body = f.read(length)
                    if path == "/old":
                        conn.sendall(b"HTTP/1.1 302 Found\r\nLocation: /new\r\nContent-Length: 0\r\n\r\n")
                    elif path == "/new":
                        packed = gzip.compress(b"hello, unpacked")
                        a, b = packed[:len(packed) // 2], packed[len(packed) // 2:]
                        out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n"
                        for part in (a, b):
                            out += b"%x\r\n" % len(part) + part + b"\r\n"
                        conn.sendall(out + b"0\r\n\r\n")
                    else:
                        reply = b"%s %d %s" % (body, connections, path.encode())
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(reply) + reply)

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        c = http.Client(timeout=10)
        r = c.get("http://127.0.0.1:%d/old" % port)
        self.assertEqual((r.status, r.text()), (200, "hello, unpacked"))
        r = c.post("http://127.0.0.1:%d/echo" % port, body=b"posted")
        self.assertEqual(r.text(), "posted 1 /echo")        # still the first connection
        r = http.Client(timeout=10, fresh=True).get("http://127.0.0.1:%d/x" % port)
        self.assertEqual(r.text(), " 2 /x")
        t.join(5)
        listener.close()


if __name__ == "__main__":
    unittest.main()
