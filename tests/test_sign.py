"""Code signing: one-pass signatures (sizes, page hashes, special slots, a
CMS OpenSSL verifies), a whole app signed and packed and signed again, the
icon a picture becomes, PKCS#12 with OpenSSL both ways, DER, and (with
BARISTORE_RUST) the same IPA signed by the Rust build (branch rootshell) for comparison."""

import hashlib
import io
import os
import plistlib
import struct
import subprocess
import sys
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402
from helpers import blob_at, fat, identity, macho, make_ipa, scratch

from baristore import der
from baristore.sign import bundle, codesign, p12


def info(id, exe, extra=None):
    d = {"CFBundleIdentifier": id, "CFBundleExecutable": exe}
    d.update(extra or {})
    return plistlib.dumps(d)


def assert_pages(test, signed, name):
    """Every page hash of each slice of a signed binary is its bytes'."""
    if signed[:4] == b"\xca\xfe\xba\xbe":
        count = struct.unpack_from(">I", signed, 4)[0]
        slices = []
        for i in range(count):
            off, size = struct.unpack_from(">II", signed, 8 + i * 20 + 8)
            slices.append(signed[off:off + size])
    else:
        slices = [signed]
    for m in slices:
        cd = blob_at(m, 0)
        test.assertIsNotNone(cd, "%s is not signed" % name)
        hashes, pages, limit = (struct.unpack_from(">I", cd, o)[0] for o in (16, 28, 32))
        test.assertEqual(pages, (limit + codesign.PAGE - 1) // codesign.PAGE, name)
        for i in range(pages):
            page = m[i * codesign.PAGE:min((i + 1) * codesign.PAGE, limit)]
            test.assertEqual(cd[hashes + i * 32:hashes + i * 32 + 32], hashlib.sha256(page).digest(),
                             "%s page %d" % (name, i))


class CodeSign(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.id, cls.key_pem, cls.cert_der = identity()

    def test_signature_in_one_pass(self):
        """One pass gives a signature of the size its load command announces,
        page hashes of the final bytes, and a CMS OpenSSL verifies."""
        target = codesign.Target("com.example.test", {"get-task-allow": True}, b"info", b"resources")
        m = macho(0x48000)
        signed = codesign.sign_macho(m, target, self.id)
        thin = codesign.Thin(signed, len(signed))
        _, dataoff, datasize = thin.signature
        self.assertEqual(dataoff, len(m))
        self.assertEqual(dataoff + datasize, len(signed))
        self.assertEqual(thin.linkedit.fileoff + thin.linkedit.filesize, len(signed))
        cd = blob_at(signed, codesign.SLOT_CODEDIRECTORY)
        hashes, slots, limit = (struct.unpack_from(">I", cd, o)[0] for o in (16, 28, 32))
        self.assertEqual(limit, dataoff)
        assert_pages(self, signed, "binary")
        self.assertEqual(cd[hashes - 32:hashes], hashlib.sha256(b"info").digest())
        self.assertEqual(cd[hashes - 96:hashes - 64], hashlib.sha256(b"resources").digest())
        # Signed again: same size, the old signature replaced.
        again = codesign.sign_macho(signed, target, self.id)
        self.assertEqual(len(again), len(signed))
        wrapper = blob_at(signed, codesign.SLOT_SIGNATURE)
        d = scratch("cms")
        with open(os.path.join(d, "cd"), "wb") as f:
            f.write(cd)
        with open(os.path.join(d, "sig"), "wb") as f:
            f.write(wrapper[8:])
        r = subprocess.run(["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-noverify", "-in",
                            os.path.join(d, "sig"), "-content", os.path.join(d, "cd"), "-out", "/dev/null"],
                           capture_output=True, text=True)
        helpers.rmtree(d)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_der_entitlements(self):
        ent = {"b": True, "a": "x", "n": 3, "l": ["p", False], "d": {"z": 1}}
        e = codesign.der_entitlements(ent)
        t, rest = der.read(e)
        self.assertEqual((t.tag, len(rest)), (0x70, 0))
        version, body = der.children(t.content)
        self.assertEqual(version.raw, der.integer(1))
        keys = [der.children(kv.content)[0].content.decode() for kv in der.children(body.content)]
        self.assertEqual(keys, sorted(ent))


class Bundles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.id, _, _ = identity()

    def test_signs_and_packs_an_app(self):
        """An app with a framework, loose dylibs (one fat) and a resource,
        signed (thin binaries straight from the archive into the signed IPA),
        a picture made its icon, packed and read back; then the signed IPA
        signed again (its binaries carry a signature to replace)."""
        from PIL import Image
        icons = {"CFBundlePrimaryIcon": {"CFBundleIconName": "AppIcon"}}
        files = [
            ("Payload/A.app/Info.plist", info("com.a", "A", {"CFBundleIcons": icons}), 0o644),
            ("Payload/A.app/A", macho(0x8000), 0o755),
            ("Payload/A.app/res.txt", b"resource" * 5000, 0o644),
            ("Payload/A.app/Frameworks/libx.dylib", macho(0xC000), 0o755),
            ("Payload/A.app/Frameworks/libfat.dylib", fat(macho(0x8000)), 0o755),
            ("Payload/A.app/Frameworks/F.framework/Info.plist", info("com.f", "F"), 0o644),
            ("Payload/A.app/Frameworks/F.framework/F", macho(0x8000), 0o755),
        ]
        d = scratch("ipa")
        src, out_path, twice = (os.path.join(d, n) for n in ("in.ipa", "out.ipa", "twice.ipa"))
        make_ipa(src, files)
        reported = []
        ipa = bundle.Ipa(src, lambda done, total: reported.append(done * 100 // total))
        self.assertEqual(reported[-1], 100)
        main = ipa.main_app()
        pic = io.BytesIO()
        Image.new("RGBA", (600, 400), (200, 30, 30, 255)).save(pic, "PNG")
        bundle.replace_icon(ipa, main, pic.getvalue())
        plan = bundle.Plan(self.id, {"Payload/A.app": bundle.Signing("com.a.T", b"profile",
                                                                     {"application-identifier": "T.com.a.T"})})
        steps = []
        packing = bundle.sign(ipa, plan, out_path, lambda n, t: steps.append((n, t)))
        self.assertEqual(steps[-1], (2, 2))
        size = ipa.write(packing)
        self.assertEqual(size, os.path.getsize(out_path))
        again = bundle.Ipa(out_path)
        bundle.Ipa.write(again, bundle.sign(again, plan, twice))
        for archive in (out_path, twice):
            with zipfile.ZipFile(archive) as z:
                self.assertIsNone(z.testzip())
                self.assertEqual(len(z.namelist()), len(files) + 7,
                                 "the files, the 4 icons, the profile and CodeResources ×2")
                for name in ("Payload/A.app/A", "Payload/A.app/Frameworks/libx.dylib",
                             "Payload/A.app/Frameworks/libfat.dylib", "Payload/A.app/Frameworks/F.framework/F"):
                    assert_pages(self, z.read(name), name)
        with zipfile.ZipFile(out_path) as z:
            read = lambda n: z.read(n)
            mode = lambda n: (z.getinfo(n).external_attr >> 16) & 0o777
            self.assertEqual(mode("Payload/A.app/A"), 0o755)
            plist = plistlib.loads(read("Payload/A.app/Info.plist"))
            self.assertEqual(plist["CFBundleIdentifier"], "com.a.T")
            primary = plist["CFBundleIcons"]["CFBundlePrimaryIcon"]
            self.assertNotIn("CFBundleIconName", primary)
            self.assertEqual(primary["CFBundleIconFiles"][0], "BariStoreIcon60x60")
            for name, px in bundle.ICON_FILES:
                self.assertEqual(Image.open(io.BytesIO(read("Payload/A.app/" + name))).size, (px, px))
            res = plistlib.loads(read("Payload/A.app/_CodeSignature/CodeResources"))
            hash2 = lambda n: res["files2"][n]["hash2"]
            self.assertEqual(hash2("res.txt"), hashlib.sha256(b"resource" * 5000).digest())
            for n in ("Frameworks/libx.dylib", "Frameworks/F.framework/F", "BariStoreIcon60x60@3x.png",
                      "Frameworks/F.framework/_CodeSignature/CodeResources"):
                self.assertEqual(hash2(n), hashlib.sha256(read("Payload/A.app/" + n)).digest(), n)
            self.assertEqual(res["files"]["res.txt"], hashlib.sha1(b"resource" * 5000).digest())
            self.assertIsNotNone(blob_at(read("Payload/A.app/A"), codesign.SLOT_SIGNATURE))
            self.assertEqual(read("Payload/A.app/res.txt"), b"resource" * 5000)
        helpers.rmtree(d)

    def test_peek_counts_and_refusals(self):
        d = scratch("peek")
        path = os.path.join(d, "a.ipa")
        make_ipa(path, [
            ("Payload/A.app/Info.plist", info("com.a", "A", {"CFBundleDisplayName": "Ä", "CFBundleShortVersionString":
                                                               "2.1"}), 0o644),
            ("Payload/A.app/A", macho(0x8000), 0o755),
            ("Payload/A.app/PlugIns/W.appex/Info.plist", info("com.a.w", "W"), 0o644),
            ("Payload/A.app/Watch/X.app/Info.plist", info("com.a.x", "X"), 0o644),
            ("Payload/A.app/Frameworks/F.framework/Info.plist", info("com.f", "F"), 0o644),
        ])
        p = bundle.peek(path)
        self.assertEqual((p.name, p.id, p.version, p.extensions, p.removable), ("Ä", "com.a", "2.1", 2, 1))
        junk = os.path.join(d, "junk.ipa")
        with open(junk, "wb") as f:
            f.write(os.urandom(300000))
        with self.assertRaises(bundle.BundleError) as e:
            bundle.peek(junk)
        self.assertEqual(str(e.exception), "这个文件不是 IPA。")
        helpers.rmtree(d)

    @unittest.skipUnless(helpers.RUST, "BARISTORE_RUST (rootshell's debug build) not set")
    def test_same_code_pages_as_main(self):
        """The IPA signed here and by the Rust build (`dev sign`): the same
        bundles, and every binary's code pages hash the same past the first
        (which holds the load commands, whose signature size depends on how
        each writes its plists)."""
        d = scratch("rust")
        files = [
            ("Payload/A.app/Info.plist", info("com.a", "A"), 0o644),
            ("Payload/A.app/A", macho(0x30000), 0o755),
            ("Payload/A.app/Frameworks/libx.dylib", macho(0xC000), 0o755),
            ("Payload/A.app/PlugIns/W.appex/Info.plist", info("com.a.w", "W"), 0o644),
            ("Payload/A.app/PlugIns/W.appex/W", macho(0x10000), 0o755),
        ]
        src = os.path.join(d, "in.ipa")
        make_ipa(src, files)
        ident, key_pem, cert = identity()
        pk8 = os.path.join(d, "k.pk8")
        subprocess.run(["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", key_pem, "-outform", "DER", "-out", pk8],
                       check=True)
        rust_out = os.path.join(d, "rust.ipa")
        r = subprocess.run([helpers.RUST, "dev", "sign", src, rust_out, cert, pk8, "TEAMID1234"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        ipa = bundle.Ipa(src)
        plan = bundle.Plan(ident)
        for b in ipa.bundles():
            if b.kind != bundle.FRAMEWORK:
                new = "%s.TEAMID1234" % b.id
                plan.bundles[b.dir] = bundle.Signing(new, b"profile", {
                    "application-identifier": "TEAMID1234." + new,
                    "com.apple.developer.team-identifier": "TEAMID1234", "get-task-allow": True})
        py_out = os.path.join(d, "py.ipa")
        ipa.write(bundle.sign(ipa, plan, py_out))
        with zipfile.ZipFile(rust_out) as zr, zipfile.ZipFile(py_out) as zp:
            self.assertEqual(sorted(zr.namelist()), sorted(zp.namelist()))
            for name in ("Payload/A.app/A", "Payload/A.app/Frameworks/libx.dylib",
                         "Payload/A.app/PlugIns/W.appex/W"):
                a, b = zr.read(name), zp.read(name)
                cda, cdb = blob_at(a, 0), blob_at(b, 0)
                pages = lambda cd: [cd[struct.unpack_from(">I", cd, 16)[0] + i * 32:][:32]
                                    for i in range(struct.unpack_from(">I", cd, 28)[0])]
                self.assertEqual(pages(cda)[1:], pages(cdb)[1:], name)
                self.assertEqual(cda[:8][:4], cdb[:4])
                ia, ib = plistlib.loads(zr.read("Payload/A.app/Info.plist")), plistlib.loads(
                    zp.read("Payload/A.app/Info.plist"))
                self.assertEqual(ia, ib)
        helpers.rmtree(d)


def with_uuid(m):
    """A thin Mach-O from macho() with an LC_UUID added after its load commands."""
    d = bytearray(m)
    ncmds, size = struct.unpack_from("<II", d, 16)
    at = 32 + size
    struct.pack_into("<II", d, at, 0x1B, 24)
    d[at + 8:at + 24] = bytes(range(16))
    struct.pack_into("<II", d, 16, ncmds + 1, size + 24)
    return bytes(d)


def uuid_of(m):
    ncmds = struct.unpack_from("<I", m, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", m, off)
        if cmd == 0x1B:
            return m[off + 8:off + 24]
        off += size
    return None


class LiveContainerCopies(unittest.TestCase):
    """LiveContainer2 / LiveContainer3 made from LiveContainer as LiveContainer
    makes them (LCUtils.m, archiveIPAWithBundleName)."""

    def test_copy(self):
        ident, _, _ = identity()
        lc = {"CFBundleIdentifier": "com.kdt.livecontainer", "CFBundleExecutable": "LiveContainer",
              "CFBundleName": "LiveContainer", "CFBundleShortVersionString": "3.8.0",
              "CFBundleURLTypes": [{"CFBundleURLName": "com.kdt.livecontainer", "CFBundleURLSchemes": ["livecontainer", "sidestore"]},
                                   {"CFBundleURLSchemes": ["other"]}],
              "UTExportedTypeDeclarations": [{"UTTypeIdentifier": "x"}], "INIntentsSupported": ["a"],
              "NSUserActivityTypes": ["b"], "CFBundleIcons": {"CFBundlePrimaryIcon": {"CFBundleIconName": "AppIcon"}}}
        exe = with_uuid(macho(0x8000))
        src = os.path.join(scratch("lc"), "LiveContainer.ipa")
        make_ipa(src, [("Payload/LiveContainer.app/Info.plist", plistlib.dumps(lc), 0o644),
                       ("Payload/LiveContainer.app/LiveContainer", exe, 0o755),
                       ("Payload/LiveContainer.app/PlugIns/W.appex/Info.plist", info("com.kdt.livecontainer.W", "W"), 0o644),
                       ("Payload/LiveContainer.app/PlugIns/W.appex/W", macho(0x8000), 0o755),
                       ("Payload/LiveContainer.app/Frameworks/SideStore.framework/Info.plist", info("com.SideStore", "SideStore"), 0o644),
                       ("Payload/LiveContainer.app/Frameworks/SideStore.framework/SideStore", macho(0x8000), 0o755),
                       ("Payload/LiveContainer.app/Intents.intentdefinition", b"x", 0o644),
                       ("Payload/LiveContainer.app/Metadata.appintents/extract.actionsdata", b"x", 0o644),
                       ("Payload/LiveContainer.app/AppIconGrey60x60@2x.png", b"png", 0o644)])
        ipa = bundle.Ipa(src)
        bundle.livecontainer_copy(ipa, "LiveContainer2", "TEAM123456")
        main = ipa.main_app()
        i = main.info
        self.assertEqual((main.id, main.name, main.executable), ("com.kdt.LiveContainer2", "LiveContainer2", "LiveContainer2"))
        self.assertEqual(i["CFBundleURLTypes"], [{"CFBundleURLName": "com.kdt.livecontainer", "CFBundleURLSchemes": ["livecontainer2"]}])
        self.assertEqual(i["PrimaryLiveContainerTeamId"], "TEAM123456")
        self.assertEqual(i["CFBundleIcons"]["CFBundlePrimaryIcon"]["CFBundleIconFiles"], ["AppIconGrey60x60"])
        for key in ("UTExportedTypeDeclarations", "INIntentsSupported", "NSUserActivityTypes"):
            self.assertNotIn(key, i)
        self.assertEqual(sorted(ipa.files), ["Payload/LiveContainer.app/AppIconGrey60x60@2x.png",
                                             "Payload/LiveContainer.app/Info.plist",
                                             "Payload/LiveContainer.app/LiveContainer2"])
        changed = ipa.files["Payload/LiveContainer.app/LiveContainer2"].data
        self.assertEqual(len(changed), len(exe))
        self.assertNotEqual(uuid_of(changed), uuid_of(exe))
        self.assertEqual(changed[:16] + changed[uuid_at(exe) + 16:], exe[:16] + exe[uuid_at(exe) + 16:])
        # It signs and packs like any app.
        out = os.path.join(scratch("lc2"), "out.ipa")
        plan = bundle.Plan(ident, {main.dir: bundle.Signing("com.kdt.LiveContainer2.TEAM123456", b"profile",
                                                            {"application-identifier": "TEAM123456.com.kdt.LiveContainer2.TEAM123456"})})
        ipa.write(bundle.sign(ipa, plan, out))
        with zipfile.ZipFile(out) as z:
            self.assertIsNone(z.testzip())
            assert_pages(self, z.read("Payload/LiveContainer.app/LiveContainer2"), "LiveContainer2")
            signed = plistlib.loads(z.read("Payload/LiveContainer.app/Info.plist"))
        self.assertEqual(signed["CFBundleIdentifier"], "com.kdt.LiveContainer2.TEAM123456")
        self.assertEqual(signed["CFBundleURLTypes"][0]["CFBundleURLSchemes"], ["livecontainer2"])

    def test_options_carry_the_copy(self):
        from baristore import install
        o = install.Options.of({"copy": "LiveContainer3"})
        self.assertEqual(o.json()["copy"], "LiveContainer3")
        self.assertEqual(install.Options.of({"copy": "Anything"}).copy, "")
        e = install.Installed(options={"copy": "LiveContainer2"})
        self.assertEqual(e.signing_options().copy, "LiveContainer2")


def uuid_at(m):
    ncmds = struct.unpack_from("<I", m, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", m, off)
        if cmd == 0x1B:
            return off + 8
        off += size
    return None


class P12(unittest.TestCase):
    def test_openssl_both_ways(self):
        """Ours opens with OpenSSL (its MAC checked: a wrong password is
        refused), and OpenSSL 3's opens here, with its password only."""
        d = scratch("p12")
        key, cert = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Test", "-days",
                        "1", "-keyout", key, "-out", cert], check=True, capture_output=True)
        cert_der = subprocess.run(["openssl", "x509", "-in", cert, "-outform", "DER"], check=True,
                                  capture_output=True).stdout
        from cryptography.hazmat.primitives import serialization
        with open(key, "rb") as f:
            k = serialization.load_pem_private_key(f.read(), None)
        ours = os.path.join(d, "ours.p12")
        with open(ours, "wb") as f:
            f.write(p12.pkcs12(cert_der, k, "A1B2C3D4-MACHINE", "BariStore"))
        r = subprocess.run(["openssl", "pkcs12", "-in", ours, "-passin", "pass:A1B2C3D4-MACHINE", "-nodes"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("friendlyName: BariStore", r.stdout)
        self.assertIn("BEGIN PRIVATE KEY", r.stdout)
        self.assertNotEqual(subprocess.run(["openssl", "pkcs12", "-in", ours, "-passin", "pass:wrong", "-nodes"],
                                           capture_output=True).returncode, 0)
        with open(ours, "rb") as f:
            c, back = p12.open_p12(f.read(), "A1B2C3D4-MACHINE")
        self.assertEqual(c, cert_der)
        self.assertEqual(back.private_numbers(), k.private_numbers())
        theirs = os.path.join(d, "o.p12")
        subprocess.run(["openssl", "pkcs12", "-export", "-inkey", key, "-in", cert, "-passout", "pass:secret",
                        "-out", theirs], check=True, capture_output=True)
        with open(theirs, "rb") as f:
            data = f.read()
        self.assertEqual(p12.open_p12(data, "secret")[0], cert_der)
        with self.assertRaises(p12.P12Error):
            p12.open_p12(data, "wrong")
        with self.assertRaises(p12.P12Error):
            p12.open_p12(b"not a p12", "x")
        helpers.rmtree(d)


class Der(unittest.TestCase):
    def test_encoding_and_apple_root(self):
        self.assertEqual(der.oid("1.2.840.113549.1.1.11"), bytes.fromhex("06092a864886f70d01010b"))
        self.assertEqual(der.length(300), b"\x82\x01\x2c")
        t, rest = der.read(der.tlv(0x04, b"\1" * 300))
        self.assertEqual((len(t.content), len(rest)), (300, 0))
        with open(os.path.join(helpers.ROOT, "baristore", "certs", "AppleRootCA.cer"), "rb") as f:
            i = der.cert_info(f.read())
        self.assertEqual(der.name_value(i.subject, "2.5.4.3"), "Apple Root CA")
        self.assertEqual((i.not_before, i.not_after), (1146001236, 2054670036))
        t, _ = der.read(der.tlv(0x17, b"251121083000Z"))
        self.assertEqual(der.time(t), 1763713800)
        self.assertEqual(der.utc_time(1763713800), der.tlv(0x17, b"251121083000Z"))
        t, _ = der.read(der.tlv(0x18, b"20500101000000Z"))
        self.assertEqual(der.time(t), 2524608000)


if __name__ == "__main__":
    unittest.main()
