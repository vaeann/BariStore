"""The install line (docs/install.sh piped to dash, as a-Shell runs it; it
installs nothing outside a-Shell), the installed `baristore` command,
`baristore update` from a local server, and the launcher starting again into
a new build."""

import http.server
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def tarball(version=None, prefix="BariStore-main"):
    """GitHub's tarball of the branch, from this checkout (optionally with
    another VERSION)."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        for root, dirs, names in os.walk(os.path.join(ROOT, "baristore")):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for name in names:
                path = os.path.join(root, name)
                rel = os.path.relpath(path, ROOT)
                with open(path, "rb") as f:
                    data = f.read()
                if version and rel == os.path.join("baristore", "__init__.py"):
                    data = data.replace(b'VERSION = "', b'VERSION = "%s" #' % version.encode(), 1)
                info = tarfile.TarInfo("%s/%s" % (prefix, rel))
                info.size = len(data)
                info.mode = 0o644
                t.addfile(info, io.BytesIO(data))
        info = tarfile.TarInfo(prefix + "/README.md")
        info.size = 2
        t.addfile(info, io.BytesIO(b"x\n"))
    return out.getvalue()


def version_now():
    from importlib.util import module_from_spec, spec_from_file_location
    spec = spec_from_file_location("v", os.path.join(ROOT, "baristore", "__init__.py"))
    m = module_from_spec(spec)
    spec.loader.exec_module(m)
    return m.VERSION


class Install(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="baristore-install-")
        self.docs = os.path.join(self.home, "Documents")
        os.makedirs(self.docs)
        self.tar = os.path.join(self.home, "b.tar.gz")
        with open(self.tar, "wb") as f:
            f.write(tarball())

    def tearDown(self):
        shutil.rmtree(self.home, ignore_errors=True)

    def env(self, **more):
        e = {k: v for k, v in os.environ.items() if not k.startswith("BARISTORE")}
        e.update(HOME=self.home, BARISTORE_TARBALL="file://" + self.tar, TERM_PROGRAM="a-Shell")
        e.update(more)
        return e

    def install(self, **more):
        with open(os.path.join(ROOT, "docs", "install.sh"), "rb") as f:
            script = f.read()
        r = subprocess.run(["sh"], input=script, capture_output=True, env=self.env(**more), cwd=self.docs,
                           timeout=60)
        return r.stdout.decode() + r.stderr.decode()

    def test_install_reinstall_and_command(self):
        # What the pairing tool this branch held before left.
        lab = os.path.join(self.docs, "BariStore")
        os.makedirs(os.path.join(lab, "pairing"))
        os.makedirs(os.path.join(lab, "data"))
        for name in ("pair.py", "page.html", "pairing/host.py", "data/pairing.plist"):
            with open(os.path.join(lab, name), "w") as f:
                f.write("x")
        out = self.install()
        self.assertIn("baristore %s" % version_now(), out)
        self.assertIn("装好了", out)
        command = os.path.join(self.docs, "bin", "baristore")
        self.assertTrue(os.access(command, os.X_OK))
        self.assertTrue(os.path.isfile(os.path.join(self.docs, ".baristore", "app", "baristore", "page.html")))
        self.assertEqual(sorted(os.listdir(lab)), ["data"])
        self.assertTrue(os.path.isfile(os.path.join(lab, "data", "pairing.plist")))
        self.assertFalse(os.path.exists(os.path.join(self.docs, ".baristore", "install")))
        # The command alone (#!/usr/bin/env python3), from anywhere.
        r = subprocess.run([command, "--version"], capture_output=True, env=self.env(), cwd="/", timeout=30)
        self.assertEqual(r.stdout.decode().strip(), "baristore %s" % version_now())
        r = subprocess.run([command, "nonsense"], capture_output=True, env=self.env(), timeout=30)
        self.assertIn("baristore refresh", r.stdout.decode())
        # One plain line, as a Shortcut gets it.
        r = subprocess.run([command, "refresh"], capture_output=True, env=self.env(), timeout=60)
        self.assertEqual((r.stdout.decode(), r.returncode), ("No apps to refresh.\n", 0))
        r = subprocess.run([command, "openjit", "com.example.none"], capture_output=True, env=self.env(), timeout=60)
        self.assertEqual((r.stdout.decode(), r.returncode),
                         ("Can't open com.example.none with JIT: BariStore did not install it.\n", 1))
        # Again: the newest build in place of the installed one.
        marker = os.path.join(self.docs, ".baristore", "app", "baristore", "old-file")
        open(marker, "w").close()
        self.assertIn("装好了", self.install())
        self.assertFalse(os.path.exists(marker))
        # Data stays.
        self.assertTrue(os.path.isdir(os.path.join(self.docs, ".baristore")))

    def test_nothing_outside_a_shell(self):
        # Open Minis's and rootshell's lines reach the same script: it says where BariStore went.
        out = self.install(TERM_PROGRAM="")
        self.assertIn("BariStore 现在跑在 a-Shell", out)
        self.assertIn("切换到 a-Shell", out)
        self.assertEqual(os.listdir(self.docs), [])
        r = subprocess.run(["sh", "-c", open(os.path.join(ROOT, "docs", "install.sh")).read()], capture_output=True,
                           env=self.env(TERM_PROGRAM="rootshell"), cwd=self.docs, timeout=60)
        self.assertIn("curl -fsSL https://vaeann.github.io/BariStore/install.sh | sh", r.stdout.decode())
        self.assertEqual(os.listdir(self.docs), [])

    def test_failed_download_keeps_the_install(self):
        self.install()
        out = self.install(BARISTORE_TARBALL="file://" + self.tar + ".missing")
        self.assertIn("下载失败", out)
        self.assertNotIn("装好了", out)
        self.assertTrue(os.path.isfile(os.path.join(self.docs, ".baristore", "app", "baristore", "__init__.py")))
        with open(self.tar, "wb") as f:
            f.write(b"not a tarball")
        out = self.install()
        self.assertIn("下载的东西坏了", out)
        self.assertTrue(os.path.isfile(os.path.join(self.docs, ".baristore", "app", "baristore", "__init__.py")))


class Serve(http.server.BaseHTTPRequestHandler):
    files = {}

    def do_GET(self):
        data = self.files.get(self.path)
        self.send_response(200 if data is not None else 404)
        self.send_header("Content-Length", str(len(data or b"")))
        self.end_headers()
        self.wfile.write(data or b"")

    def log_message(self, *a):
        pass


class Update(unittest.TestCase):
    """update.download_and_replace on an installed copy, in a child Python
    (the installed package, not this checkout's, must be the one imported)."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="baristore-update-")
        os.makedirs(os.path.join(self.home, "Documents"))
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Serve)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        tar = os.path.join(self.home, "b.tar.gz")
        with open(tar, "wb") as f:
            f.write(tarball())
        env = {k: v for k, v in os.environ.items() if not k.startswith("BARISTORE")}
        env.update(HOME=self.home, BARISTORE_TARBALL="file://" + tar, TERM_PROGRAM="a-Shell")
        self.env = env
        with open(os.path.join(ROOT, "docs", "install.sh"), "rb") as f:
            subprocess.run(["sh"], input=f.read(), capture_output=True, env=env, timeout=60, check=True)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        shutil.rmtree(self.home, ignore_errors=True)

    def update(self, published, tar_version):
        base = "http://127.0.0.1:%d" % self.server.server_address[1]
        Serve.files = {"/init": ('VERSION = "%s"\n' % published).encode(), "/tar": tarball(tar_version)}
        # The install is imported through a link to HOME, as iOS names /private/var/mobile/… /var/mobile/….
        link = os.path.join(tempfile.mkdtemp(prefix="baristore-var-"), "home")
        os.symlink(self.home, link)
        program = (
            "import os, sys\n"
            "sys.path.insert(0, os.path.join(%r, 'Documents', '.baristore', 'app'))\n"
            "from baristore import update\n"
            "update.VERSION_URL = %r\n"
            "update.TARBALL_URL = %r\n"
            "try:\n"
            "    print('RESULT', update.download_and_replace(lambda s: None))\n"
            "except RuntimeError as e:\n"
            "    print('ERROR', e)\n" % (link, base + "/init", base + "/tar"))
        r = subprocess.run([sys.executable, "-I", "-c", program], capture_output=True, env=self.env, timeout=60)
        return r.stdout.decode().strip() + r.stderr.decode()

    def installed_version(self):
        with open(os.path.join(self.home, "Documents", ".baristore", "app", "baristore", "__init__.py")) as f:
            return f.read().split('VERSION = "')[1].split('"')[0]

    def test_update(self):
        now = version_now()
        self.assertEqual(self.update(now, None), "RESULT None")
        # A download that is not the version published changes nothing.
        self.assertIn("ERROR 新版本用不了", self.update("9.9.9", "9.9.8"))
        self.assertEqual(self.installed_version(), now)
        command = os.path.join(self.home, "Documents", "bin", "baristore")
        with open(command, "a") as f:
            f.write("# old\n")
        self.assertEqual(self.update("9.9.9", "9.9.9"), "RESULT 9.9.9")
        self.assertEqual(self.installed_version(), "9.9.9")
        with open(command) as f:
            self.assertNotIn("# old", f.read())
        self.assertTrue(os.access(command, os.X_OK))
        self.assertFalse(os.path.exists(os.path.join(self.home, "Documents", ".baristore", "app.new")))
        self.assertFalse(os.path.exists(os.path.join(self.home, "Documents", ".baristore", "app.old")))


class Launcher(unittest.TestCase):
    def test_starts_again_into_the_new_build(self):
        d = tempfile.mkdtemp(prefix="baristore-launcher-")
        pkg = os.path.join(d, "baristore")
        os.makedirs(pkg)
        shutil.copy(os.path.join(ROOT, "baristore", "launcher.py"), pkg)
        open(os.path.join(pkg, "__init__.py"), "w").close()
        # The new build answers 7 when it gets what the old one kept.
        new_main = "UPDATED = 75\n\ndef main(argv, restarted, kept):\n    return 7 if restarted and kept['from'] == 1 else 1\n"
        with open(os.path.join(pkg, "main.py"), "w") as f:
            f.write("UPDATED = 75\n\n\ndef main(argv, restarted, kept):\n"
                    "    kept['from'] = 1\n"
                    "    with open(__file__, 'w') as f:\n"
                    "        f.write(%r)\n"
                    "    return UPDATED\n" % new_main)
        program = ("import sys\nsys.path.insert(0, %r)\nsys.dont_write_bytecode = True\n"
                   "from baristore import launcher\nprint(launcher.run([]))\n" % d)
        r = subprocess.run([sys.executable, "-I", "-c", program], capture_output=True, timeout=30)
        self.assertEqual(r.stdout.decode().strip(), "7", r.stderr.decode())
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
