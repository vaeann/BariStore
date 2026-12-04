"""`baristore update` and Options › Update BariStore: the newest build of
the branch BariStore is published on (`BRANCH`), its package taken from
GitHub's tarball of the branch, checked (its version, every file compiles)
and put in place of the installed one in one rename; the running store then
starts again into it at the same address (main.py), as Open Minis's
supervisor did."""

import io
import os
import re
import shutil
import tarfile

from . import BRANCH, REPOSITORY, VERSION, http, state, store
from .log import line as log

VERSION_URL = "https://raw.githubusercontent.com/%s/%s/baristore/__init__.py" % (REPOSITORY, BRANCH)
TARBALL_URL = "https://codeload.github.com/%s/tar.gz/refs/heads/%s" % (REPOSITORY, BRANCH)


def app_dir():
    """Where the install keeps the code (~/Documents/.baristore/app, holding
    the package `baristore`)."""
    return state.path("app")


def key(version):
    """A version for comparing: 1.2.4-alpha.1 < 1.2.4 < 1.2.5."""
    m = re.match(r"(\d+)\.(\d+)\.(\d+)(?:-[a-z]+\.?(\d+))?$", version.strip())
    if not m:
        return None
    major, minor, patch, pre = m.groups()
    return int(major), int(minor), int(patch), (0, int(pre)) if pre else (1, 0)


def version_in(text):
    m = re.search(r'^VERSION = "([^"]+)"', text, re.M)
    return m.group(1) if m else None


def published():
    """The version the branch holds now."""
    try:
        r = store.client().get(VERSION_URL, headers={"Cache-Control": "no-cache"})
        text = r.text()
    except http.HttpError as e:
        raise RuntimeError("问不到最新版本：%s" % e) from e
    version = version_in(text) if r.ok else None
    if not version or key(version) is None:
        raise RuntimeError("这个分支没有 BariStore 版本（HTTP %d）" % r.status)
    return version


def newer_available():
    """Whether the branch holds a newer build than this one."""
    return key(published()) > key(VERSION)


def download_and_replace(step):
    """The newest build in place of this one; its version, or None when this
    one is the newest."""
    step("正在问最新版本")
    version = published()
    if key(version) <= key(VERSION):
        return None
    # Compared resolved: on iOS /var is a link to /private/var, and the
    # command's path and $HOME name the same folder each their own way (owner,
    # 1.2.4-alpha.1: "BariStore runs from /var/mobile/…, not from its install").
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if os.path.realpath(here) != os.path.realpath(app_dir()):
        raise RuntimeError("BariStore 是从 %s 运行的，不在它的安装位置：更新那一份本身。" % here)
    step("正在下载 BariStore %s" % version)
    try:
        r = store.client().get(TARBALL_URL, timeout=300)
        if not r.ok:
            r.read()
            raise RuntimeError("下载失败：HTTP %d" % r.status)
        data = r.read()
    except http.HttpError as e:
        raise RuntimeError("下载失败：%s" % e) from e
    log("update: %s downloaded (%d KB)" % (version, len(data) // 1000))
    step("正在检查新版本")
    new = app_dir() + ".new"
    state.remove_tree(new)
    try:
        unpack(data, new)
        with open(os.path.join(new, "baristore", "__init__.py"), encoding="utf-8") as f:
            got = version_in(f.read())
        if got != version:
            raise RuntimeError("下载的是 %s 版，不是 %s 版" % (got, version))
        # Compiled in memory: no file is written. It was compiled into a
        # TemporaryDirectory, whose clean-up is shutil.rmtree, which hung the
        # running store as Clear cache had (owner, alpha.4 and alpha.5: the
        # page's update stopped the store; `baristore update`, alone, did not).
        for root, _, names in os.walk(os.path.join(new, "baristore")):
            for name in names:
                if name.endswith(".py"):
                    path = os.path.join(root, name)
                    with open(path, "rb") as f:
                        compile(f.read(), path, "exec", dont_inherit=True)
        log("update: %s checked" % version)
    except (RuntimeError, OSError, ValueError, SyntaxError, tarfile.TarError) as e:
        state.remove_tree(new)
        raise RuntimeError("新版本用不了（%s）；什么都没改" % e) from e
    old = app_dir() + ".old"
    state.remove_tree(old)
    os.rename(app_dir(), old)
    os.rename(new, app_dir())
    state.remove_tree(old)
    # The command in ~/Documents/bin, as install.sh puts it there.
    command = os.path.join(os.path.dirname(state.home()), "bin", "baristore")
    if os.path.isfile(command):
        try:
            shutil.copyfile(os.path.join(app_dir(), "baristore", "command.py"), command)
        except OSError as e:
            log("update: %s not replaced: %s" % (command, e))
    log("update: %s installed in place of %s" % (version, VERSION))
    return version


def unpack(data, into):
    """The package folder of GitHub's tarball (<repo>-<branch>/baristore/…)
    into `into`/baristore, nothing else, no path out of it."""
    count = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        for m in t.getmembers():
            parts = m.name.split("/")
            if len(parts) < 3 or parts[1] != "baristore" or ".." in parts or not (m.isfile() or m.isdir()):
                continue
            target = os.path.join(into, *parts[1:])
            if m.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with t.extractfile(m) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            count += 1
    if not count:
        raise RuntimeError("下载的东西里没有 BariStore")
