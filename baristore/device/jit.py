"""JIT for apps signed with get-task-allow (every app BariStore installs),
the way StikDebug does it over the same pairing and LocalDevVPN:

1. The Developer Disk Image: on iOS 26.4+ a cryptex, installed through
   cryptexd (`com.apple.security.cryptexd.remote`) with a Cryptex1 ticket
   Apple's TSS signs for this device. The files come from
   doronz88/DeveloperDiskImage, as StikDebug downloads them.
2. The app is launched (stopped, when it asks for JIT itself) through
   CoreDevice's app service.
3. debugserver (`com.apple.internal.dt.remote.debugproxy`, there once the
   image is installed) attaches. On a device with TXM, apps that ask for
   their JIT memory (`brk #0xf00d`, StikDebug's universal.js; `brk #0x69`,
   legacy.js and maciOS.js; Geode's) are served as StikDebug's scripts serve
   them, until they let go; any other app, and every app without TXM, is
   detached at once, which is all JIT needs there.

Protocols read from jkcoxson/idevice (MIT): cryptexd, tss, core_device
app_service, debug_proxy, heartbeat. Script behaviour from StikDebug (AGPL), not code."""

import os
import plistlib
import re
import threading
import uuid

from .. import ashell, awake, http, state
from ..log import line as log
from . import services
from .xpc import I64, FileTransfer, RemoteXpc

DDI_BASE = ("https://raw.githubusercontent.com/doronz88/DeveloperDiskImage/main/PersonalizedImages/"
            "Xcode_iOS_DDI_Cryptex")
TSS_URL = "http://gs.apple.com/TSS/controller?action=2"
CRYPTEXD = "com.apple.security.cryptexd.remote"
APP_SERVICE = "com.apple.coredevice.appservice"
DEBUG_PROXY = "com.apple.internal.dt.remote.debugproxy"
DDI_IDENTIFIER = "com.apple.MobileAsset.DDI"
# The four payloads a cryptex install pushes besides the ticket.
PAYLOADS = ("Cryptex1,GenericDmg", "Cryptex1,GenericTrustCache", "Cryptex1,CryptexInfoPlist",
            "Cryptex1,GenericVolume")


class JitError(Exception):
    pass


def _d(v, *path):
    for p in path:
        v = v.get(p) if isinstance(v, dict) else None
    return v


# --- cryptexd -----------------------------------------------------------------------

def cryptexd(session, routine, argv, files=()):
    """One cryptexd routine on its own connection (the daemon serves one each)."""
    conn = session.connect((CRYPTEXD,))
    try:
        x = RemoteXpc.connect(conn)
        x.send({"routine": routine, "argv": argv}, True)
        for id, data in files:
            x.send_file(id, data)
        reply = x.recv()
    finally:
        conn.close()
    if not isinstance(reply, dict):
        raise JitError("cryptexd answered without a dictionary")
    err = reply.get("cferr")
    if isinstance(err, dict):
        raise JitError("cryptexd %s: %s" % (routine, _d(err, "cferr_userinfo", "NSLocalizedDescription") or "error"))
    code = reply.get("error")
    if code not in (0, None):
        raise JitError("cryptexd %s failed (errno %s)" % (routine, code))
    return reply.get("argv")


def ddi_installed(session):
    argv = cryptexd(session, "copy-installed", {})
    listed = _d(argv, "remote-cryptex-array")
    return any(_d(c, "remote-cryptex-identifier") == DDI_IDENTIFIER for c in listed or [])


def cryptex_identity(manifest):
    """The build identity whose variant is the developer disk image cryptex."""
    for i in manifest.get("BuildIdentities") or []:
        variant = _d(i, "Info", "Variant")
        if isinstance(variant, str) and variant.endswith("Developer Disk Image Cryptex"):
            return i
    raise JitError("the disk image's BuildManifest has no cryptex identity")


def _payload_name(identity, key):
    name = _d(identity, "Manifest", key, "Info", "Path")
    return name if isinstance(name, str) else None


def _number(v, key):
    if isinstance(v, bool):
        raise JitError("%s is not a number" % key)
    if isinstance(v, int):
        if v < 0:
            raise JitError("%s is negative" % key)
        return v
    if isinstance(v, str):
        try:
            return int(v[2:], 16) if v.startswith("0x") else int(v)
        except ValueError:
            raise JitError("%s: %s" % (key, v))
    raise JitError("the cryptex identity has no %s" % key)


def _manifest(client):
    path = os.path.join(state.path("ddi"), "BuildManifest.plist")
    try:
        with open(path, "rb") as f:
            data = f.read()
        if data:
            return plistlib.loads(data)
    except (OSError, plistlib.InvalidFileException):
        pass
    return plistlib.loads(_fetch(client, "BuildManifest.plist"))


def ddi_download_size(client):
    """How many bytes the disk image still needs to download (0 when it is
    kept already): the manifest, then the size each payload's server gives."""
    d = state.path("ddi")
    try:
        identity = cryptex_identity(_manifest(client))
    except (http.HttpError, plistlib.InvalidFileException) as e:
        raise JitError("disk image: %s" % e) from e
    total = 0
    for key in PAYLOADS:
        name = _payload_name(identity, key)
        if not name:
            continue
        p = os.path.join(d, name)
        if os.path.exists(p) and os.path.getsize(p) > 0:
            continue
        try:
            r = client.head("%s/%s" % (DDI_BASE, name))
            r.read()
            total += r.content_length() or 0
        except http.HttpError:
            pass
    return total


def _fetch(client, name):
    """A disk image file, downloaded once and kept in ~/.baristore/ddi."""
    d = state.path("ddi")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, name)
    try:
        with open(path, "rb") as f:
            data = f.read()
        if data:
            return data
    except OSError:
        pass
    try:
        r = client.get("%s/%s" % (DDI_BASE, name), timeout=900)
        if not r.ok:
            r.read()
            raise JitError("磁盘镜像下载失败：HTTP %d" % r.status)
        data = r.read()
    except http.HttpError as e:
        raise JitError("磁盘镜像下载失败：%s" % e) from e
    tmp = path + ".part"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    return data


def _ddi_files(client, progress):
    progress("正在下载开发者磁盘镜像")
    identity = cryptex_identity(plistlib.loads(_fetch(client, "BuildManifest.plist")))
    payloads = []
    for key in PAYLOADS:
        name = _payload_name(identity, key)
        if not name:
            raise JitError("the manifest names no file for %s" % key)
        payloads.append(_fetch(client, name))
    return identity, payloads


def cryptex_ticket(client, identity, chip, nonce):
    """Apple's Cryptex1 ticket for this device and nonce (TSS)."""
    req = {"@HostPlatformInfo": "mac", "@VersionInfo": "libauthinstall-1033.0.2",
           "@UUID": str(uuid.uuid4()).upper(), "@Cryptex1,Ticket": True,
           "Cryptex1,ChipID": _number(identity.get("Cryptex1,ChipID"), "Cryptex1,ChipID"),
           "Cryptex1,ProductClass": _number(identity.get("Cryptex1,ProductClass"), "Cryptex1,ProductClass")}
    for key in ("Cryptex1,Type", "Cryptex1,SubType", "Cryptex1,UseProductClass", "Cryptex1,NonceDomain",
                "Cryptex1,Version", "Cryptex1,PreauthorizationVersion"):
        if key not in identity:
            raise JitError("the cryptex identity has no %s" % key)
        req[key] = identity[key]
    req["Cryptex1,Nonce"] = nonce
    production = chip.get("img4_chip_cpro")
    if not isinstance(production, (bool, int)):
        raise JitError("the device did not say whether it is a production device")
    req["Cryptex1,ProductionMode"] = bool(production)

    def field(k):
        v = chip.get(k)
        if not isinstance(v, int):
            raise JitError("the device sent no %s" % k)
        return v

    req["Cryptex1,UDID"] = field("img4_chip_chip").to_bytes(8, "big") + field("img4_chip_ecid").to_bytes(8, "big")
    req["Cryptex1,UniqueTagList"] = b""
    for key, entry in (identity.get("Manifest") or {}).items():
        if key.startswith("Cryptex1,") and isinstance(entry, dict) and _d(entry, "Info", "Personalize") is True \
                and "Digest" in entry:
            req[key] = {"Digest": entry["Digest"]}
    try:
        r = client.post(TSS_URL, headers={"Cache-Control": "no-cache", "Content-type": 'text/xml; charset="utf-8"',
                                          "User-Agent": "InetURL/1.0"},
                        body=plistlib.dumps(req, fmt=plistlib.FMT_XML), timeout=60)
        text = r.text()
    except http.HttpError as e:
        raise JitError("Apple's signing server: %s" % e) from e
    if "REQUEST_STRING=" not in text:
        raise JitError("Apple's signing server refused the disk image (%s)" % text.split("&REQUEST_STRING=")[0][:200])
    try:
        reply = plistlib.loads(text.split("REQUEST_STRING=", 1)[1].encode())
    except Exception as e:
        raise JitError("TSS answer: %s" % e) from e
    ticket = reply.get("Cryptex1,Ticket") or reply.get("ApImg4Ticket")
    if not isinstance(ticket, bytes):
        raise JitError("Apple's answer has no Cryptex1 ticket")
    return ticket


def ensure_ddi(session, client, progress):
    """Installs the developer disk image unless it already is. True when it
    was installed now (the RSD service list then needs a fresh session)."""
    if ddi_installed(session):
        return False
    identity, payloads = _ddi_files(client, progress)
    progress("正在让 Apple 给这台设备的磁盘镜像签名")
    chip = cryptexd(session, "read-personalization-id", {})
    if not isinstance(chip, dict):
        raise JitError("cryptexd sent no personalization identifiers")
    domain = _number(identity.get("Cryptex1,NonceDomain"), "Cryptex1,NonceDomain")
    blob = _d(cryptexd(session, "get-nonce", {"nonce-domain-handle": domain}), "nonce")
    # A 2-byte lead, the nonce, then its length as little-endian u32.
    if not isinstance(blob, bytes) or len(blob) < 6:
        raise JitError("cryptexd sent a malformed nonce")
    n = int.from_bytes(blob[-4:], "little")
    if 2 + n > len(blob):
        raise JitError("cryptexd sent a malformed nonce")
    ticket = cryptex_ticket(client, identity, chip, blob[2:2 + n])
    progress("正在安装开发者磁盘镜像")

    def need(k):
        if k not in identity:
            raise JitError("the cryptex identity has no %s" % k)
        return identity[k]

    properties = {"Cryptex1,UseProductClass": need("Cryptex1,UseProductClass"), "MountedCryptex": False,
                  "Cryptex1,SubType": _number(need("Cryptex1,SubType"), "Cryptex1,SubType"),
                  "Cryptex1,NonceDomain": domain, "Cryptex1,Version": need("Cryptex1,Version"),
                  "Cryptex1,PreauthVersion": need("Cryptex1,PreauthorizationVersion")}
    # image, trustcache, ticket, info, volume hash: transfer ids 1-5.
    files = [payloads[0], payloads[1], ticket, payloads[2], payloads[3]]
    argv = {"auth": 0, "client-version": 3, "cryptex1-properties": properties, "image-type-index": I64(10),
            "nonce-persistence": 1, "persistence": 2}
    for i, key in enumerate(("image", "trustcache", "im4m", "info", "volumehash")):
        argv[key] = FileTransfer(i + 1, len(files[i]))
    cryptexd(session, "install", argv, [(i + 1, f) for i, f in enumerate(files)])
    log("jit: developer disk image installed")
    return True


# --- app service ----------------------------------------------------------------------

def launch(session, bundle_id, stopped):
    """Launches the app, stopped at its first instruction when `stopped`
    (apps served through brk must not run before the debugger is there); its
    pid."""
    conn = session.connect((APP_SERVICE,))
    try:
        x = RemoteXpc.connect(conn)
        version = {"originalComponentsCount": I64(2), "components": [629, 3], "stringValue": "629.3"}
        request = {
            "CoreDevice.CoreDeviceDDIProtocolVersion": I64(0),
            "CoreDevice.action": {},
            "CoreDevice.coreDeviceVersion": version,
            "CoreDevice.deviceIdentifier": str(uuid.uuid4()),
            "CoreDevice.featureIdentifier": "com.apple.coredevice.feature.launchapplication",
            "CoreDevice.input": {
                "applicationSpecifier": {"bundleIdentifier": {"_0": bundle_id}},
                "options": {"arguments": [], "environmentVariables": {}, "standardIOUsesPseudoterminals": True,
                            "startStopped": stopped, "terminateExisting": True, "user": {"active": True},
                            "platformSpecificOptions": plistlib.dumps({}, fmt=plistlib.FMT_XML)},
                "standardIOIdentifiers": {}},
            "CoreDevice.invocationIdentifier": str(uuid.uuid4()),
        }
        x.send(request, True)
        reply = x.recv()
    finally:
        conn.close()
    output = _d(reply, "CoreDevice.output")
    if not isinstance(output, dict):
        raise JitError("设备没启动这个应用：%r" % (_d(reply, "CoreDevice.error"),))
    pid = _d(output, "processToken", "processIdentifier")
    if not isinstance(pid, int):
        raise JitError("the launch answer has no process id")
    return pid


# --- debugserver -------------------------------------------------------------------------

class Gdb:
    """GDB remote serial protocol to debugserver, acknowledgements off."""

    def __init__(self, conn):
        self.conn, self.ack = conn, True

    def _byte(self, timeout=20):
        return self.conn.read_exact(1, timeout)[0]

    def send_raw(self, data):
        self.conn.write_all(data)

    def command(self, packet, timeout=20):
        self.send_raw(b"$%s#%02x" % (packet.encode(), sum(packet.encode()) & 0xFF))
        return self.response(timeout)

    def response(self, timeout=20):
        """One reply packet, with run-length encoding and escapes undone."""
        while self._byte(timeout) != ord("$"):
            pass
        out = bytearray()
        while True:
            b = self._byte(timeout)
            if b == ord("#"):
                break
            if b == ord("}"):
                out.append(self._byte(timeout) ^ 0x20)
            elif b == ord("*"):
                n = max(self._byte(timeout) - 29, 0)
                if out:
                    out += bytes((out[-1],)) * n
            else:
                out.append(b)
        self._byte(timeout)
        self._byte(timeout)
        if self.ack:
            self.send_raw(b"+")
        return out.decode("utf-8", "replace")


def register(stop, number):
    """A register from a stop reply ("…;10:0011223344556677;…"), little-endian hex."""
    key = ";%s:" % number
    at = stop.find(key)
    if at >= 0:
        at += len(key)
    elif stop.startswith(number + ":"):
        at = len(number) + 1
    else:
        return None
    try:
        return int.from_bytes(bytes.fromhex(stop[at:at + 16]), "little") if len(stop) >= at + 16 else None
    except ValueError:
        return None


def thread_of(stop):
    at = stop.find("thread:")
    return stop[at + 7:].split(";")[0] if at >= 0 else None


def le_hex(v):
    return (v & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little").hex()


def prepare_region(gdb, start, size):
    """Writes one byte to every 16 KiB page of the region, which makes the
    pages usable for JIT (StikDebug's prepare_memory_region)."""
    page = 16384
    pages = list(range((size + page - 1) // page))
    for at in range(0, len(pages), 128):
        batch = pages[at:at + 128]
        out = b""
        for p in batch:
            packet = ("M%x,1:69" % (start + p * page)).encode()
            out += b"$%s#%02x" % (packet, sum(packet) & 0xFF)
        gdb.send_raw(out)
        for _ in batch:
            gdb.response()


def copy_memory(gdb, dest, src, size):
    """Geode's `brk #0x70`: `size` bytes copied from `src` to `dest` in the
    app's memory, 16 KiB at a time (Geode.js)."""
    if size > 0x400000:
        log("jit: a copy of %d bytes asked for: too big, skipped" % size)
        return
    for at in range(0, size, 0x4000):
        n = min(0x4000, size - at)
        data = gdb.command("m%x,%x" % (src + at, n))
        if not data or data.startswith("E") or gdb.command("M%x,%x:%s" % (dest + at, n, data)) != "OK":
            log("jit: the copy stopped at %#x" % at)
            return


# StikDebug's scripts (StikDebug/Scripts, read 2026-12-03) and "attach only".
DETACH, UNIVERSAL_JS, LEGACY_JS, GEODE_JS, MACIOS_JS = "detach", "universal", "legacy", "geode", "macios"
SCRIPTS = (DETACH, UNIVERSAL_JS, LEGACY_JS, GEODE_JS, MACIOS_JS)
# The apps StikDebug gives each script (AutoScriptAssignments.swift, the
# same day), by their name on the device.
ASSIGNED = (
    (UNIVERSAL_JS, ("Amethyst", "Andarium", "MeloNX", "XeniOS", "MeloCafe", "Manic EMU", "DukeX", "TachyonU",
                    "touchHLE", "HyperHLE", "Applesauce", "RPCS3", "AetherPS4", "Husk", "Utsuro", "Henge")),
    (GEODE_JS, ("Geode",)),
    (LEGACY_JS, ("UTM", "DolphiniOS", "Flycast", "ARMSX2 iOS")),
    (MACIOS_JS, ("maciOS",)))
# LiveContainer runs its apps in its own process: they ask through it, legacy
# ones and universal ones alike (StikDebug serves it with the script the user
# gave the app inside LiveContainer, which BariStore cannot see). Its copies
# too: com.kdt.LiveContainer2, 3 (compared without case).
SERVED_HOSTS = ("com.kdt.livecontainer",)
# The requests: `brk #0xf00d` with a command in x16 (universal.js), `brk
# #0x69` for one region (legacy.js, maciOS.js, Geode.js), `brk #0x68` with a
# script for StikDebug's JavaScript engine, Geode's `brk #0x70` (copy) and
# `brk #0x71` (let go).
UNIVERSAL_BRK, LEGACY_BRK, SCRIPT_BRK, COPY_BRK, LET_GO_BRK = 0xF00D, 0x69, 0x68, 0x70, 0x71
# Legacy requests a script answers before it lets go (legacy.js one, maciOS.js three).
LEGACY_REQUESTS = {LEGACY_JS: 1, MACIOS_JS: 3}
FOREVER = 24 * 3600


def _plain(name):
    """A name compared without case and accents ("MeloCafé" is "melocafe")."""
    import unicodedata
    return "".join(c for c in unicodedata.normalize("NFKD", name) if not unicodedata.combining(c)).casefold().strip()


def has_txm(facts):
    """Whether the device has TXM, which makes executable memory only through
    a debugger that answers the app's requests (plain attach and detach is
    enough without it): StikDebug's rule (ProcessInfo+TXM.swift), from the
    device's model and iOS (`facts`: RSD's ProductType and OSVersion). From
    iOS 27 every device but iPad8,11 and iPad8,12; on iOS 26 an iPhone from
    14,2 and an iPad from 14,5 (its numbers read as StikDebug does: 14,10 is
    14.1); before iOS 26 none."""
    product = str(facts.get("ProductType") or "")
    try:
        major = int(str(facts.get("OSVersion") or "").split(".")[0])
    except ValueError:
        return False
    if major >= 27:
        return product not in ("iPad8,11", "iPad8,12")
    m = re.match(r"(iPhone|iPad)(\d+),(\d+)$", product)
    if major < 26 or not m:
        return False
    version = int(m.group(2)) + int(m.group(3)) / 10 ** len(str(int(m.group(3))))
    return version >= (14.5 if m.group(1) == "iPad" else 14.2)


def choose(name, bundle_id, requests, facts, chosen=None):
    """The script for an app: the user's (`chosen`), else StikDebug's choice:
    none without TXM, its lists by name, LiveContainer served; for apps it
    does not list, what BariStore found in the app's code when it signed it
    (`requests`, codesign.jit_requests), so that any app made to ask is
    answered; else attach only. `facts` None (no connection yet): as with TXM."""
    if chosen in SCRIPTS:
        return chosen
    if facts is not None and not has_txm(facts):
        return DETACH
    if bundle_id.lower().startswith(SERVED_HOSTS):
        return UNIVERSAL_JS
    for script, names in ASSIGNED:
        if _plain(name) in {_plain(n) for n in names}:
            return script
    for script in (UNIVERSAL_JS, LEGACY_JS):
        if script in requests:
            return script
    return DETACH


def serve(gdb, script):
    """Answers the app's JIT requests until `script` lets go: "detached", or
    "ended" when the app quit meanwhile. Every script answers a universal and
    a legacy request alike (an app's universal request under legacy.js, a
    legacy app inside LiveContainer); what differs is when it lets go, as
    StikDebug's scripts do: universal.js when the app says so (and, as
    legacy.js, after a legacy request that came first), legacy.js after one
    legacy request, maciOS.js after three, Geode.js when Geode says so.
    Anything else that stops the app goes back to it, as without a debugger
    (a brk of its own included: kept, it would trap again at once, forever)."""
    left = LEGACY_REQUESTS.get(script)
    universal = False
    stop = gdb.command("c", timeout=FOREVER)
    while True:
        tid, pc = thread_of(stop), register(stop, "20")
        if tid is None or pc is None:
            if stop.startswith(("W", "X")):
                return "ended"
            stop = gdb.command("c", timeout=FOREVER)
            continue
        word = gdb.command("m%x,4" % pc)
        try:
            insn = int.from_bytes(bytes.fromhex(word[:8]), "little")
        except ValueError:
            insn = 0
        immediate = (insn >> 5) & 0xFFFF
        if insn & 0xFFE0001F != 0xD4200000 or not (
                immediate in (UNIVERSAL_BRK, LEGACY_BRK, SCRIPT_BRK)
                or (script == GEODE_JS and immediate in (COPY_BRK, LET_GO_BRK))):
            # The stop's own reply is the next stop: none is lost (a signal
            # sent to a thread included).
            stop = gdb.command("vCont;S%s:%s" % (stop[1:3], tid), timeout=FOREVER)
            continue
        x0, x1, x2, x16 = (register(stop, r) or 0 for r in ("00", "01", "02", "10"))
        gdb.command("P20=%s;thread:%s;" % (le_hex(pc + 4), tid))     # past the brk
        if immediate == UNIVERSAL_BRK:
            universal = True
            if x16 == 0:
                return "detached"
            if x16 == 1 and (x0 or x1):
                page = x0
                if page == 0:
                    r = gdb.command("_M%x,rx" % x1)
                    try:
                        page = int(r.strip(), 16)
                    except ValueError:
                        raise JitError("no RX memory: %s" % r)
                prepare_region(gdb, page, x1)
                gdb.command("P0=%s;thread:%s;" % (le_hex(page), tid))
                log("jit: region ready at %#x (%d bytes)" % (page, x1))
            elif x16 == 2:
                log("jit: the app sent a script for StikDebug's script engine: not run")
            elif x16 != 1:
                log("jit: command %d is unknown" % x16)
        elif immediate == LEGACY_BRK:
            size = x1 or (0x10000 if script == GEODE_JS else 0)
            prepare_region(gdb, x0, size)
            log("jit: legacy region ready at %#x (%d bytes)" % (x0, size))
            if left is not None:
                left -= 1
                if left == 0:
                    return "detached"
            elif script == UNIVERSAL_JS and not universal:
                return "detached"
        elif immediate == SCRIPT_BRK:
            log("jit: the app sent a script for StikDebug's script engine: not run")
        elif immediate == COPY_BRK:
            copy_memory(gdb, x0, x1, x2)
        else:
            return "detached"
        stop = gdb.command("c", timeout=FOREVER)


_serving = []
_serving_lock = threading.Lock()


def serving():
    """The apps BariStore serves now: threads that end when theirs lets go or
    quits (`baristore openjit` waits for them before it exits)."""
    with _serving_lock:
        _serving[:] = [t for t in _serving if t.is_alive()]
        return list(_serving)


def _serve_on(own, gdb, conn, script, name):
    """Serves on the app's own tunnel (`own`), with what StikDebug keeps for a
    debug session: the device's heartbeat answered, and a-Shell kept running
    behind the app (silent audio): a request that comes while a-Shell is
    stopped is never answered."""
    beating = threading.Event()
    threading.Thread(target=_heartbeat, args=(own, beating), daemon=True, name="heartbeat").start()
    release = awake.hold()
    try:
        how = serve(gdb, script)
        if how != "ended":
            gdb.command("D")
        log("jit: %s %s" % (name, how))
    except Exception as e:
        # The tunnel went (a-Shell stopped, the device locked and slept): the
        # app runs on with what it was given.
        log("jit: serving %s ended: %s" % (name, e))
    finally:
        beating.set()
        release()
        conn.close()
        own.close()


def _heartbeat(own, done):
    try:
        services.heartbeat(own, done)
    except Exception as e:
        log("jit: heartbeat: %s" % e)


def enable(session, open_own, bundle_id, name, progress, script):
    """Enables JIT for `bundle_id` (`name`: its display name) with `script`
    (`choose`) and starts it. A served app is served on a thread of its own
    and its own tunnel (`open_own()`, as StikDebug's debug sessions have):
    the store's tasks may close theirs meanwhile. The task ends once the app
    runs (owner, 1.2.4-alpha.2: "JIT aktifleştirilsin yeter")."""
    log("jit: %s with %s" % (bundle_id, script))
    served = script != DETACH
    own = None
    if served:
        progress("正在为 %s 连接" % name)
        own = open_own()
    try:
        progress("正在启动 %s" % name)
        # An app that is only attached and detached starts running: one started
        # stopped stayed frozen after the detach (owner: JITProbe hung).
        pid = launch(own or session, bundle_id, served)
        log("jit: %s launched as pid %d" % (bundle_id, pid))
        progress("正在挂上调试器")
        conn = (own or session).connect((DEBUG_PROXY,))
    except BaseException:
        if own is not None:
            own.close()
        raise
    handed = False
    try:
        gdb = Gdb(conn)
        try:
            gdb.send_raw(b"++")
            if gdb.command("QStartNoAckMode") == "OK":
                gdb.ack = False
            attach = gdb.command("vAttach;%x" % pid)
        except TimeoutError:
            raise JitError("debugserver 没应答")
        if attach.startswith("E"):
            raise JitError("debugserver 挂不上（%s）。" % attach)
        if not served:
            # All JIT takes without TXM (StikDebug runs no script there): the
            # app is marked as debugged and makes its pages itself.
            try:
                gdb.command("D")
            except (TimeoutError, OSError):
                pass
            return "%s 已带 JIT 启动。" % name
        t = threading.Thread(target=_serve_on, args=(own, gdb, conn, script, name), daemon=True,
                             name="jit-%s" % bundle_id)
        with _serving_lock:
            _serving.append(t)
        t.start()
        handed = True
    finally:
        if not handed:
            conn.close()
            if own is not None:
                own.close()
    return "%s 已带 JIT 启动。让 %s 在后台开着。" % (name, ashell.app_name())
