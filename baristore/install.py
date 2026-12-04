"""From an IPA to an app on the device: App IDs (one per app/extension), app
groups for the apps that need one, optional Increased Memory Limit,
profiles, signing, the loopback install, the pairing file written into the
apps that refresh themselves, and our record of what is installed."""

import base64
import calendar
import datetime
import json
import os
import pkgutil
import plistlib
import secrets
import time
from concurrent.futures import ThreadPoolExecutor

from . import der, icons, state
from .apple import portal as portal_mod
from .device import services
from .log import line as log
from .sign import bundle, codesign, p12

# What an app does with BariStore's files (`kind_for`), from its IPA, never
# from the identifier it was installed under: an App ID can be reused for
# any app.
SIDESTORE = "sidestore"                       # reads the pairing file and ALTCertificate.p12
ALTSTORE = "altstore"                         # the same, its own file names
LIVECONTAINER = "livecontainer"               # takes the certificate through its URL scheme
LIVECONTAINER_SIDESTORE = "livecontainer+sidestore"   # SideStore's files inside it
STIKDEBUG = "stikdebug"                       # reads the pairing file

INCREASED_MEMORY = "com.apple.developer.kernel.increased-memory-limit"
IMPORT_INSTEAD = "改用导入那台设备的证书"


class InstallError(Exception):
    pass


LIVECONTAINER_COPIES = ("LiveContainer2", "LiveContainer3")


class Options:
    """remove_extensions: leave app extensions out (saves App IDs: a free
    team gets 10 a week); increased_memory: ask Apple for Increased Memory
    Limit on the main App ID; icon: a picture of the user's as the app's icon
    (a file in app-icons/), "" keeps the app's own; copy: "LiveContainer2" or
    "LiveContainer3", made from LiveContainer as LiveContainer makes them
    (bundle.livecontainer_copy), "" for the app as it is."""

    def __init__(self, remove_extensions=False, increased_memory=False, icon="", copy=""):
        self.remove_extensions, self.increased_memory, self.icon = remove_extensions, increased_memory, icon
        self.copy = copy if copy in LIVECONTAINER_COPIES else ""

    def json(self):
        return {"remove_extensions": self.remove_extensions, "increased_memory": self.increased_memory,
                "icon": self.icon, "copy": self.copy}

    @classmethod
    def of(cls, d):
        d = d if isinstance(d, dict) else {}
        text = lambda k: d.get(k) if isinstance(d.get(k), str) else ""
        return cls(d.get("remove_extensions") is True, d.get("increased_memory") is True, text("icon"), text("copy"))


# Installed: what BariStore keeps of an app it installed (installed.json).
FIELDS = {"bundle_id": "", "original_id": "", "name": "", "version": "", "source_url": "", "ipa_path": "",
          "team": "", "expires": 0, "installed_at": 0, "icon_url": "", "ids": {}, "increased_memory": False,
          "kind": "", "cert_serial": "", "store_key": "", "origin": "", "channel": "", "custom_icon": "",
          "lc_cert": "", "jit_requests": [], "jit_read": False}


class Installed:
    """bundle_id as installed (with .TEAM); ids: the identifier each
    app/extension bundle was installed under (bundle dir -> identifier), so
    a refresh keeps them; increased_memory: as found in the installed
    profile; cert_serial: the certificate it was signed with (while BariStore
    signs with it, a refresh only needs new profiles); store_key, origin,
    channel: where in the catalog it came from, to offer its updates;
    custom_icon: the user's picture it was signed with ("" its own);
    lc_cert: LiveContainer's certificate for its JIT-less mode;
    jit_requests: the kinds of JIT request found in its code when it was
    signed (codesign.jit_requests), or since (`jit_read`: whether its code
    was read; apps 1.3.2 and older signed were not)."""

    def __init__(self, **kw):
        for k, default in FIELDS.items():
            v = kw.get(k)
            if isinstance(default, bool):
                ok = isinstance(v, bool)
            elif isinstance(default, int):
                ok = isinstance(v, int) and not isinstance(v, bool)
            else:
                ok = isinstance(v, type(default))
            setattr(self, k, v if ok else type(default)(default))
        self.options = kw.get("options") if isinstance(kw.get("options"), Options) else Options.of(kw.get("options"))

    def json(self):
        d = {k: getattr(self, k) for k in FIELDS}
        d["options"] = self.options.json()
        return d

    def copy(self, **changes):
        d = self.json()
        d.update(changes)
        d["options"] = changes.get("options", self.options)
        return Installed(**d)

    def shown_icon(self):
        """The icon My Apps shows: the one the app on the device has."""
        return icons.custom_icon_url(self.custom_icon) if self.custom_icon else self.icon_url

    def signing_options(self):
        """The options the app is signed with again (an update, a full
        refresh): its own, and Increased Memory Limit kept once it has it."""
        o = self.options
        return Options(o.remove_extensions, o.increased_memory or self.increased_memory, o.icon, o.copy)


def custom_identifier(typed, team):
    """An identifier typed for a custom App ID: letters, digits, '-' and '.',
    with the team appended as BariStore's own are (an App ID belongs to one
    team everywhere)."""
    i = typed.strip()
    ok = "." in i and not i.startswith(".") and not i.endswith(".") and ".." not in i and \
        all(c.isascii() and (c.isalnum() or c in ".-") for c in i)
    if not ok:
        raise InstallError("自定义 App ID 长得像 com.example.app：字母、数字、「-」和点。")
    full = new_identifier(i, team)
    if len(full) > 155:
        raise InstallError("这个 App ID 太长了。")
    return full


def kind_for(original_id, sidestore_inside):
    """What an app is, from its original identifier and whether SideStore is
    built in. Beta builds of the stores read none of our files."""
    if ".Beta" in original_id:
        return ""
    if original_id.startswith("com.SideStore.SideStore"):
        return SIDESTORE
    if original_id.startswith("com.rileytestut.AltStore"):
        return ALTSTORE
    if original_id.startswith("com.kdt.livecontainer"):
        return LIVECONTAINER_SIDESTORE if sidestore_inside else LIVECONTAINER
    if original_id.startswith("com.stik."):
        return STIKDEBUG
    return ""


def has_sidestore_framework(ipa):
    return any("/Frameworks/SideStoreApp.framework/" in p or "/Frameworks/SideStore.framework/" in p
               for p in ipa.files)


def guess_kind(e):
    """The kind of an entry recorded before kinds were."""
    return kind_for(e.original_id, "SideStore" in e.name or "SideStore" in e.source_url)


def takes_certificate(kind):
    """Whether apps of `kind` keep a certificate of their own for JIT-less
    mode (given through livecontainer://certificate)."""
    return kind in (LIVECONTAINER, LIVECONTAINER_SIDESTORE)


def reads_pairing_file(kind):
    return kind in (SIDESTORE, ALTSTORE, LIVECONTAINER_SIDESTORE, STIKDEBUG)


def registry_path():
    return state.path("installed.json")


def installed():
    try:
        with open(registry_path(), "rb") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        raw = []
    out = []
    for d in raw if isinstance(raw, list) else []:
        if isinstance(d, dict):
            e = Installed(**d)
            if not e.kind:
                e.kind = guess_kind(e)
            out.append(e)
    return out


def save_installed(entries):
    try:
        state.write_private(registry_path(), json.dumps([e.json() for e in entries], indent=2))
    except OSError:
        pass


def now():
    return int(time.time())


def livecontainer_group(team):
    """The app group of the LiveContainer BariStore installed, which its copies
    share (LCSharedUtils.appGroupID): SideStore's for LiveContainer+SideStore."""
    lc = next((e for e in installed() if e.kind in (LIVECONTAINER, LIVECONTAINER_SIDESTORE)), None)
    if lc is None:
        raise InstallError("先装 LiveContainer：它的副本共用它的应用。")
    if lc.kind == LIVECONTAINER_SIDESTORE:
        return "group.com.SideStore.SideStore.%s" % team
    return "group.com.kdt.livecontainer.%s" % team


def group_for(original_main, team, ipa):
    """Apps whose own code needs an app group (and reads ALTAppGroups), with
    the group id each looks up (behaviour as documented by nab138/isideload)."""
    base = original_main.removesuffix(".Beta")
    if base == "com.kdt.livecontainer" and has_sidestore_framework(ipa):
        return "group.com.SideStore.SideStore.%s" % team
    if base in ("com.SideStore.SideStore", "com.rileytestut.AltStore", "com.kdt.livecontainer"):
        return "group.%s.%s" % (original_main, team)
    return None


def new_identifier(original, team):
    return original if original.endswith("." + team) else "%s.%s" % (original, team)


def fresh_identifier(original, team, on_device):
    """"New App ID": the app's own identifier (when its App ID is left from an
    earlier install, that one is taken again), unless an app on the device is
    installed under it: then the first of `original`2, 3… that none is, so a
    new install never takes another app's place."""
    own = new_identifier(original, team)
    if own not in on_device:
        return own
    base = own.removesuffix("." + team)
    n = 2
    while "%s%d.%s" % (base, n, team) in on_device:
        n += 1
    return "%s%d.%s" % (base, n, team)


def device_ids(session):
    """The identifiers of the apps on the device."""
    return [a["CFBundleIdentifier"] for a in services.installed_apps(session)
            if isinstance(a.get("CFBundleIdentifier"), str)]


class Reuse:
    """App IDs chosen on the install sheet: `pick` the App ID the app takes
    (an app the device has under it is replaced), None a new one
    (`fresh_identifier`); `extensions`: extensions also take unused App IDs
    under the app's."""

    def __init__(self, pick=None, extensions=False):
        self.pick, self.extensions = pick, extensions


class Context:
    """What one install needs: the signed-in GrandSlam and account, the team,
    the device (udid, name, session), `ask(title, message, options)` for the
    user's choice (None: cancelled), the App ID choice, and on a refresh the
    app's identifier and its bundles' identifiers (`previous`)."""

    def __init__(self, gs, account, team, udid, device_name, session, ask, reuse=None, previous=None):
        self.gs, self.account, self.team = gs, account, team
        self.udid, self.device_name, self.session, self.ask = udid, device_name, session, ask
        self.reuse, self.previous = reuse or Reuse(), previous


class Shared:
    """What every app of one task shares, asked for once: the certificate,
    the team's App IDs (App IDs the task adds join them) and the device's
    apps (the device registered too)."""

    def __init__(self, cert, app_ids, on_device):
        self.cert, self.app_ids, self.on_device = cert, app_ids, on_device


def shared(portal, team, udid, device_name, session, ask):
    """The four requests behind Shared, at the same time."""
    with ThreadPoolExecutor(4) as pool:
        cert = pool.submit(certificate, portal, team, ask)
        device = pool.submit(portal.ensure_device, team, udid, device_name)
        app_ids = pool.submit(portal.app_ids, team)
        on_device = pool.submit(device_ids, session)
        device.result()
        return Shared(cert.result(), app_ids.result(), on_device.result())


def date(unix):
    return time.strftime("%Y-%m-%d", time.gmtime(unix))


def identifiers(apps, main, main_new, previous=None):
    """The identifier each app/extension bundle gets: the previous install's,
    else the original with the team appended; extensions stay under the app."""
    out = {}
    for b in apps:
        kept = (previous or {}).get(b.dir)
        if b.dir == main.dir:
            out[b.dir] = main_new
        elif kept and kept.startswith(main_new + "."):
            out[b.dir] = kept
        elif b.id.startswith(main.id + "."):
            out[b.dir] = "%s.%s" % (main_new, b.id[len(main.id) + 1:])
        else:
            out[b.dir] = "%s.%s" % (main_new, b.id.rsplit(".", 1)[-1] or "extension")
    return out


def fit_app_ids(ctx, apps, main, ids, sh, status):
    """Makes the App IDs fit a free team's 10: when more are needed than are
    left, App IDs of apps no longer on the device are reused (asking first).
    The app takes one whole; its extensions take unused App IDs under it when
    the settings allow, else new ones. A paid team has no such limit."""
    existing = sh.app_ids
    known = lambda i: any(a.identifier == i for a in existing)
    missing = lambda: sum(1 for i in ids.values() if not known(i))
    left = max(portal_mod.FREE_APP_IDS - len(existing), 0) if ctx.team.free else 1 << 30
    wants_extensions = ctx.reuse.extensions and len(apps) > 1
    if missing() <= left and not wants_extensions:
        return
    status("正在找可复用的 App ID")
    in_use = lambda i: any(i == d or i.startswith(d + ".") for d in sh.on_device)
    taken = set(ids.values())
    free = [a for a in existing if not in_use(a.identifier) and a.identifier not in taken]
    nxt = min((a.expires for a in existing if a.expires > 0), default=None)

    def out_of_ids():
        when = " 下一个要到 %s 才空出来。" % date(nxt) if nxt else ""
        return InstallError("App ID 不够：这个应用需要 %d 个，还剩 %d 个（共 %d 个）。%s 打开「移除扩展」需要的更少。" % (missing(), left, portal_mod.FREE_APP_IDS, when))

    if missing() > left and not known(ids[main.dir]):
        if not free:
            raise out_of_ids()
        # Ask which App ID of an app that is gone the new one takes.
        labels = ["%s (%s)" % (a.name, a.identifier) for a in free]
        message = ("这个应用需要 %d 个新 App ID；还剩 %d 个（共 %d 个）。复用一个不在这台设备上的应用的："
                   % (missing(), left, portal_mod.FREE_APP_IDS))
        pick = ctx.ask("App ID 不够了", message, labels + ["取消"])
        if pick not in labels:
            raise InstallError("已取消")
        chosen = free.pop(labels.index(pick))
        log("install: reusing App ID %s for %s" % (chosen.identifier, main.name))
        ids.clear()
        ids.update(identifiers(apps, main, chosen.identifier))
    if wants_extensions or missing() > left:
        main_new = ids[main.dir]
        for b in apps:
            if b.dir == main.dir or known(ids[b.dir]):
                continue
            at = next((i for i, a in enumerate(free) if a.identifier.startswith(main_new + ".")), None)
            if at is not None:
                pick = free.pop(at)
                log("install: reusing App ID %s for %s" % (pick.identifier, b.name))
                ids[b.dir] = pick.identifier
    if missing() > left:
        raise out_of_ids()


def certificate(portal, team, ask):
    """The signing certificate. When the Apple ID has no room for a new one,
    the user picks one to revoke: nothing is revoked without asking (a
    BariStore certificate this device cannot sign with is most likely
    BariStore's on another device with the same Apple ID)."""
    try:
        return portal.certificate(team)
    except portal_mod.PortalError as e:
        if e.code != portal_mod.CERTS_FULL:
            raise
    certs = portal.certificate_list(team)
    labels = ["吊销 %s%s（%s）" % (c.name, ", until %s" % date(c.expires) if c.expires else "", c.serial[-6:])
              for c in certs]
    another = any(c.name == portal_mod.MACHINE_NAME for c in certs)
    options = labels + ([IMPORT_INSTEAD] if another else []) + ["取消"]
    if another:
        message = ("没有新证书的位置了。BariStore 的证书是另一台设备的：吊销它，那台设备的应用就打不开了。想共用，在那台设备上导出（证书 › 导出），再导入到这里。")
    else:
        message = ("你的 Apple ID 有 %d 张证书，是 Apple 允许的上限了。吊销一张？用它签的应用要重装才打得开。" % len(certs))
    pick = ask("证书没位置了", message, options)
    if pick == IMPORT_INSTEAD:
        raise InstallError("没有吊销任何证书。在另一台设备上导出证书，再导入到这里（设置 › Apple ID › 证书）。")
    if pick not in labels:
        raise InstallError("已取消：没有吊销任何证书。")
    c = certs[labels.index(pick)]
    log("install: revoking certificate %s (%s)" % (c.serial, c.name))
    portal.revoke(team, c.serial)
    return portal.certificate(team)


class Prepared:
    def __init__(self, path, size, main_id, expires, version, ids, increased_memory, kind, cert_serial, requests):
        self.path, self.size, self.main_id, self.expires, self.version = path, size, main_id, expires, version
        self.ids, self.increased_memory, self.kind, self.cert_serial = ids, increased_memory, kind, cert_serial
        self.requests = sorted(requests)


def _unix(v):
    if isinstance(v, datetime.datetime):
        return calendar.timegm(v.utctimetuple())
    return 0


INTERMEDIATES = ("AppleWWDRCAG3.cer", "AppleWWDRCAG4.cer", "AppleWWDRCAG5.cer", "AppleWWDRCAG6.cer",
                 "AppleWWDRCAG2.cer")
ROOTS = ("AppleRootCA.cer", "AppleRootCAG3.cer")


def _cert(name):
    return pkgutil.get_data(__package__, "certs/" + name)


def chain_for(leaf_info):
    """The leaf's Apple intermediate and root, from the ones BariStore knows."""
    for name in INTERMEDIATES:
        cert = _cert(name)
        try:
            info = der.cert_info(cert)
        except ValueError:
            continue
        if info.subject != leaf_info.issuer:
            continue
        chain = [cert]
        for root in ROOTS:
            r = _cert(root)
            if der.cert_info(r).subject == info.issuer:
                chain.append(r)
                break
        return chain
    raise InstallError("the certificate Apple issued chains to an Apple CA BariStore does not know")


def prepare_and_sign(ctx, holder, ipa_path, opts, status, progress):
    """Prepares App IDs/profiles and signs. First Apple is asked what every
    app needs (`holder[0]`, the task's Shared, unless it has it already),
    then the IPA is read; the profiles of an app and its extensions are asked
    for at the same time."""
    portal = portal_mod.Portal(ctx.gs, ctx.account)
    team = ctx.team.id
    if holder[0] is None:
        holder[0] = shared(portal, team, ctx.udid, ctx.device_name, ctx.session, ctx.ask)
    sh = holder[0]
    started = time.monotonic()
    status("正在读取应用")
    shown = [-1]

    def reading(done, total):
        pct = done * 100 // max(total, 1)
        if pct != shown[0]:
            shown[0] = pct
            progress("正在读取应用", pct)

    ipa = bundle.Ipa(ipa_path, reading)
    log("install: read in %.1f s" % (time.monotonic() - started))
    if opts.remove_extensions:
        log("install: removed %d extension files" % ipa.drop_extensions())
    if opts.copy:
        bundle.livecontainer_copy(ipa, opts.copy, team)
    main = ipa.main_app()
    if opts.icon:
        picture = icons.custom_icon(opts.icon)
        if picture is None:
            raise InstallError("The icon you chose is gone: choose it again.")
        try:
            bundle.replace_icon(ipa, main, picture)
        except ValueError as e:
            raise InstallError("这个图标用不了：%s" % e)
    bundles = ipa.bundles()
    apps = sorted((b for b in bundles if b.kind != bundle.FRAMEWORK), key=lambda b: b.depth())
    if ctx.previous:
        main_new = ctx.previous[1].get(main.dir) or ctx.previous[0]
    else:
        main_new = ctx.reuse.pick or new_identifier(main.id, team)
    ids = identifiers(apps, main, main_new, ctx.previous[1] if ctx.previous else None)
    # A new App ID whose identifier exists: is an app installed under it?
    if not ctx.previous and not ctx.reuse.pick and any(a.identifier == main_new for a in sh.app_ids):
        fresh = fresh_identifier(main.id, team, sh.on_device)
        if fresh != main_new:
            log("install: an app on the device is installed under %s; %s gets %s" % (main_new, main.name, fresh))
            main_new = fresh
            ids = identifiers(apps, main, main_new)
    fit_app_ids(ctx, apps, main, ids, sh, status)
    cert = sh.cert
    leaf_info = der.cert_info(cert.der)
    common_name = der.name_value(leaf_info.subject, "2.5.4.3") or ""

    # App IDs: the ones the team has, new ones only for what is missing.
    app_ids = {}
    for b in apps:
        new_id = ids[b.dir]
        found = next((a for a in sh.app_ids if a.identifier == new_id), None)
        if found is None:
            status("给 %s 的新 App ID" % b.name)
            try:
                found = portal.add_app_id(team, new_id, b.name)
            except portal_mod.PortalError as e:
                if e.code == 9401 or "maximum" in e.message:
                    raise InstallError("Apple 没有给 %s 剩下的 App ID 了（%s）。打开「移除扩展」需要的更少。" % (b.name, e))
                if ctx.reuse.pick and b.dir == main.dir:
                    raise InstallError("Apple 拒绝了 App ID %s（%s）。一个 App ID 到处都只属于一个开发者：换一个。" % (new_id, e))
                raise
            log("install: new App ID %s for %s" % (found.identifier, b.name))
            sh.app_ids.append(found)
        app_ids[b.dir] = found
    if ids[main.dir] not in sh.on_device:
        sh.on_device.append(ids[main.dir])
    group = livecontainer_group(team) if opts.copy else group_for(main.id, team, ipa)
    group_id = portal.group_id(team, group) if group else None
    status("Profile%s for %s" % ("" if len(apps) == 1 else "s", main.name))

    def profile_for(b):
        app_id = app_ids[b.dir]
        grouped = portal.assign_group(team, app_id, group_id) if group_id else False
        if opts.increased_memory and b.dir == main.dir:
            try:
                portal.add_increased_memory(team, app_id)
            except portal_mod.PortalError as e:
                log("install: increased memory refused: %s" % e)
        return grouped, portal.profile(team, app_id)

    with ThreadPoolExecutor(min(len(apps), 8)) as pool:
        answers = [f.result() for f in [pool.submit(profile_for, b) for b in apps]]
    plan_bundles, info_edits = {}, {}
    expires, increased_memory = None, False
    for b, (grouped, profile) in zip(apps, answers):
        new_id = ids[b.dir]
        if grouped and group:
            info_edits[b.dir] = {"ALTAppGroups": [group]}
        p = bundle.profile_plist(profile)
        until = _unix(p.get("ExpirationDate"))
        if until:
            expires = until if expires is None else min(expires, until)
        entitlements = p.get("Entitlements")
        if not isinstance(entitlements, dict):
            raise InstallError("描述文件里没有权限")
        entitlements = dict(entitlements)
        if b.dir == main.dir:
            increased_memory = entitlements.get(INCREASED_MEMORY) is True
            if opts.increased_memory and not increased_memory:
                log("install: Apple's profile for %s has no Increased Memory Limit" % b.name)
        entitlements["application-identifier"] = "%s.%s" % (team, new_id)
        entitlements["com.apple.developer.team-identifier"] = team
        plan_bundles[b.dir] = bundle.Signing(new_id, profile, entitlements)
    add_files = alt_certificate(bundles, main, cert, ctx.udid, info_edits)
    plan = bundle.Plan(codesign.Identity(cert.der, chain_for(leaf_info), cert.key, team, common_name),
                       plan_bundles, info_edits, add_files)
    status("正在签名")
    started = time.monotonic()
    kind = "" if opts.copy else kind_for(main.id, has_sidestore_framework(ipa))
    packing = bundle.sign(ipa, plan, signed_path(),
                          lambda n, t: progress("Signing %d of %d" % (n, t), n * 100 // max(t, 1)))
    log("install: signed in %.1f s" % (time.monotonic() - started))
    status("正在打包应用")
    size = ipa.write(packing)
    log("install: signed and packed in %.1f s" % (time.monotonic() - started))
    return Prepared(signed_path(), size, ids[main.dir], expires or 0, main.version, ids, increased_memory, kind,
                    cert.serial, packing.requests)


def alt_certificate(bundles, main, cert, udid, info_edits):
    """AltStore-family apps refresh themselves with the certificate they were
    signed with: SideStore and AltStore read ALTCertificate.p12 from their
    bundle, the certificate named by ALTCertificateID, opened with the
    certificate's machine identifier (SideStore's
    CertificateProvisioningFlow; isideload does the same). In
    LiveContainer+SideStore the target is the embedded SideStore framework.
    AltStore also learns this device's UDID (ALTDeviceID)."""
    target = next((b for b in bundles if b.kind == bundle.FRAMEWORK and b.id == "com.SideStore.SideStore"), None)
    if target is None and main.id.startswith(("com.SideStore.SideStore", "com.rileytestut.AltStore")):
        target = main
    if target is None:
        return []
    if not cert.machine_id or not cert.serial:
        log("install: the portal did not list the certificate's serial or machine id; no ALTCertificate.p12")
        return []
    data = p12.pkcs12(cert.der, cert.key, cert.machine_id, "BariStore")
    info_edits.setdefault(target.dir, {})["ALTCertificateID"] = cert.serial
    if main.id.startswith("com.rileytestut.AltStore"):
        info_edits.setdefault(main.dir, {})["ALTDeviceID"] = udid
    log("install: ALTCertificate.p12 for %s (certificate %s)" % (target.name, cert.serial))
    return [(target.dir + "/ALTCertificate.p12", data)]


def signed_with(entry, cert, team):
    """Whether `entry` is signed with `cert`. Records from before cert_serial
    are when the certificate already existed at the install: BariStore signs
    only with the certificate of its own key, and a new key comes only with a
    reset, which also forgets the records."""
    if entry.cert_serial:
        return entry.cert_serial == cert.serial
    try:
        made = der.cert_info(cert.der).not_before
    except ValueError:
        made = 0
    return entry.team == team and 0 < made <= entry.installed_at


def refresh_profiles(portal, team, session, entries, sh, status):
    """The quick refresh, as AltStore and SideStore do it: an app on the
    device, signed with the certificate BariStore still signs with, only
    needs fresh profiles for its App IDs; misagent installs them and nothing
    is signed or uploaded. Every profile is asked for at the same time. Per
    app: ("ok", expires, cert serial) or ("full", why it needs a full
    refresh)."""
    cert, existing = sh.cert, sh.app_ids
    plans = []
    for e in entries:
        if not signed_with(e, cert, team):
            plans.append("它是用另一张证书签的")
            continue
        wanted_ids = list(e.ids.values()) or [e.bundle_id]
        apps = []
        for i in wanted_ids:
            a = next((x for x in existing if x.identifier == i), None)
            if a is None:
                apps = "它的 App ID %s 过期了，重新注册了" % i
                break
            apps.append(a)
        plans.append(apps)
    wanted = {a.id: a for p in plans if isinstance(p, list) for a in p}
    if not wanted:
        return [("ok", 0, cert.serial) if isinstance(p, list) else ("full", p) for p in plans]
    status("Getting %d new profile%s" % (len(wanted), "" if len(wanted) == 1 else "s"))

    def fetch(app):
        try:
            profile = portal.profile(team, app)
            p = bundle.profile_plist(profile)
        except (portal_mod.PortalError, bundle.BundleError) as e:
            return None, str(e)
        if not any(c == cert.der for c in p.get("DeveloperCertificates") or []):
            return None, "新描述文件里没有这个应用的证书"
        return (profile, _unix(p.get("ExpirationDate"))), None

    with ThreadPoolExecutor(min(len(wanted), 8)) as pool:
        profiles = dict(zip(wanted, pool.map(fetch, wanted.values())))
    status("正在安装新描述文件")
    done = {}
    out = []
    for plan in plans:
        if not isinstance(plan, list):
            out.append(("full", plan))
            continue
        until, failed = None, None
        for app in plan:
            if app.id not in done:
                got, why = profiles[app.id]
                if got:
                    try:
                        services.install_profile(session, got[0])
                        done[app.id] = (got[1], None)
                    except (services.ServiceError, OSError, Exception) as e:
                        done[app.id] = (None, str(e))
                else:
                    done[app.id] = (None, why)
            t, why = done[app.id]
            if why:
                failed = why
            elif t:
                until = t if until is None else min(until, t)
        out.append(("full", failed) if failed else ("ok", until or 0, cert.serial))
    return out


def p12_password():
    """A password for an exported .p12: short enough to type, from letters and
    digits that cannot be mistaken for each other."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    return "".join(secrets.choice(alphabet) for _ in range(10))


def percent_encode(text):
    safe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    return "".join(chr(b) if chr(b) in safe else "%%%02X" % b for b in text.encode())


def livecontainer_certificate_url(data, password):
    """LiveContainer's certificate import (LCSettingsView.handleURL, the
    callback SideStore's certificate export calls): the p12 in base64 and its
    password; LiveContainer stores both in its app group for JIT-less mode."""
    return "livecontainer://certificate?cert=%s&password=%s" % (
        percent_encode(base64.b64encode(data).decode()), percent_encode(password))


def place_pairing_file(session, installed_id, kind, record):
    """Writes the pairing record into apps that refresh themselves over the
    loopback. Destinations as SideInstaller and StikDebug document them:
    SideStore nightlies read Documents/PairingFile_RemoteRP.plist once their
    preferences say isPairingReset = false and activePairingProtocol =
    rppairing; older SideStore and LiveContainer's built-in one read
    ALTPairingFile.mobiledevicepairing; AltStore Classic 2.3.1+ reads
    Documents/ALTPairingFile.plist (not the Beta); StikDebug reads
    Documents/pairingFile.plist. LiveContainer without SideStore reads none."""
    if kind == SIDESTORE:
        files = ("/Documents/ALTPairingFile.mobiledevicepairing", "/Documents/PairingFile_RemoteRP.plist")
        prefs = "/Library/Preferences/%s.plist" % installed_id
    elif kind == LIVECONTAINER_SIDESTORE:
        files = ("/Documents/SideStore/Documents/ALTPairingFile.mobiledevicepairing",
                 "/Documents/SideStore/Documents/PairingFile_RemoteRP.plist")
        prefs = "/Documents/SideStore/Library/Preferences/com.SideStore.SideStore.plist"
    elif kind == ALTSTORE:
        files, prefs = ("/Documents/ALTPairingFile.plist",), None
    elif kind == STIKDEBUG:
        # StikDebug copies Documents/pairingFile.plist into its own store.
        files, prefs = ("/Documents/pairingFile.plist",), None
    else:
        return False
    afc = services.app_container(session, installed_id, False)
    try:
        def mkdirs(path):
            current = ""
            for part in [p for p in path.rsplit("/", 1)[0].split("/") if p]:
                current += "/" + part
                try:
                    afc.mkdir(current)
                except services.ServiceError:
                    pass

        xml = record.remote_only_xml()
        for path in files:
            mkdirs(path)
            afc.write_file(path, _Bytes(xml), len(xml))
        if prefs:
            mkdirs(prefs)
            try:
                existing = afc.read_file(prefs, 1 << 20)
            except services.ServiceError:
                existing = b""
            try:
                d = plistlib.loads(existing) if existing else {}
            except Exception:
                d = {}
            d = d if isinstance(d, dict) else {}
            d["isPairingReset"] = False
            d["activePairingProtocol"] = "rppairing"
            xml = plistlib.dumps(d, fmt=plistlib.FMT_XML)
            afc.write_file(prefs, _Bytes(xml), len(xml))
    finally:
        afc.close()
    log("install: pairing file written into %s" % installed_id)
    return True


class _Bytes:
    def __init__(self, data):
        self.data = data

    def read(self, n):
        piece, self.data = self.data[:n], self.data[n:]
        return piece


def signed_path():
    """Where a task's signed IPA is written, to be sent from (one task at a
    time): removed once sent, a leftover removed with the others."""
    return state.path("signed.ipa")


def install_signed(session, signed, entry, status):
    """Installs the signed IPA, removes it, and remembers the app."""
    try:
        services.install(session, signed, status)
    finally:
        try:
            os.remove(signed)
        except OSError:
            pass
    entries = [e for e in installed() if e.bundle_id != entry.bundle_id]
    entry.installed_at = now()
    entries.append(entry)
    save_installed(entries)
