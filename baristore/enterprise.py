"""Signing with a certificate of the user's own instead of an Apple ID
(setup's "Use an enterprise certificate", owner, 1.2.4-alpha.2): a .p12 (its
certificate and key) and the .mobileprovision made for it, usually an
enterprise (in-house) profile for every device and every App ID of the team
(`TEAM.*`). Nothing is asked of Apple: the profile gives the team, the
entitlements and how long the apps last, so there is nothing to refresh until
it expires. Kept in ~/Documents/.baristore/enterprise/, readable by this app
only."""

import datetime
import os
import time

from . import crypto, der, icons, state
from .log import line as log
from .sign import bundle, codesign, p12

DIR = "enterprise"


class EnterpriseError(Exception):
    pass


class Enterprise:
    def __init__(self, cert_der, key, profile):
        self.cert_der, self.key, self.profile = cert_der, key, profile
        self.plist = bundle.profile_plist(profile)
        teams = self.plist.get("TeamIdentifier")
        self.team = teams[0] if isinstance(teams, list) and teams and isinstance(teams[0], str) else ""
        self.team_name = self.plist.get("TeamName") if isinstance(self.plist.get("TeamName"), str) else self.team
        self.expires = _unix(self.plist.get("ExpirationDate"))
        ents = self.plist.get("Entitlements")
        self.entitlements = dict(ents) if isinstance(ents, dict) else {}
        app_id = self.entitlements.get("application-identifier")
        prefix = self.team + "."
        self.app_id = app_id[len(prefix):] if isinstance(app_id, str) and app_id.startswith(prefix) else "*"
        self.info = der.cert_info(cert_der)
        self.name = der.name_value(self.info.subject, "2.5.4.3") or "certificate"
        self.serial = self.info.serial.hex()

    def one_app(self):
        """A profile for one App ID (not `TEAM.*` or `TEAM.prefix.*`): every
        app is signed with that App ID's application-identifier, as Feather
        and zsign sign, each under an identifier of its own (iOS tells apps
        apart by CFBundleIdentifier, so they stay side by side)."""
        return not self.app_id.endswith("*")

    def json(self):
        return {"name": self.name, "team": self.team, "team_name": self.team_name, "app_id": self.app_id,
                "expires": min(x for x in (self.expires, self.info.not_after) if x) if self.expires else 0}


def _unix(v):
    if isinstance(v, datetime.datetime):
        return int(v.replace(tzinfo=v.tzinfo or datetime.timezone.utc).timestamp())
    return 0


def _path(name):
    return os.path.join(state.path(DIR), name)


def load():
    """The certificate and profile in use, or None (an Apple ID signs)."""
    try:
        with open(_path("cert.der"), "rb") as f:
            cert = f.read()
        with open(_path("key.der"), "rb") as f:
            key = crypto.rsa_from_der(f.read())
        with open(_path("profile.mobileprovision"), "rb") as f:
            profile = f.read()
        return Enterprise(cert, key, profile)
    except (OSError, ValueError, bundle.BundleError):
        return None


def save(p12_data, password, profile, udid):
    """Checks the .p12 and the profile belong together, are not expired and
    cover this device, then keeps them; the Enterprise."""
    try:
        cert, key = p12.open_p12(p12_data, password)
    except p12.P12Error as e:
        raise EnterpriseError("这个 .p12 用这个密码打不开（%s）。" % e)
    try:
        ent = Enterprise(cert, key, profile)
    except (ValueError, bundle.BundleError) as e:
        raise EnterpriseError("这不是描述文件（%s）。" % e)
    listed = ent.plist.get("DeveloperCertificates")
    if not isinstance(listed, list) or not any(bytes(c) == cert for c in listed if isinstance(c, (bytes, bytearray))):
        raise EnterpriseError("这个描述文件不是给这个证书做的。")
    now = time.time()
    if ent.expires and ent.expires < now:
        raise EnterpriseError("描述文件过期了。")
    if ent.info.not_after and ent.info.not_after < now:
        raise EnterpriseError("证书过期了。")
    devices = ent.plist.get("ProvisionedDevices")
    if ent.plist.get("ProvisionsAllDevices") is not True and not (isinstance(devices, list) and udid in devices):
        raise EnterpriseError("描述文件不包含这台设备。")
    if not ent.team:
        raise EnterpriseError("描述文件里没有团队。")
    os.makedirs(state.path(DIR), exist_ok=True)
    state.write_private(_path("cert.der"), cert)
    state.write_private(_path("key.der"), crypto.rsa_to_der(key))
    state.write_private(_path("profile.mobileprovision"), profile)
    log("enterprise: %s (team %s, App ID %s) in use" % (ent.name, ent.team, ent.app_id))
    return ent


def forget():
    state.remove_tree(state.path(DIR))


def prepare_and_sign(ent, ipa_path, opts, previous, status, progress):
    """install.prepare_and_sign for the enterprise certificate: the same
    reading and signing, every bundle with the one profile and its
    entitlements. Every app takes BariStore's usual identifier (the original
    with the team appended, so no store app is replaced; under its prefix for
    a `TEAM.prefix.*` profile), or the one it had (`previous`, signed by this
    team: an app signed again by another team could not replace it, as its
    application-identifier would change). A profile for a single App ID gives
    every bundle, extensions included, that App ID's application-identifier,
    as Feather and zsign sign (1.3.2 gave every app its identifier: each
    install replaced the last app)."""
    from . import install
    status("正在读取应用")
    shown = [-1]

    def reading(done, total):
        pct = done * 100 // max(total, 1)
        if pct != shown[0]:
            shown[0] = pct
            progress("正在读取应用", pct)

    ipa = bundle.Ipa(ipa_path, reading)
    if opts.remove_extensions:
        log("install: removed %d extension files" % ipa.drop_extensions())
    if opts.copy:
        bundle.livecontainer_copy(ipa, opts.copy, ent.team)
    main = ipa.main_app()
    if opts.icon:
        picture = icons.custom_icon(opts.icon)
        if picture is None:
            raise install.InstallError("The icon you chose is gone: choose it again.")
        try:
            bundle.replace_icon(ipa, main, picture)
        except ValueError as e:
            raise install.InstallError("这个图标用不了：%s" % e)
    apps = sorted((b for b in ipa.bundles() if b.kind != bundle.FRAMEWORK), key=lambda b: b.depth())
    prefix = "" if ent.one_app() else ent.app_id[:-1]
    kept = previous and (previous[1].get(main.dir) or previous[0])
    main_new = kept if kept and kept.startswith(prefix) else prefix + install.new_identifier(main.id, ent.team)
    ids = install.identifiers(apps, main, main_new, previous[1] if previous else None)
    plan_bundles = {}
    for b in apps:
        entitlements = dict(ent.entitlements)
        entitlements["application-identifier"] = "%s.%s" % (ent.team, ent.app_id if ent.one_app() else ids[b.dir])
        entitlements["com.apple.developer.team-identifier"] = ent.team
        plan_bundles[b.dir] = bundle.Signing(ids[b.dir], ent.profile, entitlements)
    try:
        chain = install.chain_for(ent.info)
    except install.InstallError:
        log("enterprise: the certificate's issuer is no Apple CA BariStore knows; signing without a chain")
        chain = []
    plan = bundle.Plan(codesign.Identity(ent.cert_der, chain, ent.key, ent.team, ent.name), plan_bundles, {}, [])
    status("正在签名")
    started = time.monotonic()
    kind = "" if opts.copy else install.kind_for(main.id, install.has_sidestore_framework(ipa))
    packing = bundle.sign(ipa, plan, install.signed_path(),
                          lambda n, t: progress("正在签名第 %d 个，共 %d 个" % (n, t), n * 100 // max(t, 1)))
    status("正在打包应用")
    size = ipa.write(packing)
    log("install: signed with the enterprise certificate and packed in %.1f s" % (time.monotonic() - started))
    memory = ent.entitlements.get(install.INCREASED_MEMORY) is True
    return install.Prepared(install.signed_path(), size, ids[main.dir], ent.json()["expires"], main.version, ids,
                            memory, kind, ent.serial, packing.requests)
