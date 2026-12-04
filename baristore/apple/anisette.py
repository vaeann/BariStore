"""Anisette v3: device-identity headers minted by a remote server that runs
Apple's ADI. The server never sees the Apple ID or password: it gets a
random keychain identifier and relays Apple's provisioning blobs.

What Apple accepts changed in October/November 2026 (SideInstaller's
`client_info_to_use`, siboot 0.20): servers on Apple's Android ADI library
lead to -80046 at the token request, so only macOS- and Windows-library
servers are used; the Mac older than 10.13 the macOS-library servers name
is answered with -23782/-22406 for some accounts and refused the text
message for others, so sign-in reports a current Mac first. An identity is
provisioned under the client info it signs in with, so each (server,
client info) pair keeps its own identity."""

import base64
import hashlib
import json
import os
import plistlib
import time
import uuid

from .. import http, state
from ..log import line as log

# macOS-library servers in siboot's (SideInstaller Auto's) order, then the
# Windows-library ones.
SERVERS = [
    "https://new.ani.sidestore.io",
    "https://mac-ani.jkcoxson.com",
    "https://ani.iloader.app",
    "https://ani3.stikstore.app",
    "https://ani.jkcoxson.com",
    "https://ani2.stikstore.app",
    "https://win.ani.sidestore.io",
]

AKD_USER_AGENT = "akd/1.0 CFNetwork/808.1.4"
# "Mac OS X", not "macOS": since 2026-11-19 Apple answers a client info with
# `<macOS;` with HTTP 503 (iloader #1203/#1205), the same Mac as
# `<Mac OS X;26.6;25F84>` is taken.
CURRENT_MAC_CLIENT_INFO = "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
CURRENT_MAC_USER_AGENT = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"
# Stock client infos of anisette-v3-server/omnisette: every public server
# that still hands them out runs Apple's Android library.
STOCK_CLIENTS = ("<MacBookPro13,2> <macOS;13.1;22C65>", "<MacBookPro15,1> <Mac OS X;10.15.2;19C57>")


def chosen():
    """The server chosen in Options › Anisette server, if any: sign-in then
    uses only it."""
    url = str(state.settings().get("anisette") or "").strip().rstrip("/")
    return url if url.startswith(("https://", "http://")) else None


def added():
    """The servers the user added (with one chosen before that list existed)."""
    out = [u for u in state.settings().get("anisette_servers") or [] if isinstance(u, str)]
    c = chosen()
    if c and c not in SERVERS and c not in out:
        out.append(c)
    return out


def android_adi(info):
    c = info["client_info"].strip()
    return any(c.startswith(s) for s in STOCK_CLIENTS) or "<Android;" in c


def mac_version(client):
    """The macOS version a client info names, as (major, minor), or None."""
    for marker in ("<macOS;", "<Mac OS X;"):
        if marker in client:
            rest = client.split(marker, 1)[1]
            text = rest.replace(">", ";").split(";")[0].strip().split(".")
            try:
                return int(text[0]), int(text[1]) if len(text) > 1 and text[1].isdigit() else 0
            except ValueError:
                return None
    return None


# Which client GrandSlam is told it is talking to: a current Mac (as
# SideStore and SideInstaller report), or exactly what the server
# advertises. Apple's front end has answered one or another with HTTP 503 at
# different times, so sign-in rotates through them (gsa.login).
CURRENT_MAC, ADVERTISED = "current-mac", "advertised"
CLAIMS = (CURRENT_MAC, ADVERTISED)


def claim_info(claim, advertised):
    if claim == ADVERTISED:
        ua = advertised["user_agent"].strip()
        return {"client_info": advertised["client_info"].strip(), "user_agent": ua or AKD_USER_AGENT}
    return {"client_info": CURRENT_MAC_CLIENT_INFO, "user_agent": CURRENT_MAC_USER_AGENT}


def advertised(client, server):
    """What `server` advertises (/v3/client_info). Servers on Apple's Android
    library are refused: Apple turns down their token (-80046)."""
    try:
        r = client.get(server + "/v3/client_info", timeout=30)
        if not r.ok:
            raise http.HttpError("HTTP %d" % r.status)
        info = r.json()
    except http.HttpError as e:
        raise RuntimeError("%s: %s" % (server, e)) from e
    if not isinstance(info, dict) or not isinstance(info.get("client_info"), str):
        raise RuntimeError("%s：client_info 有问题" % server)
    info = {"client_info": info["client_info"], "user_agent": str(info.get("user_agent") or "")}
    if android_adi(info) or not info["client_info"].strip():
        raise RuntimeError("%s runs Apple's Android ADI library, which Apple refuses (-80046)" % server)
    return info


class Headers:
    def __init__(self, machine_id, otp, routing_info, device_id):
        self.machine_id, self.otp, self.routing_info, self.device_id = machine_id, otp, routing_info, device_id

    def pairs(self):
        return [("X-Mme-Device-Id", self.device_id), ("X-Apple-I-MD", self.otp), ("X-Apple-I-MD-M", self.machine_id)]

    def cpd(self):
        """The cpd ("client provided data") dictionary GrandSlam requests carry."""
        d = {"bootstrap": "true", "icscrec": "true", "loc": "en_US", "pbe": "false", "prkgen": "true",
             "svct": "iCloud"}
        d.update(dict(self.pairs()))
        return d


class Anisette:
    def __init__(self, server, info):
        self.server = server
        self.info = info
        self.keychain_id = os.urandom(16)
        self.adi_pb = None
        try:
            with open(self.state_path(), "rb") as f:
                d = plistlib.load(f)
            if len(d["keychain_identifier"]) == 16 and d["adi_pb"]:
                self.keychain_id, self.adi_pb = bytes(d["keychain_identifier"]), bytes(d["adi_pb"])
        except (OSError, ValueError, KeyError, TypeError, plistlib.InvalidFileException):
            pass

    @classmethod
    def for_claim(cls, server, adv, claim):
        """None when the claim does not fit: only a server naming a Mac can
        claim another."""
        if claim == CURRENT_MAC and mac_version(adv["client_info"]) is None:
            return None
        return cls(server, claim_info(claim, adv))

    def state_path(self):
        host = self.server.removeprefix("https://").replace("/", "_").replace(":", "_")
        kind = hashlib.sha256(self.info["client_info"].encode()).hexdigest()[:8]
        return state.path("anisette-%s-%s.plist" % (host, kind))

    def device_id(self):
        return str(uuid.UUID(bytes=self.keychain_id))

    def local_user(self):
        return hashlib.sha256(self.keychain_id).hexdigest()

    def forget(self):
        self.keychain_id, self.adi_pb = os.urandom(16), None
        try:
            os.remove(self.state_path())
        except OSError:
            pass

    def _save(self):
        d = {"keychain_identifier": self.keychain_id}
        if self.adi_pb:
            d["adi_pb"] = self.adi_pb
        try:
            state.write_private(self.state_path(), plistlib.dumps(d, fmt=plistlib.FMT_XML))
        except OSError:
            pass

    def headers(self, client, gs, sim=None):
        """Fresh headers, provisioning first when needed. With `sim`, the
        server first applies the resync data GrandSlam sent with an hsc 434."""
        for _ in range(3):
            if self.adi_pb is None:
                self._provision(gs)
            body = {"identifier": base64.b64encode(self.keychain_id).decode(),
                    "adi_pb": base64.b64encode(self.adi_pb).decode()}
            if sim is not None:
                body.update({"sim": sim, "device_id": self.device_id(), "md_lu": self.local_user()})
            reply = self._get_headers(client, body)
            if reply.get("result") == "Headers":
                return Headers(str(reply.get("X-Apple-I-MD-M") or ""), str(reply.get("X-Apple-I-MD") or ""),
                               str(reply.get("X-Apple-I-MD-RINFO") or "17106176"), self.device_id())
            message = str(reply.get("message") or json.dumps(reply))
            log("anisette: %s get_headers: %s" % (self.server, message))
            if "-45061" in message:
                self.forget()
                continue
            raise RuntimeError("anisette server refused: %s" % message)
        raise RuntimeError("anisette provisioning kept failing")

    def _get_headers(self, client, body):
        """POST /v3/get_headers; a 5xx is asked again twice (servers have
        answered one request in three with 502 at times)."""
        for asked in range(1, 4):
            try:
                r = client.post(self.server + "/v3/get_headers", json=body, timeout=20)
                if r.status >= 500 and asked < 3:
                    r.read()
                    log("anisette: %s answered %d; asking again" % (self.server, r.status))
                    time.sleep(1)
                    continue
                if not r.ok:
                    raise http.HttpError("HTTP %d" % r.status)
                reply = r.json()
                return reply if isinstance(reply, dict) else {}
            except http.HttpError as e:
                raise RuntimeError("%s: %s" % (self.server, e)) from e
        raise RuntimeError("%s: no answer" % self.server)

    def _provision(self, gs):
        start, finish = gs.url("midStartProvisioning"), gs.url("midFinishProvisioning")
        # https -> wss; a custom server on the local network may be http -> ws.
        ws_url = "ws" + self.server[len("http"):] + "/v3/provisioning_session"
        try:
            ws = http.websocket(ws_url, timeout=30)
        except http.HttpError as e:
            raise RuntimeError("anisette provisioning socket: %s" % e) from e
        extra = {"X-Apple-I-MD-LU": self.local_user(), "X-Mme-Device-Id": self.device_id()}
        try:
            while True:
                try:
                    text = ws.next_text(30)
                except http.HttpError as e:
                    raise RuntimeError("anisette provisioning: %s" % e) from e
                if text is None:
                    raise RuntimeError("anisette provisioning socket closed")
                m = json.loads(text)
                result = m.get("result")
                if result == "GiveIdentifier":
                    reply = {"identifier": base64.b64encode(self.keychain_id).decode()}
                elif result == "GiveStartProvisioningData":
                    r = gs.plist_post(start, {"Header": {}, "Request": {}}, extra)
                    reply = {"spim": str(r.get("spim") or "")}
                elif result == "GiveEndProvisioningData":
                    r = gs.plist_post(finish, {"Header": {}, "Request": {"cpim": str(m.get("cpim") or "")}}, extra)
                    reply = {"ptm": str(r.get("ptm") or ""), "tk": str(r.get("tk") or "")}
                elif result == "ProvisioningSuccess":
                    self.adi_pb = base64.b64decode(m.get("adi_pb") or "")
                    self._save()
                    log("anisette: provisioned with %s" % self.server)
                    return
                else:
                    raise RuntimeError("anisette provisioning failed: %s %s" % (result, m.get("message") or ""))
                ws.send_text(json.dumps(reply))
        finally:
            ws.close()
