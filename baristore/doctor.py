"""Options › Log: one block of plain text to paste when something fails, with
the recent log; "Run checks" adds network, tunnel and sign-in checks. Never
contains the password, tokens, keys or the pairing record; the email and
UDID are shortened."""

import os
import platform
import sys
import time

from . import VERSION, ashell, install, state, store
from .apple import anisette, gsa
from .device import services, session
from .pairing import flow, netinfo


def short(s, keep):
    return s if len(s) <= keep else s[:keep] + "…"


def reach(url):
    started = time.monotonic()
    try:
        r = store.client().get(url, timeout=12)
        r.read()
        return "HTTP %d in %d ms" % (r.status, (time.monotonic() - started) * 1000)
    except Exception as e:
        return "失败：%s" % e


def _versions():
    out = []
    for name in ("cryptography", "PIL"):
        try:
            module = __import__(name)
            out.append("%s %s" % (name, getattr(module, "__version__", "?")))
        except ImportError:
            # a-Shell mini has no Pillow: png.py reads the pictures BariStore must read.
            out.append("%s %s" % (name, "none (png.py)" if name == "PIL" else "MISSING"))
    return ", ".join(out)


def report(app, checks):
    out = ["BariStore %s %s" % (VERSION, "checks" if checks else "log")]
    add = lambda k, v: out.append("%-11s %s" % (k, v))
    add("a-Shell", "%s %s" % (os.environ.get("APPNAME", "no"), os.environ.get("APPVERSION", "")) if ashell.is_ashell()
        else "否（%s）" % platform.system())
    add("设备", platform.machine())
    add("Python", "%s; %s" % (sys.version.split()[0], _versions()))
    add("主目录", state.home())
    info = netinfo.discover()
    wifi = info.get("wifi") or {}
    add("Wi-Fi", "%s on %s" % (wifi.get("addr"), wifi.get("iface")) if wifi else "没连上")
    add("LocalDevVPN", "%s" % (info.get("vpn") or {}).get("addr", "没看到隧道"))
    why = session.route()
    add("连接", "Wi-Fi and LocalDevVPN" if why is None else why)
    add("设备端口", "%s" % (session._saved_port() or "%d（没保存）" % session.PAIRING_PORT))
    if checks and why is None:
        try:
            add("配对服务", "%s:%d" % session.endpoint())
        except Exception as e:
            add("配对服务", str(e))
    record = flow.load_record()
    if record:
        add("配对", "是，%s（%s），udid %s" % (record.peer.name, record.peer.model, short(record.peer.udid, 8)))
        if checks and why is None:
            try:
                s = app.device()
                add("隧道", "正常，%d 个服务，开发者模式 %s" % (len(s.services), services.developer_mode(s)))
                add("iOS", s.properties.get("OSVersion", "?"))
            except Exception as e:
                add("隧道", "FAILED: %s" % e)
    else:
        add("配对", "还没有")
    account = gsa.Account.load()
    add("Apple ID", "%s (token fresh: %s)" % (short(account.email, 3), account.token_fresh()) if account
        else "没登录")
    team = state.read_text("团队").splitlines()
    add("团队", "%s%s" % (team[0] if team else "-", " (%s)" % team[2] if len(team) > 2 else ""))
    if checks:
        chosen = anisette.chosen()
        servers = [chosen] if chosen else anisette.SERVERS
        for server in servers:
            add("anisette", "%-32s %s" % (server, reach(server + "/v3/client_info")))
        # A made-up account through the first (or the chosen) server: tells
        # which client Apple takes from this network today.
        for claim in anisette.CLAIMS:
            add("登录", "as %-12s %s" % (claim, gsa.probe(servers[0], claim)))
        add("github", reach("https://api.github.com/repos/SideStore/SideStore/releases?per_page=1"))
    entries = install.installed()
    add("已装应用", "%d 个应用" % len(entries))
    for e in entries:
        out.append("  %s %s（剩 %d 小时）" % (e.name, e.version, max(e.expires - int(time.time()), 0) // 3600))
    out.append("--- 最后几行日志 ---")
    out += state.read_text("baristore.log").splitlines()[-200:]
    return "\n".join(out)
