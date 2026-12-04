"""The running store: state the page shows, the one task that runs at a
time, questions to the user, and the cached device and Apple sessions."""

import base64
import json
import os
import threading
import time
import traceback

from . import VERSION, ashell, enterprise, held, install, state, store, switch
from .apple import anisette, gsa, portal as portal_mod
from .device import jit, services, session as session_mod
from .install import Installed
from .log import line as log
from .log import recent as recent_log
from .pairing import flow
from .sign import bundle, p12

DEVMODE_OFF = "开发者模式没开。先去「设置 › 隐私与安全性」打开开发者模式，再重试。"


class TaskError(Exception):
    """A task's end, in words for the page."""


def _bounded(f, secs, why):
    """f() on a thread of its own, at most `secs` seconds: after a-Shell was
    in the background, a tunnel iOS took away may never answer."""
    out = {}

    def run():
        try:
            out["value"] = f()
        except BaseException as e:
            out["error"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(secs)
    if t.is_alive():
        raise TaskError(why)
    if "error" in out:
        raise out["error"]
    return out.get("value")


def _boot_id():
    return "%s-%d" % (os.urandom(4).hex(), int(time.time() * 1000))


BOOT = _boot_id()


def boot_id():
    """Changes when the store starts again: the page reloads itself then."""
    return BOOT


class Job:
    """One install, update or refresh task: the device, the Apple ID, its
    team, and what Apple said once for all of the task's apps. `first`: the
    task installed the first app (iOS opens BariStore's apps only once the
    user trusts the Apple ID); `signed`: the apps it signed and installed;
    `moved`: those installed anew beside their copy signed by another team."""

    def __init__(self, session, apple, team, udid, device_name, enterprise=None):
        self.session, self.apple, self.team, self.udid, self.device_name = session, apple, team, udid, device_name
        self.enterprise = enterprise        # signing with the user's own certificate: no Apple ID
        self.shared = [None]
        self.first = False
        self.signed = []
        self.moved = []


class App:
    def __init__(self):
        self.lock = threading.RLock()
        self.busy_lock = threading.Lock()
        self.session_lock = threading.Lock()
        self.apple_lock = threading.Lock()
        self.session = None
        self.facts = None           # the device's model and iOS (RSD's ProductType, OSVersion), once connected
        self.apple_pair = None
        self.answers = {}
        self.on_updated = None      # set by main: the store starts again into a new build
        self.hidden_at = 0.0        # when the page last went hidden (wall time): another app came in front
        self.cancelled = threading.Event()      # the page's Cancel, for the task that waits (pairing, LiveContainer)
        flow.adopt_lab_pairing()
        self.i = self._fresh_inner()
        task = stopped_task()
        if task:
            self.i["task"] = task
        prune_files()

    def _fresh_inner(self):
        i = {"setup": {"vpn": None, "paired": False, "devmode": None, "signed_in": False, "email": "", "team": "",
                       "team_name": "", "free": None, "udid": "", "device_name": ""},
             "task": None, "question": None, "next_id": 0, "pairing_code": "", "pairing_waiting": False,
             "catalog": store.cached_catalog(), "sources": store.sources(), "refreshing": False,
             "device_apps": [], "app_ids": None, "self_update": None, "updated": None}
        record = flow.load_record()
        if record:
            i["setup"].update(paired=True, udid=record.peer.udid, device_name=record.peer.name)
        account = gsa.Account.load()
        if account:
            i["setup"].update(signed_in=True, email=account.email)
        ent = enterprise.load()
        i["setup"]["enterprise"] = ent.json() if ent else None
        lines = state.read_text("team").splitlines()
        if lines:
            i["setup"]["team"] = lines[0].strip()
            i["setup"]["team_name"] = lines[1].strip() if len(lines) > 1 else ""
            kind = lines[2].strip() if len(lines) > 2 else ""
            i["setup"]["free"] = True if kind == "free" else False if kind == "paid" else None
        return i

    # --- what the page shows ----------------------------------------------------------------

    def snapshot(self):
        updates = self.updates()
        entries = []
        for e in install.installed():
            d = e.json()
            d["icon_url"] = e.shown_icon()
            d["ipa"] = os.path.isfile(e.ipa_path)
            d["jit_auto"] = jit.choose(e.name, e.bundle_id, e.jit_requests, self.facts)
            entries.append(d)
        with self.lock:
            i = self.i
            return {"version": VERSION, "app_name": ashell.app_name(), "boot": boot_id(), "setup": dict(i["setup"]),
                    "task": i["task"],
                    "question": i["question"], "pairing_code": i["pairing_code"],
                    "pairing_waiting": i["pairing_waiting"], "settings": state.settings(), "installed": entries,
                    "updates": updates, "device_apps": i["device_apps"], "app_ids": i["app_ids"],
                    "self_update": i["self_update"], "updated": i["updated"],
                    "anisette_defaults": anisette.SERVERS, "log": recent_log()[-80:]}

    def catalog(self):
        with self.lock:
            return {"apps": self.i["catalog"], "sources": self.i["sources"],
                    "suggested": store.suggested(self.i["sources"]), "refreshing": self.i["refreshing"]}

    def _task(self):
        if self.i["task"] is None:
            self.i["task"] = {"title": "", "step": "", "progress": None, "error": "", "done": False, "retry": None,
                              "next": None}
        return self.i["task"]

    def step(self, text):
        log("task: %s" % text)
        with self.lock:
            t = self._task()
            t["step"], t["progress"] = text, None

    def progress(self, text, pct):
        with self.lock:
            t = self._task()
            t["step"], t["progress"] = text, min(int(pct), 100)

    def ask(self, kind, title, message, options=()):
        """Shows a question on the page and waits for the answer (None:
        cancelled)."""
        event = threading.Event()
        with self.lock:
            self.i["next_id"] += 1
            qid = self.i["next_id"]
            self.answers[qid] = [event, None]
            self.i["question"] = {"id": qid, "kind": kind, "title": title, "message": message,
                                  "options": list(options)}
        event.wait()
        with self.lock:
            answer = self.answers.pop(qid)[1]
            if self.i["question"] and self.i["question"]["id"] == qid:
                self.i["question"] = None
        return answer

    def answer(self, qid, value):
        with self.lock:
            slot = self.answers.get(qid)
            if slot:
                slot[1] = value
                slot[0].set()

    def spawn(self, title, retry, job):
        """Runs `job(app)` as the one task, on a thread of its own: its
        message ends the task, its error too (with why when iOS stopped
        a-Shell meanwhile)."""
        if not self.busy_lock.acquire(blocking=False):
            log("task: %s refused: another task is running" % title)
            return False

        def run():
            started = time.time()
            self.cancelled.clear()
            try:
                with self.lock:
                    # "action": what the page asked for (its Picture in Picture follows pair and lc_install_local).
                    self.i["task"] = {"title": title, "step": "", "progress": None, "error": "", "done": False,
                                      "retry": None, "next": None,
                                      "action": retry.get("action", "") if isinstance(retry, dict) else ""}
                mark_task(title, retry)
                log("task: start %s" % title)
                try:
                    result, error = job(self), None
                except (TaskError, gsa.LoginError, portal_mod.PortalError, install.InstallError,
                        session_mod.OpenError, bundle.BundleError, p12.P12Error, jit.JitError,
                        services.ServiceError, RuntimeError, ValueError, OSError, TimeoutError) as e:
                    result, error = None, str(e) or type(e).__name__
                except Exception as e:
                    log("task: %s crashed:\n%s" % (title, traceback.format_exc()))
                    result, error = None, "BariStore failed: %s: %s" % (type(e).__name__, e)
                mark_task(None, None)
                # Before the next task can start: IPAs this one left unneeded.
                prune_files()
                hold = held.last()
                hold = hold if hold and hold.at > started else None
                with self.lock:
                    t = self._task()
                    t["done"], t["progress"] = True, None
                    if error is None:
                        log("task: done %s: %s" % (title, result))
                        t["step"] = result
                    else:
                        log("task: failed %s: %s" % (title, error))
                        if hold:
                            error = "%s\n\niOS stopped a-Shell for %d s meanwhile. %s" % (error, hold.secs, held.WHY)
                        t["error"], t["retry"] = error, retry
            finally:
                self.busy_lock.release()

        threading.Thread(target=run, daemon=True, name="task").start()
        return True

    def busy(self):
        if self.busy_lock.acquire(blocking=False):
            self.busy_lock.release()
            return False
        return True

    def offer_next(self, nxt):
        """The button the done sheet shows after this task."""
        with self.lock:
            self._task()["next"] = nxt

    def dismiss_task(self):
        with self.lock:
            if self.i["task"] and self.i["task"]["done"]:
                self.i["task"] = None

    # --- device ------------------------------------------------------------------------------

    def check_route(self):
        """Wi-Fi and LocalDevVPN, noted for setup's first step."""
        why = session_mod.route()
        with self.lock:
            self.i["setup"]["vpn"] = why is None
        if why:
            raise TaskError(why)

    def device(self, wait=True):
        """A live session (reused while it works), or a clear reason why not.
        `wait` False (the page's check): while the device's pairing service
        is being looked for, says how far rather than waiting."""
        while not self.session_lock.acquire(timeout=0.5):
            pct = session_mod.searching()
            if not wait and pct is not None:
                raise TaskError(session_mod.SEARCHING % pct)
        try:
            s = self.session
            if s is not None:
                try:
                    dm = _bounded(lambda: services.developer_mode(s), 10, "no answer")
                    with self.lock:
                        self.i["setup"]["devmode"] = dm
                    return s
                except Exception:
                    log("device: the cached tunnel does not answer; opening a new one")
                    s.close()
                    self.session = None
            self.check_route()
            record = flow.load_record()
            if record is None:
                raise TaskError("这台设备还没配对。")
            s = self._open_session(record, wait)
            try:
                dm = services.developer_mode(s)
            except Exception:
                dm = None
            with self.lock:
                self.i["setup"]["devmode"] = dm
                if s.udid:
                    self.i["setup"]["udid"] = s.udid
                name = s.properties.get("DeviceName")
                if isinstance(name, str) and name:
                    self.i["setup"]["device_name"] = name
            self.facts = {k: s.properties.get(k) for k in ("ProductType", "OSVersion")}
            self.session = s
            return s
        finally:
            self.session_lock.release()

    def _open_session(self, record, wait=True):
        """A new tunnel to the device. Looking for its pairing service can take
        a minute or more (`session.endpoint`): the task shows how far, and it
        is not bounded; the tunnel then has 45 s."""
        def searching(pct):
            with self.lock:
                t = self.i["task"]
                if t and not t["done"]:
                    t["step"], t["progress"] = session_mod.SEARCHING % pct, pct
        where = session_mod.endpoint(searching, wait)
        return _bounded(lambda: session_mod.Session(record, where), 45, session_mod.NO_ANSWER)

    def _drop_session(self):
        with self.session_lock:
            if self.session is not None:
                self.session.close()
            self.session = None

    def pair(self):
        # Pairing itself would work without LocalDevVPN, but nothing after it would.
        self.step("正在检查 Wi-Fi 和 LocalDevVPN")
        self.check_route()

        def on_event(kind, value):
            if kind == "waiting":
                with self.lock:
                    self.i["pairing_waiting"] = True
                self.step("等你在设置里操作")
            elif kind == "code":
                code, attempt = value
                with self.lock:
                    self.i["pairing_code"] = code
                self.step("在设置里输入%s（画中画里也有显示）"
                          % ("这个验证码" if attempt == 1 else "新验证码"))
            elif kind == "wrong":
                with self.lock:
                    self.i["pairing_code"] = ""
                self.step("验证码不对。再点一次「与 BariStore 配对」，会来新验证码（还剩 %d 次）。" % value)
            elif kind == "paired":
                self.step("已与 %s 配对" % value)

        try:
            record = flow.run(on_event, self.cancelled)
        except flow.Failed as e:
            raise TaskError(str(e))
        finally:
            with self.lock:
                self.i["pairing_code"], self.i["pairing_waiting"] = "", False
        self._drop_session()
        with self.lock:
            self.i["setup"].update(paired=True, udid=record.peer.udid, device_name=record.peer.name)
        # Prove the new record works and learn Developer Mode's state now.
        self.step("正在检查连接")
        try:
            self.device()
            return "已与 %s 配对。" % record.peer.name
        except Exception as e:
            log("pair: paired, but the first connection failed: %s" % e)
            return "Paired with %s, but not connected yet. %s" % (record.peer.name, e)

    # --- Apple ----------------------------------------------------------------------------------

    def apple(self):
        with self.apple_lock:
            if self.apple_pair and self.apple_pair[1].token_fresh():
                return self.apple_pair
            try:
                self.apple_pair = gsa.resume()
                return self.apple_pair
            except Exception as e:
                # A network failure must not sign anyone out: the page keeps
                # the account and says what failed.
                log("apple: saved session unusable: %s" % e)
                raise TaskError("Apple 不认之前保存的登录（%s）。重试，或者去设置里重新登录。" % e)

    def login(self, email, password):
        def ask(prompt):
            # Each other way as "answer<TAB>label" (the page shows a button for each).
            return self.ask("code", "验证码", prompt.message,
                            ["%s\t%s" % (v, label) for v, label in prompt.options])

        self.step("正在登录 Apple")
        gs, account = gsa.login(email.strip(), password, ask, self.step, store.client())
        try:
            account.save()
        except OSError as e:
            raise TaskError("signed in, but the session could not be saved: %s" % e)
        self.step("正在加载你的团队")
        teams = portal_mod.Portal(gs, account).teams()
        if not teams:
            raise TaskError("这个 Apple ID 没有开发者团队")
        team = teams[0]
        if len(teams) > 1:
            labels = ["%s (%s)" % (t.name, "free" if t.free else t.kind) for t in teams]
            pick = self.ask("choice", "团队", "用哪个团队给你的应用签名？", labels)
            if pick not in labels:
                raise TaskError("已取消")
            team = teams[labels.index(pick)]
        save_team(team)
        with self.lock:
            self.i["setup"].update(signed_in=True, email=account.email, team=team.id, team_name=team.name,
                                   free=team.free)
        with self.apple_lock:
            self.apple_pair = (gs, account)
        return "Signed in."

    # --- store ------------------------------------------------------------------------------------

    def refresh_catalog(self):
        threading.Thread(target=self.refresh_catalog_now, daemon=True, name="catalog").start()

    def refresh_catalog_now(self):
        """Fetches every source again (one fetch at a time: a second call waits
        for the running one), then makes every app's icon ready."""
        from . import icons
        with self.lock:
            running = self.i["refreshing"]
            self.i["refreshing"] = True
        if running:
            for _ in range(200):
                time.sleep(0.3)
                with self.lock:
                    if not self.i["refreshing"]:
                        return
            return
        try:
            catalog, listed = store.refresh()
        except Exception as e:
            log("store: the refresh failed: %s" % e)
            with self.lock:
                self.i["refreshing"] = False
            return
        keep = [u for a in catalog for u in a.get("screenshots", []) + [a.get("icon", "")]]
        keep += [u for e in install.installed() for u in (e.shown_icon(), e.icon_url)]
        with self.lock:
            self.i["catalog"], self.i["sources"], self.i["refreshing"] = catalog, listed, False
        if not self.busy():
            prune_files()

        def pictures():
            icons.prune(keep)
            icons.prefetch([a.get("icon", "") for a in catalog], icons.ICON)

        threading.Thread(target=pictures, daemon=True, name="icons").start()

    def check_updates(self):
        """My Apps › Updates › Check: every source again, and whether a newer
        BariStore is published."""
        self.refresh_catalog_now()
        self.check_self_update()

    def _version(self, key, index):
        with self.lock:
            a = next((a for a in self.i["catalog"] if a["key"] == key), None)
            if a is None:
                raise TaskError("这个应用已不在商店里。")
            if not 0 <= index < len(a["versions"]):
                raise TaskError("这个版本已不再提供。")
            return a, dict(a["versions"][index])

    def ipa_info(self, key, index):
        """For the install sheet's App ID choice: how many extensions a store
        app has, and how many of them Remove extensions takes out."""
        _, v = self._version(key, index)
        if v.get("copy"):
            return {"extensions": 0, "removable": 0}       # a LiveContainer copy has none
        extensions, removable = bundle.extension_counts(store.ipa_names(v))
        return {"extensions": extensions, "removable": removable}

    def set_channel(self, bundle_id, channel):
        """My Apps › an app › Beta updates: which of its source's tracks
        Updates follows."""
        entries = install.installed()
        e = next((x for x in entries if x.bundle_id == bundle_id), None)
        if e is None:
            raise TaskError("这个应用不是 BariStore 装的。")
        with self.lock:
            offered = any(v["source_url"] == e.origin and v["channel"] == channel
                          for a in self.i["catalog"] if a["key"] == e.store_key for v in a["versions"])
        if not offered:
            raise TaskError("它的软件源没有这个通道。")
        e.channel = channel
        install.save_installed(entries)
        return ""

    def set_anisette(self, url):
        """Options › Anisette server: "" for automatic, else one of
        BariStore's servers or one the user added, which must answer as an
        anisette v3 server (asked first)."""
        url = url.strip().rstrip("/")
        if not url:
            state.save_settings({"anisette": ""})
            return "自动：BariStore 会依次试它自己的服务器。"
        if url not in anisette.SERVERS and url not in anisette.added():
            raise TaskError("先添加服务器。")
        return self._choose_anisette(url)

    def add_anisette(self, url):
        """Options › Anisette server › Add: a server of the user's own (http://
        too, after the page's warning), checked, kept in the list and chosen."""
        url = url.strip().rstrip("/")
        host = url.removeprefix("https://") if url.startswith("https://") else \
            url.removeprefix("http://") if url.startswith("http://") else ""
        if not host or any(c.isspace() for c in host):
            raise TaskError("输入服务器地址，要以 https:// 开头")
        message = self._choose_anisette(url)
        listed = anisette.added()
        if url not in anisette.SERVERS and url not in listed:
            state.save_settings({"anisette_servers": listed + [url]})
        return message

    def remove_anisette(self, url):
        state.save_settings({"anisette_servers": [s for s in anisette.added() if s != url]})
        if anisette.chosen() == url:
            state.save_settings({"anisette": ""})

    def _choose_anisette(self, url):
        try:
            info = anisette.advertised(gsa.http_client(), url)
        except RuntimeError as e:
            raise TaskError(str(e))
        state.save_settings({"anisette": url})
        log("anisette: chosen %s (%s)" % (url, info["client_info"]))
        shown = info["client_info"].split(">")[0].lstrip("<")
        return "Saved. %s answers as %s." % (url.split("://", 1)[-1], shown)

    def add_source(self, url):
        url = url.strip()
        if not url.startswith("https://"):
            raise TaskError("地址要以 https:// 开头")
        listed = store.sources()
        if not any(s["url"] == url for s in listed):
            listed.append({"url": url, "name": store.default_name(url) or url, "error": ""})
            store.save_sources(listed)
        self.refresh_catalog()

    def remove_source(self, url):
        store.save_sources([s for s in store.sources() if s["url"] != url])
        self.refresh_catalog()

    def team(self):
        with self.lock:
            s = self.i["setup"]
            if not s["team"]:
                raise TaskError("先登录 Apple（设置 › Apple ID）。")
            return portal_mod.Team(s["team"], s["team_name"], "", s["free"] if s["free"] is not None else True)

    def team_checked(self, apple):
        """The team, with whether it is a free one: asked from Apple once for a
        sign-in from before BariStore kept it (free when Apple does not say)."""
        team = self.team()
        with self.lock:
            if self.i["setup"]["free"] is not None:
                return team
        try:
            teams = portal_mod.Portal(apple[0], apple[1]).teams()
            found = next((t for t in teams if t.id == team.id), None)
            team.free = found.free if found else True
            save_team(team)
            with self.lock:
                self.i["setup"]["free"] = team.free
            log("apple: the team is %s" % ("a free one" if team.free else "a paid one"))
        except portal_mod.PortalError as e:
            log("apple: whether the team is free is unknown (%s)" % e)
        return team

    def job(self):
        """The start of an install, update or refresh: the device (with
        Developer Mode on), the Apple ID and its team."""
        self.step("正在连接")
        s = self.device()
        with self.lock:
            if self.i["setup"]["devmode"] is False:
                raise TaskError(DEVMODE_OFF)
        ent = enterprise.load()
        if ent is not None:
            return self.enterprise_job(s, ent)
        self.step("正在检查你的 Apple ID")
        apple = self.apple()
        team = self.team_checked(apple)
        with self.lock:
            udid = s.udid or self.i["setup"]["udid"]
            name = self.i["setup"]["device_name"]
        if not udid:
            raise TaskError("还不知道这台设备的 UDID。重新配对（设置 › 配对）。")
        return Job(s, apple, team, udid, name or "iOS 设备")

    def enterprise_job(self, s, ent):
        with self.lock:
            udid = s.udid or self.i["setup"]["udid"]
            name = self.i["setup"]["device_name"]
        return Job(s, None, portal_mod.Team(ent.team, ent.team_name, "enterprise", False), udid, name or "iOS 设备",
                   ent)

    def downloading(self):
        """A download's progress, as the task sheet shows it."""
        def show(done, total):
            pct = done * 100 // total if total else 0
            self.progress("正在下载：%d / %d MB" % (done // 1000000, max(total, done) // 1000000), pct)
        return show

    def asker(self):
        """Questions from install.py, shown as the page's choice sheet."""
        return lambda title, message, options: self.ask("choice", title, message, options)

    def ensure_shared(self, job):
        """What Apple says once for every app of the task (install.Shared)."""
        if job.shared[0] is None:
            job.shared[0] = install.shared(portal_mod.Portal(job.apple[0], job.apple[1]), job.team.id, job.udid,
                                           job.device_name, job.session, self.asker())

    def install_version(self, key, index, opts, reuse):
        entry, v = self._version(key, index)
        job = self.job()
        started = time.monotonic()
        ipa_path = store.download(v, self.downloading())
        log("install: downloaded in %.1f s" % (time.monotonic() - started))
        e = Installed(original_id=entry["bundle_id"], name=entry["name"], version=v["version"], source_url=v["url"],
                      ipa_path=ipa_path, icon_url=entry["icon"], store_key=entry["key"], origin=v["source_url"],
                      channel=v["channel"])
        opts = install.Options(opts.remove_extensions, opts.increased_memory, opts.icon, v.get("copy") or "")
        reuse = replacing(e, reuse)
        done = self.sign_and_install(job, ipa_path, opts, reuse, e)
        return done + self.finish(job)

    def _received(self, path):
        if os.path.dirname(os.path.abspath(path)) != os.path.abspath(state.path("ipas")):
            raise TaskError("这个文件不是 BariStore 收到的那个。")

    def install_local(self, path, opts, reuse):
        """Installs an IPA the user picked (uploaded by the page into ipas/)."""
        from . import icons
        self._received(path)
        info = bundle.peek(path)
        job = self.job()
        e = Installed(original_id=info.id, name=info.name, version=info.version, ipa_path=path,
                      icon_url=icons.ipa_icon_url(path))
        reuse = replacing(e, reuse)
        done = self.sign_and_install(job, path, opts, reuse, e)
        return done + self.finish(job)

    def sign_and_install(self, job, ipa, opts, reuse, entry):
        previous = (entry.bundle_id, dict(entry.ids)) if entry.bundle_id else None
        moved = None
        if job.enterprise is not None:
            if previous and entry.team != job.team.id:
                # Signed by another team (an Apple ID's): iOS refuses an app under the same identifier with
                # another application-identifier, so it is installed anew beside that copy.
                moved, previous = entry.bundle_id, None
            prepared = enterprise.prepare_and_sign(job.enterprise, ipa, opts, previous, self.step, self.progress)
        else:
            ctx = install.Context(job.apple[0], job.apple[1], job.team, job.udid, job.device_name, job.session,
                                  self.asker(), reuse, previous)
            prepared = install.prepare_and_sign(ctx, job.shared, ipa, opts, self.step, self.progress)
        if not entry.version:
            entry.version = prepared.version
        entry.bundle_id, entry.kind, entry.cert_serial = prepared.main_id, prepared.kind, prepared.cert_serial
        entry.ids, entry.increased_memory = prepared.ids, prepared.increased_memory
        entry.jit_requests, entry.jit_read = prepared.requests, True
        entry.team, entry.expires, entry.custom_icon, entry.options = job.team.id, prepared.expires, opts.icon, opts
        started = time.monotonic()

        def status(stage, pct):
            self.progress("%s %d%%" % ("正在上传" if stage == "正在上传" else "正在安装", pct), pct)

        install.install_signed(job.session, prepared.path, entry, status)
        log("install: uploaded and installed %d MB in %.1f s" % (prepared.size // 1000000,
                                                                 time.monotonic() - started))
        if moved:
            log("install: %s is %s now; %s, signed by another team, stays until it expires" % (
                entry.name, entry.bundle_id, moved))
            install.save_installed([e for e in install.installed() if e.bundle_id != moved])
            job.moved.append(entry.name)
        record = flow.load_record()
        if record and install.reads_pairing_file(entry.kind):
            self.step("正在把配对文件给这个应用")
            try:
                install.place_pairing_file(job.session, prepared.main_id, entry.kind, record)
            except Exception as e:
                log("install: pairing file not placed: %s" % e)
        with self.lock:
            self.i["app_ids"] = None
        # A new app and no other: the user has not trusted the Apple ID yet (one that replaced another
        # under its App ID keeps that one's trust).
        first = previous is None and len(install.installed()) <= 1
        job.first = job.first or first
        job.signed.append(entry.bundle_id)
        memory = " Apple 没把「提高内存上限」加进它的描述文件。" \
            if opts.increased_memory and not prepared.increased_memory else ""
        trust = (" 先去「设置 › 通用 › VPN与设备管理」里信任 %s。" % (
            job.team.name if job.enterprise else "你的 Apple ID")) if first else ""
        old = " 删掉它的旧副本。" if moved else ""
        return "%s is installed.%s%s%s" % (entry.name, old, memory, trust)

    def finish(self, job):
        """The end of an install, update or refresh: LiveContainer, signed by
        this task with a certificate it was not given yet, gets that one for
        its JIT-less mode: it opens and stores it. Before the user trusts the
        Apple ID (the first app) iOS opens nothing, so a button offers it
        then. What the done message adds."""
        sh = job.shared[0]
        if sh is None:
            return ""
        cert = sh.cert
        lc = next((e for e in install.installed() if e.bundle_id in job.signed and install.takes_certificate(e.kind)
                   and e.cert_serial == cert.serial and e.lc_cert != cert.serial), None)
        if lc is None:
            return ""

        def offer():
            self.offer_next({"label": "把证书给 LiveContainer", "action": "lc_certificate",
                             "bundle_id": lc.bundle_id, "name": lc.name})

        if job.first:
            offer()
            return " 再把证书给 %s：它会打开并存好，供无 JIT 模式用。" % lc.name
        self.step("正在把证书给 %s" % lc.name)
        if self.give_certificate(cert):
            return " %s 已打开并存好证书，供无 JIT 模式用。" % lc.name
        log("livecontainer: the certificate was not sent")
        offer()
        return " %s 的无 JIT 模式需要新证书：点下面的按钮。" % lc.name

    def refresh_app(self, bundle_id):
        e = next((x for x in install.installed() if x.bundle_id == bundle_id), None)
        if e is None:
            raise TaskError("这个应用不是 BariStore 装的。")
        return self.refresh([e])

    def refresh_all(self):
        entries = install.installed()
        if not entries:
            return "没有要刷新的应用。"
        return self.refresh(entries)

    def refresh(self, entries):
        """Asks Apple once for what every app needs; apps deleted on the device
        are forgotten (never installed again, their App IDs left to expire).
        Every app that can takes the quick refresh, all in one pass (new
        profiles, nothing signed or uploaded); the others are signed and
        installed again, one after another, with what Apple already said."""
        job = self.job()
        if job.enterprise is not None:
            return self.refresh_enterprise(job, entries)
        started = time.monotonic()
        self.step("正在检查证书、App ID 和应用")
        self.ensure_shared(job)
        sh = job.shared[0]
        gone = self.forget_missing(sh.on_device)
        gone_ids = {g.bundle_id for g in gone}
        entries = [e for e in entries if e.bundle_id not in gone_ids]
        results = install.refresh_profiles(portal_mod.Portal(job.apple[0], job.apple[1]), job.team.id, job.session,
                                           entries, sh, self.step)
        refreshed, slow = [], []
        saved = install.installed()
        for e, r in zip(entries, results):
            if r[0] == "ok":
                log("refresh: %s: new profiles installed, nothing re-signed" % e.name)
                for s in saved:
                    if s.bundle_id == e.bundle_id:
                        s.expires, s.cert_serial = r[1], r[2]
                refreshed.append(e.bundle_id)
            else:
                log("refresh: %s: quick refresh not possible (%s); signing again" % (e.name, r[1]))
                slow.append(e)
        install.save_installed(saved)
        log("refresh: %d app(s) by new profiles in %.1f s" % (len(refreshed), time.monotonic() - started))
        failed = []
        for n, e in enumerate(slow):
            if len(slow) > 1:
                with self.lock:
                    self._task()["title"] = "Signing again: %d of %d" % (n + 1, len(slow))
            try:
                self.resign(job, e)
                refreshed.append(e.bundle_id)
            except Exception as err:
                log("refresh: %s: %s" % (e.name, err))
                failed.append("%s: %s" % (e.name, err))
        lc = self.finish(job)
        until = min((x.expires for x in install.installed() if x.bundle_id in refreshed and x.expires > 0),
                    default=None)
        more = ""
        if until:
            days = (max(until - int(time.time()), 0) + 43200) // 86400
            more = "，延长不到一天" if days == 0 else "，延长 1 天" if days == 1 else \
                "，延长 %d 天" % days
        # Short, for the Refresh all Shortcut's answer too (owner, 1.2.4-alpha.1).
        if not refreshed:
            text = ""
        elif not failed:
            text = "所有应用已刷新%s。" % more
        else:
            names = [e.name for e in install.installed() if e.bundle_id in refreshed]
            text = "已刷新%s：%s。" % (more, ", ".join(names))
        if gone:
            names = [g.name for g in gone]
            text = "%s%s%s %s no longer on this device: BariStore forgot %s." % (
                text, " " if text else "", ", ".join(names), "is" if len(names) == 1 else "are",
                "it" if len(names) == 1 else "them")
        text += lc
        if failed:
            raise TaskError("%s%s没刷新：%s" % (text, " " if text else "", "; ".join(failed)))
        return text.strip()

    def refresh_enterprise(self, job, entries):
        """With the enterprise certificate there is no profile to renew: apps
        signed with another certificate (an Apple ID's, before) are signed
        again with it; the others last as long as its profile."""
        others = [e for e in entries if e.cert_serial != job.enterprise.serial]
        failed = []
        for e in others:
            try:
                self.resign(job, e)
            except Exception as err:
                log("refresh: %s: %s" % (e.name, err))
                failed.append("%s: %s" % (e.name, err))
        until = time.strftime("%Y年%m月%d日", time.localtime(job.enterprise.json()["expires"] or time.time()))
        text = "所有应用的签名有效期到 %s。" % until
        if job.moved:
            text += " Delete the old %s of %s." % ("copy" if len(job.moved) == 1 else "copies", ", ".join(job.moved))
        if failed:
            raise TaskError("没刷新：%s" % "; ".join(failed))
        return text

    def forget_missing(self, on_device):
        """Records of apps the device no longer has (deleted on its Home
        Screen): BariStore forgets them, as AltStore does, so no refresh
        installs them again or registers their App IDs again."""
        # A device always lists apps (a-Shell, for one): an empty list is no answer.
        if not on_device:
            return []
        entries = install.installed()
        kept = [e for e in entries if e.bundle_id in on_device]
        gone = [e for e in entries if e.bundle_id not in on_device]
        if gone:
            for g in gone:
                log("apps: %s (%s) is no longer on the device; BariStore forgets it" % (g.name, g.bundle_id))
            install.save_installed(kept)
            with self.lock:
                self.i["app_ids"] = None
        return gone

    def resign(self, job, entry):
        """The full refresh: signed and installed again from the cached IPA
        (downloaded again when the cache was cleared), with its options."""
        if not os.path.isfile(entry.ipa_path):
            # Cleared from the cache: download it again from where it came from.
            if not entry.source_url:
                raise TaskError("这个应用当初装它的 IPA 没了。用「添加 IPA」重新加一次。")
            v = {"source": "", "source_url": "", "channel": "", "version": entry.version, "date": "",
                 "url": entry.source_url, "size": 0, "sha256": "", "min_os": "", "notes": "", "warning": ""}
            entry.ipa_path = store.download(v, self.downloading())
        return self.sign_and_install(job, entry.ipa_path, entry.signing_options(), install.Reuse(), entry)

    def offer(self, e):
        """The catalog's offer for an installed app: the same app from the same
        source and channel (older records: the same download address)."""
        with self.lock:
            for a in self.i["catalog"]:
                if e.store_key:
                    if a["key"] != e.store_key:
                        continue
                    at = next((n for n, v in enumerate(a["versions"])
                               if v["source_url"] == e.origin and v["channel"] == e.channel), None)
                else:
                    if a["bundle_id"] != e.original_id:
                        continue
                    at = next((n for n, v in enumerate(a["versions"]) if v["url"] == e.source_url), None)
                if at is not None:
                    return a["key"], at, dict(a["versions"][at])
        return None

    def updates(self):
        """Installed apps whose source offers another version."""
        out = []
        for e in install.installed():
            o = self.offer(e)
            if o and o[2]["version"] and o[2]["version"] != e.version:
                out.append({"bundle_id": e.bundle_id, "name": e.name, "icon_url": e.shown_icon(), "from": e.version,
                            "to": o[2]["version"]})
        return out

    def update_app(self, bundle_id):
        """Installs the newer version over the app, keeping its App IDs and
        options."""
        job = self.job()
        done = self.update_one(job, bundle_id)
        return done + self.finish(job)

    def update_one(self, job, bundle_id):
        entries = install.installed()
        e = next((x for x in entries if x.bundle_id == bundle_id), None)
        if e is None:
            raise TaskError("这个应用不是 BariStore 装的。")
        o = self.offer(e)
        if o is None:
            raise TaskError("它的软件源已不再提供它。")
        v = o[2]
        path = store.download(v, self.downloading())
        old, e.ipa_path = e.ipa_path, path
        if old != path and not any(x.bundle_id != e.bundle_id and x.ipa_path == old for x in entries):
            try:
                os.remove(old)
            except OSError:
                pass
        e.version, e.source_url = v["version"], v["url"]
        self.sign_and_install(job, e.ipa_path, e.signing_options(), install.Reuse(), e)
        return "%s 已更新到 %s。" % (e.name, v["version"])

    def update_all(self):
        """Every update in one task: the device, the Apple ID and what Apple
        says for all of them are asked for once."""
        listed = self.updates()
        if not listed:
            return "没有发现更新。"
        job = self.job()
        failed = []
        for n, u in enumerate(listed):
            with self.lock:
                self._task()["title"] = "正在更新第 %d 个，共 %d 个" % (n + 1, len(listed))
            try:
                self.update_one(job, u["bundle_id"])
            except Exception as err:
                log("update: %s: %s" % (u["name"], err))
                failed.append("%s: %s" % (u["name"], err))
        lc = self.finish(job)
        if failed:
            raise TaskError("\n".join(failed))
        return "%d app%s updated.%s" % (len(listed), "" if len(listed) == 1 else "s", lc)

    def custom_app_id(self, typed):
        """The install sheet's custom App ID: what was typed, checked, with
        the team appended."""
        return install.custom_identifier(typed, self.team().id)

    def set_app_options(self, bundle_id, memory, icon):
        """My Apps › an app › Increased Memory Limit or Change icon, kept in
        its options (every later signing applies them). Whether BariStore
        still has its IPA to sign it again now; nothing is downloaded for
        this."""
        from . import icons
        entries = install.installed()
        e = next((x for x in entries if x.bundle_id == bundle_id), None)
        if e is None:
            raise TaskError("这个应用不是 BariStore 装的。")
        if icon is not None:
            if icon and icons.custom_icon(icon) is None:
                raise TaskError("你选的图标没了：重新选一张。")
            e.options.icon = icon
        e.options.increased_memory = e.options.increased_memory or memory
        install.save_installed(entries)
        return os.path.isfile(e.ipa_path)

    def sign_again(self, bundle_id):
        """Signs an app again from the IPA BariStore still has, with its
        options, and installs it over itself: its data and App IDs stay."""
        e = next((x for x in install.installed() if x.bundle_id == bundle_id), None)
        if e is None:
            raise TaskError("这个应用不是 BariStore 装的。")
        if not os.path.isfile(e.ipa_path):
            raise TaskError("BariStore no longer has this app's IPA. The change is kept for its next update.")
        job = self.job()
        done = self.resign(job, e)
        return done + self.finish(job)

    # --- LiveContainer -------------------------------------------------------------------------

    def open_app(self, url):
        """Hands an app's URL to iOS (a-Shell's `openurl`): whether it opened."""
        opened = ashell.open_url(url, lambda: self.hidden_at)
        log("open: %s %s" % (url.split("?")[0], "opened" if opened else "not opened"))
        return opened

    def give_certificate(self, cert):
        """LiveContainer's certificate import with the certificate BariStore
        signs with (a .p12 with a new password); whether it was opened. The
        records of LiveContainer signed with it remember that it has it."""
        password = install.p12_password()
        data = p12.pkcs12(cert.der, cert.key, password, "BariStore")
        if not self.open_app(install.livecontainer_certificate_url(data, password)):
            return False
        entries = install.installed()
        for e in entries:
            if install.takes_certificate(e.kind) and e.cert_serial == cert.serial:
                e.lc_cert = cert.serial
        install.save_installed(entries)
        log("livecontainer: given certificate %s" % cert.serial)
        return True

    def open_livecontainer(self, url):
        if not self.open_app(url):
            raise TaskError("LiveContainer 没打开。它装了吗、信任了吗（设置 › 通用 › VPN与设备管理）？")

    def lc_install(self, key, index):
        """Install to LiveContainer, for an app from a source. An app from one
        of the user's AltSources goes through LiveContainer's own Sources:
        when LiveContainer does not list that source yet, it gets it
        (livecontainer://source?url=) and shows its apps, this one installed
        from there with a tap. Otherwise LiveContainer downloads the IPA
        itself (livecontainer://install?url=). iOS lets an app open only one
        other app at a time, so both cannot be sent."""
        app, v = self._version(key, index)
        source = next((s for s in store.sources() if s["url"] == v["source_url"]), None)
        if source:
            self.step("正在检查 LiveContainer 的软件源")
            try:
                listed = self.lc_sources()
                if not any(u.rstrip("/") == source["url"].rstrip("/") for u in listed):
                    self.step("正在打开 LiveContainer")
                    self.open_livecontainer("livecontainer://source?url=" + install.percent_encode(source["url"]))
                    return "LiveContainer has %s in its Sources now and shows its apps: tap %s there to install it." % (
                        source["name"], app["name"])
            except TaskError:
                raise
            except Exception as e:
                log("livecontainer: its sources cannot be read (%s); installing %s directly" % (e, app["name"]))
        self.step("正在打开 LiveContainer")
        self.open_livecontainer("livecontainer://install?url=" + install.percent_encode(v["url"]))
        return "LiveContainer 会下载并安装 %s。" % app["name"]

    def lc_sources(self):
        """The AltSources LiveContainer lists (LCAltStoreSourceURLs in its
        preferences, read through house_arrest: a development-signed app's
        container)."""
        import plistlib
        s = self.device()
        ids = [a["CFBundleIdentifier"] for a in services.installed_apps(s)
               if isinstance(a.get("CFBundleIdentifier"), str)]
        lc = next((i for i in ids if i.startswith("com.kdt.livecontainer")), None) or next(
            (e.bundle_id for e in install.installed()
             if e.kind in (install.LIVECONTAINER, install.LIVECONTAINER_SIDESTORE)), None)
        if lc is None:
            raise TaskError("这台设备上没有 LiveContainer")
        afc = services.app_container(s, lc, False)
        try:
            try:
                prefs = afc.read_file("/Library/Preferences/%s.plist" % lc, 4 << 20)
            except services.ServiceError:
                prefs = b""
        finally:
            afc.close()
        if not prefs:
            return []
        d = plistlib.loads(prefs)
        listed = d.get("LCAltStoreSourceURLs") if isinstance(d, dict) else None
        return [u for u in listed if isinstance(u, str)] if isinstance(listed, list) else []

    def lc_install_local(self, path):
        """Install to LiveContainer, for an added IPA: BariStore hands the file
        to LiveContainer from its own address (a path made for this one file)
        and stays until it was all sent: the page's Picture in Picture keeps
        a-Shell running behind LiveContainer meanwhile."""
        from . import web
        self._received(path)
        info = bundle.peek(path)
        share = web.Share(path)
        try:
            self.step("正在打开 LiveContainer")
            self.open_livecontainer("livecontainer://install?url=" + install.percent_encode(share.url()))
            self.step("正在等 LiveContainer 来取 %s" % info.name)
            last_sent, last_at = 0, time.monotonic()
            while not share.done():
                time.sleep(0.5)
                if self.cancelled.is_set():
                    raise TaskError("已取消。")
                sent, size = share.sent(), share.size
                if sent != last_sent:
                    last_sent, last_at = sent, time.monotonic()
                    self.progress("LiveContainer 正在接收 %s：%d / %d MB" % (info.name, sent // 1000000,
                                                                                 size // 1000000),
                                  sent * 100 // max(size, 1))
                elif time.monotonic() - last_at > (120 if sent == 0 else 60):
                    raise TaskError("LiveContainer did not ask for the app. Open LiveContainer, then try again."
                                    if sent == 0 else "LiveContainer stopped receiving the app. Try again.")
        finally:
            share.close()
        log("livecontainer: %s sent (%d MB)" % (info.name, share.size // 1000000))
        return "LiveContainer 已收到 %s，正在安装。" % info.name

    def lc_certificate(self):
        """LiveContainer stores the certificate (JIT-less mode) from its
        livecontainer://certificate URL, the way SideStore hands it over."""
        cert = self.signing_cert()
        self.step("正在打开 LiveContainer")
        if not self.give_certificate(cert):
            raise TaskError("LiveContainer 没打开。它装了吗、信任了吗（设置 › 通用 › VPN与设备管理）？")
        return "Sent to LiveContainer: its Settings tab shows the certificate."

    # --- Apple ID: App IDs, certificates ---------------------------------------------------------

    def check_self_update(self):
        """Whether the branch BariStore updates from holds a newer build (My
        Apps › Updates shows BariStore then)."""
        from . import update
        newer = update.newer_available()
        with self.lock:
            self.i["self_update"] = newer

    def load_app_ids(self):
        """The team's App IDs for My Apps: each one's app, expiry, and how
        many a free team has left."""
        apple = self.apple()
        team = self.team_checked(apple)
        ids = portal_mod.Portal(apple[0], apple[1]).app_ids(team.id)
        # Which app holds each App ID: the apps on the device (any tool's),
        # else BariStore's own list when the device cannot be reached.
        apps = [(e.bundle_id, e.name) for e in install.installed()]
        try:
            on_device = device_list(services.installed_apps(self.device()))
            apps = [(d["bundle_id"], d["name"]) for d in on_device if d["name"]]
            self.device_apps_seen(on_device)
        except Exception as e:
            log("apps: the device's apps are unknown (%s)" % e)
        with self.lock:
            self.i["app_ids"] = {"list": label_app_ids(ids, apps, install.installed()),
                                 "left": max(portal_mod.FREE_APP_IDS - len(ids), 0), "max": portal_mod.FREE_APP_IDS,
                                 "free": team.free}

    def certificates(self):
        apple = self.apple()
        return [c.json() for c in portal_mod.Portal(apple[0], apple[1]).certificate_list(self.team().id)]

    def revoke_certificate(self, serial):
        apple = self.apple()
        self.step("正在吊销证书")
        portal_mod.Portal(apple[0], apple[1]).revoke(self.team().id, serial)
        log("certificates: revoked %s" % serial)
        return "Revoked. Apps signed with it stop opening until they are installed again."

    def signing_cert(self):
        """The certificate BariStore signs with (made when there is none)."""
        ent = enterprise.load()
        if ent is not None:
            return portal_mod.DevCert(ent.cert_der, ent.key, ent.serial, "")
        apple = self.apple()
        team = self.team()
        self.step("正在加载签名证书")
        return install.certificate(portal_mod.Portal(apple[0], apple[1]), team.id, self.asker())

    def export_certificate(self):
        """Options › Apple ID › Export certificate: a .p12 with a new password
        (for BariStore on another device, LiveContainer's own import, or any
        other tool), shared from the page."""
        cert = self.signing_cert()
        password = install.p12_password()
        data = p12.pkcs12(cert.der, cert.key, password, "BariStore")
        return {"name": "BariStore-Certificate.p12", "type": "application/x-pkcs12",
                "base64": base64.b64encode(data).decode(), "password": password}

    def import_certificate(self, p12_base64, password):
        """Options › Apple ID › Certificates › Import: a .p12 exported where
        BariStore signs with it (another device with this Apple ID). Both sign
        with the same certificate then, and neither revokes the other's."""
        try:
            data = base64.b64decode(p12_base64.strip(), validate=True)
        except ValueError:
            raise TaskError("这个文件不是 .p12。")
        cert, key = p12.open_p12(data, password)
        apple = self.apple()
        self.step("正在向 Apple 核对证书")
        serial = portal_mod.Portal(apple[0], apple[1]).adopt(self.team().id, cert, key)
        log("certificates: imported %s; BariStore signs with it now" % serial)
        return ("BariStore signs with this certificate now, as the device it came from does, so neither revokes the "
                "other's. Apps installed here with another certificate are signed again at their next refresh.")

    # --- JIT, delete, pairing file ------------------------------------------------------------------

    def enable_jit(self, bundle_id, script=None):
        """JIT for an app BariStore installed: the developer disk image (once),
        then the app started under the debugger. `script`: the user's choice
        (Options of the app, `baristore openjit`), else saved for the app,
        else as StikDebug would (jit.choose)."""
        e = installed_app(bundle_id)
        if e is None:
            raise TaskError("BariStore 没有装过 %s。" % bundle_id)
        bundle_id = e.bundle_id
        chosen = script or state.settings()["jit_scripts"].get(bundle_id)
        s = self.device()
        with self.lock:
            if self.i["setup"]["devmode"] is False:
                raise TaskError(DEVMODE_OFF)
        self.step("正在检查开发者磁盘镜像")
        if not jit.ddi_installed(s):
            size = jit.ddi_download_size(store.client())
            if size > 0:
                message = ("第一次用 JIT 需要 Apple 的开发者磁盘镜像：要下载一次，约 %d MB。"
                           % ((size + 999999) // 1000000))
                if self.ask("choice", "Developer disk image", message, ["下载", "取消"]) != "下载":
                    raise TaskError("已取消：什么都没下载。")
        if jit.ensure_ddi(s, store.client(), self.step):
            # The debugger service appears with the image: ask RSD again.
            self._drop_session()
            s = self.device()
        if not e.jit_read and not chosen and os.path.isfile(e.ipa_path):
            # Signed by 1.3.2 or older: its code is read once now.
            self.step("正在读取 %s" % e.name)
            try:
                found = sorted(bundle.jit_requests(e.ipa_path))
            except bundle.BundleError as err:
                log("jit: %s's code not read: %s" % (e.name, err))
            else:
                log("jit: %s asks for JIT as %s" % (e.name, " and ".join(found) or "no script"))
                saved = install.installed()
                for x in saved:
                    if x.bundle_id == bundle_id:
                        x.jit_requests, x.jit_read = found, True
                install.save_installed(saved)
                e.jit_requests = found
        script = jit.choose(e.name, bundle_id, e.jit_requests, self.facts, chosen)
        record = flow.load_record()
        return jit.enable(s, lambda: self._open_session(record), bundle_id, e.name, self.step, script)

    def delete_app(self, bundle_id):
        s = self.device()
        self.step("正在删除")
        services.uninstall(s, bundle_id)
        entries = install.installed()
        e = next((x for x in entries if x.bundle_id == bundle_id), None)
        if e and sum(1 for o in entries if o.ipa_path == e.ipa_path) == 1:
            try:
                os.remove(e.ipa_path)
            except OSError:
                pass
        install.save_installed([x for x in entries if x.bundle_id != bundle_id])
        try:
            self.load_device_apps()
        except Exception:
            pass
        with self.lock:
            self.i["app_ids"] = None
        return "Deleted. Its App IDs stay reserved until they expire and can be reused."

    def load_device_apps(self):
        self.device_apps_seen(device_list(services.installed_apps(self.device())))

    def device_apps_seen(self, listed):
        """The device's apps as the page gets them; BariStore's records of apps
        it no longer has are forgotten (not while a task runs: an app being
        installed is not there yet)."""
        if not self.busy():
            self.forget_missing([d["bundle_id"] for d in listed])
        with self.lock:
            self.i["device_apps"] = listed

    def place_pairing(self, bundle_id):
        kind = next((e.kind for e in install.installed() if e.bundle_id == bundle_id), "")
        if not install.reads_pairing_file(kind):
            raise TaskError("这个应用不读配对文件。")
        s = self.device()
        record = flow.load_record()
        if record is None:
            raise TaskError("这台设备还没配对。")
        if not install.place_pairing_file(s, bundle_id, kind, record):
            raise TaskError("这个应用不读配对文件。")
        return "The app has the pairing file now."

    def export_pairing(self):
        """Options › Pairing › Export: the page shares the file."""
        record = flow.load_record()
        if record is None:
            raise TaskError("这台设备还没配对。")
        return {"name": "BariStore-Pairing.plist", "type": "application/x-plist",
                "base64": base64.b64encode(record.remote_only_xml()).decode()}

    def save_export(self, name, data_base64):
        """A file the page could not hand over (no share sheet in a-Shell's web
        view): saved where the Files app shows it."""
        name = os.path.basename(name)
        if name not in ("BariStore-Pairing.plist", "BariStore-Certificate.p12"):
            raise TaskError("这不是 BariStore 导出的文件。")
        try:
            data = base64.b64decode(data_base64, validate=True)
        except ValueError:
            raise TaskError("文件没收完整。")
        path = os.path.join(state.exports(), name)
        with open(path, "wb") as f:
            f.write(data)
        return "已存到「文件」app：%s › BariStore › %s。" % (ashell.app_name(), name)

    # --- Options ------------------------------------------------------------------------------------

    def use_enterprise(self, p12_base64, password, profile_base64):
        """Setup's "Use an enterprise certificate": a .p12 and its profile,
        checked and kept; installs sign with them from now on."""
        with self.lock:
            udid = self.i["setup"]["udid"]
        if not udid:
            raise TaskError("先给这台设备配对。")
        try:
            ent = enterprise.save(base64.b64decode(p12_base64, validate=True), password,
                                  base64.b64decode(profile_base64, validate=True), udid)
        except ValueError:
            raise TaskError("文件没收完整。")
        except enterprise.EnterpriseError as e:
            raise TaskError(str(e))
        with self.lock:
            self.i["setup"]["enterprise"] = ent.json()
        until = time.strftime("%Y年%m月%d日", time.localtime(ent.json()["expires"] or time.time()))
        return "%s 给你的应用签名，有效期到 %s。" % (ent.team_name, until)

    def stop_enterprise(self):
        enterprise.forget()
        with self.lock:
            self.i["setup"]["enterprise"] = None

    def sign_out(self):
        try:
            os.remove(state.path("account.plist"))
        except OSError:
            pass
        with self.apple_lock:
            self.apple_pair = None
        with self.lock:
            self.i["setup"].update(signed_in=False, email="")

    def reset(self):
        """Forgets everything except installed apps on the device itself."""
        from . import icons
        with self.apple_lock:
            self.apple_pair = None
        self._drop_session()
        for name in ("account.plist", "team", "pairing.plist", "installed.json", "catalog.json", "sources.json",
                     "settings.json", "signing-key.der", "anisette-server", "host-uuid", "device-port",
                     "defaults-seen", "live.json"):
            try:
                os.remove(state.path(name))
            except OSError:
                pass
        for d in (state.path("ipas"), state.path("icons"), icons.custom_dir()):
            state.remove_tree(d)
        enterprise.forget()
        try:
            for name in os.listdir(state.home()):
                if name.startswith("anisette-"):
                    os.remove(state.path(name))
        except OSError:
            pass
        with self.lock:
            self.i = self._fresh_inner()

    def switch_in(self, text, password, path=""):
        """Setup's "Switching from another version?": the file BariStore on
        Open Minis or rootshell made (switch.py) opened with its password and
        put in place of what this store keeps; setup is then done. A file
        taken from a-Shell's folder is deleted once it worked."""
        try:
            if path:
                text = switch.read_found(path)
            payload = switch.open_file(text, password)
            files = switch.checked(payload)
        except switch.SwitchError as e:
            raise TaskError(str(e))
        if not self.busy_lock.acquire(blocking=False):
            raise TaskError("BariStore 正在忙别的任务：等它结束再试。")
        try:
            with self.apple_lock:
                self.apple_pair = None
            self._drop_session()
            enterprise.forget()
            switch.forget_current()
            switch.put_in_place(files)
            with self.lock:
                self.i = self._fresh_inner()
                setup = dict(self.i["setup"])
        finally:
            self.busy_lock.release()
        origin, what, when = switch.summary(payload, files)
        log("switch: took over %d files from %s %s%s: %s" % (len(files), origin, payload.get("version") or "",
                                                              when, what))
        deleted = False
        if path:
            try:
                os.remove(path)
                deleted = True
            except OSError:
                pass
        return {"origin": origin, "what": what, "deleted": deleted,
                "done": bool(setup["paired"] and setup["signed_in"])}

    def clear_cache(self):
        """Options › Clear cache: pictures, the catalog copy and the IPAs no
        installed app is signed from. The stored IPAs stay: they have a
        button of their own (owner, 1.1.1)."""
        freed = dir_size(state.path("icons"))
        state.remove_tree(state.path("icons"))
        try:
            freed += os.path.getsize(state.path("catalog.json"))
            os.remove(state.path("catalog.json"))
        except OSError:
            pass
        stored = stored_ipas()
        freed += remove_ipas(lambda p: p not in stored, self.busy())
        log("cache: cleared %d MB" % (freed // 1000000))
        return "已释放 %d MB。" % ((freed + 500000) // 1000000)

    def clear_ipas(self):
        """Options › Clear stored IPAs: the IPA each installed app was signed
        from, added ones too. The apps stay; Increased Memory Limit or a new
        icon then waits for their next update, a new certificate downloads a
        store app again, and an added one must be added again."""
        stored = stored_ipas()
        freed = remove_ipas(lambda p: p in stored, self.busy())
        log("cache: stored IPAs cleared, %d MB" % (freed // 1000000))
        return "已释放 %d MB。" % ((freed + 500000) // 1000000)

    def cache_sizes(self):
        stored = stored_ipas()
        cache, ipas = dir_size(state.path("icons")), 0
        try:
            cache += os.path.getsize(state.path("catalog.json"))
        except OSError:
            pass
        d = state.path("ipas")
        for name in os.listdir(d) if os.path.isdir(d) else []:
            p = os.path.join(d, name)
            try:
                size = os.path.getsize(p)
            except OSError:
                continue
            if p in stored:
                ipas += size
            else:
                cache += size
        return cache, ipas

    def update(self):
        """Options › Update BariStore: the newest build from the branch, then
        the store starts again into it at the same address (the page reloads
        by itself)."""
        from . import update
        version = update.download_and_replace(self.step)
        if version is None:
            return "BariStore %s 已是最新版。" % VERSION
        with self.lock:
            self.i["updated"] = version

        def restart():
            time.sleep(1.5)     # time for the page to see the task's end
            log("update: %s is installed; starting it" % version)
            if self.on_updated:
                self.on_updated()

        threading.Thread(target=restart, daemon=True).start()
        return "已更新到 %s。BariStore 会重新启动，本页会自动刷新。" % version


def device_list(apps):
    """The device's apps as the page gets them (whoever installed them: the
    page finds LiveContainer among them)."""
    out = []
    for d in apps:
        t = lambda k: d.get(k) if isinstance(d.get(k), str) else ""
        out.append({"bundle_id": t("CFBundleIdentifier"), "name": t("CFBundleDisplayName") or t("CFBundleName"),
                    "version": t("CFBundleShortVersionString"), "signer": t("SignerIdentity")})
    return out


def replacing(entry, reuse):
    """An install whose App ID choice is a copy of the same app BariStore
    installed: the new build goes over it as an update does, under its App
    IDs (extensions' too), keeping its data, and in its place in My Apps."""
    copy = next((i for i in install.installed() if reuse.pick and i.bundle_id == reuse.pick
                 and i.original_id == entry.original_id), None)
    if copy is None:
        return reuse
    log("install: %s goes over %s (%s)" % (entry.name, copy.name, copy.bundle_id))
    entry.bundle_id, entry.ids = copy.bundle_id, dict(copy.ids)
    return install.Reuse()


def label_app_ids(ids, apps, entries):
    """What My Apps says about each App ID. An app installed under the App ID
    of another (a reused one) is named as the App ID, "used by" the app; its
    extensions' App IDs, made under that App ID, are named as the app,
    "created under" the App ID. A free App ID under another says which."""
    def holder(i):
        matches = [(b, n) for b, n in apps if i == b or i.startswith(b + ".")]
        return max(matches, key=lambda m: len(m[0])) if matches else None

    def app_id_name(i):
        return next((a.name for a in ids if a.identifier == i), None)

    def reused(b, app_name):
        e = next((x for x in entries if x.bundle_id == b), None)
        if e is not None:
            return bool(e.original_id) and not b.startswith(e.original_id)
        n = app_id_name(b)
        return n is not None and n.lower() != portal_mod.clean_name(app_name).lower()

    out = []
    for a in ids:
        h = holder(a.identifier)
        if h and h[0] == a.identifier:
            title, note, app = (a.name, "被 %s 占用" % h[1], h[1]) if reused(*h) else (h[1], "", h[1])
        elif h:
            parent = app_id_name(h[0]) if reused(*h) else None
            title, note, app = h[1], "在 %s 的 App ID 下创建" % parent if parent else "扩展", h[1]
        else:
            parents = [p for p in ids if a.identifier.startswith(p.identifier + ".")]
            parent = max(parents, key=lambda p: len(p.identifier)) if parents else None
            title, note, app = a.name, "在 %s 名下" % parent.name if parent else "", ""
        out.append({"identifier": a.identifier, "name": a.name, "expires": a.expires, "app": app, "title": title,
                    "note": note})
    return out


def save_team(team):
    """The team file: id, name, and whether it is free ("free"/"paid")."""
    try:
        state.write_private(state.path("team"), "%s\n%s\n%s" % (team.id, team.name, "free" if team.free else "paid"))
    except OSError:
        pass


def installed_app(bundle_id):
    """The installed app named by its identifier as installed (with the team)
    or as published, in any case."""
    entries = install.installed()
    want = bundle_id.strip().lower()
    return next((e for e in entries if e.bundle_id.lower() == want), None) or next(
        (e for e in entries if e.original_id.lower() == want), None)


def mark_task(title, retry):
    """The running task, kept in a file while it runs: a store that stops
    during it (iOS ended a-Shell, its window was closed, Ctrl-C) leaves the
    file, and the next start says so."""
    path = state.path("task-running")
    try:
        if title is None:
            os.remove(path)
        else:
            state.write_private(path, json.dumps({"title": title, "retry": retry}))
    except OSError:
        pass


def stopped_task():
    """The task the last run stopped during, as a failed one (its sheet shows
    why, with Try again), instead of a page that reconnects to a store that
    knows of no task."""
    path = state.path("task-running")
    try:
        with open(path, "rb") as f:
            saved = json.load(f)
        os.remove(path)
    except (OSError, ValueError):
        return None
    title = saved.get("title") if isinstance(saved, dict) else None
    if not isinstance(title, str):
        return None
    log("task: %s did not finish: BariStore stopped during it" % title)
    return {"title": title, "step": "", "progress": None, "done": True, "next": None,
            "error": "这件事没做完 BariStore 就停了。%s" % held.WHY,
            "retry": saved.get("retry")}


def prune_files():
    """Drops the IPAs no installed app needs and broken downloads, and the
    icons chosen for no installed app. Files from the last hour stay: an
    install sheet may be open for one, or a failed install be tried again. A
    signed IPA left by a task that stopped goes too. Run while no task is."""
    from . import icons
    try:
        os.remove(install.signed_path())
    except OSError:
        pass
    entries = install.installed()
    keep = {e.ipa_path for e in entries}
    keep |= {os.path.join(icons.custom_dir(), n) for e in entries for n in (e.options.icon, e.custom_icon) if n}
    hour_ago = time.time() - 3600
    freed = 0
    for d in (state.path("ipas"), icons.custom_dir()):
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            p = os.path.join(d, name)
            try:
                st = os.stat(p)
                if st.st_mtime > hour_ago or p in keep:
                    continue
                os.remove(p)
                freed += st.st_size
            except OSError:
                pass
    if freed:
        log("cache: %d MB of IPAs no app needs removed" % (freed // 1000000))


def stored_ipas():
    """The IPAs installed apps are signed from."""
    return {e.ipa_path for e in install.installed()}


def remove_ipas(which, busy):
    """Deletes the files in ipas/ that `which` picks; while a task runs, those
    of the last hour stay (it may be using one). The bytes freed."""
    hour_ago = time.time() - 3600
    freed = 0
    d = state.path("ipas")
    for name in os.listdir(d) if os.path.isdir(d) else []:
        p = os.path.join(d, name)
        try:
            st = os.stat(p)
            if not which(p) or (busy and st.st_mtime > hour_ago):
                continue
            os.remove(p)
            freed += st.st_size
        except OSError:
            pass
    return freed


def dir_size(d):
    try:
        return sum(os.path.getsize(os.path.join(d, n)) for n in os.listdir(d))
    except OSError:
        return 0
