"""Apple sign-in on Linux, against a scripted GrandSlam: the SRP exchange
(s2k and s2k_fo, session data keyed on S or H(S)), what Apple's Status asks
for next (a code from the devices or by phone, hsc 409, `au=repair` for an
Apple ID without a second factor), the second factor's ways (texts and calls
per trusted number, the devices, again; nowhere to send one), the same
through BariStore's own HTTP client and GrandSlam's headers against a local
server playing Apple's endpoints (1.3.0's text-message codes failed there:
"'Headers' object is not iterable"), and the GrandSlam client against the
Rust build's code (ORACLE, as in test_pairing.py).

    python3 -I tests/test_apple.py"""

import base64
import hashlib
import hmac
import http.server
import json
import os
import plistlib
import subprocess
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401  (a scratch BARISTORE_HOME)
from baristore import crypto, http as bhttp, srp  # noqa: E402
from baristore.apple import gsa  # noqa: E402

ORACLE = os.environ.get("ORACLE")


class Headers:
    routing_info = "17106176"

    def cpd(self):
        return {"bootstrap": True}

    def pairs(self):
        return [("X-Apple-I-MD", "x")]


class Response:
    def __init__(self, status, body=b""):
        self.status, self.body = status, body
        self.ok = 200 <= status < 300

    def read(self):
        return self.body


class Apple:
    """GrandSlam's two SRP requests, and the second factor's endpoints."""

    def __init__(self, password, status=None, protocol="s2k", key_on_hash=False, numbers=(), no_devices=False):
        self.password, self.status, self.protocol, self.key_on_hash = password, status or {}, protocol, key_on_hash
        self.numbers, self.no_devices = list(numbers), no_devices
        self.calls, self.code, self.refuse_send = [], "123456", None
        self.http = self

    # GrandSlam (gsa.GrandSlam's interface)
    def url(self, key):
        return "https://gsa.example/" + key

    def headers(self):
        return Headers()

    def base_headers(self, as_json):
        return {}

    def plist_post(self, url, body):
        r = body["Request"]
        if r["o"] == "init":
            self.email = r["u"]
            self.salt, iterations = os.urandom(16), 1000
            digest = hashlib.sha256(self.password.encode()).digest()
            pin = digest.hex().encode() if self.protocol == "s2k_fo" else digest
            x = srp.x_without_user(srp.GRANDSLAM, self.salt, hashlib.pbkdf2_hmac("sha256", pin, self.salt,
                                                                                  iterations, 32))
            self.server = srp.Server(srp.GRANDSLAM, self.email.encode(), self.salt, x)
            self.a = r["A2k"]
            return {"s": self.salt, "B": self.server.public(), "i": iterations, "c": "c-value", "sp": self.protocol,
                    "Status": {"ec": 0}}
        session = self.server.process(self.a)
        if r["M1"] != session.client_proof:
            return {"Status": {"ec": -20101, "em": "Your Apple ID or password was entered incorrectly."}}
        base = hashlib.sha256(session.premaster).digest() if self.key_on_hash else session.premaster
        key = hmac.new(base, b"extra data key:", hashlib.sha256).digest()
        iv = hmac.new(base, b"extra data iv:", hashlib.sha256).digest()[:16]
        spd = plistlib.dumps({"adsid": "000123", "GsIdmsToken": "token", "fn": "Test"})
        return {"M2": session.server_proof, "spd": crypto.aes_cbc(key, iv, crypto.pkcs7_pad(spd), True),
                "Status": dict({"ec": 0}, **self.status)}

    # The second factor's endpoints (gs.http)
    def get(self, url, headers=None):
        self.calls.append(("GET", url, None))
        if url == "https://gsa.apple.com/auth":
            return Response(200, json.dumps({"trustedPhoneNumbers": [
                {"id": i, "numberWithDialCode": shown, "pushMode": "voice" if calls else "sms"}
                for i, shown, calls in self.numbers], "noTrustedDevices": self.no_devices}).encode())
        if url.endswith("trustedDeviceSecondaryAuth"):
            return Response(200)
        if url.endswith("validateCode"):
            ok = headers["security-code"] == self.code
            return Response(200, plistlib.dumps({"Status": {"ec": 0 if ok else -21669}}))
        raise AssertionError(url)

    def put(self, url, headers=None, json=None):
        self.calls.append(("PUT", url, json))
        number = json["phoneNumber"]["id"]
        if self.refuse_send:
            return Response(self.refuse_send, b"")
        if number not in [n[0] for n in self.numbers]:
            return Response(412, _json({"trustedPhoneNumbers": [{"id": self.numbers[0][0]}]}))
        return Response(200, b"{}")

    def post(self, url, headers=None, json=None):
        self.calls.append(("POST", url, json))
        if json["securityCode"]["code"] == self.code:
            return Response(200, b"{}")
        return Response(400, _json({"serviceErrors": [{"code": "-21669", "message": "Incorrect code"}]}))


def _json(v):
    return json.dumps(v).encode()


class SignIn(unittest.TestCase):
    def login(self, apple, password="right"):
        return gsa.srp_login(apple, "a@example.com", password)

    def test_logged_in_and_the_session_data(self):
        for protocol in ("s2k", "s2k_fo"):
            for key_on_hash in (False, True):
                stage = self.login(Apple("right", protocol=protocol, key_on_hash=key_on_hash))
                self.assertEqual(stage[0], "logged_in")
                self.assertEqual(stage[1]["adsid"], "000123")

    def test_wrong_password(self):
        with self.assertRaises(gsa.WrongPassword):
            self.login(Apple("right"), "wrong")

    def test_what_comes_next(self):
        self.assertEqual(self.login(Apple("right", {"au": "trustedDeviceSecondaryAuth"}))[::2],
                         ("devices", False))
        self.assertEqual(self.login(Apple("right", {"au": "secondaryAuth"}))[0], "phone")
        self.assertEqual(self.login(Apple("right", {"hsc": 409}))[::2], ("devices", True))
        # An Apple ID with no second factor: au=repair is signed in, even with hsc 409 (main 1.2.x's fix).
        self.assertEqual(self.login(Apple("right", {"au": "repair", "hsc": 409}))[0], "logged_in")

    @unittest.skipUnless(ORACLE, "no oracle")
    def test_grandslam_client_against_the_rust_code(self):
        salt, password = os.urandom(16), hashlib.sha256(b"pw").digest()
        x = srp.x_without_user(srp.GRANDSLAM, salt, password)
        server = srp.Server(srp.GRANDSLAM, b"a@example.com", salt, x)
        a_hex, m1_hex = subprocess.check_output(
            [ORACLE, "gsclient", salt.hex(), server.public().hex(), "a@example.com", password.hex()],
            text=True).split()
        self.assertEqual(server.process(bytes.fromhex(a_hex)).client_proof.hex(), m1_hex)


class SecondFactor(unittest.TestCase):
    NUMBERS = [(1, "+90 ••• •• 12", False), (3, "+1 ••• 77", True)]

    def run_with(self, apple, answers, by_phone=False, sent=False):
        asked = []

        def ask(prompt):
            asked.append(prompt)
            return answers.pop(0) if answers else None

        gsa.second_factor(apple, {"adsid": "1", "GsIdmsToken": "t"}, by_phone, sent, ask)
        return asked

    def test_ways_offered(self):
        apple = Apple("x", numbers=self.NUMBERS)
        asked = self.run_with(apple, ["123456"])
        labels = [label for _, label in asked[0].options]
        self.assertEqual(labels, ["Text +90 ••• •• 12", "Call +90 ••• •• 12", "Call +1 ••• 77",
                                  "发到我的 Apple 设备", "再发一次验证码"])
        self.assertIn("Apple 设备", asked[0].message)
        self.assertEqual(apple.calls[-1][0], "GET")       # validated with the devices

    def test_another_way_then_the_code(self):
        apple = Apple("x", numbers=self.NUMBERS)
        asked = self.run_with(apple, ["call:3", "123456"])
        self.assertIn("Apple 正在打给 +1 ••• 77", asked[1].message)
        self.assertEqual(apple.calls[-2][2], {"phoneNumber": {"id": 3}, "mode": "voice"})
        self.assertEqual(apple.calls[-1][2]["mode"], "voice")

    def test_wrong_code_then_right(self):
        apple = Apple("x", numbers=self.NUMBERS)
        asked = self.run_with(apple, ["text:1", "654321", "123456"], by_phone=False)
        self.assertTrue(asked[2].message.startswith("验证码不对。"))

    def test_by_phone_texts_the_first_number_that_takes_texts(self):
        apple = Apple("x", numbers=[(3, "+1 ••• 77", True), (5, "+44 ••• 01", False)])
        asked = self.run_with(apple, ["123456"], by_phone=True)
        self.assertEqual(apple.calls[1][2], {"phoneNumber": {"id": 5}, "mode": "sms"})
        self.assertIn("短信发到 +44 ••• 01", asked[0].message)

    def test_412_names_the_number_apple_has(self):
        apple = Apple("x", numbers=[(4, "+90 ••• 44", False)])
        self.run_with(apple, ["text:9", "123456"])
        puts = [c[2]["phoneNumber"]["id"] for c in apple.calls if c[0] == "PUT"]
        self.assertEqual(puts, [9, 4])

    def test_nowhere_to_send_a_code(self):
        with self.assertRaises(gsa.NoCode):
            self.run_with(Apple("x", no_devices=True), [])

    def test_refused_before_a_choice_is_nocode_after_one_a_hint(self):
        apple = Apple("x", numbers=self.NUMBERS)
        apple.refuse_send = 403
        with self.assertRaises(gsa.NoCode):
            self.run_with(apple, [], by_phone=True)
        apple = Apple("x", numbers=self.NUMBERS)
        apple.refuse_send = 403
        asked = self.run_with(apple, ["text:1", "123456"])
        self.assertTrue(asked[1].message.startswith("Apple 没用那种方式发（HTTP 403）"))

    def test_cancel(self):
        with self.assertRaises(gsa.Cancelled):
            self.run_with(Apple("x", numbers=self.NUMBERS), [])


class AppleOverHttp(http.server.BaseHTTPRequestHandler):
    """Apple's second-factor endpoints on a local port, as they answer
    (xtool #424, iloader #814): what each request carried is recorded."""
    seen = []
    numbers = [{"id": 2, "numberWithDialCode": "+90 ••• •• 12", "pushMode": "sms"},
               {"id": 3, "numberWithDialCode": "+1 ••• 77", "pushMode": "voice"}]

    def log_message(self, *a):
        pass

    def answer(self, status, body=b"", kind="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def record(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n)) if n else None
        self.seen.append((self.command, self.path, dict(self.headers), body))
        return body

    def do_GET(self):
        self.record()
        if self.path == "/auth":
            return self.answer(200, _json({"trustedPhoneNumbers": self.numbers, "noTrustedDevices": False}))
        if self.path == "/trustedDeviceSecondaryAuth":
            return self.answer(200, b"", "text/plain")
        if self.path == "/validateCode":
            ok = self.headers.get("security-code") == "123456"
            return self.answer(200, plistlib.dumps({"Status": {"ec": 0 if ok else -21669}}), "text/x-xml-plist")
        self.answer(404)

    def do_PUT(self):
        body = self.record()
        if self.path == "/auth/verify/phone":
            if body["phoneNumber"]["id"] not in [n["id"] for n in self.numbers]:
                return self.answer(412, _json({"trustedPhoneNumbers": [self.numbers[0]]}))
            return self.answer(200, _json({"trustedPhoneNumber": self.numbers[0]}))
        self.answer(404)

    def do_POST(self):
        body = self.record()
        if self.path == "/auth/verify/phone/securitycode":
            if body["securityCode"]["code"] == "123456":
                return self.answer(200, b"{}")
            return self.answer(400, _json({"serviceErrors": [{"code": "-21669", "message": "Incorrect code"}]}))
        self.answer(404)


class LocalApple(bhttp.Client):
    """BariStore's HTTP client, its requests for gsa.apple.com sent to the local server."""

    def __init__(self, base):
        super().__init__(timeout=10, fresh=True)
        self.base = base

    def request(self, method, url, **kw):
        return super().request(method, url.replace("https://gsa.apple.com", self.base), **kw)


class GrandSlamOverHttp:
    """gsa.GrandSlam as sign-in uses it, without the URL bag and the anisette
    server: its own headers and HTTP client."""
    base_headers = gsa.GrandSlam.base_headers

    def __init__(self, base):
        self.http = LocalApple(base)
        self.info = {"client_info": "<MacBookPro18,3> <Mac OS X;26.6;25F84>", "user_agent": "akd/1.0"}

    def headers(self):
        from baristore.apple import anisette
        return anisette.Headers("machine", "otp", "17106176", "device-id")

    def url(self, key):
        return "https://gsa.apple.com/" + key


class SecondFactorOverHttp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), AppleOverHttp)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.gs = GrandSlamOverHttp("http://127.0.0.1:%d" % cls.server.server_address[1])

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        AppleOverHttp.seen = []

    def run_with(self, answers, by_phone):
        asked = []

        def ask(prompt):
            asked.append(prompt)
            return answers.pop(0) if answers else None

        gsa.second_factor(self.gs, {"adsid": "000123", "GsIdmsToken": "token"}, by_phone, False, ask)
        return asked

    def test_a_text_message_code(self):
        # Apple asks for a text (secondaryAuth): a wrong code, then the right one.
        asked = self.run_with(["654321", "123456"], by_phone=True)
        self.assertIn("短信发到 +90 ••• •• 12", asked[0].message)
        self.assertTrue(asked[1].message.startswith("验证码不对。"))
        calls = [(m, p, b) for m, p, _, b in AppleOverHttp.seen]
        self.assertEqual(calls, [
            ("GET", "/auth", None),
            ("PUT", "/auth/verify/phone", {"phoneNumber": {"id": 2}, "mode": "sms"}),
            ("POST", "/auth/verify/phone/securitycode",
             {"securityCode": {"code": "654321"}, "phoneNumber": {"id": 2}, "mode": "sms"}),
            ("POST", "/auth/verify/phone/securitycode",
             {"securityCode": {"code": "123456"}, "phoneNumber": {"id": 2}, "mode": "sms"})])
        for method, _, headers, _ in AppleOverHttp.seen:
            self.assertEqual(headers["Content-Type"], "application/json")
            self.assertEqual(headers["Accept"], "application/json")
            self.assertEqual(headers["X-Apple-Identity-Token"], base64.b64encode(b"000123:token").decode())
            self.assertEqual((headers["X-Apple-I-MD"], headers["X-Apple-I-MD-M"]), ("otp", "machine"))
            self.assertEqual(headers["X-Apple-I-MD-RINFO"], "17106176")
            self.assertEqual(headers["X-Mme-Client-Info"], self.gs.info["client_info"])

    def test_a_call_another_number_and_the_devices(self):
        # The devices first; then a call to the second number; a number Apple
        # does not have (412) becomes the one it names; then the devices again.
        asked = self.run_with(["call:3", "text:9", "devices", "123456"], by_phone=False)
        self.assertIn("Apple 正在打给 +1 ••• 77", asked[1].message)
        sent = [(p, b) for m, p, _, b in AppleOverHttp.seen if m in ("PUT", "GET") and p != "/auth"]
        self.assertEqual(sent, [
            ("/trustedDeviceSecondaryAuth", None),
            ("/auth/verify/phone", {"phoneNumber": {"id": 3}, "mode": "voice"}),
            ("/auth/verify/phone", {"phoneNumber": {"id": 9}, "mode": "sms"}),
            ("/auth/verify/phone", {"phoneNumber": {"id": 2}, "mode": "sms"}),
            ("/trustedDeviceSecondaryAuth", None),
            ("/validateCode", None)])
        self.assertEqual(AppleOverHttp.seen[-1][2]["security-code"], "123456")
        self.assertEqual(AppleOverHttp.seen[-1][2]["Content-Type"], "text/x-xml-plist")

    def test_json_requests_take_any_headers(self):
        # Headers, a dict, pairs or none, never changed by the request.
        h = bhttp.Headers([("X-One", "1")])
        for headers in (h, {"X-One": "1"}, [("X-One", "1")], None):
            r = self.gs.http.put("https://gsa.apple.com/auth/verify/phone", headers=headers,
                                 json={"phoneNumber": {"id": 2}, "mode": "sms"})
            r.read()
            self.assertEqual(r.status, 200)
            self.assertEqual(AppleOverHttp.seen[-1][2]["Content-Type"], "application/json")
        self.assertEqual(h.pairs, [("X-One", "1")])
        self.assertEqual(bhttp.Headers(h).pairs, h.pairs)


if __name__ == "__main__":
    unittest.main()
