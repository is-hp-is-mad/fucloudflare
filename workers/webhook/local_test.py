#!/usr/bin/env python3
"""End-to-end check of the webhook Worker on a real fucf, all on 127.0.0.1.

    python3 workers/webhook/local_test.py target/release/fucf

Starts fucf with a temp data dir and a stand-in mail relay, makes the zone
example.test with a DKIM key, uploads worker.js with a D1 database, a
send_email binding and a route, and puts a stand-in OpenID Connect provider
behind fucf Access with an application for /admin. Then it tries the
management page without and with a sign-in, makes a key there, and calls
/send: what arrives at the relay is the mail a recipient would get.

Needs the Python package `cryptography` (the stand-in provider signs ID
tokens) and `openssl` (the zone's DKIM key).
"""
import base64, hashlib, http.client, json, os, re, shutil, socket, socketserver, subprocess, sys, tempfile, threading, time, urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

BIN = sys.argv[1] if len(sys.argv) > 1 else "target/release/fucf"
HERE = os.path.dirname(os.path.abspath(__file__))
API, HTTP, DNS, MOCK, RELAY = 28797, 28090, 25363, 28998, 28026
TOKEN = "local-test"
HOST = "hook.example.test"
ISSUER = f"http://127.0.0.1:{MOCK}"
failures = 0


def check(ok, what):
    global failures
    print(("  ok   " if ok else "  FAIL ") + what, flush=True)
    if not ok:
        failures += 1


def api(method, path, body=None, raw=None):
    c = http.client.HTTPConnection("127.0.0.1", API, timeout=30)
    data = raw if raw is not None else (json.dumps(body) if body is not None else None)
    c.request(method, "/client/v4" + path, body=data, headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    r = c.getresponse()
    return r.status, json.loads(r.read() or b"{}")


class Browser:
    """A visitor with a cookie jar, talking to the edge with a Host header."""

    def __init__(self):
        self.cookies = {}

    def go(self, path, method="GET", body=None, headers=None, host=HOST):
        h = {"Host": host}
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if body is not None and not isinstance(body, (bytes, str)):
            h["Content-Type"] = "application/json"
            body = json.dumps(body)
        h.update(headers or {})
        c = http.client.HTTPConnection("127.0.0.1", HTTP, timeout=60)
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        for k, v in r.getheaders():
            if k.lower() == "set-cookie":
                name, _, rest = v.partition("=")
                if "Max-Age=0" in v:
                    self.cookies.pop(name, None)
                else:
                    self.cookies[name] = rest.split(";")[0]
        return r.status, {k.lower(): v for k, v in r.getheaders()}, data

    def page(self, path):
        return self.go(path, headers={"Accept": "text/html"})

    def json(self, path, body=None, headers=None):
        st, h, data = self.go(path, "GET" if body is None else "POST", body, headers)
        try:
            return st, json.loads(data)
        except ValueError:
            return st, {"raw": data[:300].decode(errors="replace")}

    def sign_in(self, email):
        """Through Access as `email`: the edge's redirects, with the stand-in provider in the middle."""
        Provider.email = email
        st, h, _ = self.page("/admin")
        if st != 302:
            return st
        u = urllib.parse.urlparse(h["location"])
        st, h, _ = self.go(u.path + "?" + u.query, host=u.netloc)
        if st != 302 or not h["location"].startswith(ISSUER + "/authorize?"):
            return f"login answered {st} {h.get('location')}"
        c = http.client.HTTPConnection("127.0.0.1", MOCK, timeout=10)
        c.request("GET", h["location"][len(ISSUER):])
        back = urllib.parse.urlparse(c.getresponse().getheader("Location"))
        st, h, body = self.go(back.path + "?" + back.query, host=back.netloc)
        if st != 302:
            return f"callback answered {st} {body[:200]!r}"
        u = urllib.parse.urlparse(h["location"])
        st, h, body = self.go(u.path + "?" + u.query, host=u.netloc)
        return st if st != 302 else "in"


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Provider(BaseHTTPRequestHandler):
    """The OpenID Connect provider's stand-in: whoever signs in is `email`."""

    key = ec.generate_private_key(ec.SECP256R1())
    email = "me@example.test"
    codes = {}

    def log_message(self, *a):
        pass

    def send(self, code, body, extra=None):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path == "/.well-known/openid-configuration":
            return self.send(200, {"issuer": ISSUER, "authorization_endpoint": ISSUER + "/authorize", "token_endpoint": ISSUER + "/token", "jwks_uri": ISSUER + "/jwks"})
        if u.path == "/jwks":
            n = Provider.key.public_key().public_numbers()
            return self.send(200, {"keys": [{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "p1", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}]})
        if u.path == "/authorize":
            code = b64u(os.urandom(12))
            Provider.codes[code] = {"nonce": q["nonce"][0], "challenge": q["code_challenge"][0], "client": q["client_id"][0], "email": Provider.email}
            loc = q["redirect_uri"][0] + "?" + urllib.parse.urlencode({"code": code, "state": q["state"][0]})
            return self.send(302, {}, {"Location": loc})
        self.send(404, {"error": "not_found"})

    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        grant = Provider.codes.pop(form.get("code", [""])[0], None)
        verifier = form.get("code_verifier", [""])[0]
        if self.path != "/token" or not grant or b64u(hashlib.sha256(verifier.encode()).digest()) != grant["challenge"]:
            return self.send(400, {"error": "invalid_grant"})
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": grant["client"], "sub": "sub-" + grant["email"], "email": grant["email"], "email_verified": True, "name": "Me", "nonce": grant["nonce"], "iat": now, "exp": now + 300}
        head = b64u(json.dumps({"alg": "ES256", "kid": "p1", "typ": "JWT"}).encode()) + "." + b64u(json.dumps(claims).encode())
        r, s = decode_dss_signature(Provider.key.sign(head.encode(), ec.ECDSA(hashes.SHA256())))
        self.send(200, {"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": head + "." + b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))})


class Relay(socketserver.StreamRequestHandler):
    """The mail relay's stand-in: takes every message and keeps it."""

    got = []

    def handle(self):
        say = lambda line: self.wfile.write(line.encode() + b"\r\n")
        say("220 relay.test ESMTP")
        sender, rcpts = "", []
        while True:
            line = self.rfile.readline()
            if not line:
                return
            cmd = line.decode(errors="replace").strip()
            up = cmd.upper()
            if up.startswith(("EHLO", "HELO")):
                self.wfile.write(b"250-relay.test\r\n250 8BITMIME\r\n")
            elif up.startswith("MAIL FROM:"):
                sender, rcpts = cmd[10:].split()[0].strip("<>"), []
                say("250 ok")
            elif up.startswith("RCPT TO:"):
                rcpts.append(cmd[8:].split()[0].strip("<>"))
                say("250 ok")
            elif up == "DATA":
                say("354 go on")
                data = b""
                while not data.endswith(b"\r\n.\r\n"):
                    chunk = self.rfile.readline()
                    if not chunk:
                        return
                    data += chunk
                Relay.got.append({"from": sender, "to": rcpts, "raw": data[:-5].decode(errors="replace")})
                say("250 queued")
            elif up == "QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")


def message(m):
    head, _, body = m["raw"].partition("\r\n\r\n")
    return head, base64.b64decode(body.replace("\r\n", "")).decode()


def call(key, body, headers=None):
    h = {"Host": HOST}
    if key:
        h["Authorization"] = "Bearer " + key
    if not isinstance(body, (bytes, str)):
        body = json.dumps(body)
        h["Content-Type"] = "application/json"
    h.update(headers or {})
    if isinstance(body, str):
        body = body.encode()
    c = http.client.HTTPConnection("127.0.0.1", HTTP, timeout=60)
    c.request("POST", "/send", body=body, headers=h)
    r = c.getresponse()
    data = r.read()
    try:
        return r.status, json.loads(data)
    except ValueError:
        return r.status, {"raw": data[:300].decode(errors="replace")}


def main():
    data = tempfile.mkdtemp(prefix="fucf-webhook-")
    log = open(os.path.join(data, "log"), "wb")
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    relay = socketserver.ThreadingTCPServer(("127.0.0.1", RELAY), Relay)
    threading.Thread(target=relay.serve_forever, daemon=True).start()
    provider = ThreadingHTTPServer(("127.0.0.1", MOCK), Provider)
    threading.Thread(target=provider.serve_forever, daemon=True).start()
    p = subprocess.Popen(
        [BIN, "--dns-listen", f"127.0.0.1:{DNS}", "--api-listen", f"127.0.0.1:{API}", "--http-listen", f"127.0.0.1:{HTTP}",
         "--https-listen", "127.0.0.1:28453", "--data-dir", data, "--api-token", TOKEN, "--mail-relay", f"smtp://127.0.0.1:{RELAY}",
         "--edge-ip", "203.0.113.10", "--acme-directory", "http://127.0.0.1:9/directory"],
        stdout=log, stderr=log)
    try:
        for _ in range(300):
            try:
                socket.create_connection(("127.0.0.1", API), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        print("setup")
        st, z = api("POST", "/zones", {"name": "example.test"})
        zid = z["result"]["id"]
        st, _ = api("POST", f"/zones/{zid}/dns_records", {"type": "AAAA", "name": "hook", "content": "100::", "proxied": True, "ttl": 1})
        check(st == 200, "proxied record for hook.example.test")
        pem = subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], capture_output=True, check=True).stdout.decode()
        st, r = api("PATCH", f"/zones/{zid}/email", {"dkim_selector": "fucf", "dkim_private_key": pem})
        check(st == 200, f"the zone's DKIM key {r.get('errors') or ''}")
        script = open(os.path.join(HERE, "worker.js"), "rb").read()
        st, r = api("PUT", "/workers/scripts/webhook", raw=script)
        check(st == 200, f"worker.js uploaded ({len(script)} bytes) {r.get('errors') or ''}")
        st, db = api("POST", "/d1/database", {"name": "webhook"})
        check(st == 200, "D1 database")
        dbid = db["result"].get("uuid") or db["result"]["id"]
        wvars = {"FROM": "alerts@example.test"}
        st, r = api("PATCH", "/workers/scripts/webhook/settings", {"vars": wvars, "d1_bindings": {"HOOK_DB": dbid}, "send_email_bindings": {"SEND_EMAIL": {}}})
        check(st == 200, f"bindings and vars {r.get('errors') or ''}")
        st, _ = api("POST", f"/zones/{zid}/workers/routes", {"pattern": f"{HOST}/*", "script": "webhook"})
        check(st == 200, "route hook.example.test/*")

        print("before Access is there")
        me = Browser()
        st, h, body = me.page("/admin")
        check(st == 401 and "只能在 Access 登录之后打开".encode() in body, f"/admin without an Access application: the Worker itself refuses ({st})")
        st, r = me.json("/admin/api/state", headers={"Cf-Access-Jwt-Assertion": "a.b.c", "Cf-Access-Authenticated-User-Email": "me@example.test"})
        check(st == 401 and r.get("error") == "access_required", f"a visitor's own Cf-Access headers never reach the Worker ({st} {r})")
        st, r = call(None, {"title": "x"})
        check(st == 401 and r.get("error") == "unauthorized", f"/send without a key: 401 ({st})")
        st, r = call("whk_aaaaaaaaaa_" + "A" * 43, {"title": "x"})
        check(st == 401, f"/send with a key that is not there, before any table exists: 401 ({st})")

        print("Access")
        st, r = api("PUT", "/access/settings", {"issuer": ISSUER, "client_id": "access", "client_secret": "", "team_host": HOST})
        check(st == 200, f"Access settings with the stand-in provider {r.get('errors') or ''}")
        st, app = api("POST", f"/zones/{zid}/access/apps", {"name": "webhook admin", "domain": HOST, "paths": ["/admin"], "decision": "allow", "include": {"emails": ["me@example.test", "listed@example.test"]}})
        check(st == 200, f"an Access application for /admin {app.get('errors') or ''}")
        st, _, certs = me.go("/cdn-cgi/access/certs")
        check(st == 200 and b'"keys"' in certs, "the fleet's Access public keys at /cdn-cgi/access/certs")
        time.sleep(1.5)
        st, r = me.json("/admin/api/state")
        check(st == 401 and r.get("error") == "access_required" and r.get("success") is False, f"/admin/api without a session stops at Access ({st})")
        check(me.sign_in("me@example.test") == "in", "sign-in through Access as me@example.test")
        st, r = me.json("/admin/api/state")
        check(st == 403 and r.get("error") == "access_keys_missing", f"signed in, but without ACCESS_JWKS the Worker stays shut ({st} {r})")
        wvars["ACCESS_JWKS"] = certs.decode()
        wvars["ACCESS_AUD"] = "another-application"
        api("PATCH", "/workers/scripts/webhook/settings", {"vars": wvars})
        st, r = me.json("/admin/api/state")
        check(st == 403 and r.get("error") == "access_other_application", f"ACCESS_AUD naming another application: refused ({st} {r})")
        wvars["ACCESS_AUD"] = app["result"]["id"]
        wvars["ADMIN_EMAILS"] = "me@example.test"
        api("PATCH", "/workers/scripts/webhook/settings", {"vars": wvars})
        st, h, body = me.page("/admin")
        check(st == 200 and "邮件提醒 Webhook".encode() in body and "script-src 'self'" in h.get("content-security-policy", ""), f"/admin opens for the signed-in administrator ({st})")
        st, _, js = me.go("/admin/app.js")
        check(st == 200 and js == open(os.path.join(HERE, "src", "admin.js"), "rb").read(), "the page's script, byte for byte as src/admin.js")
        st, _, css = me.go("/admin/app.css")
        check(st == 200 and css == open(os.path.join(HERE, "src", "admin.css"), "rb").read(), "and its style sheet")
        own = re.sub(rb'<script src="/cdn-cgi/challenge-platform/fcf\.js[^"]*" async></script>', b"", body)  # the edge's own, which the page's CSP allows
        check(own == open(os.path.join(HERE, "src", "admin.html"), "rb").read(), f"and the page ({len(body)} bytes)")
        st, state = me.json("/admin/api/state")
        check(st == 200 and state.get("me", {}).get("email") == "me@example.test" and state.get("ready") == {"from": "alerts@example.test", "binding": True}, f"the state names who is signed in and that sending is ready ({st} {str(state)[:200]})")
        csrf = {"Origin": "http://" + HOST, "X-CSRF-Token": state.get("csrf", "")}

        other = Browser()
        refused = other.sign_in("stranger@example.test")
        check(refused != "in" and "403" in str(refused), f"an account the application does not list stops at Access ({refused})")
        listed = Browser()
        check(listed.sign_in("listed@example.test") == "in", "an account the application lists signs in")
        st, r = listed.json("/admin/api/state")
        check(st == 403 and r.get("error") == "not_an_administrator", f"but ADMIN_EMAILS does not list it: the Worker refuses ({st} {r})")

        print("management")
        st, r = me.json("/admin/api/settings", {"recipients": ["me@dest.test"]}, {"Origin": "http://" + HOST})
        check(st == 403 and r.get("error") == "csrf", "a change without the page's token is refused")
        st, r = me.json("/admin/api/settings", {"recipients": ["me@dest.test"]}, {"Origin": "http://evil.test", "X-CSRF-Token": csrf["X-CSRF-Token"]})
        check(st == 403 and r.get("error") == "csrf", "a change from another site is refused")
        st, r = me.json("/admin/api/settings", {"recipients": ["me@dest.test", "ops@dest.test"], "sender_name": "提醒", "subject_prefix": "[fucf]"}, csrf)
        check(st == 200 and r.get("settings", {}).get("recipients") == ["me@dest.test", "ops@dest.test"], f"recipients and sender name saved ({st} {str(r)[:200]})")
        st, r = me.json("/admin/api/keys", {"name": "备份脚本", "per_hour": 3}, csrf)
        key = r.get("created", {}).get("key", "")
        kid = r.get("created", {}).get("id", "")
        check(st == 200 and key.startswith("whk_" + kid + "_") and len(key) == 58, f"a key is made and shown ({st})")
        st, rows = api("POST", f"/d1/database/{dbid}/query", {"sql": "SELECT * FROM keys"})
        stored = json.dumps(rows)
        check(key.split("_")[2] not in stored and hashlib.sha256(key.encode()).hexdigest() in stored, "the database holds the key's SHA-256, not the key")

        print("calling")
        st, r = call(key, {"title": "备份完成\r\nBcc: evil@attacker.test", "body": "今天的备份已经做完\n共 3 个文件"})
        check(st == 200 and r.get("ok") is True and r.get("recipients") == 2 and r.get("remaining") == 2, f"a call with the key is taken ({st} {r})")
        text = script.decode()
        fn = text[text.index("const __webhook = ") + len("const __webhook = "):text.rindex(";\n\nconst __made = __webhook();")]
        check(r.get("build") == hashlib.sha256(fn.encode()).hexdigest(), f"the Worker hashes its own text as the runtime holds it: the build id of worker.js ({r.get('build')})")
        check(len(Relay.got) == 1, f"one message reached the relay ({len(Relay.got)})")
        if Relay.got:
            m = Relay.got[0]
            head, text = message(m)
            lines = head.replace("\r\n ", " ").replace("\r\n\t", " ").split("\r\n")
            names = sorted(l.split(":")[0].lower() for l in lines)
            check(sorted(m["to"]) == ["me@dest.test", "ops@dest.test"], f"to the configured recipients and nobody else ({m['to']})")
            check("dkim-signature" in names and names.count("subject") == 1 and "bcc" not in names, f"signed, one Subject, no header of the caller's ({names})")
            check(any(l.lower().startswith("from:") and l.endswith("<alerts@example.test>") for l in lines), "From is the Worker's sender")
            check(text == "今天的备份已经做完\r\n共 3 个文件\r\n\r\n-- \r\n来自 webhook 密钥「备份脚本」\r\n", f"the text arrives as written ({text!r})")
            subject = next(l for l in lines if l.lower().startswith("subject:"))[8:].strip()
            decoded = "".join(base64.b64decode(w[10:-2]).decode() for w in subject.split(" "))
            check(decoded == "[fucf] 备份完成 Bcc: evil@attacker.test", f"the subject is one encoded line ({decoded!r})")
        st, r = call(key, "磁盘快满了", {"Content-Type": "text/plain"})
        check(st == 200, f"a bare text body is taken too ({st} {r})")
        st, r = call(key, {"title": "x", "to": "stranger@attacker.test"})
        check(st == 400 and r.get("error") == "recipient_not_allowed" and len(Relay.got) == 2, f"a caller cannot name a recipient ({st} {r})")
        st, r = call(key[:-1] + ("A" if key[-1] != "A" else "B"), {"title": "x"})
        check(st == 401, f"the key with one character changed: 401 ({st})")
        st, r = call(key, "x" * (70 * 1024), {"Content-Type": "text/plain"})
        check(st == 413, f"a body over 64 KiB: 413 ({st})")

        print("limits")
        with ThreadPoolExecutor(8) as pool:
            answers = list(pool.map(lambda i: call(key, {"title": f"burst {i}"})[0], range(8)))
        check(sorted(answers) == [200] + [429] * 7 and len(Relay.got) == 3, f"3 an hour: of 8 more calls at once, one is sent ({sorted(answers)}, {len(Relay.got)} at the relay)")
        st, r = call(key, {"title": "again"})
        check(st == 429 and r.get("scope") == "key" and r.get("retry_after", 0) > 0, f"then 429 with when to try again ({st} {r})")
        st, state = me.json("/admin/api/state")
        results = [e["result"] for e in state.get("log", [])]
        check(results.count("sent") == 3 and results.count("limited") == 1 and state["keys"][0]["used_this_hour"] == 3, f"the log: 3 sent, one line for the limit ({results})")
        check(all("attacker" not in json.dumps(e) or e["result"] == "sent" for e in state.get("log", [])), "the log is there")

        st, r = me.json("/admin/api/test", {}, csrf)
        check(st == 200 and len(Relay.got) == 4 and "测试邮件" in message(Relay.got[-1])[1], f"the test button sends a test mail ({st})")
        st, r = me.json(f"/admin/api/keys/{kid}", {"enabled": False}, csrf)
        check(st == 200 and r["keys"][0]["enabled"] is False, "the key is disabled from the page")
        time.sleep(0.2)
        st, r = call(key, {"title": "x"})
        check(st == 401, f"a disabled key: 401 ({st})")
        st, r = me.json(f"/admin/api/keys/{kid}/delete", {}, csrf)
        check(st == 200 and r["keys"] == [], "the key is deleted")
        st, _ = api("DELETE", f"/zones/{zid}/access/apps/{app['result']['id']}")
        time.sleep(1.5)
        st, r = me.json("/admin/api/state")
        check(st == 401 and r.get("error") == "access_required", f"with the Access application gone, the page shuts by itself ({st} {r})")
    finally:
        p.kill()
        if failures:
            print(open(os.path.join(data, "log"), errors="replace").read()[-4000:])
        shutil.rmtree(data, ignore_errors=True)
    print("FAILED: %d" % failures if failures else "all passed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
