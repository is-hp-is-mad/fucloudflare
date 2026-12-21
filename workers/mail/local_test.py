#!/usr/bin/env python3
"""End-to-end check of the mail Worker on a real fucf, all on 127.0.0.1.

    python3 workers/mail/local_test.py target/release/fucf

Starts fucf with a temp data dir and an SMTP listener, makes the zone
example.test with Email Routing on and a catch-all rule handing mail to the
Worker, binds a D1 database and a KV namespace, and puts a stand-in OAuth
site on auth.mock.test. Then it signs in, makes a mailbox, sends mail over
SMTP (plain, GBK, HTML with a tracking pixel, a large attachment) and reads
it back through the inbox's API.
"""
import http.client, json, os, re, shutil, smtplib, socket, subprocess, sys, tempfile, threading, time, urllib.parse
from email.message import EmailMessage
from email.header import Header
from email.mime.text import MIMEText
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIN = sys.argv[1] if len(sys.argv) > 1 else "target/release/fucf"
HERE = os.path.dirname(os.path.abspath(__file__))
API, HTTP, DNS, SMTP, MOCK = 28787, 28080, 25353, 28025, 28999
TOKEN = "local-test"
HOST = "mail.example.test"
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


cookies = {}


def edge(path, method="GET", body=None, headers=None):
    h = {"Host": HOST, "X-Requested-With": "fucf-mail"}
    if cookies:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if body is not None:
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
            val = rest.split(";")[0]
            if "Max-Age=0" in v:
                cookies.pop(name, None)
            else:
                cookies[name] = val
    return r.status, {k.lower(): v for k, v in r.getheaders()}, data


def j(path, method="GET", body=None):
    st, _, data = edge(path, method, body)
    try:
        return st, json.loads(data)
    except ValueError:
        return st, {"raw": data[:300]}


class OAuth(BaseHTTPRequestHandler):
    """The OAuth site's stand-in: everyone who signs in is the same admin."""

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json", extra=None):
        data = json.dumps(body).encode() if not isinstance(body, bytes) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path == "/authorize":
            OAuth.challenge = q["code_challenge"][0]
            loc = q["redirect_uri"][0] + "?" + urllib.parse.urlencode({"code": "the-code", "state": q["state"][0]})
            return self.send(302, b"", "text/plain", {"Location": loc})
        if u.path == "/userinfo":
            ok = self.headers.get("Authorization") == "Bearer the-token"
            return self.send(200 if ok else 401, {"sub": "admin-1", "email": "me@example.test", "name": "Me", "role": "admin"} if ok else {"error": "invalid_token"})
        self.send(404, {"error": "not_found"})

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if u.path == "/token":
            import base64, hashlib
            v = form.get("code_verifier", [""])[0]
            want = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
            if form.get("code") == ["the-code"] and want == getattr(OAuth, "challenge", None):
                return self.send(200, {"access_token": "the-token", "token_type": "Bearer", "expires_in": 3600})
            return self.send(400, {"error": "invalid_grant", "error_description": "bad code or verifier"})
        self.send(404, {"error": "not_found"})


def smtp_send(msg, rcpt):
    t0 = time.time()
    with smtplib.SMTP("127.0.0.1", SMTP, timeout=120) as s:
        s.ehlo("sender.test")
        try:
            s.sendmail("someone@sender.test", [rcpt], msg.as_bytes() if hasattr(msg, "as_bytes") else msg)
            return "250", time.time() - t0
        except smtplib.SMTPRecipientsRefused as e:
            code, text = list(e.recipients.values())[0]
            return f"{code} {text.decode(errors='replace')}", time.time() - t0
        except smtplib.SMTPResponseException as e:
            return f"{e.smtp_code} {e.smtp_error.decode(errors='replace')}", time.time() - t0


def main():
    data = tempfile.mkdtemp(prefix="fucf-mail-")
    log = open(os.path.join(data, "log"), "wb")
    p = subprocess.Popen(
        [BIN, "--dns-listen", f"127.0.0.1:{DNS}", "--api-listen", f"127.0.0.1:{API}", "--http-listen", f"127.0.0.1:{HTTP}",
         "--https-listen", "127.0.0.1:28443", "--smtp-listen", f"127.0.0.1:{SMTP}", "--data-dir", data, "--api-token", TOKEN,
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
        st, _ = api("POST", f"/zones/{zid}/dns_records", {"type": "AAAA", "name": "mail", "content": "100::", "proxied": True, "ttl": 1})
        check(st == 200, "proxied record for mail.example.test")
        script = open(os.path.join(HERE, "worker.js"), "rb").read()
        # UPGRADE_FROM=<an older worker.js>: start with that one, and swap in this one after the mail is in
        older = os.environ.get("UPGRADE_FROM")
        st, r = api("PUT", "/workers/scripts/mail", raw=open(older, "rb").read() if older else script)
        check(st == 200, f"worker.js uploaded ({len(script)} bytes) {r.get('errors') or ''}")
        st, db = api("POST", "/d1/database", {"name": "mail"})
        st2, ns = api("POST", "/kv/namespaces", {"title": "mail"})
        check(st == 200 and st2 == 200, "D1 database and KV namespace")
        srv = ThreadingHTTPServer(("127.0.0.1", MOCK), OAuth)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        st, mz = api("POST", "/zones", {"name": "mock.test"})
        api("POST", f"/zones/{mz['result']['id']}/dns_records", {"type": "A", "name": "auth", "content": "127.0.0.1", "proxied": True, "ttl": 1,
                                                               "origin": {"port": MOCK, "scheme": "http"}})
        st, r = api("PATCH", "/workers/scripts/mail/settings", {
            "vars": {"ISSUER": "http://auth.mock.test", "CLIENT_ID": "mail", "SESSION_SECRET": "x" * 40, "MAIL_DOMAINS": "example.test"},
            "d1_bindings": {"MAIL_DB": db["result"]["uuid"] if "uuid" in db["result"] else db["result"]["id"]},
            "kv_bindings": {"MAIL_KV": ns["result"]["id"]}})
        check(st == 200, f"bindings and vars {r.get('errors') or ''}")
        st, _ = api("POST", f"/zones/{zid}/workers/routes", {"pattern": f"{HOST}/*", "script": "mail"})
        check(st == 200, "route mail.example.test/*")
        st, r = api("PATCH", f"/zones/{zid}/settings/email_routing", {"value": True})
        check(st == 200, f"email routing on {r.get('errors') or ''}")
        st, r = api("POST", f"/zones/{zid}/email/rules", {"address": "*", "action": "worker", "worker": "mail"})
        check(st == 200, f"catch-all rule -> worker {r.get('errors') or ''}")

        print("sign-in")
        st, h, body = edge("/")
        check(st == 200 and "登录".encode() in body, f"/ without a session is the sign-in page ({st})")
        st, h, _ = edge("/login")
        loc = h.get("location", "")
        check(st == 302 and loc.startswith("http://auth.mock.test/authorize?"), f"/login sends to the OAuth site ({st})")
        q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
        c = http.client.HTTPConnection("127.0.0.1", MOCK)
        c.request("GET", "/authorize?" + urllib.parse.urlparse(loc).query)
        back = c.getresponse().getheader("Location")
        cb = urllib.parse.urlparse(back)
        st, h, body = edge(cb.path + "?" + cb.query)
        check(st == 302 and "mail_session" in cookies, f"callback signs in ({st} {body[:200]!r})")
        st, me = j("/api/me")
        check(st == 200 and me["user"]["admin"] is True, f"/api/me is the admin ({st})")
        st, r = j("/api/admin/mailboxes", "POST", {"name": "Me", "addresses": ["me@example.test", "*@example.test"], "members": ["admin-1"]})
        check(st == 200, f"mailbox made ({st} {r})")
        box = r.get("id")
        st, r = j("/api/admin/mailboxes", "POST", {"name": "Other", "addresses": ["x@other.test"]})
        check(st == 400 and r.get("error") == "domain_not_taken", "an address outside MAIL_DOMAINS is refused")

        print("receiving")
        m = EmailMessage()
        m["From"] = "Sender <sender@sender.test>"
        m["To"] = "me@example.test"
        m["Subject"] = "plain hello"
        m.set_content("hello over SMTP")
        res, _ = smtp_send(m, "me+tag@example.test")
        check(res == "250", f"plain mail to me+tag@ accepted ({res})")

        gbk = MIMEText("中文正文，用 GBK 编码".encode("gbk"), "plain", "gbk")
        gbk["Subject"] = Header("中文主题", "gbk")
        gbk["From"] = Header("张三", "gbk").encode() + " <zs@sender.test>"
        gbk["To"] = "anything@example.test"
        res, _ = smtp_send(gbk, "anything@example.test")
        check(res == "250", f"GBK mail to the catch-all accepted ({res})")

        html = EmailMessage()
        html["From"] = "news@sender.test"
        html["To"] = "me@example.test"
        html["Subject"] = "html"
        html.set_content("text version")
        html.add_alternative('<p onclick="x()">Hi</p><img src="https://track.test/p.gif"><script>alert(1)</script>', subtype="html")
        res, _ = smtp_send(html, "me@example.test")
        check(res == "250", f"HTML mail accepted ({res})")

        big = EmailMessage()
        big["From"] = "files@sender.test"
        big["To"] = "me@example.test"
        big["Subject"] = "big attachment"
        big.set_content("see attached")
        blob = bytes((i * 31 + (i >> 9)) & 255 for i in range(int(float(os.environ.get("BIG_MB", "8")) * 1024 * 1024)))
        big.add_attachment(blob, maintype="application", subtype="octet-stream", filename="数据.bin")
        res, secs = smtp_send(big, "me@example.test")
        check(res == "250", f"{len(blob) >> 20} MiB attachment accepted ({res}) in {secs:.1f}s")

        res, _ = smtp_send(m, "me@nowhere.test")
        check(not res.startswith("250"), f"mail for a zone that is not here is refused ({res})")

        st, lst = j(f"/api/messages?mailbox={box}")
        subjects = sorted(x["subject"] for x in lst.get("messages", []))
        check(subjects == sorted(["plain hello", "中文主题", "html", "big attachment"]), f"inbox lists all four: {subjects}")
        by = {x["subject"]: x for x in lst.get("messages", [])}
        if "中文主题" in by:
            st, full = j(f"/api/messages/{by['中文主题']['id']}")
            check(full.get("text") == "中文正文，用 GBK 编码" and full["from"]["name"] == "张三", f"GBK decoded: {full.get('text')!r} from {full.get('from')}")
        if "big attachment" in by:
            st, full = j(f"/api/messages/{by['big attachment']['id']}")
            a = full["attachments"][0] if full.get("attachments") else {}
            check(a.get("filename") == "数据.bin" and a.get("size") == len(blob), f"attachment listed: {a.get('filename')} {a.get('size')}")
            t0 = time.time()
            st, h, got = edge(f"/api/messages/{by['big attachment']['id']}/attachments/0")
            check(st == 200 and got == blob, f"attachment downloads byte for byte ({st}, {len(got)} B, {time.time() - t0:.1f}s)")
            st, h, raw = edge(f"/api/messages/{by['big attachment']['id']}/raw")
            if len(big.as_bytes()) <= 16 * 1024 * 1024:
                check(st == 200 and len(raw) > len(blob) and full.get("raw_available"), f"raw .eml downloads ({len(raw)} B)")
            else:
                check(st == 404 and not full.get("raw_available") and "raw_too_big" in full.get("warnings", []), "a message over 16 MiB keeps no raw copy, and says so")
        if "html" in by:
            st, full = j(f"/api/messages/{by['html']['id']}")
            u = urllib.parse.urlparse(full.get("html_url", ""))
            st, h, page = edge(u.path + "?" + u.query)
            page = page.replace(b'<script src="/cdn-cgi/challenge-platform/fcf.js" async></script>', b"")  # the edge's own, blocked by the CSP here
            csp = h.get("content-security-policy", "")
            check(st == 200 and b"<script" not in page and b"onclick" not in page and b'data-blocked-src="https://track.test/p.gif"' in page,
                  f"the HTML view is sanitized and the pixel blocked ({st} {page[-400:]!r})")
            check("default-src 'none'" in csp and "allow-scripts" not in csp, "the HTML view's CSP has no scripts")
        if older:
            st, r = api("PUT", "/workers/scripts/mail", raw=script)
            check(st == 200, "this worker.js uploaded over the older one")
            time.sleep(1)
            st, lst = j(f"/api/messages?mailbox={box}")
            check(st == 200 and len(lst.get("messages", [])) == 4, f"the mail from before the update is all there ({st})")
        print("own mailboxes")
        st, me = j("/api/me")
        check(st == 200 and me["create"]["quota"] == -1 and me["create"]["domains"] == ["example.test"], f"/api/me says what can be made ({me.get('create')})")
        st, r = j("/api/mailboxes", "POST", {"prefix": "Hello", "domain": "example.test"})
        check(st == 200 and r.get("address") == "hello@example.test", f"a mailbox of one's own ({st} {r})")
        own = r.get("id")
        hi = EmailMessage()
        hi["From"] = "a@sender.test"
        hi["To"] = "hello@example.test"
        hi["Subject"] = "to hello"
        hi.set_content("hi")
        res, _ = smtp_send(hi, "hello@example.test")
        st, lst2 = j(f"/api/messages?mailbox={own}")
        check(res == "250" and [x["subject"] for x in lst2.get("messages", [])] == ["to hello"], f"its mail goes there, not to the catch-all ({res})")
        st, r = j("/api/admin/roles", "POST", {"name": "VIP", "quota": 10})
        check(st == 200, f"a role ({st} {r})")
        st, r = j("/api/admin/settings", "PUT", {"user_domains": ["example.test"], "reserved": ["admin", "root"]})
        check(st == 200, f"settings saved ({st} {r})")
        st, adm = j("/api/admin")
        check(st == 200 and len(adm["roles"]) == 2 and adm["settings"]["reserved"] == ["admin", "root"], "the admin view has the roles and settings")
        st, r = j(f"/api/mailboxes/{own}", "DELETE")
        check(st == 200 and r.get("remaining") == 0 and r.get("deleted") == 1, f"deleted with its mail ({st} {r})")
        st, r = j("/api/send", "POST", {"mailbox": box, "from": "me@example.test", "to": "x@y.test", "subject": "s", "text": "t"})
        check(st == 501 and r.get("error") == "send_not_implemented", f"sending answers 501 for now ({st})")
        st, r = j("/api/messages/bulk", "POST", {"ids": [x["id"] for x in lst.get("messages", [])], "action": "trash"})
        check(st == 200 and r.get("count") == 4, "bulk move to trash")
        st, r = j("/api/messages/empty", "POST", {"mailbox": box, "folder": "trash"})
        check(st == 200 and r.get("deleted") == 4, f"empty the trash ({r})")
        st, h, _ = edge("/logout", "POST", headers={"Origin": "http://evil.test"})
        check(st == 403, "logout from another site is refused")
        st, h, _ = edge("/logout", "POST", headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"})
        check(st == 303 and "mail_session=;" in h.get("set-cookie", ""), f"logout from the page itself (Origin: null) works ({st})")
    finally:
        p.kill()
        if failures:
            print(open(os.path.join(data, "log"), errors="replace").read()[-4000:])
        shutil.rmtree(data, ignore_errors=True)
    print("FAILED: %d" % failures if failures else "all passed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
