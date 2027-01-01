#!/usr/bin/env bash
# A fresh host joins the fleet as a full (peer) node, without the fleet's token
# ever being shown or typed anywhere but on the two hosts. As root:
#
#   on the new host:   new-node.sh look              what the host is (addresses, memory, what holds 53/80/443)
#                      new-node.sh keygen            a one-time RSA key; prints its public half (one line)
#   on a full node:    new-node.sh env               this node's fucf.env, secrets masked
#                      new-node.sh seal PUBKEY       the fleet's token sealed to PUBKEY (one line)
#   on the new host:   new-node.sh install NAME TAG SHA256 SEALED [REF]
#                      opens the token, downloads release TAG (must have SHA256), tunes the host
#                      (tune-node.sh: BBR, GeoIP), then runs install-node.sh from the same commit
#                      as this script (REF) with the settings the other peers use. Deletes the key.
#                      PEERS, MEMORY_HIGH, MEMORY_MAX, CACHE_MB may be given in the environment, and
#                      RELEASE_KEY (the FUCF_RELEASE_KEY line that "env" shows on a full node), without
#                      which this node will not take signed auto-updates.
#   on the new host:   new-node.sh status            the service and how this node sees the others
#   on a full node:    new-node.sh dns [EXTRA,ZONES]  each zone's delegation and glue at its parent, and which node
#                      each name server address belongs to (read-only)
#   on a full node:    new-node.sh probe NODE        whether NODE answers from outside: DNS (udp, tcp), 80, 443
#   on a full node:    new-node.sh replace OLD NEW [apply]
#                      a node that is gone for good, handed over to NEW: the A/AAAA records of every
#                      zone's name servers that point at OLD's addresses are moved to NEW's (other records
#                      there are listed and left alone),
#                      OLD in steering rules and the update order becomes NEW, then OLD's node record is
#                      deleted. Without "apply" it only lists what it would change. What it changes is
#                      kept in /root/nn-replace-OLD.json first.
#   on a full node:    new-node.sh move NAME FROM TO [apply]
#                      the A/AAAA records named NAME (in every zone) whose address is FROM are pointed
#                      at TO instead, for a record "replace" leaves alone (e.g. the mail exchanger).
#                      Without "apply" it only lists them; what it changes is kept in /root/nn-move-NAME.json.
set -euo pipefail
trap 'echo "exit $?"' EXIT
[ "$(id -u)" = 0 ] || { echo "!!!! run as root"; exit 5; }
KEY=/root/fucf-join.key
REPO=is-hp-is-mad/fucloudflare
RELEASE_KEY=${RELEASE_KEY:-}

imds() {
    local t
    t=$(curl -fsS -m 2 -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token 2>/dev/null) || return 0
    curl -fsS -m 2 -H "X-aws-ec2-metadata-token: $t" "http://169.254.169.254/latest/meta-data/$1" 2>/dev/null || true
}
# AWS gives the public IPv4 by its metadata service; elsewhere (OVH, ByteVirt) it sits on the NIC.
public_v4() {
    local a
    a=$(imds public-ipv4)
    [ -n "$a" ] || a=$(ip -o -4 addr show scope global | awk '{sub(/\/.*/, "", $4); print $4}' \
        | grep -Ev '^(10\.|127\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)' | head -n 1 || true)
    printf '%s' "$a"
}
global_v6() { ip -o -6 addr show scope global | awk '{sub(/\/.*/, "", $4); print $4; exit}'; }

case "${1:-}" in
look)
    echo "host $(hostname) $(. /etc/os-release; echo "$PRETTY_NAME") $(uname -r)"
    echo "aws $(imds placement/region) $(imds instance-type) public-ipv4 $(public_v4) global-ipv6 $(global_v6)"
    echo "nic $(ip -o addr show scope global | awk '{sub(/\/.*/, "", $4); print $4}' | paste -sd' ')"
    echo "mem $(awk '$1 == "MemTotal:" {print int($2/1024) " MiB"}' /proc/meminfo), cpus $(nproc), disk free $(df -h / | awk 'NR==2 {print $4}')"
    for u in fucf haproxy hysteria-server caddy nginx docker; do
        printf '%s=%s ' "$u" "$(systemctl is-active "$u" 2>/dev/null || true)"
    done; echo
    echo "listening:"; ss -tulnpH | awk '{print $1, $5, $7}' | grep -E ':(53|80|443|8787) ' | sort -u || true
    ;;
keygen)
    ( umask 077; openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$KEY" 2>/dev/null )
    openssl pkey -in "$KEY" -pubout -outform DER 2>/dev/null | base64 -w0; echo
    ;;
env)
    # anything that may hold a credential or the fleet's addresses is masked
    sed -E 's/^([A-Z0-9_]*(TOKEN|SECRET|PASS|KEY|PRIVATE|CREDENTIAL|AUTH|RELAY|PEERS|SEAL)[A-Z0-9_]*)=.*/\1=<hidden>/' /etc/fucf/fucf.env
    ;;
seal)
    [ -n "${2:-}" ] || { echo "usage: $0 seal PUBKEY"; exit 2; }
    pub=$(mktemp); printf '%s' "$2" | base64 -d > "$pub"
    tok=$(sed -n 's/^FUCF_API_TOKEN=//p' /etc/fucf/fucf.env | tr -d '\r\n')
    [ -n "$tok" ] || tok=$(tr -d '\r\n' < /var/lib/fucf/api_token)
    [ -n "$tok" ] || { echo "!!!! no fleet token here"; rm -f "$pub"; exit 3; }
    printf '%s' "$tok" | openssl pkeyutl -encrypt -pubin -keyform DER -inkey "$pub" -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 | base64 -w0; echo
    rm -f "$pub"
    ;;
install)
    name=${2:-} tag=${3:-} want=${4:-} sealed=${5:-} ref=${6:-master}
    [ -n "$name" ] && [ -n "$tag" ] && [ "${#want}" = 64 ] && [ -n "$sealed" ] || { echo "usage: $0 install NAME TAG SHA256 SEALED [REF]"; exit 2; }
    [ -s "$KEY" ] || { echo "!!!! no $KEY: run keygen first"; exit 3; }
    tok=$(printf '%s' "$sealed" | base64 -d | openssl pkeyutl -decrypt -inkey "$KEY" -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256)
    [ "${#tok}" -ge 32 ] || { echo "!!!! the sealed token does not open"; exit 3; }
    work=$(mktemp -d)
    raw="https://raw.githubusercontent.com/$REPO/$ref/scripts/deploy"
    for f in install-node.sh tune-node.sh fucf.service; do
        curl -fsSL --retry 3 -m 60 -o "$work/$f" "$raw/$f"
    done
    echo "== download $tag"
    curl -fsSL --retry 3 -m 600 -o "$work/fucf" "https://github.com/$REPO/releases/download/$tag/fucf-linux-x86_64"
    got=$(sha256sum "$work/fucf" | cut -d' ' -f1)
    [ "$got" = "$want" ] || { echo "!!!! the download is not build ${want:0:12} (got ${got:0:12})"; rm -rf "$work"; exit 3; }
    echo "== tune"
    bash "$work/tune-node.sh"
    v4=$(public_v4) v6=$(global_v6)
    edge=$(printf '%s\n' "$v4" "$v6" | grep . | paste -sd,)
    [ -n "$edge" ] || { echo "!!!! no public address found"; exit 3; }
    [ -n "$RELEASE_KEY" ] || echo "note: no RELEASE_KEY given, so this node will not take signed auto-updates"
    echo "== install $name (edge $edge)"
    NODE="$name" PRIMARY="${PRIMARY:-$name}" EDGE_IPS="$edge" API_TOKEN="$tok" RELEASE_KEY="$RELEASE_KEY" \
        BIN="$work/fucf" UNIT="$work/fucf.service" PEERS="${PEERS:-}" bash "$work/install-node.sh"
    rm -rf "$work"; rm -f "$KEY"
    echo "== done, key removed"
    ;;
dns)
    # The zones the fleet answers, their name servers, and what the parents (registry) hand out
    # for them: delegation NS and glue addresses. Read-only.
    . /etc/fucf/fucf.env
    tmp=$(mktemp -d)
    curl -fsS -m 20 -K <(printf 'header = "Authorization: Bearer %s"\n' "$FUCF_API_TOKEN") "http://127.0.0.1:8787/client/v4/nodes" > "$tmp/nodes.json"
    curl -fsS -m 20 -K <(printf 'header = "Authorization: Bearer %s"\n' "$FUCF_API_TOKEN") "http://127.0.0.1:8787/client/v4/zones?per_page=500" > "$tmp/zones.json"
    python3 - "${2:-}" "$tmp" <<'PY'
import json, random, socket, struct, sys
extra = [z for z in sys.argv[1].split(",") if z]
nodes = json.load(open(sys.argv[2] + "/nodes.json"))["result"]
zones = json.load(open(sys.argv[2] + "/zones.json"))["result"]
ip_node = {}
for n in nodes:
    for k in ("ipv4", "ipv6"):
        for a in (n.get(k) or "").split(","):
            if a.strip():
                ip_node[a.strip()] = n.get("name")
    print("node %-5s %-8s v4=%s v6=%s" % (n.get("name"), "enabled" if n.get("enabled", True) else "DISABLED", n.get("ipv4"), n.get("ipv6")))
def resolver():
    for line in open("/etc/resolv.conf"):
        if line.startswith("nameserver"):
            return line.split()[1]
def q(server, name, qtype, rd=1):
    tid = random.randint(0, 65535)
    msg = struct.pack("!HHHHHH", tid, 0x0100 if rd else 0, 1, 0, 0, 0)
    for l in name.rstrip(".").split("."):
        msg += bytes([len(l)]) + l.encode()
    msg += b"\0" + struct.pack("!HH", qtype, 1)
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(4)
    s.sendto(msg, (server, 53)); b = s.recv(4096); s.close()
    def rn(p):
        out, end = [], None
        while True:
            n = b[p]
            if n == 0: p += 1; break
            if n & 0xC0 == 0xC0:
                if end is None: end = p + 2
                p = struct.unpack("!H", b[p:p+2])[0] & 0x3FFF; continue
            out.append(b[p+1:p+1+n].decode()); p += 1 + n
        return ".".join(out).lower(), (end or p)
    an, ns, ar = struct.unpack("!HHH", b[6:12]); p = 12
    _, p = rn(p); p += 4
    recs = []
    for sec, cnt in (("an", an), ("ns", ns), ("ar", ar)):
        for _ in range(cnt):
            nm, p = rn(p); t, _c, _ttl, ln = struct.unpack("!HHIH", b[p:p+10]); p += 10; d = b[p:p+ln]
            if t == 1: v = socket.inet_ntop(socket.AF_INET, d)
            elif t == 28: v = socket.inet_ntop(socket.AF_INET6, d)
            elif t in (2, 5): v = rn(p)[0]
            else: v = None
            p += ln
            if v: recs.append((sec, nm, t, v))
    return recs
R = resolver()
def addrs(host):
    out = []
    for t in (1, 28):
        try: out += [v for s, n, tt, v in q(R, host, t) if s == "an" and tt == t]
        except Exception as e: out.append("?%s" % e)
    return out
seen = set()
for z in [z.get("name") for z in zones] + extra:
    if z in seen: continue
    seen.add(z)
    zz = next((x for x in zones if x.get("name") == z), {})
    print("\nzone %s status=%s fleet name_servers=%s" % (z, zz.get("status"), ",".join(zz.get("name_servers") or [])))
    parent = z.split(".", 1)[1] if "." in z else z
    try:
        pns = [v for s, n, t, v in q(R, parent, 2) if t == 2]
        server = addrs(pns[0])[0]
        recs = q(server, z, 2, rd=0)
        deleg = sorted({v for s, n, t, v in recs if t == 2})
        glue = ["%s=%s" % (n, v) for s, n, t, v in recs if s == "ar" and t in (1, 28)]
        print("  parent %s via %s: NS %s" % (parent, pns[0], ",".join(deleg)))
        print("  glue at parent: %s" % (", ".join("%s(%s)" % (g, ip_node.get(g.split("=", 1)[1], "not a node")) for g in glue) or "none"))
        for h in deleg:
            print("  %s -> %s" % (h, ", ".join("%s(%s)" % (a, ip_node.get(a, "not a node")) for a in addrs(h))))
    except Exception as e:
        print("  parent lookup failed: %s" % e)
PY
    rm -rf "$tmp"
    ;;
probe)
    set -a; . /etc/fucf/fucf.env; set +a
    python3 - "$2" <<'PY'
import json, os, random, socket, ssl, struct, sys, urllib.request
api = "http://127.0.0.1:8787/client/v4"
def get(path):
    r = urllib.request.Request(api + path, headers={"Authorization": "Bearer " + os.environ["FUCF_API_TOKEN"]})
    return json.load(urllib.request.urlopen(r, timeout=20))["result"]
node = next((n for n in get("/nodes?per_page=500") if n.get("name") == sys.argv[1]), None)
if not node:
    sys.exit("!!!! no node named %s" % sys.argv[1])
print("node %s enabled=%s awaiting_probe=%s" % (node["name"], node.get("enabled", True), node.get("awaiting_probe", False)))
zone = (os.environ.get("FUCF_PANEL_HOST") or "fucloudflare.com").split(".", 1)[-1]
def soa(ip, tcp):
    msg = struct.pack("!HHHHHH", random.randint(0, 65535), 0, 1, 0, 0, 0)
    for l in zone.split("."):
        msg += bytes([len(l)]) + l.encode()
    msg += b"\0" + struct.pack("!HH", 6, 1)
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM); s.settimeout(4)
    if tcp:
        s.connect((ip, 53)); s.sendall(struct.pack("!H", len(msg)) + msg); b = s.recv(4096)[2:]
    else:
        s.sendto(msg, (ip, 53)); b = s.recv(4096)
    s.close()
    return "answers %d" % struct.unpack("!H", b[6:8])[0]
def port(ip, p, tls):
    s = socket.create_connection((ip, p), timeout=4)
    if tls:
        ctx = ssl.create_default_context()
        s = ctx.wrap_socket(s, server_hostname=os.environ.get("FUCF_PANEL_HOST") or zone)
    s.close()
    return "open"
for k in ("ipv4", "ipv6"):
    for ip in [a.strip() for a in (node.get(k) or "").split(",") if a.strip()]:
        for what, f in (("dns/udp", lambda: soa(ip, False)), ("dns/tcp", lambda: soa(ip, True)), ("80", lambda: port(ip, 80, False)), ("443", lambda: port(ip, 443, True))):
            try:
                r = f()
            except Exception as e:
                r = "FAIL %s" % (e.__class__.__name__ if not str(e) else str(e)[:60])
            print("  %-39s %-7s %s" % (ip, what, r))
PY
    ;;
replace)
    set -a; . /etc/fucf/fucf.env; set +a
    python3 - "$2" "$3" "${4:-}" <<'PY'
import json, os, sys, urllib.request
old, new, apply = sys.argv[1], sys.argv[2], sys.argv[3] == "apply"
api = "http://127.0.0.1:8787/client/v4"
def call(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    r = urllib.request.Request(api + path, data=data, method=method, headers={"Authorization": "Bearer " + os.environ["FUCF_API_TOKEN"], "content-type": "application/json"})
    try:
        return json.load(urllib.request.urlopen(r, timeout=30))["result"]
    except urllib.error.HTTPError as e:
        sys.exit("!!!! %s %s: %s %s" % (method, path, e.code, e.read()[:300].decode(errors="replace")))
nodes = call("GET", "/nodes?per_page=500")
o = next((n for n in nodes if n.get("name") == old), None)
n = next((n for n in nodes if n.get("name") == new), None)
if not n:
    sys.exit("!!!! no node named %s" % new)
if not o:
    sys.exit("!!!! no node named %s (already removed?)" % old)
ips = lambda node, k: [a.strip() for a in (node.get(k) or "").split(",") if a.strip()]
moves = {}
for ip in ips(o, "ipv4"):
    moves[ip] = (ips(n, "ipv4") or [None])[0]
for ip in ips(o, "ipv6"):
    moves[ip] = (ips(n, "ipv6") or [None])[0]
plan, backup = [], {"node": o, "records": [], "steering": [], "order": None}
zones = call("GET", "/zones?per_page=500")
# only the name servers' own records move: any other record at OLD's address is a site that ran there
ns_names = {h.strip().lower().rstrip(".") for h in os.environ.get("FUCF_NS", "").split(",") if h.strip()}
for z in zones:
    ns_names |= {h.lower().rstrip(".") for h in (z.get("name_servers") or [])}
for z in zones:
    page = 1
    while True:
        recs = call("GET", "/zones/%s/dns_records?per_page=500&page=%d" % (z["id"], page))
        for r in recs:
            if r.get("type") in ("A", "AAAA") and r.get("content") in moves:
                if r["name"].lower().rstrip(".") not in ns_names:
                    print("  record %s %s %s at %s's address: not a name server, left as it is" % (z["name"], r["type"], r["name"], old))
                    continue
                to = moves[r["content"]]
                if not to:
                    print("  !! %s %s %s: %s has no address of this kind, left as it is" % (z["name"], r["type"], r["name"], new))
                    continue
                plan.append(("record", z, r, to))
        if len(recs) < 500:
            break
        page += 1
for rule in call("GET", "/steering"):
    if old in (rule.get("nodes") or []):
        plan.append(("steering", None, rule, [new if x == old else x for x in rule["nodes"]]))
upd = call("GET", "/fleet/updates")
if old in (upd.get("order") or []):
    order = []
    for x in upd["order"]:
        x = new if x == old else x
        if x not in order:
            order.append(x)
    plan.append(("order", None, upd["order"], order))
for kind, z, item, to in plan:
    if kind == "record":
        print("  record %s %s %s: %s -> %s" % (z["name"], item["type"], item["name"], item["content"], to))
    elif kind == "steering":
        print("  steering %s: nodes %s -> %s" % (item.get("description") or item["id"], item["nodes"], to))
    else:
        print("  update order: %s -> %s" % (item, to))
print("  node record %s (enabled=%s): delete" % (old, o.get("enabled", True)))
if not apply:
    print("(nothing changed: add 'apply' to do it)")
    sys.exit(0)
for kind, z, item, to in plan:
    if kind == "record":
        backup["records"].append({"zone": z["id"], "id": item["id"], "content": item["content"]})
    elif kind == "steering":
        backup["steering"].append({"id": item["id"], "nodes": item["nodes"]})
    else:
        backup["order"] = item
path = "/root/nn-replace-%s.json" % old
with open(path, "w") as f:
    json.dump(backup, f, indent=1)
print("  kept what changes in %s" % path)
for kind, z, item, to in plan:
    if kind == "record":
        call("PATCH", "/zones/%s/dns_records/%s" % (z["id"], item["id"]), {"content": to})
    elif kind == "steering":
        call("PATCH", "/steering/%s" % item["id"], {"nodes": to})
    else:
        call("PATCH", "/fleet/updates", {"order": to})
call("DELETE", "/nodes/%s" % o["id"])
print("  done: %s replaced by %s" % (old, new))
PY
    ;;
move)
    set -a; . /etc/fucf/fucf.env; set +a
    python3 - "$2" "$3" "$4" "${5:-}" <<'PY'
import json, os, sys, urllib.request
name, frm, to, apply = sys.argv[1].lower().rstrip("."), sys.argv[2], sys.argv[3], sys.argv[4] == "apply"
api = "http://127.0.0.1:8787/client/v4"
def call(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    r = urllib.request.Request(api + path, data=data, method=method, headers={"Authorization": "Bearer " + os.environ["FUCF_API_TOKEN"], "content-type": "application/json"})
    try:
        return json.load(urllib.request.urlopen(r, timeout=30))["result"]
    except urllib.error.HTTPError as e:
        sys.exit("!!!! %s %s: %s %s" % (method, path, e.code, e.read()[:300].decode(errors="replace")))
if (":" in frm) != (":" in to):
    sys.exit("!!!! %s and %s are not the same kind of address" % (frm, to))
plan = []
for z in call("GET", "/zones?per_page=500"):
    page = 1
    while True:
        recs = call("GET", "/zones/%s/dns_records?per_page=500&page=%d" % (z["id"], page))
        for r in recs:
            if r.get("type") in ("A", "AAAA") and r["name"].lower().rstrip(".") == name:
                if r.get("content") == frm:
                    plan.append((z, r))
                elif r.get("content") == to:
                    print("  %s %s %s already at %s" % (z["name"], r["type"], r["name"], to))
        if len(recs) < 500:
            break
        page += 1
if not plan:
    sys.exit("!!!! no A/AAAA record named %s at %s" % (name, frm))
for z, r in plan:
    print("  record %s %s %s: %s -> %s" % (z["name"], r["type"], r["name"], frm, to))
if not apply:
    print("(nothing changed: add 'apply' to do it)")
    sys.exit(0)
path = "/root/nn-move-%s.json" % name
old = []
if os.path.exists(path):
    old = json.load(open(path))
with open(path, "w") as f:
    json.dump(old + [{"zone": z["id"], "id": r["id"], "content": frm} for z, r in plan], f, indent=1)
print("  kept what changes in %s" % path)
for z, r in plan:
    call("PATCH", "/zones/%s/dns_records/%s" % (z["id"], r["id"]), {"content": to})
print("  done: %s %s -> %s" % (name, frm, to))
PY
    ;;
status)
    . /etc/fucf/fucf.env
    systemctl is-active fucf
    curl -fsS -m 8 -K <(printf 'header = "Authorization: Bearer %s"\n' "$FUCF_API_TOKEN") http://127.0.0.1:8787/client/v4/system | python3 -c '
import sys, json
r = json.load(sys.stdin)["result"]
print("%s (%s) running %s, configuration %s" % (r.get("node"), r.get("role"), (r.get("exe") or "")[:12], (r.get("version") or "")[:10]))
for name, p in sorted((r.get("peers") or {}).items()):
    print("  %-4s %-7s %-9s %s" % (name, "online" if p.get("online") else "OFFLINE", "in sync" if p.get("in_sync") else "DIFFERENT", (p.get("exe") or "")[:12]))
'
    ;;
*) echo "usage: $0 look | keygen | env | seal PUBKEY | install NAME TAG SHA256 SEALED [REF] | status | dns [ZONES] | probe NODE | replace OLD NEW [apply] | move NAME FROM TO [apply]"; exit 2 ;;
esac
