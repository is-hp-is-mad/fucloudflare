#!/usr/bin/env bash
# Hand one node's Caddy sites to fucf, behind the node's HAProxy, with a backup
# and a one-command rollback. Run as root on the node.
#
#   switch.sh check      what would be imported, and whether this fucf can do it (changes nothing)
#   switch.sh apply      back up, import, switch HAProxy to fucf, stop + disable Caddy, verify
#   switch.sh try        create the rules for a moment and ask fucf directly (HAProxy, Caddy untouched)
#   switch.sh rollback   undo the latest apply (or: bash /root/caddy-swap-<time>/rollback.sh)
#
# Settings (environment, or the flags --caddy-addr --hosts --certs --paths --base):
#   CADDY_ADDR   where HAProxy sends Caddy's traffic now, e.g. 127.0.0.1:8443
#   HOSTS        the names Caddy's site answers, comma separated; set on rules
#                that name no host of their own (a ":8443 { }" site)
#   CERTS        certificate directories Caddy uses, comma separated (copied for
#                fucf with cert-sync.sh, which follows renewals)
#   Left out, the three are read from a one-site Caddyfile: ":PORT" + "bind",
#   "tls CERT KEY" (CERTS: its directory, HOSTS: the names the certificate covers).
#   PATHS        more paths to ask Caddy and fucf for, on every name, before HAProxy
#                moves (comma separated; "/" and a probe path always are)
#   CADDYFILE    default /etc/caddy/Caddyfile
#   BASE         where cert-sync.sh is fetched from (default: master on GitHub)
#
# What it never does: uninstall Caddy, delete its configuration, touch other
# services, reboot. Caddy is only stopped and disabled.
set -euo pipefail
CMD=${1:-check}; [ $# -gt 0 ] && shift
# flags, for consoles that refuse a command starting with VAR=value
while [ $# -gt 0 ]; do
    case $1 in
        --caddy-addr) CADDY_ADDR=$2 ;;
        --hosts) HOSTS=$2 ;;
        --certs) CERTS=$2 ;;
        --paths) PATHS=$2 ;;
        --base) BASE=$2 ;;
        --caddyfile) CADDYFILE=$2 ;;
        *) echo "ERROR: unknown flag $1" >&2; exit 1 ;;
    esac
    shift 2
done
CADDYFILE=${CADDYFILE:-/etc/caddy/Caddyfile}
BASE=${BASE:-https://raw.githubusercontent.com/is-hp-is-mad/fucloudflare/master/scripts/deploy}
ENV=/etc/fucf/fucf.env
HAP=/etc/haproxy/haproxy.cfg
CERTDIR=/etc/fucf/certs
LATEST=/root/caddy-swap-latest
PROBE=/caddy-swap-probe-$RANDOM

die() { echo "ERROR: $*" >&2; exit 1; }
envval() { { grep -E "^$1=" "$ENV" || true; } | tail -1 | cut -d= -f2- | tr -d '"'; }
api() { # method path [body-file]
    local tok; tok=$(envval FUCF_API_TOKEN)
    local listen; listen=$(envval FUCF_API_LISTEN); listen=${listen:-127.0.0.1:8787}
    curl -fsS -X "$1" -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' \
        ${3:+--data-binary @"$3"} "http://$listen/client/v4$2"
}
fucf_exe() { local p; p=$(systemctl show -p MainPID --value fucf); [ "$p" != 0 ] || die "fucf is not running"; echo "/proc/$p/exe"; }
wait_fucf() {
    for _ in $(seq 1 40); do api GET /system >/dev/null 2>&1 && return 0; sleep 1; done
    die "fucf did not come back"
}

[ "$(id -u)" = 0 ] || die "run as root"
[ -r "$ENV" ] || die "no $ENV"

if [ "$CMD" = untry ]; then
    # rules a "try" left behind: every caddy-swap rule but those of the latest apply
    keep=$(cat "$LATEST/rule-ids" 2>/dev/null || true)
    for id in $(api GET /proxy/rules | python3 -c 'import json,sys; print(" ".join(r["id"] for r in json.load(sys.stdin)["result"] if r["name"].startswith("caddy-swap")))'); do
        grep -qx "$id" <<< "$keep" && continue
        api DELETE "/proxy/rules/$id" >/dev/null && echo "rule $id removed"
    done
    exit 0
fi
if [ "$CMD" = rollback ]; then
    [ -e "$LATEST" ] || die "no $LATEST"
    exec bash "$(readlink -f "$LATEST")/rollback.sh"
fi

[ -r "$CADDYFILE" ] || die "no $CADDYFILE"
if [ -z "${CADDY_ADDR:-}" ]; then
    port=$(grep -oE '^\s*:[0-9]+' "$CADDYFILE" | head -1 | tr -d ' :\t' || true)
    bind=$(grep -oE '^\s*bind\s+\S+' "$CADDYFILE" | head -1 | awk '{print $2}' || true)
    [ -n "$port" ] && CADDY_ADDR=${bind:-127.0.0.1}:$port
fi
CERT=$(grep -oE '^\s*tls\s+/\S+' "$CADDYFILE" | head -1 | awk '{print $2}' || true)
[ -z "${CERTS:-}" ] && [ -n "$CERT" ] && CERTS=$(dirname "$CERT" || true)
if [ -z "${HOSTS:-}" ] && [ -n "$CERT" ]; then
    HOSTS=$(openssl x509 -in "$CERT" -noout -ext subjectAltName 2>/dev/null | grep -oE 'DNS:[^, ]+' | cut -d: -f2 | paste -sd, - || true)
fi
: "${CADDY_ADDR:?set CADDY_ADDR}" "${HOSTS:?set HOSTS}" "${CERTS:?set CERTS}"
echo "caddy at $CADDY_ADDR, names $HOSTS, certificates in $CERTS"
NODE=$(envval FUCF_NODE_NAME)
# no FUCF_NODE_NAME: fucf named itself from its edge IP, so ask it
[ -n "$NODE" ] || NODE=$(api GET /nodes | python3 -c 'import json,sys; print(next((n["name"] for n in json.load(sys.stdin)["result"] if n.get("self")), ""))' || true)
[ -n "$NODE" ] || die "cannot tell this node's name: set FUCF_NODE_NAME"
HTTPS=$(envval FUCF_HTTPS_LISTEN); [ -n "$HTTPS" ] || die "FUCF_HTTPS_LISTEN is not set"
PP=$(envval FUCF_PROXY_PROTOCOL)
FIRST_HOST=${HOSTS%%,*}
EXE=$(fucf_exe)
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

# 1. can this fucf hide its own headers and dead upstreams? (shipped with caddy-import's handle_errors)
printf ':1 {\n reverse_proxy 127.0.0.1:9\n handle_errors {\n  respond "" 404\n }\n}\n' > "$TMP/t.caddy"
if ! { "$EXE" caddy-import "$TMP/t.caddy" > "$TMP/t.json" 2>/dev/null && grep -q '"mask_upstream_errors": true' "$TMP/t.json"; }; then
    msg="this fucf build cannot strip its own Server/fucf-ray/x-cache headers or mask dead upstreams yet: upgrade first"
    [ "$CMD" = check ] && echo "NOTE: $msg" || die "$msg"
fi
# ... and match what the Caddyfile matches (expression, vars, header_regexp)?
if grep -qE '^\s*@\S+\s+(expression|vars|vars_regexp)\s|^\s*vars\s' "$CADDYFILE" 2>/dev/null; then
    printf ':1 {\n @m expression {http.request.tls.server_name} == "a.example"\n reverse_proxy @m 127.0.0.1:9\n}\n' > "$TMP/e.caddy"
    if ! { "$EXE" caddy-import "$TMP/e.caddy" > "$TMP/e.json" 2>/dev/null && grep -q '"expression"' "$TMP/e.json"; }; then
        msg="this fucf build has no expression/vars matching, which this Caddyfile uses: upgrade first"
        [ "$CMD" = check ] && echo "NOTE: $msg" || die "$msg"
    fi
fi

# 2. the rules, for this node, with the site's host names
"$EXE" caddy-import "$CADDYFILE" --node "$NODE" > "$TMP/rules.json" 2> "$TMP/warn.txt" || { cat "$TMP/warn.txt"; die "caddy-import failed"; }
HOSTS="$HOSTS" python3 - "$TMP/rules.json" "$TMP" <<'EOF'
import json, os, sys
rules = json.load(open(sys.argv[1]))
hosts = [h.strip() for h in os.environ["HOSTS"].split(",") if h.strip()]
kept = []
for r in rules:
    if not r.get("hosts"):
        r["hosts"] = hosts
    # Caddy's port ("caddy :8443"): HAProxy sends these names to fucf's own HTTPS listener instead
    r.pop("listen_port", None)
    # a site that hides its server hides fucf's stamps too (Caddy never sent them)
    strip = r.get("strip_response_headers", [])
    if any(h.lower() == "server" for h in strip):
        r["strip_response_headers"] = strip + [h for h in ("fucf-ray", "x-cache", "fcf-cache-status") if h not in [x.lower() for x in strip]]
    r["name"] = "caddy-swap " + r.get("name", "")
    # HAProxy only sends HOSTS to Caddy: a site for any other name is never reached
    # through it, and a rule for that name would take it over from fucf's own setup
    other = [h for h in r["hosts"] if h.lower() not in {x.lower() for x in hosts}]
    if other:
        print("  skipped (HAProxy does not send %s to Caddy): %s" % (",".join(other), r["name"]))
        continue
    kept.append(r)
rules = kept
for i, r in enumerate(rules):
    json.dump(r, open(os.path.join(sys.argv[2], "rule-%02d.json" % i), "w"))
print("%d rule(s):" % len(rules))
for r in rules:
    print("  %s hosts=%s prefix=%s upstreams=%s mask=%s%s strip=%s" % (r["name"], ",".join(r["hosts"]), r.get("path_prefix", "/"),
          ",".join(u["url"] for u in r.get("upstreams", [])), r.get("mask_upstream_errors", False),
          " (unreachable only)" if r.get("mask_unreachable") else "", ",".join(r.get("strip_response_headers", []))))
EOF
ls "$TMP"/rule-*.json >/dev/null 2>&1 || die "no rule to create"
echo "caddy-import warnings:"; sed 's/^/  /' "$TMP/warn.txt"
grep -E "^\s*server\s.*\s${CADDY_ADDR//./\\.}(\s|$)" "$HAP" >/dev/null || die "no HAProxy server line sends to $CADDY_ADDR"
echo "HAProxy lines that would point to fucf ($HTTPS):"; grep -nE "\s${CADDY_ADDR//./\\.}(\s|$)" "$HAP" | sed 's/^/  /'
[ "$CMD" = check ] && { echo "check only: nothing changed"; exit 0; }
# every name, "/" and the probe and PATHS: Caddy and fucf must answer alike (no certificate
# check: Caddy may hand one certificate to names it does not cover, behind Cloudflare)
compare_names() {
    local h p c f bad=0 pp=()
    [ "$(envval FUCF_PROXY_PROTOCOL)" = true ] && pp=(--haproxy-protocol)
    IFS=, read -ra NAMES <<< "$HOSTS"; IFS=, read -ra EXTRA <<< "${PATHS:-}"
    for h in "${NAMES[@]}"; do
        for p in / "$PROBE" "${EXTRA[@]}"; do
            [ -n "$p" ] || continue
            c=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 --resolve "$h:${CADDY_ADDR##*:}:127.0.0.1" "https://$h:${CADDY_ADDR##*:}$p" 2>/dev/null) || c=000
            f=$(curl -sk -o /dev/null -D "$TMP/hf" -w '%{http_code}' --max-time 10 "${pp[@]}" --resolve "$h:${HTTPS##*:}:127.0.0.1" "https://$h:${HTTPS##*:}$p" 2>/dev/null) || f=000
            if grep -qiE '^(server: fucf|fucf-ray|x-cache|fcf-cache-status):' "$TMP/hf" 2>/dev/null; then
                echo "  $h$p: caddy $c, fucf $f  <- fucf's own headers are showing"; bad=1
            elif [ "$c" != "$f" ]; then
                echo "  $h$p: caddy $c, fucf $f  <- differs"; bad=1
            else
                echo "  $h$p: caddy $c, fucf $f"
            fi
        done
    done
    return $bad
}
if [ "$CMD" = try ]; then
    # the rules for a moment, asked straight at fucf (no certificate check), then gone again:
    # HAProxy, Caddy and fucf.env stay as they are
    PPARG=(); [ "$(envval FUCF_PROXY_PROTOCOL)" = true ] && PPARG=(--haproxy-protocol)
    ids=()
    trap 'for id in "${ids[@]}"; do api DELETE "/proxy/rules/$id" >/dev/null && echo "rule $id removed"; done; rm -rf "$TMP"' EXIT
    for f in "$TMP"/rule-*.json; do
        id=$(api POST /proxy/rules "$f" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["id"])') || continue
        ids+=("$id")
    done
    # two harmless names nobody uses: one rule for any node, one for a node that calls itself "local"
    for n in any local; do
        nodes='[]'; [ $n = local ] && nodes='["local"]'
        printf '{"name":"caddy-swap try %s","hosts":["caddy-swap-%s.invalid"],"nodes":%s,"respond":{"status":200,"body":"rule %s matched"}}' $n $n "$nodes" $n > "$TMP/t-$n.json"
        id=$(api POST /proxy/rules "$TMP/t-$n.json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["id"])') && ids+=("$id")
    done
    echo "tried rule(s): ${ids[*]}"
    sleep 3
    api GET /proxy/rules | python3 -c 'import json,sys
for r in json.load(sys.stdin)["result"]:
    if r["name"].startswith("caddy-swap"):
        print("  rule", r["name"], r["nodes"], r["hosts"], r["path_prefix"], r.get("strip_response_headers"), r.get("mask_upstream_errors"), r.get("enabled"))'
    for v in --http1.1 --http2; do
        echo "== fucf direct $v"
        curl -sk $v -D - -o "$TMP/b" --max-time 10 "${PPARG[@]}" --resolve "$FIRST_HOST:${HTTPS##*:}:127.0.0.1" "https://$FIRST_HOST:${HTTPS##*:}$PROBE" | tr -d '\r'
        { grep -oE '<h1[^>]*>[^<]*|<p[^>]*>[^<]{0,120}' "$TMP/b" || head -c 120 "$TMP/b"; } | head -4; echo
    done
    echo "== every name, Caddy vs fucf"
    compare_names || echo "DIFFERENT: apply would stop here and roll back"
    for n in any local; do
        echo "== caddy-swap-$n.invalid: $(curl -sk --max-time 10 "${PPARG[@]}" --resolve "caddy-swap-$n.invalid:${HTTPS##*:}:127.0.0.1" "https://caddy-swap-$n.invalid:${HTTPS##*:}/" | head -c 200)"
    done
    exit 0
fi
[ "$CMD" = apply ] || die "unknown command $CMD"

# 3. backup + rollback script
B=/root/caddy-swap-$(date +%Y%m%d-%H%M%S); mkdir -p "$B"; chmod 700 "$B"
cp -a "$(dirname "$CADDYFILE")" "$B/caddy"; cp -a "$HAP" "$B/haproxy.cfg"; cp -a "$ENV" "$B/fucf.env"
systemctl cat caddy fucf haproxy > "$B/units.txt" 2>/dev/null || true
for d in /etc/systemd/system/caddy.service.d /etc/systemd/system/fucf.service.d; do [ -d "$d" ] && cp -a "$d" "$B/"; done
: > "$B/rule-ids"
cat > "$B/rollback.sh" <<EOF
#!/usr/bin/env bash
# Undo caddy-swap from $B: HAProxy and fucf.env as they were, the imported rules gone, Caddy running again.
set -u
cp -a "$B/haproxy.cfg" "$HAP" && haproxy -c -f "$HAP" >/dev/null && systemctl reload haproxy
systemctl enable --now caddy
TOK=\$(grep -E '^FUCF_API_TOKEN=' "$B/fucf.env" | cut -d= -f2- | tr -d '"')
API=\$(grep -E '^FUCF_API_LISTEN=' "$B/fucf.env" | cut -d= -f2- | tr -d '"'); API=\${API:-127.0.0.1:8787}
while read -r id; do [ -n "\$id" ] && curl -fsS -X DELETE -H "Authorization: Bearer \$TOK" "http://\$API/client/v4/proxy/rules/\$id" >/dev/null && echo "rule \$id removed"; done < "$B/rule-ids"
if ! cmp -s "$B/fucf.env" "$ENV"; then cp -a "$B/fucf.env" "$ENV"; systemctl restart fucf; fi
echo "rolled back: caddy \$(systemctl is-active caddy), haproxy \$(systemctl is-active haproxy), fucf \$(systemctl is-active fucf)"
EOF
chmod 700 "$B/rollback.sh"; ln -sfn "$B" "$LATEST"
echo "backup: $B   rollback: bash $B/rollback.sh"
fail() { echo "FAILED: $*: rolling back" >&2; bash "$B/rollback.sh"; exit 1; }

# 4. certificates where fucf (an unprivileged user) can read them, following renewals
curl -fsSL "$BASE/cert-sync.sh" -o "$TMP/cert-sync.sh" || fail "fetching cert-sync.sh"
bash "$TMP/cert-sync.sh" install ${CERTS//,/ } || fail "cert-sync"
CUR=$(envval FUCF_TLS_CERT_DIR)
if [ -z "$CUR" ]; then
    echo "FUCF_TLS_CERT_DIR=$CERTDIR" >> "$ENV"
elif [[ ",$CUR," != *",$CERTDIR,"* ]]; then
    sed -i "s#^FUCF_TLS_CERT_DIR=.*#FUCF_TLS_CERT_DIR=$CUR,$CERTDIR#" "$ENV"
fi
if ! cmp -s "$B/fucf.env" "$ENV"; then systemctl restart fucf; fi
wait_fucf

# 5. the rules
for f in "$TMP"/rule-*.json; do
    id=$(api POST /proxy/rules "$f" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["id"])') || fail "creating $(basename "$f")"
    echo "$id" >> "$B/rule-ids"
done
echo "created $(wc -l < "$B/rule-ids") rule(s)"
sleep 2

LEAK='^(server: fucf|fucf-ray|x-cache|fcf-cache-status):'
probe() { # label port [extra curl args]: the certificate must verify (no -k), no fucf header; prints the status
    local label=$1 port=$2; shift 2
    local code
    code=$(curl -sS -o /dev/null -D "$TMP/h" -w '%{http_code}' --max-time 10 --resolve "$FIRST_HOST:$port:127.0.0.1" "$@" "https://$FIRST_HOST:$port$PROBE" 2>/dev/null) || code=000
    echo "$label: $code $(grep -iE '^(server|fucf-ray|x-cache|fcf-cache-status|alt-svc):' "$TMP/h" 2>/dev/null | tr -d '\r' | tr '\n' ' ')" >&2
    grep -qiE "$LEAK" "$TMP/h" 2>/dev/null && code=leak
    echo "$code"
}
public() { # from outside, by the name's public DNS (Cloudflare, if proxied): the status, or "leak"
    local code
    code=$(curl -sS -o /dev/null -D "$TMP/p" -w '%{http_code}' --max-time 15 "https://$FIRST_HOST$PROBE" 2>/dev/null) || code=000
    echo "public     : $code $(grep -iE '^(server|fucf-ray|x-cache|fcf-cache-status):' "$TMP/p" 2>/dev/null | tr -d '\r' | tr '\n' ' ')" >&2
    grep -qiE "$LEAK" "$TMP/p" 2>/dev/null && code=leak
    echo "$code"
}
same() { # label before after: an answer that worked before must still work, the same way
    [ "$3" = leak ] && fail "$1: fucf's own headers are showing"
    [ "$2" = 000 ] && return 0
    [ "$2" = "$3" ] || fail "$1: was $2, now $3"
}
L0=$(probe "local :443 before" 443); P0=$(public)
C0=$(probe "caddy direct" "${CADDY_ADDR##*:}")
PPARG=(); [ "$PP" = true ] && PPARG=(--haproxy-protocol)
F0=$(probe "fucf direct " "${HTTPS##*:}" "${PPARG[@]}")
[ "$F0" = leak ] && fail "fucf direct: its own headers are showing"
[ "$F0" = 000 ] && fail "fucf does not answer $FIRST_HOST with a valid certificate"
[ "$C0" = 000 ] || [ "$C0" = "$F0" ] || fail "fucf answers $F0 where Caddy answers $C0"
compare_names || fail "fucf and Caddy answer differently"

# 6. HAProxy: Caddy's server lines to fucf
SP=""; [ "$PP" = true ] && SP=" send-proxy"
python3 - "$HAP" "$CADDY_ADDR" "$HTTPS" "$SP" <<'EOF' || fail "rewriting haproxy.cfg"
import re, sys
path, old, new, sp = sys.argv[1:5]
out = []
for line in open(path):
    if re.match(r"\s*server\s", line) and re.search(r"\s" + re.escape(old) + r"(\s|$)", line):
        line = re.sub(r"(\s)" + re.escape(old) + r"(?=\s|$)", r"\g<1>" + new, line)
        if sp and "send-proxy" not in line:
            line = line.rstrip("\n") + sp + "\n"
    out.append(line)
open(path, "w").write("".join(out))
EOF
haproxy -c -f "$HAP" >/dev/null || fail "haproxy -c"
systemctl reload haproxy; sleep 2
same "local :443" "$L0" "$(probe "local :443 via fucf" 443)"
same "public" "$P0" "$(public)"

# 7. Caddy off (not removed), then once more
systemctl stop caddy; systemctl disable caddy 2>/dev/null || true; sleep 1
same "local :443" "$L0" "$(probe "local :443, caddy off" 443)"
same "public" "$P0" "$(public)"
echo "fucf log since the switch:"; journalctl -u fucf --since "-3 min" --no-pager 2>/dev/null | grep -iE 'error|warn|panic' | tail -15 || true
echo "DONE on $NODE: Caddy stopped + disabled (still installed).  rollback: bash $B/rollback.sh"
