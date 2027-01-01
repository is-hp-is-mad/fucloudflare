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
#   CADDY_CONTAINER  Caddy runs in this Docker container, not as the caddy service
#                (--caddy-container): its Caddyfile is read from its mount, it is
#                stopped with its restart policy set to "no" (put back on rollback),
#                file_server roots are its mounts' host directories, bound read-only
#                into fucf (a systemd drop-in, fucf.service.d/caddy-swap.conf),
#                one-word upstreams are Docker names (FUCF_DOCKER_SOCKET, group
#                docker), and if it published port 80, HAProxy takes port 80 over
#                for fucf's HTTP listener once it is stopped
#   ACME_WEBROOT a directory acme.sh (or another client) writes HTTP-01 answers
#                into (--acme-webroot): fucf serves it on every name, as Caddy did
#   ADOPT        (--adopt, no value) the rules are made elsewhere, not here: an
#                accelerate node's store is read-only, so import the Caddyfile for
#                this node on a peer (panel: 反向代理 > 导入 Caddyfile, nodes = this
#                node, file roots as "check" prints them) and apply waits for those
#                rules to reach this node instead of creating its own. Rollback
#                leaves them in place (harmless once HAProxy sends the names back
#                to Caddy): remove them on a peer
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
        --caddy-container) CADDY_CONTAINER=$2 ;;
        --acme-webroot) ACME_WEBROOT=$2 ;;
        --adopt) ADOPT=1; shift; continue ;;
        *) echo "ERROR: unknown flag $1" >&2; exit 1 ;;
    esac
    shift 2
done
CADDY_CONTAINER=${CADDY_CONTAINER:-}
ACME_WEBROOT=${ACME_WEBROOT:-}
ADOPT=${ADOPT:-}
DROPIN=/etc/systemd/system/fucf.service.d/caddy-swap.conf
SRV=/srv/fucf/caddy-swap
if [ -n "$CADDY_CONTAINER" ] && [ -z "${CADDYFILE:-}" ]; then
    CADDYFILE=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/etc/caddy/Caddyfile"}}{{.Source}}{{end}}{{end}}' "$CADDY_CONTAINER" 2>/dev/null || true)
fi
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
    curl -fsS -X "$1" -K <(printf 'header = "Authorization: Bearer %s"\n' "$tok") -H 'Content-Type: application/json' \
        ${3:+--data-binary @"$3"} "http://$listen/client/v4$2"
}
envadd() { # KEY VALUE: VALUE joins the comma separated list KEY in fucf.env
    local cur; cur=$(envval "$1")
    if [ -z "$cur" ]; then echo "$1=$2" >> "$ENV"
    elif [[ ",$cur," != *",$2,"* ]]; then sed -i "s#^$1=.*#$1=$cur,$2#" "$ENV"; fi
}
envset() { # KEY VALUE
    if grep -qE "^$1=" "$ENV"; then sed -i "s#^$1=.*#$1=$2#" "$ENV"; else echo "$1=$2" >> "$ENV"; fi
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
CERT=""
# (a container's "tls /path" is a path inside it: give --hosts and --certs instead)
[ -z "$CADDY_CONTAINER" ] && CERT=$(grep -oE '^\s*tls\s+/\S+' "$CADDYFILE" | head -1 | awk '{print $2}' || true)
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
MOUNTS=""
[ -n "$CADDY_CONTAINER" ] && MOUNTS=$(docker inspect -f '{{range .Mounts}}{{.Source}}={{.Destination}}{{println}}{{end}}' "$CADDY_CONTAINER")
HOSTS="$HOSTS" MOUNTS="$MOUNTS" SRV="$SRV" python3 - "$TMP/rules.json" "$TMP" <<'EOF'
import json, os, re, sys
rules = json.load(open(sys.argv[1]))
hosts = [h.strip() for h in os.environ["HOSTS"].split(",") if h.strip()]
# Caddy in a container: its paths are its mounts' host directories
mounts = [m.split("=", 1) for m in os.environ.get("MOUNTS", "").splitlines() if "=" in m]
binds = {}  # host directory -> where fucf sees it
def host_dir(path):
    for src, dst in sorted(mounts, key=lambda m: -len(m[1])):
        if path == dst or path.startswith(dst.rstrip("/") + "/"):
            return src + path[len(dst):]
    return None
docker_names = set()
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
    if mounts and r.get("file_root"):
        src = host_dir(r["file_root"])
        if src is None:
            print("  skipped (%s is no mount of the container): %s" % (r["file_root"], r["name"]))
            continue
        r["file_root"] = binds.setdefault(src, "%s/%d" % (os.environ["SRV"], len(binds)))
    for u in r.get("upstreams", []):
        h = re.sub(r"^[a-z0-9+]+://", "", u["url"]).split("/")[0].rsplit(":", 1)[0]
        if mounts and h and "." not in h and ":" not in h and h != "localhost":
            docker_names.add(h)
    kept.append(r)
rules = kept
for i, r in enumerate(rules):
    json.dump(r, open(os.path.join(sys.argv[2], "rule-%02d.json" % i), "w"))
with open(os.path.join(sys.argv[2], "binds"), "w") as f:
    for src, dst in binds.items():
        f.write("%s:%s\n" % (src, dst))
if docker_names:
    open(os.path.join(sys.argv[2], "docker-names"), "w").write(" ".join(sorted(docker_names)) + "\n")
print("%d rule(s):" % len(rules))
for r in rules:
    print("  %s hosts=%s prefix=%s upstreams=%s%s mask=%s%s strip=%s" % (r["name"], ",".join(r["hosts"]), r.get("path_prefix", "/"),
          ",".join(u["url"] for u in r.get("upstreams", [])), " root=" + r["file_root"] if r.get("file_root") else "", r.get("mask_upstream_errors", False),
          " (unreachable only)" if r.get("mask_unreachable") else "", ",".join(r.get("strip_response_headers", []))))
EOF
ls "$TMP"/rule-*.json >/dev/null 2>&1 || die "no rule to create"
echo "caddy-import warnings:"; sed 's/^/  /' "$TMP/warn.txt"
if [ -n "$CADDY_CONTAINER" ]; then
    echo "container $CADDY_CONTAINER (restart policy $(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$CADDY_CONTAINER"))"
    [ -s "$TMP/binds" ] && { echo "directories bound read-only into fucf:"; sed 's/^/  /' "$TMP/binds"; }
    [ -s "$TMP/docker-names" ] && echo "Docker names fucf resolves (FUCF_DOCKER_SOCKET): $(cat "$TMP/docker-names")"
    P80=$(docker port "$CADDY_CONTAINER" 80/tcp 2>/dev/null | head -1 || true)
    [ -n "$P80" ] && echo "port 80 ($P80): HAProxy takes it over for fucf's $(envval FUCF_HTTP_LISTEN) once the container is stopped"
fi
[ -n "$ACME_WEBROOT" ] && echo "ACME webroot $ACME_WEBROOT: served by fucf on every name"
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
                if [ "$c" = "$f" ] && [ "${c:0:1}" = 5 ]; then
                    # a backend that is not running: fucf's own error page (which the rule's
                    # header stripping does not reach yet) until it is up, so not a failure
                    echo "  $h$p: caddy $c, fucf $f  <- backend down on both: fucf's own error page until it is up"
                else
                    echo "  $h$p: caddy $c, fucf $f  <- fucf's own headers are showing"; bad=1
                fi
            elif [ "$c" != "$f" ] && ! { [ "${c:0:1}" = 5 ] && [ "${f:0:1}" = 5 ]; }; then
                # (both failing alike, e.g. a backend that is not running, counts as the same)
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
if [ -n "$CADDY_CONTAINER" ]; then
    POLICY=$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$CADDY_CONTAINER")
    START_CADDY="docker update --restart=${POLICY:-no} $CADDY_CONTAINER >/dev/null; docker start $CADDY_CONTAINER >/dev/null"
    CADDY_STATE="\$(docker inspect -f '{{.State.Status}}' $CADDY_CONTAINER)"
else
    START_CADDY="systemctl enable --now caddy"
    CADDY_STATE="\$(systemctl is-active caddy)"
fi
[ -e "$DROPIN" ] && DROPIN_UNDO="" || DROPIN_UNDO="[ -e $DROPIN ] && { rm -f $DROPIN; systemctl daemon-reload; systemctl restart fucf; }"
cat > "$B/rollback.sh" <<EOF
#!/usr/bin/env bash
# Undo caddy-swap from $B: HAProxy and fucf.env as they were, the imported rules gone, Caddy running again.
set -u
cp -a "$B/haproxy.cfg" "$HAP" && haproxy -c -f "$HAP" >/dev/null && systemctl reload haproxy && sleep 1
$START_CADDY
TOK=\$(grep -E '^FUCF_API_TOKEN=' "$B/fucf.env" | cut -d= -f2- | tr -d '"')
API=\$(grep -E '^FUCF_API_LISTEN=' "$B/fucf.env" | cut -d= -f2- | tr -d '"'); API=\${API:-127.0.0.1:8787}
[ -s "$B/adopted-ids" ] && echo "the rule(s) imported on a peer for $NODE stay: remove them there (ids in $B/adopted-ids)"
while read -r id; do [ -n "\$id" ] && curl -fsS -X DELETE -K <(printf 'header = "Authorization: Bearer %s"\n' "\$TOK") "http://\$API/client/v4/proxy/rules/\$id" >/dev/null && echo "rule \$id removed"; done < "$B/rule-ids"
if ! cmp -s "$B/fucf.env" "$ENV"; then cp -a "$B/fucf.env" "$ENV"; systemctl restart fucf; fi
$DROPIN_UNDO
echo "rolled back: caddy $CADDY_STATE, haproxy \$(systemctl is-active haproxy), fucf \$(systemctl is-active fucf)"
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
# Caddy's directories, Docker names and ACME answers, where fucf (ProtectHome=) can reach them
RELOAD=""
if [ -s "$TMP/binds" ] || [ -s "$TMP/docker-names" ] || [ -n "$ACME_WEBROOT" ]; then
    mkdir -p "$(dirname "$DROPIN")"
    {
        echo "# caddy-swap $B: Caddy's directories for fucf, read-only (rollback removes this file)"
        echo "[Service]"
        while IFS= read -r b; do [ -n "$b" ] && echo "BindReadOnlyPaths=$b"; done < "$TMP/binds"
        [ -n "$ACME_WEBROOT" ] && echo "BindReadOnlyPaths=$ACME_WEBROOT:$SRV/acme"
        [ -s "$TMP/docker-names" ] && echo "SupplementaryGroups=docker"
    } > "$DROPIN"
    [ -s "$TMP/binds" ] && envadd FUCF_FILE_ROOT_ALLOW "$SRV"
    [ -s "$TMP/docker-names" ] && envset FUCF_DOCKER_SOCKET /var/run/docker.sock
    [ -n "$ACME_WEBROOT" ] && envset FUCF_ACME_WEBROOT "$SRV/acme"
    systemctl daemon-reload; RELOAD=1
fi
if [ -n "$RELOAD" ] || ! cmp -s "$B/fucf.env" "$ENV"; then systemctl restart fucf; fi
wait_fucf

# 5. the rules
if [ -n "$ADOPT" ]; then
    # made on a peer (this store is read-only), perhaps by another build's importer, so
    # not matched one for one: every rule here for $NODE on these names (file roots among
    # the directories bound above), as long as each name has one; the comparison with
    # Caddy below then decides, as for rules made here
    for _ in $(seq 1 60); do
        api GET /proxy/rules > "$TMP/store.json" 2>/dev/null && HOSTS="$HOSTS" SRV="$SRV" python3 - "$TMP" "$NODE" > "$B/adopted-ids" <<'EOF' && break
import glob, json, os, sys
tmp, node = sys.argv[1], sys.argv[2]
hosts = {h.strip().lower() for h in os.environ["HOSTS"].split(",") if h.strip()}
srv = os.environ["SRV"].rstrip("/") + "/"
want = set()
for f in glob.glob(os.path.join(tmp, "rule-*.json")):
    want |= {h.lower() for h in json.load(open(f)).get("hosts", [])}
ids, got = [], set()
for r in json.load(open(os.path.join(tmp, "store.json")))["result"]:
    rh = {h.lower() for h in r.get("hosts") or []}
    if node not in (r.get("nodes") or []) or not r.get("enabled", True) or not rh or not rh <= hosts:
        continue
    if r.get("file_root") and not (r["file_root"] + "/").startswith(srv):
        print("rule %s: file root %s is not under %s" % (r["name"], r["file_root"], srv), file=sys.stderr)
        sys.exit(1)
    ids.append(r["id"]); got |= rh
missing = want - got
if missing:
    print("no rule yet for " + ",".join(sorted(missing)), file=sys.stderr)
    sys.exit(1)
print("\n".join(ids))
EOF
        sleep 2
    done
    [ -s "$B/adopted-ids" ] || fail "the rules imported on a peer have not reached $NODE, or some name has none (file roots under $SRV, as check prints them)"
    echo "adopted $(grep -c . "$B/adopted-ids") rule(s) imported on a peer (this Caddyfile makes $(ls "$TMP"/rule-*.json | wc -l))"
else
for f in "$TMP"/rule-*.json; do
    id=$(api POST /proxy/rules "$f" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["id"])') || fail "creating $(basename "$f")"
    echo "$id" >> "$B/rule-ids"
done
echo "created $(wc -l < "$B/rule-ids") rule(s)"
fi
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
H0=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --resolve "$FIRST_HOST:80:127.0.0.1" "http://$FIRST_HOST$PROBE" 2>/dev/null) || H0=000
if [ -n "$CADDY_CONTAINER" ]; then
    P80=$(docker port "$CADDY_CONTAINER" 80/tcp 2>/dev/null | head -1 || true)
    docker update --restart=no "$CADDY_CONTAINER" >/dev/null; docker stop "$CADDY_CONTAINER" >/dev/null || fail "docker stop"
    # its port 80 now free: HAProxy hands it to fucf's HTTP listener, as 443 (the same PROXY header)
    HTTP=$(envval FUCF_HTTP_LISTEN)
    if [ -n "$P80" ] && [ -n "$HTTP" ] && [ "${HTTP##*:}" != 80 ]; then
        printf '\n# caddy-swap %s: port 80, which Caddy published, to fucf\nfrontend caddy_swap_http\n    mode tcp\n    bind :::80 v4v6\n    default_backend caddy_swap_fucf_http\nbackend caddy_swap_fucf_http\n    mode tcp\n    server fucf_http %s%s\n' "$B" "$HTTP" "$SP" >> "$HAP"
        haproxy -c -f "$HAP" >/dev/null || fail "haproxy -c (port 80)"
        systemctl reload haproxy; sleep 2
    fi
else
    systemctl stop caddy; systemctl disable caddy 2>/dev/null || true
fi
sleep 1
same "local :443" "$L0" "$(probe "local :443, caddy off" 443)"
same "public" "$P0" "$(public)"
H1=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --resolve "$FIRST_HOST:80:127.0.0.1" "http://$FIRST_HOST$PROBE" 2>/dev/null) || H1=000
echo "local :80: before $H0, now $H1"
[ "$H0" = 000 ] || [ "$H1" != 000 ] || fail "nothing answers on port 80 any more"
echo "fucf log since the switch:"; journalctl -u fucf --since "-3 min" --no-pager 2>/dev/null | grep -iE 'error|warn|panic' | tail -15 || true
echo "DONE on $NODE: Caddy stopped + disabled (still installed).  rollback: bash $B/rollback.sh"
