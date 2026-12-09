#!/usr/bin/env bash
# On a node, as root. Takes one node of the fleet out of service before it is shut down.
#   node-drain.sh check NODE        read-only: whether NODE is answered in DNS, and the KV namespaces
#                                   and D1 databases whose writes go to NODE
#   node-drain.sh drain NODE TO     stop answering NODE in DNS (the node's "enabled": false), then move
#                                   every KV/D1 primary on NODE to the full node TO. D1 moves without
#                                   force: NODE hands over what it has, so no answered write is lost.
#                                   Stops at the first move that fails.
#   node-drain.sh undrain NODE      answer NODE in DNS again (primaries stay where they are)
# Leaves /etc/fucf/fucf.env, the unit and every other node's settings alone.
set -euo pipefail
trap 'echo "exit $?"' EXIT
[ "$(id -u)" = 0 ] || { echo "!!!! run as root"; exit 5; }
. /etc/fucf/fucf.env
api() { curl -fsS -m 30 -K <(printf 'header = "Authorization: Bearer %s"\n' "$FUCF_API_TOKEN") -H 'content-type: application/json' "${@:2}" "http://127.0.0.1:8787/client/v4$1"; }

node=$(printf '%s' "${2:-}" | tr 'A-Z' 'a-z')
[ -n "$node" ] || { echo "usage: $0 check NODE | drain NODE TO | undrain NODE"; exit 2; }

node_id() {
    api /nodes | python3 -c '
import sys, json
want = sys.argv[1]
for n in json.load(sys.stdin)["result"]:
    if n.get("name", "").lower() == want:
        print(n["id"]); break
' "$1"
}

# "kv ID TITLE" / "d1 ID NAME" for each namespace and database whose primary is $1
on_node() {
    { api /kv/namespaces | python3 -c '
import sys, json
for ns in json.load(sys.stdin)["result"]:
    p = ns.get("primary") or {}
    if (p.get("node") or "").lower() == sys.argv[1]:
        print("kv", ns["id"], ns.get("title", ""))
' "$1"; api /d1/database | python3 -c '
import sys, json
for db in json.load(sys.stdin)["result"]:
    p = db.get("primary") or {}
    if (p.get("node") or "").lower() == sys.argv[1]:
        print("d1", db.get("uuid") or db.get("id"), db.get("name", ""))
' "$1"; }
}

check() {
    api /nodes | python3 -c '
import sys, json
for n in json.load(sys.stdin)["result"]:
    print("node %-5s %-10s %-8s healthy=%s" % (n.get("name"), n.get("role") or "full", "enabled" if n.get("enabled", True) else "DISABLED", n.get("healthy")))
'
    local list; list=$(on_node "$1")
    echo "primaries on $1: $(printf '%s' "$list" | grep -c . || true)"
    [ -z "$list" ] || printf '%s\n' "$list" | sed 's/^/  /'
    api /system | python3 -c '
import sys, json
r = json.load(sys.stdin)["result"]
print("this node %s, durability %s" % (r.get("node"), json.dumps(r.get("durability"))))
'
}

case "${1:-}" in
check) check "$node" ;;
drain)
    to=$(printf '%s' "${3:-}" | tr 'A-Z' 'a-z')
    [ -n "$to" ] && [ "$to" != "$node" ] || { echo "usage: $0 drain NODE TO"; exit 2; }
    id=$(node_id "$node"); [ -n "$id" ] || { echo "!!!! no node named $node"; exit 3; }
    api "/nodes/$id" -X PATCH -d '{"enabled":false}' > /dev/null && echo "$node: no longer answered in DNS"
    on_node "$node" | while read -r kind id rest; do
        if [ "$kind" = kv ]; then path="/kv/namespaces/$id/primary"; else path="/d1/database/$id/primary"; fi
        api "$path" -X PUT -d "{\"node\":\"$to\"}" > /dev/null || { echo "!!!! moving $kind $id ($rest) failed: stopped"; exit 7; }
        echo "moved $kind $id ($rest) -> $to"
    done
    check "$node"
    ;;
undrain)
    id=$(node_id "$node"); [ -n "$id" ] || { echo "!!!! no node named $node"; exit 3; }
    api "/nodes/$id" -X PATCH -d '{"enabled":true}' > /dev/null && echo "$node: answered in DNS again"
    ;;
*) echo "usage: $0 check NODE | drain NODE TO | undrain NODE"; exit 2 ;;
esac
