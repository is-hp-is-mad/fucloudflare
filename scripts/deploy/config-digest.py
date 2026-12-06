#!/usr/bin/env python3
# On a node, as root: digests of the replicated configuration as this node has it on disk,
# to tell which part differs between nodes whose configuration versions differ. Prints
# names, counts and digests only, never a value.
#   config-digest.py              one line per part of the configuration
#   config-digest.py PART         one line per item of that part (by id or name)
#   config-digest.py PART ID      one line per field of that item
import hashlib, json, sys

PATH = "/var/lib/fucf/state.json"
LOCAL = {"epoch", "local_rev", "gc_floor_rev", "email_destinations_adopted"}

def h(v):
    return hashlib.sha256(json.dumps(v, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()[:10]

def key(i, item):
    if isinstance(item, dict):
        for k in ("id", "name", "host", "hostname", "key"):
            if isinstance(item.get(k), str) and item[k]:
                return item[k]
    return "#%d" % i

def bare(v):
    # the item less when and where it was last written
    return {k: x for k, x in v.items() if k != "sync"} if isinstance(v, dict) else v

with open(PATH) as f:
    data = json.load(f)
part = sys.argv[1] if len(sys.argv) > 1 else None
if part is None:
    for k, v in data.items():
        if k in LOCAL:
            continue
        n = len(v) if isinstance(v, (list, dict)) else 1
        print("%-26s %4d %s" % (k, n, h(v)))
    sys.exit(0)
v = data.get(part)
if len(sys.argv) > 2 and isinstance(v, list):
    for i, item in enumerate(v):
        if key(i, item) == sys.argv[2] and isinstance(item, dict):
            for k in sorted(item):
                print("%-26s %s" % (k, h(item[k])))
    sys.exit(0)
if isinstance(v, list):
    for i, item in sorted(((i, x) for i, x in enumerate(v)), key=lambda p: key(*p)):
        s = item.get("sync", {}) if isinstance(item, dict) else {}
        print("%-34s %s %s %s %s" % (key(i, item)[:34], h(bare(item)), h(item), s.get("node", "")[:8], s.get("updated_ms", "")))
elif isinstance(v, dict):
    for k in sorted(v):
        print("%-34s %s" % (k[:34], h(v[k])))
else:
    print(h(v))
