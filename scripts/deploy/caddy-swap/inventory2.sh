#!/usr/bin/env bash
# Read-only follow-up: fucf's own node name, Caddy inside Docker, certificate files Caddy uses.
set -u
. /etc/fucf/fucf.env
curl -fsS -m 5 -K <(printf 'header = "Authorization: Bearer %s"\n' "$FUCF_API_TOKEN") http://127.0.0.1:8787/client/v4/system |
  python3 -c 'import sys,json; r=json.load(sys.stdin)["result"]; print("fucf node", r.get("node"), r.get("role"), (r.get("exe") or "")[:12])'
curl -fsS -m 5 -K <(printf 'header = "Authorization: Bearer %s"\n' "$FUCF_API_TOKEN") http://127.0.0.1:8787/client/v4/proxy/rules |
  python3 -c 'import sys,json; r=json.load(sys.stdin)["result"]; print("proxy rules:", len(r)); [print(" ", x.get("name"), x.get("nodes"), x.get("hosts"), x.get("listen_port"), x.get("enabled")) for x in r]'
for c in $(docker ps --format '{{.Names}}' 2>/dev/null); do
  img=$(docker inspect -f '{{.Config.Image}}' "$c")
  case "$img" in caddy*|*/caddy*) ;; *) continue;; esac
  echo "=== container $c ($img)"
  docker inspect -f '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{"\n"}}{{end}}' "$c"
  docker inspect -f '{{json .NetworkSettings.Networks}}' "$c" | python3 -c 'import sys,json; print("networks:", list(json.load(sys.stdin)))'
  docker exec "$c" cat /etc/caddy/Caddyfile 2>&1
done
for d in /etc/xray-certs /etc/letsencrypt/live; do [ -d $d ] && { echo "=== $d"; ls -l $d; }; done
for f in /etc/letsencrypt/live/*/cert.pem /etc/xray-certs/fullchain.pem; do
  [ -f "$f" ] && echo "$f: $(openssl x509 -in $f -noout -enddate -ext subjectAltName 2>/dev/null | tr '\n' ' ')"
done
ls /etc/letsencrypt/renewal 2>/dev/null && grep -h -E 'authenticator|webroot_path|post_hook|deploy_hook' /etc/letsencrypt/renewal/*.conf 2>/dev/null
systemctl list-timers --all 2>/dev/null | grep -iE 'certbot|acme|cert' 
crontab -l 2>/dev/null | grep -iE 'acme|cert'
grep -c . /var/lib/fucf/domains.lst 2>/dev/null; grep -E 'yifeng' /var/lib/fucf/domains.lst 2>/dev/null | head
echo "=== end"
