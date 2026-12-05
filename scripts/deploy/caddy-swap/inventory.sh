#!/usr/bin/env bash
# Read-only: what serves HTTP(S) on this node (Caddy, HAProxy, Docker, fucf). Run as root.
# Prints no secrets from /etc/fucf/fucf.env (only the names of its settings and a few listen values).
set -u
echo "=== host $(hostname) $(date -u +%FT%TZ)"
E=/etc/fucf/fucf.env
if [ -r $E ]; then
  echo "node=$(grep -E '^FUCF_NODE_NAME=' $E | cut -d= -f2) role=$(grep -E '^FUCF_ROLE=' $E | cut -d= -f2)"
  echo "env keys: $(grep -oE '^[A-Z0-9_]+' $E | tr '\n' ' ')"
  grep -E '^FUCF_(HTTP_LISTEN|HTTPS_LISTEN|HTTP3_LISTEN|PROXY_LISTEN|PROXY_TLS_LISTEN|PROXY_H3_LISTEN|PROXY_PROTOCOL|H3_FRONT_LISTEN|TLS_CERT_DIR|TLS_DEFAULT_SNI|FILE_ROOT_ALLOW|PROXY_LOG_DIR|DOCKER_SOCKET|TLS_PASSTHROUGH|QUIC_FALLBACK[A-Z_]*)=' $E
fi
echo "fucf sha: $(sha256sum /usr/local/bin/fucf 2>/dev/null | cut -c1-12)"
ls /etc/systemd/system/fucf.service.d/ 2>/dev/null && cat /etc/systemd/system/fucf.service.d/*.conf 2>/dev/null
for s in fucf caddy haproxy nginx docker apache2 hy2-front hysteria-server xray sing-box; do
  st=$(systemctl is-active $s 2>/dev/null); en=$(systemctl is-enabled $s 2>/dev/null)
  [ "$st" = inactive ] && [ -z "$en" -o "$en" = "not-found" ] && continue
  echo "svc $s: $st / $en"
done
echo "=== listeners"
ss -Hltnp 2>/dev/null | awk '{print "tcp",$4,$6}' | sort -u
ss -Hlunp 2>/dev/null | awk '{print "udp",$4,$6}' | grep -E ':(443|80|8443|5353) ' | sort -u
for f in /etc/caddy/Caddyfile /etc/caddy/*.caddy /etc/caddy/conf.d/* ; do
  [ -f "$f" ] || continue; echo "=== $f"; cat "$f"
done
if systemctl cat caddy >/dev/null 2>&1; then echo "=== caddy unit"; systemctl cat caddy | grep -E 'ExecStart|User|EnvironmentFile|^# /'; fi
[ -f /etc/haproxy/haproxy.cfg ] && { echo "=== haproxy.cfg"; grep -vE '^\s*(#|$)' /etc/haproxy/haproxy.cfg; }
if command -v docker >/dev/null; then echo "=== docker"; docker ps --format '{{.Names}} {{.Image}} {{.Ports}}' 2>&1 | head -30; fi
echo "=== end"
