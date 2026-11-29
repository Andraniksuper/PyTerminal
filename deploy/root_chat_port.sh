#!/bin/bash
# Run this ONCE as root on the VPS after updating to the version that has its own messenger port (chat_port, default 2381):
#   sudo bash deploy/root_chat_port.sh
# It adds  location /federation/ { proxy_pass http://127.0.0.1:2381; ... }  in front of every  location / {  of the nginx
# site (certbot's HTTPS block too), tests the configuration, reloads nginx, and puts the old file back if the test fails.
# Port 2381 stays on 127.0.0.1 (no firewall change). Afterwards: boot seal (as claude), restart the terminalos service.
set -euo pipefail
SITE=/etc/nginx/sites-available/pyterminal
[ "$(id -u)" = 0 ] || { echo "run as root (sudo bash $0)"; exit 1; }
[ -f "$SITE" ] || { echo "$SITE not found"; exit 1; }
if grep -q "location /federation/" "$SITE"; then echo "already configured"; exit 0; fi
cp "$SITE" "$SITE.bak-chatport"
python3 - "$SITE" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
block = """    location /federation/ {
        proxy_pass http://127.0.0.1:2381;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_read_timeout 30s;
        proxy_send_timeout 30s;
        client_max_body_size 32k;
        limit_except GET POST { deny all; }
    }

"""
n = s.count("    location / {")
if n == 0:
    sys.exit("no 'location / {' found")
open(p, "w").write(s.replace("    location / {", block + "    location / {"))
print("added the messenger location to %d server block(s)" % n)
PY
if nginx -t; then
    systemctl reload nginx
    echo "nginx reloaded"
else
    cp "$SITE.bak-chatport" "$SITE"
    echo "nginx test failed: the old configuration was put back"
    exit 1
fi
