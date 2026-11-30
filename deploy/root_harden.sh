#!/bin/bash
# Run ONCE as root on the VPS (a live check found these gaps on the public site):
#   sudo bash deploy/root_harden.sh
# It (1) adds  Strict-Transport-Security  to the HTTPS server block of the nginx site (the header was missing there),
# (2) turns off the nginx version in headers (server_tokens off), (3) adds a catch-all server that answers 444 for any Host that is
# not this site (HTTPS: with Ubuntu's snakeoil certificate when it exists), so the app is only served under its own name. It tests the configuration, reloads nginx and puts the old file
# back if the test fails. It does NOT touch SSH: see the note at the end.
set -euo pipefail
SITE=/etc/nginx/sites-available/pyterminal
CONF=/etc/nginx/conf.d/00-pyterminal-hardening.conf
[ "$(id -u)" = 0 ] || { echo "run as root (sudo bash $0)"; exit 1; }
[ -f "$SITE" ] || { echo "$SITE not found"; exit 1; }
cp "$SITE" "$SITE.bak-harden"
[ -f "$CONF" ] && cp "$CONF" "$CONF.bak-harden" || true
python3 - "$SITE" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p).read()
hsts = '    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n'
out, i = [], 0
blocks = re.split(r"(?m)^(?=server \{)", s)
for b in blocks:
    if b.startswith("server {") and re.search(r"listen\s+(\[::\]:)?443", b) and "Strict-Transport-Security" not in b:
        b = re.sub(r"(server_name[^\n]*\n)", lambda m: m.group(1) + hsts, b, count=1)
        i += 1
    out.append(b)
open(p, "w").write("".join(out))
print("HSTS added to %d HTTPS server block(s)" % i)
PY
{
    echo "# written by deploy/root_harden.sh"
    echo "server_tokens off;"
    echo "server { listen 80 default_server; listen [::]:80 default_server; server_name _; return 444; }"
    # unknown names on HTTPS: needs some certificate to answer the handshake; Ubuntu's snakeoil one is fine (nobody trusts it)
    if [ -f /etc/ssl/certs/ssl-cert-snakeoil.pem ] && [ -f /etc/ssl/private/ssl-cert-snakeoil.key ]; then
        echo "server { listen 443 ssl default_server; listen [::]:443 ssl default_server; server_name _;"
        echo "         ssl_certificate /etc/ssl/certs/ssl-cert-snakeoil.pem; ssl_certificate_key /etc/ssl/private/ssl-cert-snakeoil.key; return 444; }"
    else
        echo "# (no snakeoil certificate: only port 80 has a catch-all; apt install ssl-cert to add the HTTPS one)"
    fi
} > "$CONF"
if nginx -t; then
    systemctl reload nginx
    echo "nginx reloaded"
else
    cp "$SITE.bak-harden" "$SITE"
    rm -f "$CONF"
    [ -f "$CONF.bak-harden" ] && cp "$CONF.bak-harden" "$CONF" || true
    echo "nginx test failed: the old configuration was put back"
    exit 1
fi
echo
echo "SSH: the server still accepts password logins. When your key login works, set  PasswordAuthentication no  in"
echo "/etc/ssh/sshd_config (or a file in /etc/ssh/sshd_config.d/), run  sshd -t  and then  systemctl reload ssh  - keep a second"
echo "session open while you test. This script leaves that to you on purpose."
