#!/bin/bash
# Run on the VPS AS ROOT (or with sudo). Read it first: every step has a comment. Safe to run again.
#   EMAIL=you@example.com bash root_setup.sh all     EVERYTHING below in order (basics, service, https), stops at the first problem
#   bash root_setup.sh basics     swap, quieter logs, SSH made cheaper against knocking, firewall rate limit, fwupd off
#   bash root_setup.sh service    install + start the TerminalOS service (after the first account exists)
#   EMAIL=you@example.com bash root_setup.sh https    nginx site for pyterminal.andracompany.com + a Let's Encrypt certificate
#   bash root_setup.sh nopasswords   LAST, only after you tested logging in with a key: switch SSH password logins off
set -eu
[ "$(id -u)" = 0 ] || { echo "run as root (sudo bash $0 ...)"; exit 1; }
DOMAIN=pyterminal.andracompany.com
SRC=/home/claude/terminalos/deploy
step=${1:-}

case "$step" in
basics)
  # 1. Swap: a 1 GB machine without swap kills programs when memory runs out. 1 GB of disk, used only in emergencies.
  if ! swapon --show | grep -q /swapfile; then
    fallocate -l 1G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
    grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  fi
  echo 'vm.swappiness=10' > /etc/sysctl.d/99-swappiness.conf && sysctl -q -p /etc/sysctl.d/99-swappiness.conf
  # 2. The log service was using 170 MB: cap it (every SSH knock is a log line).
  mkdir -p /etc/systemd/journald.conf.d
  printf '[Journal]\nSystemMaxUse=50M\nRuntimeMaxUse=20M\nMaxLevelStore=info\n' > /etc/systemd/journald.conf.d/99-small.conf
  systemctl restart systemd-journald
  # 3. Firmware updater (fwupd) is for desktops/laptops and used 160 MB on this VPS.
  systemctl disable --now fwupd fwupd-refresh.timer 2>/dev/null || true
  systemctl mask fwupd 2>/dev/null || true
  # 4. SSH: unauthenticated connections are the cost of knocking. Allow fewer, shorter, and fewer tries each.
  cat > /etc/ssh/sshd_config.d/99-terminalos.conf <<'CFG'
LoginGraceTime 20
MaxAuthTries 3
MaxStartups 5:50:15
ClientAliveInterval 60
ClientAliveCountMax 5
UseDNS no
CFG
  sshd -t && systemctl reload ssh
  # 5. Firewall (ufw): SSH rate-limited (ufw's own limit: 6 new connections per address per 30 s, no extra memory),
  #    web ports, and Tailscale's direct-connection port. Nothing else is opened: the TerminalOS ports 2323/2380 stay
  #    on 127.0.0.1 behind nginx. Safe to run again (ufw ignores a rule that already exists).
  if ufw status | grep -q "Status: active"; then
    ufw limit OpenSSH >/dev/null
    ufw allow "Nginx HTTP" >/dev/null
    ufw allow "Nginx HTTPS" >/dev/null
    ufw allow 41641/udp comment 'tailscale direct connections' >/dev/null
    echo "ufw: ssh rate-limited, 80, 443 and tailscale 41641/udp open"
  else
    echo "ufw is not active. If you use a cloud firewall (DigitalOcean), open 80/443 and udp 41641 there and add an inbound rate limit for 22."
    echo "To use ufw:  ufw allow OpenSSH && ufw limit OpenSSH && ufw allow 'Nginx Full' && ufw allow 41641/udp && ufw enable"
  fi
  echo "basics done."; free -m; ;;

service)
  [ -f /home/claude/terminalos/home/.passwd ] || { echo "Create the first account first:  ssh claude@server.andracompany.com  then  cd terminalos && python3 main.py --text"; exit 1; }
  # Everything under terminalos/ must belong to "claude" (the service user). If the installer was run as root the files in
  # home/ belong to root and the service could not read them (TerminalOS then pauses Boot Guard and says so).
  chown -R claude:claude /home/claude/terminalos
  # The installer may have been run with sudo: everything in home/ must belong to the service user.
  chown -R claude:claude /home/claude/terminalos/home
  install -m 644 "$SRC/terminalos.service" /etc/systemd/system/terminalos.service
  systemctl daemon-reload && systemctl enable --now terminalos
  sleep 2; systemctl --no-pager status terminalos | head -12; ;;

https)
  : "${EMAIL:?give your e-mail for the certificate: EMAIL=you@example.com bash $0 https}"
  getent hosts "$DOMAIN" >/dev/null || { echo "DNS first: make an A record  $DOMAIN -> $(curl -s -m5 ifconfig.me)  and wait a few minutes."; exit 1; }
  install -m 644 "$SRC/nginx-pyterminal.conf" /etc/nginx/sites-available/pyterminal
  ln -sf /etc/nginx/sites-available/pyterminal /etc/nginx/sites-enabled/pyterminal
  nginx -t && systemctl reload nginx
  # certbot from snap: it does not use apt/dpkg (which another upgrade may be holding) and it is the maintained version
  if ! command -v certbot >/dev/null; then
    snap install --classic certbot && ln -sf /snap/bin/certbot /usr/bin/certbot
  fi
  certbot --nginx -d "$DOMAIN" --redirect --non-interactive --agree-tos -m "$EMAIL"
  echo "Done: https://$DOMAIN/"; ;;

all)
  : "${EMAIL:?give your e-mail for the certificate: EMAIL=you@example.com bash $0 all}"
  bash "$0" basics && bash "$0" service && bash "$0" https
  echo "ALL DONE. Check:  curl -sI https://$DOMAIN/ | head -3   (nopasswords is NOT part of this: run it yourself when a key works)"; ;;

nopasswords)
  cat > /etc/ssh/sshd_config.d/98-keys-only.conf <<'CFG'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
CFG
  sshd -t && systemctl reload ssh && echo "SSH passwords are off. Keep your current session open and test a NEW login before you close it."; ;;

*) sed -n '2,6p' "$0"; exit 1 ;;
esac
