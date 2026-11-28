#!/bin/sh
# Docker sandbox for deploying TerminalOS to your VPS. Your own ~/.ssh is NEVER mounted.
#   ./deploy/sandbox.sh build                         build the box
#   ./deploy/sandbox.sh keygen                        make a key for the VPS INSIDE a Docker volume; prints only the PUBLIC key
#   VPS=terminalos@1.2.3.4 ./deploy/sandbox.sh ssh [command...]     run something on the VPS
#   VPS=claude@1.2.3.4 ./deploy/sandbox.sh push   copy the code (not home/, venv/, testing/) to ~/terminalos on the VPS; FIRST=1 also copies config.cf / hosting.cf
#                                                 (later pushes keep the server's own settings files)
#   ./deploy/sandbox.sh forget                        delete the key volume (the VPS can no longer be reached from here)
set -eu
cd "$(dirname "$0")/.."
IMG=terminalos-deploy
VOL=terminalos-deploy-keys
RUN="docker run --rm -i --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --memory 256m --pids-limit 64 -v $VOL:/keys"
SSHOPT="-i /keys/id_ed25519 -o UserKnownHostsFile=/keys/known_hosts -o StrictHostKeyChecking=accept-new -o IdentitiesOnly=yes"
case "${1:-}" in
  build)  docker build -t $IMG - < deploy/Dockerfile ;;   # Dockerfile via stdin: no folder is sent (the exFAT ._ files would break it)
  keygen) $RUN $IMG sh -c '[ -f /keys/id_ed25519 ] || ssh-keygen -q -t ed25519 -N "" -C terminalos-deploy -f /keys/id_ed25519; cat /keys/id_ed25519.pub' ;;
  ssh)    shift; : "${VPS:?set VPS=user@host}"; $RUN $IMG ssh $SSHOPT "$VPS" "$@" ;;
  push)   : "${VPS:?set VPS=user@host}"
          $RUN -v "$PWD":/project:ro $IMG rsync -az --delete \
            --exclude home --exclude home.backup-* --exclude venv --exclude testing --exclude '._*' --exclude __pycache__ --exclude .git \
            $([ "${FIRST:-}" = 1 ] || echo "--exclude config.cf --exclude hosting.cf") \
            -e "ssh $SSHOPT" /project/ "$VPS":terminalos/ ;;
  forget) docker volume rm $VOL ;;
  *) sed -n '2,8p' "$0" ;;
esac
