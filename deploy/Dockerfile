# A tiny box that can only do one thing: reach your VPS with ONE dedicated key.
# It has no access to your Mac's folders except the project, mounted read-only (see sandbox.sh).
FROM alpine:3.20
RUN apk add --no-cache openssh-client rsync && adduser -D -u 1000 deploy && mkdir /keys /project && chown deploy /keys
USER deploy
WORKDIR /project
