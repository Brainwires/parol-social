#!/bin/sh
# Build metadata baked in at image build time (production-readiness S12; /health reports the
# commit too). (The web app at /pwa/ reads no build metadata, so none is written.)
# DEV_MODE env var wins over the baked-in RTCI_CHAT_DEV_MODE build arg.
_dev="${DEV_MODE:-${RTCI_CHAT_DEV_MODE:-false}}"
echo "Build: version=${RTCI_CHAT_BUILD_VERSION:-unknown} commit=${RTCI_CHAT_BUILD_COMMIT:-unknown} date=${RTCI_CHAT_BUILD_DATE:-unknown} | dev=${_dev}"
if [ -r /etc/rtci-chat/build-source ]; then
    echo "Build $(cat /etc/rtci-chat/build-source)"
fi
if [ -z "${RTCI_CHAT_BUILD_COMMIT:-}" ]; then
    echo "WARNING: this image records no commit (built without BUILD_COMMIT); deploy with scripts/deploy.sh"
fi

# The image runs no TURN server. The relay defaults to the signaling-only
# profile (SIGNALING_ONLY unset or 1): it serves STUN URIs from STUN_URIS and
# never relays or stores user content. SIGNALING_ONLY=0 selects the relay
# profile (mailbox, tokens, TURN credentials for an external TURN server).
_profile=$(printf '%s' "${SIGNALING_ONLY:-1}" | tr '[:upper:]' '[:lower:]' | tr -d ' ')
case "$_profile" in
    0|false|off|no)
        echo "Relay profile: relay (SIGNALING_ONLY=${SIGNALING_ONLY})"
        _nginx_conf=/etc/nginx/rtci-chat-relay.conf
        ;;
    *)
        echo "Relay profile: signaling-only"
        _nginx_conf=/etc/nginx/rtci-chat-signaling.conf
        ;;
esac
# The active nginx config goes to conf.d, which is a tmpfs under the compose file (the root
# filesystem is read-only) and starts empty; unless the operator mounted their own config
# there read-only, in which case the copy fails and theirs stays.
cp "$_nginx_conf" /etc/nginx/conf.d/default.conf 2>/dev/null \
    || echo "nginx config in /etc/nginx/conf.d left as mounted"

# The abuse log (ops/fail2ban.md: the host's fail2ban reads it, logrotate keeps 14 days) is
# written to /var/log/nginx/rtci-chat, a host directory in docker-compose.yml. With the root
# filesystem read-only (S1) and nothing mounted there, nginx would refuse to start; a run
# without the mount (a plain `docker run`, a smoke test) gets the log on stdout instead and
# is told so. Production keeps the file: the mount is writable.
_abuse_dir=/var/log/nginx/rtci-chat
if [ ! -w "$_abuse_dir" ] && [ -w /etc/nginx/conf.d/default.conf ]; then
    sed -i "s#$_abuse_dir/access.log#/dev/stdout#" /etc/nginx/conf.d/default.conf
    echo "NOTE: $_abuse_dir is not writable; the abuse log goes to stdout (mount a writable directory there, owned by uid 101, to keep it for fail2ban)"
fi

# The container runs as the unprivileged user (uid 101, production-readiness S1): the relay
# needs /data writable for its identity key. Say so plainly instead of failing later with a
# permission error from the relay.
_key_file="${RELAY_KEY_FILE:-/data/relay.key}"
if [ -z "${RELAY_SECRET_KEY:-}" ] && ! { [ -w "$_key_file" ] || { [ ! -e "$_key_file" ] && [ -w "$(dirname "$_key_file")" ]; }; }; then
    echo "ERROR: $_key_file is not writable by uid $(id -u). On the host: chown 101:101 the directory mounted at /data (see docker-compose.yml)." >&2
    exit 2
fi

# Both processes are supervised by this script (production-readiness B2): if either exits,
# the other is stopped and the container exits with a failure, so Docker's restart policy
# restarts it. Before this, nginx was PID 1 and a relay that died (a panic under
# panic=abort, a bad config) left the container "Up" with /ws answering 502 forever. The
# image's HEALTHCHECK probes /health through nginx as a second line.
echo "Running as uid $(id -u); nginx on 8080"
echo "Starting RTCI Chat relay on port 9000..."
/usr/local/bin/rtci-chat-relay &
RELAY=$!

echo "Starting nginx..."
nginx -g 'daemon off;' &
NGINX=$!

# docker stop sends SIGTERM here: pass it on (the relay closes its sockets with 1001 and
# exits; nginx quits) and let the wait below collect them.
terminate() {
    echo "Stopping (signal)..."
    kill -TERM "$RELAY" "$NGINX" 2>/dev/null
}
trap terminate TERM INT

# Wait until one of them is gone (no `wait -n` in this shell: poll once a second).
while kill -0 "$RELAY" 2>/dev/null && kill -0 "$NGINX" 2>/dev/null; do
    sleep 1
done
if ! kill -0 "$RELAY" 2>/dev/null; then
    wait "$RELAY"; RELAY_STATUS=$?
    echo "RTCI Chat relay exited with status $RELAY_STATUS; stopping nginx"
    kill -TERM "$NGINX" 2>/dev/null
    wait "$NGINX" 2>/dev/null
    exit "$RELAY_STATUS"
fi
wait "$NGINX"; NGINX_STATUS=$?
echo "nginx exited with status $NGINX_STATUS; stopping the relay"
kill -TERM "$RELAY" 2>/dev/null
wait "$RELAY" 2>/dev/null
exit "$NGINX_STATUS"
