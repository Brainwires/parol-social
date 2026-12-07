#!/bin/sh
# Build metadata baked in at image build time. (The web app at /pwa/ reads no build metadata,
# so none is written.)
# DEV_MODE env var wins over the baked-in PAROLNET_DEV_MODE build arg.
_dev="${DEV_MODE:-${PAROLNET_DEV_MODE:-false}}"
echo "Build: v${PAROLNET_BUILD_VERSION} ${PAROLNET_BUILD_COMMIT} ${PAROLNET_BUILD_DATE} | dev=${_dev}"

# The image runs no TURN server. The relay defaults to the signaling-only
# profile (SIGNALING_ONLY unset or 1): it serves STUN URIs from STUN_URIS and
# never relays or stores user content. SIGNALING_ONLY=0 selects the relay
# profile (mailbox, tokens, TURN credentials for an external TURN server).
_profile=$(printf '%s' "${SIGNALING_ONLY:-1}" | tr '[:upper:]' '[:lower:]' | tr -d ' ')
case "$_profile" in
    0|false|off|no)
        echo "Relay profile: relay (SIGNALING_ONLY=${SIGNALING_ONLY})"
        # Proxy the relay-profile endpoints too, unless the operator mounted
        # their own nginx config (read-only mount: the copy fails, theirs stays).
        cp /etc/nginx/parolnet-relay.conf /etc/nginx/conf.d/default.conf 2>/dev/null || true
        ;;
    *) echo "Relay profile: signaling-only" ;;
esac

# Both processes are supervised by this script (production-readiness B2): if either exits,
# the other is stopped and the container exits with a failure, so Docker's restart policy
# restarts it. Before this, nginx was PID 1 and a relay that died (a panic under
# panic=abort, a bad config) left the container "Up" with /ws answering 502 forever. The
# image's HEALTHCHECK probes /health through nginx as a second line.
echo "Starting ParolNet relay on port 9000..."
/usr/local/bin/parolnet-relay &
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
    echo "ParolNet relay exited with status $RELAY_STATUS; stopping nginx"
    kill -TERM "$NGINX" 2>/dev/null
    wait "$NGINX" 2>/dev/null
    exit "$RELAY_STATUS"
fi
wait "$NGINX"; NGINX_STATUS=$?
echo "nginx exited with status $NGINX_STATUS; stopping the relay"
kill -TERM "$RELAY" 2>/dev/null
wait "$RELAY" 2>/dev/null
exit "$NGINX_STATUS"
