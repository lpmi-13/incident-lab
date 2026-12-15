#!/bin/sh
# The local stack's stand-in for systemd on edge-01: `systemctl restart partner-sync@ENV` runs
# the daemon the way its unit does, with the environment file's values, as the partner-sync user,
# its stdout appended to the file the log forwarder ships and its stderr as its "journal".
# Anything else is a no-op.
[ "$1" = restart ] || exit 0
unit="$2"
env="${unit#partner-sync@}"
[ "$env" != "$unit" ] || exit 0
pidfile="/run/partner-sync-$env.pid"
if [ -f "$pidfile" ]; then
    kill "$(cat "$pidfile")" 2>/dev/null
    sleep 0.3
fi
set -a
. "/etc/partner-sync/$env.env"
set +a
LAB_ENV="$env" setsid setpriv --reuid partner-sync --regid partner-sync --clear-groups \
    /usr/local/bin/partner-sync >>"/var/log/incident-lab/partner-sync-$env.jsonl" \
    2>>"/var/log/partner-sync-$env.journal" &
echo $! >"$pidfile"
