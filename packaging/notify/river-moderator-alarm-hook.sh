#!/bin/sh
# The command `[policy] alarm_hook` runs, as user river-moderator inside the
# service's sandbox. It only writes ONE small JSON file per notification into a
# spool directory; it sends nothing and touches no network. The mail is sent by
# river-moderator-notify.sh, which runs as another user.
#
# Called by the service as: <hook> <alarm_kind> <detail>
# (also ALARM_KIND / ALARM_DETAIL in the environment). Fast and local; the
# service runs it off-thread. It exits 1 on ANY failure (missing or unwritable
# spool, missing jq, failed write), and the service logs a failed hook, so a
# broken notification path is not silent.
#
# Install (root): install -m 0755 -o root -g root river-moderator-alarm-hook.sh \
#   /usr/local/bin/river-moderator-alarm-hook
# Spool (root):   install -d -m 0755 -o river-moderator -g river-moderator \
#   /var/lib/river-moderator/notify
set -u
SPOOL="${RIVER_MOD_SPOOL:-/var/lib/river-moderator/notify}"
kind="${1:-${ALARM_KIND:-unknown}}"
detail="${2:-${ALARM_DETAIL:-}}"

# The service runs with UMask=0077; the sender runs as another user and must be
# able to read the files.
umask 022
if ! [ -d "$SPOOL" ] || ! [ -w "$SPOOL" ]; then
  echo "alarm hook: spool $SPOOL is missing or not writable" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "alarm hook: jq is not available" >&2
  exit 1
fi

ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
name="$(date -u +%Y%m%dT%H%M%S)-$$-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
tmp="$SPOOL/.$name.tmp"
if jq -n --arg kind "$kind" --arg detail "$detail" --arg ts "$ts" \
     '{kind: $kind, detail: $detail, ts: $ts}' >"$tmp" 2>/dev/null \
   && chmod 644 "$tmp" && mv "$tmp" "$SPOOL/$name.json"; then
  exit 0
fi
rm -f "$tmp"
echo "alarm hook: could not write the notification into $SPOOL" >&2
exit 1
