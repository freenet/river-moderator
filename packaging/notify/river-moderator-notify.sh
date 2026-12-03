#!/usr/bin/env bash
# Mail the notifications the moderator's alarm hook spooled. Runs as the human
# user (not as river-moderator) from cron every 5 minutes, because only that
# user has a mail setup, and the service's sandbox cannot send mail.
#
# Reads new spool files, tracks what it has sent in its OWN ledger (it cannot
# delete the service's files), and sends ONE batched mail per run. Silent when
# there is nothing new. If sendmail fails, nothing is marked sent, so the next
# run retries, and a WARNING line is logged.
#
# Bounded: at most one mail an hour (everything new since the last mail is
# batched into the next one) and at most 6 in 24 hours. The ledger records each
# send time. Once the daily cap has held notifications back, the next allowed
# mail says how many were held back and lists their kinds.
#
# Same conventions as river-official-presence-check.sh and lyra-health-check.sh.
#   RIVER_MOD_ALERT      recipient address (required, no default)
#   RIVER_MOD_SENDMAIL   sendmail path (default /usr/sbin/sendmail)
#   RIVER_MOD_SPOOL      spool dir (default /var/lib/river-moderator/notify)
#   RIVER_MOD_NOTIFY_STATE  ledger dir (default ~/.local/state/river-moderator-notify)
#   RIVER_MOD_MIN_GAP    least seconds between two mails (default 3600)
#   RIVER_MOD_MAX_PER_DAY  most mails in 24 hours (default 6)
#   RIVER_MOD_NOW        epoch seconds to use as "now" (tests only)
#   RIVER_MOD_DRY_RUN=1  print the mail instead of sending it. Uses a separate
#                        ledger (dry-run-sent.txt), so a dry run never marks
#                        anything as really sent.
set -uo pipefail

# Short host name used in the subject and footer (override with RIVER_MOD_HOST).
HOST=${RIVER_MOD_HOST:-$(hostname -s)}
ALERT="${RIVER_MOD_ALERT:-}"
if [ -z "$ALERT" ]; then
  echo "river-moderator-notify: RIVER_MOD_ALERT (the recipient address) is not set" >&2
  exit 2
fi
SENDMAIL="${RIVER_MOD_SENDMAIL:-/usr/sbin/sendmail}"
SPOOL="${RIVER_MOD_SPOOL:-/var/lib/river-moderator/notify}"
STATE_DIR="${RIVER_MOD_NOTIFY_STATE:-$HOME/.local/state/river-moderator-notify}"
mkdir -p "$STATE_DIR"
# One run at a time: overlapping cron runs must not both send the same mail.
exec 9>"$STATE_DIR/lock"
flock -n 9 || exit 0
MIN_GAP="${RIVER_MOD_MIN_GAP:-3600}"
MAX_PER_DAY="${RIVER_MOD_MAX_PER_DAY:-6}"
if [ "${RIVER_MOD_DRY_RUN:-0}" = 1 ]; then p="$STATE_DIR/dry-run-"; else p="$STATE_DIR/"; fi
LEDGER="${p}sent.txt"       # names of notifications already mailed
SENDS="${p}sends.txt"       # epoch second of each mail sent
HELD="${p}held.txt"         # names held back by the daily cap
LOG="$STATE_DIR/notify.log"
touch "$LEDGER" "$SENDS" "$HELD"
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
log() { echo "$(now) $*" >> "$LOG"; }

if ! [ -d "$SPOOL" ] || ! [ -r "$SPOOL" ] || ! [ -x "$SPOOL" ]; then
  log "WARNING: spool $SPOOL is missing or unreadable"
  echo "river-moderator-notify: WARNING spool $SPOOL is missing or unreadable" >&2
  exit 1
fi
shopt -s nullglob
new=()
for file in "$SPOOL"/*.json; do
  name=$(basename "$file")
  grep -qxF -- "$name" "$LEDGER" || new+=("$file")
done
[ "${#new[@]}" -gt 0 ] || exit 0

# Bounds: not before MIN_GAP after the last mail, and at most MAX_PER_DAY in 24h.
now_s="${RIVER_MOD_NOW:-$(date +%s)}"
last=$(sort -n "$SENDS" | tail -1)
if [ -n "$last" ] && [ $((now_s - last)) -lt "$MIN_GAP" ]; then
  exit 0   # batched into the next mail
fi
in_day=$(awk -v cutoff=$((now_s - 86400)) '$1 > cutoff' "$SENDS" | wc -l)
if [ "$in_day" -ge "$MAX_PER_DAY" ]; then
  for file in "${new[@]}"; do
    grep -qxF -- "$(basename "$file")" "$HELD" || basename "$file" >> "$HELD"
  done
  log "daily cap ($MAX_PER_DAY) reached; ${#new[@]} notification(s) held back"
  exit 0
fi

body=""
kinds=""
for file in "${new[@]}"; do
  line=$(jq -r '"- \(.ts)  \(.kind): \(.detail)"' "$file" 2>/dev/null) || line="- (unreadable notification $(basename "$file"))"
  body+="$line"$'\n'
  kind=$(jq -r '.kind' "$file" 2>/dev/null || echo unknown)
  case " $kinds " in *" $kind "*) ;; *) kinds+="${kinds:+ }$kind" ;; esac
done

held_kinds=""; held_count=0
for file in "${new[@]}"; do
  if grep -qxF -- "$(basename "$file")" "$HELD"; then
    held_count=$((held_count + 1))
    hk=$(jq -r '.kind' "$file" 2>/dev/null || echo unknown)
    case " $held_kinds " in *" $hk "*) ;; *) held_kinds+="${held_kinds:+ }$hk" ;; esac
  fi
done
held_note=""
if [ "$held_count" -gt 0 ]; then
  held_note="$held_count of these notification(s) were held back by the mail limit (at most $MAX_PER_DAY mails in 24 hours). Their kinds: $held_kinds.

"
fi
count=${#new[@]}
# The kind comes from a file another user wrote: keep only lower case letters,
# underscores and spaces before it goes into a mail header.
safe_kinds=$(printf '%s' "$kinds" | tr -cd 'a-z_ ')
if [ "$count" -eq 1 ]; then subj="$safe_kinds"; else subj="$count notifications ($safe_kinds)"; fi
full="The room moderation bot raised $count notification(s) since the last mail:

${held_note}$body
Each line is: time (UTC), alarm kind, detail. The service's own records are
/var/lib/river-moderator/alarms.jsonl and decision-audit.jsonl on $HOST.

-- river-moderator-notify.sh on $HOST ($(now))"

mark() {
  for file in "${new[@]}"; do basename "$file" >> "$LEDGER"; done
  echo "$now_s" >> "$SENDS"
  : > "$HELD"
}

if [ "${RIVER_MOD_DRY_RUN:-0}" = 1 ]; then
  printf '== DRY-RUN MAIL to %s ==\nSubject: [%s] river-moderator: %s\n\n%s\n' "$ALERT" "$HOST" "$subj" "$full"
  mark
  exit 0
fi
if { echo "To: $ALERT"; echo "Subject: [$HOST] river-moderator: $subj"; echo "Content-Type: text/plain; charset=utf-8"; echo; printf '%s\n' "$full"; } | "$SENDMAIL" -oi -t; then
  mark
  log "mail sent: $count notification(s): $kinds"
else
  log "WARNING: sendmail failed; $count notification(s) NOT delivered, will retry"
  echo "river-moderator-notify: WARNING alert not delivered" >&2
fi
exit 0
