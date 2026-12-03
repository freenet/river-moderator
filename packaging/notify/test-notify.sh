#!/usr/bin/env bash
# Offline test of the hook and the sender. Sends NO mail: the sender runs in
# dry-run mode, and the failure case uses /bin/false as "sendmail".
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
export RIVER_MOD_SPOOL="$tmp/spool" RIVER_MOD_NOTIFY_STATE="$tmp/state" RIVER_MOD_MIN_GAP=0
mkdir "$RIVER_MOD_SPOOL"

# The hook writes one readable JSON file per call.
(umask 077; "$here/river-moderator-alarm-hook.sh" full_member_ban_reduced "Room Moderator: 2 severe decisions on full members could not be confirmed and were reduced to warnings: d1, d2")
(umask 077; "$here/river-moderator-alarm-hook.sh" model_call_failing 'a model call failed (timeout)')
test "$(ls "$RIVER_MOD_SPOOL" | wc -l)" = 2
test "$(stat -c %a "$RIVER_MOD_SPOOL"/*.json | sort -u)" = 644
jq -e '.kind and .detail and .ts' "$RIVER_MOD_SPOOL"/*.json >/dev/null

export RIVER_MOD_DRY_RUN=1 RIVER_MOD_ALERT=alert@example.invalid
host=${RIVER_MOD_HOST:-$(hostname -s)}
echo "--- no recipient configured: refuses with a clear message"
rc=0; err=$(env -u RIVER_MOD_ALERT "$here/river-moderator-notify.sh" 2>&1) || rc=$?
test "$rc" = 2
printf '%s\n' "$err" | grep -q 'RIVER_MOD_ALERT'
echo "--- run 1 (expect ONE batched mail with both notifications)"
out=$("$here/river-moderator-notify.sh"); echo "$out"
test "$(printf '%s\n' "$out" | grep -c '^== DRY-RUN MAIL')" = 1
printf '%s\n' "$out" | grep -q 'full_member_ban_reduced'
printf '%s\n' "$out" | grep -q 'model_call_failing'
printf '%s\n' "$out" | grep -q "river-moderator-notify.sh on $host"
echo "--- run 2 (expect nothing)"
out=$("$here/river-moderator-notify.sh"); test -z "$out"; echo "(nothing printed)"
echo "--- RIVER_MOD_HOST overrides the host in the subject and footer"
"$here/river-moderator-alarm-hook.sh" host_override_check 'x'
out=$(RIVER_MOD_HOST=override-host "$here/river-moderator-notify.sh")
printf '%s\n' "$out" | grep -q 'Subject: \[override-host\] river-moderator'
printf '%s\n' "$out" | grep -q 'river-moderator-notify.sh on override-host'
echo "--- a new notification is mailed alone"
"$here/river-moderator-alarm-hook.sh" second_opinion_unconfirmed 'later'
out=$("$here/river-moderator-notify.sh"); echo "$out" | head -4
test "$(printf '%s\n' "$out" | grep -c second_opinion_unconfirmed)" -ge 1
test "$(printf '%s\n' "$out" | grep -c 'model_call_failing')" = 0
unset RIVER_MOD_DRY_RUN

echo "--- sendmail failure (expect WARNING, nothing marked sent, retried next run)"
export RIVER_MOD_SENDMAIL=/bin/false
"$here/river-moderator-alarm-hook.sh" dropped_event 'queue full'
err=$("$here/river-moderator-notify.sh" 2>&1 >/dev/null); echo "$err"
printf '%s\n' "$err" | grep -q WARNING
grep -q WARNING "$RIVER_MOD_NOTIFY_STATE/notify.log"
test ! -s "$RIVER_MOD_NOTIFY_STATE/sent.txt"

echo "--- caps (dry run): one mail an hour, six a day, held-back note"
unset RIVER_MOD_SENDMAIL RIVER_MOD_MIN_GAP
export RIVER_MOD_DRY_RUN=1 RIVER_MOD_NOTIFY_STATE="$tmp/capstate" RIVER_MOD_SPOOL="$tmp/capspool"
mkdir "$RIVER_MOD_SPOOL"
mails() { grep -c '^== DRY-RUN MAIL' <<<"$1" || true; }
t0=1800000000
add() { "$here/river-moderator-alarm-hook.sh" "$1" "detail $2"; sleep 0.01; }
run() { RIVER_MOD_NOW=$1 "$here/river-moderator-notify.sh"; }
add kind_a 1; out=$(run $t0); test "$(mails "$out")" = 1
add kind_b 2; out=$(run $((t0 + 600))); test -z "$out"; echo "(no second mail inside the hour)"
out=$(run $((t0 + 3700))); test "$(mails "$out")" = 1
printf '%s\n' "$out" | grep -q kind_b; echo "(the held notification went out batched after the hour)"
for k in 2 3 4 5; do add kind_c $k; out=$(run $((t0 + 3700 * k + 3700))); test "$(mails "$out")" = 1; done
echo "(six mails sent)"
add kind_d 1; add kind_e 2
out=$(run $((t0 + 3700 * 6 + 3700))); test -z "$out"; echo "(seventh mail within 24h held back by the daily cap)"
out=$(run $((t0 + 86400 + 100))); echo "$out" | sed -n 1,9p
test "$(mails "$out")" = 1
printf '%s\n' "$out" | grep -q 'held back by the mail limit'
printf '%s\n' "$out" | grep -q 'kind_d kind_e'

echo "--- hook exits 1 on failure; sender WARNs and exits 1 on a missing spool"
rc=0; RIVER_MOD_SPOOL="$tmp/nope" "$here/river-moderator-alarm-hook.sh" k d 2>/dev/null || rc=$?; test "$rc" = 1
nojq=$(mktemp -d); for tool in date od tr chmod mv rm; do ln -s "$(command -v $tool)" "$nojq/$tool"; done
rc=0; PATH="$nojq" RIVER_MOD_SPOOL="$tmp/capspool" /bin/sh "$here/river-moderator-alarm-hook.sh" k d 2>/dev/null || rc=$?; test "$rc" = 1
rc=0; RIVER_MOD_SPOOL="$tmp/nope" "$here/river-moderator-notify.sh" 2>"$tmp/err" || rc=$?; test "$rc" = 1
grep -q WARNING "$tmp/err"; grep -q WARNING "$tmp/capstate/notify.log"

echo "--- the subject keeps only a-z, _ and spaces; sendmail gets -oi -t"
export RIVER_MOD_NOTIFY_STATE="$tmp/subjstate" RIVER_MOD_SPOOL="$tmp/subjspool"; mkdir "$RIVER_MOD_SPOOL"
"$here/river-moderator-alarm-hook.sh" $'bad kind;Bcc: x@y\nBcc: evil@example.com' 'detail'
out=$("$here/river-moderator-notify.sh"); echo "$out" | sed -n 2p
test "$(printf '%s\n' "$out" | sed -n 2p)" = "Subject: [$host] river-moderator: bad kindcc xycc evilexamplecom"
test "$(printf '%s\n' "$out" | sed -n '1,/^$/p' | grep -c '^Bcc')" = 0   # headers only; the body is after the blank line
unset RIVER_MOD_DRY_RUN
printf '#!/bin/sh\necho "$@" > %s/sendmail.args\ncat >/dev/null\n' "$tmp" > "$tmp/fakemail"; chmod +x "$tmp/fakemail"
export RIVER_MOD_SENDMAIL="$tmp/fakemail" RIVER_MOD_NOTIFY_STATE="$tmp/sendstate" RIVER_MOD_SPOOL="$tmp/sendspool"; mkdir "$RIVER_MOD_SPOOL"
"$here/river-moderator-alarm-hook.sh" k d; "$here/river-moderator-notify.sh"
test "$(cat "$tmp/sendmail.args")" = "-oi -t"

echo "--- overlapping runs: a held lock means no second sender"
export RIVER_MOD_DRY_RUN=1 RIVER_MOD_NOTIFY_STATE="$tmp/lockstate" RIVER_MOD_SPOOL="$tmp/lockspool"; mkdir "$RIVER_MOD_SPOOL" "$RIVER_MOD_NOTIFY_STATE"
"$here/river-moderator-alarm-hook.sh" k d
( exec 8>"$RIVER_MOD_NOTIFY_STATE/lock"; flock 8; out=$("$here/river-moderator-notify.sh"); test -z "$out" )
out=$("$here/river-moderator-notify.sh"); test "$(mails "$out")" = 1
echo "ALL OK"
