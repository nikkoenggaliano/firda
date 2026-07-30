#!/usr/bin/env bash
# Push a patched frida-server to a device and start it under a name of its own.
#
# The name matters: GLib derives thread names from argv[0], so a file still called
# frida-server shows up as `pool-frida-serv` in /proc/<pid>/task/*/comm however thoroughly
# the strings inside it were renamed. Nothing else here is clever -- adb push, chmod, run.
#
#   scripts/deploy.sh dist/frida-server-17.16.4-android-arm64.xz [serial]
set -euo pipefail

ASSET=${1:?usage: deploy.sh <frida-server asset (.xz or plain)> [adb serial]}
SERIAL=${2:-}
ADB=(adb)
[ -n "$SERIAL" ] && ADB=(adb -s "$SERIAL")

# A name that looks like it belongs in /data/local/tmp, and a matching thread-name prefix.
NAME=${FIRDA_NAME:-.jitcache-$(od -An -tx1 -N3 /dev/urandom | tr -d ' \n')}
REMOTE=/data/local/tmp/$NAME

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
case "$ASSET" in
    *.xz) xz -dc "$ASSET" > "$WORK/$NAME" ;;
    *)    cp "$ASSET" "$WORK/$NAME" ;;
esac

"${ADB[@]}" push "$WORK/$NAME" "$REMOTE" >/dev/null
"${ADB[@]}" shell "chmod 755 $REMOTE"
echo "pushed $REMOTE"

# Started detached so the shell can exit; -l 0.0.0.0 is deliberately not the default.
"${ADB[@]}" shell "su -c 'nohup $REMOTE >/dev/null 2>&1 &'" || {
    echo "could not start it as root -- run it yourself: su -c '$REMOTE'" >&2
    exit 1
}
sleep 1
"${ADB[@]}" shell "su -c 'ps -A -o PID,ARGS | grep -w $NAME | grep -v grep'" \
    || { echo "it is not running; check: su -c '$REMOTE'" >&2; exit 1; }
echo "running as $NAME -- frida-ps -U should work now"
