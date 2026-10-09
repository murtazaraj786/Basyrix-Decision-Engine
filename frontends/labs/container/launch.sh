#!/bin/sh
set -eu
# Fail the whole account if either process exits; the Container then restarts both.
/usr/local/bin/docker-entrypoint.sh "$@" &
emulator_pid=$!
(cd /opt/floci-ui && exec ./runtime/ld-musl-x86_64.so.1 --library-path ./runtime ./server) &
console_pid=$!
trap 'kill "$emulator_pid" "$console_pid" 2>/dev/null || true; wait; exit 0' TERM INT
while kill -0 "$emulator_pid" 2>/dev/null && kill -0 "$console_pid" 2>/dev/null; do sleep 1; done
kill "$emulator_pid" "$console_pid" 2>/dev/null || true
wait || true
exit 1
