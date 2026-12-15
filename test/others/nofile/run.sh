#!/bin/bash
# A task that used up RLIMIT_NOFILE can't provide the descriptor for the
# parasite. Without CAP_SYS_RESOURCE criu can't raise the limit, so the dump
# has to fail with an error and leave the task alive.

set -u

# shellcheck source=test/others/env.sh
source ../env.sh

if ! command -v setpriv > /dev/null || ! command -v python3 > /dev/null || [ "$(id -u)" -ne 0 ]; then
	echo "SKIP: needs root, setpriv and python3"
	exit 0
fi

WORK=$(mktemp -d)
PID=""

cleanup() {
	[ -n "$PID" ] && kill -9 "$PID" 2> /dev/null
	rm -rf "$WORK"
}
trap cleanup EXIT

python3 -c '
import os, resource, time
resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
try:
    while True:
        os.open("/dev/null", os.O_RDONLY)
except OSError:
    pass
print("ready", flush=True)
time.sleep(600)
' > "$WORK/ready" &
PID=$!
disown

for _ in $(seq 50); do
	grep -qs ready "$WORK/ready" && break
	sleep 0.1
done
grep -qs ready "$WORK/ready" || { echo "FAIL: the target did not start"; exit 1; }

setpriv --bounding-set=-sys_resource "$CRIU" dump -t "$PID" -D "$WORK" -v4 -o "$WORK/dump.log"
RET=$?

if [ "$RET" -gt 128 ]; then
	echo "FAIL: criu died with $RET"
	exit 1
fi
if [ "$RET" -eq 0 ]; then
	echo "FAIL: the dump of a task without free descriptors succeeded"
	exit 1
fi
if ! grep -q "Can't raise RLIMIT_NOFILE" "$WORK/dump.log" ||
	! grep -q "Can't create memfd in victim" "$WORK/dump.log"; then
	echo "FAIL: unexpected dump log"
	cat "$WORK/dump.log"
	exit 1
fi
if ! kill -0 "$PID" 2> /dev/null; then
	echo "FAIL: the task was killed by the failed dump"
	exit 1
fi
if ! grep -q "^Max open files *64 *64 " "/proc/$PID/limits"; then
	echo "FAIL: RLIMIT_NOFILE of the task changed"
	exit 1
fi

echo PASS
