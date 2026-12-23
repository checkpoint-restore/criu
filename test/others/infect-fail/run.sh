#!/bin/bash

# Check that criu fails cleanly when the parasite can't be mapped.

set -eu

# shellcheck source=test/others/env.sh
source ../env.sh

make clean
mkdir imgs

# The task can't map anything new
setsid python3 -c '
import resource, signal
resource.setrlimit(resource.RLIMIT_AS, (1 << 20, 1 << 20))
print("ready", flush=True)
signal.pause()
' < /dev/null > target.out 2>&1 &
pid=$!
trap 'kill -9 $pid' EXIT

for _ in $(seq 100); do
	grep -q ready target.out && break
	sleep 0.1
done

ret=0
"$CRIU" dump -t $pid -D imgs -v4 -o dump.log || ret=$?

if [ $ret -ne 1 ] || ! grep -q "Can't rmap memfd for parasite blob" imgs/dump.log; then
	tail -n 20 imgs/dump.log
	echo "FAIL: criu dump exited with $ret"
	exit 1
fi

if ! kill -0 $pid; then
	echo "FAIL: the task is dead after the failed dump"
	exit 1
fi

echo PASS
