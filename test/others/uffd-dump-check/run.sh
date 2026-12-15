#!/usr/bin/env bash

set -o errexit
set -o nounset
set -o pipefail
set -o xtrace

source ../env.sh

if ! "$criu" check --feature uffd; then
	echo "SKIP: userfaultfd is not available"
	exit 0
fi

testpid=

cleanup() {
	if [ -n "$testpid" ]; then
		kill "$testpid" 2>/dev/null || true
	fi
	if [ -s holder.pid ]; then
		kill "$(cat holder.pid)" 2>/dev/null || true
	fi
}
trap cleanup EXIT

make clean
${CC:-cc} -o uffd-hold uffd-hold.c

./uffd-hold ready &
testpid=$!
for _ in $(seq 100); do
	[ -e ready ] && [ -s holder.pid ] && break
	kill -0 $testpid
	sleep 0.1
done
[ -e ready ] && [ -s holder.pid ]
# The mapping may have pages that are not in memory yet, so the dump must
# fail instead of writing an incomplete image.
if "$criu" dump --tree=$testpid --shell-job --verbosity=4 --log-file=dump.log; then
	echo "Dump of a task with a userfaultfd-registered mapping succeeded"
	echo FAIL
	exit 1
fi
grep -q "tracked by userfaultfd" dump.log

cleanup
make clean
echo PASS
