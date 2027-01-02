#!/usr/bin/env bash
#
# Once dump --lazy-pages has started to serve pages, the restored tasks may
# already be running, so a failed transfer must leave the dumped tasks
# stopped instead of resuming them.

set -o errexit
set -o nounset
set -o pipefail
set -o xtrace

source ../env.sh

PORT=27034
dump_pid=

make clean
mkdir images

sleep 1000 &
pid=$!

cleanup() {
	if [ -n "$dump_pid" ]; then
		kill -9 "$dump_pid" || true
	fi
	kill -9 "$pid" || true
}
trap cleanup EXIT

"$criu" dump --tree="$pid" --shell-job --lazy-pages --address 127.0.0.1 \
	--port "$PORT" --images-dir images --verbosity=4 --log-file=dump.log &
dump_pid=$!

# Connecting to check that the page server is up would start the transfer.
hexport=$(printf '%04X' "$PORT")
for _ in $(seq 100); do
	if grep -q ":$hexport 00000000:0000 0A" /proc/net/tcp; then
		break
	fi
	sleep 0.1
done

# Act as a lazy-pages daemon that dies in the middle of a request.
python3 -c '
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.sendall(b"x")
s.close()
' "$PORT"

ret=0
wait "$dump_pid" || ret=$?
dump_pid=
if [ "$ret" -eq 0 ]; then
	echo "The dump did not fail"
	echo FAIL
	exit 1
fi

state=$(awk '/^State:/ { print $2 }' "/proc/$pid/status")
if [ "$state" != "T" ]; then
	echo "The dumped task is in state $state, not stopped"
	echo FAIL
	exit 1
fi
grep "leaving the dumped tasks stopped" images/dump.log

echo PASS
