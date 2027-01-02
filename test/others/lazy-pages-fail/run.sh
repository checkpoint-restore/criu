#!/bin/bash

# A lazy restore whose lazy-pages daemon stops before every page is
# delivered must not leave the restored tasks running: once the daemon
# exits, the kernel fills the pages it has not delivered with zeroes.
#
# 1. CRIU_FAULT=148 makes the daemon fail after it has copied some pages.
# 2. CRIU_FAULT=149 makes the daemon pause, and the test sends it SIGTERM.
#
# The test program is a parent and a child, so two restored tasks.

set -euo pipefail

# shellcheck source=test/others/env.sh
source ../env.sh

LP_PID=
PIDS=()

function cleanup {
	local pid

	for pid in "${PIDS[@]}" $LP_PID; do
		kill -9 "$pid" 2>/dev/null
	done
	return 0
}
trap cleanup EXIT

function fail {
	echo "FAIL: $*"
	for log in images/lazy-pages.log images/restore.log; do
		[ -f "$log" ] && grep -E "Error|Warn" "$log" | tail -5
	done
	exit 1
}

# A zombie still answers kill -0
function alive {
	local stat

	stat=$(ps -o stat= -p "$1" 2>/dev/null) || return 1
	[[ "$stat" != Z* ]]
}

# wait_gone PID SECONDS: fail if PID is still alive after SECONDS
function wait_gone {
	for _ in $(seq $(($2 * 10))); do
		alive "$1" || return 0
		sleep 0.1
	done
	fail "task $1 is still running after $2 s"
}

function start_and_dump {
	rm -rf images ready bad child.pid
	mkdir images

	setsid ./lazy-mem </dev/null >/dev/null 2>&1 &
	PIDS=($!)
	disown
	for _ in $(seq 100); do
		[ -f ready ] && break
		sleep 0.1
	done
	[ -f ready ] || fail "the test program did not start"
	PIDS+=("$(cat child.pid)")

	"${CRIU}" dump --no-default-config -D images -t "${PIDS[0]}" -o dump.log -v4 || fail "dump failed"
	PIDS=()
}

# start_lazy_pages FAULT: run the daemon in the background
function start_lazy_pages {
	CRIU_FAULT=$1 "${CRIU}" lazy-pages --no-default-config -D images -o lazy-pages.log -v4 &
	LP_PID=$!
	for _ in $(seq 100); do
		[ -S images/lazy-pages.socket ] && break
		sleep 0.1
	done
}

function restore {
	"${CRIU}" restore --no-default-config -D images --lazy-pages -d --pidfile pid -o restore.log -v4 ||
		fail "restore failed"
	PIDS=("$(cat images/pid)" "$(cat child.pid)")
}

# The daemon must exit with an error, the restored tasks must be gone,
# and they must never have seen wrong memory
function check_killed {
	local pid ret

	wait_gone "$LP_PID" 30
	set +e
	wait "$LP_PID"
	ret=$?
	set -e
	LP_PID=
	[ "$ret" -ne 0 ] || fail "lazy-pages did not fail"
	grep -q "killing the restored tasks" images/lazy-pages.log ||
		fail "lazy-pages did not kill the restored tasks"

	for pid in "${PIDS[@]}"; do
		wait_gone "$pid" 5
	done
	[ -f bad ] && fail "a restored task saw wrong memory: $(cat bad)"
	PIDS=()
	return 0
}

echo "== lazy-pages fails"
start_and_dump
start_lazy_pages 148
restore
check_killed
grep -q "Injected failure" images/lazy-pages.log || fail "the fault was not injected"

echo "== lazy-pages gets SIGTERM"
start_and_dump
start_lazy_pages 149
restore
for _ in $(seq 100); do
	grep -q "Injected pause" images/lazy-pages.log && break
	sleep 0.1
done
grep -q "Injected pause" images/lazy-pages.log || fail "the pause was not injected"
kill -TERM "$LP_PID"
check_killed
grep -q "Got signal 15" images/lazy-pages.log || fail "lazy-pages did not see SIGTERM"

echo PASS
