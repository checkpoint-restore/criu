#!/bin/bash
#
# Check that restore refuses a chain of parent images which is a loop or is
# too deep, and that it still accepts the deepest allowed chain.

set -e

# shellcheck source=test/others/env.sh
source ../env.sh

# Keep in sync with CR_MAX_PARENT_DEPTH in criu/pagemap.c
MAX_PARENT_DEPTH=32
ERR_MSG="Parent image chain too deep"

IMG_DIR="dump"
BASE="$IMG_DIR/base"
TASK_PID=""

function cleanup {
	if [ -n "$TASK_PID" ]; then
		kill -KILL "$TASK_PID" 2>/dev/null || true
	fi
}

trap cleanup EXIT

function fail {
	echo "FAIL: $*"
	exit 1
}

function dump_base {
	mkdir -p "$BASE"
	PID=$(../loop)
	TASK_PID=$PID
	if ! "$CRIU" dump --no-default-config -v4 -o dump.log -D "$BASE" -t "$PID"; then
		tail -n 50 "$BASE/dump.log"
		fail "can't dump process $PID"
	fi
	# The dump has killed the task
	TASK_PID=""
}

# Create a parent directory. CRIU stops at a directory without a pagemap, so
# each one needs the memory images for the whole chain to be walked.
function make_parent {
	mkdir "$1"
	ln "$BASE"/pagemap-*.img "$BASE"/pages-*.img "$1/"
}

# Create $1/0 -> $1/1 -> ... -> $1/$2, where the last one has no parent
function make_chain {
	local dir=$1 nr_parents=$2 i

	mkdir "$dir"
	cp -R "$BASE" "$dir/0"
	for i in $(seq 1 "$nr_parents"); do
		make_parent "$dir/$i"
		ln -s "../$i" "$dir/$((i - 1))/parent"
	done
}

function restore {
	"$CRIU" restore --no-default-config -v4 -o restore.log -D "$1" -d
}

function check_refused {
	local dir=$1

	echo "=== $dir: restore has to fail"
	if restore "$dir"; then
		TASK_PID=$PID
		fail "$dir: restore succeeded"
	fi
	# A crash fails the restore too, so check the reason
	if ! grep -q "$ERR_MSG" "$dir/restore.log"; then
		tail -n 50 "$dir/restore.log"
		fail "$dir: no '$ERR_MSG' in the log"
	fi
}

function check_accepted {
	local dir=$1

	echo "=== $dir: restore has to succeed"
	if ! restore "$dir"; then
		tail -n 50 "$dir/restore.log"
		fail "$dir: restore failed"
	fi
	TASK_PID=$PID
	kill -0 "$TASK_PID" || fail "$dir: the task isn't running"
	kill -KILL "$TASK_PID"
	# The pid has to be free for the next restore
	for _ in $(seq 50); do
		if ! kill -0 "$TASK_PID" 2>/dev/null; then
			TASK_PID=""
			return
		fi
		sleep 0.1
	done
	fail "$dir: pid $TASK_PID is still in use"
}

dump_base

# The images are fine without any parent
make_chain "$IMG_DIR/no-parent" 0
check_accepted "$IMG_DIR/no-parent/0"

# A directory which is its own parent
make_chain "$IMG_DIR/self-loop" 0
ln -s . "$IMG_DIR/self-loop/0/parent"
check_refused "$IMG_DIR/self-loop/0"

# 0 -> 1 -> 0
make_chain "$IMG_DIR/two-step-loop" 1
ln -s ../0 "$IMG_DIR/two-step-loop/1/parent"
check_refused "$IMG_DIR/two-step-loop/0"

# No loops, on both sides of the limit
make_chain "$IMG_DIR/max-depth" "$MAX_PARENT_DEPTH"
check_accepted "$IMG_DIR/max-depth/0"

make_chain "$IMG_DIR/too-deep" "$((MAX_PARENT_DEPTH + 1))"
check_refused "$IMG_DIR/too-deep/0"

echo "PASS"
