#!/bin/bash

source ../env.sh || exit 1

NRSNAP=${1:-3}
SPAUSE=${2:-4}

function fail {
	echo "$@"
	exit 1
}
set -x

IMGDIR="dump/"

rm -rf "$IMGDIR"
mkdir "$IMGDIR"

echo "Launching test"
cd ../../zdtm/static/ || fail "Can't enter zdtm/static"
make cleanout
make mem-touch
make mem-touch.pid || fail "Can't start test"
PID=$(cat mem-touch.pid)
kill -0 "$PID" || fail "Test didn't start"
cd - || fail "Can't return to mem-snap"

echo "Making $NRSNAP snapshots"

for SNAP in $(seq 1 "$NRSNAP"); do
	sleep "$SPAUSE"
	mkdir "$IMGDIR/$SNAP/"
	args=(--track-mem)
	if [ "$SNAP" -gt 1 ]; then
		args+=("--prev-images-dir=../$((SNAP - 1))/")
	fi
	if [ "$SNAP" -lt "$NRSNAP" ]; then
		args+=(-R)
	fi
	${CRIU} dump -D "$IMGDIR/$SNAP/" -o dump.log -t "$PID" -v4 "${args[@]}" || fail "Fail to dump"
done

echo "Merging"
${CRIT} merge "$IMGDIR/$NRSNAP/" -o "$IMGDIR/merged/" || fail "Fail to merge"
[ ! -e "$IMGDIR/merged/parent" ] || fail "Merged images still reference a parent"
for SNAP in $(seq 1 "$NRSNAP"); do
	rm -rf "${IMGDIR:?}/$SNAP"
done

echo "Restoring"
${CRIU} restore -D "$IMGDIR/merged/" -o restore.log -d -v4 || fail "Fail to restore"

cd ../../zdtm/static/ || fail "Can't enter zdtm/static"
make mem-touch.stop
grep -F PASS mem-touch.out || fail "Test failed"

echo "Test PASSED"
