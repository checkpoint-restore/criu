#!/bin/sh

set -eu

# Exercise backend selection inside the single CUDA plugin. Selection is
# allowed only during initialization: runtime or probe errors must not be
# hidden by switching to the other backend. An optional CRIU binary must
# have the CUDA plugin built in.

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
PLUGIN_BUILD_DIR="$ROOT/plugins/cuda"
MOCK_DIR="$ROOT/test/cuda-checkpoint"
WORK_DIR=$(mktemp -d)
PLUGIN_DIR="$WORK_DIR/plugins"
TARGET_PID=
CASE_NUMBER=0

cleanup()
{
	status=$?
	if [ -n "$TARGET_PID" ]; then
		kill "$TARGET_PID" 2>/dev/null || true
		wait "$TARGET_PID" 2>/dev/null || true
	fi
	# Keep CRIU logs from a failed run for inspection.
	if [ "$status" -eq 0 ]; then
		rm -rf "$WORK_DIR"
	else
		echo "Keeping $WORK_DIR" >&2
	fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

next_case()
{
	CASE_NUMBER=$((CASE_NUMBER + 1))
	IMAGE_DIR="$WORK_DIR/images-$CASE_NUMBER"
	mkdir "$IMAGE_DIR"
	sleep 300 &
	TARGET_PID=$!
}

stop_target()
{
	kill "$TARGET_PID" 2>/dev/null || true
	wait "$TARGET_PID" 2>/dev/null || true
	TARGET_PID=
}

run_success()
{
	RUN_DESCRIPTION=$1
	shift

	set +e
	timeout 30s "$@"
	RUN_STATUS=$?
	set -e

	if [ "$RUN_STATUS" -eq 0 ]; then
		return
	fi
	if [ "$RUN_STATUS" -eq 124 ]; then
		echo "$RUN_DESCRIPTION timed out"
	else
		echo "$RUN_DESCRIPTION failed with status $RUN_STATUS"
	fi
	exit 1
}

if [ "$#" -gt 0 ]; then
	CRIU=$(realpath "$1")
	unset CRIU_LIBS_DIR
else
	CRIU="$ROOT/criu/criu"
	make -C "$ROOT" cuda_plugin
	mkdir "$PLUGIN_DIR"
	cp "$PLUGIN_BUILD_DIR/cuda_plugin.so" "$PLUGIN_DIR/cuda_plugin.so"
	export CRIU_LIBS_DIR="$PLUGIN_DIR"
fi
make -C "$MOCK_DIR" cuda-checkpoint libcuda.so.1 unsupported/libcuda.so.1

# A supported Driver API wins even when the CLI is installed. Make every CLI
# invocation fail so success also proves that the fallback was not probed.
next_case
CLI_MARKER="$IMAGE_DIR/cli-invoked"
run_success "supported Driver API dump" env \
	CRIU_FAULT=138 \
	CRIU_CUDA_MOCK_CLI_FAIL=1 \
	CRIU_CUDA_MOCK_CLI_MARKER="$CLI_MARKER" \
	PATH="$MOCK_DIR:$PATH" \
	LD_LIBRARY_PATH="$MOCK_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
	"$CRIU" dump \
	--no-default-config \
	--tree "$TARGET_PID" \
	--images-dir "$IMAGE_DIR" \
	--log-file dump.log \
	--verbosity=4 \
	--plugin-option=cuda_plugin.timeout=1 \
	--shell-job \
	-R \
	--timeout 10
grep -q "selected Driver API backend" "$IMAGE_DIR/dump.log"
if grep -q "selected cuda-checkpoint CLI backend" "$IMAGE_DIR/dump.log"; then
	echo "supported Driver API unexpectedly selected the CLI backend"
	exit 1
fi
if [ -e "$CLI_MARKER" ]; then
	echo "supported Driver API unexpectedly probed the CLI backend"
	exit 1
fi
stop_target

# Drivers below the direct API support floor use the CLI backend from the same
# shared object. An explicit auto value has the same behavior as omission.
next_case
CLI_MARKER="$IMAGE_DIR/cli-invoked"
run_success "cuda-checkpoint CLI fallback dump" env \
	CRIU_FAULT=138 \
	CRIU_CUDA_MOCK_CLI_MARKER="$CLI_MARKER" \
	PATH="$MOCK_DIR:$PATH" \
	LD_LIBRARY_PATH="$MOCK_DIR/unsupported${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
	"$CRIU" dump \
	--no-default-config \
	--tree "$TARGET_PID" \
	--images-dir "$IMAGE_DIR" \
	--log-file dump.log \
	--verbosity=4 \
	--plugin-option=cuda_plugin.backend=auto \
	--shell-job \
	-R \
	--timeout 10
grep -q "selected cuda-checkpoint CLI backend" "$IMAGE_DIR/dump.log"
if grep -q "selected Driver API backend" "$IMAGE_DIR/dump.log"; then
	echo "unsupported Driver API unexpectedly remained selected"
	exit 1
fi
if [ ! -s "$CLI_MARKER" ]; then
	echo "cuda-checkpoint CLI fallback was not invoked"
	exit 1
fi
stop_target

# Plugins receive the same argument list and ignore options they do not own.
# Repeating a recognized option preserves order, so the last value selects the
# CLI without inspecting the otherwise supported Driver API.
next_case
CLI_MARKER="$IMAGE_DIR/cli-invoked"
DRIVER_MARKER="$IMAGE_DIR/driver-probed"
run_success "forced cuda-checkpoint CLI dump" env \
	CRIU_FAULT=138 \
	CRIU_CUDA_MOCK_CLI_MARKER="$CLI_MARKER" \
	CRIU_CUDA_MOCK_DRIVER_MARKER="$DRIVER_MARKER" \
	PATH="$MOCK_DIR:$PATH" \
	LD_LIBRARY_PATH="$MOCK_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
	"$CRIU" dump \
	--no-default-config \
	--tree "$TARGET_PID" \
	--images-dir "$IMAGE_DIR" \
	--log-file dump.log \
	--verbosity=4 \
	--plugin-option=cuda_plugin.backend=driver-api \
	--plugin-option=unrelated_plugin.option=value \
	--plugin-option=cuda_plugin.unknown=value \
	--plugin-option=cuda_plugin.back \
	--plugin-option=cuda_plugin.backend=cuda-checkpoint \
	--plugin-option=cuda_plugin.back=driver-api \
	--plugin-option=cuda_plugin.timeout=0 \
	--shell-job \
	-R \
	--timeout 10
grep -q "selected cuda-checkpoint CLI backend" "$IMAGE_DIR/dump.log"
if [ -e "$DRIVER_MARKER" ]; then
	echo "forced cuda-checkpoint backend unexpectedly probed the Driver API"
	exit 1
fi
if [ ! -s "$CLI_MARKER" ]; then
	echo "forced cuda-checkpoint backend was not invoked"
	exit 1
fi
stop_target

# Both backends accept positive helper deadlines, including the maximum value.
# This option does not impose a deadline on an in-process Driver API call.
for TIMEOUT_VALUE in 1 4294967295; do
	for BACKEND in driver-api cuda-checkpoint; do
		next_case
		run_success "$BACKEND with helper timeout $TIMEOUT_VALUE" env \
			CRIU_FAULT=138 \
			PATH="$MOCK_DIR:$PATH" \
			LD_LIBRARY_PATH="$MOCK_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
			"$CRIU" dump \
			--no-default-config \
			--tree "$TARGET_PID" \
			--images-dir "$IMAGE_DIR" \
			--log-file dump.log \
			--verbosity=4 \
			"--plugin-option=cuda_plugin.backend=$BACKEND" \
			"--plugin-option=cuda_plugin.timeout=$TIMEOUT_VALUE" \
			--shell-job \
			-R \
			--timeout 10
		case "$BACKEND" in
		driver-api) grep -q 'selected Driver API backend' "$IMAGE_DIR/dump.log" ;;
		cuda-checkpoint) grep -q 'selected cuda-checkpoint CLI backend' "$IMAGE_DIR/dump.log" ;;
		esac
		stop_target
	done
done

# A forced Driver API backend below the support floor is a hard error. The
# plugin must not recover by probing the available CLI backend.
next_case
CLI_MARKER="$IMAGE_DIR/cli-invoked"
set +e
timeout 30s env \
	CRIU_FAULT=138 \
	CRIU_CUDA_MOCK_CLI_MARKER="$CLI_MARKER" \
	PATH="$MOCK_DIR:$PATH" \
	LD_LIBRARY_PATH="$MOCK_DIR/unsupported${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
	"$CRIU" dump \
	--no-default-config \
	--tree "$TARGET_PID" \
	--images-dir "$IMAGE_DIR" \
	--log-file dump.log \
	--verbosity=4 \
	--plugin-option=cuda_plugin.backend=driver-api \
	--shell-job \
	-R \
	--timeout 10
STATUS=$?
set -e
if [ "$STATUS" -eq 0 ]; then
	echo "forced unsupported Driver API backend unexpectedly succeeded"
	exit 1
fi
if [ "$STATUS" -eq 124 ]; then
	echo "forced unsupported Driver API backend timed out"
	exit 1
fi
grep -q "Requested Driver API backend is unavailable: -95" "$IMAGE_DIR/dump.log"
if [ -e "$CLI_MARKER" ]; then
	echo "forced unsupported Driver API backend probed the CLI backend"
	exit 1
fi
stop_target

# A forced CLI backend that cannot be probed is also a hard error and must not
# inspect an otherwise supported Driver API backend.
next_case
CLI_MARKER="$IMAGE_DIR/cli-invoked"
DRIVER_MARKER="$IMAGE_DIR/driver-probed"
set +e
timeout 30s env \
	CRIU_FAULT=138 \
	CRIU_CUDA_MOCK_CLI_FAIL=1 \
	CRIU_CUDA_MOCK_CLI_MARKER="$CLI_MARKER" \
	CRIU_CUDA_MOCK_DRIVER_MARKER="$DRIVER_MARKER" \
	PATH="$MOCK_DIR:$PATH" \
	LD_LIBRARY_PATH="$MOCK_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
	"$CRIU" dump \
	--no-default-config \
	--tree "$TARGET_PID" \
	--images-dir "$IMAGE_DIR" \
	--log-file dump.log \
	--verbosity=4 \
	--plugin-option=cuda_plugin.backend=cuda-checkpoint \
	--shell-job \
	-R \
	--timeout 10
STATUS=$?
set -e
if [ "$STATUS" -eq 0 ]; then
	echo "forced unavailable cuda-checkpoint backend unexpectedly succeeded"
	exit 1
fi
if [ "$STATUS" -eq 124 ]; then
	echo "forced unavailable cuda-checkpoint backend timed out"
	exit 1
fi
grep -q "Requested cuda-checkpoint CLI backend is unavailable" "$IMAGE_DIR/dump.log"
if [ -e "$DRIVER_MARKER" ]; then
	echo "forced unavailable cuda-checkpoint backend probed the Driver API"
	exit 1
fi
stop_target

# Invalid, empty, and missing values fail before either backend is probed.
for OPTION_ARG in backend=invalid backend= backend \
	timeout=invalid timeout= timeout timeout=-1 timeout=-18446744073709551615 \
	timeout=4294967296 timeout=18446744073709551616 timeout=1x 'timeout= 1'; do
	next_case
	CLI_MARKER="$IMAGE_DIR/cli-invoked"
	DRIVER_MARKER="$IMAGE_DIR/driver-probed"
	set +e
	timeout 30s env \
		CRIU_FAULT=138 \
		CRIU_CUDA_MOCK_CLI_MARKER="$CLI_MARKER" \
		CRIU_CUDA_MOCK_DRIVER_MARKER="$DRIVER_MARKER" \
		PATH="$MOCK_DIR:$PATH" \
		LD_LIBRARY_PATH="$MOCK_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
		"$CRIU" dump \
		--no-default-config \
		--tree "$TARGET_PID" \
		--images-dir "$IMAGE_DIR" \
		--log-file dump.log \
		--verbosity=4 \
		"--plugin-option=cuda_plugin.$OPTION_ARG" \
		--shell-job \
		-R \
		--timeout 10
	STATUS=$?
	set -e
	if [ "$STATUS" -eq 0 ]; then
		echo "invalid cuda_plugin.$OPTION_ARG unexpectedly succeeded"
		exit 1
	fi
	if [ "$STATUS" -eq 124 ]; then
		echo "invalid cuda_plugin.$OPTION_ARG timed out"
		exit 1
	fi
	grep -Eq "Invalid cuda_plugin.(backend|timeout) value|cuda_plugin.(backend|timeout) requires a value" "$IMAGE_DIR/dump.log"
	if [ -e "$CLI_MARKER" ] || [ -e "$DRIVER_MARKER" ]; then
		echo "invalid cuda_plugin.$OPTION_ARG probed a backend"
		exit 1
	fi
	stop_target
done

# A failure while querying a present Driver API is a hard initialization error,
# not evidence that the API is unsupported. It must not fall back to the CLI.
next_case
CLI_MARKER="$IMAGE_DIR/cli-invoked"
set +e
timeout 30s env \
	CRIU_FAULT=138 \
	CRIU_CUDA_MOCK_DRIVER_VERSION_ERROR=1 \
	CRIU_CUDA_MOCK_CLI_MARKER="$CLI_MARKER" \
	PATH="$MOCK_DIR:$PATH" \
	LD_LIBRARY_PATH="$MOCK_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
	"$CRIU" dump \
	--no-default-config \
	--tree "$TARGET_PID" \
	--images-dir "$IMAGE_DIR" \
	--log-file dump.log \
	--verbosity=4 \
	--shell-job \
	-R \
	--timeout 10
STATUS=$?
set -e
if [ "$STATUS" -eq 0 ]; then
	echo "CUDA driver-version query error unexpectedly succeeded"
	exit 1
fi
if [ "$STATUS" -eq 124 ]; then
	echo "CUDA driver-version query error timed out"
	exit 1
fi
if ! grep -q "cuDriverGetVersion(0) failed: CUDA_ERROR_MOCK (1): mock CUDA error" "$IMAGE_DIR/dump.log"; then
	echo "CUDA driver-version query did not report the injected error"
	exit 1
fi
if ! grep -q "Unable to probe Driver API backend: -1" "$IMAGE_DIR/dump.log"; then
	echo "CUDA Driver API probe error was not propagated"
	exit 1
fi
if grep -q "selected cuda-checkpoint CLI backend" "$IMAGE_DIR/dump.log"; then
	echo "CUDA driver-version query error fell back to the CLI backend"
	exit 1
fi
if [ -e "$CLI_MARKER" ]; then
	echo "CUDA driver-version query error probed the CLI backend"
	exit 1
fi

echo "Single CUDA plugin backend selection PASS"
