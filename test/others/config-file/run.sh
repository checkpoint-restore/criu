#!/bin/bash
# This script tries to run criu with different options to ensure
# the configuration file and option handling does not break.
#
# The options have been selected by looking at the existing
# test code coverage and missing code coverage should be handled
# by the options used in this file.
#
# This script tries to only exit if criu crashes. A return value
# of '1' should not stop the script, except in the expect_* checks
# at the end.

set -xbm

# shellcheck source=test/others/env.sh
source ../env.sh

if [ ! -d /etc/criu ]; then
	mkdir -p /etc/criu
fi

if [ ! -e /etc/criu/default.conf ]; then
	touch /etc/criu/default.conf
fi

# This tries to capture any exit codes other than 0 and 1
# Especially looking for crashes
trap '
RESULT=$?
if [[ $RESULT -gt 1 ]]; then
	echo "unexpected exit code $RESULT"
	exit 2
fi
' CHLD

# Just some random combination of flags
$CRIU check --pre-dump-mode read --auto-dedup --page-server --track-mem --display-stats -v0
$CRIU check --pre-dump-mode splice --auto-dedup --page-server --track-mem --display-stats -v0
$CRIU check --pre-dump-mode splice --auto-dedup --page-server --track-mem --display-stats -v0 --conf conf1.test
$CRIU check --pre-dump-mode splice --auto-dedup --page-server --track-mem --display-stats -v0 --conf=conf1.test
$CRIU check --pre-dump-mode invalid --auto-dedup --page-server --track-mem --display-stats -v0 --conf=conf1.test
$CRIU check --pre-dump-mode splice --auto-dedup --page-server --track-mem --display-stats -v0 --conf conf2.test
$CRIU check --pre-dump-mode splice --auto-dedup --page-server --track-mem --display-stats -v0 --conf=conf2.test
$CRIU check --pre-dump-mode invalid --auto-dedup --page-server --track-mem --display-stats -v0 --conf=conf2.test
$CRIU check --pre-dump-mode splice --auto-dedup --page-server --track-mem --display-stats -v0 --conf conf3.test
$CRIU check --pre-dump-mode splice --auto-dedup --page-server --track-mem --display-stats -v0 --conf=conf3.test
$CRIU check --pre-dump-mode invalid --auto-dedup --page-server --track-mem --display-stats -v0 --conf=conf3.test
$CRIU check --no-default-config
$CRIU check --no-default-config --config=conf
$CRIU check --no-default-config --config=conf1.test
$CRIU check --no-default-config --config=conf1.test --help
$CRIU check --no-default-config --config=conf1.test --h
$CRIU check --no-default-config --config=conf2.test
$CRIU check --no-default-config --config=conf2.test --help
$CRIU check --no-default-config --config=conf2.test --h
$CRIU check --no-default-config --config=conf3.test
$CRIU check --no-default-config --config=conf3.test --help
$CRIU check --no-default-config --config=conf3.test --h

if [ ! -e "$HOME"/.criu.default ]; then
	touch "$HOME"/.criu.default
fi
$CRIU check --pre-dump-mode read --auto-dedup --page-server --track-mem --display-stats -v0 -s -t "-1"
$CRIU check --pre-dump-mode read --auto-dedup --page-server --track-mem --display-stats -S -R -vvvvvv
$CRIU check --pre-dump-mode read --auto-dedup --page-server --track-mem --display-stats -J invalidjoin-invalid
$CRIU check --pre-dump-mode read --auto-dedup --page-server --track-mem --display-stats -d -r
$CRIU check --pre-dump-mode read --auto-dedup --page-server --track-mem --display-stats -d -r none
unset HOME
$CRIU check --close
export HOME=/ROOOOT
$CRIU check --close
$CRIU check --port
$CRIU check --port 20000
$CRIU check --port some-port -l
CRIU_CONFIG_FILE=conf $CRIU check --port some-port -l
CRIU_CONFIG_FILE=conf1.test $CRIU check
CRIU_CONFIG_FILE=conf2.test $CRIU check
CRIU_CONFIG_FILE=conf3.test $CRIU check
CRIU_CONFIG_FILE=conf1.test $CRIU check --port some-port -l
CRIU_CONFIG_FILE=conf2.test $CRIU check --port some-port -l
CRIU_CONFIG_FILE=conf3.test $CRIU check --port some-port -l
$CRIU check --ms -L
CRIU_DEPRECATED=1 $CRIU check --ms
CRIU_DEPRECATED=1 $CRIU check
$CRIU check -l
$CRIU check -l 17
$CRIU check -L
$CRIU check -L 13
$CRIU check -L /tmp
$CRIU check --skip-mnt
$CRIU check --skip-mnt 13
$CRIU check --skip-mnt -13
$CRIU check --skip-mnt /tmp
$CRIU check --force-irmap --link-remap --evasive-devices
$CRIU check -M 1:2 --status-fd
$CRIU check -M 1:2 --status-fd 1 --ps-socket 1
$CRIU check -M 1:2 --status-fd 1 --ps-socket 1 -D
$CRIU check -M 1:2 --status-fd 1 --ps-socket 1 --port 4242
$CRIU check -M 1:2 --status-fd 1 --ps-socket one
$CRIU check -M 1:2 --status-fd one
$CRIU check --cgroup-props conf.test --cgroup-props-file conf.test
$CRIU -V
$CRIU dump --file-validation
$CRIU restore --file-validation 1
$CRIU check --file-validation filesizefilesize
$CRIU dump --file-validation filesize
$CRIU restore --file-validation buildid
$CRIU check --file-validation buildid --deprecated

# Numbers with trailing garbage or out of range must be rejected
expect_bad_arg() {
	local out rc

	out=$($CRIU check "$@" 2>&1)
	rc=$?
	if [ $rc -ne 1 ] || ! grep -q "invalid argument for" <<<"$out"; then
		echo "criu did not reject: $*"
		exit 1
	fi
}

expect_good_arg() {
	local out

	out=$($CRIU check "$@" 2>&1)
	if grep -q "invalid argument for" <<<"$out"; then
		echo "criu rejected: $*"
		exit 1
	fi
}

expect_bad_arg -t 12x
expect_bad_arg -v4x
expect_bad_arg --close 3x
expect_bad_arg --close -1
expect_bad_arg --port 99999
expect_bad_arg --timeout 5x
expect_bad_arg --timeout -5
expect_bad_arg --ps-socket 1x
expect_bad_arg --ps-socket -1
expect_bad_arg --status-fd 3x
expect_bad_arg --status-fd -1
expect_bad_arg --ghost-limit ""
expect_bad_arg --ghost-limit abc
expect_bad_arg --ghost-limit -1
expect_bad_arg --ghost-limit 10k
expect_bad_arg --ghost-limit 10MB
expect_bad_arg --ghost-limit 1K2M
expect_bad_arg --ghost-limit 18446744073709551616
expect_bad_arg --ghost-limit 17592186044416G
expect_good_arg -t 1
expect_good_arg -v4
expect_good_arg --close 99
expect_good_arg --port 20000
expect_good_arg --timeout 5
expect_good_arg --ghost-limit 0
expect_good_arg --ghost-limit 4096
expect_good_arg --ghost-limit 10K
expect_good_arg --ghost-limit 1M
expect_good_arg --ghost-limit 1G

# Only the config file supplies "version". A log filename containing
# --config= must not override the selected file.
$CRIU --config /dev/stdin -o run--config=demo.log <<<version || exit 1
$CRIU --config=/dev/stdin -o run--config=demo.log <<<version || exit 1

# A property list must not end after a ','. criu parses --cgroup-props
# before it looks for the task, so a PID above pid_max is enough here.
cgroup_props_errors() {
	$CRIU dump -t 2147483647 --cgroup-props "$1" 2>&1 | grep "Error.*cg-prop: "
}

expect_bad_cgroup_props() {
	if ! cgroup_props_errors "$1" | grep -q "Expected property name"; then
		echo "criu did not reject cgroup properties: $1"
		exit 1
	fi
}

expect_good_cgroup_props() {
	if [ -n "$(cgroup_props_errors "$1")" ]; then
		echo "criu rejected cgroup properties: $1"
		exit 1
	fi
}

cgp_prefix=$'"cpu":\n - "strategy": "replace"\n - "properties": '
expect_bad_cgroup_props "${cgp_prefix}[\"cpu.shares\","
expect_bad_cgroup_props "${cgp_prefix}[\"cpu.shares\", \"cpu.cfs_quota_us"
expect_good_cgroup_props "${cgp_prefix}[\"cpu.shares\", \"cpu.cfs_quota_us\"]"
expect_good_cgroup_props "${cgp_prefix}[]"
exit 0
