#!/bin/bash

# Check known fault injections
set -e
source `dirname $0`/criu-lib.sh
prep

# Run before the freezer tests and cgroupv2_00, which can already change
# the host options. Fault 139 forces CRIU to mount cgroup2 on dump.
cgroup2_options()
{
	awk '/ - cgroup2 / { print $NF; exit }' /proc/self/mountinfo
}

cg2_opts=$(cgroup2_options) || fail
./test/zdtm.py run -t zdtm/static/cgroupns --fault 139 || fail

# Exhausting the namespace quota forces the yard to use a bind mount.
# Make only the test's view read-only and verify that it stays that way.
if awk '$4 == "/" && $5 == "/sys/fs/cgroup" && / - cgroup2 / { found = 1 } END { exit !found }' /proc/self/mountinfo; then
	unshare --mount --propagation private sh -ec '
		mount -o remount,bind,ro /sys/fs/cgroup
		./test/zdtm.py run -t zdtm/static/cgroupns --fault 141
		findmnt -n -o VFS-OPTIONS --target /sys/fs/cgroup | grep -qw ro
	' || fail
fi

case ",$cg2_opts," in
	*,nsdelegate,*|*,favordynmods,*|*,memory_localevents,*|\
	*,memory_recursiveprot,*|*,memory_hugetlb_accounting,*|*,pids_localevents,*)
		cg2_opts_after=$(cgroup2_options) || fail
		if [ "$cg2_opts" != "$cg2_opts_after" ]; then
			echo "cgroup2 options changed from '$cg2_opts' to '$cg2_opts_after'"
			fail
		fi
		;;
	*) echo "SKIP: no known nondefault cgroup2 option to check" ;;
esac

./test/zdtm.py run -t zdtm/static/env00 --fault 1 --report report -f h || fail
./test/zdtm.py run -t zdtm/static/unlink_fstat00 --fault 2 --report report -f h || fail
./test/zdtm.py run -t zdtm/static/maps00 --fault 3 --report report -f h || fail

# FIXME: fhandles looks broken on btrfs
findmnt --noheadings --target . | grep -q btrfs || NOBTRFS=$?
if [ $NOBTRFS -eq 1 ] ; then
	./test/zdtm.py run -t zdtm/static/inotify_irmap --fault 128 --pre 2 -f uns || fail
fi

./test/zdtm.py run -t zdtm/static/env00 --fault 129 -f uns || fail
./test/zdtm.py run -t zdtm/static/vdso01 --fault 127 || fail
./test/zdtm.py run -t zdtm/static/vdso-proxy --fault 127 --iters 3 || fail

if [ "${COMPAT_TEST}" != "y" ] ; then
	./test/zdtm.py run -t zdtm/static/vdso01 --fault 133 -f h || fail
fi

./test/zdtm.py run -t zdtm/static/mntns_ghost --fault 2 --report report || fail
./test/zdtm.py run -t zdtm/static/mntns_ghost --fault 4 --report report || fail

./test/zdtm.py run -t zdtm/static/mntns_ghost --fault 6 --report report || fail
./test/zdtm.py run -t zdtm/static/mntns_link_remap --fault 6 --report report || fail
./test/zdtm.py run -t zdtm/static/unlink_fstat03 --fault 6 --report report || fail

# Check PID namespace cleanup before and after attaching to a threaded tree.
./test/zdtm.py run -t zdtm/static/pthread00 -f ns --fault 6 --report report || fail
./test/zdtm.py run -t zdtm/static/pthread00 -f ns --fault 7 --report report || fail
./test/zdtm.py run -t zdtm/static/pthread00 -f ns --fault 7 --sibling --report report || fail

# Check PID namespace cleanup when attaching fails with only the root traced.
./test/zdtm.py run -t zdtm/static/pthread00 -f ns --fault 8 --report report || fail
./test/zdtm.py run -t zdtm/static/pthread00 -f ns --fault 8 --sibling --report report || fail

./test/zdtm.py run -t zdtm/static/env00 --fault 5 --report report || fail
./test/zdtm.py run -t zdtm/static/maps04 --fault 131 --report report --pre 2:1 || fail
./test/zdtm.py run -t zdtm/transition/maps008 --fault 131 --report report --pre 2:1 || fail
./test/zdtm.py run -t zdtm/static/maps01 --fault 132 -f h || fail
# 134 is corrupting extended registers set, should run in a sub-thread (fpu03)
# without restore (that will check if parasite corrupts extended registers)
./test/zdtm.py run -t zdtm/static/fpu03 --fault 134 -f h --norst || fail
# also check for the main thread corruption
./test/zdtm.py run -t zdtm/static/fpu00 --fault 134 -f h --norst || fail

# check set_compel_interrupt_only_mode
./test/zdtm.py run -t zdtm/static/env00 --freezecg zdtm:t --fault 137
./test/zdtm.py run -t zdtm/static/env00 --freezecg zdtm:t --fault 137 --norst
# check set_compel_interrupt_only_mode when test cgroup is frozen
./test/zdtm.py run -t zdtm/static/env00 --freezecg zdtm:f --fault 137

# vfork00 is a crfail test, so a failed dump is expected and reported as PASS.
# With FI_DUMP_CRASH, criu dump crashes instead, and zdtm must report a FAIL.
# Only show the output if the check fails, as an expected FAIL is confusing.
log=$(mktemp)
if ./test/zdtm.py run -t zdtm/static/vfork00 --fault 136 --report report -f h > "$log" 2>&1 ||
		! grep -q "Test zdtm/static/vfork00 FAIL at CRIU dump" "$log"; then
	cat "$log"
	fail
fi
rm -f "$log"
echo "zdtm/static/vfork00: criu dump crash detected as expected"

./test/zdtm.py run -t zdtm/static/cgroupv2_00 --fault 139 || fail

# 140 drops the fhandle of every mark: a cgroup2 watch gets it rebuilt
./test/zdtm.py run -t zdtm/static/inotify_cgroup2 --fault 140 -f h,ns || fail
./test/zdtm.py run -t zdtm/static/inotify_cgroup2 --fault 140 --pre 2 -f h,ns || fail
