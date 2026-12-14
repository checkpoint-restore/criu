#!/bin/bash

# Check snapshots
set -e
source `dirname $0`/criu-lib.sh
prep
mount_tmpfs_to_dump
# socket_dgram_zero: skb->peeked persists across intermediate --leave-running dumps
./test/zdtm.py run --all --keep-going --report report --parallel 4 --pre 3 --snaps -x 'maps04' -x 'socket_dgram_zero' || fail
./test/zdtm.py run --all --keep-going --report report --parallel 4 --pre 3 --snaps --page-server -x 'maps04' -x 'socket_dgram_zero' || fail
