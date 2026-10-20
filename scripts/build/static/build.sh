#!/usr/bin/env bash
# Run from the CRIU source root with GNU make's jobserver.
set -euo pipefail

make=$1
libc=$2
out=$PWD/$3
dockerfile=scripts/build/Dockerfile.static
if [[ $libc == musl ]]; then
	dockerfile+=.musl
	# CC may include a compiler wrapper and flags.
	read -r -a compiler <<< "${CC:-cc}"
	macros=$("${compiler[@]}" -dM -E -x c -include features.h /dev/null)
fi

dir=$PWD/scripts/build/static
mkdir -p "$out"

# CRIU builds in-tree. Compile in a private copy so changing link mode
# cannot reuse objects from the previous build or clean the caller's tree.
work=$(mktemp -d "$out/.build.XXXXXXXX")
trap 'rm -rf "$work"' EXIT

if [[ $libc == glibc ]] || grep -q '^#define __GLIBC__ ' <<< "$macros"; then
	runtimes=(docker podman)
	if [[ -n ${CONTAINER_RUNTIME:-} ]]; then
		runtimes=("$CONTAINER_RUNTIME")
	fi
	for runtime in "${runtimes[@]}"; do
		if "$runtime" info >/dev/null 2>&1; then
			echo "Building CRIU with $libc using $runtime"
			"$runtime" build -f "$dockerfile" -o "$work" .
			mv -f "$work/criu" "$out/criu"
			exit 0
		fi
	done
	echo "make static LIBC=$libc needs a working container runtime (tried: ${runtimes[*]})" >&2
	exit 1
fi

tar --exclude-vcs --exclude-vcs-ignores --exclude=./build -cf - . | tar -xf - -C "$work"
"$make" -C "$work" mrproper

export PKG_CONFIG="${PKG_CONFIG:-pkg-config} --static"
export LDFLAGS="${LDFLAGS:-} -static"
"$make" -C "$work" criu STATIC=1 CC="${CC:-cc}" NO_GNUTLS=1 CONFIG_AMDGPU=n \
	${LIB_NFTABLES+"LIB_NFTABLES=$LIB_NFTABLES"}
"$dir/check-binary.sh" --fully-static "$work/criu/criu"
mv -f "$work/criu/criu" "$out/criu"
