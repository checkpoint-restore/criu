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

# Plugin directories opt in with a builtin.o target.
read -r -a plugins <<< "${PLUGINS:-}"
unset PLUGINS
for plugin in "${plugins[@]}"; do
	if [[ ! $plugin =~ ^[a-zA-Z0-9_]+$ ]] || ! grep -q '^builtin.o:' "plugins/$plugin/Makefile"; then
		echo "plugins/$plugin cannot be built into a static binary" >&2
		exit 1
	fi
done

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
			"$runtime" build -f "$dockerfile" --build-arg "PLUGINS=${plugins[*]}" -o "$work" .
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
	${LIB_NFTABLES+"LIB_NFTABLES=$LIB_NFTABLES"} PLUGINS="${plugins[*]}"
"$dir/check-binary.sh" --fully-static "$work/criu/criu" "${plugins[@]}"
mv -f "$work/criu/criu" "$out/criu"
