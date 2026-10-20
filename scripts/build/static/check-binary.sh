#!/bin/sh
#
# Verify the link mode and optional features of the packaged CRIU executable.
#
# Usage: check-binary.sh [--fully-static] BINARY [PLUGIN...]

set -eu
export LC_ALL=C

shared_glibc=true
if [ "${1:-}" = --fully-static ]; then
	shared_glibc=false
	shift
fi
if [ "$#" -lt 1 ]; then
	echo "Usage: $0 [--fully-static] BINARY [PLUGIN...]" >&2
	exit 1
fi

binary=$1
shift

fail()
{
	echo "error: $binary: $*" >&2
	exit 1
}

# $1 is defined in the binary.
linked()
{
	nm --defined-only "$binary" | grep -q " $1\$"
}

program_headers=$(readelf -lW "$binary") || fail "cannot read ELF program headers"
dynamic_section=$(readelf -d "$binary") || fail "cannot read ELF dynamic section"

if "$shared_glibc"; then
	interp=$(printf '%s\n' "$program_headers" | sed -n 's|.*Requesting program interpreter: .*/\([^/]*\)]|\1|p')
	[ -n "$interp" ] || fail "missing ELF interpreter"
	needed=$(printf '%s\n' "$dynamic_section" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
	printf '%s\n' "$needed" | grep -Fxq libc.so.6 || fail "missing shared glibc"
	for lib in $needed; do
		case "$lib" in
		libc.so.6|libm.so.6|libdl.so.2|libpthread.so.0|librt.so.1|"$interp") ;;
		*) fail "unexpected shared library: $lib" ;;
		esac
	done
else
	if printf '%s\n' "$program_headers" | grep -q INTERP; then
		fail "has an ELF interpreter; it is not fully static"
	fi
	if printf '%s\n' "$dynamic_section" | grep -q '(NEEDED)'; then
		fail "depends on shared libraries; it is not fully static"
	fi
fi

linked LZ4_compress_fast || fail "was built without LZ4 compression support"
linked nft_run_cmd_from_buffer || fail "was built without nftables support"
linked is_selinux_enabled || fail "was built without SELinux support"

for plugin; do
	linked "${plugin}_plugin_desc" || fail "was built without the $plugin plugin"
done

echo "$binary: OK"
