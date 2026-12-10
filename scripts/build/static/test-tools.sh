#!/bin/sh

set -eu

dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Keep ELF inspection failures independent of the host's tool versions.
mkdir "$work/bin"
cat > "$work/bin/readelf" <<'EOF'
#!/bin/sh
if [ "$1" = "${READELF_FAIL:-}" ]; then
	exit 1
fi
case "$1" in
-lW) printf '%s\n' "${PROGRAM_HEADERS:-}" ;;
-d) printf '%s\n' "${DYNAMIC_SECTION:-}" ;;
esac
EOF
cat > "$work/bin/nm" <<'EOF'
#!/bin/sh
printf '%s\n' '0 T LZ4_compress_fast' '0 T nft_run_cmd_from_buffer' '0 T is_selinux_enabled'
EOF
chmod +x "$work/bin/readelf" "$work/bin/nm"
PATH="$work/bin:$PATH"
export PATH

"$dir/check-binary.sh" --fully-static unused
for option in -lW -d; do
	if READELF_FAIL="$option" "$dir/check-binary.sh" --fully-static unused >"$work/check.log" 2>&1; then
		echo "Accepted a binary after readelf $option failed" >&2
		exit 1
	fi
	grep -q 'cannot read ELF' "$work/check.log"
done
if PROGRAM_HEADERS=INTERP "$dir/check-binary.sh" --fully-static unused >"$work/check.log" 2>&1; then
	echo 'Accepted a binary with an ELF interpreter' >&2
	exit 1
fi
grep -q 'has an ELF interpreter' "$work/check.log"
if DYNAMIC_SECTION='(NEEDED)' "$dir/check-binary.sh" --fully-static unused >"$work/check.log" 2>&1; then
	echo 'Accepted a binary with shared libraries' >&2
	exit 1
fi
grep -q 'depends on shared libraries' "$work/check.log"

PROGRAM_HEADERS='INTERP [Requesting program interpreter: /lib/ld-linux.so.2]'
DYNAMIC_SECTION='(NEEDED) Shared library: [libc.so.6]'
export PROGRAM_HEADERS DYNAMIC_SECTION
"$dir/check-binary.sh" unused
for dependency in liblz4.so.1 libcuda.so.1; do
	if DYNAMIC_SECTION="$(printf '%s\n' "$DYNAMIC_SECTION" "(NEEDED) Shared library: [$dependency]")" \
	   "$dir/check-binary.sh" unused >"$work/check.log" 2>&1; then
		echo "Accepted a shared dependency on $dependency" >&2
		exit 1
	fi
	grep -Fq "unexpected shared library: $dependency" "$work/check.log"
done
if PROGRAM_HEADERS='' "$dir/check-binary.sh" unused >"$work/check.log" 2>&1; then
	echo 'Accepted a glibc build without an interpreter' >&2
	exit 1
fi
grep -q 'missing ELF interpreter' "$work/check.log"
if DYNAMIC_SECTION='' "$dir/check-binary.sh" unused >"$work/check.log" 2>&1; then
	echo 'Accepted a glibc build without shared glibc' >&2
	exit 1
fi
grep -q 'missing shared glibc' "$work/check.log"

# A dry run must bypass compiler probes and leave the source tree alone.
cat > "$work/bin/probe" <<EOF
#!/bin/sh
touch "$work/compiler-used"
exit 1
EOF
chmod +x "$work/bin/probe"
dry_run()
{
	make -C "$dir/../../.." -n static CC="$work/bin/probe" "$@"
}
unset LIBC
dry_run >"$work/default.log"
grep -Fq 'build/static/criu' "$work/default.log"
dry_run LIBC=glibc >"$work/glibc.log"
cmp "$work/default.log" "$work/glibc.log"
dry_run LIBC=musl >"$work/musl.log"
grep -Fq 'build/static/musl/criu' "$work/musl.log"
if dry_run LIBC=unknown >"$work/error.log" 2>&1; then
	echo 'Accepted an unknown libc' >&2
	exit 1
fi
grep -Fq "unsupported LIBC 'unknown'" "$work/error.log"
test ! -e "$work/compiler-used"
echo "Static build tool checks PASS"
