#!/bin/sh
# Alpine ships the libdrm headers and shared libraries without static archives.
set -eu

apk add --no-cache abuild meson

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

# Use the packaging recipe that produced the installed headers. abuild
# verifies the source checksum and applies any distribution patches.
commit=$(apk query --from installed --fields commit libdrm | sed -n 's/^Commit: //p')
test -n "$commit"
wget -O aports.tar.gz "https://gitlab.alpinelinux.org/alpine/aports/-/archive/$commit/aports-$commit.tar.gz?path=main/libdrm"
tar -xzf aports.tar.gz --strip-components=1
cd main/libdrm
release=$(cut -d. -f1,2 /etc/alpine-release)
DISTFILES_MIRROR="https://distfiles.alpinelinux.org/distfiles/v$release" abuild -F unpack prepare

meson setup output src/*/ --default-library=static --auto-features=disabled -Damdgpu=enabled
meson compile -C output drm drm_amdgpu
cp output/libdrm.a output/amdgpu/libdrm_amdgpu.a "$(pkg-config --variable=libdir libdrm)/"
