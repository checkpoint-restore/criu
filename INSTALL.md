## Building CRIU from source code

First, you need to install compile-time dependencies. Check [Installation dependencies](https://criu.org/Installation#Dependencies) for more info.

To compile CRIU, run:
```
make
```
This should create the `./criu/criu` executable.

To change the default behaviour of CRIU, the following variables can be passed
to the make command:

 * **NETWORK_LOCK_DEFAULT**, can be set to one of the following
   values: `NETWORK_LOCK_IPTABLES`, `NETWORK_LOCK_NFTABLES`,
   `NETWORK_LOCK_SKIP`. CRIU defaults to `NETWORK_LOCK_IPTABLES`
   if nothing is specified. If another network locking backend is
   needed, `make` can be called like this:
   `make NETWORK_LOCK_DEFAULT=NETWORK_LOCK_NFTABLES`

### Static builds

`make static` defaults to `LIBC=glibc` and produces `build/static/criu`.
Docker or Podman builds it in Debian with CRIU's dependencies linked from
static archives. At runtime it uses the host's glibc and ELF loader, which
lets CRIU open host libraries with `dlopen()`. On another distribution,
the host's loader and glibc must provide the `GLIBC_*` versions listed by
`readelf --version-info build/static/criu`.

`make static LIBC=musl` produces a fully static executable at
`build/static/musl/criu`. It needs a matching CPU architecture and kernel
support for the workload.

Both builds accept `PLUGINS`, a list of plugin directories under
`plugins/`. They register only the plugins built into the executable and
reject `--libdir` and `CRIU_LIBS_DIR`. Restore requires every plugin named
in the image inventory to be available.

`criu --version` reports the built-in plugins, which are initialized for
every dump and restore and accept `--plugin-option` as usual. Images record
the plugins they require by name, so a binary with a plugin built in
restores images dumped with the same plugin loaded as a `.so`, and vice
versa. Only plugins with a `builtin.o` target in their Makefile can be built
in.

For `LIBC=musl` on a glibc host, Docker or Podman builds CRIU in Alpine.
The container installs the build dependencies and their static archives.
Both container builds try Docker first. Set `CONTAINER_RUNTIME=podman` to
select Podman explicitly.

For `LIBC=musl` on a musl host, the build uses the local toolchain. Install the CRIU
build dependencies and their static archives, Bash and GNU tar.

The build checks the executable for LZ4, nftables and SELinux support.
The regular build continues to produce `criu/criu` in the same checkout.

Build the CUDA plugin with shared glibc to use both backends in one CRIU
executable.

```
make static PLUGINS=cuda
```

`build/static/criu` can load the NVIDIA driver's `libcuda.so.1`
on the target host. The plugin selects the Driver API when supported and
falls back to the installed `cuda-checkpoint` utility on older drivers.
Pass `--plugin-option=cuda_plugin.backend=driver-api` to require the Driver
API. GPU device mapping also uses the host driver library.

Use `make static LIBC=musl PLUGINS=cuda` for a fully static binary. It
uses the `cuda-checkpoint` utility and cannot load `libcuda.so.1` for the
Driver API or `cuda_plugin.device-map`.

Use `make static PLUGINS=amdgpu` for the AMDGPU plugin, or
`make static PLUGINS="amdgpu cuda"` for both GPU plugins. The default
glibc build uses the static archives from Debian's `libdrm-dev` package.
Native musl builds with AMDGPU need the libdrm headers, `libdrm.a` and
`libdrm_amdgpu.a`. The Alpine container builds the two archives from
the distribution source matching its installed libdrm package.

## Installing CRIU from source code

Once CRIU is built one can easily setup the complete CRIU package
(which includes executable itself, CRIT tool, libraries, manual
and etc) simply typing
```
make install
```
this command accepts the following variables:

 * **DESTDIR**, to specify global root where all components will be placed under (empty by default);
 * **PREFIX**, to specify additional prefix for path of every component installed (`/usr/local` by default);
 * **BINDIR**, to specify where to put CRIT tool (`$(PREFIX)/bin` by default);
 * **SBINDIR**, to specify where to put CRIU executable (`$(PREFIX)/sbin` by default);
 * **MANDIR**, to specify directory for manual pages (`$(PREFIX)/share/man` by default);
 * **LIBDIR**, to specify directory where to put libraries (guess the correct path  by default).

Thus one can type
```
make DESTDIR=/some/new/place install
```
and get everything installed under `/some/new/place`.

## Uninstalling CRIU

To clean up previously installed CRIU instance one can type
```
make uninstall
```
and everything should be removed. Note though that if some variable (**DESTDIR**, **BINDIR**
and such) has been used during installation procedure, the same *must* be passed with
uninstall action.
