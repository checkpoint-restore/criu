# Enter before nmk configures the ordinary build. Recursive make keeps its
# jobserver, and the packaging script supplies the flags for the CRIU build.
ifneq ($(MAKECMDGOALS),static)
$(error run the static build separately from other goals)
endif
LIBC ?= glibc
static_out := build/static
ifeq ($(LIBC),musl)
static_out := $(static_out)/musl
else ifneq ($(LIBC),glibc)
$(error unsupported LIBC '$(LIBC)' (use glibc or musl))
endif
MAKEOVERRIDES :=
export PLUGINS
.PHONY: static
static:
ifneq ($(findstring n,$(firstword -$(MAKEFLAGS))),)
	@echo 'Build $(static_out)/criu'
else
	+scripts/build/static/build.sh "$(MAKE)" "$(LIBC)" "$(static_out)"
endif
