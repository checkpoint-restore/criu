include ../../../Makefile.versions

TESTS += test_sub
TESTS += test_self
TESTS += test_notify
TESTS += test_rpc_config
TESTS += test_iters
TESTS += test_errno
TESTS += test_join_ns
TESTS += test_pre_dump
TESTS += test_check
TESTS += test_feature_check
TESTS += test_lazy_pages
TESTS += test_tls
TESTS += test_opts_reuse

# Install libcriu (headers and library) into a local staging directory so
# that nothing from the non-test part of the repo is referenced directly
# during the build or at runtime.
INSTALL_DIR:= $(CURDIR)/.install
CRIU_INCLUDE:= $(INSTALL_DIR)/include/criu
CRIU_LIB:= $(INSTALL_DIR)/lib
INSTALL_STAMP:= $(INSTALL_DIR)/.stamp
LIBCRIU_INPUTS:= $(wildcard ../../../lib/c/*.[ch]) ../../../lib/c/Makefile \
	../../../images/rpc.proto ../../../criu/include/cr-service-const.h \
	../../../lib/Makefile ../../../Makefile ../../../Makefile.install ../../../Makefile.versions

CC ?= gcc
CFLAGS:= -I$(CRIU_INCLUDE)
LDLIBS := -lcriu

all: $(TESTS)
.PHONY: all

run: all
	./run.sh
.PHONY: run

$(INSTALL_STAMP): $(LIBCRIU_INPUTS)
	$(MAKE) -C ../../.. install-lib \
		DESTDIR=$(INSTALL_DIR) PREFIX=/ LIBDIR=/lib \
		SKIP_PIP_INSTALL=1
	touch $@

$(CRIU_LIB)/libcriu.so: $(INSTALL_STAMP)
	@test -f $@ || $(MAKE) -C ../../.. install-lib \
		DESTDIR=$(INSTALL_DIR) PREFIX=/ LIBDIR=/lib \
		SKIP_PIP_INSTALL=1

$(CRIU_LIB)/libcriu.a: $(CRIU_LIB)/libcriu.so $(INSTALL_STAMP)
	@test -f $@ || $(MAKE) -C ../../.. install-lib \
		DESTDIR=$(INSTALL_DIR) PREFIX=/ LIBDIR=/lib \
		SKIP_PIP_INSTALL=1

define genb
$(1): $(1).o lib.o $(CRIU_LIB)/libcriu.so
	$(CC) $$(filter %.o,$$^) -L$(CRIU_LIB) $(LDFLAGS) $(LDLIBS) -o $$@
endef

$(foreach t, $(filter-out test_opts_reuse,$(TESTS)), $(eval $(call genb, $(t))))

# Link libcriu statically so --wrap sees its allocator calls.
test_opts_reuse: test_opts_reuse.o $(CRIU_LIB)/libcriu.a
	$(CC) $(LDFLAGS) $^ -lprotobuf-c \
		-Wl,--wrap=malloc,--wrap=strdup,--wrap=free $(if $(GCOV),-lgcov) -o $@

%.o: %.c $(INSTALL_STAMP)
	$(CC) -c $< $(CFLAGS) -o $@ -Werror

clean:
	rm -rf $(TESTS) $(TESTS:%=%.o) lib.o $(INSTALL_DIR)
.PHONY: clean
