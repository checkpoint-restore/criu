run: clean unit
	@make -C .. loop
	./test.sh

clean:
	rm -f *.img stats-* core.*

# Run make lib at the repository root to generate the Python bindings.
unit:
	@case "$$(uname -m)" in \
		aarch64|armv7l|riscv64|x86_64) \
			PYTHONPATH=../../../lib:../../../coredump python3 test_page_lookup.py ;; \
		*) echo "Skipping coredump unit tests on unsupported architecture" ;; \
	esac

.PHONY: run clean unit
