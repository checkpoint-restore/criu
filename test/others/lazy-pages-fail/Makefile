CFLAGS += -O2 -Wall

all: lazy-mem

lazy-mem: lazy-mem.c
	$(CC) $(CFLAGS) -o $@ $<

run: lazy-mem
	./run.sh

clean:
	rm -rf lazy-mem images ready bad child.pid

.PHONY: all run clean
