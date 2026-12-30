#include <string.h>
#include <sys/auxv.h>

#include "zdtmtst.h"
#include "ns.h"

const char *test_doc = "Check that SVE registers are preserved";
const char *test_author = "Hitesh Chandra <hiteshchandra2703@gmail.com>";

#ifdef __aarch64__

#ifndef HWCAP_SVE
#define HWCAP_SVE (1 << 22)
#endif

#define NR_ZREGS   32
#define NR_PREGS   16
#define MAX_VL	   256
#define ZREGS_SIZE (NR_ZREGS * MAX_VL)
#define PREGS_SIZE (NR_PREGS * MAX_VL / 8)

#define REGS_0_15     "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15"
#define REGS_16_31    "16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31"
#define FOR_EACH_PREG ".irp n," REGS_0_15 "\n"
#define FOR_EACH_ZREG ".irp n," REGS_0_15 "," REGS_16_31 "\n"

static uint8_t zregs[ZREGS_SIZE], new_zregs[ZREGS_SIZE];
static uint8_t pregs[PREGS_SIZE], new_pregs[PREGS_SIZE];

/* A syscall drops the SVE state, so test_waitsig() can't be used here */
static void load_wait_store(void)
{
	asm volatile(".arch_extension sve\n"
		     FOR_EACH_PREG "ldr p\\n, [%[p], #\\n, mul vl]\n.endr\n"
		     FOR_EACH_ZREG "ldr z\\n, [%[z], #\\n, mul vl]\n.endr\n"
		     "1: ldr w9, [%[sig]]\n"
		     "cbz w9, 1b\n"
		     FOR_EACH_PREG "str p\\n, [%[new_p], #\\n, mul vl]\n.endr\n"
		     FOR_EACH_ZREG "str z\\n, [%[new_z], #\\n, mul vl]\n.endr\n"
		     :
		     : [p] "r"(pregs), [z] "r"(zregs), [new_p] "r"(new_pregs), [new_z] "r"(new_zregs),
		       [sig] "r"(&sig_received)
		     : "x9", "memory", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12",
		       "v13", "v14", "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26",
		       "v27", "v28", "v29", "v30", "v31");
}

int main(int argc, char **argv)
{
	unsigned long vl;
	int i;

	test_init(argc, argv);

	if (!(getauxval(AT_HWCAP) & HWCAP_SVE)) {
		skip("SVE is not supported");
		test_daemon();
		test_waitsig();
		pass();
		return 0;
	}

	asm volatile(".arch_extension sve\n"
		     "rdvl %0, #1\n"
		     : "=r"(vl));
	test_msg("vector length %lu bytes\n", vl);

	for (i = 0; i < ZREGS_SIZE; i++)
		zregs[i] = i % 251 + 1;
	for (i = 0; i < PREGS_SIZE; i++)
		pregs[i] = i % 251 + 1;

	test_daemon();
	load_wait_store();

	if (memcmp(zregs, new_zregs, NR_ZREGS * vl))
		fail("Z registers are corrupted");
	else if (memcmp(pregs, new_pregs, NR_PREGS * vl / 8))
		fail("P registers are corrupted");
	else
		pass();

	return 0;
}

#else

int main(int argc, char **argv)
{
	test_init(argc, argv);
	skip("Unsupported arch");
	return 0;
}

#endif
