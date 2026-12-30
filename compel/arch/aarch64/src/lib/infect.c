#include <stdlib.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/auxv.h>
#include <asm/ptrace.h>

#include <compel/plugins/std/syscall-codes.h>
#include "common/page.h"
#include "uapi/compel/asm/infect-types.h"
#include "log.h"
#include "errno.h"
#include "infect.h"
#include "infect-priv.h"
#include "asm/gcs-types.h"
#include <linux/prctl.h>

unsigned __page_size = 0;
unsigned __page_shift = 0;

/*
 * Injected syscall instruction
 */
const char code_syscall[] = {
	0x01, 0x00, 0x00, 0xd4, /* SVC #0 */
	0x00, 0x00, 0x20, 0xd4	/* BRK #0 */
};

static const int code_syscall_aligned = round_up(sizeof(code_syscall), sizeof(long));

static inline void __always_unused __check_code_syscall(void)
{
	BUILD_BUG_ON(code_syscall_aligned != BUILTIN_SYSCALL_SIZE);
	BUILD_BUG_ON(!is_log2(sizeof(code_syscall)));
}

bool __compel_host_supports_gcs(void)
{
	unsigned long hwcap = getauxval(AT_HWCAP);
	return (hwcap & HWCAP_GCS) != 0;
}

static bool __compel_gcs_enabled(struct cr_user_gcs *gcs)
{
	if (!compel_host_supports_gcs())
		return false;

	return gcs && (gcs->features_enabled & PR_SHADOW_STACK_ENABLE) != 0;
}

int sigreturn_prep_regs_plain(struct rt_sigframe *sigframe, user_regs_struct_t *regs, user_fpregs_struct_t *fpregs)
{
	struct fpsimd_context *fpsimd = RT_SIGFRAME_FPU(sigframe);
	struct cr_gcs_context *gcs = RT_SIGFRAME_GCS(sigframe);

	memcpy(sigframe->uc.uc_mcontext.regs, regs->regs, sizeof(regs->regs));

	pr_debug("sigreturn_prep_regs_plain: sp %lx pc %lx\n", (long)regs->sp, (long)regs->pc);

	sigframe->uc.uc_mcontext.sp = regs->sp;
	sigframe->uc.uc_mcontext.pc = regs->pc;
	sigframe->uc.uc_mcontext.pstate = regs->pstate;

	memcpy(fpsimd->vregs, fpregs->fpstate.vregs, 32 * sizeof(__uint128_t));

	fpsimd->fpsr = fpregs->fpstate.fpsr;
	fpsimd->fpcr = fpregs->fpstate.fpcr;

	fpsimd->head.magic = FPSIMD_MAGIC;
	fpsimd->head.size = sizeof(*fpsimd);

	if (__compel_gcs_enabled(&fpregs->gcs)) {
		gcs->head.magic = GCS_MAGIC;
		gcs->head.size = sizeof(*gcs);
		gcs->reserved = 0;
		gcs->gcspr = fpregs->gcs.gcspr_el0 - 8;
		gcs->features_enabled = fpregs->gcs.features_enabled;

		pr_debug("sigframe gcspr=%llx features_enabled=%llx\n", fpregs->gcs.gcspr_el0 - 8, fpregs->gcs.features_enabled);
	} else {
		pr_debug("sigframe gcspr=[disabled]\n");
		memset(gcs, 0, sizeof(*gcs));
	}

	return 0;
}

int sigreturn_prep_fpu_frame_plain(struct rt_sigframe *sigframe, struct rt_sigframe *rsigframe)
{
	return 0;
}

int compel_get_task_regs(pid_t pid, user_regs_struct_t *regs, user_fpregs_struct_t *ext_regs, save_regs_t save,
			 void *arg, __maybe_unused unsigned long flags)
{
	struct iovec iov;
	int ret;

	pr_info("Dumping GP/FPU registers for %d\n", pid);

	iov.iov_base = regs;
	iov.iov_len = sizeof(user_regs_struct_t);
	if ((ret = ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov))) {
		pr_perror("Failed to obtain CPU registers for %d", pid);
		goto err;
	}

	iov.iov_base = &ext_regs->fpstate;
	iov.iov_len = sizeof(ext_regs->fpstate);
	if ((ret = ptrace(PTRACE_GETREGSET, pid, NT_PRFPREG, &iov))) {
		pr_perror("Failed to obtain FPU registers for %d", pid);
		goto err;
	}

	memset(&ext_regs->gcs, 0, sizeof(ext_regs->gcs));

	iov.iov_base = &ext_regs->gcs;
	iov.iov_len = sizeof(ext_regs->gcs);
	if (ptrace(PTRACE_GETREGSET, pid, NT_ARM_GCS, &iov) == 0) {
		pr_info("gcs: GCSPR_EL0 for %d: 0x%llx, features: 0x%llx\n",
			pid, ext_regs->gcs.gcspr_el0, ext_regs->gcs.features_enabled);

		if (!__compel_gcs_enabled(&ext_regs->gcs))
			pr_info("gcs: GCS is NOT enabled\n");
	} else {
		pr_info("gcs: GCS state not available for %d\n", pid);
	}

	ret = save(pid, arg, regs, ext_regs);
err:
	return ret;
}

int compel_set_task_ext_regs(pid_t pid, user_fpregs_struct_t *ext_regs)
{
	struct iovec iov;

	struct cr_user_gcs gcs;
	struct iovec gcs_iov = { .iov_base = &gcs, .iov_len = sizeof(gcs) };

	pr_info("Restoring GP/FPU registers for %d\n", pid);

	iov.iov_base = &ext_regs->fpstate;
	iov.iov_len = sizeof(ext_regs->fpstate);
	if (ptrace(PTRACE_SETREGSET, pid, NT_PRFPREG, &iov)) {
		pr_perror("Failed to set FPU registers for %d", pid);
		return -1;
	}

	if (ptrace(PTRACE_GETREGSET, pid, NT_ARM_GCS, &gcs_iov) < 0) {
		pr_info("gcs: GCS state not available for %d\n", pid);
	} else {
		ext_regs->gcs = gcs;
		compel_set_task_gcs_regs(pid, ext_regs);
	}

	return 0;
}

int compel_set_task_gcs_regs(pid_t pid, user_fpregs_struct_t *ext_regs)
{
	struct iovec iov;

	pr_info("gcs: restoring GCS registers for %d\n", pid);
	pr_info("gcs: restoring GCS: gcspr=%llx features=%llx\n",
		ext_regs->gcs.gcspr_el0, ext_regs->gcs.features_enabled);

	iov.iov_base = &ext_regs->gcs;
	iov.iov_len = sizeof(ext_regs->gcs);

	if (ptrace(PTRACE_SETREGSET, pid, NT_ARM_GCS, &iov)) {
		pr_perror("gcs: Failed to set GCS registers for %d", pid);
		return -1;
	}

	return 0;
}

int compel_get_task_sve(pid_t pid, sve_regs_t *sve)
{
	struct iovec iov = { .iov_base = sve, .iov_len = sizeof(*sve) };
	struct user_fpsimd_state fp;
	int i;

	memset(&sve->hdr, 0, sizeof(sve->hdr));

	if (!(getauxval(AT_HWCAP) & HWCAP_SVE))
		return 0;

	if (ptrace(PTRACE_GETREGSET, pid, NT_ARM_SVE, &iov)) {
		pr_perror("Can't get SVE registers for %d", pid);
		return -1;
	}

	if (sve->hdr.size > sizeof(*sve)) {
		pr_err("SVE registers of %d are too big: %u\n", pid, sve->hdr.size);
		return -1;
	}

	if ((sve->hdr.flags & SVE_PT_REGS_MASK) != SVE_PT_REGS_SVE)
		return 0;

	iov.iov_base = &fp;
	iov.iov_len = sizeof(fp);
	if (ptrace(PTRACE_GETREGSET, pid, NT_PRFPREG, &iov)) {
		pr_perror("Can't get FPU registers for %d", pid);
		return -1;
	}

	/*
	 * Linux 6.2 - 6.8 can return stale SVE registers for a task in
	 * a syscall. The FPU registers are always right, so compare them.
	 */
	for (i = 0; i < 32; i++) {
		if (memcmp(sve->data + SVE_PT_REGS_OFFSET + i * sve->hdr.vl, &fp.vregs[i], sizeof(fp.vregs[i]))) {
			sve->hdr.flags = SVE_PT_REGS_FPSIMD;
			break;
		}
	}

	return 0;
}

int compel_set_task_sve(pid_t pid, sve_regs_t *sve)
{
	struct iovec iov = { .iov_base = sve, .iov_len = sve->hdr.size };

	if ((sve->hdr.flags & SVE_PT_REGS_MASK) != SVE_PT_REGS_SVE)
		return 0;

	if (ptrace(PTRACE_SETREGSET, pid, NT_ARM_SVE, &iov)) {
		pr_perror("Can't set SVE registers for %d", pid);
		return -1;
	}

	return 0;
}

int compel_syscall(struct parasite_ctl *ctl, int nr, long *ret, unsigned long arg1, unsigned long arg2,
		   unsigned long arg3, unsigned long arg4, unsigned long arg5, unsigned long arg6)
{
	user_regs_struct_t regs = ctl->orig.regs;
	int err;

	regs.regs[8] = (unsigned long)nr;
	regs.regs[0] = arg1;
	regs.regs[1] = arg2;
	regs.regs[2] = arg3;
	regs.regs[3] = arg4;
	regs.regs[4] = arg5;
	regs.regs[5] = arg6;
	regs.regs[6] = 0;
	regs.regs[7] = 0;

	err = compel_execute_syscall(ctl, &regs, code_syscall);

	*ret = regs.regs[0];
	return err;
}

void *remote_mmap(struct parasite_ctl *ctl, void *addr, size_t length, int prot, int flags, int fd, off_t offset)
{
	long map;
	int err;

	err = compel_syscall(ctl, __NR_mmap, &map, (unsigned long)addr, length, prot, flags, fd, offset);
	if (err < 0 || (long)map < 0)
		map = 0;

	return (void *)map;
}

void parasite_setup_regs(unsigned long new_ip, void *stack, user_regs_struct_t *regs)
{
	regs->pc = new_ip;
	if (stack)
		regs->sp = (unsigned long)stack;
}

bool arch_can_dump_task(struct parasite_ctl *ctl)
{
	/*
	 * TODO: Add proper check here
	 */
	return true;
}

int arch_fetch_sas(struct parasite_ctl *ctl, struct rt_sigframe *s)
{
	long ret;
	int err;

	err = compel_syscall(ctl, __NR_sigaltstack, &ret, 0, (unsigned long)&s->uc.uc_stack, 0, 0, 0, 0);
	return err ? err : ret;
}

/*
 * Range for task size calculated from the following Linux kernel files:
 *   arch/arm64/include/asm/memory.h
 *   arch/arm64/Kconfig
 *
 * TODO: handle 32 bit tasks
 */
#define TASK_SIZE_MIN (1UL << 39)
#define TASK_SIZE_MAX (1UL << 48)

unsigned long compel_task_size(void)
{
	unsigned long task_size;

	for (task_size = TASK_SIZE_MIN; task_size < TASK_SIZE_MAX; task_size <<= 1)
		if (munmap((void *)task_size, page_size()))
			break;
	return task_size;
}

int inject_gcs_cap_token(struct parasite_ctl *ctl, pid_t pid, struct cr_user_gcs *gcs)
{
	struct iovec gcs_iov = { .iov_base = gcs, .iov_len = sizeof(*gcs) };

	uint64_t token_addr = gcs->gcspr_el0 - 8;
	uint64_t sigtramp_addr = gcs->gcspr_el0 - 16;

	uint64_t cap_token = ALIGN_DOWN(GCS_SIGNAL_CAP(token_addr), 8);
	unsigned long restorer_addr;

	pr_info("gcs: (setup) CAP token: 0x%lx at addr: 0x%lx\n", cap_token, token_addr);

	/* Inject capability token at gcspr_el0 - 8 */
	if (ptrace(PTRACE_POKEDATA, pid, (void *)token_addr, cap_token)) {
		pr_perror("gcs: (setup) Inject GCS cap token failed");
		return -1;
	}

	/* Inject restorer trampoline address (gcspr_el0 - 16) */
	restorer_addr = ctl->parasite_ip;
	if (ptrace(PTRACE_POKEDATA, pid, (void *)sigtramp_addr, restorer_addr)) {
		pr_perror("gcs: (setup) Inject GCS restorer failed");
		return -1;
	}

	/* Update GCSPR_EL0 */
	gcs->gcspr_el0 = token_addr;
	if (ptrace(PTRACE_SETREGSET, pid, NT_ARM_GCS, &gcs_iov)) {
		pr_perror("gcs: PTRACE_SETREGS FAILED");
		return -1;
	}

	pr_debug("gcs: parasite_ip=%#lx sp=%#llx gcspr_el0=%#llx\n",
		 ctl->parasite_ip, ctl->orig.regs.sp, gcs->gcspr_el0);

	return 0;
}

int parasite_setup_shstk(struct parasite_ctl *ctl, user_fpregs_struct_t *ext_regs)
{
	struct cr_user_gcs gcs;
	struct iovec gcs_iov = { .iov_base = &gcs, .iov_len = sizeof(gcs) };
	pid_t pid = ctl->rpid;

	if(!__compel_host_supports_gcs())
		return 0;

	if (ptrace(PTRACE_GETREGSET, pid, NT_ARM_GCS, &gcs_iov) != 0) {
		pr_perror("GCS state not available for %d", pid);
		return -1;
	}

	if (!__compel_gcs_enabled(&gcs))
		return 0;

	if (inject_gcs_cap_token(ctl, pid, &gcs)) {
		pr_perror("Failed to inject GCS cap token for %d", pid);
		return -1;
	}

	pr_info("gcs: GCS enabled for %d\n", pid);

	return 0;
}
