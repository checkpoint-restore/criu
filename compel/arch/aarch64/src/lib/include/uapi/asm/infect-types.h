#ifndef UAPI_COMPEL_ASM_TYPES_H__
#define UAPI_COMPEL_ASM_TYPES_H__

#include <stdint.h>
#include <stdbool.h>
#include <signal.h>
#include <sys/mman.h>
#include <asm/ptrace.h>

#define SIGMAX	   64
#define SIGMAX_OLD 31

/*
 * Copied from the Linux kernel header arch/arm64/include/uapi/asm/ptrace.h
 *
 * A thread ARM CPU context
 */

typedef struct user_pt_regs user_regs_struct_t;

/*
 * GCS (Guarded Control Stack)
 *
 * This mirrors the kernel definition but renamed to cr_user_gcs
 * to avoid conflict with kernel headers (/usr/include/asm/ptrace.h).
 */
struct cr_user_gcs {
	__u64 features_enabled;
	__u64 features_locked;
	__u64 gcspr_el0;
};

struct user_fpregs_struct {
	struct user_fpsimd_state fpstate;
	struct cr_user_gcs gcs;
};
typedef struct user_fpregs_struct user_fpregs_struct_t;

#define ARCH_HAS_SVE

/* The longest vectors are 2048 bits, which is 16 quadwords */
typedef union {
	struct user_sve_header hdr;
	__u8 data[SVE_PT_SIZE(16, SVE_PT_REGS_SVE)];
} sve_regs_t;

#define __compel_arch_fetch_thread_area(tid, th) 0
#define compel_arch_fetch_thread_area(tctl)	 0
#define compel_arch_get_tls_task(ctl, tls)
#define compel_arch_get_tls_thread(tctl, tls)

#define REG_RES(r)	   ((uint64_t)(r).regs[0])
#define REG_IP(r)	   ((uint64_t)(r).pc)
#define SET_REG_IP(r, val) ((r).pc = (val))
#define REG_SP(r)	   ((uint64_t)((r).sp))
#define REG_SYSCALL_NR(r)  ((uint64_t)(r).regs[8])

#define user_regs_native(pregs) true

#define ARCH_SI_TRAP TRAP_BRKPT

#define __NR(syscall, compat)   \
	({                      \
		(void)compat;   \
		__NR_##syscall; \
	})

extern bool __compel_host_supports_gcs(void);
#define compel_host_supports_gcs __compel_host_supports_gcs

struct parasite_ctl;
extern int __parasite_setup_shstk(struct parasite_ctl *ctl,
				  user_fpregs_struct_t *ext_regs);
#define parasite_setup_shstk __parasite_setup_shstk

#endif /* UAPI_COMPEL_ASM_TYPES_H__ */
