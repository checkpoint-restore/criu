#ifndef __CR_SIGNAL_H__
#define __CR_SIGNAL_H__

#include <signal.h>
#include <stdbool.h>
#include <sys/types.h>

/* The name of the memfd that contains the declaration starts with this prefix. */
#define CR_SIGNAL_MEMFD_PREFIX "checkpoint-restore:"

#define CR_SIGNAL_KEY_CHECKPOINT      "CHECKPOINT_SIGNAL"
#define CR_SIGNAL_KEY_CHECKPOINT_WAIT "CHECKPOINT_WAIT"
#define CR_SIGNAL_KEY_RESTORE	      "RESTORE_SIGNAL"
#define CR_SIGNAL_KEY_RESTORE_WAIT    "RESTORE_WAIT"

/* criu waits this number of seconds after the checkpoint signal if CHECKPOINT_WAIT is not declared. */
#define CR_SIGNAL_DEFAULT_CHECKPOINT_WAIT 10
/* criu waits this number of seconds before the restore signal if RESTORE_WAIT is not declared. */
#define CR_SIGNAL_DEFAULT_RESTORE_WAIT 0
/* A task cannot request a longer wait than this number of seconds. */
#define CR_SIGNAL_MAX_WAIT 300

extern void cr_signal_skip_task(pid_t pid);
extern int cr_signal_checkpoint(pid_t root_pid);
extern void cr_signal_checkpoint_seized(void);
extern bool cr_signal_checkpoint_pending(pid_t pid, const siginfo_t *si);
extern void cr_signal_checkpoint_finish(void);

extern void cr_signal_restore(void);
extern void cr_signal_restore_delayed(void);

#endif /* __CR_SIGNAL_H__ */
