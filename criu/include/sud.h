#ifndef __CR_SUD_H__
#define __CR_SUD_H__

#include <sys/types.h>

#include "images/core.pb-c.h"

struct __ptrace_sud_config;

extern int sud_suspend_thread(pid_t tid_real);
extern void sud_resume_threads(void);
extern void sud_free_entries(void);
extern int sud_dump_thread(pid_t tid_real, ThreadCoreEntry *thread_core);

extern int sud_prepare_thread(ThreadCoreEntry *thread_core, struct __ptrace_sud_config *config);
extern int sud_restore_thread(pid_t tid_real, struct __ptrace_sud_config *config);

#endif
