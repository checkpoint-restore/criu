#include <stdint.h>
#include <unistd.h>

#include <compel/ptrace.h>

#include "common/list.h"
#include "kerndat.h"
#include "log.h"
#include "prctl.h"
#include "sud.h"
#include "xmalloc.h"

#include "protobuf.h"
#include "images/core.pb-c.h"

#undef LOG_PREFIX
#define LOG_PREFIX "sud: "

/*
 * Syscall User Dispatch makes the kernel send SIGSYS to a thread instead of
 * executing its syscalls, unless they come from an allowed range of addresses
 * or the selector byte in the memory of the thread permits them.
 *
 * The parasite and the restorer have to execute syscalls on behalf of the
 * thread. There is nothing like PTRACE_O_SUSPEND_SECCOMP for the dispatch, so
 * it is switched off while a thread is seized, and set again right before the
 * thread is released.
 */

struct sud_entry {
	struct list_head node;
	pid_t tid_real;
	struct __ptrace_sud_config config;
};

/* Only the threads which have the dispatch enabled */
static LIST_HEAD(sud_entries);

static int sud_get_config(pid_t tid_real, struct __ptrace_sud_config *config)
{
	if (ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, tid_real, sizeof(*config), config)) {
		pr_perror("Can't get the config of %d", tid_real);
		return -1;
	}

	/*
	 * The kernel stores the range of PR_SYS_DISPATCH_INCLUSIVE_ON inverted
	 * and reports it as PR_SYS_DISPATCH_EXCLUSIVE_ON, but it refuses to set
	 * such a range, because it wraps around. Convert the config back to
	 * what the thread has passed to prctl().
	 */
	if (config->mode == PR_SYS_DISPATCH_EXCLUSIVE_ON && config->offset &&
	    config->offset + config->len <= config->offset) {
		config->mode = PR_SYS_DISPATCH_INCLUSIVE_ON;
		config->offset += config->len;
		config->len = -config->len;
	}

	return 0;
}

static int sud_set_config(pid_t tid_real, struct __ptrace_sud_config *config)
{
	if (ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, tid_real, sizeof(*config), config)) {
		pr_perror("Can't set the config of %d (mode %lu offset %#lx len %#lx selector %#lx)", tid_real,
			  (unsigned long)config->mode, (unsigned long)config->offset, (unsigned long)config->len,
			  (unsigned long)config->selector);
		return -1;
	}

	return 0;
}

int sud_suspend_thread(pid_t tid_real)
{
	struct __ptrace_sud_config off = { .mode = PR_SYS_DISPATCH_OFF };
	struct __ptrace_sud_config config;
	struct sud_entry *entry;

	if (!kdat.has_ptrace_sud_config)
		return 0;

	if (sud_get_config(tid_real, &config))
		return -1;

	if (config.mode == PR_SYS_DISPATCH_OFF)
		return 0;

	pr_debug("Suspend %d: mode %lu offset %#lx len %#lx selector %#lx\n", tid_real, (unsigned long)config.mode,
		 (unsigned long)config.offset, (unsigned long)config.len, (unsigned long)config.selector);

	entry = xmalloc(sizeof(*entry));
	if (!entry)
		return -1;

	entry->tid_real = tid_real;
	entry->config = config;

	if (sud_set_config(tid_real, &off)) {
		xfree(entry);
		return -1;
	}

	list_add_tail(&entry->node, &sud_entries);
	return 0;
}

void sud_resume_threads(void)
{
	struct sud_entry *entry;

	list_for_each_entry(entry, &sud_entries, node) {
		if (sud_set_config(entry->tid_real, &entry->config))
			pr_err("%d continues without Syscall User Dispatch\n", entry->tid_real);
	}

	sud_free_entries();
}

void sud_free_entries(void)
{
	struct sud_entry *entry, *tmp;

	list_for_each_entry_safe(entry, tmp, &sud_entries, node) {
		list_del(&entry->node);
		xfree(entry);
	}
}

int sud_dump_thread(pid_t tid_real, ThreadCoreEntry *thread_core)
{
	struct sud_entry *entry;
	ThreadSudEntry *sud;

	list_for_each_entry(entry, &sud_entries, node) {
		if (entry->tid_real != tid_real)
			continue;

		sud = xmalloc(sizeof(*sud));
		if (!sud)
			return -1;

		thread_sud_entry__init(sud);
		sud->mode = entry->config.mode;
		sud->offset = entry->config.offset;
		sud->len = entry->config.len;
		sud->selector = entry->config.selector;

		thread_core->sud = sud;
		break;
	}

	return 0;
}

int sud_prepare_thread(ThreadCoreEntry *thread_core, struct __ptrace_sud_config *config)
{
	ThreadSudEntry *sud = thread_core->sud;

	if (!sud)
		return 0;

	if (!kdat.has_ptrace_sud_config) {
		pr_err("The kernel can't restore Syscall User Dispatch\n");
		return -1;
	}

	config->mode = sud->mode;
	config->offset = sud->offset;
	config->len = sud->len;
	config->selector = sud->selector;

	return 0;
}

int sud_restore_thread(pid_t tid_real, struct __ptrace_sud_config *config)
{
	if (config->mode == PR_SYS_DISPATCH_OFF)
		return 0;

	pr_debug("Restore %d: mode %lu offset %#lx len %#lx selector %#lx\n", tid_real, (unsigned long)config->mode,
		 (unsigned long)config->offset, (unsigned long)config->len, (unsigned long)config->selector);

	return sud_set_config(tid_real, config);
}
