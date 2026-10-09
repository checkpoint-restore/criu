#ifndef __CR_USERNS_BROKER_H__
#define __CR_USERNS_BROKER_H__

#include <errno.h>
#include <sched.h>
#include <sys/stat.h>

static inline int broker_verify_ns(int fd, const char *current_ns)
{
	struct stat current, target;

	if (stat(current_ns, &current) || fstat(fd, &target))
		return -1;
	if (current.st_dev != target.st_dev || current.st_ino != target.st_ino) {
		errno = EINVAL;
		return -1;
	}
	return 0;
}

static inline int broker_setns(int fd, int type, const char *current_ns)
{
	if (!setns(fd, type))
		return 0;
	if (errno != EINVAL)
		return -1;
	return broker_verify_ns(fd, current_ns);
}

extern int userns_broker_enter(int pid, const char *op_name);

#endif /* __CR_USERNS_BROKER_H__ */
