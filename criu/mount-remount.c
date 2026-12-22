#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/mount.h>

#include "log.h"
#include "mount.h"

#undef LOG_PREFIX
#define LOG_PREFIX "mnt: "

int remount_root_flags(const char *target, unsigned long mflags,
		       bool *atime_dropped)
{
	if (atime_dropped)
		*atime_dropped = false;

	if (mount(NULL, target, NULL, MS_REMOUNT | MS_BIND | mflags, NULL) == 0)
		return 0;

	/* If dumped flags carry no atime bits, the kernel lock cannot be
	 * atime-related; do not retry */
	if (errno == EPERM && (mflags & MS_MNT_ATIME_FLAGS)) {
		unsigned long fallback = mflags & ~MS_MNT_ATIME_FLAGS;

		/* Always retry: missing ro/nosuid/nodev/noexec bits ask the kernel
		 * to clear them */
		if (mount(NULL, target, NULL, MS_REMOUNT | MS_BIND | fallback, NULL) == 0) {
			if (atime_dropped)
				*atime_dropped = true;
			pr_warn("mount atime flags locked by kernel, keeping current options\n");
			return 0;
		}
	}

	pr_perror("Unable to apply mount options 0x%lx at %s", mflags, target);
	return -1;
}

int remount_mnt_flags(struct mount_info *mi, const char *target, unsigned long mflags)
{
	bool atime_dropped;

	if (mi->rmi->atime_dropped)
		mflags &= ~MS_MNT_ATIME_FLAGS;
	if (remount_root_flags(target, mflags, &atime_dropped))
		return -1;
	mi->rmi->atime_dropped |= atime_dropped;
	return 0;
}

int remount_bind_mount(struct mount_info *mi, const char *target)
{
	unsigned long mflags = mi->flags & ~MS_PROPAGATE;

	if (mi->bind) {
		mi->rmi->atime_dropped = mi->bind->rmi->atime_dropped;
		if (mflags == (mi->bind->flags & ~MS_PROPAGATE))
			return 0;
	}
	return remount_mnt_flags(mi, target, mflags);
}
