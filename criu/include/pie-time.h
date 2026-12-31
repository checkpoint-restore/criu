#ifndef __CR_PIE_TIME_H__
#define __CR_PIE_TIME_H__

#include <time.h>
#include <stdint.h>
#include <sys/time.h>

#include <compel/plugins/std/syscall.h>

/*
 * Raw time syscalls for the parasite and the restorer.
 *
 * On 32-bit arm, struct timespec depends on the time_t size the build
 * uses (64-bit in Debian armhf since trixie, Yocto since scarthgap, musl),
 * while the old timer syscalls always use longs. Call the *_time64 ones
 * (Linux 5.1+), which always use 64-bit fields, and convert.
 */
#ifdef __arm__
struct kernel_timespec64 {
	int64_t tv_sec;
	int64_t tv_nsec;
};

struct kernel_itimerspec64 {
	struct kernel_timespec64 it_interval, it_value;
};

static inline void itimerspec_to_k64(const struct itimerspec *v, struct kernel_itimerspec64 *k)
{
	k->it_interval.tv_sec = v->it_interval.tv_sec;
	k->it_interval.tv_nsec = v->it_interval.tv_nsec;
	k->it_value.tv_sec = v->it_value.tv_sec;
	k->it_value.tv_nsec = v->it_value.tv_nsec;
}
#endif

static inline long cr_clock_gettime(clockid_t clk, struct timespec *ts)
{
#ifdef __arm__
	struct kernel_timespec64 k = {};
	long ret = sys_clock_gettime64(clk, (void *)&k);

	if (!ret) {
		ts->tv_sec = k.tv_sec;
		ts->tv_nsec = k.tv_nsec;
	}
	return ret;
#else
	return sys_clock_gettime(clk, ts);
#endif
}

static inline long cr_timer_gettime(int id, struct itimerspec *val)
{
#ifdef __arm__
	struct kernel_itimerspec64 k = {};
	long ret = sys_timer_gettime64(id, (void *)&k);

	if (!ret) {
		val->it_interval.tv_sec = k.it_interval.tv_sec;
		val->it_interval.tv_nsec = k.it_interval.tv_nsec;
		val->it_value.tv_sec = k.it_value.tv_sec;
		val->it_value.tv_nsec = k.it_value.tv_nsec;
	}
	return ret;
#else
	return sys_timer_gettime(id, val);
#endif
}

static inline long cr_timer_settime(kernel_timer_t id, int flags, const struct itimerspec *val)
{
#ifdef __arm__
	struct kernel_itimerspec64 k;

	itimerspec_to_k64(val, &k);
	return sys_timer_settime64(id, flags, (void *)&k, NULL);
#else
	return sys_timer_settime(id, flags, val, NULL);
#endif
}

static inline long cr_timerfd_settime(int fd, int flags, const struct itimerspec *val)
{
#ifdef __arm__
	struct kernel_itimerspec64 k;

	itimerspec_to_k64(val, &k);
	return sys_timerfd_settime64(fd, flags, (void *)&k, NULL);
#else
	return sys_timerfd_settime(fd, flags, val, NULL);
#endif
}

/*
 * getitimer() and setitimer() have no 64-bit time variant, the kernel
 * always uses longs here. On 64-bit arches this is struct itimerval.
 */
struct kernel_itimerval {
	struct {
		long tv_sec;
		long tv_usec;
	} it_interval, it_value;
};

static inline long cr_getitimer(int which, struct itimerval *val)
{
	struct kernel_itimerval k = {};
	long ret;

	ret = sys_getitimer(which, (void *)&k);
	if (ret)
		return ret;

	val->it_interval.tv_sec = k.it_interval.tv_sec;
	val->it_interval.tv_usec = k.it_interval.tv_usec;
	val->it_value.tv_sec = k.it_value.tv_sec;
	val->it_value.tv_usec = k.it_value.tv_usec;
	return 0;
}

static inline long cr_setitimer(int which, const struct itimerval *val)
{
	struct kernel_itimerval k = {
		.it_interval = { val->it_interval.tv_sec, val->it_interval.tv_usec },
		.it_value = { val->it_value.tv_sec, val->it_value.tv_usec },
	};

	return sys_setitimer(which, (void *)&k, NULL);
}

#endif /* __CR_PIE_TIME_H__ */
