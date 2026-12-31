#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that core scheduling cookies and their sharing are preserved across C/R";
const char *test_author = "Rohit Shukla <rohitshukla01020@gmail.com>";

#ifndef PR_SCHED_CORE
#define PR_SCHED_CORE	     62
#define PR_SCHED_CORE_GET    0
#define PR_SCHED_CORE_CREATE 1
#endif
/* Older headers have PR_SCHED_CORE but not the scope constants. */
#ifndef PR_SCHED_CORE_SCOPE_THREAD
#define PR_SCHED_CORE_SCOPE_THREAD	 0
#define PR_SCHED_CORE_SCOPE_THREAD_GROUP 1
#endif

/*
 * Cookie groups set up by the test:
 *   A: the leader, thread_a and child_a
 *   B: thread_b, which creates its own cookie
 *   C: child_c, which creates its own cookie
 */
enum {
	LEADER,
	THREAD_A,
	THREAD_B,
	CHILD_A,
	CHILD_C,
	NR_TASKS
};

static const char *names[NR_TASKS] = { "leader", "thread_a", "thread_b", "child_a", "child_c" };
static pid_t tids[NR_TASKS];

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int nr_ready;
static int setup_failed;

static int create_cookie(int scope)
{
	if (prctl(PR_SCHED_CORE, PR_SCHED_CORE_CREATE, 0, scope, 0)) {
		pr_perror("Can't create a core scheduling cookie");
		return -1;
	}
	return 0;
}

static int get_cookie(pid_t tid, uint64_t *id)
{
	*id = 0;
	if (prctl(PR_SCHED_CORE, PR_SCHED_CORE_GET, tid, PR_SCHED_CORE_SCOPE_THREAD, (unsigned long)id)) {
		pr_perror("Can't get the core scheduling cookie of %d", tid);
		return -1;
	}
	return 0;
}

static void *thread_fn(void *arg)
{
	int idx = (intptr_t)arg;
	int failed = 0;

	tids[idx] = syscall(SYS_gettid);
	if (idx == THREAD_B)
		failed = create_cookie(PR_SCHED_CORE_SCOPE_THREAD);

	pthread_mutex_lock(&mutex);
	if (failed)
		setup_failed = 1;
	nr_ready++;
	pthread_cond_broadcast(&cond);
	pthread_mutex_unlock(&mutex);

	while (1)
		pause();
	return NULL;
}

static pid_t start_child(int own_cookie)
{
	int p[2];
	pid_t pid;
	char c = 0;

	if (pipe(p)) {
		pr_perror("pipe");
		return -1;
	}

	pid = fork();
	if (pid < 0) {
		pr_perror("fork");
		return -1;
	}

	if (pid == 0) {
		close(p[0]);
		if (own_cookie && create_cookie(PR_SCHED_CORE_SCOPE_THREAD_GROUP))
			c = 1;
		if (write(p[1], &c, 1) != 1)
			_exit(1);
		close(p[1]);
		while (1)
			pause();
	}

	close(p[1]);
	if (read(p[0], &c, 1) != 1 || c) {
		pr_err("Child %d failed to set up its cookie\n", pid);
		close(p[0]);
		return -1;
	}
	close(p[0]);
	return pid;
}

/* Returns 0 if the cookie groups are the ones the test set up. */
static int check_groups(const char *when)
{
	uint64_t id[NR_TASKS];
	int i, ret = 0;

	for (i = 0; i < NR_TASKS; i++) {
		if (get_cookie(tids[i], &id[i]))
			return -1;
		test_msg("%s: %s (%d) cookie %#llx\n", when, names[i], tids[i], (unsigned long long)id[i]);
		if (!id[i]) {
			pr_err("%s: %s has no cookie\n", when, names[i]);
			ret = -1;
		}
	}

	if (id[THREAD_A] != id[LEADER] || id[CHILD_A] != id[LEADER]) {
		pr_err("%s: group A is split\n", when);
		ret = -1;
	}
	if (id[THREAD_B] == id[LEADER] || id[CHILD_C] == id[LEADER] || id[CHILD_C] == id[THREAD_B]) {
		pr_err("%s: separate groups share a cookie\n", when);
		ret = -1;
	}

	return ret;
}

int main(int argc, char **argv)
{
	pthread_t threads[2];
	int i, ret = 1;

	test_init(argc, argv);

	tids[LEADER] = getpid();
	tids[CHILD_A] = tids[CHILD_C] = -1;

	/* Cookie A for the whole process; new threads and children inherit it. */
	if (create_cookie(PR_SCHED_CORE_SCOPE_THREAD_GROUP))
		return 1;

	for (i = 0; i < 2; i++) {
		if (pthread_create(&threads[i], NULL, thread_fn, (void *)(intptr_t)(THREAD_A + i))) {
			pr_perror("pthread_create");
			return 1;
		}
	}

	pthread_mutex_lock(&mutex);
	while (nr_ready < 2)
		pthread_cond_wait(&cond, &mutex);
	pthread_mutex_unlock(&mutex);
	if (setup_failed)
		return 1;

	tids[CHILD_A] = start_child(0);
	if (tids[CHILD_A] < 0)
		goto out;
	tids[CHILD_C] = start_child(1);
	if (tids[CHILD_C] < 0)
		goto out;

	if (check_groups("before")) {
		pr_err("The test setup is broken\n");
		goto out;
	}

	test_daemon();
	test_waitsig();

	if (check_groups("after"))
		fail("Core scheduling cookies are not preserved");
	else {
		pass();
		ret = 0;
	}

out:
	for (i = CHILD_A; i <= CHILD_C; i++) {
		if (tids[i] > 0) {
			kill(tids[i], SIGKILL);
			waitpid(tids[i], NULL, 0);
		}
	}
	return ret;
}
