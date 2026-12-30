#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that IPC_RMID-ed and SHM_LOCK-ed sysv shmems keep their state";

#define SEG_SIZE (16 * 4096)

static task_waiter_t t;

static int seg_mode(int id)
{
	struct shmid_ds ds;

	if (shmctl(id, IPC_STAT, &ds)) {
		pr_perror("IPC_STAT of %d", id);
		return -1;
	}
	return ds.shm_perm.mode;
}

static int check_seg(int id, uint8_t *mem, int flag, const char *what)
{
	uint32_t crc = ~0;
	int mode = seg_mode(id);

	if (mode < 0)
		return -1;
	if (!(mode & flag)) {
		fail("shm %d is no longer %s (mode %o)", id, what, mode);
		return -1;
	}
	if (datachk(mem, SEG_SIZE, &crc)) {
		fail("shm %d content changed", id);
		return -1;
	}
	return 0;
}

static uint8_t *attach_fill(int id)
{
	uint32_t crc = ~0;
	uint8_t *mem = shmat(id, NULL, 0);

	if (mem == (void *)-1) {
		pr_perror("shmat %d", id);
		return NULL;
	}
	datagen(mem, SEG_SIZE, &crc);
	return mem;
}

/* The child is the only user of seg_child, so the root task never attaches it */
static int child(int id)
{
	uint8_t *mem;

	mem = attach_fill(id);
	if (!mem)
		return 1;
	if (shmctl(id, IPC_RMID, NULL)) {
		pr_perror("IPC_RMID %d", id);
		return 1;
	}

	task_waiter_complete(&t, 1);
	task_waiter_wait4(&t, 2);

	if (check_seg(id, mem, SHM_DEST, "marked for removal"))
		return 1;
	if (shmdt(mem)) {
		pr_perror("shmdt");
		return 1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	int seg_child, seg_dest, seg_lock, status;
	uint8_t *mem_dest, *mem_lock;
	pid_t pid;

	test_init(argc, argv);
	task_waiter_init(&t);

	seg_child = shmget(IPC_PRIVATE, SEG_SIZE, 0600);
	seg_dest = shmget(IPC_PRIVATE, SEG_SIZE, 0600);
	seg_lock = shmget(IPC_PRIVATE, SEG_SIZE, 0600);
	if (seg_child < 0 || seg_dest < 0 || seg_lock < 0) {
		pr_perror("shmget");
		return 1;
	}

	pid = test_fork();
	if (pid < 0) {
		pr_perror("fork");
		return 1;
	}
	if (pid == 0)
		return child(seg_child);

	mem_dest = attach_fill(seg_dest);
	mem_lock = attach_fill(seg_lock);
	if (!mem_dest || !mem_lock)
		return 1;

	if (shmctl(seg_dest, IPC_RMID, NULL)) {
		pr_perror("IPC_RMID");
		return 1;
	}
	if (shmctl(seg_lock, SHM_LOCK, NULL)) {
		pr_perror("SHM_LOCK");
		return 1;
	}

	task_waiter_wait4(&t, 1);

	test_daemon();
	test_waitsig();

	if (check_seg(seg_dest, mem_dest, SHM_DEST, "marked for removal"))
		return 1;
	if (check_seg(seg_lock, mem_lock, SHM_LOCKED, "locked"))
		return 1;

	task_waiter_complete(&t, 2);
	if (waitpid(pid, &status, 0) != pid) {
		pr_perror("waitpid");
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status)) {
		fail("child failed (status %x)", status);
		return 1;
	}

	/* The child was the last user, so its segment must be gone now */
	if (shmctl(seg_child, IPC_STAT, &(struct shmid_ds){}) == 0 || errno != EINVAL) {
		fail("shm %d outlived its last user", seg_child);
		return 1;
	}

	shmctl(seg_lock, IPC_RMID, NULL);
	pass();
	return 0;
}
