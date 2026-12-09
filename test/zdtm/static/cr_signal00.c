#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/memfd.h>
#include <sys/fsuid.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "zdtmtst.h"

#ifdef CR_SIGNAL_NO_READY
const char *test_doc = "Check CHECKPOINT_SIGNAL and RESTORE_SIGNAL with wait times";
#define CHECKPOINT_WAIT "1"
#define RESTORE_WAIT	"1"
#else
#ifdef CR_SIGNAL_FOREIGN
const char *test_doc = "Check that a checkpoint-restore memfd of another user is ignored";
#else
const char *test_doc = "Check CHECKPOINT_SIGNAL with a readiness report and RESTORE_SIGNAL";
#endif
/* The dump takes this long if criu does not detect the readiness report. */
#define CHECKPOINT_WAIT "120"
#define RESTORE_WAIT	"0"
/* The test fails if this number of seconds passes between the readiness report and the restore signal. */
#define READY_TIMEOUT	100
#endif
const char *test_author = "Adrian Reber <adrian@lisas.de>";

#define DECLARATION                                                                     \
	"checkpoint-restore:CHECKPOINT_SIGNAL=SIGUSR2,CHECKPOINT_WAIT=" CHECKPOINT_WAIT \
	",RESTORE_SIGNAL=SIGUSR1,RESTORE_WAIT=" RESTORE_WAIT

/* criu must ignore this declaration, because the memfd belongs to another user. */
#define FOREIGN_DECLARATION "checkpoint-restore:CHECKPOINT_SIGNAL=SIGHUP,CHECKPOINT_WAIT=0,RESTORE_SIGNAL=SIGHUP"
#define FOREIGN_UID	    65534

#define SECRET_SIZE 64
#define MAX_REGIONS 512

static volatile sig_atomic_t nr_checkpoint, nr_restore, checkpoint_pending, restore_pending;
static volatile sig_atomic_t checkpoint_unanswered, restore_before_checkpoint, foreign_signal;

static uint8_t secret[SECRET_SIZE];
static uint8_t needle[SECRET_SIZE];

static struct {
	unsigned long start, end;
} regions[MAX_REGIONS];

static char maps[128 * 1024];

static void checkpoint_handler(int signo)
{
	nr_checkpoint++;
	checkpoint_pending = 1;
	checkpoint_unanswered = 1;
}

/*
 * A dump that leaves the tasks running sends a checkpoint signal and
 * no restore signal, so the two counters can differ. Every restore
 * signal must follow a checkpoint signal.
 */
static void restore_handler(int signo)
{
	if (!checkpoint_unanswered)
		restore_before_checkpoint = 1;
	checkpoint_unanswered = 0;
	nr_restore++;
	restore_pending = 1;
}

static void foreign_handler(int signo)
{
	foreign_signal = 1;
}

/*
 * The secret is computed at run time. A string constant would be part
 * of the test binary, and the memory scan would find it there.
 */
static void generate_secret(uint8_t *buf)
{
	uint32_t x = 0x9e3779b9;
	int i;

	for (i = 0; i < SECRET_SIZE; i++) {
		x ^= x << 13;
		x ^= x >> 17;
		x ^= x << 5;
		buf[i] = x >> 8;
	}
}

static void wipe(uint8_t *buf)
{
	volatile uint8_t *p = buf;
	int i;

	/* The compiler can remove a memset() of a buffer that is overwritten later. */
	for (i = 0; i < SECRET_SIZE; i++)
		p[i] = 0;
}

/*
 * A copy of the secret can remain outside of the secret buffer, for
 * example on the stack, so count_secret_copies() searches every
 * readable mapping that /proc/self/maps lists. It returns the number
 * of copies, or -1 on error.
 */
static int count_secret_copies(void)
{
	int nr_regions = 0, found = 0, fd, i;
	char *line, *next;
	ssize_t len = 0, ret;

	/*
	 * fopen() of musl maps a buffer and fclose() unmaps it, so a
	 * mapping from the list would be gone when it is searched.
	 * open() and read() do not change the mappings.
	 */
	fd = open("/proc/self/maps", O_RDONLY);
	if (fd < 0) {
		pr_perror("Unable to open /proc/self/maps");
		return -1;
	}
	while ((ret = read(fd, maps + len, sizeof(maps) - 1 - len)) > 0)
		len += ret;
	close(fd);
	if (ret < 0 || len == sizeof(maps) - 1) {
		pr_err("Unable to read /proc/self/maps\n");
		return -1;
	}
	maps[len] = '\0';

	for (line = maps; *line; line = next) {
		unsigned long start, end;
		char perms[5];

		next = strchr(line, '\n');
		if (!next)
			break;
		*next++ = '\0';

		if (sscanf(line, "%lx-%lx %4s", &start, &end, perms) != 3)
			continue;
		/* Reading [vsyscall] faults, and the vvar pages contain no application data. */
		if (perms[0] != 'r' || strstr(line, "[vsyscall]") || strstr(line, "[vvar"))
			continue;
		if (nr_regions == MAX_REGIONS) {
			pr_err("Too many mappings\n");
			return -1;
		}
		regions[nr_regions].start = start;
		regions[nr_regions].end = end;
		nr_regions++;
	}

	/*
	 * memmem() needs the bytes to search for, so needle is a second
	 * copy of the secret. The search finds needle as well and does
	 * not count it.
	 */
	generate_secret(needle);

	for (i = 0; i < nr_regions; i++) {
		uint8_t *p = (uint8_t *)regions[i].start, *end = (uint8_t *)regions[i].end;

		while (end - p >= SECRET_SIZE) {
			p = memmem(p, end - p, needle, SECRET_SIZE);
			if (!p)
				break;
			if (p != needle) {
				test_msg("Secret found at %p\n", p);
				found++;
			}
			p++;
		}
	}

	wipe(needle);
	return found;
}

#ifdef CR_SIGNAL_FOREIGN
/*
 * create_foreign_declaration() creates a memfd that is owned by another
 * user, as if the test had received it over a unix socket.
 */
static int create_foreign_declaration(void)
{
	struct stat st;
	int fd;

	setfsuid(FOREIGN_UID);
	fd = syscall(SYS_memfd_create, FOREIGN_DECLARATION, MFD_CLOEXEC);
	setfsuid(getuid());

	if (fd < 0 || fstat(fd, &st)) {
		pr_perror("Unable to create the memfd of another user");
		return -1;
	}
	if (st.st_uid == getuid()) {
		pr_err("The memfd does not belong to another user\n");
		return -1;
	}

	return 0;
}
#endif

int main(int argc, char **argv)
{
	int i, status, copies, decl_fd;
	pid_t child;
#ifndef CR_SIGNAL_NO_READY
	struct timespec ready = {}, now;
#endif

	test_init(argc, argv);

#ifdef CR_SIGNAL_FOREIGN
	/*
	 * The foreign memfd gets the lower file descriptor. criu would
	 * use it first if it did not check the owner.
	 */
	if (create_foreign_declaration())
		return 1;
#endif

	/* criu reads the declaration from the name of the memfd in /proc/<pid>/fd. */
	decl_fd = syscall(SYS_memfd_create, DECLARATION, MFD_CLOEXEC);
	if (decl_fd < 0) {
		pr_perror("memfd_create");
		return 1;
	}

	/*
	 * The child inherits the memfd but has no handlers. criu must
	 * not signal it, because SIGUSR2 would kill it.
	 */
	child = test_fork();
	if (child < 0) {
		pr_perror("fork");
		return 1;
	}
	if (child == 0) {
		while (1)
			pause();
	}

	if (signal(SIGUSR2, checkpoint_handler) == SIG_ERR || signal(SIGUSR1, restore_handler) == SIG_ERR ||
	    signal(SIGHUP, foreign_handler) == SIG_ERR) {
		pr_perror("signal");
		goto out;
	}

	generate_secret(secret);
	if (count_secret_copies() != 1) {
		pr_err("The memory scan does not find the secret\n");
		goto out;
	}

	test_daemon();

	while (test_go()) {
		if (checkpoint_pending) {
			checkpoint_pending = 0;
			wipe(secret);
#ifndef CR_SIGNAL_NO_READY
			/* A change of the size of the memfd tells criu that the task is ready. */
			clock_gettime(CLOCK_MONOTONIC, &ready);
			if (write(decl_fd, "1", 1) != 1) {
				pr_perror("Unable to report readiness");
				goto out;
			}
#endif
		}
		if (restore_pending) {
			restore_pending = 0;
#ifndef CR_SIGNAL_NO_READY
			clock_gettime(CLOCK_MONOTONIC, &now);
			if (ready.tv_sec && now.tv_sec - ready.tv_sec >= READY_TIMEOUT) {
				fail("restored %ld seconds after the readiness report", (long)(now.tv_sec - ready.tv_sec));
				goto out;
			}
#endif
			/*
			 * The secret was wiped before the checkpoint, so
			 * the restored memory must not contain it.
			 */
			copies = count_secret_copies();
			if (copies) {
				fail("%d copies of the secret in the restored process", copies);
				goto out;
			}
			generate_secret(secret);
		}
		usleep(10000);
	}

	/* A delayed restore signal can arrive after zdtm asks for the result. */
	for (i = 0; i < 1000 && checkpoint_unanswered; i++)
		usleep(10000);

	if (nr_checkpoint == 0) {
		fail("no checkpoint signal");
		goto out;
	}
	if (nr_restore == 0 || checkpoint_unanswered) {
		fail("%d checkpoint signals but %d restore signals", (int)nr_checkpoint, (int)nr_restore);
		goto out;
	}
	if (restore_before_checkpoint) {
		fail("restore signal without checkpoint signal");
		goto out;
	}
	if (foreign_signal) {
		fail("signal from the declaration of another user");
		goto out;
	}
	if (waitpid(child, &status, WNOHANG) != 0) {
		fail("child without handler did not survive (status %#x)", status);
		return 1;
	}

	pass();
out:
	kill(child, SIGKILL);
	waitpid(child, &status, 0);
	return 0;
}
