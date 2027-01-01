#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
#include "zdtmtst.h"

const char *test_doc = "Test lazy page fault across a post-restore mprotect() VMA split";
const char *test_author = "Beomgi Kim <bknote71@gmail.com>";

#define MAP_SIZE (4 << 20)

static int split_and_check(uint8_t *m, size_t off)
{
	uint32_t crc = 0;

	if (mprotect(m + off + PAGE_SIZE, PAGE_SIZE, PROT_READ)) {
		pr_perror("mprotect");
		return 1;
	}

	/* Fault on the page right before the new VMA boundary */
	(void)*(volatile uint8_t *)(m + off);

	if (datachk(m, MAP_SIZE, &crc)) {
		fail("Mem corrupted");
		return 1;
	}

	return 0;
}

int main(int argc, char **argv)
{
	size_t nr_pages = MAP_SIZE / PAGE_SIZE;
	unsigned char *vec;
	uint32_t crc = 0;
	uint8_t *m;
	int split = 0;

	test_init(argc, argv);

	vec = malloc(nr_pages);
	if (!vec) {
		pr_perror("malloc");
		return 1;
	}

	m = mmap(NULL, MAP_SIZE, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	if (m == MAP_FAILED) {
		pr_perror("mmap");
		free(vec);
		return 1;
	}

	datagen(m, MAP_SIZE, &crc);

	test_daemon();

	while (test_go()) {
		if (!split) {
			size_t i;

			if (mincore(m, MAP_SIZE, vec)) {
				pr_perror("mincore");
				free(vec);
				return 1;
			}

			/*
			 * Scan from the top down because background transfer
			 * copies from the lowest address upward
			 */
			for (i = nr_pages > 16 ? nr_pages - 16 : nr_pages - 1; i > 0; i--) {
				if (!(vec[i - 1] & 1) && !(vec[i] & 1)) {
					if (split_and_check(m, (i - 1) * PAGE_SIZE)) {
						free(vec);
						return 1;
					}
					split = 1;
					break;
				}
			}
		}
		usleep(500);
	}

	if (!split && split_and_check(m, 0)) {
		free(vec);
		return 1;
	}

	free(vec);
	pass();
	return 0;
}
