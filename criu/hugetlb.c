#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/shm.h>

#include "log.h"
#include "hugetlb.h"
#include "kerndat.h"
#include "sizes.h"

// clang-format off
struct htlb_info hugetlb_info[HUGETLB_MAX] = {
	[HUGETLB_16KB] = { SZ_16K, MAP_HUGETLB_16KB },
	[HUGETLB_64KB] = { SZ_64K, MAP_HUGETLB_64KB },
	[HUGETLB_512KB] = { SZ_512K, MAP_HUGETLB_512KB },
	[HUGETLB_1MB] = { SZ_1M, MAP_HUGETLB_1MB },
	[HUGETLB_2MB] = { SZ_2M, MAP_HUGETLB_2MB },
	[HUGETLB_8MB] = { SZ_8M, MAP_HUGETLB_8MB },
	[HUGETLB_16MB] = { SZ_16M, MAP_HUGETLB_16MB },
	[HUGETLB_32MB] = { SZ_32M, MAP_HUGETLB_32MB },
	[HUGETLB_256MB] = { SZ_256M, MAP_HUGETLB_256MB },
	[HUGETLB_512MB] = { SZ_512M, MAP_HUGETLB_512MB },
	[HUGETLB_1GB] = { SZ_1G, MAP_HUGETLB_1GB },
	[HUGETLB_2GB] = { SZ_2G, MAP_HUGETLB_2GB },
	[HUGETLB_16GB] = { SZ_16G, MAP_HUGETLB_16GB },
};
// clang-format on

int is_hugetlb_dev(dev_t dev, int *hugetlb_size_flag)
{
	int i;

	for (i = 0; i < HUGETLB_MAX; i++) {
		if (kdat.hugetlb_dev[i] == dev) {
			if (hugetlb_size_flag)
				*hugetlb_size_flag = hugetlb_info[i].flag;
			return 1;
		}
	}

	return 0;
}

int can_dump_with_memfd_hugetlb(dev_t dev, int *hugetlb_size_flag, const char *file_path, struct vma_area *vma)
{
	/*
	 * Dump the hugetlb backed mapping using memfd_hugetlb when it is not
	 * anonymous private mapping.
	 */
	if (kdat.has_memfd_hugetlb && is_hugetlb_dev(dev, hugetlb_size_flag) &&
	    !((vma->e->flags & MAP_PRIVATE) && !strncmp(file_path, ANON_HUGEPAGE_PREFIX, ANON_HUGEPAGE_PREFIX_LEN)))
		return 1;

	return 0;
}

unsigned long get_size_from_hugetlb_flag(int flag)
{
	int i;

	for (i = 0; i < HUGETLB_MAX; i++)
		if (flag == hugetlb_info[i].flag)
			return hugetlb_info[i].size;

	return -1;
}

int shm_hugetlb_flag_from_smaps(FILE *f, unsigned long addr, unsigned long end, int *hugetlb_flag)
{
	unsigned long start, stop, kpage_size = 0;
	bool in_vma = false, have_flags = false, hugetlb = false;
	char *line = NULL;
	size_t len = 0;
	int i, ret = -1;

	while (getline(&line, &len, f) > 0) {
		if (sscanf(line, "%lx-%lx", &start, &stop) == 2) {
			if (in_vma)
				break;
			in_vma = start == addr && stop == end;
			continue;
		}

		if (!in_vma)
			continue;

		if (sscanf(line, "KernelPageSize: %lu kB", &kpage_size) == 1)
			continue;
		if (!strncmp(line, "VmFlags:", 8)) {
			char *flag, *save;

			if (!strchr(line, '\n'))
				break;
			for (flag = strtok_r(line + 8, " \t\n", &save); flag; flag = strtok_r(NULL, " \t\n", &save)) {
				have_flags = true;
				if (!strcmp(flag, "ht"))
					hugetlb = true;
			}
			break;
		}
	}

	if (ferror(f) || !in_vma || !have_flags) {
		pr_err("Incomplete IPC shm mapping %#lx-%#lx in smaps\n", addr, end);
		goto out;
	}

	if (!hugetlb) {
		ret = 0;
		goto out;
	}

	for (i = 0; i < HUGETLB_MAX; i++) {
		if (kpage_size && hugetlb_info[i].size / 1024 == kpage_size) {
			*hugetlb_flag = hugetlb_info[i].flag | SHM_HUGETLB;
			ret = 1;
			goto out;
		}
	}

	pr_err("Can't map IPC shm hugepage size %lu kB to shm flag\n", kpage_size);
out:
	free(line);
	return ret;
}
