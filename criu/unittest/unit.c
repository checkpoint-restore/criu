#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/mman.h>
#include <stdbool.h>
#include <sys/mount.h>
#include <sys/wait.h>

#include "mount.h"

#include "log.h"
#include "util.h"
#include "criu-log.h"
#include "bfd.h"
#include "compression.h"
#include "page.h"
#include "pagemap.h"
#include "cr_options.h"
#include "plugin.h"
#include "hugetlb.h"

int parse_statement(int i, char *line, char **configuration);
void test_extmem(void);

cr_plugin_ctl_t cr_plugin_ctl;

#define TEST_PLUGIN_HANDLERS 4

static int test_plugin_results[TEST_PLUGIN_HANDLERS];
static unsigned int test_plugin_order[TEST_PLUGIN_HANDLERS];
static unsigned int test_plugin_calls;

static int test_plugin_hook(unsigned int index, int id)
{
	assert(id == 42);
	assert(test_plugin_calls < TEST_PLUGIN_HANDLERS);
	test_plugin_order[test_plugin_calls++] = index;
	return test_plugin_results[index];
}

static int test_plugin_hook_0(int id)
{
	return test_plugin_hook(0, id);
}

static int test_plugin_hook_1(int id)
{
	return test_plugin_hook(1, id);
}

static int test_plugin_hook_2(int id)
{
	return test_plugin_hook(2, id);
}

static int test_plugin_hook_3(int id)
{
	return test_plugin_hook(3, id);
}

static cr_plugin_desc_t test_plugin_descs[TEST_PLUGIN_HANDLERS] = {
	{
		.name = "test-plugin-0",
		.max_hooks = CR_PLUGIN_HOOK__MAX,
		.hooks[CR_PLUGIN_HOOK__DUMP_DEVICES_LATE] = (void *)test_plugin_hook_0,
	},
	{
		.name = "test-plugin-1",
		.max_hooks = CR_PLUGIN_HOOK__MAX,
		.hooks[CR_PLUGIN_HOOK__DUMP_DEVICES_LATE] = (void *)test_plugin_hook_1,
	},
	{
		.name = "test-plugin-2",
		.max_hooks = CR_PLUGIN_HOOK__MAX,
		.hooks[CR_PLUGIN_HOOK__DUMP_DEVICES_LATE] = (void *)test_plugin_hook_2,
	},
	{
		.name = "test-plugin-3",
		.max_hooks = CR_PLUGIN_HOOK__MAX,
		.hooks[CR_PLUGIN_HOOK__DUMP_DEVICES_LATE] = (void *)test_plugin_hook_3,
	},
};

static plugin_desc_t test_plugins[TEST_PLUGIN_HANDLERS];

static void prepare_plugin_chain(void)
{
	unsigned int i;

	INIT_LIST_HEAD(&cr_plugin_ctl.hook_chain[CR_PLUGIN_HOOK__DUMP_DEVICES_LATE]);
	test_plugin_calls = 0;
	for (i = 0; i < TEST_PLUGIN_HANDLERS; i++) {
		test_plugins[i].d = &test_plugin_descs[i];
		INIT_LIST_HEAD(&test_plugins[i].link[CR_PLUGIN_HOOK__DUMP_DEVICES_LATE]);
		list_add_tail(&test_plugins[i].link[CR_PLUGIN_HOOK__DUMP_DEVICES_LATE],
			      &cr_plugin_ctl.hook_chain[CR_PLUGIN_HOOK__DUMP_DEVICES_LATE]);
	}
}

static void assert_plugin_order(void)
{
	unsigned int i;

	assert(test_plugin_calls == TEST_PLUGIN_HANDLERS);
	for (i = 0; i < TEST_PLUGIN_HANDLERS; i++)
		assert(test_plugin_order[i] == i);
}

static void test_plugin_dispatch_all(void)
{
	unsigned int i;

	INIT_LIST_HEAD(&cr_plugin_ctl.hook_chain[CR_PLUGIN_HOOK__DUMP_DEVICES_LATE]);
	assert(run_plugins_all(DUMP_DEVICES_LATE, 42) == -ENOTSUP);

	prepare_plugin_chain();
	for (i = 0; i < TEST_PLUGIN_HANDLERS; i++)
		test_plugin_results[i] = -ENOTSUP;
	assert(run_plugins_all(DUMP_DEVICES_LATE, 42) == -ENOTSUP);
	assert_plugin_order();

	prepare_plugin_chain();
	test_plugin_results[0] = 0;
	test_plugin_results[1] = -ENOTSUP;
	test_plugin_results[2] = 0;
	test_plugin_results[3] = -ENOTSUP;
	assert(run_plugins_all(DUMP_DEVICES_LATE, 42) == 0);
	assert_plugin_order();

	prepare_plugin_chain();
	test_plugin_results[0] = 0;
	test_plugin_results[1] = -ENOTSUP;
	test_plugin_results[2] = -EINVAL;
	test_plugin_results[3] = -EIO;
	assert(run_plugins_all(DUMP_DEVICES_LATE, 42) == -EINVAL);
	assert_plugin_order();

	prepare_plugin_chain();
	test_plugin_results[0] = -EPERM;
	test_plugin_results[1] = 0;
	test_plugin_results[2] = -EIO;
	test_plugin_results[3] = -ENOTSUP;
	assert(run_plugins_all(DUMP_DEVICES_LATE, 42) == -EPERM);
	assert_plugin_order();

	prepare_plugin_chain();
	test_plugin_results[0] = -ENOTSUP;
	test_plugin_results[1] = 7;
	test_plugin_results[2] = -EIO;
	test_plugin_results[3] = 0;
	assert(run_plugins_all(DUMP_DEVICES_LATE, 42) == 7);
	assert_plugin_order();
}

static void test_plugin_options(void)
{
	bool usage_error = true;
	bool has_exec_cmd = false;
	char **plugin_argv;
	int plugin_argc;
	char *argv[] = {
		(char *)"criu",
		(char *)"--no-default-config",
		(char *)"--plugin-option",
		(char *)"example.option=first",
		(char *)"check",
		NULL,
	};
	assert(init_opts() == 0);
	assert(parse_options(5, argv, &usage_error, &has_exec_cmd, PARSING_GLOBAL_CONF) == 0);
	assert(criu_plugin_get_options(&plugin_argc, &plugin_argv) == 0);
	assert(plugin_argc == 2);
	assert(!strcmp(plugin_argv[0], "criu-plugin"));
	assert(!strcmp(plugin_argv[1], "--example.option=first"));
	assert(plugin_argv[2] == NULL);
	cr_plugin_options_clear();

	assert(cr_plugin_option_add_arg("example.option=first") == 0);
	assert(cr_plugin_option_add_arg("example.option=second") == 0);
	assert(cr_plugin_option_add_arg("example.empty=") == 0);
	assert(cr_plugin_option_add_arg("example.equals=left=right") == 0);
	assert(criu_plugin_get_options(&plugin_argc, &plugin_argv) == 0);
	assert(plugin_argc == 5);
	assert(!strcmp(plugin_argv[1], "--example.option=first"));
	assert(!strcmp(plugin_argv[2], "--example.option=second"));
	assert(!strcmp(plugin_argv[3], "--example.empty="));
	assert(!strcmp(plugin_argv[4], "--example.equals=left=right"));
	assert(plugin_argv[5] == NULL);
	cr_plugin_options_clear();

	assert(cr_plugin_option_add_arg("example.option=config") == 0);
	cr_plugin_default_options_parsed();
	assert(cr_plugin_option_add_arg("example.option=request") == 0);
	assert(criu_plugin_get_options(&plugin_argc, &plugin_argv) == 0);
	assert(plugin_argc == 3);
	assert(!strcmp(plugin_argv[1], "--example.option=config"));
	assert(!strcmp(plugin_argv[2], "--example.option=request"));

	cr_plugin_options_clear_request();
	assert(criu_plugin_get_options(&plugin_argc, &plugin_argv) == 0);
	assert(plugin_argc == 2);
	assert(!strcmp(plugin_argv[1], "--example.option=config"));
	cr_plugin_options_clear();

	assert(cr_plugin_option_add_arg("missing.option=value") == 0);
	assert(criu_plugin_get_options(&plugin_argc, &plugin_argv) == 0);
	assert(plugin_argc == 2);
	assert(!strcmp(plugin_argv[1], "--missing.option=value"));

	/* Plugin option without an explicit value (flag) */
	assert(cr_plugin_option_add_arg("example.option") == 0);
	assert(criu_plugin_get_options(&plugin_argc, &plugin_argv) == 0);
	assert(plugin_argc == 3);
	assert(!strcmp(plugin_argv[2], "--example.option"));

	assert(cr_plugin_option_add_arg("example") == -1);
	assert(cr_plugin_option_add_arg("example.") == -1);
	assert(cr_plugin_option_add_arg(".option") == -1);
	assert(cr_plugin_option_add_arg(".option=value") == -1);
	assert(cr_plugin_option_add_arg("example.=value") == -1);
	assert(cr_plugin_option_add_arg("--example.option") == -1);
	assert(cr_plugin_option_add_arg("-example.option") == -1);

	cr_plugin_options_clear();
	assert(criu_plugin_get_options(&plugin_argc, &plugin_argv) == 0);
	assert(plugin_argc == 1);
	assert(!strcmp(plugin_argv[0], "criu-plugin"));
	assert(plugin_argv[1] == NULL);
	assert(criu_plugin_get_options(NULL, &plugin_argv) == -EINVAL);
	assert(criu_plugin_get_options(&plugin_argc, NULL) == -EINVAL);

	/* Test that init_opts() resets plugin options */
	assert(cr_plugin_option_add_arg("example.option=saved") == 0);
	cr_plugin_default_options_parsed();
	assert(criu_plugin_get_options(&plugin_argc, &plugin_argv) == 0);
	assert(plugin_argc == 2);

	assert(init_opts() == 0);
	assert(criu_plugin_get_options(&plugin_argc, &plugin_argv) == 0);
	assert(plugin_argc == 1);
	assert(!strcmp(plugin_argv[0], "criu-plugin"));
	assert(plugin_argv[1] == NULL);

	cr_plugin_options_clear();
}

static void test_pagemap_offset_alignment(void)
{
	off_t aligned = (off_t)PAGE_SIZE * 3;

	assert(pagemap_page_align_offset(aligned) == aligned);
	assert(pagemap_page_align_offset(aligned + 1) == aligned + PAGE_SIZE);

	if (sizeof(off_t) > sizeof(uint32_t)) {
		off_t above_4g = ((off_t)1 << 32) + 1;

		assert(pagemap_page_align_offset(above_4g) ==
		       ((off_t)1 << 32) + PAGE_SIZE);
	}
}

static void test_bfd(void)
{
	struct bfd f;
	char *str;
	const int lines = 5;
	char *long_line[lines];
	int size = 1024 * 1024;
	int i, fd;

	fd = memfd_create("criu-bfd-test", 0);
	assert(fd >= 0);

	for (i = 0; i < lines; i++) {
		int j;

		long_line[i] = malloc(size + 2);
		assert(long_line[i]);
		long_line[i][0] = 'A' + (i % 26);
		for (j = 1; j < size; j++)
			long_line[i][j] = 'a' + (j % 26);
		long_line[i][size] = '\n';
		long_line[i][size + 1] = '\0';

		assert(write(fd, long_line[i], size + 1) == size + 1);
	}
	assert(lseek(fd, 0, SEEK_SET) == 0);

	f.fd = fd;
	assert(bfdopenr(&f) == 0);

	for (i = 0; i < lines; i++) {
		str = breadline(&f);
		assert(str);
		assert(strlen(str) == size);
		/* long_line has \n, str hasn't */
		assert(strcmp(str, long_line[i]) != 0);
		str[size] = '\n';
		assert(memcmp(str, long_line[i], size + 1) == 0);
	}

	bclose(&f);
	for (i = 0; i < lines; i++)
		free(long_line[i]);
}

static void test_bwrite(void)
{
	struct bfd f;
	char *buf;
	int size = 1024 * 1024;
	int i;
	int fd;
	char *read_buf;

	fd = memfd_create("criu-bfd-test", 0);
	assert(fd >= 0);

	buf = malloc(size);
	assert(buf);
	for (i = 0; i < size; i++)
		buf[i] = 'z' - (i % 26);

	f.fd = dup(fd);
	assert(f.fd >= 0);
	assert(bfdopenw(&f) == 0);

	assert(bwrite(&f, buf, size) == size);
	bclose(&f);

	assert(lseek(fd, 0, SEEK_SET) == 0);
	read_buf = malloc(size);
	assert(read_buf);
	assert(read(fd, read_buf, size) == size);
	assert(memcmp(buf, read_buf, size) == 0);

	close(fd);
	free(buf);
	free(read_buf);
}

#ifdef CONFIG_LZ4
static void test_compress_roundtrip(const char *page, int acceleration)
{
	char compressed[PAGE_COMPRESSED_SIZE_BOUND];
	char decompressed[PAGE_SIZE];
	int cs;

	cs = compress_block(page, 1, compressed,
			    PAGE_COMPRESSED_SIZE_BOUND, acceleration);
	assert(cs >= 0);
	assert(cs <= PAGE_COMPRESSED_SIZE_BOUND);
	assert(decompress_block(compressed, cs, 1, decompressed) == 0);
	assert(memcmp(page, decompressed, PAGE_SIZE) == 0);
}

static void test_compression(void)
{
	char cbuf[PAGE_COMPRESSED_SIZE_BOUND];
	char page[PAGE_SIZE];
	const int accels[] = { 1, 4, 100 };

	/* Zero-page detection */
	memset(page, 0, PAGE_SIZE);
	assert(page_is_all_zero(page) == true);
	page[PAGE_SIZE - 1] = 1;
	assert(page_is_all_zero(page) == false);
	page[PAGE_SIZE - 1] = 0;
	page[0] = 0x42;
	assert(page_is_all_zero(page) == false);


	for (int a = 0; a < 3; a++) {
		int accel = accels[a];
		int cs;

		/* Zero-filled page: should return 0 for zero-page block */
		memset(cbuf, 0, sizeof(cbuf));
		memset(page, 0, PAGE_SIZE);
		cs = compress_block(page, 1,
				    cbuf, PAGE_COMPRESSED_SIZE_BOUND, accel);
		assert(cs == 0);
		test_compress_roundtrip(page, accel);

		/* Repeating pattern */
		for (int i = 0; i < PAGE_SIZE; i++)
			page[i] = i & 0xff;
		test_compress_roundtrip(page, accel);

		/* Pseudo-random data (incompressible) */
		srand(42);
		for (int i = 0; i < PAGE_SIZE; i++)
			page[i] = rand() & 0xff;
		test_compress_roundtrip(page, accel);

		/* Single non-zero byte */
		memset(cbuf, 0, sizeof(cbuf));
		memset(page, 0, PAGE_SIZE);
		page[0] = 0x42;
		cs = compress_block(page, 1,
				    cbuf, PAGE_COMPRESSED_SIZE_BOUND, accel);
		assert(cs > 0 && cs < PAGE_SIZE);
		test_compress_roundtrip(page, accel);
	}
}

static void test_encoded_stream_zero_batch(void)
{
	uint32_t block_sizes[] = { 0, 0 };
	char pages[2 * PAGE_SIZE];
	size_t i;

	memset(pages, 0xa5, sizeof(pages));
	assert(encoded_stream_read_batch(-1, pages, block_sizes, 2, 0, 0, NULL, 0) == 0);
	for (i = 0; i < sizeof(pages); i++)
		assert(pages[i] == 0);
}

static unsigned int count_task_threads(void)
{
	struct dirent *entry;
	unsigned int nr_threads = 0;
	DIR *dir;

	dir = opendir("/proc/self/task");
	assert(dir);
	while ((entry = readdir(dir))) {
		if (entry->d_name[0] != '.')
			nr_threads++;
	}
	closedir(dir);
	return nr_threads;
}

static void wait_for_task_threads(unsigned int expected)
{
	unsigned int attempt;

	for (attempt = 0; attempt < 100; attempt++) {
		if (count_task_threads() == expected)
			return;
		usleep(1000);
	}
	assert(count_task_threads() == expected);
}

static void record_decompression_overlap(void *arg)
{
	unsigned int *calls = arg;

	(*calls)++;
}

static void test_parallel_decompression(void)
{
	struct decompression_shared_budget budget;
	const unsigned int pages_per_job = (512UL << 10) / PAGE_SIZE;
	const size_t nr_jobs = 8;
	const size_t job_bytes = (size_t)pages_per_job * PAGE_SIZE;
	const size_t src_size = nr_jobs * job_bytes;
	const size_t compressed_stride = BLOCK_COMPRESSED_SIZE_BOUND(pages_per_job);
	struct decompress_job *jobs;
	char *compressed;
	char *decompressed;
	char *src;
	struct decompression_pool *pool = NULL;
	unsigned int available_threads;
	unsigned int baseline_threads;
	unsigned int expected_threads;
	unsigned int overlap_calls = 0;
	size_t job;

	assert(decompression_thread_limit(0, 64) == 64);
	assert(decompression_thread_limit(1, 64) == 1);
	assert(decompression_thread_limit(8, 64) == 8);
	assert(decompression_thread_limit(100, 64) == 64);
	assert(decompression_thread_limit(0, 0) == 1);

	decompression_shared_budget_init(&budget, 1);
	available_threads = futex_get(&budget.threads);
	assert(available_threads >= 1);
	{
		cpu_set_t affinity;

		CPU_ZERO(&affinity);
		if (sched_getaffinity(0, sizeof(affinity), &affinity) == 0)
			assert(available_threads == (unsigned int)CPU_COUNT(&affinity));
	}
	decompression_shared_budget_init(&budget, 4);
	assert(futex_get(&budget.threads) == min(available_threads, 4U));
	assert(futex_get(&budget.batches) == 2);
	/* Automatic and serial calls both leave CPUs available to sibling calls. */
	decompression_shared_budget_init(&budget, 0);
	assert(futex_get(&budget.threads) == available_threads);
	decompression_use_shared_budget(&budget);
	assert(decompression_batch_try_acquire());
	assert(decompression_batch_try_acquire());
	assert(!decompression_batch_try_acquire());
	decompression_batch_release();
	assert(decompression_batch_try_acquire());
	decompression_batch_release();
	decompression_batch_release();
	assert(futex_get(&budget.batches) == 2);
	budget.thread_capacity = 1;
	assert(!compressed_restore_has_parallel_capacity(0));
	budget.thread_capacity = available_threads;
	assert(!compressed_restore_has_parallel_capacity(1));
	assert(compressed_restore_has_parallel_capacity(0) == (available_threads > 1));

	src = malloc(src_size);
	compressed = malloc(nr_jobs * compressed_stride);
	decompressed = malloc(src_size);
	jobs = malloc(nr_jobs * sizeof(*jobs));
	assert(src && compressed && decompressed && jobs);

	for (job = 0; job < nr_jobs; job++) {
		char *job_src = src + job * job_bytes;
		char *job_compressed = compressed + job * compressed_stride;
		int cs;
		size_t byte;

		for (byte = 0; byte < job_bytes; byte++)
			job_src[byte] = (char)(job + byte);
		cs = compress_block(job_src, pages_per_job, job_compressed, compressed_stride, 1);
		assert(cs > 0 && (size_t)cs < job_bytes);

		jobs[job].src = job_compressed;
		jobs[job].dst = decompressed + job * job_bytes;
		jobs[job].compressed_size = cs;
		jobs[job].pages = pages_per_job;
		jobs[job].block_index = job;
	}

	baseline_threads = count_task_threads();
	assert(decompress_jobs_parallel_pool_with_caller_work(
		       &pool, jobs, 1, job_bytes, 1,
		       record_decompression_overlap, &overlap_calls) == 0);
	assert(memcmp(src, decompressed, job_bytes) == 0);
	assert(overlap_calls == 0);
	assert(pool == NULL);
	assert(count_task_threads() == baseline_threads);
	assert(futex_get(&budget.threads) == available_threads);

	/* A 1 MiB batch creates one worker when at least two CPUs are available. */
	memset(decompressed, 0, src_size);
	assert(decompress_jobs_parallel_pool_with_caller_work(
		       &pool, jobs, 2, 2 * job_bytes, 0,
		       record_decompression_overlap, &overlap_calls) == 0);
	assert(memcmp(src, decompressed, 2 * job_bytes) == 0);
	expected_threads = min(available_threads, 2U);
	assert(overlap_calls == (expected_threads > 1));
	wait_for_task_threads(baseline_threads + expected_threads - 1);
	assert((pool != NULL) == (expected_threads > 1));
	assert(futex_get(&budget.threads) == available_threads);

	/* More work replaces the small pool with one sized to the useful width. */
	memset(decompressed, 0, src_size);
	assert(decompress_jobs_parallel_pool(&pool, jobs, nr_jobs, src_size, 0) == 0);
	assert(memcmp(src, decompressed, src_size) == 0);
	expected_threads = min(available_threads, (unsigned int)nr_jobs);
	wait_for_task_threads(baseline_threads + expected_threads - 1);
	assert((pool != NULL) == (expected_threads > 1));
	assert(futex_get(&budget.threads) == available_threads);

	/* Zero jobs use the same serial fallback and persistent worker pool. */
	memset(decompressed, 0xa5, src_size);
	for (job = 0; job < nr_jobs; job++) {
		jobs[job].src = NULL;
		jobs[job].compressed_size = 0;
	}
	assert(decompress_jobs_parallel_pool(&pool, jobs, 1, job_bytes, 1) == 0);
	for (job = 0; job < job_bytes; job++)
		assert(decompressed[job] == 0);

	memset(decompressed, 0xa5, src_size);
	assert(decompress_jobs_parallel_pool(&pool, jobs, nr_jobs, src_size, 0) == 0);
	for (job = 0; job < src_size; job++)
		assert(decompressed[job] == 0);

	decompression_pool_destroy(pool);
	decompression_use_shared_budget(NULL);
	wait_for_task_threads(baseline_threads);

	free(jobs);
	free(decompressed);
	free(compressed);
	free(src);
}

static void test_block_roundtrip(const char *src, unsigned int n_pages,
				 int acceleration)
{
	size_t block_bytes = (size_t)n_pages * PAGE_SIZE;
	size_t cap = BLOCK_COMPRESSED_SIZE_BOUND(n_pages);
	char *cbuf = malloc(cap);
	char *dec = malloc(block_bytes);
	int cs;

	assert(cbuf && dec);
	cs = compress_block(src, n_pages, cbuf, cap, acceleration);
	assert(cs >= 0);
	assert((size_t)cs <= block_bytes);
	assert(decompress_block(cbuf, cs, n_pages, dec) == 0);
	assert(memcmp(src, dec, block_bytes) == 0);

	free(cbuf);
	free(dec);
}

static void test_block_compression(void)
{
	unsigned int sizes[] = { 1, DEFAULT_BLOCK_PAGES, MAX_BLOCK_PAGES };
	const int accels[] = { 1, 4, 32 };
	unsigned int s, a;

	for (s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
		unsigned int n_pages = sizes[s];
		size_t block_bytes = (size_t)n_pages * PAGE_SIZE;
		char *src = malloc(block_bytes);
		size_t cap = BLOCK_COMPRESSED_SIZE_BOUND(n_pages);
		char *cbuf = malloc(cap);
		size_t i;

		assert(src && cbuf);

		for (a = 0; a < sizeof(accels) / sizeof(accels[0]); a++) {
			int accel = accels[a];
			int cs;
			uint32_t state;

			/* All-zero block: must short-circuit to 0 bytes. */
			memset(src, 0, block_bytes);
			cs = compress_block(src, n_pages, cbuf, cap, accel);
			assert(cs == 0);
			test_block_roundtrip(src, n_pages, accel);

			/* Repeating pattern: should compress well. */
			for (i = 0; i < block_bytes; i++)
				src[i] = (char)(i & 0xff);
			cs = compress_block(src, n_pages, cbuf, cap, accel);
			assert(cs > 0);
			assert((size_t)cs < block_bytes);
			test_block_roundtrip(src, n_pages, accel);

			/* Deterministic high-entropy bytes must use the raw fallback. */
			state = 0x9e3779b9U ^ (a + 1) ^ n_pages;

			for (i = 0; i < block_bytes; i++) {
				state ^= state << 13;
				state ^= state >> 17;
				state ^= state << 5;
				src[i] = (char)(state >> 24);
			}
			cs = compress_block(src, n_pages, cbuf, cap, accel);
			assert((size_t)cs == block_bytes);
			test_block_roundtrip(src, n_pages, accel);

			/* Mostly zeros with one non-zero island. */
			memset(src, 0, block_bytes);
			memset(src + (n_pages / 2) * PAGE_SIZE, 0xab, PAGE_SIZE);
			cs = compress_block(src, n_pages, cbuf, cap, accel);
			assert(cs > 0);
			assert((size_t)cs < block_bytes);
			test_block_roundtrip(src, n_pages, accel);
		}

		free(src);
		free(cbuf);
	}
}

#endif

static void test_vma_pagesize(void)
{
	VmaEntry vma = VMA_ENTRY__INIT;

	vma.flags = MAP_PRIVATE | MAP_ANONYMOUS;
	assert(vma_entry_pagesize(&vma) == PAGE_SIZE);
	vma.flags |= MAP_HUGETLB | MAP_HUGETLB_2MB;
	assert(vma_entry_pagesize(&vma) == (1UL << 21));
	vma.flags = MAP_HUGETLB | MAP_HUGETLB_1GB;
	assert(vma_entry_pagesize(&vma) == (1UL << 30));
	vma.flags = MAP_HUGETLB;
	assert(vma_entry_pagesize(&vma) == 0);
	vma.flags = MAP_HUGETLB | (1U << MAP_HUGETLB_SHIFT);
	assert(vma_entry_pagesize(&vma) == 0);
}

static bool mount_has_relatime(const char *target)
{
	FILE *f = fopen("/proc/self/mountinfo", "r");
	char line[512];
	bool has_relatime = false;
	bool has_noatime = false;

	if (!f)
		return false;

	while (fgets(line, sizeof(line), f)) {
		if (strstr(line, target)) {
			char *sep = strstr(line, " - ");
			if (sep)
				*sep = '\0';
			if (strstr(line, "relatime"))
				has_relatime = true;
			if (strstr(line, "noatime"))
				has_noatime = true;
			break;
		}
	}
	fclose(f);
	return has_relatime && !has_noatime;
}

static bool mount_is_readonly(const char *target)
{
	FILE *f = fopen("/proc/self/mountinfo", "r");
	char line[512];
	bool is_ro = false;

	if (!f)
		return false;

	while (fgets(line, sizeof(line), f)) {
		if (strstr(line, target)) {
			char *sep = strstr(line, " - ");
			if (sep)
				*sep = '\0';
			if (strstr(line, " ro,"))
				is_ro = true;
			break;
		}
	}
	fclose(f);
	return is_ro;
}

static int write_id_map(const char *path, int id)
{
	char buf[64];
	int fd, len;

	fd = open(path, O_WRONLY);
	if (fd < 0)
		return -1;
	len = snprintf(buf, sizeof(buf), "0 %d 1", id);
	if (write(fd, buf, len) != len) {
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static void test_root_mount_remount(void)
{
	char tmppath[] = "/tmp/criu_unit_atime_XXXXXX";
	uid_t uid = getuid();
	gid_t gid = getgid();
	pid_t pid;
	int status;

	pid = fork();
	assert(pid >= 0);

	if (pid == 0) {
		int setgroups_fd;
		pid_t cpid;
		int cstatus = 0;

		if (unshare(CLONE_NEWUSER | CLONE_NEWNS) < 0) {
			if (errno == EPERM || errno == EACCES ||
			    errno == ENOSPC || errno == EINVAL) {
				pr_msg("SKIP: unprivileged user namespace creation not permitted\n");
				exit(0);
			}
			pr_perror("unshare(CLONE_NEWUSER | CLONE_NEWNS)");
			exit(1);
		}

		if (write_id_map("/proc/self/uid_map", uid) < 0) {
			if (errno == EPERM || errno == EACCES) {
				pr_msg("SKIP: writing uid_map not permitted in this environment\n");
				exit(0);
			}
			pr_perror("write uid_map");
			exit(1);
		}
		setgroups_fd = open("/proc/self/setgroups", O_WRONLY);
		if (setgroups_fd >= 0) {
			if (write(setgroups_fd, "deny", 4) != 4) {
				close(setgroups_fd);
				pr_perror("write setgroups");
				exit(1);
			}
			close(setgroups_fd);
		}
		if (write_id_map("/proc/self/gid_map", gid) < 0) {
			if (errno == EPERM || errno == EACCES) {
				pr_msg("SKIP: writing gid_map not permitted in this environment\n");
				exit(0);
			}
			pr_perror("write gid_map");
			exit(1);
		}

		if (!mkdtemp(tmppath)) {
			pr_perror("mkdtemp");
			exit(1);
		}

		if (mount("none", tmppath, "tmpfs", MS_NODEV | MS_RELATIME, NULL) < 0) {
			if (errno == EPERM || errno == EACCES) {
				pr_msg("SKIP: mounting tmpfs inside user namespace not permitted\n");
				rmdir(tmppath);
				exit(0);
			}
			pr_perror("mount tmpfs");
			rmdir(tmppath);
			exit(1);
		}

		cpid = fork();
		if (cpid < 0) {
			pr_perror("fork grandchild");
			umount2(tmppath, MNT_DETACH);
			rmdir(tmppath);
			exit(1);
		}

		if (cpid == 0) {
			bool atime_dropped = false;

			if (unshare(CLONE_NEWUSER | CLONE_NEWNS) < 0) {
				if (errno == EPERM || errno == EACCES ||
				    errno == ENOSPC || errno == EINVAL) {
					pr_msg("SKIP: nested user namespace creation not permitted\n");
					exit(0);
				}
				pr_perror("grandchild unshare");
				exit(1);
			}

			/* Precondition: direct remount with divergent atime must fail with EPERM */
			if (mount(NULL, tmppath, NULL,
				  MS_REMOUNT | MS_BIND | MS_NODEV | MS_NOATIME,
				  NULL) == 0) {
				pr_msg("SKIP: kernel did not lock mount atime flags on userns clone\n");
				exit(0);
			}
			if (errno != EPERM) {
				if (errno == EACCES) {
					pr_msg("SKIP: remount blocked by LSM policy, cannot test the fallback\n");
					exit(0);
				}
				pr_perror("precondition failed: expected EPERM from direct remount");
				exit(1);
			}

			/*
			 * Happy path: flags matching the current state, atime mode
			 * included, must succeed directly without any fallback.
			 */
			atime_dropped = true;
			if (remount_root_flags(tmppath, MS_NODEV | MS_RELATIME,
					       &atime_dropped) != 0) {
				pr_err("remount_root_flags failed on non-divergent flags\n");
				exit(1);
			}
			if (atime_dropped) {
				pr_err("remount_root_flags reported a fallback on non-divergent flags\n");
				exit(1);
			}

			/* Call the real remount_root_flags with dumped flags differing in atime */
			if (remount_root_flags(tmppath, MS_NODEV | MS_NOATIME,
					       &atime_dropped) != 0) {
				pr_err("remount_root_flags failed\n");
				exit(1);
			}

			if (!atime_dropped) {
				pr_err("remount_root_flags did not report atime_dropped\n");
				exit(1);
			}

			/* Assert resulting mount keeps current atime mode (relatime) */
			if (!mount_has_relatime(tmppath)) {
				pr_err("mount did not keep relatime option\n");
				exit(1);
			}

			/* A locked nodev cannot be cleared: the atime fallback
			 * must still report that failure */
			if (remount_root_flags(tmppath, MS_RELATIME, NULL) == 0) {
				pr_err("remount_root_flags hid a locked nodev failure\n");
				exit(1);
			}

			/* While atime is dropped, the other dumped flags must still
			 * be applied: ask for read-only with a divergent atime mode
			 * and check the mount becomes read-only and keeps relatime.
			 */
			atime_dropped = false;
			if (remount_root_flags(tmppath, MS_NODEV | MS_RDONLY | MS_NOATIME,
					       &atime_dropped) != 0) {
				pr_err("remount_root_flags failed for the read-only fallback\n");
				exit(1);
			}
			if (!atime_dropped) {
				pr_err("read-only fallback did not report atime_dropped\n");
				exit(1);
			}
			if (!mount_is_readonly(tmppath)) {
				pr_err("read-only flag was not applied by the fallback\n");
				exit(1);
			}
			if (!mount_has_relatime(tmppath)) {
				pr_err("mount did not keep relatime after the read-only fallback\n");
				exit(1);
			}

			{
				struct rst_mount_info root_rmi = {}, child_rmi = {}, external_rmi = {};
				struct mount_info root = { .flags = MS_NODEV | MS_NOATIME, .rmi = &root_rmi };
				struct mount_info child = { .flags = root.flags, .rmi = &child_rmi, .bind = &root };
				struct mount_info external = { .flags = root.flags, .rmi = &external_rmi };
				char bindpath[] = "/tmp/criu_unit_bind_XXXXXX";

				assert(remount_mnt_flags(&root, tmppath, root.flags) == 0);
				assert(root_rmi.atime_dropped);
				assert(root.flags == (MS_NODEV | MS_NOATIME));
				assert(mkdtemp(bindpath));
				assert(mount(tmppath, bindpath, NULL, MS_BIND, NULL) == 0);

				/* A bind with matching dumped flags inherits the effective atime mode. */
				assert(remount_bind_mount(&child, bindpath) == 0);
				assert(child_rmi.atime_dropped);
				assert(child.flags == root.flags);
				assert(mount_has_relatime(bindpath));

				/* Different read-only flags must not retry the rejected atime mode. */
				child.flags |= MS_RDONLY;
				assert(remount_bind_mount(&child, bindpath) == 0);
				assert(mount_is_readonly(bindpath));
				assert(remount_mnt_flags(&child, bindpath, child.flags & ~MS_RDONLY) == 0);
				assert(!mount_is_readonly(bindpath));
				assert(remount_mnt_flags(&child, bindpath, child.flags) == 0);
				assert(mount_is_readonly(bindpath));
				assert(mount_has_relatime(bindpath));

				/* External binds have no source state and must discover the fallback. */
				assert(remount_bind_mount(&external, bindpath) == 0);
				assert(external_rmi.atime_dropped);
				assert(external.flags == root.flags);
				assert(remount_mnt_flags(&external, bindpath, MS_NOATIME) == -1);
				assert(external_rmi.atime_dropped);
				assert(umount2(bindpath, MNT_DETACH) == 0);
				assert(rmdir(bindpath) == 0);
			}

			exit(0);
		}

		if (waitpid(cpid, &cstatus, 0) != cpid) {
			pr_perror("waitpid cpid");
			umount2(tmppath, MNT_DETACH);
			rmdir(tmppath);
			exit(1);
		}

		umount2(tmppath, MNT_DETACH);
		rmdir(tmppath);

		if (!WIFEXITED(cstatus) || WEXITSTATUS(cstatus) != 0)
			exit(WIFEXITED(cstatus) ? WEXITSTATUS(cstatus) : 1);

		exit(0);
	}

	if (waitpid(pid, &status, 0) != pid) {
		pr_perror("waitpid");
		exit(1);
	}
	assert(WIFEXITED(status));
	assert(WEXITSTATUS(status) == 0);
}

int main(int argc, char *argv[], char *envp[])
{
	char **configuration;
	int i;

	configuration = malloc(10 * sizeof(char *));
	log_init(NULL);

	test_bfd();
	test_bwrite();
	test_pagemap_offset_alignment();
	test_plugin_dispatch_all();
	test_plugin_options();
	test_extmem();
	test_vma_pagesize();

	i = parse_statement(0, "", configuration);
	assert(i == 0);

	i = parse_statement(0, "\n", configuration);
	assert(i == 0);

	i = parse_statement(0, "# comment\n", configuration);
	assert(i == 0);

	i = parse_statement(0, "#comment\n", configuration);
	assert(i == 0);

	i = parse_statement(0, "tcp-close #comment\n", configuration);
	assert(i == 1);
	assert(!strcmp(configuration[0], "--tcp-close"));

	i = parse_statement(0, " tcp-close #comment\n", configuration);
	assert(i == 1);
	assert(!strcmp(configuration[0], "--tcp-close"));

	i = parse_statement(0, "test \"test\"\n", configuration);
	assert(i == 2);
	assert(!strcmp(configuration[0], "--test"));
	assert(!strcmp(configuration[1], "test"));

	i = parse_statement(0, "dsfa \"aaaaa \\\"bbbbbb\\\"\"\n", configuration);
	assert(i == 2);
	assert(!strcmp(configuration[0], "--dsfa"));
	assert(!strcmp(configuration[1], "aaaaa \"bbbbbb\""));

	i = parse_statement(0, "verbosity 4\n", configuration);
	assert(i == 2);
	assert(!strcmp(configuration[0], "--verbosity"));
	assert(!strcmp(configuration[1], "4"));

	i = parse_statement(0, "verbosity \"\n", configuration);
	assert(i == -1);

	i = parse_statement(0, "verbosity 4#comment\n", configuration);
	assert(i == 2);
	assert(!strcmp(configuration[0], "--verbosity"));
	assert(!strcmp(configuration[1], "4"));

	i = parse_statement(0, "verbosity 4 #comment\n", configuration);
	assert(i == 2);
	assert(!strcmp(configuration[0], "--verbosity"));
	assert(!strcmp(configuration[1], "4"));

	i = parse_statement(0, "verbosity 4  #comment\n", configuration);
	assert(i == 2);
	assert(!strcmp(configuration[0], "--verbosity"));
	assert(!strcmp(configuration[1], "4"));

	i = parse_statement(0, "verbosity 4 no-comment\n", configuration);
	assert(i == -1);

	i = parse_statement(0, "lsm-profile \"\" # more comments\n", configuration);
	assert(i == 2);
	assert(!strcmp(configuration[0], "--lsm-profile"));
	assert(!strcmp(configuration[1], ""));

	i = parse_statement(0, "lsm-profile \"something\"# comment\n", configuration);
	assert(i == 2);
	assert(!strcmp(configuration[0], "--lsm-profile"));
	assert(!strcmp(configuration[1], "something"));

	i = parse_statement(0, "#\n", configuration);
	assert(i == 0);

	i = parse_statement(0, "lsm-profile \"selinux:something\\\"with\\\"quotes\"\n", configuration);
	assert(i == 2);
	assert(!strcmp(configuration[0], "--lsm-profile"));
	assert(!strcmp(configuration[1], "selinux:something\"with\"quotes"));

	i = parse_statement(0, "work-dir \"/tmp with spaces\" no-comment\n", configuration);
	assert(i == -1);

	i = parse_statement(0, "work-dir \"/tmp with spaces\"\n", configuration);
	assert(i == 2);
	assert(!strcmp(configuration[0], "--work-dir"));
	assert(!strcmp(configuration[1], "/tmp with spaces"));

	i = parse_statement(0, "a b c d e f g h i\n", configuration);
	assert(i == -1);

	/* The example from the CONFIGURATION FILES section of criu(8) */
	i = parse_statement(0, "work-dir \"/home/USERNAME/criu/my \\\"work\\\" directory\"\n", configuration);
	assert(i == 2);
	assert(!strcmp(configuration[0], "--work-dir"));
	assert(!strcmp(configuration[1], "/home/USERNAME/criu/my \"work\" directory"));

	i = parse_statement(0, "log-file \"/tmp/a#b.log\" # comment\n", configuration);
	assert(i == 2);
	assert(!strcmp(configuration[0], "--log-file"));
	assert(!strcmp(configuration[1], "/tmp/a#b.log"));

	i = parse_statement(0, "log-file\t\"/tmp/with spaces.log\"\n", configuration);
	assert(i == 2);
	assert(!strcmp(configuration[0], "--log-file"));
	assert(!strcmp(configuration[1], "/tmp/with spaces.log"));

	i = parse_statement(0, "log-file \"/tmp/a.log\"\tno-comment\n", configuration);
	assert(i == -1);

	i = parse_statement(0, "log-file \"/tmp/a.log\"no-comment\n", configuration);
	assert(i == -1);

	i = parse_statement(0, "log-file \"\" junk\n", configuration);
	assert(i == -1);

	/* get_relative_path */
	/* different kinds of representation of "/" */
	assert(!strcmp(get_relative_path("/", "/"), ""));
	assert(!strcmp(get_relative_path("/", ""), ""));
	assert(!strcmp(get_relative_path("", "/"), ""));
	assert(!strcmp(get_relative_path(".", "/"), ""));
	assert(!strcmp(get_relative_path("/", "."), ""));
	assert(!strcmp(get_relative_path("/", "./"), ""));
	assert(!strcmp(get_relative_path("./", "/"), ""));
	assert(!strcmp(get_relative_path("/.", "./"), ""));
	assert(!strcmp(get_relative_path("./", "/."), ""));
	assert(!strcmp(get_relative_path(".//////.", ""), ""));
	assert(!strcmp(get_relative_path("/./", ""), ""));

	/* all relative paths given are assumed relative to "/" */
	assert(!strcmp(get_relative_path("/a/b/c", "a/b/c"), ""));

	/* multiple slashes are ignored, only directory names matter */
	assert(!strcmp(get_relative_path("///alfa///beta///gamma///", "//alfa//beta//gamma//"), ""));

	/* returned path is always relative */
	assert(!strcmp(get_relative_path("/a/b/c", "/"), "a/b/c"));
	assert(!strcmp(get_relative_path("/a/b/c", "/a/b"), "c"));

	/* single dots supported */
	assert(!strcmp(get_relative_path("./a/b", "a/"), "b"));

	/* double dots are partially supported */
	assert(!strcmp(get_relative_path("a/../b", "a"), "../b"));
	assert(!strcmp(get_relative_path("a/../b", "a/.."), "b"));
	assert(!get_relative_path("a/../b/c", "b"));

	/* if second path is not subpath - NULL returned */
	assert(!get_relative_path("/a/b/c", "/a/b/d"));
	assert(!get_relative_path("/a/b", "/a/b/c"));
	assert(!get_relative_path("/a/b/c/d", "b/c/d"));

	assert(!strcmp(get_relative_path("./a////.///./b//././c", "///./a/b"), "c"));

	/* leaves punctuation in returned string as is */
	assert(!strcmp(get_relative_path("./a////.///./b//././c", "a"), "b//././c"));

#ifdef CONFIG_LZ4
	test_compression();
	test_encoded_stream_zero_batch();
	test_parallel_decompression();
	test_block_compression();
#endif

	test_root_mount_remount();

	pr_msg("OK\n");
	return 0;
}
