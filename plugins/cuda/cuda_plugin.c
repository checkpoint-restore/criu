#include "criu-log.h"
#include "cuda_device_map.h"
#include "cuda_plugin.h"
#include "criu-plugin.h"
#include "image.h"
#include "plugin.h"
#include "fault-injection.h"
#include "seize.h"

#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "cuda_gpu_pages.h"

#ifdef LOG_PREFIX
#undef LOG_PREFIX
#endif
#define LOG_PREFIX "cuda_plugin: "

#define CUDA_PLUGIN_NAME	      "cuda_plugin"
#define CUDA_PLUGIN_BACKEND_OPTION    CUDA_PLUGIN_NAME ".backend"
#define CUDA_PLUGIN_DEVICE_MAP_OPTION CUDA_PLUGIN_NAME ".device-map"
#define CUDA_PLUGIN_TIMEOUT_OPTION    CUDA_PLUGIN_NAME ".timeout"

unsigned int cuda_plugin_timeout;

static const struct cuda_plugin_backend *active_backend;
static char *device_map_option;
static struct cuda_device_map restore_device_map;
static bool cuda_tasks_handled;

enum cuda_backend_selection {
	CUDA_BACKEND_AUTO,
	CUDA_BACKEND_DRIVER_API,
	CUDA_BACKEND_CHECKPOINT,
};

static enum cuda_backend_selection backend_selection;

enum {
	CUDA_PLUGIN_OPTION_BACKEND = 1000,
	CUDA_PLUGIN_OPTION_DEVICE_MAP,
	CUDA_PLUGIN_OPTION_TIMEOUT,
};

static bool cuda_plugin_option_matches(const char *arg, const char *name,
				       const char *optarg_val, int *err)
{
	size_t len = strlen(name);

	if (strncmp(arg, "--", 2) || strncmp(arg + 2, name, len))
		return false;

	if (arg[len + 2] == '\0') {
		pr_err("%s requires a value\n", arg);
		*err = -EINVAL;
		return false;
	}

	return arg[len + 2] == '=' && optarg_val != NULL;
}

static int parse_cuda_backend_option(const char *value)
{
	if (!strcmp(value, "auto"))
		return 0;
	if (!strcmp(value, "driver-api")) {
		backend_selection = CUDA_BACKEND_DRIVER_API;
		return 0;
	}
	if (!strcmp(value, "cuda-checkpoint")) {
		backend_selection = CUDA_BACKEND_CHECKPOINT;
		return 0;
	}

	pr_err("Invalid cuda_plugin.backend value '%s' (expected auto, driver-api, or cuda-checkpoint)\n",
	       value);
	return -EINVAL;
}

/* All plugins share this option list. Collect values before validation so
 * getopt state is restored before returning an error.
 */
static int parse_cuda_plugin_options(int stage)
{
	static const struct option long_options[] = {
		{ CUDA_PLUGIN_BACKEND_OPTION, optional_argument, NULL, CUDA_PLUGIN_OPTION_BACKEND },
		{ CUDA_PLUGIN_DEVICE_MAP_OPTION, optional_argument, NULL, CUDA_PLUGIN_OPTION_DEVICE_MAP },
		{ CUDA_PLUGIN_TIMEOUT_OPTION, optional_argument, NULL, CUDA_PLUGIN_OPTION_TIMEOUT },
		{},
	};
	const char *backend_value = NULL;
	const char *device_map_value = NULL;
	const char *timeout_value = NULL;
	char *saved_optarg;
	char **argv = NULL;
	int saved_optopt;
	int saved_opterr;
	int saved_optind;
	int argc;
	int option;
	int ret;

	backend_selection = CUDA_BACKEND_AUTO;
	cuda_plugin_timeout = 0;
	ret = criu_plugin_get_options(&argc, &argv);
	if (ret) {
		pr_err("Unable to read plugin options: %d\n", ret);
		return ret;
	}

	saved_optarg = optarg;
	saved_optopt = optopt;
	saved_opterr = opterr;
	saved_optind = optind;
	opterr = 0;
	optind = 0;
	while ((option = getopt_long(argc, argv, "", long_options, NULL)) != -1) {
		switch (option) {
		case CUDA_PLUGIN_OPTION_BACKEND:
			if (cuda_plugin_option_matches(argv[optind - 1],
						       CUDA_PLUGIN_BACKEND_OPTION,
						       optarg, &ret))
				backend_value = optarg;
			break;
		case CUDA_PLUGIN_OPTION_DEVICE_MAP:
			if (cuda_plugin_option_matches(argv[optind - 1],
						       CUDA_PLUGIN_DEVICE_MAP_OPTION,
						       optarg, &ret))
				device_map_value = optarg;
			break;
		case CUDA_PLUGIN_OPTION_TIMEOUT:
			if (cuda_plugin_option_matches(argv[optind - 1], CUDA_PLUGIN_TIMEOUT_OPTION, optarg, &ret))
				timeout_value = optarg;
			break;
		case '?':
			/* Every plugin receives the same namespaced option list. */
			break;
		default:
			break;
		}
		if (ret)
			break;
	}
	optarg = saved_optarg;
	optopt = saved_optopt;
	opterr = saved_opterr;
	optind = saved_optind;

	if (ret)
		return ret;

	if (backend_value) {
		ret = parse_cuda_backend_option(backend_value);
		if (ret)
			return ret;
	}

	if (timeout_value) {
		char *end;
		unsigned long timeout;

		/* strtoul() accepts signs and leading whitespace; require an initial digit. */
		errno = 0;
		timeout = strtoul(timeout_value, &end, 10);
		if (errno || timeout_value[0] < '0' || timeout_value[0] > '9' || *end || timeout > UINT_MAX) {
			pr_err("Invalid cuda_plugin.timeout value '%s' (expected nonnegative seconds)\n", timeout_value);
			return -EINVAL;
		}
		cuda_plugin_timeout = timeout;
	}

	if (device_map_value) {
		if (stage != CR_PLUGIN_STAGE__RESTORE) {
			pr_err("cuda_plugin.device-map is valid only during restore\n");
			return -EINVAL;
		}

		ret = cuda_device_map_validate(device_map_value);
		if (ret)
			return ret;

		/* Ownership: device_map_option is a global, consumed later
		 * (once the GPU inventory is available) by
		 * cuda_device_map_resolve(); it outlives this function.
		 */
		device_map_option = strdup(device_map_value);
		if (!device_map_option) {
			pr_err("Unable to allocate CUDA device-map option\n");
			ret = -ENOMEM;
		}
	}

	return ret;
}

static bool is_cuda_device_available(void)
{
	const char *gpu_path = "/proc/driver/nvidia/gpus/";
	struct stat sb;

	if (stat(gpu_path, &sb) != 0)
		return false;

	return S_ISDIR(sb.st_mode);
}

static int select_cuda_backend(void)
{
	int ret;
	const struct cuda_plugin_backend *requested_backend;

	requested_backend = NULL;
	if (backend_selection == CUDA_BACKEND_DRIVER_API)
		requested_backend = &cuda_driver_backend;
	else if (backend_selection == CUDA_BACKEND_CHECKPOINT)
		requested_backend = &cuda_cli_backend;

	if (requested_backend) {
		ret = requested_backend->probe(device_map_option != NULL);
		if (ret) {
			pr_err("Requested %s backend is unavailable: %d\n", requested_backend->name, ret);
			return ret;
		}

		active_backend = requested_backend;
		return 0;
	}

	ret = cuda_driver_backend.probe(device_map_option != NULL);
	if (!ret) {
		active_backend = &cuda_driver_backend;
		return 0;
	}
	if (ret != -ENOTSUP) {
		pr_err("Unable to probe %s backend: %d\n", cuda_driver_backend.name, ret);
		return ret;
	}

	pr_info("%s backend is unsupported; probing %s backend\n",
		cuda_driver_backend.name, cuda_cli_backend.name);

	ret = cuda_cli_backend.probe(device_map_option != NULL);
	if (!ret) {
		active_backend = &cuda_cli_backend;
		return 0;
	}
	if (ret != -ENOTSUP) {
		pr_err("Unable to probe %s backend: %d\n", cuda_cli_backend.name, ret);
		return ret;
	}

	pr_info("No supported CUDA checkpoint backend is available\n");
	return -ENOTSUP;
}

int cuda_plugin_add_inventory(void)
{
	if (cuda_tasks_handled)
		return 0;

	if (add_inventory_plugin(CR_PLUGIN_DESC.name)) {
		pr_err("Failed to add CUDA plugin to inventory image\n");
		return -1;
	}
	cuda_tasks_handled = true;

	/* Enumerate GPUs before the first lock. At DUMP_DEVICES_LATE the time
	 * spent initializing CUDA would extend the freeze.
	 */
	return cuda_gpu_inventory_dump();
}

static int cuda_plugin_pause_devices(int pid)
{
	if (!active_backend)
		return -ENOTSUP;

	return active_backend->pause_devices(pid);
}
CR_PLUGIN_REGISTER_HOOK(CR_PLUGIN_HOOK__PAUSE_DEVICES, cuda_plugin_pause_devices)

/*
 * Fast GPU page dump. The backend's checkpoint moved VRAM into new anonymous
 * VMAs of the (now fully stopped) target. Find them by diffing against the
 * pre-checkpoint VMA list, write their contents to gpu-pages-<ns_pid>.img
 * with process_vm_readv + O_DIRECT, then free them with an injected
 * madvise(MADV_DONTNEED) so CRIU's page walk sees empty pages and skips them.
 *
 * Best effort: any failure here leaves the staging pages in place and CRIU
 * dumps them through its regular (slow) path.
 */
static void dump_gpu_staging_pages(int pid, struct gpu_region *vmas_before, int n_before)
{
	struct gpu_region *vmas_after = NULL, *new_vmas = NULL;
	int n_after = 0, n_new = 0;
	double t0, total_bytes = 0;
	int img_dir_fd = criu_get_image_dir();
	uint64_t syscall_addr;
	int i;

	if (img_dir_fd < 0) {
		pr_warn("No image dir fd, skipping fast GPU page dump\n");
		goto done;
	}

	syscall_addr = find_syscall_addr(pid);
	if (!syscall_addr) {
		pr_warn("Could not find syscall insn in vdso for pid %d, skipping fast GPU page dump\n", pid);
		goto done;
	}
	pr_info("Found syscall insn at 0x%llx for pid %d\n", (unsigned long long)syscall_addr, pid);

	t0 = now_ms();
	if (scan_anon_private_vmas(pid, &vmas_after, &n_after) != 0) {
		pr_warn("Post-scan failed for pid %d, skipping fast GPU page dump\n", pid);
		goto done;
	}
	if (diff_anon_vmas(vmas_before, n_before, vmas_after, n_after, &new_vmas, &n_new) != 0) {
		pr_warn("VMA diff failed for pid %d, skipping fast GPU page dump\n", pid);
		goto done;
	}
	pr_info("[timing] post-scan+diff: %.0f ms, %d new VMAs\n", now_ms() - t0, n_new);
	if (n_new == 0) {
		pr_info("No new GPU VMAs found for pid %d\n", pid);
		goto done;
	}
	for (i = 0; i < n_new; i++)
		total_bytes += new_vmas[i].size;
	pr_info("Found %d new GPU VMAs for pid %d (%.0f MB), dumping with process_vm_readv\n",
		n_new, pid, total_bytes / (1024 * 1024));

	t0 = now_ms();
	if (dump_gpu_pages(pid, img_dir_fd, new_vmas, n_new) == 0) {
		double dump_ms = now_ms() - t0;

		pr_info("[timing] process_vm_readv dump: %.0f ms (%.1f GB/s)\n",
			dump_ms, total_bytes / dump_ms / 1e6);
		t0 = now_ms();
		if (release_gpu_pages(pid, syscall_addr, new_vmas, n_new) != 0)
			pr_warn("madvise(DONTNEED) injection failed for pid %d, CRIU will dump GPU pages slowly\n",
				pid);
		else
			pr_info("[timing] injected madvise(DONTNEED): %.0f ms\n", now_ms() - t0);
	} else {
		pr_warn("Fast GPU page dump failed for pid %d, CRIU will dump GPU pages\n", pid);
	}

done:
	free(vmas_after);
	free(new_vmas);
}

static int cuda_plugin_checkpoint_devices(int pid)
{
	struct gpu_region *vmas_before = NULL;
	int n_before = 0;
	double t0;
	int ret;

	if (!active_backend)
		return -ENOTSUP;

	/* Pre-scan: record anonymous private VMAs before the backend moves VRAM
	 * into new staging mappings. Must run before any backend work on pid.
	 */
	if (scan_anon_private_vmas(pid, &vmas_before, &n_before) != 0) {
		pr_warn("Pre-scan failed for pid %d, fast GPU page dump disabled\n", pid);
		vmas_before = NULL;
	}

	t0 = now_ms();
	ret = active_backend->checkpoint_devices(pid);
	if (ret != -ENOTSUP)
		pr_info("[timing] %s checkpoint: %.0f ms\n", active_backend->name, now_ms() - t0);

	/* On success both backends have put the CUDA restore thread back into
	 * its ptrace stop, so every thread of pid is frozen again and the
	 * staging VMAs can be read and released from here.
	 */
	if (ret == 0 && vmas_before)
		dump_gpu_staging_pages(pid, vmas_before, n_before);

	free(vmas_before);
	return ret;
}
CR_PLUGIN_REGISTER_HOOK(CR_PLUGIN_HOOK__CHECKPOINT_DEVICES, cuda_plugin_checkpoint_devices);

/*
 * Fast GPU page restore. Before the backend's restore copies the staging
 * pages back to VRAM, refill the (still empty) staging VMAs of the stopped
 * target from gpu-pages-<ns_pid>.img. A pid without such an image is a
 * no-op; a failure after the image was found is fatal, since the backend
 * would otherwise restore garbage into VRAM.
 */
static int restore_gpu_staging_pages(int pid)
{
	int img_dir_fd = criu_get_image_dir();
	uint64_t syscall_addr;
	double t0;

	if (img_dir_fd < 0) {
		pr_warn("No image dir fd during restore for pid %d\n", pid);
		return 0;
	}

	syscall_addr = find_syscall_addr(pid);
	if (!syscall_addr) {
		pr_warn("Could not find syscall insn in vdso for pid %d\n", pid);
		return 0;
	}

	t0 = now_ms();
	if (restore_gpu_pages(pid, pid, syscall_addr, img_dir_fd) != 0) {
		pr_err("GPU page restore failed for pid %d\n", pid);
		return -1;
	}
	pr_info("[timing] GPU page restore: %.0f ms\n", now_ms() - t0);

	return 0;
}

static int cuda_plugin_resume_devices_late(int pid)
{
	double t0;
	int ret;

	if (!active_backend)
		return -ENOTSUP;

	/* Follows the image too: nothing to fill when there is no gpu-pages-<pid>.img. */
	ret = restore_gpu_staging_pages(pid);
	if (ret)
		return ret;

	t0 = now_ms();
	ret = active_backend->resume_devices_late(pid, &restore_device_map);
	if (ret != -ENOTSUP)
		pr_info("[timing] %s restore+unlock: %.0f ms\n", active_backend->name, now_ms() - t0);

	return ret;
}
CR_PLUGIN_REGISTER_HOOK(CR_PLUGIN_HOOK__RESUME_DEVICES_LATE, cuda_plugin_resume_devices_late)

static int cuda_plugin_restore_init(void)
{
	int ret;

	if (!active_backend)
		return -ENOTSUP;

	ret = cuda_gpu_inventory_restore_init();
	if (ret)
		goto out;

	ret = cuda_device_map_resolve(device_map_option, &restore_device_map);
out:
	if (ret == -ENOTSUP) {
		pr_err("Unable to prepare required CUDA GPU mapping state\n");
		return -EIO;
	}

	return ret;
}
CR_PLUGIN_REGISTER_HOOK(CR_PLUGIN_HOOK__RESTORE_INIT, cuda_plugin_restore_init)

static int cuda_plugin_init(int stage)
{
	bool restore_required = false;
	int ret;

	active_backend = NULL;
	cuda_tasks_handled = false;
	memset(&restore_device_map, 0, sizeof(restore_device_map));
	free(device_map_option);
	device_map_option = NULL;
	ret = parse_cuda_plugin_options(stage);
	if (ret)
		goto error;

	/* CUDA checkpointing is not compatible with pre-dump. */
	if (stage == CR_PLUGIN_STAGE__PRE_DUMP)
		return 0;

	/* Do not touch libcuda or execute cuda-checkpoint for a CPU-only restore. */
	if (stage == CR_PLUGIN_STAGE__RESTORE) {
		restore_required = has_inventory_plugin(CR_PLUGIN_DESC.name);
		/* A container manager may pass device-map without inspecting the image. */
		if (!restore_required && device_map_option)
			pr_info("Ignoring cuda_plugin.device-map: the image does not require CUDA restore\n");
		if (!restore_required)
			return 0;
	}

	if (!fault_injected(FI_PLUGIN_CUDA_FORCE_ENABLE) && !is_cuda_device_available()) {
		if (device_map_option) {
			pr_err("cuda_plugin.device-map requires an available CUDA device\n");
			ret = -ENODEV;
			goto error;
		}
		pr_info("No GPU device found; CUDA plugin is disabled\n");
		return 0;
	}

	ret = select_cuda_backend();
	if (ret == -ENOTSUP && backend_selection == CUDA_BACKEND_AUTO && !device_map_option)
		return 0;
	if (ret)
		goto error;

	ret = active_backend->init(stage);
	if (ret) {
		pr_err("Unable to initialize %s backend: %d\n", active_backend->name, ret);
		active_backend->fini(stage, ret);
		active_backend = NULL;
		goto error;
	}

	/* Consume the requirement only after the selected backend is ready. */
	if (restore_required && !check_and_remove_inventory_plugin(CR_PLUGIN_DESC.name)) {
		pr_err("Unable to consume CUDA plugin inventory requirement\n");
		active_backend->fini(stage, -1);
		active_backend = NULL;
		ret = -1;
		goto error;
	}

	pr_info("selected %s backend for stage %d\n", active_backend->name, stage);
	set_compel_interrupt_only_mode();

	return 0;

error:
	free(device_map_option);
	device_map_option = NULL;
	return ret;
}

static int cuda_plugin_dump_finish(int ret)
{
	if (!active_backend)
		return -ENOTSUP;

	return active_backend->dump_finish(ret);
}
CR_PLUGIN_REGISTER_HOOK(CR_PLUGIN_HOOK__DUMP_FINISH, cuda_plugin_dump_finish)

static void cuda_plugin_fini(int stage, int ret)
{
	if (active_backend) {
		pr_info("finished %s backend for stage %d with error %d\n",
			active_backend->name, stage, ret);
		active_backend->fini(stage, ret);
		active_backend = NULL;
	}

	cuda_device_map_fini(&restore_device_map);
	cuda_gpu_inventory_fini();
	free(device_map_option);
	device_map_option = NULL;
	cuda_tasks_handled = false;
}

CR_PLUGIN_REGISTER(CUDA_PLUGIN_NAME, cuda_plugin_init, cuda_plugin_fini)
