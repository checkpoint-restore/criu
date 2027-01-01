#define LOG_PREFIX "cg: "
#include <sys/types.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <ftw.h>
#include <libgen.h>
#include <sched.h>
#include <sys/wait.h>

#include "common/list.h"
#include "xmalloc.h"
#include "cgroup.h"
#include "cgroup-props.h"
#include "cr_options.h"
#include "pstree.h"
#include "criu-log.h"
#include "util.h"
#include "imgset.h"
#include "util-pie.h"
#include "namespaces.h"
#include "seize.h"
#include "string.h"
#include "protobuf.h"
#include "images/core.pb-c.h"
#include "images/cgroup.pb-c.h"
#include <sys/syscall.h>
#include "kerndat.h"
#include "fs-magic.h"
#include "mount.h"
#include "mount-v2.h"
#include "linux/mount.h"
#include "fault-injection.h"
#include "proc_parse.h"

/*
 * This structure describes set of controller groups
 * a task lives in. The cg_ctl entries are stored in
 * the @ctls list sorted by the .name field and then
 * by the .path field.
 */

struct cg_set {
	u32 id;
	struct list_head l;
	unsigned int n_ctls;
	struct list_head ctls;
};

static LIST_HEAD(cg_sets);
static unsigned int n_sets;
static CgSetEntry **rst_sets;
static unsigned int n_controllers;
static CgControllerEntry **controllers;
static char *cg_yard;
static int cgroup2_fd = -1;
static struct cg_set *root_cgset; /* Set root item lives in */
static struct cg_set *criu_cgset; /* Set criu process lives in */
static u32 cg_set_ids = 1;

static LIST_HEAD(cgroups);
static unsigned int n_cgroups;
static pid_t cgroupd_pid;

static CgSetEntry *find_rst_set_by_id(u32 id)
{
	int i;

	for (i = 0; i < n_sets; i++)
		if (rst_sets[i]->id == id)
			return rst_sets[i];

	return NULL;
}

#define CGCMP_MATCH 1 /* check for exact match */
#define CGCMP_ISSUB 2 /* check set is subset of ctls */

static bool cg_set_compare(struct cg_set *set, struct list_head *ctls, int what)
{
	struct list_head *l1 = &set->ctls, *l2 = ctls;

	while (1) {
		struct cg_ctl *c1 = NULL, *c2 = NULL;

		if (l1->next != &set->ctls)
			c1 = list_first_entry(l1, struct cg_ctl, l);
		if (l2->next != ctls)
			c2 = list_first_entry(l2, struct cg_ctl, l);

		if (!c1 || !c2)		   /* Nowhere to move next */
			return !c1 && !c2; /* Both lists scanned -- match */

		if (strcmp(c1->name, c2->name))
			return false;

		switch (what) {
		case CGCMP_MATCH:
			/* must have the same cgns prefix to be considered equal */
			if (c1->cgns_prefix != c2->cgns_prefix)
				return false;

			if (strcmp(c1->path, c2->path))
				return false;

			break;
		case CGCMP_ISSUB:
			if (!strstartswith(c1->path, c2->path))
				return false;

			break;
		}

		l1 = l1->next;
		l2 = l2->next;
	}
}

static int collect_cgroups(struct list_head *ctls);

static struct cg_set *get_cg_set(struct list_head *ctls, unsigned int n_ctls, bool collect)
{
	struct cg_set *cs;

	list_for_each_entry(cs, &cg_sets, l)
		if (cg_set_compare(cs, ctls, CGCMP_MATCH)) {
			pr_debug(" `- Existing css %d found\n", cs->id);
			put_ctls(ctls);
			return cs;
		}

	pr_debug(" `- New css ID %d\n", cg_set_ids);
	cs = xmalloc(sizeof(*cs));
	if (cs) {
		cs->id = cg_set_ids++;
		INIT_LIST_HEAD(&cs->ctls);
		list_splice_init(ctls, &cs->ctls);
		cs->n_ctls = n_ctls;
		list_add_tail(&cs->l, &cg_sets);
		n_sets++;

		if (!pr_quelled(LOG_DEBUG)) {
			struct cg_ctl *ctl;

			list_for_each_entry(ctl, &cs->ctls, l)
				pr_debug("    `- [%s] -> [%s] [%u]\n", ctl->name, ctl->path, ctl->cgns_prefix);
		}

		if (collect && collect_cgroups(&cs->ctls)) {
			list_del(&cs->l);
			n_sets--;
			put_ctls(&cs->ctls);
			xfree(cs);
			return NULL;
		}
	}

	return cs;
}

struct cg_controller *new_controller(const char *name)
{
	struct cg_controller *nc = xmalloc(sizeof(*nc));
	if (!nc)
		return NULL;

	nc->controllers = xmalloc(sizeof(char *));
	if (!nc->controllers) {
		xfree(nc);
		return NULL;
	}

	nc->controllers[0] = xstrdup(name);
	if (!nc->controllers[0]) {
		xfree(nc->controllers);
		xfree(nc);
		return NULL;
	}

	nc->n_controllers = 1;

	nc->n_heads = 0;
	nc->is_threaded = false;
	INIT_LIST_HEAD(&nc->heads);

	return nc;
}

int parse_cg_info(void)
{
	if (collect_controllers(&cgroups, &n_cgroups) < 0)
		return -1;

	return 0;
}

/* Check that co-mounted controllers from /proc/cgroups (e.g. cpu and cpuacct)
 * are contained in a comma separated string (e.g. from /proc/self/cgroup or
 * mount options). */
static bool cgroup_contains(char **controllers, unsigned int n_controllers, char *name, u64 *mask)
{
	unsigned int i;
	bool all_match = true;

	/* Check whether this cgroup2 or not.*/
	if (n_controllers == 1 && controllers[0][0] == 0) {
		bool match = name[0] == 0;

		if (mask && match)
			*mask &= ~(1ULL);

		return match;
	}

	for (i = 0; i < n_controllers; i++) {
		bool found = false;
		const char *loc = name;
		do {
			loc = strstr(loc, controllers[i]);
			if (loc) {
				loc += strlen(controllers[i]);
				switch (*loc) {
				case '\0':
				case ',':
					found = true;
					if (mask)
						*mask &= ~(1ULL << i);
					break;
				}
			}
		} while (loc);
		all_match &= found;
	}

	return all_match && n_controllers > 0;
}

/* This is for use in add_cgroup() as additional arguments for the ftw()
 * callback */
static struct cg_controller *current_controller;
static unsigned int path_pref_len;

#define EXACT_MATCH  0
#define PARENT_MATCH 1
#define NO_MATCH     2

static int find_dir(const char *path, struct list_head *dirs, struct cgroup_dir **rdir)
{
	struct cgroup_dir *d;
	list_for_each_entry(d, dirs, siblings) {
		if (strcmp(d->path, path) == 0) {
			*rdir = d;
			return EXACT_MATCH;
		}

		if (issubpath(path, d->path)) {
			int ret = find_dir(path, &d->children, rdir);
			if (ret == NO_MATCH) {
				*rdir = d;
				return PARENT_MATCH;
			}
			return ret;
		}
	}

	return NO_MATCH;
}

/*
 * Strips trailing '\n' from the string
 */
static inline char *strip(char *str)
{
	char *e;

	e = strchr(str, '\0');
	if (e != str && *(e - 1) == '\n')
		*(e - 1) = '\0';

	return str;
}

/*
 * Currently this function only supports properties that have a string value
 * under 1024 chars.
 */
static int read_cgroup_prop(struct cgroup_prop *property, const char *fullpath)
{
	char buf[1024];
	int fd, ret;
	struct stat sb;

	fd = open(fullpath, O_RDONLY);
	if (fd == -1) {
		property->value = NULL;
		pr_perror("Failed opening %s", fullpath);
		return -1;
	}

	if (fstat(fd, &sb) < 0) {
		pr_perror("failed statting cgroup prop %s", fullpath);
		close(fd);
		return -1;
	}

	property->mode = sb.st_mode;
	property->uid = sb.st_uid;
	property->gid = sb.st_gid;

	/* skip dumping the value of these, since it doesn't make sense (we
	 * just want to restore the perms) */
	if (!strcmp(property->name, "cgroup.procs") || !strcmp(property->name, "tasks")) {
		ret = 0;
		/* libprotobuf segfaults if we leave a null pointer in a
		 * string, so let's not do that */
		property->value = xstrdup("");
		if (!property->value)
			ret = -1;

		close(fd);
		return ret;
	}

	ret = read(fd, buf, sizeof(buf) - 1);
	if (ret == -1) {
		pr_perror("Failed scanning %s", fullpath);
		close(fd);
		return -1;
	}
	close(fd);

	buf[ret] = 0;

	if (strtoll(buf, NULL, 10) == LLONG_MAX)
		strcpy(buf, "-1");

	property->value = xstrdup(strip(buf));
	if (!property->value)
		return -1;
	return 0;
}

static struct cgroup_prop *create_cgroup_prop(const char *name)
{
	struct cgroup_prop *property;

	property = xmalloc(sizeof(*property));
	if (!property)
		return NULL;

	property->name = xstrdup(name);
	if (!property->name) {
		xfree(property);
		return NULL;
	}

	property->value = NULL;
	return property;
}

static void free_cgroup_prop(struct cgroup_prop *prop)
{
	xfree(prop->name);
	xfree(prop->value);
	xfree(prop);
}

static void free_all_cgroup_props(struct cgroup_dir *ncd)
{
	struct cgroup_prop *prop, *t;

	list_for_each_entry_safe(prop, t, &ncd->properties, list) {
		list_del(&prop->list);
		free_cgroup_prop(prop);
	}

	INIT_LIST_HEAD(&ncd->properties);
	ncd->n_properties = 0;
}

static int dump_cg_props_array(const char *fpath, struct cgroup_dir *ncd, const cgp_t *cgp,
			       struct cg_controller *controller)
{
	int j;
	char buf[PATH_MAX];
	struct cgroup_prop *prop;

	for (j = 0; cgp && j < cgp->nr_props; j++) {
		if (snprintf(buf, PATH_MAX, "%s/%s", fpath, cgp->props[j]) >= PATH_MAX) {
			pr_err("snprintf output was truncated\n");
			return -1;
		}

		if (access(buf, F_OK) < 0 && errno == ENOENT) {
			pr_info("Couldn't open %s. This cgroup property may not exist on this kernel\n", buf);
			continue;
		}

		prop = create_cgroup_prop(cgp->props[j]);
		if (!prop) {
			free_all_cgroup_props(ncd);
			return -1;
		}

		if (read_cgroup_prop(prop, buf) < 0) {
			free_cgroup_prop(prop);
			free_all_cgroup_props(ncd);
			return -1;
		}

		if (!strcmp("memory.oom_control", cgp->props[j])) {
			char *new;
			int disable;

			if (sscanf(prop->value, "oom_kill_disable %d\n", &disable) != 1) {
				pr_err("couldn't scan oom state from %s\n", prop->value);
				free_cgroup_prop(prop);
				free_all_cgroup_props(ncd);
				return -1;
			}

			if (asprintf(&new, "%d", disable) < 0) {
				pr_err("couldn't allocate new oom value\n");
				free_cgroup_prop(prop);
				free_all_cgroup_props(ncd);
				return -1;
			}

			xfree(prop->value);
			prop->value = new;
		}

		/*
		 * Set the is_threaded flag if cgroup.type's value is threaded
		 * or it is a cgroup v1 (it has a 'tasks' property).
		 * Ignore all other values.
		 */
		if ((!strcmp("cgroup.type", prop->name) && !strcmp("threaded", prop->value)) || !strcmp("tasks", prop->name))
			controller->is_threaded = true;

		pr_info("Dumping value %s from %s/%s\n", prop->value, fpath, prop->name);
		list_add_tail(&prop->list, &ncd->properties);
		ncd->n_properties++;
	}

	return 0;
}

static int add_cgroup_properties(const char *fpath, struct cgroup_dir *ncd, struct cg_controller *controller)
{
	int i;

	for (i = 0; i < controller->n_controllers; ++i) {
		const cgp_t *cgp = cgp_get_props(controller->controllers[i]);

		if (dump_cg_props_array(fpath, ncd, cgp, controller) < 0) {
			pr_err("dumping known properties failed\n");
			return -1;
		}
	}

	/* cgroup v2 */
	if (controller->controllers[0][0] == 0) {
		if (dump_cg_props_array(fpath, ncd, &cgp_global_v2, controller) < 0) {
			pr_err("dumping global properties v2 failed\n");
			return -1;
		}
	} else {
		if (dump_cg_props_array(fpath, ncd, &cgp_global, controller) < 0) {
			pr_err("dumping global properties failed\n");
			return -1;
		}
	}

	return 0;
}

static int add_cgroup(const char *fpath, const struct stat *sb, int typeflag)
{
	struct cgroup_dir *ncd = NULL, *match;
	int exit_code = -1;

	if (typeflag == FTW_D) {
		int mtype;

		pr_info("adding cgroup %s\n", fpath);

		ncd = xmalloc(sizeof(*ncd));
		if (!ncd)
			goto out;

		ncd->mode = sb->st_mode;
		ncd->uid = sb->st_uid;
		ncd->gid = sb->st_gid;

		/* chop off the first "/proc/self/fd/N" str */
		if (fpath[path_pref_len] == '\0')
			ncd->path = xstrdup("/");
		else
			ncd->path = xstrdup(fpath + path_pref_len);

		if (!ncd->path)
			goto out;

		mtype = find_dir(ncd->path, &current_controller->heads, &match);

		switch (mtype) {
		/* ignore co-mounted cgroups and already dumped cgroups */
		case EXACT_MATCH:
			exit_code = 0;
			goto out;
		case PARENT_MATCH:
			list_add_tail(&ncd->siblings, &match->children);
			match->n_children++;
			break;
		case NO_MATCH:
			list_add_tail(&ncd->siblings, &current_controller->heads);
			current_controller->n_heads++;
			break;
		default:
			BUG();
		}

		INIT_LIST_HEAD(&ncd->children);
		ncd->n_children = 0;

		INIT_LIST_HEAD(&ncd->properties);
		ncd->n_properties = 0;
		if (add_cgroup_properties(fpath, ncd, current_controller) < 0) {
			list_del(&ncd->siblings);
			if (mtype == PARENT_MATCH)
				match->n_children--;
			else if (mtype == NO_MATCH)
				current_controller->n_heads--;
			goto out;
		}
	}

	return 0;

out:
	if (ncd)
		xfree(ncd->path);
	xfree(ncd);
	return exit_code;
}

static int add_freezer_state(struct cg_controller *controller)
{
	struct cgroup_dir *it;

	/* There is one more case, that cgroup namespaces might
	  * generate "multiple" heads if nothing is actually in the
	  * root freezer cgroup, e.g. --freeze-cgroup=/lxc/foo and all
	  * tasks in either /lxc/foo/a or /lxc/foo/b.
	  *
	  * In this case
	  */
	list_for_each_entry(it, &controller->heads, siblings) {
		struct cgroup_dir *cg_head;
		struct cgroup_prop *prop;

		cg_head = list_first_entry(&controller->heads, struct cgroup_dir, siblings);

		prop = create_cgroup_prop("freezer.state");
		if (!prop)
			return -1;
		prop->value = xstrdup(get_real_freezer_state());
		if (!prop->value) {
			free_cgroup_prop(prop);
			return -1;
		}

		list_add_tail(&prop->list, &cg_head->properties);
		cg_head->n_properties++;
	}

	return 0;
}

static const char namestr[] = "name=";

/* PROC_CGROUP_INIT_INO, also on kernels predating the nsfs UAPI enum. */
#define CGROUP_INIT_NS_INO 0xEFFFFFFBU

static int in_init_cgroupns(void)
{
	struct stat st;
	int proc_dir;

	proc_dir = open_pid_proc(PROC_SELF);
	if (proc_dir < 0)
		return -1;

	if (fstatat(proc_dir, "ns/cgroup", &st, 0)) {
		/* Kernels predating cgroup namespaces also predate cgroup2 flags. */
		if (errno == ENOENT)
			return 0;
		pr_perror("Unable to stat ns/cgroup");
		return -1;
	}

	return st.st_ino == CGROUP_INIT_NS_INO;
}

struct cgroup2_create {
	int fsfd;
	int error;
};

/*
 * cgroup_init_fs_context() saves the caller's cgroup namespace at
 * fsopen(), so the mount covers the caller's hierarchy. At CREATE,
 * apply_cgroup_root_flags() checks the current task's namespace instead.
 * Issue CREATE outside the initial cgroup namespace so the kernel leaves
 * the host flags alone, even if they changed since fsopen().
 */
static int create_cgroup2(void *arg)
{
	struct cgroup2_create *ctx = arg;

	/* call_in_child_process() shares memory. Let the caller decide
	 * whether it can fall back to an existing mount.
	 */
	if (fault_injected(FI_CGROUP2_NS_LIMIT)) {
		ctx->error = ENOSPC;
		return 0;
	}
	if (unshare(CLONE_NEWCGROUP)) {
		ctx->error = errno;
		return 0;
	}
	if (cr_fsconfig(ctx->fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0))
		ctx->error = errno;
	return 0;
}

static bool mount_api_unavailable(int err)
{
	return err == ENOSYS || err == EPERM || err == EACCES;
}

/* Return -EOPNOTSUPP to retry with mount(2). */
static int __new_open_cgroupfs(const char *controller, const char *source)
{
	const char *fstype = controller[0] == 0 ? "cgroup2" : "cgroup";
	int fsfd, fd, isolate = 0;
	char *name;

	fsfd = cr_fsopen(fstype, 0);
	if (fsfd < 0) {
		if (mount_api_unavailable(errno))
			return -EOPNOTSUPP;
		pr_perror("Unable to open the cgroup file system");
		return -1;
	}

	if (source && cr_fsconfig(fsfd, FSCONFIG_SET_STRING, "source", source, 0)) {
		if (mount_api_unavailable(errno))
			goto fallback;
		pr_perror("Unable to set cgroup2 mount source to %s", source);
		goto err;
	}

	if (strstartswith(controller, namestr)) {
		if (cr_fsconfig(fsfd, FSCONFIG_SET_STRING, "name", controller + strlen(namestr), 0)) {
			if (mount_api_unavailable(errno))
				goto fallback;
			pr_perror("Unable to configure the cgroup (%s) file system", controller);
			goto err;
		}
	} else if (controller[0] != 0) { /* cgroup v1 */
		char *saveptr = NULL, *buf = strdupa(controller);
		name = strtok_r(buf, ",", &saveptr);
		while (name) {
			if (cr_fsconfig(fsfd, FSCONFIG_SET_FLAG, name, NULL, 0)) {
				if (mount_api_unavailable(errno))
					goto fallback;
				pr_perror("Unable to configure the cgroup (%s) file system", name);
				goto err;
			}
			name = strtok_r(NULL, ",", &saveptr);
		}
	} else {
		isolate = in_init_cgroupns();
		if (isolate < 0)
			goto err;
	}

	if (isolate) {
		struct cgroup2_create ctx = { .fsfd = fsfd };

		if (call_in_child_process(create_cgroup2, &ctx))
			goto err;
		if (ctx.error) {
			if (mount_api_unavailable(ctx.error) || ctx.error == ENOSPC || ctx.error == EUSERS)
				goto fallback;
			errno = ctx.error;
			pr_perror("Unable to create cgroup2 in a private cgroup namespace");
			goto err;
		}
	} else if (cr_fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0)) {
		if (mount_api_unavailable(errno))
			goto fallback;
		pr_perror("Unable to create the cgroup (%s) file system", controller);
		goto err;
	}

	fd = cr_fsmount(fsfd, 0, 0);
	if (fd < 0) {
		if (mount_api_unavailable(errno))
			goto fallback;
		pr_perror("Unable to mount the cgroup (%s) file system", controller);
	}
	close(fsfd);

	return fd;
fallback:
	close(fsfd);
	return -EOPNOTSUPP;
err:
	close(fsfd);
	return -1;
}

static bool has_root_cgroupv2_mount(void)
{
	union {
		struct cr_statmount sm;
		char buf[sizeof(struct cr_statmount) + 64];
	} smbuf = {};
	struct cr_statx stx = {};
	struct cr_mnt_id_req req = {
		.size = MNT_ID_REQ_SIZE_VER1,
		.param = STATMOUNT_SB_BASIC | STATMOUNT_MNT_ROOT,
	};
	bool is_root = false;
	int ret;

	if (!kdat.has_statmount)
		return false;

	if (fault_injected(FI_CGROUP2_NO_ROOT_MOUNT))
		return false;

	if (!(kdat.statmount_supported_mask & STATMOUNT_MNT_ROOT) ||
	    !(kdat.statmount_supported_mask & STATMOUNT_SB_BASIC))
		return false;

	ret = syscall(SYS_statx, AT_FDCWD, SYS_FS_CGROUP_PATH, 0, STATX_MNT_ID_UNIQUE, &stx);
	if (ret < 0) {
		pr_debug("statx(%s) failed: %s\n", SYS_FS_CGROUP_PATH, strerror(errno));
		return false;
	}

	if (!(stx.stx_mask & STATX_MNT_ID_UNIQUE) ||
	    !(stx.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT))
		return false;

	if (!(stx.stx_attributes & STATX_ATTR_MOUNT_ROOT))
		goto out;

	req.mnt_id = stx.stx_mnt_id;

	if (sys_statmount(&req, &smbuf.sm, sizeof(smbuf), 0)) {
		if (errno == EOVERFLOW)
			goto out;
		pr_debug("statmount(%s) failed: %s\n", SYS_FS_CGROUP_PATH, strerror(errno));
		return false;
	}

	if ((smbuf.sm.mask & (STATMOUNT_SB_BASIC | STATMOUNT_MNT_ROOT)) ==
	    (STATMOUNT_SB_BASIC | STATMOUNT_MNT_ROOT)) {
		const char *mnt_root = smbuf.sm.str + smbuf.sm.mnt_root;

		if (smbuf.sm.sb_magic == CGROUP2_SUPER_MAGIC && !strcmp(mnt_root, "/"))
			is_root = true;
	}

out:
	pr_info("%s %s the root cgroupv2 mount\n",
		SYS_FS_CGROUP_PATH,
		is_root ? "is" : "is not");

	return is_root;
}

static int mount_cgroup2_private(void *arg)
{
	if (unshare(CLONE_NEWCGROUP)) {
		pr_perror("Unable to unshare the cgroup namespace");
		return -1;
	}
	if (mount("none", arg, "cgroup2", 0, NULL)) {
		pr_perror("Unable to mount cgroup2");
		return -1;
	}
	return 0;
}

/*
 * With mount(2) the same namespace determines both the mount root and
 * whether the kernel changes the host flags. Bind an existing root if
 * possible. Otherwise a private cgroup namespace works only if CRIU is
 * in the root cgroup. Check the result from the original namespace.
 */
static int mount_cgroup2_legacy(char *path, bool writable)
{
	char source[64];
	int fd, ret, mnt_id;

	ret = in_init_cgroupns();
	if (ret < 0)
		return -1;
	if (!ret) {
		ret = mount("none", path, "cgroup2", 0, NULL);
		if (ret)
			pr_perror("Unable to mount cgroup2 at %s", path);
		return ret;
	}

	if (open_cgroup2_root(&fd))
		return -1;
	if (fd >= 0) {
		snprintf(source, sizeof(source), "/proc/self/fd/%d", fd);
		ret = mount(source, path, NULL, MS_BIND, NULL);
		if (ret)
			pr_perror("Unable to bind the cgroup2 root at %s", path);
		close(fd);
		if (ret)
			return -1;

		/* Only the yard needs write access. A bind remount changes
		 * the new mount alone, leaving the original mount read-only.
		 */
		if (writable) {
			struct statvfs st;

			if (statvfs(path, &st)) {
				pr_perror("Unable to stat cgroup2 at %s", path);
				goto err;
			}
			if ((st.f_flag & ST_RDONLY) &&
			    mount(NULL, path, NULL, MS_BIND | MS_REMOUNT | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL)) {
				pr_perror("Unable to make the cgroup2 yard writable at %s", path);
				goto err;
			}
		}
		return 0;
	}

	if (call_in_child_process(mount_cgroup2_private, path))
		return -1;

	fd = open(path, O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) {
		pr_perror("Unable to open %s", path);
		goto err;
	}
	ret = get_fd_mntid(fd, &mnt_id);
	close(fd);
	if (ret || mnt_id < 0)
		goto err;
	if (open_cgroup2_root(&fd))
		goto err;
	if (fd >= 0) {
		int root_id;

		ret = get_fd_mntid(fd, &root_id);
		close(fd);
		if (!ret && root_id == mnt_id)
			return 0;
	}
	pr_err("Unable to mount the full cgroup2 hierarchy, use --cgroup-yard\n");
err:
	if (umount2(path, MNT_DETACH))
		pr_perror("Unable to detach %s", path);
	return -1;
}

/* The internal yard has no image source and needs a writable mount. */
static int attach_cgroup2(char *path, const char *source)
{
	int fd, ret;

	fd = kdat.has_fsopen ? __new_open_cgroupfs("", source) : -EOPNOTSUPP;
	if (fd == -EOPNOTSUPP)
		return mount_cgroup2_legacy(path, !source);
	if (fd < 0)
		return -1;
	ret = sys_move_mount(fd, "", AT_FDCWD, path, MOVE_MOUNT_F_EMPTY_PATH);
	if (ret && mount_api_unavailable(errno)) {
		close(fd);
		return mount_cgroup2_legacy(path, !source);
	}
	if (ret)
		pr_perror("Unable to attach cgroup2 at %s", path);
	close(fd);
	return ret;
}

/*
 * A container may share the initial cgroup namespace. Replaying the
 * image's superblock options would undo a host remount since checkpoint.
 * Restore only the per-mount flags, including ones merged into mountflags.
 */
int cgroup2_mount(struct mount_info *mi, const char *src, const char *fstype, unsigned long mountflags)
{
	char *path = service_mountpoint(mi);
	int initial = in_init_cgroupns();

	if (initial < 0)
		return -1;
	if (!initial)
		return mount(src, path, fstype, mountflags, NULL);

	if (attach_cgroup2(path, src))
		return -1;

	if (mount(NULL, path, NULL, MS_PRIVATE, NULL)) {
		pr_perror("Unable to make cgroup2 private at %s", path);
		goto err;
	}
	mountflags &= MS_MNT_KNOWN_FLAGS;
	if (mount(NULL, path, NULL, MS_REMOUNT | MS_BIND | mountflags, NULL)) {
		pr_perror("Unable to restore cgroup2 mount flags at %s", path);
		goto err;
	}
	return 0;
err:
	if (umount2(path, MNT_DETACH))
		pr_perror("Unable to detach %s", path);
	return -1;
}

static int open_cgroupfs(struct cg_ctl *cc)
{
	const char *fstype = cc->name[0] == 0 ? "cgroup2" : "cgroup";
	char prefix[] = ".criu.cgmounts.XXXXXX";
	char mopts[1024];
	int fd;

	if (cc->name[0] == 0 && has_root_cgroupv2_mount()) {
		fd = sys_open_tree(AT_FDCWD, SYS_FS_CGROUP_PATH, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
		if (fd >= 0)
			return fd;
		pr_pwarn("Unable to open tree %s, falling back to mounting cgroup2", SYS_FS_CGROUP_PATH);
	}

	if (kdat.has_fsopen) {
		fd = __new_open_cgroupfs(cc->name, NULL);
		if (fd != -EOPNOTSUPP)
			return fd;
	}

	if (strstartswith(cc->name, namestr))
		snprintf(mopts, sizeof(mopts), "none,%s", cc->name);
	else
		snprintf(mopts, sizeof(mopts), "%s", cc->name);

	if (mkdtemp(prefix) == NULL) {
		pr_perror("can't make dir for cg mounts");
		return -1;
	}

	if (!cc->name[0]) {
		if (mount_cgroup2_legacy(prefix, false)) {
			rmdir(prefix);
			return -1;
		}
	} else if (mount("none", prefix, fstype, 0, mopts) < 0) {
		pr_perror("Unable to mount %s %s", fstype, mopts);
		rmdir(prefix);
		return -1;
	}

	fd = open_detach_mount(prefix);
	if (fd < 0)
		return -1;

	return fd;
}

static int collect_cgroups(struct list_head *ctls)
{
	struct cg_ctl *cc;
	int ret = 0;
	int fd = -1;

	list_for_each_entry(cc, ctls, l) {
		char path[PATH_MAX], *root;
		struct cg_controller *cg;
		struct cg_root_opt *o;

		current_controller = NULL;

		/* We should get all the "real" (i.e. not name=systemd type)
		 * controller from parse_cgroups(), so find that controller if
		 * it exists. */
		list_for_each_entry(cg, &cgroups, l) {
			if (cgroup_contains(cg->controllers, cg->n_controllers, cc->name, NULL)) {
				current_controller = cg;
				break;
			}
		}

		if (!current_controller) {
			/* only allow "fake" controllers to be created this way */
			if (!strstartswith(cc->name, namestr)) {
				pr_err("controller %s not found\n", cc->name);
				return -1;
			} else {
				struct cg_controller *nc;

				nc = new_controller(cc->name);
				if (!nc)
					return -1;
				list_add_tail(&nc->l, &cg->l);
				n_cgroups++;
				current_controller = nc;
			}
		}

		if (!opts.manage_cgroups)
			continue;

		if (opts.cgroup_yard) {
			char dir_path[PATH_MAX];
			int off;

			off = snprintf(dir_path, PATH_MAX, "%s/", opts.cgroup_yard);
			if (strstartswith(cc->name, namestr))
				snprintf(dir_path + off, PATH_MAX - off, "%s", cc->name + strlen(namestr));
			else if (cc->name[0] == 0)
				snprintf(dir_path + off, PATH_MAX - off, "unified");
			else
				snprintf(dir_path + off, PATH_MAX - off, "%s", cc->name);

			fd = open(dir_path, O_RDONLY | O_DIRECTORY, 0);
			if (fd < 0) {
				pr_perror("couldn't open %s", dir_path);
				return -1;
			}
		} else if (!cc->name[0] && cgroup2_fd >= 0) {
			fd = cgroup2_fd;
		} else {
			fd = open_cgroupfs(cc);
			if (fd < 0)
				return -1;

			/* All cgroup sets in this dump share the same unified hierarchy. */
			if (!cc->name[0]) {
				if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
					pr_perror("Unable to set close-on-exec on the cgroup2 mount");
					close(fd);
					return -1;
				}
				cgroup2_fd = fd;
			}
		}

		path_pref_len = snprintf(path, PATH_MAX, "/proc/self/fd/%d", fd);

		root = cc->path;
		if (opts.new_global_cg_root)
			root = opts.new_global_cg_root;

		list_for_each_entry(o, &opts.new_cgroup_roots, node) {
			if (!strcmp(cc->name, o->controller))
				root = o->newroot;
		}

		snprintf(path + path_pref_len, PATH_MAX - path_pref_len, "%s", root);

		ret = ftw(path, add_cgroup, 4);

		if (ret < 0)
			pr_perror("failed walking %s for empty cgroups", path);

		if (fd != cgroup2_fd)
			close_safe(&fd);

		if (ret < 0)
			return ret;

		if (opts.freeze_cgroup && !strcmp(cc->name, "freezer") && add_freezer_state(current_controller))
			return -1;
	}

	return 0;
}

int dump_thread_cgroup(const struct pstree_item *item, u32 *cg_id, struct parasite_dump_cgroup_args *args, int id)
{
	int pid, tid;
	LIST_HEAD(ctls);
	unsigned int n_ctls = 0;
	struct cg_set *cs;

	if (opts.unprivileged)
		return 0;

	if (item)
		pid = item->pid->real;
	else
		pid = getpid();

	if (id < 0)
		tid = pid;
	else
		tid = item->threads[id].real;

	pr_info("Dumping cgroups for thread %d\n", tid);
	if (parse_thread_cgroup(pid, tid, args, &ctls, &n_ctls))
		return -1;

	if (item && item != root_item) {
		struct cg_ctl *root, *stray;

		BUG_ON(!root_cgset);

		/*
		 * Copy the cgns prefix from the root cgset for each
		 * controller. This is ok because we know that there is
		 * only one cgroup namespace.
		 *
		 * Do it before looking for an existing set, as sets with
		 * different cgns prefixes are not equal, and so otherwise, when
		 * the root task has a prefix, no two of these tasks and threads
		 * would share a set, whatever cgroups they live in.
		 */
		list_for_each_entry(root, &root_cgset->ctls, l) {
			list_for_each_entry(stray, &ctls, l) {
				if (strcmp(root->name, stray->name))
					continue;

				if (strlen(stray->path) < root->cgns_prefix) {
					pr_err("cg %s shorter than path prefix %d?\n",
					       stray->path, root->cgns_prefix);
					put_ctls(&ctls);
					return -1;
				}

				stray->cgns_prefix = root->cgns_prefix;
			}
		}
	}

	cs = get_cg_set(&ctls, n_ctls, item);
	if (!cs)
		return -1;

	if (!item) {
		BUG_ON(criu_cgset);
		criu_cgset = cs;
		pr_info("Set %d is criu one\n", cs->id);
	} else {
		if (item == root_item) {
			if (!root_cgset) {
				root_cgset = cs;
				pr_info("Set %d is root one\n", cs->id);
			}
		} else {
			pr_info("Set %d is a stray\n", cs->id);
		}
	}

	*cg_id = cs->id;
	return 0;
}

static int dump_cg_dir_props(struct list_head *props, size_t n_props, CgroupPropEntry ***ents)
{
	struct cgroup_prop *prop_cur;
	CgroupPropEntry *cpe;
	void *m;
	int i = 0;

	m = xmalloc(n_props * (sizeof(CgroupPropEntry *) + sizeof(CgroupPropEntry)));
	*ents = m;
	if (!m)
		return -1;

	cpe = m + n_props * sizeof(CgroupPropEntry *);

	list_for_each_entry(prop_cur, props, list) {
		cgroup_prop_entry__init(cpe);

		cpe->perms = xmalloc(sizeof(*cpe->perms));
		if (!cpe->perms)
			goto error;
		cgroup_perms__init(cpe->perms);

		cpe->name = xstrdup(prop_cur->name);
		cpe->value = xstrdup(prop_cur->value);
		if (!cpe->name || !cpe->value)
			goto error;
		cpe->perms->mode = prop_cur->mode;
		cpe->perms->uid = prop_cur->uid;
		cpe->perms->gid = prop_cur->gid;

		(*ents)[i++] = cpe++;
	}

	return 0;

error:
	while (i >= 0) {
		xfree(cpe->name);
		xfree(cpe->value);
		--cpe;
		--i;
	}

	xfree(*ents);
	return -1;
}

static int dump_cg_dirs(struct list_head *dirs, size_t n_dirs, CgroupDirEntry ***ents, int poff)
{
	struct cgroup_dir *cur;
	CgroupDirEntry *cde;
	void *m;
	int i = 0;

	m = xmalloc(n_dirs * (sizeof(CgroupDirEntry *) + sizeof(CgroupDirEntry)));
	*ents = m;
	if (!m)
		return -1;

	cde = m + n_dirs * sizeof(CgroupDirEntry *);

	list_for_each_entry(cur, dirs, siblings) {
		cgroup_dir_entry__init(cde);

		cde->dir_perms = xmalloc(sizeof(*cde->dir_perms));
		if (!cde->dir_perms)
			return -1;
		cgroup_perms__init(cde->dir_perms);

		cde->dir_perms->mode = cur->mode;
		cde->dir_perms->uid = cur->uid;
		cde->dir_perms->gid = cur->gid;

		cde->dir_name = cur->path + poff;
		if (poff != 1)		 /* parent isn't "/" */
			cde->dir_name++; /* leading / */
		cde->n_children = cur->n_children;
		if (cur->n_children > 0)
			if (dump_cg_dirs(&cur->children, cur->n_children, &cde->children, strlen(cur->path)) < 0) {
				xfree(*ents);
				return -1;
			}

		cde->n_properties = cur->n_properties;
		if (cde->n_properties > 0) {
			if (dump_cg_dir_props(&cur->properties, cde->n_properties, &cde->properties) < 0) {
				xfree(*ents);
				return -1;
			}
		}

		(*ents)[i++] = cde++;
	}

	return 0;
}

static int dump_controllers(CgroupEntry *cg)
{
	struct cg_controller *cur;
	CgControllerEntry *ce;
	void *m;
	int i;

	cg->n_controllers = n_cgroups;
	m = xmalloc(n_cgroups * (sizeof(CgControllerEntry *) + sizeof(CgControllerEntry)));
	cg->controllers = m;
	ce = m + cg->n_controllers * sizeof(CgControllerEntry *);
	if (!m)
		return -1;

	i = 0;
	list_for_each_entry(cur, &cgroups, l) {
		cg_controller_entry__init(ce);

		ce->has_is_threaded = true;
		ce->is_threaded = cur->is_threaded;
		ce->cnames = cur->controllers;
		ce->n_cnames = cur->n_controllers;
		ce->n_dirs = cur->n_heads;
		if (ce->n_dirs > 0)
			if (dump_cg_dirs(&cur->heads, cur->n_heads, &ce->dirs, 0) < 0) {
				xfree(cg->controllers);
				cg->controllers = NULL;
				return -1;
			}
		cg->controllers[i++] = ce++;
	}

	return 0;
}

static void free_sets(CgroupEntry *cg, unsigned nr)
{
	unsigned i;

	for (i = 0; i < nr; i++)
		xfree(cg->sets[i]->ctls);
	xfree(cg->sets);
}

static void free_cg_dir_props(CgroupPropEntry **props, size_t n_props)
{
	size_t i;

	if (!props)
		return;

	for (i = 0; i < n_props; i++) {
		xfree(props[i]->perms);
		xfree(props[i]->name);
		xfree(props[i]->value);
	}
	xfree(props);
}

static void free_cg_dirs(CgroupDirEntry **dirs, size_t n_dirs)
{
	size_t i;

	if (!dirs)
		return;

	for (i = 0; i < n_dirs; i++) {
		free_cg_dirs(dirs[i]->children, dirs[i]->n_children);
		free_cg_dir_props(dirs[i]->properties, dirs[i]->n_properties);
		xfree(dirs[i]->dir_perms);
	}
	xfree(dirs);
}

static void free_controllers(CgroupEntry *cg)
{
	size_t i;

	if (!cg->controllers)
		return;

	for (i = 0; i < cg->n_controllers; i++)
		free_cg_dirs(cg->controllers[i]->dirs, cg->controllers[i]->n_dirs);
	xfree(cg->controllers);
}

static int dump_sets(CgroupEntry *cg)
{
	struct cg_set *set;
	struct cg_ctl *ctl;
	unsigned s, c;
	void *m;
	CgSetEntry *se;
	CgMemberEntry *ce;

	pr_info("Dumping %d sets\n", n_sets - 1);

	cg->n_sets = n_sets - 1;
	m = xmalloc(cg->n_sets * (sizeof(CgSetEntry *) + sizeof(CgSetEntry)));
	cg->sets = m;
	se = m + cg->n_sets * sizeof(CgSetEntry *);
	if (!m)
		return -1;

	s = 0;
	list_for_each_entry(set, &cg_sets, l) {
		if (set == criu_cgset)
			continue;

		/*
		 * Now encode them onto the image entry
		 */

		cg_set_entry__init(se);
		se->id = set->id;

		se->n_ctls = set->n_ctls;
		m = xmalloc(se->n_ctls * (sizeof(CgMemberEntry *) + sizeof(CgMemberEntry)));
		se->ctls = m;
		ce = m + se->n_ctls * sizeof(CgMemberEntry *);
		if (!m) {
			free_sets(cg, s);
			return -1;
		}

		c = 0;
		list_for_each_entry(ctl, &set->ctls, l) {
			pr_info("   `- Dumping %s of %s\n", ctl->name, ctl->path);
			cg_member_entry__init(ce);
			ce->name = ctl->name;
			ce->path = ctl->path;
			if (ctl->cgns_prefix > 0) {
				ce->has_cgns_prefix = true;
				ce->cgns_prefix = ctl->cgns_prefix;
			}
			se->ctls[c++] = ce++;
		}

		cg->sets[s++] = se++;
	}

	return 0;
}

int dump_cgroups(void)
{
	CgroupEntry cg = CGROUP_ENTRY__INIT;
	int ret = -1;

	if (opts.unprivileged)
		return 0;

	BUG_ON(!criu_cgset || !root_cgset);

	/*
	 * Check whether root task lives in its own set as compared
	 * to criu. If yes, we should not dump anything. Note that
	 * list_is_singular() is slightly wrong here: if the criu cgset has
	 * empty cgroups, those will not be restored on the target host, since
	 * we're not dumping anything here.
	 */

	if (root_cgset == criu_cgset && list_is_singular(&cg_sets)) {
		pr_info("All tasks in criu's cgroups. Nothing to dump.\n");
		return 0;
	}

	if (dump_sets(&cg))
		return -1;
	if (dump_controllers(&cg)) {
		goto err;
	}

	pr_info("Writing CG image\n");
	ret = pb_write_one(img_from_set(glob_imgset, CR_FD_CGROUP), &cg, PB_CGROUP);
err:
	free_sets(&cg, cg.n_sets);
	free_controllers(&cg);
	return ret;
}

/*
 * Build the comma-separated controller directory name and mount option
 * strings from a CgControllerEntry.  Returns the length written into
 * @dir (without the trailing comma, which is replaced by '\0'), or -1
 * if the output would overflow the supplied buffers.
 *
 * Every snprintf() call is checked for truncation: snprintf() returns
 * the number of bytes that *would* have been written, so blindly
 * adding that to the offset can move it past the buffer end.  The
 * next append would then compute a negative remaining length, which
 * wraps to a huge size_t, removing the truncation guard and causing
 * a stack buffer overflow (CWE-121).
 */
static int ctrl_dir_and_opt(CgControllerEntry *ctl, char *dir, int ds, char *opt, int os)
{
	int i, doff = 0, ooff = 0;
	bool none_opt = false;
	int ret, rem;

	for (i = 0; i < ctl->n_cnames; i++) {
		char *n;

		n = ctl->cnames[i];
		if (strstartswith(n, "name=")) {
			n += 5;
			if (opt && !none_opt) {
				rem = os - ooff;
				if (rem <= 0)
					goto overflow;
				ret = snprintf(opt + ooff, rem, "none,");
				if (ret < 0 || ret >= rem)
					goto overflow;
				ooff += ret;
				none_opt = true;
			}
		}

		rem = ds - doff;
		if (rem <= 0)
			goto overflow;

		if (n[0] == 0)
			ret = snprintf(dir + doff, rem, "unified,");
		else
			ret = snprintf(dir + doff, rem, "%s,", n);

		if (ret < 0 || ret >= rem)
			goto overflow;
		doff += ret;

		if (opt) {
			rem = os - ooff;
			if (rem <= 0)
				goto overflow;
			ret = snprintf(opt + ooff, rem, "%s,", ctl->cnames[i]);
			if (ret < 0 || ret >= rem)
				goto overflow;
			ooff += ret;
		}
	}

	/* Need at least one character written to strip the trailing ',' */
	if (doff <= 0)
		goto overflow;

	/* Chop the trailing ','-s */
	dir[--doff] = '\0';
	if (opt) {
		if (ooff <= 0)
			goto overflow;
		opt[ooff - 1] = '\0';
	}

	return doff;

overflow:
	pr_err("ctrl_dir_and_opt: controller name data exceeds buffer\n");
	return -1;
}

/* Some properties cannot be restored after the cgroup has children or tasks in
 * it. We restore these properties as soon as the cgroup is created.
 */
static const char *special_props[] = {
	"cpuset.cpus",
	"cpuset.mems",
	"devices.list",
	"memory.kmem.limit_in_bytes",
	"memory.swappiness",
	"memory.oom_control",
	"memory.use_hierarchy",
	"cgroup.type",
	NULL,
};

bool is_special_property(const char *prop)
{
	size_t i = 0;

	for (i = 0; special_props[i]; i++)
		if (strcmp(prop, special_props[i]) == 0)
			return true;

	return false;
}

static int userns_move(void *arg, int fd, pid_t pid)
{
	char pidbuf[32];
	int cg, len, err;

	len = snprintf(pidbuf, sizeof(pidbuf), "%d", pid);

	if (len >= sizeof(pidbuf)) {
		pr_err("pid printing failed: %d\n", pid);
		return -1;
	}

	cg = get_service_fd(CGROUP_YARD);
	fd = openat(cg, arg, O_WRONLY);
	if (fd < 0) {
		err = errno;
		pr_perror("Can't open %s", (char *)arg);
		return -err;
	}

	if (write(fd, pidbuf, len) < 0) {
		err = errno;
		pr_perror("Can't move %s into %s", pidbuf, (char *)arg);
		close(fd);
		return -err;
	}
	close(fd);

	return 0;
}

static bool has_cgns_prefix(CgSetEntry *se)
{
	int i;

	for (i = 0; i < se->n_ctls; i++)
		if (se->ctls[i]->has_cgns_prefix)
			return true;

	return false;
}

static int prepare_cgns(CgSetEntry *se)
{
	int i;
	bool do_unshare = has_cgns_prefix(se);

	for (i = 0; i < se->n_ctls; i++) {
		char aux[PATH_MAX];
		int j, aux_off;
		CgMemberEntry *ce = se->ctls[i];
		CgControllerEntry *ctrl = NULL;

		for (j = 0; j < n_controllers; j++) {
			CgControllerEntry *cur = controllers[j];
			if (cgroup_contains(cur->cnames, cur->n_cnames, ce->name, NULL)) {
				ctrl = cur;
				break;
			}
		}

		if (!ctrl) {
			pr_err("No cg_controller_entry found for %s/%s\n", ce->name, ce->path);
			return -1;
		}

		aux_off = ctrl_dir_and_opt(ctrl, aux, sizeof(aux), NULL, 0);
		if (aux_off < 0)
			return -1;

		/* We need to do an unshare() here as unshare() pins the root
		 * of the cgroup namespace to whatever the current cgroups are.
		 * For example, consider a task in a cgroup (according to the
		 * host):
		 *
		 * /unsprefix/insidecontainer
		 *
		 * If the task first moved itself into /unsprefix, then did unshare(),
		 * when the task examines its own /proc/self/cgroup file it will see /,
		 * but to the host it is really in /unsprefix. Then if it further enters
		 * /insidecontainer here, the full host path will be
		 * /unsprefix/insidecontianer. There is no way to say "set the cgroup
		 * namespace boundary at /unsprefix" without first entering that, doing
		 * the unshare, and then entering the rest of the path.
		 */
		/*
		 * A missing prefix means the namespace is rooted at / on
		 * this hierarchy. If a v1 controller requires unshare(),
		 * enter the unified root first. With nsdelegate, we cannot
		 * move outside the new namespace afterwards.
		 */
		if (ce->has_cgns_prefix || (do_unshare && !ce->name[0])) {
			int len = ce->has_cgns_prefix ? ce->cgns_prefix : 1;
			int ret;

			pr_info("setting cgns prefix to %.*s\n", len, ce->path);
			snprintf(aux + aux_off, sizeof(aux) - aux_off, "/%.*s/cgroup.procs", len, ce->path);
			ret = userns_call(userns_move, 0, aux, strlen(aux) + 1, -1);
			if (ret < 0) {
				if (ret == -EBUSY && !ce->name[0])
					pr_err("Cannot enter %s, use --join-ns cgroup with a saved namespace\n", aux);
				else
					pr_err("Couldn't set cgns prefix %s\n", aux);
				return -1;
			}
		}
	}

	if (do_unshare && unshare(CLONE_NEWCGROUP) < 0) {
		pr_perror("couldn't unshare cgns");
		return -1;
	}

	return 0;
}

static int move_in_cgroup(CgSetEntry *se)
{
	int i;

	pr_info("Move into %d\n", se->id);

	for (i = 0; i < se->n_ctls; i++) {
		char aux[PATH_MAX];
		int fd = -1, err, j, aux_off;
		CgMemberEntry *ce = se->ctls[i];
		CgControllerEntry *ctrl = NULL;

		for (j = 0; j < n_controllers; j++) {
			CgControllerEntry *cur = controllers[j];
			if (cgroup_contains(cur->cnames, cur->n_cnames, ce->name, NULL)) {
				ctrl = cur;
				break;
			}
		}

		if (!ctrl) {
			pr_err("No cg_controller_entry found for %s/%s\n", ce->name, ce->path);
			return -1;
		}

		aux_off = ctrl_dir_and_opt(ctrl, aux, sizeof(aux), NULL, 0);
		if (aux_off < 0)
			return -1;

		/* Note that unshare(CLONE_NEWCGROUP) doesn't change the view
		 * of previously mounted cgroupfses; since we're restoring via
		 * a dirfd pointing to the cg yard set up by when criu was in
		 * the root cgns, we still want to use the full path here when
		 * we move into the cgroup.
		 */
		snprintf(aux + aux_off, sizeof(aux) - aux_off, "/%s/cgroup.procs", ce->path);
		pr_debug("  `-> %s\n", aux);
		err = userns_call(userns_move, 0, aux, strlen(aux) + 1, -1);
		if (err < 0) {
			pr_perror("Can't move into %s (%d/%d)", aux, err, fd);
			return -1;
		}
	}

	return 0;
}

/*
 * In the CG_MODE_IGNORE mode we do not deal with cgroups at all, relying
 * on the caller (e.g. a container runtime) to have placed us into the
 * proper cgroup, which the restored tasks inherit.
 *
 * A cgroup namespace, though, can not be set up by the caller: unshare()
 * pins the namespace root to the cgroup of the calling task, so it has to
 * be done by the very process the restored tasks are forked from, i.e.
 * here. As the caller has already put us into the right cgroup, no moving
 * around is needed -- a plain unshare() is sufficient.
 */
static int prepare_cgns_ignore(CgSetEntry *se)
{
	if (!has_cgns_prefix(se))
		return 0;

	pr_info("Creating cgns rooted at the current cgroup\n");
	if (unshare(CLONE_NEWCGROUP) < 0) {
		pr_perror("couldn't unshare cgns");
		return -1;
	}

	return 0;
}

int prepare_cgroup_namespace(struct pstree_item *root_task)
{
	struct join_ns *jn;
	CgSetEntry *se;

	if (root_task->parent) {
		pr_err("Expecting root_task to restore cgroup namespace\n");
		return -1;
	}

	/* join_namespaces() enters the supplied namespace after we move
	 * to the final cgroup. Its root need not accept processes.
	 */
	list_for_each_entry(jn, &opts.join_ns, list)
		if (jn->nd == &cgroup_ns_desc)
			return 0;

	/*
	 * If on dump all dumped tasks are in same cgset with criu we don't
	 * dump cgsets and thus cgroup namespaces and rely that on restore
	 * criu caller would prepare proper cgset/cgns for us. Also in case
	 * of --unprivileged we don't even have the root cgset here.
	 */
	if (!rsti(root_task)->cg_set || rsti(root_task)->cg_set == root_cg_set) {
		pr_info("Cgroup namespace inherited from parent\n");
		return 0;
	}

	se = find_rst_set_by_id(rsti(root_task)->cg_set);
	if (!se) {
		pr_err("No set %d found\n", rsti(root_task)->cg_set);
		return -1;
	}

	if (opts.manage_cgroups == CG_MODE_IGNORE)
		return prepare_cgns_ignore(se);

	if (prepare_cgns(se) < 0) {
		pr_err("failed preparing cgns\n");
		return -1;
	}

	return 0;
}

int restore_task_cgroup(struct pstree_item *me)
{
	struct pstree_item *parent = me->parent;
	CgSetEntry *se;
	u32 current_cgset;

	if (opts.manage_cgroups == CG_MODE_IGNORE)
		return 0;

	if (!rsti(me)->cg_set)
		return 0;

	/* Zombies and helpers can have cg_set == 0 so we skip them */
	while (parent && !rsti(parent)->cg_set)
		parent = parent->parent;

	if (parent)
		current_cgset = rsti(parent)->cg_set;
	else
		current_cgset = root_cg_set;

	if (rsti(me)->cg_set == current_cgset) {
		pr_info("Cgroups %d inherited from parent\n", current_cgset);
		return 0;
	}

	se = find_rst_set_by_id(rsti(me)->cg_set);
	if (!se) {
		pr_err("No set %d found\n", rsti(me)->cg_set);
		return -1;
	}

	return move_in_cgroup(se);
}

void fini_cgroup(void)
{
	close_safe(&cgroup2_fd);
	if (!cg_yard)
		return;

	close_service_fd(CGROUP_YARD);
	if (!opts.cgroup_yard) {
		if (umount2(cg_yard, MNT_DETACH))
			pr_perror("Unable to umount %s", cg_yard);
		if (rmdir(cg_yard))
			pr_perror("Unable to remove %s", cg_yard);
	}
	xfree(cg_yard);
	cg_yard = NULL;
}

static int add_subtree_control_prop_prefix(char *input, char *output, char prefix)
{
	char *current, *next;
	size_t len, off = 0;

	current = input;
	do {
		next = strchrnul(current, ' ');
		len = next - current;

		output[off] = prefix;
		off++;
		memcpy(output + off, current, len);
		off += len;
		output[off] = ' ';
		off++;

		current = next + 1;
	} while (*next != '\0');

	return off;
}

static int restore_cgroup_subtree_control(const CgroupPropEntry *cg_prop_entry_p, int fd)
{
	char buf[1024];
	char line[1024];
	int ret, off = 0;

	ret = read(fd, buf, sizeof(buf) - 1);
	if (ret < 0) {
		pr_perror("read from cgroup.subtree_control");
		return ret;
	}
	/* Remove the trailing newline */
	buf[ret] = '\0';

	/* Remove all current subsys in subtree_control */
	if (buf[0] != '\0')
		off = add_subtree_control_prop_prefix(buf, line, '-');

	/* Add subsys need to be restored in subtree_control */
	if (cg_prop_entry_p->value[0] != '\0')
		off += add_subtree_control_prop_prefix(cg_prop_entry_p->value, line + off, '+');

	/* Remove the trailing space */
	if (off != 0) {
		off--;
		line[off] = '\0';
	}

	if (write(fd, line, off) != off) {
		pr_perror("write to cgroup.subtree_control");
		return -1;
	}

	return 0;
}

/* Append "/dir_name" to path at offset off, checking that it fits in a buffer
 * of path_size bytes. On success, if new_off is not NULL, it is set to the
 * offset of the resulting string's terminating null byte.
 */
static int append_cgroup_dir(char *path, size_t path_size, size_t off, const char *dir_name, size_t *new_off)
{
	int ret;

	if (off >= path_size) {
		pr_err("Cgroup path '%.*s' is too long\n", path_size > 0 ? (int)path_size - 1 : 0, path);
		return -1;
	}

	ret = snprintf(path + off, path_size - off, "/%s", dir_name);
	if (ret < 0 || (size_t)ret >= path_size - off) {
		pr_err("Cgroup path %.*s/%s is too long\n", (int)off, path, dir_name);
		return -1;
	}

	if (new_off)
		*new_off = off + ret;
	return 0;
}

/*
 * Note: The path string can be modified in this function,
 * the buffer holding it must be at least path_size bytes.
 */
static int restore_cgroup_prop(const CgroupPropEntry *cg_prop_entry_p,
			       char *path, size_t path_size, size_t off,
			       bool split_lines, bool skip_fails)
{
	int cg, fd, exit_code = -1, flag;
	CgroupPerms *perms = cg_prop_entry_p->perms;
	int is_subtree_control = !strcmp(cg_prop_entry_p->name, "cgroup.subtree_control");

	if (opts.manage_cgroups == CG_MODE_IGNORE)
		return 0;

	if (!cg_prop_entry_p->value) {
		pr_err("cg_prop_entry->value was empty when should have had a value\n");
		return -1;
	}

	if (append_cgroup_dir(path, path_size, off, cg_prop_entry_p->name, NULL))
		return -1;

	pr_info("Restoring cgroup property value [%s] to [%s]\n", cg_prop_entry_p->value, path);

	if (is_subtree_control)
		flag = O_RDWR;
	else
		flag = O_WRONLY;

	cg = get_service_fd(CGROUP_YARD);
	fd = openat(cg, path, flag);
	if (fd < 0) {
		pr_perror("bad cgroup path: %s", path);
		return -1;
	}

	if (perms && cr_fchperm(fd, perms->uid, perms->gid, perms->mode) < 0)
		goto out;

	/* skip these two since restoring their values doesn't make sense */
	if (!strcmp(cg_prop_entry_p->name, "cgroup.procs") || !strcmp(cg_prop_entry_p->name, "tasks")) {
		exit_code = 0;
		goto out;
	}

	if (is_subtree_control) {
		exit_code = restore_cgroup_subtree_control(cg_prop_entry_p, fd);
		goto out;
	}

	/* skip restoring cgroup.type if its value is not "threaded" */
	if (!strcmp(cg_prop_entry_p->name, "cgroup.type") && strcmp(cg_prop_entry_p->value, "threaded")) {
		exit_code = 0;
		goto out;
	}

	if (split_lines) {
		char *line = cg_prop_entry_p->value;
		char *next_line;
		size_t len;

		do {
			next_line = strchrnul(line, '\n');
			len = next_line - line;

			if (write(fd, line, len) != len) {
				pr_perror("Failed writing %s to %s", line, path);
				if (!skip_fails)
					goto out;
			}
			line = next_line + 1;
		} while (*next_line != '\0');
	} else {
		size_t len = strlen(cg_prop_entry_p->value);
		int ret;

		ret = write(fd, cg_prop_entry_p->value, len);
		/* memory.kmem.limit_in_bytes has been deprecated. Look at
		 * 58056f77502f3 ("memcg, kmem: further deprecate
		 * kmem.limit_in_bytes") for more details. */
		if (ret == -1 && errno == EOPNOTSUPP &&
		    !strcmp(cg_prop_entry_p->name, "memory.kmem.limit_in_bytes"))
			ret = len;
		if (ret != len) {
			pr_perror("Failed writing %s to %s", cg_prop_entry_p->value, path);
			if (!skip_fails)
				goto out;
		}
	}

	exit_code = 0;
out:
	if (close(fd) != 0)
		pr_perror("Failed closing %s", path);

	return exit_code;
}

static CgroupPropEntry *freezer_state_entry;
static char freezer_path[PATH_MAX];

int restore_freezer_state(void)
{
	size_t freezer_path_len;

	if (!freezer_state_entry)
		return 0;

	freezer_path_len = strlen(freezer_path);
	return restore_cgroup_prop(freezer_state_entry, freezer_path, sizeof(freezer_path), freezer_path_len, false, false);
}

static void add_freezer_state_for_restore(CgroupPropEntry *entry, char *path, size_t path_len)
{
	BUG_ON(path_len >= sizeof(freezer_path));

	if (freezer_state_entry) {
		int max_len, i;

		max_len = strlen(freezer_path);
		if (max_len > path_len)
			max_len = path_len;

		/* If there are multiple freezer.state properties, that means they had
		 * one common path prefix with no tasks in it. Let's find that common
		 * prefix.
		 */
		for (i = 0; i < max_len; i++) {
			if (freezer_path[i] != path[i]) {
				freezer_path[i] = 0;
				return;
			}
		}
	}

	freezer_state_entry = entry;
	/* Path is not null terminated at path_len */
	strncpy(freezer_path, path, path_len);
	freezer_path[path_len] = 0;
}

/*
 * Filter out ifpriomap interfaces which have 0 as priority.
 * As by default new ifpriomap has 0 as a priority for each
 * interface, this will save up some write()'s.
 * As this property is used rarely, this may save a whole bunch
 * of syscalls, skipping all ifpriomap restore.
 */
static int filter_ifpriomap(char *out, char *line)
{
	char *next_line, *space;
	bool written = false;
	size_t len;

	if (*line == '\0')
		return 0;

	do {
		next_line = strchrnul(line, '\n');
		len = next_line - line;

		space = strchr(line, ' ');
		if (!space) {
			pr_err("Invalid value for ifpriomap: `%s'\n", line);
			return -1;
		}

		if (!strtol(space, NULL, 10))
			goto next;

		/* Copying with last \n or \0 */
		strncpy(out, line, len + 1);
		out += len + 1;
		written = true;
	next:
		line = next_line + 1;
	} while (*next_line != '\0');

	if (written)
		*(out - 1) = '\0';

	return 0;
}

static int restore_cgroup_ifpriomap(CgroupPropEntry *cpe, char *path, size_t path_size, size_t off)
{
	CgroupPropEntry priomap = *cpe;
	int ret = -1;

	priomap.value = xmalloc(strlen(cpe->value) + 1);
	priomap.value[0] = '\0';

	if (filter_ifpriomap(priomap.value, cpe->value))
		goto out;

	if (strlen(priomap.value))
		ret = restore_cgroup_prop(&priomap, path, path_size, off, true, true);
	else
		ret = 0;

out:
	xfree(priomap.value);
	return ret;
}

static int prepare_cgroup_dir_properties(char *path, size_t path_size, size_t off, CgroupDirEntry **ents, unsigned int n_ents)
{
	unsigned int i, j;

	for (i = 0; i < n_ents; i++) {
		CgroupDirEntry *e = ents[i];
		size_t off2 = off;

		if (strcmp(e->dir_name, "") == 0)
			goto skip; /* skip root cgroups */

		if (append_cgroup_dir(path, path_size, off, e->dir_name, &off2) < 0)
			return -1;
		for (j = 0; j < e->n_properties; ++j) {
			CgroupPropEntry *p = e->properties[j];

			if (!strcmp(p->name, "freezer.state")) {
				add_freezer_state_for_restore(p, path, off2);
				continue; /* skip restore now */
			}

			/* Skip restoring special cpuset props now.
			 * They were restored earlier, and can cause
			 * the restore to fail if some other task has
			 * entered the cgroup.
			 */
			if (is_special_property(p->name))
				continue;

			/*
			 * The kernel can't handle it in one write()
			 * Number of network interfaces on host may differ.
			 */
			if (strcmp(p->name, "net_prio.ifpriomap") == 0) {
				if (restore_cgroup_ifpriomap(p, path, path_size, off2))
					return -1;
				continue;
			}

			if (restore_cgroup_prop(p, path, path_size, off2, false, false) < 0)
				return -1;
		}
	skip:
		if (prepare_cgroup_dir_properties(path, path_size, off2, e->children, e->n_children) < 0)
			return -1;
	}

	return 0;
}

int prepare_cgroup_properties(void)
{
	char cname_path[PATH_MAX];
	unsigned int i;
	int off;

	for (i = 0; i < n_controllers; i++) {
		CgControllerEntry *c = controllers[i];

		if (c->n_cnames < 1) {
			pr_err("Each CgControllerEntry should have at least 1 cname\n");
			return -1;
		}

		off = ctrl_dir_and_opt(c, cname_path, sizeof(cname_path), NULL, 0);
		if (off < 0)
			return -1;
		if (prepare_cgroup_dir_properties(cname_path, sizeof(cname_path), off, c->dirs, c->n_dirs) < 0)
			return -1;
	}

	return 0;
}

/*
 * The devices cgroup must be restored in a special way:
 * only the contents of devices.list can be read, and it is a whitelist
 * of all the devices the cgroup is allowed to create. To re-create
 * this whitelist, we firstly deny everything via devices.deny,
 * and then write the list back into devices.allow.
 *
 * Further, we must have a write() call for each line, because the kernel
 * only parses the first line of any write().
 */
static int restore_devices_list(char *paux, size_t paux_size, size_t off, CgroupPropEntry *pr)
{
	CgroupPropEntry dev_allow = *pr;
	CgroupPropEntry dev_deny = *pr;
	int ret;

	dev_allow.name = "devices.allow";
	dev_deny.name = "devices.deny";
	dev_deny.value = "a";

	ret = restore_cgroup_prop(&dev_deny, paux, paux_size, off, false, false);

	/*
	 * An empty string here means nothing is allowed,
	 * and the kernel disallows writing an "" to devices.allow,
	 * so let's just keep going.
	 */
	if (!strcmp(dev_allow.value, ""))
		return 0;

	if (ret < 0)
		return -1;

	return restore_cgroup_prop(&dev_allow, paux, paux_size, off, true, false);
}

static int restore_special_property(char *paux, size_t paux_size, size_t off, CgroupPropEntry *pr)
{
	/*
	 * XXX: we can drop this hack and make memory.swappiness and
	 * memory.oom_control regular properties when we drop support for
	 * kernels < 3.16. See 3dae7fec5.
	 */
	if (!strcmp(pr->name, "memory.swappiness") && !strcmp(pr->value, "60"))
		return 0;
	if (!strcmp(pr->name, "memory.oom_control") && !strcmp(pr->value, "0"))
		return 0;

	if (!strcmp(pr->name, "devices.list")) {
		/*
		 * A bit of a fudge here. These are write only by owner
		 * by default, but the container engine could have changed
		 * the perms. We should come up with a better way to
		 * restore all of this stuff.
		 */
		pr->perms->mode = 0200;
		return restore_devices_list(paux, paux_size, off, pr);
	}

	return restore_cgroup_prop(pr, paux, paux_size, off, false, false);
}

static int restore_special_props(char *paux, size_t paux_size, size_t off, CgroupDirEntry *e)
{
	unsigned int j;

	pr_info("Restore special props\n");

	for (j = 0; j < e->n_properties; j++) {
		CgroupPropEntry *prop = e->properties[j];

		if (!is_special_property(prop->name))
			continue;

		if (restore_special_property(paux, paux_size, off, prop) < 0) {
			pr_err("Restoring %s special property failed\n", prop->name);
			return -1;
		}
	}

	return 0;
}

static int prepare_dir_perms(int cg, char *path, CgroupPerms *perms)
{
	int fd, ret = 0;

	fd = openat(cg, path, O_DIRECTORY);
	if (fd < 0) {
		pr_perror("failed to open cg dir fd (%s) for chowning", path);
		return -1;
	}

	if (perms)
		ret = cr_fchperm(fd, perms->uid, perms->gid, perms->mode);
	close(fd);
	return ret;
}

static int prepare_cgroup_dirs(char **cnames, int n_cnames, char *paux, size_t paux_size, size_t off,
			       CgroupDirEntry **ents, size_t n_ents)
{
	size_t i, j;
	CgroupDirEntry *e;
	int cg = get_service_fd(CGROUP_YARD);

	for (i = 0; i < n_ents; i++) {
		size_t off2 = off;
		e = ents[i];

		if (append_cgroup_dir(paux, paux_size, off, e->dir_name, &off2) < 0)
			return -1;

		if (faccessat(cg, paux, F_OK, 0) < 0) {
			if (errno != ENOENT) {
				pr_perror("Failed accessing cgroup dir %s", paux);
				return -1;
			}

			if (opts.manage_cgroups & (CG_MODE_NONE | CG_MODE_PROPS)) {
				pr_err("Cgroup dir %s doesn't exist\n", paux);
				return -1;
			}

			if (mkdirpat(cg, paux, 0755)) {
				pr_perror("Can't make cgroup dir %s", paux);
				return -1;
			}
			pr_info("Created cgroup dir %s\n", paux);

			if (prepare_dir_perms(cg, paux, e->dir_perms) < 0)
				return -1;

			for (j = 0; j < n_cnames; j++) {
				if (restore_special_props(paux, paux_size, off2, e) < 0) {
					pr_err("Restoring special cpuset props failed!\n");
					return -1;
				}
			}
		} else {
			pr_info("Determined cgroup dir %s already exist\n", paux);

			if (opts.manage_cgroups & CG_MODE_STRICT) {
				pr_err("Abort restore of existing cgroups\n");
				return -1;
			}

			if (opts.manage_cgroups & (CG_MODE_SOFT | CG_MODE_NONE)) {
				pr_info("Skip restoring properties on cgroup dir %s\n", paux);
				if (e->n_properties > 0) {
					for (j = 0; j < e->n_properties; j++)
						cgroup_prop_entry__free_unpacked(e->properties[j], NULL);
					xfree(e->properties);
					e->properties = NULL;
					e->n_properties = 0;
				}
			}

			if (!(opts.manage_cgroups & CG_MODE_NONE) && prepare_dir_perms(cg, paux, e->dir_perms) < 0)
				return -1;
		}

		if (prepare_cgroup_dirs(cnames, n_cnames, paux, paux_size, off2, e->children, e->n_children) < 0)
			return -1;
	}

	return 0;
}

/*
 * Prepare the CGROUP_YARD service descriptor. This guy is
 * tmpfs mount with the set of ctl->name directories each
 * one having the respective cgroup mounted.
 *
 * It's required for two reasons.
 *
 * First, if we move more than one task into cgroups it's
 * faster to have cgroup tree visible by them all in sime
 * single place. Searching for this thing existing in the
 * criu's space is not nice, as parsing /proc/mounts is not
 * very fast, other than this not all cgroups may be mounted.
 *
 * Second, when we have user-namespaces support we will
 * loose the ability to mount cgroups on-demand, so prepare
 * them in advance.
 */

static int prepare_cgroup_sfd(CgroupEntry *ce)
{
	int off, i, ret;
	char paux[PATH_MAX];

	if (!opts.manage_cgroups)
		return 0;

	pr_info("Preparing cgroups yard (cgroups restore mode %#x)\n", opts.manage_cgroups);

	if (opts.cgroup_yard) {
		off = snprintf(paux, sizeof(paux), "%s", opts.cgroup_yard);
		if (off < 0 || off >= sizeof(paux) - 1) {
			pr_err("Cgroup yard path %s is too long\n", opts.cgroup_yard);
			return -1;
		}

		cg_yard = xstrdup(paux);
		if (!cg_yard)
			return -1;
	} else {
		off = sprintf(paux, ".criu.cgyard.XXXXXX");
		if (mkdtemp(paux) == NULL) {
			pr_perror("Can't make temp cgyard dir");
			return -1;
		}

		cg_yard = xstrdup(paux);
		if (!cg_yard) {
			rmdir(paux);
			return -1;
		}

		if (make_yard(cg_yard))
			return -1;
	}

	pr_debug("Opening %s as cg yard\n", cg_yard);
	i = open(cg_yard, O_DIRECTORY);
	if (i < 0) {
		pr_perror("Can't open cgyard");
		return -1;
	}

	ret = install_service_fd(CGROUP_YARD, i);
	if (ret < 0)
		return -1;

	paux[off++] = '/';

	for (i = 0; i < ce->n_controllers; i++) {
		int ctl_off = off, yard_off;
		size_t yard_size;
		char opt[128], *yard;
		CgControllerEntry *ctrl = ce->controllers[i];

		if (ctrl->n_cnames < 1) {
			pr_err("Each cg_controller_entry must have at least 1 controller\n");
			return -1;
		}

		ret = ctrl_dir_and_opt(ctrl, paux + ctl_off, sizeof(paux) - ctl_off, opt, sizeof(opt));
		if (ret < 0)
			return -1;
		ctl_off += ret;

		/* Create controller if not yet present */
		if (access(paux, F_OK)) {
			char *fstype = "cgroup";

			if (ctrl->cnames[0][0] == 0)
				fstype = "cgroup2";

			pr_debug("\tMaking controller dir %s (%s), type %s\n", paux, opt, fstype);
			if (mkdir(paux, 0700)) {
				pr_perror("\tCan't make controller dir %s", paux);
				return -1;
			}
			if (!ctrl->cnames[0][0]) {
				if (attach_cgroup2(paux, NULL))
					return -1;
			} else if (mount("none", paux, fstype, 0, opt) < 0) {
				pr_perror("\tCan't mount controller dir %s", paux);
				return -1;
			}
		}

		/*
		 * Finally handle all cgroups for this controller.
		 */
		yard = paux + off;
		yard_off = ctl_off - off;
		if (yard_off < 0) {
			pr_err("Invalid cgroup yard offset %d\n", yard_off);
			return -1;
		}
		yard_size = sizeof(paux) - off;
		if (opts.manage_cgroups &&
		    prepare_cgroup_dirs(ctrl->cnames, ctrl->n_cnames, yard, yard_size, yard_off, ctrl->dirs, ctrl->n_dirs))
			return -1;
	}

	return 0;
}

static int cgroupd_unblock_sigterm(void)
{
	sigset_t unblockmask;

	sigemptyset(&unblockmask);
	sigaddset(&unblockmask, SIGTERM);

	if (sigprocmask(SIG_UNBLOCK, &unblockmask, NULL)) {
		pr_perror("cgroupd: can't unblock SIGTERM");
		return -1;
	}

	return 0;
}

/*
 * If a thread is a different cgroup set than the main thread in process,
 * it means it is in a threaded controller. This daemon receives the cg_set
 * number from the restored thread and move this thread to the correct
 * cgroup controllers
 */
static int cgroupd(int sk)
{
	/*
	 * This pairs with SIGTERM in stop_cgroupd(), and ensures that cgroupd
	 * will receive termination signal, regardless of which signal block
	 * mask was inherited.
	 */
	if (cgroupd_unblock_sigterm())
		return -1;

	pr_info("cgroud: Daemon started\n");

	while (1) {
		struct unsc_msg um;
		uns_call_t call;
		pid_t tid;
		int fd, cg_set, i;
		CgSetEntry *cg_set_entry;
		int ret;

		unsc_msg_init(&um, &call, &cg_set, NULL, 0, 0, NULL);
		ret = recvmsg(sk, &um.h, 0);
		if (ret <= 0) {
			pr_perror("cgroupd: recv req error");
			return -1;
		}

		unsc_msg_pid_fd(&um, &tid, &fd);
		pr_debug("cgroupd: move process %d into cg_set %d\n", tid, cg_set);

		cg_set_entry = find_rst_set_by_id(cg_set);
		if (!cg_set_entry) {
			pr_err("cgroupd: No set found %d\n", cg_set);
			return -1;
		}

		for (i = 0; i < cg_set_entry->n_ctls; i++) {
			int j, aux_off;
			CgMemberEntry *ce = cg_set_entry->ctls[i];
			char aux[PATH_MAX];
			CgControllerEntry *ctrl = NULL;
			const char *format;

			for (j = 0; j < n_controllers; j++) {
				CgControllerEntry *cur = controllers[j];
				if (cgroup_contains(cur->cnames, cur->n_cnames, ce->name, NULL)) {
					ctrl = cur;
					break;
				}
			}

			if (!ctrl) {
				pr_err("cgroupd: No cg_controller_entry found for %s/%s\n", ce->name, ce->path);
				return -1;
			}

			/*
			 * This is not a threaded controller, all threads in this
			 * process must be in this controller. Main thread has been
			 * restored, so this thread is in this controller already.
			 */
			if (!ctrl->has_is_threaded || !ctrl->is_threaded)
				continue;

			aux_off = ctrl_dir_and_opt(ctrl, aux, sizeof(aux), NULL, 0);
			if (aux_off < 0)
				return -1;
			format = ctrl->cnames[0][0] ? "/%s/tasks" : "/%s/cgroup.threads";
			snprintf(aux + aux_off, sizeof(aux) - aux_off, format, ce->path);

			/*
			 * Cgroupd runs outside of the namespaces so we don't
			 * need to use userns_call here
			 */
			if (userns_move(aux, 0, tid)) {
				pr_err("cgroupd: Can't move thread %d into %s/%s\n", tid, ce->name, ce->path);
				return -1;
			}
		}

		/*
		 * We only want to send the cred which contains thread id back.
		 * The restored thread recvmsg(MSG_PEEK) until it gets its own
		 * thread id.
		 */
		unsc_msg_init(&um, &call, &cg_set, NULL, 0, 0, &tid);
		if (sendmsg(sk, &um.h, 0) <= 0) {
			pr_perror("cgroupd: send req error");
			return -1;
		}
	}

	return 0;
}

int stop_cgroupd(void)
{
	if (cgroupd_pid) {
		sigset_t blockmask, oldmask;

		/*
		 * Block the SIGCHLD signal to avoid triggering
		 * sigchld_handler()
		 */
		sigemptyset(&blockmask);
		sigaddset(&blockmask, SIGCHLD);
		sigprocmask(SIG_BLOCK, &blockmask, &oldmask);

		kill(cgroupd_pid, SIGTERM);
		waitpid(cgroupd_pid, NULL, 0);

		sigprocmask(SIG_SETMASK, &oldmask, NULL);
	}

	return 0;
}

static int prepare_cgroup_thread_sfd(void)
{
	int sk;

	sk = start_unix_cred_daemon(&cgroupd_pid, cgroupd, true);
	if (sk < 0) {
		pr_err("failed to start cgroupd\n");
		return -1;
	}

	if (install_service_fd(CGROUPD_SK, sk) < 0) {
		kill(cgroupd_pid, SIGKILL);
		waitpid(cgroupd_pid, NULL, 0);
		return -1;
	}

	return 0;
}

static int rewrite_cgsets(CgroupEntry *cge, char **controllers, int n_controllers, char **dir_name, char *newroot)
{
	size_t dirlen = strlen(*dir_name);
	char *dir = *dir_name;
	char *dirnew = NULL;
	size_t i, j;

	/*
	 * For example we may have the following in the image:
	 *
	 * set
	 * 	name "hugetlb"
	 * 	path "/300"
	 *
	 * controller
	 * 	cnames hugetlb
	 * 	dirs
	 * 		dirname "300"
	 * 		properties ...
	 *
	 * when we're switching to a new root we need to change
	 * @path and don't forget to update the @dirname into
	 * new state.
	 */

	for (i = 0; i < cge->n_sets; i++) {
		CgSetEntry *set = cge->sets[i];

		for (j = 0; j < set->n_ctls; j++) {
			CgMemberEntry *cg = set->ctls[j];

			/*
			 * Make sure if it's same controller
			 * and its path with stripping leading
			 * "/" is matching to be renamed.
			 */
			if (!(cgroup_contains(controllers, n_controllers, cg->name, NULL) &&
			      strstartswith(cg->path + 1, dir)))
				continue;

			if (cg->has_cgns_prefix && cg->cgns_prefix) {
				char *prev = cg->path;

				cg->path = xsprintf("%s%s", newroot, cg->path + cg->cgns_prefix);
				if (!cg->path) {
					cg->path = prev;
					xfree(dirnew);
					return -ENOMEM;
				}
				xfree(prev);

				if (!dirnew) {
					/* -1 because cgns_prefix includes leading "/" */
					dirnew = xsprintf("%s%s", newroot, dir + cg->cgns_prefix - 1);
					if (!dirnew)
						return -ENOMEM;
				}
				cg->cgns_prefix = strlen(newroot);
			} else {
				char *prev = cg->path;
				char *rest = cg->path + dirlen + 1;

				/*
				 * The root cgroup is dumped with an empty
				 * name, so there is no separator to skip
				 * after it, unless the path is "/" itself.
				 */
				if (!dirlen && *rest)
					rest--;
				/*
				 * If no prefix present simply rename the
				 * root but make sure the rest of path is
				 * untouched.
				 */
				cg->path = xsprintf("%s%s", newroot, rest);
				if (!cg->path) {
					cg->path = prev;
					xfree(dirnew);
					return -ENOMEM;
				}
				xfree(prev);
				if (!dirnew) {
					dirnew = xstrdup(newroot);
					if (!dirnew)
						return -ENOMEM;
				}
			}
		}
	}

	if (dirnew) {
		xfree(dir);
		*dir_name = dirnew;
	}
	return 0;
}

static int rewrite_cgroup_roots(CgroupEntry *cge)
{
	int i, j;
	struct cg_root_opt *o;

	for (i = 0; i < cge->n_controllers; i++) {
		CgControllerEntry *ctrl = cge->controllers[i];
		u64 ctrl_mask = (1ULL << ctrl->n_cnames) - 1;
		char *newroot = NULL;

		list_for_each_entry(o, &opts.new_cgroup_roots, node) {
			unsigned old_mask = ctrl_mask;

			/* coverity[check_return] */
			cgroup_contains(ctrl->cnames, ctrl->n_cnames, o->controller, &ctrl_mask);
			if (old_mask != ctrl_mask) {
				if (newroot && strcmp(newroot, o->newroot)) {
					pr_err("CG paths mismatch: %s %s\n", newroot, o->newroot);
					return -1;
				}
				newroot = o->newroot;
			}
			if (!ctrl_mask)
				break;
		}

		if (!newroot)
			newroot = opts.new_global_cg_root;

		if (newroot) {
			for (j = 0; j < ctrl->n_dirs; j++) {
				CgroupDirEntry *cgde = ctrl->dirs[j];

				pr_info("rewriting %s to %s\n", cgde->dir_name, newroot);
				if (rewrite_cgsets(cge, ctrl->cnames, ctrl->n_cnames, &cgde->dir_name, newroot))
					return -1;
			}
		}
	}

	return 0;
}

/*
 * The set criu was in on dump is not dumped, as the tasks in it are expected
 * to inherit the cgroups criu is in on restore. It is so for the root task,
 * but a task in that set whose parent is not (or such a thread) has to be
 * moved there, so make up the set from the cgroups criu is in now, with the
 * same controllers as the dumped sets have.
 */
static int add_criu_rst_set(void)
{
	CgSetEntry *se, **sets, *ref;
	struct cg_ctl *ctl;
	LIST_HEAD(ctls);
	unsigned int n_ctls = 0;
	int i, ret = -1;

	if (!root_cg_set || !n_sets || find_rst_set_by_id(root_cg_set))
		return 0;

	if (parse_thread_cgroup(getpid(), getpid(), NULL, &ctls, &n_ctls))
		return -1;

	se = xmalloc(sizeof(*se));
	if (!se)
		goto out;
	cg_set_entry__init(se);
	se->id = root_cg_set;

	ref = rst_sets[0];
	se->ctls = xzalloc(ref->n_ctls * sizeof(*se->ctls));
	if (!se->ctls)
		goto err;

	for (i = 0; i < ref->n_ctls; i++) {
		CgMemberEntry *ce;
		bool found = false;

		list_for_each_entry(ctl, &ctls, l) {
			if (!strcmp(ctl->name, ref->ctls[i]->name)) {
				found = true;
				break;
			}
		}
		if (!found) {
			pr_err("No %s cgroup found for criu\n", ref->ctls[i]->name);
			goto err;
		}

		ce = xmalloc(sizeof(*ce));
		if (!ce)
			goto err;
		cg_member_entry__init(ce);
		se->ctls[se->n_ctls++] = ce;
		ce->name = xstrdup(ctl->name);
		ce->path = xstrdup(ctl->path);
		if (!ce->name || !ce->path)
			goto err;
	}

	sets = xrealloc(rst_sets, (n_sets + 1) * sizeof(*sets));
	if (!sets)
		goto err;
	rst_sets = sets;
	rst_sets[n_sets++] = se;
	pr_info("Made up set %d criu was in on dump from its current cgroups\n", se->id);
	ret = 0;
out:
	put_ctls(&ctls);
	return ret;
err:
	cg_set_entry__free_unpacked(se, NULL);
	goto out;
}

int prepare_cgroup(void)
{
	int ret;
	struct cr_img *img;
	CgroupEntry *ce;

	img = open_image(CR_FD_CGROUP, O_RSTR);
	if (!img)
		return -1;

	ret = pb_read_one_eof(img, &ce, PB_CGROUP);
	close_image(img);
	if (ret <= 0) /* Zero is OK -- no sets there. */
		return ret;

	if (rewrite_cgroup_roots(ce)) {
		cgroup_entry__free_unpacked(ce, NULL);
		return -1;
	}

	n_sets = ce->n_sets;
	rst_sets = ce->sets;
	n_controllers = ce->n_controllers;
	controllers = ce->controllers;

	if (n_sets) {
		/*
		 * We rely on the fact that all sets contain the same
		 * set of controllers. This is checked during dump
		 * with cg_set_compare(CGCMP_ISSUB) call.
		 */
		ret = add_criu_rst_set();
		if (!ret)
			ret = prepare_cgroup_sfd(ce);
		if (!ret)
			ret = prepare_cgroup_thread_sfd();
	} else {
		ret = 0;
	}

	/* Sets and controllers are kept, only free the wrapper. */
	xfree(ce);

	return ret;
}

int new_cg_root_add(char *controller, char *newroot)
{
	struct cg_root_opt *o;

	if (!controller) {
		SET_CHAR_OPTS(new_global_cg_root, newroot);
		return 0;
	}

	o = xmalloc(sizeof(*o));
	if (!o)
		return -1;

	o->controller = xstrdup(controller);
	if (!o->controller)
		goto err_ctrl;
	o->newroot = xstrdup(newroot);
	if (!o->newroot)
		goto err_newroot;
	list_add(&o->node, &opts.new_cgroup_roots);

	return 0;
err_newroot:
	xfree(o->controller);
err_ctrl:
	xfree(o);
	return -1;
}

struct ns_desc cgroup_ns_desc = NS_DESC_ENTRY(CLONE_NEWCGROUP, "cgroup");
