#ifndef __CR_SEIZE_H__
#define __CR_SEIZE_H__

extern int collect_pstree(void);
extern int checkpoint_devices(void);
struct pstree_item;
extern void pstree_switch_state(struct pstree_item *root_item, int st);
extern const char *get_real_freezer_state(void);
extern bool alarm_timeouted(void);
extern bool freeze_cgroup_frozen(void);

extern char *task_comm_info(pid_t pid, char *comm, size_t size);
extern char *__task_comm_info(pid_t pid);
extern void set_compel_interrupt_only_mode(void);
extern int criu_resume_thread(pid_t tid);
extern int criu_restore_thread(pid_t tid);

#endif
