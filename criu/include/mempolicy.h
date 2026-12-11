#ifndef __CR_MEMPOLICY_H__
#define __CR_MEMPOLICY_H__

/* MAX_NUMNODES with CONFIG_NODES_SHIFT=10, the largest the kernel allows */
#define CR_MPOL_MAX_NODES 1024
#define CR_MPOL_WORDS	  (CR_MPOL_MAX_NODES / 64)

#ifndef MPOL_DEFAULT
#define MPOL_DEFAULT 0
#endif

#ifndef MPOL_F_ADDR
#define MPOL_F_ADDR (1 << 1)
#endif

#endif /* __CR_MEMPOLICY_H__ */
