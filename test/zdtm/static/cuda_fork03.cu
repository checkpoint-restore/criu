/* The CUDA parent keeps an inherited NVIDIA file open outside CUDA, as NVML does. */
#define CUDA_FORK_PARENT_FD
#include "cuda_fork00.cu"
