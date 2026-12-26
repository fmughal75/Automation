// AQUA-FW rule matcher (GPU). One thread per rule, grid = (rule chunks x packets).
// The matching rule with the lowest index (= highest priority) wins via atomicMin.
// While n <= resident threads (SMs x threads/SM) all rules run in one wave; beyond that
// the blocks queue in waves and latency grows with ceil(n/p). That is the honest claim.
#include <cuda_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct Rule { uint32_t src_net, src_mask, dst_net, dst_mask; uint16_t dport_lo, dport_hi; uint8_t proto, action; uint16_t pad; };
struct Pkt  { uint32_t src, dst; uint16_t sport, dport; uint8_t proto, pad0, pad1, pad2; };

#define BLOCK 256
#define NONE_BYTE 0x7f           /* memset pattern -> 0x7f7f7f7f, larger than any rule index */

static Rule*  d_rules = 0;  static int d_n = 0;
static Pkt*   d_pk = 0;     static int* d_out = 0;  static int cap = 0;
static cudaEvent_t e0, e1;  static int ev_ready = 0;

__global__ void match_kernel(const Rule* __restrict__ rules, int n, const Pkt* __restrict__ pk, int* out)
{
    int j = blockIdx.x * BLOCK + threadIdx.x;
    if (j >= n) return;
    Pkt k = pk[blockIdx.y];
    Rule r = rules[j];
    if ((k.src & r.src_mask) != r.src_net) return;
    if ((k.dst & r.dst_mask) != r.dst_net) return;
    if (r.proto && r.proto != k.proto) return;
    if (k.dport < r.dport_lo || k.dport > r.dport_hi) return;
    atomicMin(&out[blockIdx.y], j);
}

#define CK(x) do { cudaError_t e = (x); if (e != cudaSuccess) { fprintf(stderr, "CUDA %s:%d %s\n", __FILE__, __LINE__, cudaGetErrorString(e)); return -1; } } while (0)

extern "C" {

int aq_init(const Rule* rules, int n)
{
    if (d_rules) { cudaFree(d_rules); d_rules = 0; }
    d_n = n;
    if (n > 0) { CK(cudaMalloc(&d_rules, (size_t)n * sizeof(Rule))); CK(cudaMemcpy(d_rules, rules, (size_t)n * sizeof(Rule), cudaMemcpyHostToDevice)); }
    if (!ev_ready) { cudaEventCreate(&e0); cudaEventCreate(&e1); ev_ready = 1; }
    return 0;
}

static int ensure(int np)
{
    if (np <= cap) return 0;
    if (d_pk) cudaFree(d_pk);
    if (d_out) cudaFree(d_out);
    CK(cudaMalloc(&d_pk, (size_t)np * sizeof(Pkt)));
    CK(cudaMalloc(&d_out, (size_t)np * sizeof(int)));
    cap = np;
    return 0;
}

/* out[i] = index of winning rule, or -1 if none. kernel_ms (optional) = GPU time of the kernel only. */
int aq_match_timed(const Pkt* pk, int np, int* out, float* kernel_ms)
{
    if (np <= 0) return 0;
    if (np > 65535) return -2;                       /* grid.y limit */
    if (ensure(np)) return -1;
    CK(cudaMemcpy(d_pk, pk, (size_t)np * sizeof(Pkt), cudaMemcpyHostToDevice));
    CK(cudaMemset(d_out, NONE_BYTE, (size_t)np * sizeof(int)));
    cudaEventRecord(e0);
    if (d_n > 0) {
        dim3 grid((d_n + BLOCK - 1) / BLOCK, np);
        match_kernel<<<grid, BLOCK>>>(d_rules, d_n, d_pk, d_out);
    }
    cudaEventRecord(e1);
    CK(cudaGetLastError());
    CK(cudaMemcpy(out, d_out, (size_t)np * sizeof(int), cudaMemcpyDeviceToHost));   /* syncs */
    if (kernel_ms) cudaEventElapsedTime(kernel_ms, e0, e1);
    for (int i = 0; i < np; i++) if (out[i] >= d_n || out[i] < 0) out[i] = -1;
    return 0;
}

int aq_match(const Pkt* pk, int np, int* out) { return aq_match_timed(pk, np, out, 0); }

/* p = how many rule-threads the card can keep resident at once */
int aq_device_info(char* name, int len, int* sms, int* threads_per_sm)
{
    cudaDeviceProp pr;
    CK(cudaGetDeviceProperties(&pr, 0));
    strncpy(name, pr.name, len - 1); name[len - 1] = 0;
    *sms = pr.multiProcessorCount; *threads_per_sm = pr.maxThreadsPerMultiProcessor;
    return 0;
}

}
