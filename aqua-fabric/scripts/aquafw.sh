#!/usr/bin/env bash
# aquafw.sh - AQUA-FW inline firewall core
#
# Design: fw1 (nftables) sends the first packet of every NEW flow to an agent (NFQUEUE).
# The agent asks a GPU node to evaluate ALL rules in parallel (CUDA), gets allow/deny back,
# and the kernel connection tracker handles the rest of the flow. If the GPU is down, the agent
# evaluates locally (FAIL_MODE=cpu) or drops (FAIL_MODE=drop). If the agent dies, new flows drop.
#
# ON THE GPU NODE (Ubuntu, NVIDIA driver already installed):
#   ./aquafw.sh gpu-install        unpack, build the CUDA library, start the service, verify GPU == CPU answers
#   ./aquafw.sh gpu-status | gpu-logs | gpu-stop
#   ./aquafw.sh bench verify       GPU and CPU must agree on random traffic
#   ./aquafw.sh bench noop         harness (ctypes) overhead, for the paper's timing note
#   ./aquafw.sh bench tss          tuple space search baseline: build, verify, run everything (two CSV files)
#   ./aquafw.sh bench cpu|cpumt|gpu  latency sweep (cpumt = all CPU threads, OpenMP) -> bench_results.csv (the paper measurements)
#
# ON THE OL9 LAB VM (as labuser, lab already up):
#   GPU_NODE=2 ./aquafw.sh fw-install    build the agent image, put AQUA-FW in line on fw1
#                                        GPU_NODE=1 -> 192.168.86.56 (GTX 1660), 2 -> 192.168.86.60 (RTX 2060, default)
#   ./aquafw.sh fw-test | fw-status | fw-logs
#   ./aquafw.sh fw-stop            go back to the static nftables policy on fw1 (fallback)
#   ./aquafw.sh fw-roll            restart the agents one firewall at a time; the other one carries the traffic
#   GPU_USER=<user> ./aquafw.sh rules-push    copy rules.yml to every GPU node, restart them and the agent
#   ./aquafw.sh metrics-on         add the agent to Prometheus (needs telemetry.sh stack)
#   ./aquafw.sh sgt-on | sgt-off   Security Group Tags: a new flow whose source has no tag is dropped (needs RADIUS: idp.sh up)
set -Eeuo pipefail

G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; N=$'\033[0m'
say(){ echo "${G}==>${N} $*"; }
warn(){ echo "${Y}!!${N} $*" >&2; }
die(){ echo "${R}xx${N} $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] && die "Run as your normal user, not root."

AQ="${AQ_HOME:-$HOME/aquafw}"                       # where the files live on this machine
# GPU nodes: 1 = GTX 1660 (192.168.86.56), 2 = RTX 2060 (192.168.86.60). Pick with GPU_NODE=1|2, or set GPU_HOST directly.
GPU1_IP="${GPU1_IP:-192.168.86.56}"
GPU2_IP="${GPU2_IP:-192.168.86.60}"
case "${GPU_NODE:-2}" in 1) _gpu_default="$GPU1_IP" ;; 2) _gpu_default="$GPU2_IP" ;; *) echo "GPU_NODE must be 1 or 2" >&2; exit 1 ;; esac
# Both nodes are active: the agent shares new flows between all of GPU_HOSTS and drops a node that stops answering.
# GPU_NODE=1|2 or GPU_HOST=<ip> pins the agent to one node.
if [[ -z "${GPU_HOSTS:-}" ]]; then
  if [[ -n "${GPU_HOST:-}" ]]; then GPU_HOSTS="$GPU_HOST"; elif [[ -n "${GPU_NODE:-}" ]]; then GPU_HOSTS="$_gpu_default"; else GPU_HOSTS="$GPU2_IP,$GPU1_IP"; fi
fi
GPU_HOST="${GPU_HOSTS%%,*}"
GPU_PORT="${GPU_PORT:-9000}"
FAIL_MODE="${FAIL_MODE:-cpu}"
LAB_HOME="${LAB_HOME:-$HOME/lab}"
FW="clab-lab-fw1"
if command -v docker >/dev/null 2>&1; then if docker info >/dev/null 2>&1; then D=(docker); else D=(sudo docker); fi; fi

put(){ local f="$AQ/$1"; mkdir -p "$(dirname "$f")"
  if [[ ( "$1" == rules/rules.yml || "$1" == rules/sgt.yml ) && -f "$f" ]]; then cat >/dev/null; else cat > "$f"; fi; }   # keep edited rules files on re-unpack

unpack(){
  mkdir -p "$AQ"
put cuda/aqua_match.cu <<'AQUA_EOF_0'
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
AQUA_EOF_0
put cpu/aqua_match_cpu.c <<'AQUA_EOF_1'
/* CPU baseline with the same API and semantics as the CUDA library: first matching rule wins. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

struct Rule { uint32_t src_net, src_mask, dst_net, dst_mask; uint16_t dport_lo, dport_hi; uint8_t proto, action; uint16_t pad; };
struct Pkt  { uint32_t src, dst; uint16_t sport, dport; uint8_t proto, pad0, pad1, pad2; };

static const struct Rule* rules_p = 0;
static struct Rule* store = 0; static int rules_n = 0, store_cap = 0;

int aq_init(const struct Rule* r, int n)
{
    extern void* realloc(void*, unsigned long);
    if (n > store_cap) { store = (struct Rule*)realloc(store, (unsigned long)n * sizeof(struct Rule)); store_cap = n; }
    if (n > 0) memcpy(store, r, (size_t)n * sizeof(struct Rule));
    rules_p = store; rules_n = n;
    return 0;
}

int aq_match_timed(const struct Pkt* pk, int np, int* out, float* kernel_ms)
{
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (int i = 0; i < np; i++) {
        const struct Pkt k = pk[i];
        int hit = -1;
        for (int j = 0; j < rules_n; j++) {
            const struct Rule* r = &rules_p[j];
            if ((k.src & r->src_mask) != r->src_net) continue;
            if ((k.dst & r->dst_mask) != r->dst_net) continue;
            if (r->proto && r->proto != k.proto) continue;
            if (k.dport < r->dport_lo || k.dport > r->dport_hi) continue;
            hit = j; break;
        }
        out[i] = hit;
    }
    clock_gettime(CLOCK_MONOTONIC, &b);
    if (kernel_ms) *kernel_ms = (float)((b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6);
    return 0;
}

int aq_match(const struct Pkt* pk, int np, int* out) { return aq_match_timed(pk, np, out, 0); }

int aq_device_info(char* name, int len, int* sms, int* tps)
{
    snprintf(name, (size_t)len, "CPU (1 thread, linear scan)"); *sms = 1; *tps = 1; return 0;
}
AQUA_EOF_1
put cpu/aqua_match_cpu_mt.c <<'AQUA_EOF_MT'
/* Multi-thread CPU baseline (OpenMP). Same API and first-match-wins semantics as the single-thread library.
 * Batch >= thread count: packets are split across threads, each packet scans linearly with early exit.
 * Batch < thread count (e.g. 1 packet): the rule list is split across threads and the lowest hit index wins. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <omp.h>

struct Rule { uint32_t src_net, src_mask, dst_net, dst_mask; uint16_t dport_lo, dport_hi; uint8_t proto, action; uint16_t pad; };
struct Pkt  { uint32_t src, dst; uint16_t sport, dport; uint8_t proto, pad0, pad1, pad2; };

static struct Rule* store = 0; static int rules_n = 0, store_cap = 0;

int aq_init(const struct Rule* r, int n)
{
    if (n > store_cap) { store = (struct Rule*)realloc(store, (size_t)n * sizeof(struct Rule)); store_cap = n; }
    if (n > 0) memcpy(store, r, (size_t)n * sizeof(struct Rule));
    rules_n = n;
    return 0;
}

static inline int hits(const struct Rule* r, const struct Pkt* k)
{
    return (k->src & r->src_mask) == r->src_net && (k->dst & r->dst_mask) == r->dst_net
        && (!r->proto || r->proto == k->proto) && k->dport >= r->dport_lo && k->dport <= r->dport_hi;
}

int aq_match_timed(const struct Pkt* pk, int np, int* out, float* kernel_ms)
{
    struct timespec a, b;
    int nt = omp_get_max_threads(), n = rules_n;
    clock_gettime(CLOCK_MONOTONIC, &a);
    if (np >= nt) {
        #pragma omp parallel for schedule(static)
        for (int i = 0; i < np; i++) {
            const struct Pkt k = pk[i]; int hit = -1;
            for (int j = 0; j < n; j++) if (hits(&store[j], &k)) { hit = j; break; }
            out[i] = hit;
        }
    } else {
        for (int i = 0; i < np; i++) {
            const struct Pkt k = pk[i]; int best = n;
            #pragma omp parallel for schedule(static) reduction(min:best)
            for (int j = 0; j < n; j++) if (j < best && hits(&store[j], &k)) best = j;
            out[i] = best == n ? -1 : best;
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &b);
    if (kernel_ms) *kernel_ms = (float)((b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6);
    return 0;
}

int aq_match(const struct Pkt* pk, int np, int* out) { return aq_match_timed(pk, np, out, 0); }

int aq_device_info(char* name, int len, int* sms, int* tps)
{
    int nt = omp_get_max_threads();
    snprintf(name, (size_t)len, "CPU (%d threads, OpenMP linear scan)", nt); *sms = 1; *tps = nt; return 0;
}
AQUA_EOF_MT
put cpu/aqua_noop.c <<'AQUA_EOF_NOOP'
/* Empty library with the same entry points as the matchers. Timing calls into it through the harness
 * measures the ctypes / Python overhead that is included in every wall-time number. */
int aq_init(const void* r, int n) { (void)r; (void)n; return 0; }
int aq_match_timed(const void* pk, int np, int* out, float* kernel_ms) { (void)pk; (void)np; (void)out; if (kernel_ms) *kernel_ms = 0.f; return 0; }
int aq_match(const void* pk, int np, int* out) { (void)pk; (void)np; (void)out; return 0; }
int aq_device_info(char* name, int len, int* sms, int* tps) { if (len > 0) name[0] = 0; *sms = 1; *tps = 1; return 0; }
AQUA_EOF_NOOP
put cpu/aqua_tss.c <<'AQUA_EOF_TSS'
/* Tuple space search baseline (Srinivasan, Suri, Varghese, SIGCOMM 1999). Same API and first-match-wins
 * semantics as the linear-scan and CUDA libraries.
 * A tuple is (source mask, destination mask, protocol exact or wildcard). Every rule belongs to one tuple.
 * Each tuple has a hash table keyed by (src & mask, dst & mask, protocol). A lookup probes the tuples in order
 * of their lowest rule index, stops as soon as no remaining tuple can beat the best match found, and checks the
 * destination port range inside the bucket chain (ranges are not expanded into prefixes).
 * Build:  gcc -O3 -shared -fPIC           -> single thread
 *         gcc -O3 -fopenmp -shared -fPIC  -> packets split across threads when the batch is at least the thread count */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _OPENMP
#include <omp.h>
#endif

struct Rule { uint32_t src_net, src_mask, dst_net, dst_mask; uint16_t dport_lo, dport_hi; uint8_t proto, action; uint16_t pad; };
struct Pkt  { uint32_t src, dst; uint16_t sport, dport; uint8_t proto, pad0, pad1, pad2; };
struct Tuple { uint32_t smask, dmask, nbm; int pexact, min_idx; int* head; };

static struct Rule* store = 0; static int rules_n = 0, store_cap = 0;
static int* nxt = 0; static int nxt_cap = 0;
static struct Tuple* tup = 0; static int ntup = 0;
static long table_bytes = 0;

static inline uint32_t hsh(uint32_t s, uint32_t d, uint32_t p)
{
    uint32_t h = s * 0x9E3779B1u; h ^= h >> 15; h += d * 0x85EBCA77u; h ^= h >> 13;
    h *= 0xC2B2AE3Du; h += p * 0x27D4EB2Fu; h ^= h >> 16; h *= 0x165667B1u; h ^= h >> 15;
    return h;
}

static void drop_tuples(void)
{
    for (int t = 0; t < ntup; t++) free(tup[t].head);
    free(tup); tup = 0; ntup = 0; table_bytes = 0;
}

int aq_init(const struct Rule* r, int n)
{
    drop_tuples();
    if (n > store_cap) { store = (struct Rule*)realloc(store, (size_t)n * sizeof(struct Rule)); store_cap = n; }
    if (n > nxt_cap)   { nxt = (int*)realloc(nxt, (size_t)n * sizeof(int)); nxt_cap = n; }
    if (n > 0) memcpy(store, r, (size_t)n * sizeof(struct Rule));
    rules_n = n;
    int* tid = (int*)malloc((size_t)(n > 0 ? n : 1) * sizeof(int));
    int* cnt = 0; int cap = 0, last = -1;
    for (int j = 0; j < n; j++) {                                   /* tuples are created in order of their lowest rule index */
        const struct Rule* q = &store[j]; int pe = q->proto != 0, t = -1;
        if (last >= 0 && tup[last].smask == q->src_mask && tup[last].dmask == q->dst_mask && tup[last].pexact == pe) t = last;
        else for (int i = 0; i < ntup; i++) if (tup[i].smask == q->src_mask && tup[i].dmask == q->dst_mask && tup[i].pexact == pe) { t = i; break; }
        if (t < 0) {
            if (ntup == cap) { cap = cap ? cap * 2 : 64; tup = (struct Tuple*)realloc(tup, (size_t)cap * sizeof(struct Tuple)); cnt = (int*)realloc(cnt, (size_t)cap * sizeof(int)); }
            tup[ntup].smask = q->src_mask; tup[ntup].dmask = q->dst_mask; tup[ntup].pexact = pe; tup[ntup].min_idx = j; tup[ntup].head = 0;
            cnt[ntup] = 0; t = ntup++;
        }
        cnt[t]++; tid[j] = t; last = t;
    }
    for (int t = 0; t < ntup; t++) {
        uint32_t nb = 1; while (nb < (uint32_t)cnt[t]) nb <<= 1;
        tup[t].nbm = nb - 1; tup[t].head = (int*)malloc((size_t)nb * sizeof(int));
        for (uint32_t b = 0; b < nb; b++) tup[t].head[b] = -1;
        table_bytes += (long)nb * 4;
    }
    for (int j = n - 1; j >= 0; j--) {                              /* head insertion from the back keeps every chain in ascending rule order */
        const struct Rule* q = &store[j]; struct Tuple* T = &tup[tid[j]];
        uint32_t b = hsh(q->src_net & T->smask, q->dst_net & T->dmask, T->pexact ? q->proto : 0) & T->nbm;
        nxt[j] = T->head[b]; T->head[b] = j;
    }
    table_bytes += (long)n * 4;
    free(tid); free(cnt);
    return 0;
}

static inline int lookup(const struct Pkt* k)
{
    int best = rules_n;
    for (int t = 0; t < ntup; t++) {
        const struct Tuple* T = &tup[t];
        if (T->min_idx >= best) break;
        uint32_t b = hsh(k->src & T->smask, k->dst & T->dmask, T->pexact ? k->proto : 0) & T->nbm;
        for (int j = T->head[b]; j >= 0 && j < best; j = nxt[j]) {
            const struct Rule* r = &store[j];
            if ((k->src & r->src_mask) == r->src_net && (k->dst & r->dst_mask) == r->dst_net
                && (!r->proto || r->proto == k->proto) && k->dport >= r->dport_lo && k->dport <= r->dport_hi) { best = j; break; }
        }
    }
    return best == rules_n ? -1 : best;
}

int aq_match_timed(const struct Pkt* pk, int np, int* out, float* kernel_ms)
{
    struct timespec a, b;
#ifdef _OPENMP
    int nt = omp_get_max_threads();
#else
    int nt = 1; (void)nt;
#endif
    clock_gettime(CLOCK_MONOTONIC, &a);
    #pragma omp parallel for schedule(static) if(np >= nt)
    for (int i = 0; i < np; i++) out[i] = lookup(&pk[i]);
    clock_gettime(CLOCK_MONOTONIC, &b);
    if (kernel_ms) *kernel_ms = (float)((b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6);
    return 0;
}

int aq_match(const struct Pkt* pk, int np, int* out) { return aq_match_timed(pk, np, out, 0); }

int aq_tss_stats(int* tuples, long* bytes) { *tuples = ntup; *bytes = table_bytes + (long)rules_n * (long)sizeof(struct Rule); return 0; }

int aq_device_info(char* name, int len, int* sms, int* tps)
{
#ifdef _OPENMP
    int nt = omp_get_max_threads();
    snprintf(name, (size_t)len, "CPU (%d threads, OpenMP, tuple space search)", nt); *sms = 1; *tps = nt;
#else
    snprintf(name, (size_t)len, "CPU (1 thread, tuple space search)"); *sms = 1; *tps = 1;
#endif
    return 0;
}
AQUA_EOF_TSS
put cpu/aqua_membw.c <<'AQUA_EOF_MEMBW'
/* Sustained read bandwidth of this machine: a plain sum over a buffer, split across threads
   (the same access pattern as the single-packet rule scan). Buffers of 4, 6 and 12 MiB sit in or
   around the L3 cache; 1024 MiB can only come from DRAM. Appends rows to a CSV file. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <omp.h>
static double now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
static int cmp(const void *a, const void *b){ double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
int main(int argc, char **argv){
    const char *out = argc > 1 ? argv[1] : "bench_results_membw.csv";
    size_t maxmib = argc > 2 ? (size_t)atol(argv[2]) : 1024;
    int maxt = omp_get_max_threads(), thr[2] = {1, maxt}, reps = 15;
    size_t mibs[4] = {4, 6, 12, 1024};
    char host[64] = "?", ts[32]; gethostname(host, sizeof host);
    time_t tt = time(NULL); strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", gmtime(&tt));
    FILE *f = fopen(out, "a"); if (!f){ perror(out); return 1; }
    if (ftell(f) == 0) fprintf(f, "time,host,threads,mib,rep,gbps\n");
    printf("sustained read bandwidth, %d reps each (sum over a buffer)\n%8s %8s %12s %10s\n", reps, "MiB", "threads", "median GB/s", "best GB/s");
    uint64_t s = 0;
    for (int m = 0; m < 4; m++){
        if (mibs[m] > maxmib) continue;
        size_t bytes = mibs[m] << 20, n = bytes / 8;
        uint64_t *a = aligned_alloc(64, bytes); if (!a){ fprintf(stderr, "alloc failed\n"); return 1; }
        for (size_t i = 0; i < n; i++) a[i] = i * 2654435761u;
        for (int k = 0; k < 2; k++){
            if (k == 1 && thr[1] == 1) continue;
            int t = thr[k]; size_t passes = (256ul << 20) / bytes; if (passes < 1) passes = 1;
            double v[15];
            for (int rep = -1; rep < reps; rep++){           /* rep -1 is a warm-up */
                double t0 = now();
                for (size_t p = 0; p < passes; p++){
                    uint64_t acc = 0;
                    #pragma omp parallel for num_threads(t) reduction(+:acc) schedule(static)
                    for (size_t i = 0; i < n; i++) acc += a[i];
                    s += acc; a[0] += acc & 1;                /* keeps every pass real */
                }
                double g = (double)bytes * passes / (now() - t0) / 1e9;
                if (rep >= 0){ v[rep] = g; fprintf(f, "%s,%s,%d,%zu,%d,%.2f\n", ts, host, t, mibs[m], rep, g); }
            }
            qsort(v, reps, sizeof v[0], cmp);
            printf("%8zu %8d %12.1f %10.1f\n", mibs[m], t, v[reps / 2], v[reps - 1]);
        }
        free(a);
    }
    fclose(f); if (s == 42) puts(""); return 0;
}
AQUA_EOF_MEMBW
put service/aqua_rules.py <<'AQUA_EOF_2'
"""Shared by the GPU service, the firewall agent and the benchmark: rule loading, packing, library binding."""
import ctypes, ipaddress, os, random

PROTO = {"any": 0, "icmp": 1, "tcp": 6, "udp": 17}


class Rule(ctypes.Structure):
    _fields_ = [("src_net", ctypes.c_uint32), ("src_mask", ctypes.c_uint32), ("dst_net", ctypes.c_uint32),
                ("dst_mask", ctypes.c_uint32), ("dport_lo", ctypes.c_uint16), ("dport_hi", ctypes.c_uint16),
                ("proto", ctypes.c_uint8), ("action", ctypes.c_uint8), ("pad", ctypes.c_uint16)]


class Pkt(ctypes.Structure):
    _fields_ = [("src", ctypes.c_uint32), ("dst", ctypes.c_uint32), ("sport", ctypes.c_uint16), ("dport", ctypes.c_uint16),
                ("proto", ctypes.c_uint8), ("p0", ctypes.c_uint8), ("p1", ctypes.c_uint8), ("p2", ctypes.c_uint8)]


assert ctypes.sizeof(Rule) == 24 and ctypes.sizeof(Pkt) == 16


def _net(s):
    if s in (None, "any", "*"):
        return 0, 0
    n = ipaddress.ip_network(str(s), strict=False)
    return int(n.network_address), int(n.netmask)


def _ports(d):
    """any | 80 | '80-90' | [80, 443] -> list of (lo, hi)"""
    if d in (None, "any", "*"):
        return [(0, 65535)]
    items = d if isinstance(d, list) else [d]
    out = []
    for it in items:
        s = str(it)
        lo, _, hi = s.partition("-")
        out.append((int(lo), int(hi or lo)))
    return out


def load_rules(path):
    """Read rules.yml -> (ctypes array, names, default action). Order in the file = priority."""
    import yaml
    data = yaml.safe_load(open(path)) or {}
    rows, names = [], []
    for r in data.get("rules", []):
        sn, sm = _net(r.get("src")); dn, dm = _net(r.get("dst"))
        proto = PROTO[str(r.get("proto", "any")).lower()] if not str(r.get("proto", "any")).isdigit() else int(r["proto"])
        act = 1 if str(r.get("action", "deny")).lower() == "allow" else 0
        for lo, hi in _ports(r.get("dport")):
            rows.append(Rule(sn, sm, dn, dm, lo, hi, proto, act, 0))
            names.append(r.get("name", "rule-%d" % (len(rows) - 1)))
    default = 1 if str(data.get("default", "deny")).lower() == "allow" else 0
    arr = (Rule * max(len(rows), 1))(*rows) if rows else (Rule * 1)()
    return arr, len(rows), names, default


def synthetic(n_total, real_rows, seed=1):
    """n_total rules where the real rules sit LAST. Worst case for a linear scan, same answer for everyone."""
    rnd = random.Random(seed)
    fill = max(0, n_total - len(real_rows))
    rows = []
    for _ in range(fill):
        net = (100 << 24) | (64 << 16) | (rnd.randrange(0, 1 << 16) << 8)      # 100.64.0.0/10 space, never used by the lab
        lo = rnd.randrange(1, 60000)
        rows.append(Rule(net, 0xFFFFFF00, 0, 0, lo, lo + rnd.randrange(0, 20), rnd.choice([6, 17]), 0, 0))
    rows.extend(real_rows)
    return (Rule * len(rows))(*rows), len(rows)


_LENS = (0, 8, 12, 16, 20, 24, 28, 32)


def _mask(l):
    return (0xFFFFFFFF << (32 - l)) & 0xFFFFFFFF if l else 0


def synthetic_diverse(n_total, real_rows, seed=1):
    """n_total rules with mixed prefix lengths (src+dst length >= 32 bits), exact ports, ranges and wildcards, mixed
    protocols, so a hash classifier has dozens of tuples to probe. Real rules last. Same answers for every backend."""
    rnd = random.Random(seed)
    rows = []
    for _ in range(max(0, n_total - len(real_rows))):
        while True:
            ls, ld = rnd.choice(_LENS), rnd.choice(_LENS)
            if ls + ld >= 32:
                break
        sm, dm = _mask(ls), _mask(ld)
        x = rnd.random()
        if x < .5:
            lo = hi = rnd.randrange(1, 65536)
        elif x < .8:
            lo = rnd.randrange(1, 63000); hi = lo + rnd.randrange(1, 2000)
        else:
            lo, hi = 0, 65535
        rows.append(Rule(rnd.getrandbits(32) & sm, sm, rnd.getrandbits(32) & dm, dm, lo, hi, rnd.choice((0, 6, 6, 17)), rnd.getrandbits(1), 0))
    rows.extend(real_rows)
    return (Rule * len(rows))(*rows), len(rows)


def bind(path):
    lib = ctypes.CDLL(path)
    lib.aq_init.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.aq_match_timed.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_float)]
    lib.aq_match.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
    lib.aq_device_info.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)]
    return lib


def device_info(lib):
    name = ctypes.create_string_buffer(128); sms = ctypes.c_int(); tps = ctypes.c_int()
    lib.aq_device_info(name, 128, ctypes.byref(sms), ctypes.byref(tps))
    return name.value.decode(), sms.value, tps.value


def match(lib, pkts, count):
    """pkts: ctypes Pkt array. Returns (list of rule indexes or -1, kernel milliseconds)."""
    out = (ctypes.c_int * count)()
    ms = ctypes.c_float(0)
    rc = lib.aq_match_timed(pkts, count, out, ctypes.byref(ms))
    if rc != 0:
        raise RuntimeError("matcher returned %d" % rc)
    return list(out), ms.value


def ip4(s):
    return int(ipaddress.ip_address(s))
AQUA_EOF_2
put service/aqua_service.py <<'AQUA_EOF_3'
#!/usr/bin/env python3
"""AQUA-FW verdict service. Runs on a GPU node (or anywhere with --backend cpu).
Receives batches of new-flow 5-tuples over UDP, evaluates every rule on the GPU, returns verdicts."""
import argparse, hashlib, hmac, os, signal, socket, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aqua_rules as ar

HDR = "!2sBBI"            # magic, type, count, seq
REQ = "!IIBHH"            # src, dst, proto, sport, dport
RSP = "!Bi"               # action (1 allow / 0 deny), rule index or -1
T_REQ, T_RSP, T_PING, T_PONG = 1, 2, 3, 4

ap = argparse.ArgumentParser()
ap.add_argument("--backend", choices=["gpu", "cpu", "cpumt"], default="gpu")
ap.add_argument("--lib", help="path to libaquamatch.so (default: next to this file)")
ap.add_argument("--rules", default="rules.yml")
ap.add_argument("--listen", default="0.0.0.0:9000")
a = ap.parse_args()

here = os.path.dirname(os.path.abspath(__file__))
lib_path = a.lib or os.path.join(here, "libaquamatch.so" if a.backend == "gpu" else "libaquamatch_cpu.so")
lib = ar.bind(lib_path)
state = {}


def load():
    arr, n, names, default = ar.load_rules(a.rules)
    if lib.aq_init(arr, n) != 0:
        raise SystemExit("aq_init failed")
    state.update(arr=arr, n=n, names=names, default=default, md5=hashlib.md5(open(a.rules, 'rb').read()).hexdigest())
    print("rules loaded: %d from %s (default %s)" % (n, a.rules, "allow" if default else "deny"), flush=True)


load()
signal.signal(signal.SIGHUP, lambda *_: load())
name, sms, tps = ar.device_info(lib)
print("backend=%s device=%s sms=%d threads_per_sm=%d resident_threads=%d" % (a.backend, name, sms, tps, sms * tps), flush=True)

host, _, port = a.listen.rpartition(":")
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((host or "0.0.0.0", int(port)))
print("listening on %s" % a.listen, flush=True)

KEYFILE = os.path.join(here, "..", "gpu.key")              # signed messages. With gpu.key.only beside it, unsigned questions get no verdict
KEY = bytes.fromhex(open(KEYFILE).read().strip()) if os.path.exists(KEYFILE) else b""
ONLY = os.path.exists(KEYFILE + ".only")
if ONLY and not KEY:
    raise SystemExit("gpu.key.only is there, but gpu.key is missing or empty")
print("signed messages: %s" % ("required" if ONLY else "accepted" if KEY else "off"), flush=True)


class Signed:
    """Answers are signed over the question's own random number, so an old or made-up answer never fits."""
    def __init__(self, nonce):
        self.nonce = nonce

    def sendto(self, d, peer):
        plain.sendto(b"AS" + self.nonce + d + hmac.new(KEY, b"R" + self.nonce + d, hashlib.sha256).digest()[:16], peer)


plain = sock
served, flows, t0 = 0, 0, time.time()
while True:
    data, peer = plain.recvfrom(65535)
    sock = plain
    try:
        if KEY and data[:2] == b"AS" and len(data) >= 26:
            nonce, inner = data[2:10], data[10:-16]
            if not hmac.compare_digest(hmac.new(KEY, b"Q" + nonce + inner, hashlib.sha256).digest()[:16], data[-16:]):
                continue
            data, sock = inner, Signed(nonce)
        elif ONLY:
            continue
        magic, typ, count, seq = struct.unpack_from(HDR, data, 0)
        if magic != b"AQ":
            continue
        if typ == T_PING:
            sock.sendto(struct.pack(HDR, b"AQ", T_PONG, 0, seq) + ("%s|%s" % (a.backend, state["md5"])).encode(), peer)
            continue
        if typ != T_REQ:
            continue
        pk = (ar.Pkt * max(count, 1))()
        off = struct.calcsize(HDR)
        for i in range(count):
            s, d, pr, sp, dp = struct.unpack_from(REQ, data, off); off += struct.calcsize(REQ)
            pk[i].src, pk[i].dst, pk[i].proto, pk[i].sport, pk[i].dport = s, d, pr, sp, dp
        idx, _ = ar.match(lib, pk, count)
        body = bytearray(struct.pack(HDR, b"AQ", T_RSP, count, seq))
        for i in idx:
            act = state["arr"][i].action if i >= 0 else state["default"]
            body += struct.pack(RSP, act, i)
        sock.sendto(bytes(body), peer)
        served += 1; flows += count
    except Exception as e:                      # never die on one bad datagram
        print("bad request from %s: %s" % (peer, e), flush=True)
    if time.time() - t0 > 30:
        print("last 30s: %d requests, %d flows" % (served, flows), flush=True)
        served, flows, t0 = 0, 0, time.time()
AQUA_EOF_3
put rules/rules.yml <<'AQUA_EOF_4'
# AQUA-FW policy. First match wins, top to bottom. Same intent as the static fw1 policy.
# Only NEW flows are evaluated; replies are handled by connection tracking on the firewall.
default: deny
rules:
  - { name: prod-icmp, src: 10.10.0.0/16, proto: icmp, action: allow }
  - { name: prod-web,  src: 10.10.0.0/16, proto: tcp,  dport: [80, 443], action: allow }
  - { name: prod-dns,  src: 10.10.0.0/16, proto: udp,  dport: 53, action: allow }
AQUA_EOF_4
put rules/sgt.yml <<'AQUA_EOF_SGTY'
# Security Group Tags for AQUA-FW. A new flow whose SOURCE has no tag is dropped before the GPU is asked.
# Tags come from RADIUS (AD login). The agent asks RADIUS on each host's behalf, using its address.
enabled: false
radius: { host: 172.20.20.52, port: 1812, secret: change-me-radius, user: labuser, password: change-me-lab, timeout_ms: 1500 }
lookup_nets: [10.10.0.0/16]        # only these addresses are looked up. Everything else counts as untagged.
ttl: 300                           # seconds a tag is remembered
tags: { 10: PROD, 20: DEV }
# First match wins. src and dst can be a tag number, any, or unknown (an address outside lookup_nets).
matrix:
  - { src: 20, dst: 10, action: deny }       # DEV may not reach PROD
  - { src: any, dst: any, action: allow }    # every other tagged flow continues to the IP rules
default: deny
AQUA_EOF_SGTY
put agent/radius_client.py <<'AQUA_EOF_RC'
"""Tiny RADIUS client (RFC 2865), standard library only. PAP login, Calling-Station-Id, Message-Authenticator,
and Cisco-AVPair reading for TrustSec security group tags (cts:security-group-tag=000a-00)."""
import hashlib, hmac, os, socket, struct

ACCESS_REQUEST, ACCESS_ACCEPT, ACCESS_REJECT = 1, 2, 3
A_USER, A_PASS, A_NAS_IP, A_VSA, A_CALLING, A_NAS_ID, A_MSGAUTH = 1, 2, 4, 26, 31, 32, 80


def _pap(password, secret, auth):
    pw = password.encode()
    if not pw or len(pw) % 16:
        pw += b"\0" * (16 - len(pw) % 16)
    out, prev = b"", auth
    for i in range(0, len(pw), 16):
        key = hashlib.md5(secret + prev).digest()
        blk = bytes(a ^ b for a, b in zip(pw[i:i + 16], key))
        out += blk
        prev = blk
    return out


def _attr(t, v):
    return struct.pack("!BB", t, len(v) + 2) + v


def build_request(user, password, secret, calling="", nas_ip="0.0.0.0", nas_id="aquafw", ident=None, auth=None):
    secret = secret.encode()
    auth = auth or os.urandom(16)
    ident = os.urandom(1)[0] if ident is None else ident
    attrs = _attr(A_USER, user.encode()) + _attr(A_PASS, _pap(password, secret, auth))
    attrs += _attr(A_NAS_IP, socket.inet_aton(nas_ip)) + _attr(A_NAS_ID, nas_id.encode())
    if calling:
        attrs += _attr(A_CALLING, calling.encode())
    attrs += _attr(A_MSGAUTH, b"\0" * 16)
    pkt = struct.pack("!BBH", ACCESS_REQUEST, ident, 20 + len(attrs)) + auth + attrs
    mac = hmac.new(secret, pkt, hashlib.md5).digest()
    pkt = pkt[:-16] + mac
    return pkt, ident, auth


def parse_attrs(data):
    out, i = [], 0
    while i + 2 <= len(data):
        t, l = data[i], data[i + 1]
        if l < 2 or i + l > len(data):
            break
        out.append((t, data[i + 2:i + l]))
        i += l
    return out


def cisco_avpairs(attrs):
    res = []
    for t, v in attrs:
        if t == A_VSA and len(v) >= 6 and struct.unpack("!I", v[:4])[0] == 9:
            for st, sv in parse_attrs(v[4:]):
                if st == 1:
                    res.append(sv.decode(errors="replace"))
    return res


def sgt_from_avpairs(pairs):
    """'cts:security-group-tag=000a-00' -> 10. None if there is no tag."""
    for p in pairs:
        p = p.strip()
        if p.lower().startswith("cts:security-group-tag="):
            try:
                return int(p.split("=", 1)[1].split("-")[0], 16)
            except ValueError:
                return None
    return None


def check_response(data, req_auth, secret):
    """Verify response authenticator and, if present, Message-Authenticator. Returns (code, attrs) or raises ValueError."""
    secret = secret.encode()
    if len(data) < 20:
        raise ValueError("short reply")
    code, ident, length = struct.unpack("!BBH", data[:4])
    if length > len(data) or length < 20:
        raise ValueError("bad length")
    data = data[:length]
    if hashlib.md5(data[:4] + req_auth + data[20:] + secret).digest() != data[4:20]:
        raise ValueError("bad response authenticator (wrong shared secret?)")
    attrs = parse_attrs(data[20:])
    for t, v in attrs:
        if t == A_MSGAUTH:
            zeroed = data[:20].replace(data[4:20], req_auth) + b"".join(
                _attr(tt, b"\0" * 16 if tt == A_MSGAUTH else vv) for tt, vv in attrs)
            if not hmac.compare_digest(hmac.new(secret, zeroed, hashlib.md5).digest(), v):
                raise ValueError("bad Message-Authenticator")
    return code, attrs


def authenticate(host, port, secret, user, password, calling="", nas_ip="0.0.0.0", timeout=1.5, retries=1):
    """-> dict(accepted, code, tag, avpairs). Raises OSError if the server never answers, ValueError on a bad reply."""
    pkt, ident, auth = build_request(user, password, secret, calling, nas_ip)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        last = None
        for _ in range(retries + 1):
            s.sendto(pkt, (host, port))
            try:
                while True:
                    data, _ = s.recvfrom(4096)
                    if len(data) >= 4 and data[1] == ident:
                        code, attrs = check_response(data, auth, secret)
                        pairs = cisco_avpairs(attrs)
                        return {"accepted": code == ACCESS_ACCEPT, "code": code, "avpairs": pairs, "tag": sgt_from_avpairs(pairs)}
            except socket.timeout as e:
                last = e
        raise last or socket.timeout()
    finally:
        s.close()
AQUA_EOF_RC
put agent/sgt.py <<'AQUA_EOF_SGTP'
"""Security Group Tag policy for the AQUA-FW agent.
Source IP -> SGT comes from RADIUS (Cisco-AVPair cts:security-group-tag=...). No tag on the source = drop.
Then a small tag-to-tag table decides allow or deny. Flows that pass go on to the normal IP rules (GPU)."""
import ipaddress, threading, time
import yaml


class Sgt:
    def __init__(self, path, resolver=None, clock=time.time):
        d = yaml.safe_load(open(path)) or {}
        self.enabled = bool(d.get("enabled", False))
        self.radius = d.get("radius") or {}
        self.nets = [ipaddress.ip_network(n, strict=False) for n in d.get("lookup_nets", [])]
        self.ttl, self.neg_ttl, self.err_ttl = float(d.get("ttl", 300)), float(d.get("neg_ttl", 30)), float(d.get("err_ttl", 3))
        self.names = {int(k): str(v) for k, v in (d.get("tags") or {}).items()}
        self.matrix = d.get("matrix") or []
        self.default = str(d.get("default", "deny")).lower()
        self.clock = clock
        self.cache = {}                                     # ip string -> (tag, expiry, source)
        self.lock = threading.Lock()
        self.stats = {"hit": 0, "radius_tag": 0, "radius_none": 0, "radius_error": 0}
        self.resolver = resolver or self._radius

    def _radius(self, ip):
        import radius_client as rc
        r = self.radius
        res = rc.authenticate(r["host"], int(r.get("port", 1812)), r["secret"], r.get("user", "labuser"), r.get("password", "change-me-lab"),
                              calling=ip, timeout=float(r.get("timeout_ms", 1500)) / 1000.0)
        return res["tag"] if res["accepted"] else None

    def in_scope(self, ip):
        a = ipaddress.ip_address(ip)
        return any(a in n for n in self.nets)

    def tag_of(self, ip):
        """-> int tag, 0 when there is none."""
        if not self.in_scope(ip):
            return 0
        now = self.clock()
        with self.lock:
            e = self.cache.get(ip)
            if e and e[1] > now:
                self.stats["hit"] += 1
                return e[0]
        try:
            t = self.resolver(ip)
        except (OSError, ValueError, KeyError):
            with self.lock:
                self.stats["radius_error"] += 1
                self.cache[ip] = (0, now + self.err_ttl, "error")
            return 0
        with self.lock:
            if t:
                self.stats["radius_tag"] += 1
                self.cache[ip] = (int(t), now + self.ttl, "radius")
            else:
                self.stats["radius_none"] += 1
                self.cache[ip] = (0, now + self.neg_ttl, "radius-none")
        return int(t or 0)

    @staticmethod
    def _m(v, tag):
        if v in (None, "any", "*"):
            return True
        if v in ("unknown", "none"):
            return tag == 0
        return int(v) == tag

    def check(self, src, dst):
        """-> (allow, rule name, src tag, dst tag)"""
        s = self.tag_of(src)
        if s == 0:
            return False, "no-sgt", 0, 0
        d = self.tag_of(dst)
        for i, r in enumerate(self.matrix):
            if self._m(r.get("src"), s) and self._m(r.get("dst"), d):
                ok = str(r.get("action", "deny")).lower() == "allow"
                return ok, "sgt-%s-%s" % (s, d if d else "ext"), s, d
        return self.default == "allow", "sgt-default", s, d

    def bindings(self):
        now = self.clock()
        with self.lock:
            return sorted(({"ip": ip, "tag": t, "name": self.names.get(t, ""), "source": src, "expires_in": int(exp - now)}
                           for ip, (t, exp, src) in self.cache.items() if exp > now), key=lambda b: b["ip"])
AQUA_EOF_SGTP
put agent/fw_guard.py <<'AQUA_EOF_GUARD'
#!/usr/bin/env python3
"""AQUA-FW guard. One per firewall, in that firewall's network namespace, next to the agent.
1. Runs conntrackd, which shares the state of open connections with the other firewall over eth3.
2. Watches the agent and both data ports. If the agent stops, or one port loses its cable, it takes the data ports down.
   The leaf and inet1 see the link drop and send everything to the other firewall.
State and drain switch: http://<firewall>:9807/  and  touch /run/drain (planned maintenance)."""
import http.server, json, os, signal, subprocess, sys, threading, time, urllib.request

IN, OUT, SYNC = "eth1", "eth2", "eth3"
LOCAL, PEER = os.environ["SYNC_LOCAL"], os.environ["SYNC_PEER"]
ROUTES = [r.strip() for r in os.environ.get("ROUTES", "").split(";") if r.strip()]     # a port that goes down loses its static routes
EVERY = float(os.environ.get("EVERY", "0.25"))
MISSES = int(os.environ.get("MISSES", "5"))
HOLD = float(os.environ.get("HOLD", "3"))                       # healthy this long before traffic comes back
DRAIN = "/run/drain"
GW = {IN: os.environ.get("GW_IN", ""), OUT: os.environ.get("GW_OUT", "")}      # neighbour behind each port
GW_MISSES = int(os.environ.get("GW_MISSES", "5"))
PEER_URL = os.environ.get("PEER_URL", "")
miss = {IN: 0, OUT: 0}
st = {"state": "starting", "changes": 0, "why": ""}

CONF = """Sync {
  Mode FTFW { DisableExternalCache yes
    StartupResync yes }
  UDP { IPv4_address %s
    IPv4_Destination_Address %s
    Port 3780
    Interface %s
    SndSocketBuffer 1249280
    RcvSocketBuffer 1249280
    Checksum on }
}
General {
  HashSize 8192
  HashLimit 65536
  LogFile off
  Syslog off
  LockFile /run/conntrackd.lock
  UNIX { Path /run/conntrackd.ctl }
  NetlinkBufferSize 2097152
  NetlinkBufferSizeMaxGrowth 8388608
  Filter From Kernelspace {
    Protocol Accept { TCP
      UDP
      ICMP }
    Address Ignore { IPv4_address 127.0.0.1
      IPv4_address 172.20.20.0/24
      IPv4_address 10.255.1.0/31 }
  }
}
"""


def log(m):
    print(time.strftime("%H:%M:%S ") + m, flush=True)


def ip(*a):
    r = subprocess.run(["ip"] + list(a), capture_output=True, text=True)
    return r.returncode == 0


def flags(dev):
    """(admin up, carrier) or None if the port is gone."""
    try:
        up = int(open("/sys/class/net/%s/flags" % dev).read(), 16) & 1
        return bool(up), bool(up) and open("/sys/class/net/%s/carrier" % dev).read().strip() == "1"
    except OSError:
        return None


saved = {}


def port(dev, up):
    f = flags(dev)
    if f is None or f[0] == up:
        return
    if not up:                                                  # keep what was added by hand or by fabric.sh
        r = subprocess.run(["ip", "-4", "route", "show", "dev", dev], capture_output=True, text=True).stdout
        saved[dev] = [l.replace(" linkdown", "").split() for l in r.splitlines() if " via " in l]
    ip("link", "set", dev, "up" if up else "down")
    if up:
        for r in saved.get(dev, []):
            ip("route", "replace", *r, "dev", dev)


def base_routes():
    for r in ROUTES:                                            # "<net> via <gw> dev <port>"
        w = r.split()
        f = flags(w[-1])
        if f and f[0]:
            ip("route", "replace", *w)


last = {"n": -1, "stuck": 0}


def agent_ok():
    """Answers, holds the kernel queue, and is not sitting on waiting packets."""
    try:
        n = int(urllib.request.urlopen("http://127.0.0.1:9806/healthz", timeout=0.4).read())
        q = [l.split() for l in open("/proc/net/netfilter/nfnetlink_queue") if l.split()[0] == "0"]
    except Exception:
        return False
    if not q:
        return False
    waiting = int(q[0][2]) > 0
    last["stuck"] = last["stuck"] + 1 if waiting and n == last["n"] else 0
    last["n"] = n
    return last["stuck"] < 3


def ping_loop(dev):
    """A switch port that is shut down, or a switch that hangs, can leave the link up. So ask the neighbour too."""
    while True:
        f = flags(dev)
        if not f or not f[1]:
            miss[dev] = 0                                       # no link: the link check deals with it
        elif subprocess.run(["ping", "-n", "-c1", "-W0.3", "-I", dev, GW[dev]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            miss[dev] = 0
        else:
            miss[dev] += 1
        time.sleep(0.5 if miss[dev] == 0 else 0.1)


def peer_active():
    try:
        return json.load(urllib.request.urlopen(PEER_URL, timeout=0.5))["state"] == "active"
    except Exception:
        return False


def silent(dev):
    """Neighbour gone. Only acts on it while the other firewall can take over, or once this one has stepped aside."""
    return bool(GW[dev]) and miss[dev] >= GW_MISSES and (st["state"] == "standby" or peer_active())


def setstate(s, why):
    if s != st["state"]:
        log("%s -> %s (%s)" % (st["state"], s, why)); st["changes"] += 1
    st["state"], st["why"] = s, why


def loop():
    bad, good_since, hold = 0, None, HOLD
    while True:
        ok = agent_ok()
        bad = 0 if ok else bad + 1
        drain = os.path.exists(DRAIN)
        i, o = flags(IN), flags(OUT)
        if drain or bad >= MISSES:
            port(IN, False); port(OUT, False); good_since, hold = None, HOLD
            setstate("standby", "drained by hand" if drain else "agent does not answer")
        elif i and i[0] and not i[1]:                           # inside cable lost: outside goes down too, inside stays up to see it return
            port(OUT, False); good_since, hold = None, 0; setstate("standby", "no link on " + IN)
        elif o and o[0] and not o[1]:
            port(IN, False); good_since, hold = None, 0; setstate("standby", "no link on " + OUT)
        elif silent(IN):
            port(OUT, False); good_since, hold = None, 0; setstate("standby", "no answer from %s on %s" % (GW[IN], IN))
        elif silent(OUT):
            port(IN, False); good_since, hold = None, 0; setstate("standby", "no answer from %s on %s" % (GW[OUT], OUT))
        elif i is None or o is None:
            good_since = None; setstate("standby", "a data port is missing")
        elif ok:
            if st["state"] in ("active", "starting") and i[0] and o[0]:
                setstate("active", "agent and both ports are fine")
            else:
                good_since = good_since or time.monotonic()
                if time.monotonic() - good_since >= hold:
                    port(OUT, True); port(IN, True); base_routes(); time.sleep(0.2)
                    i, o = flags(IN), flags(OUT)
                    if i[1] and o[1]:
                        setstate("active", "agent and both ports are fine")
        time.sleep(EVERY)


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/metrics":
            b = "# TYPE aqua_fw_active gauge\naqua_fw_active %d\n# TYPE aqua_fw_sync_up gauge\naqua_fw_sync_up %d\n# TYPE aqua_fw_changes_total counter\naqua_fw_changes_total %d\n" % (
                st["state"] == "active", ctd.poll() is None, st["changes"])
        else:
            b = json.dumps(dict(st, sync=ctd.poll() is None))
        b = b.encode()
        self.send_response(200); self.send_header("Content-Type", "text/plain; version=0.0.4" if self.path == "/metrics" else "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def log_message(self, *a):
        pass


def bye(*_):
    ctd.terminate(); sys.exit(0)


if __name__ == "__main__":
    open("/run/conntrackd.conf", "w").write(CONF % (LOCAL, PEER, SYNC))
    for f in ("/run/conntrackd.lock", "/run/conntrackd.ctl", DRAIN):
        if os.path.exists(f):
            os.remove(f)
    ctd = subprocess.Popen(["conntrackd", "-C", "/run/conntrackd.conf"])
    signal.signal(signal.SIGTERM, bye)
    threading.Thread(target=http.server.ThreadingHTTPServer(("0.0.0.0", 9807), H).serve_forever, daemon=True).start()
    for d in (IN, OUT):
        if GW[d]:
            threading.Thread(target=ping_loop, args=(d,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    ctd.wait()
    log("conntrackd stopped, leaving so Docker starts both again")
    sys.exit(1)
AQUA_EOF_GUARD
put agent/aqua_agent.py <<'AQUA_EOF_5'
#!/usr/bin/env python3
"""AQUA-FW inline agent. Runs as a sidecar in fw1's network namespace.
nftables sends the first packet of every NEW flow to NFQUEUE; this agent asks the GPU node for a verdict.
Allowed flows are then tracked by the kernel, so replies and later packets never come back here."""
import hashlib, hmac, http.server, os, socket, struct, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aqua_rules as ar
try:
    import sgt as sgtmod
except Exception:
    sgtmod = None

GPU_HOSTS = [h.strip() for h in (os.environ.get("GPU_HOSTS") or os.environ.get("GPU_HOST", "")).split(",") if h.strip()]
GPU_PORT = int(os.environ.get("GPU_PORT", "9000"))
TIMEOUT = float(os.environ.get("GPU_TIMEOUT_MS", "50")) / 1000.0
FAIL_MODE = os.environ.get("FAIL_MODE", "cpu")             # cpu = evaluate locally if the GPU is unreachable, drop = fail closed
RULES = os.environ.get("RULES", "/rules/rules.yml")
QUEUE = int(os.environ.get("QUEUE", "0"))
METRICS_PORT = int(os.environ.get("METRICS_PORT", "9806"))
NFT = os.environ.get("NFT_FILE", "/app/aqua.nft")
QUIET = os.environ.get("QUIET", "0") == "1"
SGT_FILE = os.environ.get("SGT", "/rules/sgt.yml")
sgt = None                                                 # Security Group Tags: no tag on the source = drop, before the GPU is asked
if sgtmod and os.path.exists(SGT_FILE):
    _s = sgtmod.Sgt(SGT_FILE)
    sgt = _s if _s.enabled else None

HDR, REQ, RSP = "!2sBBI", "!IIBHH", "!Bi"
T_REQ, T_RSP, T_PING, T_PONG = 1, 2, 3, 4

arr, nrules, names, default = ar.load_rules(RULES)
rules_md5 = hashlib.md5(open(RULES, "rb").read()).hexdigest()
cpu = ar.bind(os.environ.get("CPU_LIB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "libaquamatch_cpu.so")))
cpu.aq_init(arr, nrules)

M = {}                                                       # metric -> value
lock = threading.Lock()


def inc(key, v=1.0):
    with lock:
        M[key] = M.get(key, 0.0) + v


KEYFILE = os.environ.get("GPU_KEY", "/guard/gpu.key")        # there = every question and answer is signed, anything else is ignored
KEY = bytes.fromhex(open(KEYFILE).read().strip()) if os.path.exists(KEYFILE) else b""


def ask(sock, pkt):
    """Sends one question. Returns its random number, which the answer has to carry."""
    if not KEY:
        sock.send(pkt)
        return b""
    n = os.urandom(8)
    sock.send(b"AS" + n + pkt + hmac.new(KEY, b"Q" + n + pkt, hashlib.sha256).digest()[:16])
    return n


def opened(d, n):
    """The answer without its signature, or b"" when it isn't a real answer to this question."""
    if not KEY:
        return d
    if d[:2] == b"AS" and len(d) >= 26 and hmac.compare_digest(hmac.new(KEY, b"R" + d[2:10] + d[10:-16], hashlib.sha256).digest()[:16], d[-16:]):
        return d[10:-16] if d[2:10] == n else b""             # signed but for another question: a late answer
    inc("aqua_gpu_forged_total")
    return b""


class Gpu:
    """One GPU node. A node gets flows only while it answers AND has the same rules file as this agent."""
    PING_EVERY, PING_TIMEOUT = 1.0, 0.3
    DOWN_AFTER, UP_AFTER = 2, 2                              # misses in a row to leave, good pings in a row to come back

    def __init__(self, host):
        self.host, self.seq, self.up, self.why = host, 0, False, "not checked yet"
        self.miss = self.good = 0
        self.backend, self.rules_ok, self.lk = "?", False, threading.Lock()
        self.sock, self.psock = self._open(TIMEOUT), self._open(self.PING_TIMEOUT)      # verdicts and health checks never share a socket

    def _open(self, timeout):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.connect((self.host, GPU_PORT))
        return s

    def ping(self):
        """Returns (backend, rules md5) or None."""
        self.pseq = (getattr(self, "pseq", 0) + 1) & 0xFFFFFFFF
        try:
            n = ask(self.psock, struct.pack(HDR, b"AQ", T_PING, 0, self.pseq))
            end = time.monotonic() + self.PING_TIMEOUT
            while time.monotonic() < end:
                d = opened(self.psock.recv(512), n)
                if not d:
                    continue
                magic, typ, _, s = struct.unpack_from(HDR, d, 0)
                if magic == b"AQ" and typ == T_PONG and s == self.pseq:
                    b, _, h = d[struct.calcsize(HDR):].decode().partition("|")
                    return b, h
        except (OSError, struct.error, UnicodeDecodeError):
            pass
        return None

    def _set(self, up, why):
        if up != self.up or (not up and why != self.why):
            print("gpu %s: %s (%s)" % (self.host, "UP" if up else "DOWN", why), flush=True)
            if up != self.up:
                inc('aqua_gpu_node_changes_total{node="%s"}' % self.host)
        self.up, self.why = up, why

    def missed(self, why, now=False):
        with self.lk:
            self.good, self.miss = 0, self.miss + 1
            if now or self.miss >= self.DOWN_AFTER or not self.up:
                self._set(False, why)

    def check(self, first=False):
        r = self.ping()
        self.rules_ok = bool(r and r[1] == rules_md5)
        if r is None:
            return self.missed("no answer")
        if not self.rules_ok:
            return self.missed("different rules file, run rules-push", now=True)
        with self.lk:
            self.backend, self.miss, self.good = r[0], 0, self.good + 1
            if self.up or first or self.good >= self.UP_AFTER:
                self._set(True, "backend=%s, same rules file" % r[0])

    def watch(self):
        while True:
            time.sleep(self.PING_EVERY)
            try:
                self.check()
            except Exception as e:
                self.missed("check failed: %s" % e)

    def verdict(self, t):
        self.seq = (self.seq + 1) & 0xFFFFFFFF
        n = ask(self.sock, struct.pack(HDR, b"AQ", T_REQ, 1, self.seq) + struct.pack(REQ, *t))
        end = time.monotonic() + TIMEOUT
        while time.monotonic() < end:                       # skip stale replies from earlier timeouts
            d = opened(self.sock.recv(512), n)
            if not d:
                continue
            magic, typ, count, s = struct.unpack_from(HDR, d, 0)
            if magic == b"AQ" and typ == T_RSP and s == self.seq and count == 1:
                self.miss = 0
                return struct.unpack_from(RSP, d, struct.calcsize(HDR))
        raise socket.timeout("timed out")


gpus = []
turn = 0
handled = 0


def gpu_open():
    for h in GPU_HOSTS:
        g = Gpu(h); g.check(first=True); gpus.append(g)


def cpu_verdict(t):
    pk = (ar.Pkt * 1)()
    pk[0].src, pk[0].dst, pk[0].proto, pk[0].sport, pk[0].dport = t[0], t[1], t[2], t[3], t[4]
    idx, _ = ar.match(cpu, pk, 1)
    i = idx[0]
    return (arr[i].action if i >= 0 else default), i


def decide(t):
    """t = (src, dst, proto, sport, dport) -> (allow, rule index, via, seconds, gpu node)
    Active/active: healthy nodes take turns. If one misses, the same flow goes to the next node, then to the local CPU."""
    global turn
    t0 = time.monotonic()
    live = [g for g in gpus if g.up]
    turn += 1
    for i in range(len(live)):
        g = live[(turn + i) % len(live)]
        t1 = time.monotonic()
        try:
            act, idx = g.verdict(t)
        except (OSError, struct.error) as e:
            inc("aqua_gpu_errors_total"); inc('aqua_gpu_node_errors_total{node="%s"}' % g.host)
            g.missed("no verdict: %s" % e, now=isinstance(e, ConnectionRefusedError))
            continue
        rtt = time.monotonic() - t1
        inc("aqua_gpu_rtt_seconds_sum", rtt); inc("aqua_gpu_rtt_seconds_count")
        inc('aqua_gpu_node_verdicts_total{node="%s"}' % g.host); inc('aqua_gpu_node_rtt_seconds_sum{node="%s"}' % g.host, rtt)
        return act, idx, "gpu", time.monotonic() - t0, g.host
    if FAIL_MODE == "cpu" or not gpus:
        act, idx = cpu_verdict(t)
        return act, idx, "cpu", time.monotonic() - t0, ""
    return 0, -1, "fail-closed", time.monotonic() - t0, ""


def parse(p):
    """IPv4 payload -> (src, dst, proto, sport, dport) or None."""
    if len(p) < 20 or p[0] >> 4 != 4:
        return None
    ihl = (p[0] & 15) * 4
    if struct.unpack_from("!H", p, 6)[0] & 0x1FFF:
        return None                                         # non-first fragment, no ports to read
    proto = p[9]
    src, dst = struct.unpack_from("!II", p, 12)
    sport = dport = 0
    if proto in (6, 17) and len(p) >= ihl + 4:
        sport, dport = struct.unpack_from("!HH", p, ihl)
    return src, dst, proto, sport, dport


def ntoa(i):
    return socket.inet_ntoa(struct.pack("!I", i))


def handle(payload):
    t = parse(payload)
    if t is None:
        inc('aqua_decisions_total{action="deny",via="unparsed"}')
        return False
    sg = ""
    if sgt:
        s_ok, s_rule, s_tag, d_tag = sgt.check(ntoa(t[0]), ntoa(t[1]))
        sg = " sgt=%d>%d" % (s_tag, d_tag)
        if not s_ok:
            inc('aqua_decisions_total{action="deny",via="sgt"}')
            inc('aqua_rule_hits_total{rule="%s"}' % s_rule)
            if not QUIET:
                print("%s %-5s rule=%-10s %s:%d > %s:%d proto=%d via=sgt 0.00ms%s" % (
                    time.strftime("%H:%M:%S"), "DENY", s_rule, ntoa(t[0]), t[3], ntoa(t[1]), t[4], t[2], sg), flush=True)
            return False
    allow, idx, via, rtt, node = decide(t)
    rule = names[idx] if 0 <= idx < len(names) else "default"
    inc('aqua_decisions_total{action="%s",via="%s"}' % ("allow" if allow else "deny", via))
    inc('aqua_rule_hits_total{rule="%s"}' % rule)
    if not QUIET:
        print("%s %-5s rule=%-10s %s:%d > %s:%d proto=%d via=%s %.2fms%s%s" % (
            time.strftime("%H:%M:%S"), "ALLOW" if allow else "DENY", rule, ntoa(t[0]), t[3], ntoa(t[1]), t[4], t[2], via, rtt * 1e3, sg, " gpu=" + node if node else ""), flush=True)
    return bool(allow)


class Metrics(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/healthz":                          # the guard asks this twice a second
            body = b"%d" % handled
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        if self.path.startswith("/sgt"):
            import json
            doc = {"enabled": bool(sgt), "bindings": sgt.bindings() if sgt else [], "stats": sgt.stats if sgt else {},
                   "tags": {str(k): v for k, v in sgt.names.items()} if sgt else {}, "matrix": sgt.matrix if sgt else [],
                   "default": sgt.default if sgt else "deny", "lookup_nets": [str(n) for n in sgt.nets] if sgt else []}
            body = json.dumps(doc).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        with lock:
            lines = ["# TYPE aqua_decisions_total counter", "# TYPE aqua_rule_hits_total counter",
                     "# TYPE aqua_gpu_rtt_seconds summary", "# TYPE aqua_gpu_errors_total counter"]
            lines += ["%s %r" % (k, v) for k, v in sorted(M.items())]
        lines.append("aqua_gpu_up %d" % (1 if any(g.up for g in gpus) else 0))
        for g in gpus:
            lines.append('aqua_gpu_node_up{node="%s"} %d' % (g.host, g.up))
            lines.append('aqua_gpu_node_rules_ok{node="%s"} %d' % (g.host, g.rules_ok))
        lines.append("aqua_gpu_signed %d" % bool(KEY))
        lines.append("aqua_sgt_enabled %d" % (1 if sgt else 0))
        if sgt:
            lines += ['aqua_sgt_lookups_total{result="%s"} %d' % (k, v) for k, v in sorted(sgt.stats.items())]
        body = ("\n".join(lines) + "\n").encode()
        self.send_response(200); self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def log_message(self, *a):
        pass


def selftest():
    def pkt(src, dst, proto, sport, dport):
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 24, 1, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
        return ip + struct.pack("!HH", sport, dport)
    cases = [("10.10.10.11", "198.51.100.2", 6, 40000, 80, True), ("10.10.10.11", "198.51.100.2", 6, 40000, 8080, False),
             ("10.10.10.12", "198.51.100.2", 1, 0, 0, True), ("10.10.10.11", "8.8.8.8", 17, 5353, 53, True),
             ("198.51.100.2", "10.10.10.11", 6, 40000, 80, False), ("10.10.10.11", "198.51.100.2", 17, 5000, 123, False)]
    bad = 0
    for s, d, pr, sp, dp, want in cases:
        got = handle(pkt(s, d, pr, sp, dp)); bad += got != want
        print("  %s %s:%d>%s:%d proto %d" % ("ok  " if got == want else "FAIL", s, sp, d, dp, pr))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    gpu_open()
    if "--selftest" in sys.argv:
        selftest()
    print("sgt: %s" % ("ON, source must carry a tag (radius %s)" % sgt.radius.get("host") if sgt else "off"), flush=True)
    print("gpu messages: %s" % ("signed" if KEY else "not signed"), flush=True)
    print("agent: rules=%d md5=%s gpus=%s fail_mode=%s" % (nrules, rules_md5[:8], ",".join(GPU_HOSTS) or "none (local cpu only)", FAIL_MODE), flush=True)
    ok = [g.host for g in gpus if g.up]
    if ok:
        print("gpu service ok: %d of %d nodes active, same rules file" % (len(ok), len(gpus)), flush=True)
    else:
        print("WARNING: no GPU node is usable, using %s" % ("local CPU matching" if FAIL_MODE == "cpu" or not gpus else "fail-closed drops"), flush=True)
    for g in gpus:
        threading.Thread(target=g.watch, daemon=True).start()
    threading.Thread(target=lambda: http.server.ThreadingHTTPServer(("0.0.0.0", METRICS_PORT), Metrics).serve_forever(), daemon=True).start()

    from netfilterqueue import NetfilterQueue
    nfq = NetfilterQueue()

    def cb(pkt):
        global handled
        handled += 1
        try:
            ok = handle(pkt.get_payload())
        except Exception as e:                              # fail closed on any bug
            print("error:", e, flush=True); ok = False
        pkt.accept() if ok else pkt.drop()

    nfq.bind(QUEUE, cb, max_len=4096)
    if os.path.exists(NFT):
        subprocess.run(["nft", "-f", NFT], check=True)
        subprocess.run(["nft", "delete", "table", "inet", "corefw"], stderr=subprocess.DEVNULL)   # the static policy is replaced
        print("nftables: table inet aqua active, inet corefw removed. new flows go to queue %d" % QUEUE, flush=True)
    try:
        nfq.run()
    finally:
        nfq.unbind()
AQUA_EOF_5
put agent/aqua.nft <<'AQUA_EOF_6'
# AQUA-FW enforcement on fw1. Established traffic is fast-pathed by the kernel.
# New flows are queued to the agent. No "bypass" flag: if the agent dies, new flows are dropped (fail closed).
# Start clean in the same transaction, so an agent restart does not add a second copy of every rule.
add table inet aqua
delete table inet aqua
table inet aqua {
  # one source may open 200 new connections a second (400 at once). The rest is dropped before it reaches the agent
  # (written as a meter, because the older nft inside fw1 and fw2 crashes when it reads a set made by the agent's nft)
  counter flooded { }
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iifname "lo" accept
    ip protocol icmp accept
    tcp dport 22 ip saddr 172.20.20.0/24 accept
    tcp dport { 9806, 9807 } ip saddr 172.20.20.0/24 accept
    iifname "eth3" udp dport 3780 accept
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state invalid counter drop
    ct state established,related counter accept
    ct state new meter flood size 65535 { ip saddr timeout 10s limit rate over 200/second burst 400 packets } counter name flooded drop
    ct state new meta l4proto { tcp, udp, icmp } counter queue num 0
    counter drop
  }
}
AQUA_EOF_6
put agent/Dockerfile <<'AQUA_EOF_7'
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libnetfilter-queue-dev libnfnetlink-dev nftables iproute2 iputils-ping conntrack conntrackd tcpdump \
 && pip install --no-cache-dir NetfilterQueue pyyaml && rm -rf /var/lib/apt/lists/*
COPY aqua_rules.py aqua_agent.py fw_guard.py radius_client.py sgt.py aqua.nft aqua_match_cpu.c /app/
RUN gcc -O3 -march=x86-64-v2 -shared -fPIC -o /app/libaquamatch_cpu.so /app/aqua_match_cpu.c
WORKDIR /app
CMD ["python3", "/app/aqua_agent.py"]
AQUA_EOF_7
put bench/bench.py <<'AQUA_EOF_8'
#!/usr/bin/env python3
"""Matcher benchmark. Same rules, same packets, CPU linear scan vs GPU. Writes raw CSV, prints median / p95.
  bench.py verify                      GPU and CPU must give identical answers on random traffic
  bench.py noop                        harness overhead: time calls into an empty library (same call path as the sweep)
  bench.py sweep --backend gpu|cpu|cpumt   latency vs rule count and batch size (the 50k baseline and the n>p crossover)"""
import argparse, csv, ctypes, os, platform, random, socket, statistics, subprocess, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "service"))
import aqua_rules as ar

ap = argparse.ArgumentParser()
ap.add_argument("mode", choices=["verify", "sweep", "noop", "verifytss"])
ap.add_argument("--backend", choices=["gpu", "cpu", "cpumt", "tss", "tssmt"], default="gpu")
ap.add_argument("--libdir", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "service"))
ap.add_argument("--rules", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rules", "rules.yml"))
ap.add_argument("--sizes", default="100,1000,5000,10000,20000,30000,50000,100000,250000,500000,1000000")
ap.add_argument("--batches", default="1,64,1024")
ap.add_argument("--reps", type=int, default=30)
ap.add_argument("--warmup", type=int, default=5)
ap.add_argument("--out", default="bench_results.csv")
ap.add_argument("--ruleset", choices=["synth", "diverse"], default="synth", help="synth = one tuple of filler, packets hit the last rule; diverse = many tuples, packets hit random rules")
a = ap.parse_args()

real, nreal, _, _ = ar.load_rules(a.rules)
real_rows = [real[i] for i in range(nreal)]


def libpath(b):
    return os.path.join(a.libdir, {"gpu": "libaquamatch.so", "cpu": "libaquamatch_cpu.so", "cpumt": "libaquamatch_cpumt.so", "noop": "libaquamatch_noop.so", "tss": "libaquamatch_tss.so", "tssmt": "libaquamatch_tssmt.so"}[b])


def webpkts(count, rnd):
    pk = (ar.Pkt * count)()
    for i in range(count):                                   # matches the LAST real "web" rule: worst case for a linear scan
        pk[i].src, pk[i].dst, pk[i].proto, pk[i].sport, pk[i].dport = ar.ip4("10.10.10.11"), ar.ip4("198.51.100.2"), 6, rnd.randrange(1024, 65535), 80
    return pk


def randpkts(count, rnd):
    pk = (ar.Pkt * count)()
    for i in range(count):
        pk[i].src = ar.ip4("10.10.%d.%d" % (rnd.randrange(0, 3), rnd.randrange(1, 250))) if rnd.random() < .7 else rnd.getrandbits(32)
        pk[i].dst = rnd.getrandbits(32); pk[i].proto = rnd.choice([1, 6, 17]); pk[i].sport = rnd.getrandbits(16)
        pk[i].dport = rnd.choice([53, 80, 443, 8080, rnd.getrandbits(16)])
    return pk


def diversepkts(count, rnd, rules, nt):
    """each packet is drawn from inside a random rule, so it matches somewhere in the list (the first match may be an earlier overlapping rule)"""
    pk = (ar.Pkt * count)()
    for i in range(count):
        r = rules[rnd.randrange(nt)]
        pk[i].src = r.src_net | (rnd.getrandbits(32) & ~r.src_mask & 0xFFFFFFFF)
        pk[i].dst = r.dst_net | (rnd.getrandbits(32) & ~r.dst_mask & 0xFFFFFFFF)
        pk[i].proto = r.proto or rnd.choice((1, 6, 17)); pk[i].sport = rnd.getrandbits(16)
        pk[i].dport = rnd.randrange(r.dport_lo, r.dport_hi + 1)
    return pk


def sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception:
        return ""


if a.mode == "noop":
    lib = ar.bind(libpath("noop"))
    rnd = random.Random(1)
    newfile = not os.path.exists(a.out)
    f = open(a.out, "a", newline=""); w = csv.writer(f)
    if newfile:
        w.writerow(["time", "host", "backend", "device", "resident_threads_p", "n_rules", "batch", "rep", "wall_ms", "kernel_ms"])
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    print("harness overhead: wall time of ar.match() into an empty library (%d timed calls after %d warm-up)" % (a.reps, a.warmup))
    print("%-6s %10s %10s" % ("batch", "wall p50", "wall p95"))
    for b in [int(x) for x in a.batches.split(",")]:
        pk = webpkts(b, rnd); walls = []
        for r in range(a.warmup + a.reps):
            t0 = time.perf_counter(); ar.match(lib, pk, b); wall = (time.perf_counter() - t0) * 1e3
            if r >= a.warmup:
                walls.append(wall); w.writerow([stamp, socket.gethostname(), "noop", "empty library", 0, 0, b, r - a.warmup, "%.5f" % wall, "0.0000"])
        walls.sort()
        print("%-6d %8.2fus %8.2fus" % (b, statistics.median(walls) * 1e3, walls[int(len(walls) * .95) - 1 if len(walls) > 1 else 0] * 1e3))
    f.close(); print("raw data: %s" % a.out); sys.exit(0)

if a.mode == "verify":
    rnd = random.Random(7)
    g, c = ar.bind(libpath("gpu")), ar.bind(libpath("cpu"))
    m = ar.bind(libpath("cpumt")) if os.path.exists(libpath("cpumt")) else None
    bad = total = 0
    for n in (len(real_rows), 1000, 50000):
        rules, nt = ar.synthetic(n, real_rows) if n > len(real_rows) else (real, nreal)
        g.aq_init(rules, nt); c.aq_init(rules, nt)
        pk = randpkts(2000, rnd)
        gi, _ = ar.match(g, pk, 2000); ci, _ = ar.match(c, pk, 2000)
        d = sum(1 for x, y in zip(gi, ci) if x != y); bad += d; total += 2000
        print("n=%-6d packets=2000 differences=%d" % (nt, d))
        if m:                                                 # multithread CPU vs single-thread CPU, batch of 2000 and single packets
            m.aq_init(rules, nt)
            mi, _ = ar.match(m, pk, 2000)
            dm = sum(1 for x, y in zip(mi, ci) if x != y)
            for k in range(50):
                one = (ar.Pkt * 1)(); one[0] = pk[k]
                mi1, _ = ar.match(m, one, 1); dm += int(mi1[0] != ci[k])
            bad += dm; total += 2050
            print("n=%-6d cpumt vs cpu  differences=%d" % (nt, dm))
    print("VERIFY", "PASS" if bad == 0 else "FAIL (%d of %d differ)" % (bad, total))
    sys.exit(1 if bad else 0)

if a.mode == "verifytss":
    rnd = random.Random(11)
    c = ar.bind(libpath("cpu")); libs = [(b, ar.bind(libpath(b))) for b in ("tss", "tssmt")]
    bad = total = 0
    for kind, mk, n in (("synth", ar.synthetic, len(real_rows)), ("synth", ar.synthetic, 1000), ("synth", ar.synthetic, 50000),
                        ("diverse", ar.synthetic_diverse, 1000), ("diverse", ar.synthetic_diverse, 50000), ("diverse", ar.synthetic_diverse, 200000)):
        rules, nt = mk(n, real_rows) if n > len(real_rows) else (real, nreal)
        c.aq_init(rules, nt)
        sets = [randpkts(2000, rnd), diversepkts(2000, rnd, rules, nt)]
        ref = [ar.match(c, s, 2000)[0] for s in sets]
        for name, lib in libs:
            lib.aq_init(rules, nt); d = 0
            for s, rf in zip(sets, ref):
                d += sum(1 for x, y in zip(ar.match(lib, s, 2000)[0], rf) if x != y)
                for k in range(50):                                   # single-packet calls too
                    one = (ar.Pkt * 1)(); one[0] = s[k]; d += int(ar.match(lib, one, 1)[0][0] != rf[k])
            bad += d; total += 4100
            print("%-8s n=%-7d %-6s differences=%d" % (kind, nt, name, d))
    print("VERIFY TSS", "PASS" if bad == 0 else "FAIL (%d of %d differ)" % (bad, total))
    sys.exit(1 if bad else 0)

lib = ar.bind(libpath(a.backend))
dev, sms, tps = ar.device_info(lib)
p = sms * tps
meta = {"host": socket.gethostname(), "backend": a.backend, "device": dev, "resident_threads_p": p, "python": platform.python_version(),
        "cpu": sh("lscpu | grep 'Model name' | head -1 | cut -d: -f2").strip(),
        "gpu": sh("nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader"),
        "cuda": sh("nvcc --version | tail -1"), "time": time.strftime("%Y-%m-%d %H:%M:%S")}
print(meta)
newfile = not os.path.exists(a.out)
f = open(a.out, "a", newline=""); w = csv.writer(f)
if newfile:
    w.writerow(["time", "host", "backend", "device", "resident_threads_p", "n_rules", "batch", "rep", "wall_ms", "kernel_ms"])
rnd = random.Random(1)
print("%-9s %-6s %10s %10s %10s   (p = %d resident threads)" % ("rules", "batch", "wall p50", "wall p95", "kernel p50", p))
for n in [int(x) for x in a.sizes.split(",")]:
    rules, nt = (ar.synthetic_diverse if a.ruleset == "diverse" else ar.synthetic)(n, real_rows)
    t0 = time.perf_counter(); lib.aq_init(rules, nt); built = time.perf_counter() - t0
    extra = ""
    if hasattr(lib, "aq_tss_stats"):
        tn, tb = ctypes.c_int(), ctypes.c_long(); lib.aq_tss_stats(ctypes.byref(tn), ctypes.byref(tb))
        extra = ", %d tuples, %.1f MiB" % (tn.value, tb.value / 2**20)
    print("rules=%d  build %.2fs%s" % (nt, built, extra), flush=True)
    ref = None
    if a.ruleset == "diverse" and a.backend != "cpu":              # the single-thread linear scan is the reference for the answers
        ref = ar.bind(libpath("cpu")); ref.aq_init(rules, nt)
    for b in [int(x) for x in a.batches.split(",")]:
        expect = None
        if a.ruleset == "diverse":
            pk = diversepkts(b, rnd, rules, nt)
            expect = ar.match(ref, pk, b)[0] if ref else None
        else:
            pk = webpkts(b, rnd)
        want = nt - 3                                         # index of the web80 rule
        walls, kern = [], []
        reps = a.reps
        for r in range(a.warmup + reps):
            t0 = time.perf_counter()
            idx, kms = ar.match(lib, pk, b)
            wall = (time.perf_counter() - t0) * 1e3
            if a.ruleset == "diverse":
                if expect is not None and idx != expect:
                    sys.exit("WRONG ANSWER: n=%d batch=%d, %d of %d verdicts differ from the linear scan" % (nt, b, sum(1 for x, y in zip(idx, expect) if x != y), b))
            elif idx[0] != want:
                sys.exit("WRONG ANSWER: n=%d batch=%d got rule %d, expected %d" % (nt, b, idx[0], want))
            if r >= a.warmup:
                walls.append(wall); kern.append(kms); w.writerow([meta["time"], meta["host"], a.backend, dev, p, nt, b, r - a.warmup, "%.4f" % wall, "%.4f" % kms])
            if a.backend in ("cpu", "cpumt") and wall > 2000 and r >= 1:
                break                                         # a 2 s sample is enough, do not wait on 30 of them
        walls.sort()
        print("%-9d %-6d %9.3fms %9.3fms %9.3fms" % (nt, b, statistics.median(walls), walls[int(len(walls) * .95) - 1 if len(walls) > 1 else 0], statistics.median(kern)), flush=True)
f.close()
print("raw data: %s" % a.out)
AQUA_EOF_8

}

# ---------------------------------------------------------------- GPU node
gpu_install(){
  command -v nvidia-smi >/dev/null || die "nvidia-smi not found. Install the NVIDIA driver first (sudo ubuntu-drivers install, reboot), then rerun."
  nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader
  say "Packages"
  sudo apt-get update -qq
  sudo apt-get install -y -qq build-essential python3-yaml >/dev/null
  command -v nvcc >/dev/null || sudo apt-get install -y -qq nvidia-cuda-toolkit >/dev/null
  unpack
  local cc arch; cc=$(nvidia-smi --query-gpu=compute_cap --format=csv,noheader | head -1 | tr -d '.')
  arch="sm_${cc:-75}"
  say "Building CUDA library for $arch"
  ( cd "$AQ/service" && nvcc -O3 -arch="$arch" -Xcompiler -fPIC -shared -o libaquamatch.so ../cuda/aqua_match.cu \
      && gcc -O3 -shared -fPIC -o libaquamatch_cpu.so ../cpu/aqua_match_cpu.c \
      && gcc -O3 -fopenmp -shared -fPIC -o libaquamatch_cpumt.so ../cpu/aqua_match_cpu_mt.c )
  say "Self-check: GPU and CPU must give identical answers"
  python3 "$AQ/bench/bench.py" verify || die "GPU and CPU disagree. Do not use this build. Send me the output."
  say "Installing the service (port $GPU_PORT/udp)"
  sudo tee /etc/systemd/system/aquafw-gpu.service >/dev/null <<UNIT
[Unit]
Description=AQUA-FW GPU verdict service
After=network-online.target nvidia-persistenced.service
[Service]
User=$USER
ExecStart=/usr/bin/python3 $AQ/service/aqua_service.py --backend gpu --rules $AQ/rules/rules.yml --listen 0.0.0.0:$GPU_PORT
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
UNIT
  sudo systemctl daemon-reload && sudo systemctl enable --now aquafw-gpu
  if command -v ufw >/dev/null && sudo ufw status | grep -q active; then sudo ufw allow from 192.168.86.0/24 to any port "$GPU_PORT" proto udp; fi
  if command -v firewall-cmd >/dev/null && sudo firewall-cmd --state >/dev/null 2>&1; then sudo firewall-cmd --permanent --add-port="$GPU_PORT"/udp && sudo firewall-cmd --reload; fi
  sleep 1; gpu_status
  say "GPU node ready. Next, on the lab VM:  GPU_HOST=$(hostname -I | awk '{print $1}') ./aquafw.sh fw-install"
}
gpu_status(){ systemctl --no-pager status aquafw-gpu | sed -n 1,12p; }
gpu_logs(){ journalctl -u aquafw-gpu -n 40 --no-pager; }
gpu_stop(){ sudo systemctl disable --now aquafw-gpu; }

bench(){
  unpack                                              # refresh sources; an existing rules.yml is kept
  local mode="${1:-verify}"; shift || true
  [[ -f "$AQ/service/libaquamatch_cpu.so" ]] || ( cd "$AQ/service" && gcc -O3 -shared -fPIC -o libaquamatch_cpu.so ../cpu/aqua_match_cpu.c )
  [[ -f "$AQ/service/libaquamatch_cpumt.so" ]] || ( cd "$AQ/service" && gcc -O3 -fopenmp -shared -fPIC -o libaquamatch_cpumt.so ../cpu/aqua_match_cpu_mt.c ) || warn "could not build the multithread CPU library"
  case "$mode" in
    verify) python3 "$AQ/bench/bench.py" verify ;;
    noop) ( cd "$AQ/service" && gcc -O2 -shared -fPIC -o libaquamatch_noop.so ../cpu/aqua_noop.c ) && ( cd "$AQ" && python3 bench/bench.py noop --out "bench_results.csv" "$@" ) ;;
    membw) ( cd "$AQ/cpu" && gcc -O3 -march=native -fopenmp -o aqua_membw aqua_membw.c ) && ( cd "$AQ" && ./cpu/aqua_membw bench_results_membw.csv "$@" ) ;;
    cpu|cpumt|gpu) ( cd "$AQ" && python3 bench/bench.py sweep --backend "$mode" --out "bench_results.csv" "$@" ) ;;
    tss) bench_tss ;;
    *) die "bench verify | cpu | cpumt | gpu | noop | membw | tss  (extra args go to bench.py, e.g. --sizes 50000 --batches 1,1024)" ;;
  esac
}

# One command for the tuple space search comparison:  ./aquafw.sh bench tss
# Builds the TSS libraries, checks them against the linear scan, then writes two files in ~/aquafw:
#   bench_results_tss.csv      TSS on the original rule set (the one used for every other number in the paper)
#   bench_results_diverse.csv  a second rule set with many tuples and packets that hit rules anywhere in the list:
#                              TSS single and multi thread, the linear scans and the GPU, all on the same rules and traffic
# TSS_SIZES="1000,50000,250000" shortens it. Takes roughly 15 to 25 minutes with the default sizes.
bench_tss(){
  local sizes="${TSS_SIZES:-1000,10000,50000,100000,250000,500000,1000000}" b
  ( cd "$AQ/service" && gcc -O3 -shared -fPIC -o libaquamatch_tss.so ../cpu/aqua_tss.c \
      && gcc -O3 -fopenmp -shared -fPIC -o libaquamatch_tssmt.so ../cpu/aqua_tss.c ) || die "could not build the tuple space search libraries"
  say "Check: tuple space search must give the same verdicts as the linear scan"
  ( cd "$AQ" && python3 bench/bench.py verifytss ) || die "tuple space search disagrees with the linear scan. Do not use these numbers. Send me the output."
  say "1/2  Original rule set, sizes $sizes"
  for b in tss tssmt; do
    ( cd "$AQ" && python3 bench/bench.py sweep --backend "$b" --sizes "$sizes" --batches 1,64,1024 --out bench_results_tss.csv )
  done
  say "2/2  Diverse rule set, sizes $sizes"
  for b in tss tssmt cpu cpumt gpu; do
    ( cd "$AQ" && python3 bench/bench.py sweep --backend "$b" --ruleset diverse --sizes "$sizes" --batches 1,64,1024 --out bench_results_diverse.csv )
  done
  say "Done. Send me ~/aquafw/bench_results_tss.csv and ~/aquafw/bench_results_diverse.csv"
}

# ---------------------------------------------------------------- lab VM
need_lab(){ "${D[@]}" ps --format '{{.Names}}' | grep -q "^$FW$" || die "$FW is not running. Bring the lab up first (./lab.sh up)."; }

fw_install(){
  need_lab
  AQ="$LAB_HOME/aquafw"; unpack
  say "Checking the GPU service at $GPU_HOSTS (port $GPU_PORT)"
  local h; for h in ${GPU_HOSTS//,/ }; do python3 - "$h" "$GPU_PORT" "$LAB_HOME/fabric/data/guard/gpu.key" <<'PY' 2>/dev/null || warn "No answer from $h. Install proceeds. The agent uses the other node, or local CPU matching, until it comes up."
import hashlib, hmac, os, socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5)
q = struct.pack("!2sBBI", b"AQ", 3, 0, 0); k = sys.argv[3]; n = os.urandom(8)
k = bytes.fromhex(open(k).read().strip()) if os.path.exists(k) else b""
s.sendto(b"AS" + n + q + hmac.new(k, b"Q" + n + q, hashlib.sha256).digest()[:16] if k else q, (sys.argv[1], int(sys.argv[2])))
d = s.recv(200); print(sys.argv[1], "answered:", (d[18:-16] if k else d[8:]).decode())
PY
  done
  say "Building the agent image (lab-aquafw:1.0)"
  local ctx="$AQ/build"; rm -rf "$ctx"; mkdir -p "$ctx"
  cp "$AQ/agent/"{aqua_agent.py,fw_guard.py,radius_client.py,sgt.py,aqua.nft,Dockerfile} "$AQ/service/aqua_rules.py" "$AQ/cpu/aqua_match_cpu.c" "$ctx/"
  "${D[@]}" build -q -t lab-aquafw:1.0 "$ctx" >/dev/null
  fw_start
}

# ---- two firewalls, both active: fw1 behind leaf1, fw2 behind leaf2. Without an fw2 in the lab everything works as with one.
fws(){ echo fw1; if "${D[@]}" ps --format '{{.Names}}' | grep -qx clab-lab-fw2; then echo fw2; fi; }
two_fw(){ [[ $(fws | wc -l) -eq 2 ]]; }
agent_of(){ [[ $1 == fw1 ]] && echo aquafw-agent || echo aquafw-agent2; }
guard_of(){ [[ $1 == fw1 ]] && echo aquafw-guard || echo aquafw-guard2; }
other_of(){ [[ $1 == fw1 ]] && echo fw2 || echo fw1; }
guard_state(){ curl -s -m2 "http://$([[ $1 == fw1 ]] && echo 172.20.20.31 || echo 172.20.20.33):9807/" 2>/dev/null | sed -n 's/.*"state": "\([a-z]*\)".*/\1/p' || true; }
wait_active(){ local t=$((SECONDS+25)); while ((SECONDS<t)); do [[ "$(guard_state "$1")" == active ]] && return 0; sleep 0.5; done; return 1; }
drain(){ # move traffic to the other firewall first, but only if that one is working
  if two_fw && [[ "$(guard_state "$(other_of "$1")")" == active && "$(guard_state "$1")" == active ]]; then "${D[@]}" exec "$(guard_of "$1")" touch /run/drain && sleep 1.5; fi; }

fw_paths(){ # addresses and return paths for two firewalls. Safe to repeat
  two_fw || return 0
  "${D[@]}" exec clab-lab-fw1 ip addr replace 10.255.1.0/31 dev eth3
  local f; for f in fw1 fw2; do "${D[@]}" exec "clab-lab-$f" sh -c 'ip link set eth3 up; echo 1 > /proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal; for i in all default eth1 eth2; do echo 0 > /proc/sys/net/ipv4/conf/$i/rp_filter; done'; done   # liberal: a flow that comes back to this firewall has moved on meanwhile
  # inet1 answers through the firewall a connection came from, and uses the other one when that link is down
  "${D[@]}" exec -i clab-lab-inet1 sh -s <<'PATHS'
for f in all default eth1 eth2; do echo 0 > /proc/sys/net/ipv4/conf/$f/rp_filter; echo 1 > /proc/sys/net/ipv4/conf/$f/ignore_routes_with_linkdown; done
ip addr replace 198.51.100.2/32 dev lo; ip addr replace 198.51.100.6/30 dev eth2
ip route replace default nexthop via 198.51.100.1 dev eth1 nexthop via 198.51.100.5 dev eth2
ip route replace default via 198.51.100.1 dev eth1 table 101; ip route replace default via 198.51.100.5 dev eth2 table 102
for n in 1 2; do ip rule del fwmark $n table 10$n 2>/dev/null; ip rule add fwmark $n table 10$n; done
nft -f - <<'N'
add table ip retpath
delete table ip retpath
table ip retpath {
  chain pre { type filter hook prerouting priority mangle; iifname "eth1" ct mark set 1; iifname "eth2" ct mark set 2; }
  chain out { type route hook output priority mangle; ct mark != 0 meta mark set ct mark; }
}
N
PATHS
}

fw_start(){
  need_lab; fw_paths
  local f
  for f in $(fws); do
    drain "$f"
    "${D[@]}" rm -f "$(agent_of $f)" >/dev/null 2>&1 || true
    say "Starting the agent inside $f's network namespace (static corefw policy is replaced)"
    local k=(); [[ -f "$LAB_HOME/fabric/data/guard/signed" ]] && k=(-v "$LAB_HOME/fabric/data/guard/gpu.key:/guard/gpu.key:ro")   # see fabric/guard.sh
    "${D[@]}" run -d --name "$(agent_of $f)" --restart unless-stopped --network "container:clab-lab-$f" "${k[@]}" \
        --cap-add NET_ADMIN --cap-add NET_RAW \
        -e GPU_HOSTS="$GPU_HOSTS" -e GPU_PORT="$GPU_PORT" -e FAIL_MODE="$FAIL_MODE" \
        -v "$LAB_HOME/aquafw/rules:/rules:ro" lab-aquafw:1.0 >/dev/null
    sleep 3; "${D[@]}" logs --tail=40 "$(agent_of $f)" 2>&1 | sed -n 1,7p
    if two_fw; then
      local l=10.255.1.0 p=10.255.1.1 r="10.10.0.0/16 via 10.255.0.0 dev eth1" gi=10.255.0.0 go=198.51.100.2 pu=172.20.20.33
      [[ $f == fw2 ]] && { gi=10.255.0.2; go=198.51.100.6; pu=172.20.20.31; l=10.255.1.1; p=10.255.1.0; r="10.10.0.0/16 via 10.255.0.2 dev eth1;198.51.100.2/32 via 198.51.100.6 dev eth2"; }
      "${D[@]}" rm -f "$(guard_of $f)" >/dev/null 2>&1 || true
      "${D[@]}" run -d --name "$(guard_of $f)" --restart unless-stopped --network "container:clab-lab-$f" --cap-add NET_ADMIN --cap-add NET_RAW \
        -e GW_IN=$gi -e GW_OUT=$go -e PEER_URL="http://$pu:9807/" -e SYNC_LOCAL=$l -e SYNC_PEER=$p -e ROUTES="$r" lab-aquafw:1.0 python3 /app/fw_guard.py >/dev/null
      if wait_active "$f"; then say "$f is active"; else warn "$f did not become active: $("${D[@]}" logs --tail=3 "$(guard_of $f)" 2>&1 | tail -1)"; fi
    fi
  done
  say "AQUA-FW is in line on $(fws | paste -sd' '). Test it:  ./aquafw.sh fw-test"
}

fw_roll(){ # restart the agents, one firewall at a time
  need_lab; local f rc=0
  for f in $(fws); do
    drain "$f"
    "${D[@]}" restart -t 1 "$(agent_of $f)" >/dev/null || rc=1
    if two_fw; then sleep 1; "${D[@]}" exec "$(guard_of $f)" rm -f /run/drain || true; wait_active "$f" || { warn "$f did not become active again, so the other one keeps its old agent"; return 1; }; fi
  done
  return $rc
}

fw_stop(){
  need_lab
  say "Back to the static nftables policy"
  local f; for f in $(fws); do
    "${D[@]}" rm -f "$(guard_of $f)" "$(agent_of $f)" >/dev/null 2>&1 || true
    "${D[@]}" exec "clab-lab-$f" sh -c 'ip link set eth1 up; ip link set eth2 up; nft delete table inet aqua 2>/dev/null; nft -f /etc/nftables.conf'
    if [[ $f == fw2 ]]; then "${D[@]}" exec clab-lab-fw2 sh -c 'ip route replace 10.10.0.0/16 via 10.255.0.2 dev eth1; ip route replace 198.51.100.2/32 via 198.51.100.6 dev eth2'
    else "${D[@]}" exec clab-lab-fw1 ip route replace 10.10.0.0/16 via 10.255.0.0 dev eth1; fi
  done
  say "$(fws | paste -sd' ') runs the static corefw policy again"
}

fw_logs(){ local f; for f in $(fws); do two_fw && echo "-- $f"; "${D[@]}" logs --tail=${1:-40} "$(agent_of $f)" 2>&1; done; }

fw_status(){
  local f; for f in $(fws); do
    "${D[@]}" ps --filter "name=^$(agent_of $f)$" --format '{{.Names}}  {{.Status}}'
    if two_fw; then echo "$f is $(guard_state "$f")"; fi
    say "Active policy on $f:"; "${D[@]}" exec "clab-lab-$f" nft list tables
    say "Decisions so far on $f:"; "${D[@]}" exec "$(agent_of $f)" python3 -c "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:9806/metrics').read().decode())" 2>/dev/null | grep -v '^#' || true
  done
}

fw_test(){
  need_lab
  local pass=0 fail=0 f
  t(){ local want="$1" name="$2"; shift 2; if "$@" >/dev/null 2>&1; then got=pass; else got=fail; fi
       if [[ $got == "$want" ]]; then echo "  ${G}ok${N}    $name"; pass=$((pass+1)); else echo "  ${R}FAIL${N}  $name (expected $want)"; fail=$((fail+1)); fi; }
  say "Traffic through AQUA-FW"
  t pass "host1 -> inet1 ping"                 "${D[@]}" exec clab-lab-host1 ping -c2 -W2 198.51.100.2
  t pass "host2 -> inet1 web :80"              "${D[@]}" exec clab-lab-host2 curl -sf -m4 http://198.51.100.2/
  t fail "host1 -> inet1 :8080 must be blocked" "${D[@]}" exec clab-lab-host1 curl -sf -m3 http://198.51.100.2:8080/
  t fail "inet1 -> host1 must be blocked"       "${D[@]}" exec clab-lab-inet1 ping -c1 -W2 10.10.10.11
  if two_fw; then for f in fw1 fw2; do t pass "$f is active" test "$(guard_state $f)" = active; done; fi
  echo; say "What the agents decided"; fw_logs 8
  echo; say "Firewall counters (established flows never reach the agent)"; for f in $(fws); do echo "  $f"; "${D[@]}" exec "clab-lab-$f" nft list chain inet aqua forward | sed 's/^/    /'; done
  echo; echo "  passed $pass, failed $fail"; [[ $fail -eq 0 ]]
}

rules_push(){
  [[ -n "${GPU_USER:-}" ]] || die "Set GPU_USER (your login on the GPU node)."
  need_lab
  local h good=0
  for h in ${GPU_HOSTS//,/ }; do
    if scp -o ConnectTimeout=6 "$LAB_HOME/aquafw/rules/rules.yml" "$GPU_USER@$h:aquafw/rules/rules.yml" && ssh -o ConnectTimeout=6 "$GPU_USER@$h" 'sudo systemctl restart aquafw-gpu'; then good=$((good+1))
    else warn "$h did not take the rules. The agent leaves it out until it has them: run rules-push again when it is back."; fi
  done
  [[ $good -gt 0 ]] || die "No GPU node took the rules. The agent keeps the old ones."
  fw_roll
  say "Rules copied to $good GPU node(s), agents restarted one at a time. The agent log should say 'same rules file'."; sleep 3; fw_logs | grep -i "rules\|gpu service" | tail -5
}

sgt_set(){   # on|off
  need_lab
  local f="$LAB_HOME/aquafw/rules/sgt.yml"; [[ -f "$f" ]] || die "No $f yet. Run ./aquafw.sh fw-install first."
  sed -i "s/^enabled:.*/enabled: $1/" "$f"
  fw_roll || true
  say "SGT enforcement is $1. Agent restarted."
}

metrics_on(){
  local f="$LAB_HOME/telemetry/prometheus/prometheus.yml" t='"172.20.20.31:9806"' g='"172.20.20.31:9807"'
  [[ -f "$f" ]] || die "$f not found. Start the telemetry stack first (./telemetry.sh start)."
  if two_fw; then t="$t, \"172.20.20.33:9806\""; g="$g, \"172.20.20.33:9807\""; fi
  python3 - "$f" "$t" "$(two_fw && echo "$g" || true)" <<'PY'
import re,sys
p,t,g=sys.argv[1:]; s=open(p).read()
s=re.sub(r"\n*  - job_name: aqua_(agent|guard)\n    static_configs:\n      - targets: \[[^\]]*\]\n?","\n",s).rstrip("\n")+"\n"
for n,x in (("agent",t),("guard",g)):
    if x: s+="\n  - job_name: aqua_%s\n    static_configs:\n      - targets: [%s]\n"%(n,x)
open(p,"w").write(s)
PY
  "${D[@]}" restart lab-prometheus >/dev/null; say "Prometheus scrapes $(fws | paste -sd' '): aqua_decisions_total, aqua_gpu_node_up, aqua_fw_active and more"
}

case "${1:-help}" in
  gpu-install) gpu_install ;;  gpu-status) gpu_status ;;  gpu-logs) gpu_logs ;;  gpu-stop) gpu_stop ;;
  bench) shift; bench "$@" ;;
  fw-install) fw_install ;;  fw-start) fw_start ;;  fw-roll) fw_roll ;;  fw-paths) fw_paths ;;  fw-stop) fw_stop ;;  fw-status) fw_status ;;  fw-logs) fw_logs ;;  fw-test) fw_test ;;
  rules-push) rules_push ;;  metrics-on) metrics_on ;;
  sgt-on) sgt_set true ;;  sgt-off) sgt_set false ;;
  *) sed -n '2,24p' "$0" ;;
esac
