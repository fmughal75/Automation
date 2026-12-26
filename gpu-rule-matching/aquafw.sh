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
#   GPU_USER=<user> GPU_NODE=2 ./aquafw.sh rules-push    copy rules.yml to the GPU node and restart both ends
#   ./aquafw.sh metrics-on         add the agent to Prometheus (needs telemetry.sh stack)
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
GPU_HOST="${GPU_HOST:-$_gpu_default}"
GPU_PORT="${GPU_PORT:-9000}"
FAIL_MODE="${FAIL_MODE:-cpu}"
LAB_HOME="${LAB_HOME:-$HOME/lab}"
FW="clab-lab-fw1"
if command -v docker >/dev/null 2>&1; then if docker info >/dev/null 2>&1; then D=(docker); else D=(sudo docker); fi; fi

put(){ local f="$AQ/$1"; mkdir -p "$(dirname "$f")"
  if [[ "$1" == rules/rules.yml && -f "$f" ]]; then cat >/dev/null; else cat > "$f"; fi; }   # keep an edited rules file on re-unpack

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
import argparse, hashlib, os, signal, socket, struct, sys, time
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

served, flows, t0 = 0, 0, time.time()
while True:
    data, peer = sock.recvfrom(65535)
    try:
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
put agent/aqua_agent.py <<'AQUA_EOF_5'
#!/usr/bin/env python3
"""AQUA-FW inline agent. Runs as a sidecar in fw1's network namespace.
nftables sends the first packet of every NEW flow to NFQUEUE; this agent asks the GPU node for a verdict.
Allowed flows are then tracked by the kernel, so replies and later packets never come back here."""
import hashlib, http.server, os, socket, struct, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aqua_rules as ar

GPU_HOST = os.environ.get("GPU_HOST", "")
GPU_PORT = int(os.environ.get("GPU_PORT", "9000"))
TIMEOUT = float(os.environ.get("GPU_TIMEOUT_MS", "50")) / 1000.0
FAIL_MODE = os.environ.get("FAIL_MODE", "cpu")             # cpu = evaluate locally if the GPU is unreachable, drop = fail closed
RULES = os.environ.get("RULES", "/rules/rules.yml")
QUEUE = int(os.environ.get("QUEUE", "0"))
METRICS_PORT = int(os.environ.get("METRICS_PORT", "9806"))
NFT = os.environ.get("NFT_FILE", "/app/aqua.nft")
QUIET = os.environ.get("QUIET", "0") == "1"

HDR, REQ, RSP = "!2sBBI", "!IIBHH", "!Bi"
T_REQ, T_RSP, T_PING, T_PONG = 1, 2, 3, 4

arr, nrules, names, default = ar.load_rules(RULES)
rules_md5 = hashlib.md5(open(RULES, "rb").read()).hexdigest()
cpu = ar.bind(os.environ.get("CPU_LIB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "libaquamatch_cpu.so")))
cpu.aq_init(arr, nrules)

sock = None
seq = 0
M = {}                                                       # metric -> value
lock = threading.Lock()


def inc(key, v=1.0):
    with lock:
        M[key] = M.get(key, 0.0) + v


def gpu_open():
    global sock
    if not GPU_HOST:
        return
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(TIMEOUT)
    sock.connect((GPU_HOST, GPU_PORT))


def gpu_ping():
    """Returns (backend, rules md5) or None."""
    if not sock:
        return None
    try:
        sock.send(struct.pack(HDR, b"AQ", T_PING, 0, 0))
        d = sock.recv(512)
        if d[:2] == b"AQ" and d[2] == T_PONG:
            b, _, h = d[struct.calcsize(HDR):].decode().partition("|")
            return b, h
    except OSError:
        pass
    return None


def gpu_verdict(t):
    global seq
    seq = (seq + 1) & 0xFFFFFFFF
    sock.send(struct.pack(HDR, b"AQ", T_REQ, 1, seq) + struct.pack(REQ, *t))
    end = time.time() + TIMEOUT
    while time.time() < end:                                # skip stale replies from earlier timeouts
        d = sock.recv(512)
        magic, typ, count, s = struct.unpack_from(HDR, d, 0)
        if magic == b"AQ" and typ == T_RSP and s == seq and count == 1:
            act, idx = struct.unpack_from(RSP, d, struct.calcsize(HDR))
            return act, idx
    raise socket.timeout()


def cpu_verdict(t):
    pk = (ar.Pkt * 1)()
    pk[0].src, pk[0].dst, pk[0].proto, pk[0].sport, pk[0].dport = t[0], t[1], t[2], t[3], t[4]
    idx, _ = ar.match(cpu, pk, 1)
    i = idx[0]
    return (arr[i].action if i >= 0 else default), i


def decide(t):
    """t = (src, dst, proto, sport, dport) -> (allow, rule index, via)"""
    t0 = time.time()
    if sock:
        try:
            act, idx = gpu_verdict(t)
            rtt = time.time() - t0
            inc("aqua_gpu_rtt_seconds_sum", rtt); inc("aqua_gpu_rtt_seconds_count")
            return act, idx, "gpu", rtt
        except OSError:
            inc("aqua_gpu_errors_total")
    if FAIL_MODE == "cpu" or not sock:
        act, idx = cpu_verdict(t)
        return act, idx, "cpu", time.time() - t0
    return 0, -1, "fail-closed", time.time() - t0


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
    allow, idx, via, rtt = decide(t)
    rule = names[idx] if 0 <= idx < len(names) else "default"
    inc('aqua_decisions_total{action="%s",via="%s"}' % ("allow" if allow else "deny", via))
    inc('aqua_rule_hits_total{rule="%s"}' % rule)
    if not QUIET:
        print("%s %-5s rule=%-10s %s:%d > %s:%d proto=%d via=%s %.2fms" % (
            time.strftime("%H:%M:%S"), "ALLOW" if allow else "DENY", rule, ntoa(t[0]), t[3], ntoa(t[1]), t[4], t[2], via, rtt * 1e3), flush=True)
    return bool(allow)


class Metrics(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with lock:
            lines = ["# TYPE aqua_decisions_total counter", "# TYPE aqua_rule_hits_total counter",
                     "# TYPE aqua_gpu_rtt_seconds summary", "# TYPE aqua_gpu_errors_total counter"]
            lines += ["%s %r" % (k, v) for k, v in sorted(M.items())]
        lines.append("aqua_gpu_up %d" % (1 if gpu_ping() else 0))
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
    st = gpu_ping()
    print("agent: rules=%d md5=%s gpu=%s fail_mode=%s" % (nrules, rules_md5[:8], "%s:%d" % (GPU_HOST, GPU_PORT) if GPU_HOST else "none (local cpu only)", FAIL_MODE), flush=True)
    if st is None:
        print("WARNING: GPU service not answering, using %s" % ("local CPU matching" if FAIL_MODE == "cpu" else "fail-closed drops"), flush=True)
    elif st[1] != rules_md5:
        print("WARNING: rules file on the GPU node differs from this one (%s vs %s). Copy rules.yml and restart both." % (st[1][:8], rules_md5[:8]), flush=True)
    else:
        print("gpu service ok: backend=%s, same rules file" % st[0], flush=True)
    threading.Thread(target=lambda: http.server.ThreadingHTTPServer(("0.0.0.0", METRICS_PORT), Metrics).serve_forever(), daemon=True).start()

    from netfilterqueue import NetfilterQueue
    nfq = NetfilterQueue()

    def cb(pkt):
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
table inet aqua {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iifname "lo" accept
    ip protocol icmp accept
    tcp dport 22 ip saddr 172.20.20.0/24 accept
    tcp dport 9806 ip saddr 172.20.20.0/24 accept
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state invalid counter drop
    ct state established,related counter accept
    ct state new meta l4proto { tcp, udp, icmp } counter queue num 0
    counter drop
  }
}
AQUA_EOF_6
put agent/Dockerfile <<'AQUA_EOF_7'
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libnetfilter-queue-dev libnfnetlink-dev nftables iproute2 iputils-ping conntrack tcpdump \
 && pip install --no-cache-dir NetfilterQueue pyyaml && rm -rf /var/lib/apt/lists/*
COPY aqua_rules.py aqua_agent.py aqua.nft aqua_match_cpu.c /app/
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
  say "Checking the GPU service at $GPU_HOST:$GPU_PORT"
  python3 - "$GPU_HOST" "$GPU_PORT" <<'PY' || warn "No answer from the GPU node. Install proceeds, the agent will use local CPU matching until it comes up."
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5)
s.sendto(struct.pack("!2sBBI", b"AQ", 3, 0, 0), (sys.argv[1], int(sys.argv[2])))
print("GPU service answered:", s.recv(200)[8:].decode())
PY
  say "Building the agent image (lab-aquafw:1.0)"
  local ctx="$AQ/build"; rm -rf "$ctx"; mkdir -p "$ctx"
  cp "$AQ/agent/"{aqua_agent.py,aqua.nft,Dockerfile} "$AQ/service/aqua_rules.py" "$AQ/cpu/aqua_match_cpu.c" "$ctx/"
  "${D[@]}" build -q -t lab-aquafw:1.0 "$ctx" >/dev/null
  fw_start
}

fw_start(){
  need_lab
  "${D[@]}" rm -f aquafw-agent >/dev/null 2>&1 || true
  say "Starting the agent inside fw1's network namespace (static corefw policy is replaced)"
  "${D[@]}" run -d --name aquafw-agent --restart unless-stopped --network "container:$FW" \
      --cap-add NET_ADMIN --cap-add NET_RAW \
      -e GPU_HOST="$GPU_HOST" -e GPU_PORT="$GPU_PORT" -e FAIL_MODE="$FAIL_MODE" \
      -v "$LAB_HOME/aquafw/rules:/rules:ro" lab-aquafw:1.0 >/dev/null
  sleep 3; fw_logs | head -12
  say "AQUA-FW is in line on fw1. Test it:  ./aquafw.sh fw-test"
}

fw_stop(){
  need_lab
  say "Back to the static nftables policy"
  "${D[@]}" rm -f aquafw-agent >/dev/null 2>&1 || true
  "${D[@]}" exec "$FW" nft delete table inet aqua 2>/dev/null || true
  "${D[@]}" exec "$FW" nft -f /etc/nftables.conf
  say "fw1 is running the static corefw policy again"
}

fw_logs(){ "${D[@]}" logs --tail=40 aquafw-agent 2>&1; }

fw_status(){
  "${D[@]}" ps --filter name=aquafw-agent --format '{{.Names}}  {{.Status}}'
  say "Active policy on fw1:"; "${D[@]}" exec "$FW" nft list tables
  say "Decisions so far:"; "${D[@]}" exec "$FW" python3 -c "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:9806/metrics').read().decode())" 2>/dev/null | grep -v '^#' || true
}

fw_test(){
  need_lab
  local pass=0 fail=0
  t(){ local want="$1" name="$2"; shift 2; if "$@" >/dev/null 2>&1; then got=pass; else got=fail; fi
       if [[ $got == "$want" ]]; then echo "  ${G}ok${N}    $name"; pass=$((pass+1)); else echo "  ${R}FAIL${N}  $name (expected $want)"; fail=$((fail+1)); fi; }
  say "Traffic through AQUA-FW"
  t pass "host1 -> inet1 ping"                 "${D[@]}" exec clab-lab-host1 ping -c2 -W2 198.51.100.2
  t pass "host2 -> inet1 web :80"              "${D[@]}" exec clab-lab-host2 curl -sf -m4 http://198.51.100.2/
  t fail "host1 -> inet1 :8080 must be blocked" "${D[@]}" exec clab-lab-host1 curl -sf -m3 http://198.51.100.2:8080/
  t fail "inet1 -> host1 must be blocked"       "${D[@]}" exec clab-lab-inet1 ping -c1 -W2 10.10.10.11
  echo; say "What the agent decided (last 12)"; fw_logs | tail -12
  echo; say "fw1 counters (established flows never reach the agent)"; "${D[@]}" exec "$FW" nft list chain inet aqua forward | sed 's/^/    /'
  echo; echo "  passed $pass, failed $fail"; [[ $fail -eq 0 ]]
}

rules_push(){
  [[ -n "${GPU_USER:-}" ]] || die "Set GPU_USER (your login on the GPU node)."
  need_lab
  scp "$LAB_HOME/aquafw/rules/rules.yml" "$GPU_USER@$GPU_HOST:aquafw/rules/rules.yml"
  ssh "$GPU_USER@$GPU_HOST" 'sudo systemctl restart aquafw-gpu'
  "${D[@]}" restart aquafw-agent >/dev/null
  say "Rules copied, both ends restarted. The agent log should say 'same rules file'."; sleep 3; fw_logs | grep -i "rules\|gpu service" | tail -3
}

metrics_on(){
  local f="$LAB_HOME/telemetry/prometheus/prometheus.yml"
  [[ -f "$f" ]] || die "$f not found. Start the telemetry stack first (./telemetry.sh start)."
  grep -q aqua_agent "$f" && { say "Already there"; return; }
  cat >> "$f" <<'YML'

  - job_name: aqua_agent
    static_configs:
      - targets: ["172.20.20.31:9806"]
YML
  "${D[@]}" restart lab-prometheus >/dev/null; say "Prometheus now scrapes the agent: aqua_decisions_total, aqua_rule_hits_total, aqua_gpu_rtt_seconds"
}

case "${1:-help}" in
  gpu-install) gpu_install ;;  gpu-status) gpu_status ;;  gpu-logs) gpu_logs ;;  gpu-stop) gpu_stop ;;
  bench) shift; bench "$@" ;;
  fw-install) fw_install ;;  fw-start) fw_start ;;  fw-stop) fw_stop ;;  fw-status) fw_status ;;  fw-logs) fw_logs ;;  fw-test) fw_test ;;
  rules-push) rules_push ;;  metrics-on) metrics_on ;;
  *) sed -n '2,24p' "$0" ;;
esac
