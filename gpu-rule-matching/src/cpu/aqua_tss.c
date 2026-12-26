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
