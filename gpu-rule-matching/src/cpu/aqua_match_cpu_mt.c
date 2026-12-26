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
