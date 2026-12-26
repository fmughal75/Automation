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
