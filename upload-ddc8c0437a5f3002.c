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
