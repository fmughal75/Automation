/* Empty library with the same entry points as the matchers. Timing calls into it through the harness
 * measures the ctypes / Python overhead that is included in every wall-time number. */
int aq_init(const void* r, int n) { (void)r; (void)n; return 0; }
int aq_match_timed(const void* pk, int np, int* out, float* kernel_ms) { (void)pk; (void)np; (void)out; if (kernel_ms) *kernel_ms = 0.f; return 0; }
int aq_match(const void* pk, int np, int* out) { (void)pk; (void)np; (void)out; return 0; }
int aq_device_info(char* name, int len, int* sms, int* tps) { if (len > 0) name[0] = 0; *sms = 1; *tps = 1; return 0; }
