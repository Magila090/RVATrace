/* Same semantics, reordered functions and slightly different source layout. */
#ifdef _WIN32
#define API __declspec(dllexport)
#else
#define API __attribute__((visibility("default")))
#endif

API int square(int x) { return x * x; }
API int calc_diff(int a, int b) { return a + (-b); }
API int distinct_b(int x) { return 7 + x * 2; }
API int clamp_val(int v, int lo, int hi) {
    int r = v;
    if (r > hi) r = hi;
    if (r < lo) r = lo;
    return r;
}
API int distinct_a(int x) { return 3 + 2 * x; }
API int calc_sum(int a, int b) { return b + a; }
