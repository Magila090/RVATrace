/* Educational control functions: not related to Steam or protected software. */
#ifdef _WIN32
#define API __declspec(dllexport)
#else
#define API __attribute__((visibility("default")))
#endif

API int calc_sum(int a, int b) { return a + b; }
API int calc_diff(int a, int b) { return a - b; }
API int square(int x) { return x * x; }
API int clamp_val(int v, int lo, int hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}
API int distinct_a(int x) { return x * 2 + 3; }
API int distinct_b(int x) { return x * 2 + 7; }
