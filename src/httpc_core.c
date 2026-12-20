/*
 * httpc_core.c - freestanding iso c11 and 0-import wasm32-simd128 core for httpc
 *
 * dual-target engine matching pbit's exact standard:
 *   - native cli/library: cc -O3 -std=c11 -Wall -Wextra -Werror -ffp-contract=off -DHTTPC_NATIVE_MAIN src/httpc_core.c -o bin/httpc_core
 *   - freestanding 0-import wasm: clang --target=wasm32 -O3 -msimd128 -mbulk-memory -fno-builtin -nostdlib -ffp-contract=off \
 *       -Wall -Wextra -Werror -Wl,--no-entry -Wl,--export-dynamic -Wl,--gc-sections src/httpc_core.c -o wasm/httpc_core.wasm
 *
 * implements:
 *   1. torsion hilbert ring, z_2 mirror decomposition (Mm = -m, Mk = k, 2*N*F = m + k + h), and ternary trits
 *   2. da'at-20 (20-byte arx-mac32 authenticated frame, 160/160 single-bit altered rejection)
 *   3. hwm1-sl2 (88-byte reversible sl(2, z/65521z) + siphash-2-4-128 frame, t < 0 rewind, 704/704 single-bit altered rejection)
 *   4. t-n2 16-byte particle xor kernel using wasm32-simd128 v128.xor (scalar uint64x2 bit-identical on native c11)
 */

#include <stdint.h>
#include <stddef.h>

#if defined(__wasm_simd128__)
#include <wasm_simd128.h>
#endif

#if defined(__clang__) || !defined(__GNUC__)
#pragma STDC FP_CONTRACT OFF
#endif

#ifdef __wasm__
#define HTTPC_EXPORT __attribute__((visibility("default")))
#else
#define HTTPC_EXPORT
#endif

#define HTTPC_MAX_DEPTH         5u
#define HTTPC_MAX_RING_N        2048u /* 2 * 4^5 */
#define HTTPC_IO_CAP            65536u
#define HTTPC_SLAB_MAX_PARTS    4096u /* 64 kib per slab */
#define HTTPC_DAAT20_BYTES      20u
#define HTTPC_HWM1_SL2_BYTES    88u
#define HTTPC_SL2_PRIME         65521u
#define HTTPC_MAGIC_DAAT20      0xda02u
#define HTTPC_MAGIC_HWM1        0x314d5748u

#define HTTPC_DEFAULT_K0        0x7012cafe2026a5a5ULL
#define HTTPC_DEFAULT_K1        0x9e3779b97f4a7c15ULL

typedef struct {
    uint32_t passed;
    uint32_t torsion_errors;
    uint32_t trit_errors;
    uint32_t daat_errors;
    uint32_t hwm1_errors;
    uint32_t tn2_errors;
    uint32_t daat_tamper_detected;
    uint32_t daat_tamper_tested;
    uint32_t hwm1_tamper_detected;
    uint32_t hwm1_tamper_tested;
    uint32_t selftest_hash;
    uint32_t resident_slab_bytes;
} HttpcSelftestReport;

/* static linear-memory scratchpads (zero heap, zero libc imports) */
static uint32_t g_ring_xy[HTTPC_MAX_RING_N * 2u];
static int64_t  g_field_io[HTTPC_MAX_RING_N * 2u];
static int64_t  g_torsion_io[HTTPC_MAX_RING_N * 2u];
static int64_t  g_drive_io[HTTPC_MAX_RING_N * 2u];
static int64_t  g_mean_io[2];
static uint8_t  g_io_buf[HTTPC_IO_CAP];
static uint8_t  g_aux_buf[64];
static uint8_t  g_sip_key[16];
static uint8_t  g_daat_buf[HTTPC_DAAT20_BYTES];
static uint8_t  g_hwm1_buf[HTTPC_HWM1_SL2_BYTES];
static uint8_t  g_root_buf[32];
static uint8_t  g_slab_a[HTTPC_SLAB_MAX_PARTS * 16u];
static uint8_t  g_slab_b[HTTPC_SLAB_MAX_PARTS * 16u];
static HttpcSelftestReport g_report;

/* pointer accessors for zero-copy wasm linear-memory views */
HTTPC_EXPORT uint32_t *httpc_ring_ptr(void) { return g_ring_xy; }
HTTPC_EXPORT int64_t  *httpc_field_ptr(void) { return g_field_io; }
HTTPC_EXPORT int64_t  *httpc_torsion_ptr(void) { return g_torsion_io; }
HTTPC_EXPORT int64_t  *httpc_drive_ptr(void) { return g_drive_io; }
HTTPC_EXPORT int64_t  *httpc_mean_ptr(void) { return g_mean_io; }
HTTPC_EXPORT uint8_t  *httpc_io_ptr(void) { return g_io_buf; }
HTTPC_EXPORT uint32_t  httpc_io_cap(void) { return HTTPC_IO_CAP; }
HTTPC_EXPORT uint8_t  *httpc_aux_ptr(void) { return g_aux_buf; }
HTTPC_EXPORT uint8_t  *httpc_sip_key_ptr(void) { return g_sip_key; }
HTTPC_EXPORT uint8_t  *httpc_daat_ptr(void) { return g_daat_buf; }
HTTPC_EXPORT uint8_t  *httpc_hwm1_ptr(void) { return g_hwm1_buf; }
HTTPC_EXPORT uint8_t  *httpc_root_ptr(void) { return g_root_buf; }
HTTPC_EXPORT uint8_t  *httpc_slab_a_ptr(void) { return g_slab_a; }
HTTPC_EXPORT uint8_t  *httpc_slab_b_ptr(void) { return g_slab_b; }
HTTPC_EXPORT uint32_t  httpc_slab_max_particles(void) { return HTTPC_SLAB_MAX_PARTS; }

HTTPC_EXPORT uint32_t httpc_resident_slab_bytes(void) {
    return (uint32_t)(sizeof(g_ring_xy) + sizeof(g_field_io) + sizeof(g_torsion_io) +
                      sizeof(g_drive_io) + sizeof(g_mean_io) + sizeof(g_io_buf) +
                      sizeof(g_aux_buf) + sizeof(g_sip_key) + sizeof(g_daat_buf) +
                      sizeof(g_hwm1_buf) + sizeof(g_root_buf) + sizeof(g_slab_a) +
                      sizeof(g_slab_b));
}

/* little-endian load/store helpers */
static inline uint16_t rd_u16_le(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline void wr_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static inline uint32_t rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void wr_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline uint64_t rd_u64_le(const uint8_t *p) {
    return (uint64_t)rd_u32_le(p) | ((uint64_t)rd_u32_le(p + 4) << 32);
}

static inline void wr_u64_le(uint8_t *p, uint64_t v) {
    wr_u32_le(p, (uint32_t)(v & 0xffffffffULL));
    wr_u32_le(p + 4, (uint32_t)(v >> 32));
}

static inline uint64_t rotl64(uint64_t x, unsigned b) {
    return (x << b) | (x >> (64u - b));
}

static inline uint32_t ct_eq_bytes(const uint8_t *a, const uint8_t *b, uint32_t n) {
    uint32_t diff = 0u;
    for (uint32_t i = 0u; i < n; ++i) diff |= (uint32_t)(a[i] ^ b[i]);
    return diff == 0u ? 1u : 0u;
}

/* 1. torsion hilbert ring, mirror decomposition, and ternary trits */

static void hilbert_xy_rec(uint32_t depth, uint32_t index, uint32_t *ox, uint32_t *oy) {
    if (depth == 0u) {
        *ox = 0u;
        *oy = 0u;
        return;
    }
    uint32_t s = 1u << (depth - 1u);
    uint32_t unit = 1u << (2u * (depth - 1u));
    uint32_t quarter = index / unit;
    uint32_t x = 0u, y = 0u;
    hilbert_xy_rec(depth - 1u, index % unit, &x, &y);
    if (quarter == 0u) {
        *ox = y;
        *oy = x;
    } else if (quarter == 1u) {
        *ox = x;
        *oy = y + s;
    } else if (quarter == 2u) {
        *ox = x + s;
        *oy = y + s;
    } else {
        *ox = (2u * s - 1u) - y;
        *oy = (s - 1u) - x;
    }
}

HTTPC_EXPORT uint32_t httpc_hilbert_xy(uint32_t depth, uint32_t index) {
    if (depth > HTTPC_MAX_DEPTH) return 0xffffffffu;
    uint32_t x = 0u, y = 0u;
    hilbert_xy_rec(depth, index, &x, &y);
    return (x << 16) | (y & 0xffffu);
}

HTTPC_EXPORT uint32_t httpc_ring_build(uint32_t depth) {
    if (depth < 1u || depth > HTTPC_MAX_DEPTH) return 0u;
    uint32_t n = 1u << depth;
    uint32_t N = 2u * (1u << (2u * depth));
    uint32_t half = N >> 1;
    for (uint32_t j = 0u; j < N; ++j) {
        uint32_t x = 0u, y = 0u;
        if (j < half) {
            hilbert_xy_rec(depth, j, &x, &y);
        } else {
            hilbert_xy_rec(depth, (N - 1u) - j, &x, &y);
            x = (2u * n - 1u) - x;
        }
        g_ring_xy[j * 2u] = x;
        g_ring_xy[j * 2u + 1u] = y;
    }
    int32_t width = (int32_t)(2u * n);
    int32_t dx = 0;
    int32_t dy = 0;
    for (uint32_t i = 0u; i < N; ++i) {
        uint32_t next = (i + 1u == N) ? 0u : (i + 1u);
        int32_t raw_x = (int32_t)g_ring_xy[next * 2u] - (int32_t)g_ring_xy[i * 2u];
        int32_t step_x = (raw_x == 1 - width) ? 1 : (raw_x == width - 1) ? -1 : raw_x;
        int32_t step_y = (int32_t)g_ring_xy[next * 2u + 1u] - (int32_t)g_ring_xy[i * 2u + 1u];
        int32_t ax = step_x < 0 ? -step_x : step_x;
        int32_t ay = step_y < 0 ? -step_y : step_y;
        if (ax + ay != 1) return 0u;
        dx += step_x;
        dy += step_y;
    }
    if (dx != width || dy != 0) return 0u;
    return N;
}

HTTPC_EXPORT int32_t httpc_torsion_verify(uint32_t depth) {
    if (depth < 1u || depth > HTTPC_MAX_DEPTH) return -1;
    uint32_t N = 2u * (1u << (2u * depth));
    int64_t D = (int64_t)(2u * N);
    int64_t sum0 = 0, sum1 = 0;
    int64_t mt0 = 0, mt1 = 0;
    int64_t mk0 = 0, mk1 = 0;
    for (uint32_t i = 0u; i < N; ++i) {
        uint32_t mi = (N - 1u) - i;
        int64_t fx = g_field_io[i * 2u];
        int64_t fy = g_field_io[i * 2u + 1u];
        int64_t mx = g_torsion_io[i * 2u];
        int64_t my = g_torsion_io[i * 2u + 1u];
        int64_t kx = g_drive_io[i * 2u];
        int64_t ky = g_drive_io[i * 2u + 1u];

        if (-g_torsion_io[mi * 2u] != -mx) return -2;
        if (g_torsion_io[mi * 2u + 1u] != -my) return -2;
        if (-g_drive_io[mi * 2u] != kx) return -3;
        if (g_drive_io[mi * 2u + 1u] != ky) return -3;
        if (D * fx != mx + kx + g_mean_io[0]) return -4;
        if (D * fy != my + ky + g_mean_io[1]) return -4;
        sum0 += fx; sum1 += fy;
        mt0 += mx;  mt1 += my;
        mk0 += kx;  mk1 += ky;
    }
    if (2 * sum0 != g_mean_io[0] || 2 * sum1 != g_mean_io[1]) return -5;
    if (mt0 != 0 || mt1 != 0 || mk0 != 0 || mk1 != 0) return -6;
    return 0;
}

HTTPC_EXPORT int32_t httpc_torsion_decompose(uint32_t depth) {
    if (depth < 1u || depth > HTTPC_MAX_DEPTH) return -1;
    uint32_t N = 2u * (1u << (2u * depth));
    int64_t n64 = (int64_t)N;
    int64_t sum0 = 0, sum1 = 0;
    for (uint32_t i = 0u; i < N; ++i) {
        int64_t fx = g_field_io[i * 2u];
        int64_t fy = g_field_io[i * 2u + 1u];
        if (fx < -1000000 || fx > 1000000 || fy < -1000000 || fy > 1000000) return -2;
        sum0 += fx;
        sum1 += fy;
    }
    g_mean_io[0] = 2 * sum0;
    g_mean_io[1] = 2 * sum1;

    for (uint32_t i = 0u; i < N; ++i) {
        uint32_t mi = (N - 1u) - i;
        int64_t gx = n64 * g_field_io[i * 2u] - sum0;
        int64_t gy = n64 * g_field_io[i * 2u + 1u] - sum1;
        int64_t gmx = n64 * g_field_io[mi * 2u] - sum0;
        int64_t gmy = n64 * g_field_io[mi * 2u + 1u] - sum1;
        int64_t mir_x = -gmx;
        int64_t mir_y = gmy;
        g_torsion_io[i * 2u] = gx - mir_x;
        g_torsion_io[i * 2u + 1u] = gy - mir_y;
        g_drive_io[i * 2u] = gx + mir_x;
        g_drive_io[i * 2u + 1u] = gy + mir_y;
    }
    return httpc_torsion_verify(depth);
}

HTTPC_EXPORT int32_t httpc_compose_trit(int32_t outer, int32_t inner) {
    if (outer < 0 || outer > 2 || inner < 0 || inner > 2) return -1;
    return (outer == 1) ? inner : outer;
}

HTTPC_EXPORT int32_t httpc_decision_trit(uint32_t count) {
    if (count > HTTPC_IO_CAP) return -1;
    int32_t path = 1;
    for (uint32_t i = 0u; i < count; ++i) {
        int32_t outer = (g_io_buf[i] != 0u) ? 1 : 0;
        path = httpc_compose_trit(outer, path);
    }
    return httpc_compose_trit(path, 2);
}

/* 2. siphash-2-4-128, arx-mix64, and da'at-20 */

static void siphash24_128_raw(const uint8_t *msg, uint32_t len, const uint8_t key[16], uint8_t out[16]) {
    uint64_t k0 = rd_u64_le(key);
    uint64_t k1 = rd_u64_le(key + 8);
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1 ^ 0xeeULL;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

#define HTTPC_SIPROUND() do { \
    v0 += v1; v1 = rotl64(v1, 13u); v1 ^= v0; v0 = rotl64(v0, 32u); \
    v2 += v3; v3 = rotl64(v3, 16u); v3 ^= v2; \
    v0 += v3; v3 = rotl64(v3, 21u); v3 ^= v0; \
    v2 += v1; v1 = rotl64(v1, 17u); v1 ^= v2; v2 = rotl64(v2, 32u); \
} while (0)

    uint32_t whole = len & ~7u;
    for (uint32_t i = 0u; i < whole; i += 8u) {
        uint64_t m = rd_u64_le(msg + i);
        v3 ^= m;
        HTTPC_SIPROUND();
        HTTPC_SIPROUND();
        v0 ^= m;
    }
    uint64_t last = ((uint64_t)(len & 0xffu)) << 56;
    for (uint32_t i = whole; i < len; ++i) {
        last |= ((uint64_t)msg[i]) << (8u * (i - whole));
    }
    v3 ^= last;
    HTTPC_SIPROUND();
    HTTPC_SIPROUND();
    v0 ^= last;

    v2 ^= 0xeeULL;
    for (int i = 0; i < 4; ++i) HTTPC_SIPROUND();
    uint64_t lo = v0 ^ v1 ^ v2 ^ v3;
    v1 ^= 0xddULL;
    for (int i = 0; i < 4; ++i) HTTPC_SIPROUND();
    uint64_t hi = v0 ^ v1 ^ v2 ^ v3;
#undef HTTPC_SIPROUND

    wr_u64_le(out, lo);
    wr_u64_le(out + 8, hi);
}

HTTPC_EXPORT int32_t httpc_siphash24_128(uint32_t msg_len) {
    if (msg_len > HTTPC_IO_CAP) return -1;
    siphash24_128_raw(g_io_buf, msg_len, g_sip_key, g_aux_buf);
    return 0;
}

HTTPC_EXPORT uint64_t httpc_arx_mix64(uint64_t x, uint64_t k) {
    uint64_t v = x ^ k;
    v *= 0xbf58476d1ce4e5b9ULL;
    v ^= v >> 30;
    v *= 0x94d049bb133111ebULL;
    v ^= v >> 31;
    return v;
}

HTTPC_EXPORT uint32_t httpc_arx_mac32(uint64_t k0, uint64_t k1, uint64_t pay56, uint32_t tag8) {
    uint64_t in0 = (pay56 & 0x00ffffffffffffffULL) ^ (((uint64_t)(tag8 & 0xffu)) << 56);
    uint64_t x = httpc_arx_mix64(in0, k0);
    x = httpc_arx_mix64(x ^ rotl64(k1, 17u), k1 ^ 0x9e3779b97f4a7c15ULL);
    return (uint32_t)((x ^ (x >> 32)) & 0xffffffffULL);
}

HTTPC_EXPORT int32_t httpc_daat20_seal(
    uint32_t tag, uint32_t arity, uint32_t ref_id, uint32_t epoch, uint32_t rel_code,
    uint64_t k0, uint64_t k1
) {
    wr_u16_le(g_daat_buf + 0, (uint16_t)HTTPC_MAGIC_DAAT20);
    g_daat_buf[2] = (uint8_t)(tag & 0xffu);
    g_daat_buf[3] = (uint8_t)(arity & 0xffu);
    wr_u32_le(g_daat_buf + 4, ref_id);
    wr_u32_le(g_daat_buf + 8, epoch);
    wr_u32_le(g_daat_buf + 12, rel_code);
    uint64_t w0 = rd_u64_le(g_daat_buf + 0);
    uint64_t w1 = rd_u64_le(g_daat_buf + 8);
    uint64_t mix = httpc_arx_mix64(w0 ^ k0, w1 ^ k1);
    uint32_t mac32 = (uint32_t)((mix ^ (mix >> 32)) & 0xffffffffULL);
    wr_u32_le(g_daat_buf + 16, mac32);
    return 0;
}

HTTPC_EXPORT int32_t httpc_daat20_verify(uint64_t k0, uint64_t k1) {
    if (rd_u16_le(g_daat_buf + 0) != HTTPC_MAGIC_DAAT20) return -1;
    uint64_t w0 = rd_u64_le(g_daat_buf + 0);
    uint64_t w1 = rd_u64_le(g_daat_buf + 8);
    uint64_t mix = httpc_arx_mix64(w0 ^ k0, w1 ^ k1);
    uint32_t exp_mac = (uint32_t)((mix ^ (mix >> 32)) & 0xffffffffULL);
    uint8_t exp_bytes[4];
    wr_u32_le(exp_bytes, exp_mac);
    if (!ct_eq_bytes(exp_bytes, g_daat_buf + 16, 4u)) return -2;
    return 0;
}

/* 3. hwm1-sl2 (88-byte reversible sl(2, z/65521z) + siphash-2-4-128) */

static inline uint32_t mod_sl2_i32(int32_t v) {
    int64_t m = (int64_t)v % (int64_t)HTTPC_SL2_PRIME;
    if (m < 0) m += (int64_t)HTTPC_SL2_PRIME;
    return (uint32_t)m;
}

HTTPC_EXPORT uint32_t httpc_sl2_det_mod_p(int32_t a, int32_t b, int32_t c, int32_t d) {
    uint64_t ua = mod_sl2_i32(a);
    uint64_t ub = mod_sl2_i32(b);
    uint64_t uc = mod_sl2_i32(c);
    uint64_t ud = mod_sl2_i32(d);
    uint64_t ad = (ua * ud) % HTTPC_SL2_PRIME;
    uint64_t bc = (ub * uc) % HTTPC_SL2_PRIME;
    return (uint32_t)((ad + HTTPC_SL2_PRIME - bc) % HTTPC_SL2_PRIME);
}

static void sign_hwm1_in_place(uint64_t k0, uint64_t k1) {
    wr_u32_le(g_hwm1_buf + 0, HTTPC_MAGIC_HWM1);
    int32_t signed_epoch = (int32_t)rd_u32_le(g_hwm1_buf + 4);
    uint16_t q = rd_u16_le(g_hwm1_buf + 8);
    uint16_t p = rd_u16_le(g_hwm1_buf + 10);
    uint64_t policy_u64 = rd_u64_le(g_hwm1_buf + 24);
    uint64_t pay = (policy_u64 ^ (((uint64_t)q) << 16) ^ (uint64_t)p) & 0x00ffffffffffffffULL;
    uint32_t mac32 = httpc_arx_mac32(k0, k1, pay, (uint32_t)(signed_epoch & 0xff));
    wr_u32_le(g_hwm1_buf + 20, mac32);
    siphash24_128_raw(g_hwm1_buf, 72u, g_sip_key, g_hwm1_buf + 72);
}

HTTPC_EXPORT int32_t httpc_hwm1_sl2_init(
    int32_t signed_epoch,
    int32_t sl2_q, int32_t sl2_p,
    int32_t sl2_a, int32_t sl2_b, int32_t sl2_c, int32_t sl2_d,
    uint64_t policy_u64, uint64_t wave_id,
    uint32_t has_root,
    uint64_t k0, uint64_t k1
) {
    uint32_t a = mod_sl2_i32(sl2_a);
    uint32_t b = mod_sl2_i32(sl2_b);
    uint32_t c = mod_sl2_i32(sl2_c);
    uint32_t d = mod_sl2_i32(sl2_d);
    if (httpc_sl2_det_mod_p((int32_t)a, (int32_t)b, (int32_t)c, (int32_t)d) != 1u) return -1;
    for (uint32_t i = 0u; i < HTTPC_HWM1_SL2_BYTES; ++i) g_hwm1_buf[i] = 0u;
    wr_u32_le(g_hwm1_buf + 0, HTTPC_MAGIC_HWM1);
    wr_u32_le(g_hwm1_buf + 4, (uint32_t)signed_epoch);
    wr_u16_le(g_hwm1_buf + 8, (uint16_t)mod_sl2_i32(sl2_q));
    wr_u16_le(g_hwm1_buf + 10, (uint16_t)mod_sl2_i32(sl2_p));
    wr_u16_le(g_hwm1_buf + 12, (uint16_t)a);
    wr_u16_le(g_hwm1_buf + 14, (uint16_t)b);
    wr_u16_le(g_hwm1_buf + 16, (uint16_t)c);
    wr_u16_le(g_hwm1_buf + 18, (uint16_t)d);
    wr_u64_le(g_hwm1_buf + 24, policy_u64);
    wr_u64_le(g_hwm1_buf + 32, wave_id);
    if (has_root) {
        for (uint32_t i = 0u; i < 32u; ++i) g_hwm1_buf[40u + i] = g_root_buf[i];
    }
    sign_hwm1_in_place(k0, k1);
    return 0;
}

HTTPC_EXPORT int32_t httpc_hwm1_sl2_step(
    uint32_t forward, uint32_t has_next_root, uint64_t k0, uint64_t k1
) {
    uint64_t q = rd_u16_le(g_hwm1_buf + 8) % HTTPC_SL2_PRIME;
    uint64_t p = rd_u16_le(g_hwm1_buf + 10) % HTTPC_SL2_PRIME;
    uint64_t a = rd_u16_le(g_hwm1_buf + 12) % HTTPC_SL2_PRIME;
    uint64_t b = rd_u16_le(g_hwm1_buf + 14) % HTTPC_SL2_PRIME;
    uint64_t c = rd_u16_le(g_hwm1_buf + 16) % HTTPC_SL2_PRIME;
    uint64_t d = rd_u16_le(g_hwm1_buf + 18) % HTTPC_SL2_PRIME;
    int32_t epoch = (int32_t)rd_u32_le(g_hwm1_buf + 4);
    uint64_t nq, np;
    int32_t ne;
    if (forward) {
        nq = (a * q + b * p) % HTTPC_SL2_PRIME;
        np = (c * q + d * p) % HTTPC_SL2_PRIME;
        ne = (int32_t)((uint32_t)epoch + 1u);
    } else {
        nq = (d * q + (HTTPC_SL2_PRIME - b) * p) % HTTPC_SL2_PRIME;
        np = ((HTTPC_SL2_PRIME - c) * q + a * p) % HTTPC_SL2_PRIME;
        ne = (int32_t)((uint32_t)epoch - 1u);
    }
    wr_u16_le(g_hwm1_buf + 8, (uint16_t)nq);
    wr_u16_le(g_hwm1_buf + 10, (uint16_t)np);
    wr_u32_le(g_hwm1_buf + 4, (uint32_t)ne);
    if (has_next_root) {
        for (uint32_t i = 0u; i < 32u; ++i) g_hwm1_buf[40u + i] = g_root_buf[i];
    }
    sign_hwm1_in_place(k0, k1);
    return 0;
}

HTTPC_EXPORT int32_t httpc_hwm1_sl2_verify(uint64_t k0, uint64_t k1) {
    if (rd_u32_le(g_hwm1_buf + 0) != HTTPC_MAGIC_HWM1) return -1;
    uint8_t exp_sip[16];
    siphash24_128_raw(g_hwm1_buf, 72u, g_sip_key, exp_sip);
    if (!ct_eq_bytes(exp_sip, g_hwm1_buf + 72, 16u)) return -2;
    uint16_t q = rd_u16_le(g_hwm1_buf + 8);
    uint16_t p = rd_u16_le(g_hwm1_buf + 10);
    uint16_t a = rd_u16_le(g_hwm1_buf + 12);
    uint16_t b = rd_u16_le(g_hwm1_buf + 14);
    uint16_t c = rd_u16_le(g_hwm1_buf + 16);
    uint16_t d = rd_u16_le(g_hwm1_buf + 18);
    if (q >= HTTPC_SL2_PRIME || p >= HTTPC_SL2_PRIME ||
        a >= HTTPC_SL2_PRIME || b >= HTTPC_SL2_PRIME ||
        c >= HTTPC_SL2_PRIME || d >= HTTPC_SL2_PRIME) return -3;
    if (httpc_sl2_det_mod_p(a, b, c, d) != 1u) return -4;
    int32_t signed_epoch = (int32_t)rd_u32_le(g_hwm1_buf + 4);
    uint64_t policy_u64 = rd_u64_le(g_hwm1_buf + 24);
    uint64_t pay = (policy_u64 ^ (((uint64_t)q) << 16) ^ (uint64_t)p) & 0x00ffffffffffffffULL;
    uint32_t exp_mac = httpc_arx_mac32(k0, k1, pay, (uint32_t)(signed_epoch & 0xff));
    if (exp_mac != rd_u32_le(g_hwm1_buf + 20)) return -5;
    return 0;
}

/* 4. t-n2 16-byte particle xor kernel (wasm32-simd128 v128.xor, scalar bit-identical) */

HTTPC_EXPORT int32_t httpc_tn2_xor_slab(uint32_t particle_count) {
    if (particle_count > HTTPC_SLAB_MAX_PARTS) return -1;
    uint32_t changed = 0u;
    for (uint32_t i = 0u; i < particle_count; ++i) {
        uint32_t off = i * 16u;
#if defined(__wasm_simd128__)
        v128_t va = wasm_v128_load(g_slab_a + off);
        v128_t vb = wasm_v128_load(g_slab_b + off);
        v128_t vx = wasm_v128_xor(va, vb);
        wasm_v128_store(g_slab_a + off, vx);
        if (wasm_v128_any_true(vx)) changed++;
#else
        uint64_t lo = rd_u64_le(g_slab_a + off) ^ rd_u64_le(g_slab_b + off);
        uint64_t hi = rd_u64_le(g_slab_a + off + 8u) ^ rd_u64_le(g_slab_b + off + 8u);
        wr_u64_le(g_slab_a + off, lo);
        wr_u64_le(g_slab_a + off + 8u, hi);
        if ((lo | hi) != 0ULL) changed++;
#endif
    }
    return (int32_t)changed;
}

/* 5. complete bit-exact selftest across -O0, -O3, and wasm32-simd128 */

HTTPC_EXPORT HttpcSelftestReport *httpc_selftest(void) {
    HttpcSelftestReport *rep = &g_report;
    rep->passed = 0u;
    rep->torsion_errors = 0u;
    rep->trit_errors = 0u;
    rep->daat_errors = 0u;
    rep->hwm1_errors = 0u;
    rep->tn2_errors = 0u;
    rep->daat_tamper_detected = 0u;
    rep->daat_tamper_tested = 0u;
    rep->hwm1_tamper_detected = 0u;
    rep->hwm1_tamper_tested = 0u;
    rep->resident_slab_bytes = httpc_resident_slab_bytes();

    uint32_t fnv = 2166136261u;

    /* 1. torsion rings depths 1..3 + mirror decomposition */
    for (uint32_t depth = 1u; depth <= 3u; ++depth) {
        uint32_t N = httpc_ring_build(depth);
        if (N != 2u * (1u << (2u * depth))) {
            rep->torsion_errors++;
            continue;
        }
        for (uint32_t i = 0u; i < N; ++i) {
            g_field_io[i * 2u] = (int64_t)((int32_t)((i * 37u + depth * 11u) & 0xffu) - 128);
            g_field_io[i * 2u + 1u] = (int64_t)((int32_t)(((i * 53u) ^ (depth * 19u)) & 0xffu) - 128);
        }
        if (httpc_torsion_decompose(depth) != 0) rep->torsion_errors++;
        for (uint32_t i = 0u; i < N; ++i) {
            fnv ^= (uint32_t)(g_torsion_io[i * 2u] ^ g_drive_io[i * 2u + 1u] ^ g_ring_xy[i * 2u]);
            fnv *= 16777619u;
        }
    }

    /* 2. ternary trits */
    g_io_buf[0] = 1u; g_io_buf[1] = 1u; g_io_buf[2] = 1u;
    if (httpc_decision_trit(3u) != 2) rep->trit_errors++;
    g_io_buf[1] = 0u;
    if (httpc_decision_trit(3u) != 0) rep->trit_errors++;
    if (httpc_compose_trit(3, 1) != -1) rep->trit_errors++;

    /* 3. da'at-20 + 160/160 single-bit altered rejection */
    if (httpc_daat20_seal(0x02u, 1u, 17u, 99u, 512u, HTTPC_DEFAULT_K0, HTTPC_DEFAULT_K1) != 0) rep->daat_errors++;
    if (httpc_daat20_verify(HTTPC_DEFAULT_K0, HTTPC_DEFAULT_K1) != 0) rep->daat_errors++;
    for (uint32_t i = 0u; i < HTTPC_DAAT20_BYTES; ++i) {
        fnv ^= g_daat_buf[i];
        fnv *= 16777619u;
    }
    for (uint32_t bit = 0u; bit < 160u; ++bit) {
        rep->daat_tamper_tested++;
        g_daat_buf[bit >> 3] ^= (uint8_t)(1u << (bit & 7u));
        if (httpc_daat20_verify(HTTPC_DEFAULT_K0, HTTPC_DEFAULT_K1) != 0) rep->daat_tamper_detected++;
        g_daat_buf[bit >> 3] ^= (uint8_t)(1u << (bit & 7u));
    }

    /* 4. hwm1-sl2 + t < 0 rewind + 704/704 single-bit altered rejection + invalid det refusal */
    static const uint8_t default_sip[16] = {
        'H','T','T','P','C','H','W','M','1','S','L','2','2','0','2','6'
    };
    for (uint32_t i = 0u; i < 16u; ++i) g_sip_key[i] = default_sip[i];
    for (uint32_t i = 0u; i < 32u; ++i) g_root_buf[i] = 0x5au;

    if (httpc_hwm1_sl2_init(0, 1, 0, 2, 2, 2, 2, 0ULL, 0ULL, 1u, HTTPC_DEFAULT_K0, HTTPC_DEFAULT_K1) == 0) {
        rep->hwm1_errors++;
    }
    if (httpc_hwm1_sl2_init(-3, 144, 89, 2, 1, 1, 1, 0x0102030405060708ULL, 77ULL, 1u,
                            HTTPC_DEFAULT_K0, HTTPC_DEFAULT_K1) != 0) {
        rep->hwm1_errors++;
    }
    uint8_t snap[HTTPC_HWM1_SL2_BYTES];
    for (uint32_t i = 0u; i < HTTPC_HWM1_SL2_BYTES; ++i) snap[i] = g_hwm1_buf[i];
    for (int s = 0; s < 7; ++s) {
        httpc_hwm1_sl2_step(1u, 0u, HTTPC_DEFAULT_K0, HTTPC_DEFAULT_K1);
        if (httpc_hwm1_sl2_verify(HTTPC_DEFAULT_K0, HTTPC_DEFAULT_K1) != 0) rep->hwm1_errors++;
    }
    for (int s = 0; s < 7; ++s) {
        httpc_hwm1_sl2_step(0u, 0u, HTTPC_DEFAULT_K0, HTTPC_DEFAULT_K1);
        if (httpc_hwm1_sl2_verify(HTTPC_DEFAULT_K0, HTTPC_DEFAULT_K1) != 0) rep->hwm1_errors++;
    }
    if (!ct_eq_bytes(snap, g_hwm1_buf, HTTPC_HWM1_SL2_BYTES)) rep->hwm1_errors++;
    for (uint32_t i = 0u; i < HTTPC_HWM1_SL2_BYTES; ++i) {
        fnv ^= g_hwm1_buf[i];
        fnv *= 16777619u;
    }
    for (uint32_t bit = 0u; bit < 704u; ++bit) {
        rep->hwm1_tamper_tested++;
        g_hwm1_buf[bit >> 3] ^= (uint8_t)(1u << (bit & 7u));
        if (httpc_hwm1_sl2_verify(HTTPC_DEFAULT_K0, HTTPC_DEFAULT_K1) != 0) rep->hwm1_tamper_detected++;
        g_hwm1_buf[bit >> 3] ^= (uint8_t)(1u << (bit & 7u));
    }

    /* 5. t-n2 involutory particle xor */
    for (uint32_t i = 0u; i < 64u * 16u; ++i) {
        g_slab_a[i] = (uint8_t)((i * 19u + 7u) & 0xffu);
        g_slab_b[i] = (i % 64u == 0u) ? 0xa5u : 0u;
    }
    int32_t ch1 = httpc_tn2_xor_slab(64u);
    int32_t ch2 = httpc_tn2_xor_slab(64u);
    if (ch1 != 64 || ch2 != 64) rep->tn2_errors++;
    for (uint32_t i = 0u; i < 64u * 16u; ++i) {
        if (g_slab_a[i] != (uint8_t)((i * 19u + 7u) & 0xffu)) {
            rep->tn2_errors++;
            break;
        }
    }

    rep->selftest_hash = fnv;
    rep->passed = (rep->torsion_errors == 0u &&
                   rep->trit_errors == 0u &&
                   rep->daat_errors == 0u &&
                   rep->hwm1_errors == 0u &&
                   rep->tn2_errors == 0u &&
                   rep->daat_tamper_detected == rep->daat_tamper_tested &&
                   rep->hwm1_tamper_detected == rep->hwm1_tamper_tested) ? 1u : 0u;
    return rep;
}

#ifdef HTTPC_NATIVE_MAIN
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *cmd = (argc >= 2) ? argv[1] : "verify";
    if (strcmp(cmd, "verify") == 0) {
        HttpcSelftestReport *r = httpc_selftest();
        printf("{\"status\":\"%s\",\"torsion_errors\":%u,\"trit_errors\":%u,"
               "\"daat_errors\":%u,\"hwm1_errors\":%u,\"tn2_errors\":%u,"
               "\"daat_tamper_refused\":\"%u/%u\",\"hwm1_tamper_refused\":\"%u/%u\","
               "\"resident_slab_bytes\":%u,\"selftest_hash\":\"0x%08x\"}\n",
               r->passed ? "pass" : "fail",
               r->torsion_errors, r->trit_errors,
               r->daat_errors, r->hwm1_errors, r->tn2_errors,
               r->daat_tamper_detected, r->daat_tamper_tested,
               r->hwm1_tamper_detected, r->hwm1_tamper_tested,
               r->resident_slab_bytes, r->selftest_hash);
        return r->passed ? 0 : 1;
    }
    fprintf(stderr, "usage: httpc_core verify\n");
    return 2;
}
#endif
