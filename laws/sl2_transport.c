#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "sl2_transport.inc"
#include "../src/httpc_core.c"

static uint64_t fnv64(uint64_t h, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        h ^= (v >> (i * 8)) & 0xFFu;
        h *= 1099511628211ULL;
    }
    return h;
}

int main(void) {
    static const int32_t mats[][4] = {
        {2, 1, 1, 1},
        {3, 2, 1, 1},
        {5, 7, 2, 3},
        {11, 15, 8, 11},
    };
    const uint64_t k0 = HTTPC_DEFAULT_K0;
    const uint64_t k1 = HTTPC_DEFAULT_K1;
    uint64_t digest = 1469598103934665603ULL;

    for (size_t mi = 0; mi < 4; mi++) {
        const int32_t *m = mats[mi];
        if (httpc_sl2_det_mod_p(m[0], m[1], m[2], m[3]) != 1u) return 1;

        httpc_sl2 w;
        memset(&w, 0, sizeof(w));
        w.q[0] = (uint64_t)((12345 + mi * 777) % HTTPC_SL2_PRIME);
        w.p[0] = (uint64_t)((54321 - mi * 999) % HTTPC_SL2_PRIME);
        w.epoch[0] = (int64_t)mi;
        const httpc_sl2 orig = w;

        if (httpc_hwm1_sl2_init((int32_t)w.epoch[0], (int32_t)w.q[0], (int32_t)w.p[0],
                                m[0], m[1], m[2], m[3], 0x123456789abcdef0ULL, (uint64_t)mi, 0u, k0, k1) != 0)
            return 2;

        for (int i = 0; i < 32; i++) {
            if (httpc_hwm1_sl2_step(1u, 0u, k0, k1) != 0) return 3;
            sl2_step(&w, m[0], m[1], m[2], m[3]);

            const uint16_t ref_q = rd_u16_le(g_hwm1_buf + 8);
            const uint16_t ref_p = rd_u16_le(g_hwm1_buf + 10);
            const int32_t ref_ep = (int32_t)rd_u32_le(g_hwm1_buf + 4);
            if (w.q[0] != ref_q || w.p[0] != ref_p || w.epoch[0] != ref_ep) {
                fprintf(stderr, "sl2 forward mismatch mat=%zu step=%d\n", mi, i);
                return 4;
            }
            digest = fnv64(digest, (w.q[0] << 16) | w.p[0]);

            if (httpc_daat20_seal(2u, 3u, (uint32_t)(mi * 32 + (size_t)i), (uint32_t)(i + 1), 0x77u, k0, k1) != 0)
                return 5;
            const uint64_t w0 = rd_u64_le(g_daat_buf + 0);
            const uint64_t w1 = rd_u64_le(g_daat_buf + 8);
            const uint32_t ref_mac = rd_u32_le(g_daat_buf + 16);
            daat20_mac(&w, (int64_t)w0, (int64_t)w1, (int64_t)k0, (int64_t)k1);
            if (w.mac[0] != ref_mac) return 6;
            digest = fnv64(digest, w.mac[0]);
            daat20_mac_back(&w, (int64_t)w0, (int64_t)w1, (int64_t)k0, (int64_t)k1);
            if (w.mac[0] != 0u) return 7;
        }

        for (int i = 31; i >= 0; i--) {
            if (httpc_hwm1_sl2_step(0u, 0u, k0, k1) != 0) return 8;
            sl2_step_back(&w, m[0], m[1], m[2], m[3]);
            const uint16_t ref_q = rd_u16_le(g_hwm1_buf + 8);
            const uint16_t ref_p = rd_u16_le(g_hwm1_buf + 10);
            const int32_t ref_ep = (int32_t)rd_u32_le(g_hwm1_buf + 4);
            if (w.q[0] != ref_q || w.p[0] != ref_p || w.epoch[0] != ref_ep) return 9;
        }
        if (memcmp(&w, &orig, sizeof(w)) != 0) return 10;
    }

    printf("%zu bytes, 128 httpc sl2 and daat20 steps, %016" PRIx64 ", returned\n",
           sizeof(httpc_sl2), digest);
    return 0;
}
