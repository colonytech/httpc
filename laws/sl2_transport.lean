import glean.speak
open glean

/-! closed-world SL(2, Z/65521Z) unimodular transport and ARX DA'AT-20 MAC witness for httpc.
    written once and forward: sl2_step matches httpc_hwm1_sl2_step(forward=1) and
    compiler-generated sl2_step_back matches httpc_hwm1_sl2_step(forward=0) bit-for-bit. -/

world httpc_sl2 closed where
  registers
    q[k < 1]     : u64
    p[k < 1]     : u64
    epoch[k < 1] : i64
    mac[k < 1]   : u64
    t[k]         : u64 lent
  fns
    hc_m1(v) = mull(v, -4658895280553007687)
    hc_m2(v) = mull(v ^ shrl(v, 30), -7723592293110705685)
    hc_mix(x, k) = hc_m2(hc_m1(x ^ k)) ^ shrl(hc_m2(hc_m1(x ^ k)), 31)
    hc_fold32(v) = (v ^ shrl(v, 32)) & 4294967295

/-- reversible unimodular SL(2, Z/65521Z) phase-space evolution (ad - bc = 1 mod 65521) -/
law sl2_step(a, b, c, d) of httpc_sl2 {
  borrow t[2] {
    t[0] ^= (a * q[0] + b * p[0]) % 65521
    t[1] ^= (c * q[0] + d * p[0]) % 65521
    q[0] <-> t[0]
    p[0] <-> t[1]
    t[0] ^= (d * q[0] + (65521 - b) * p[0]) % 65521
    t[1] ^= ((65521 - c) * q[0] + a * p[0]) % 65521
  }
  epoch[0] += 1
}

/-- reversible DA'AT-20 ARX MAC32 witness matching httpc_arx_mix64 -/
law daat20_mac(w0, w1, k0, k1) of httpc_sl2 {
  mac[0] ^= hc_fold32(hc_mix(w0 ^ k0, w1 ^ k1))
}

def main : IO Unit := speak "" httpc_sl2 [sl2_step.c, daat20_mac.c]
