# httpc Verification Register

This ledger pairs each protocol primitive in `httpc.md` with its verified v0.3.0 evidence and next transport gate.

| Capability | Current Evidence | Next Engineering Gate |
| --- | --- | --- |
| Exact finite-trace quotient & blind credential custody (`4,160 -> 2,884` states) | `22/22` custody acceptance, `24/24` computation acceptance, `9` Lean 4.33.1 declarations (`evidence/conjugate-journey.json`) | Multi-relay live deployment over TLS 1.3 / QUIC |
| Canonical intent-to-operation seam & fail-closed replay rejection | `14/14` seam tests (`node --test test/seam.test.mjs`) | Independent external target decoder integration |
| Uniform `4,096`-byte `HTTPC02` co-rotating air-gap frames (`0x80020000`) | Measured live across `particleaccelerator` and `minefield` (`21-40 us` wake-to-wire, `85-92%` wire silence, `0` geometry delta) | Multi-hop three-relay packet trace and cover-traffic metrology |
| Keyless `FIDO`, passkey, and `dice` checkpoint authorization | Live `pricklypair` preview and `WOTS-SHA256` + `P2MR` regtest spend | Combined multi-factor hardware authorization across relays |
| Conjugate dipole conservation (`R0 = 1`) & zero-winding routing | Formal specification in `httpc.md` and `docs/CONJUGATE.md` | Multi-vantage relay correlation metrology |
| Ephemeral forward secrecy & post-quantum ML-KEM hybrid transport | Architecture specification in `docs/ARCHITECTURE.md` | Deployed FIPS 203 ML-KEM interoperability suite |
