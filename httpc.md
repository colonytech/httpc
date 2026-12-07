# httpc — The Next-Generation Internet Protocol
## Physics-Native Security, Privacy, and Identity Protection

Original design. Current implementation: [conjugate protocol](docs/CONJUGATE.md) and [computation protocol](docs/PRODUCT.md).

---

## Executive Summary

**httpc** (HyperText Transfer Protocol **C**onjugate) is a fundamental redesign of internet transport built from first principles of gauge theory, topology, and cryptographic authorization. It replaces the trust-based assumptions of HTTPS/VPNs with **mathematical guarantees** derived from physical primitives: dipole identity masking, anti-amplification transport, ephemeral session generators, topological mixing, and semantic authorization seams.

| Legacy Model | httpc Model |
|--------------|-------------|
| Trust intermediaries (CAs, VPNs, proxies) | Trust physics (gauge fields, topology, no-cloning) |
| Persistent identity (IP, cookies, fingerprints) | Ephemeral dipole identity (self-destructing per session) |
| Amplification-enabled transport (DNS, redirects) | Identity transport (R0 ≡ 1.0, zero branching) |
| Static routing (BGP, fixed paths) | Topological mixing (winding = 0, per-request paths) |
| Implicit authorization (bearer tokens, sessions) | Explicit semantic seams (intent ≡ effect, verified) |

---

## Core Physics: Four Primitives

### 1. Dipole Identity Masking

**Problem**: In HTTPS/TLS, the network observes a clear identity monopole — client IP, SNI, certificates, cookies. Every middlebox (CDN, ISP, firewall) sees the complete identity.

**httpc Solution**: Identity is split into a **dipole field** across client and server.

```
Client holds:  +q_session (ephemeral secret)
Server holds:  -q_session (ephemeral secret)
Network measures:  ∮ E·dl = +q + (-q) = 0
```

- **No single observer** can reconstruct identity
- Identity exists **only in the relation**, not in either party alone
- Network traffic is **indistinguishable from thermal noise**
- No IP exposure, no SNI leakage, no certificate transparency correlation

### 2. Anti-Amplification Transport (R0 ≡ 1.0)

**Problem**: DNS, HTTP redirects, CDN referrals, and TLS renegotiation create branching amplification (R0 > 1). A single request spawns many observable lookups — enabling traffic analysis, fingerprinting, and censorship.

**httpc Solution**: **Identity matrix transport** — exactly one request, exactly one response.

```
Legacy:    M @ state = state'   (amplification matrix, R0 > 1)
httpc:     I @ state = state    (identity matrix, R0 ≡ 1.0)
```

- **Zero DNS chains**: Direct IP + encrypted SNI (no resolver observation)
- **Zero redirects**: Canonical endpoint in TLS certificate
- **Zero referrals**: All routing encoded in single packet
- **Single round-trip**: Atomic request/response, no branching

### 3. Ephemeral Session Generator

**Problem**: Persistent identifiers (IP, MAC, TLS session tickets, cookies, fingerprinting vectors) enable long-term correlation and surveillance.

**httpc Solution**: **Fresh generator per session**, mathematically self-destructing.

```
Generator Gen(q, L):
  q = ephemeral winding (session-specific ECDH secret)
  L = bounded lifetime (e.g., 2^16 requests)
  Phase φₖ = q·k/L mod 1 (exact rational)
  Self-destructs at step L — keys zeroized, no persistence
```

- **Zero linkability** across sessions
- **Zero persistent fingerprint** — generator destroys itself
- **Forward secrecy by construction** — compromise of long-term keys reveals nothing about past sessions

### 4. Topological Mixing (Winding = 0)

**Problem**: Static routing (BGP, fixed VPN tunnels, Tor circuits) creates stable topological invariants (winding numbers) that enable correlation, traffic analysis, and deanonymization.

**httpc Solution**: **Per-request randomized topology** with zero winding.

```
Per-request path:  Entry(q) → Mix(q) → Exit(q)
Path keyed by:     session generator q (unpredictable without secret)
Winding number:    0 (no closed loop, no global invariant)
Path rotation:     Fresh random walk every request
```

- **No stable map** — topology changes every request
- **Bell test fails by design** — no winding invariant to measure
- **Traffic analysis resistance** — no entry/exit correlation possible

---

## Semantic Authorization Layer (pricklypair Integration)

### North/South/Seam Architecture

Every httpc request carries a **semantic seam** — a mathematical proof that the caller's intent matches the executed effect.

```
North (Caller Intent):     I(b) = "Transfer 0.05 BTC to address X"
South (Independent Decoder): E(b) = parsed effect from raw bytes
Observation O(b):          {target: BTC, amount: 0.05, recipient: X, expiry: T}
Quotient q_O:              I ~ E  iff  O(I) = O(E)
Seam Check:                q_O(I(b)) = q_O(E(b))  →  PASS/FAIL
```

- **Intent/Execution equivalence** verified by independent decoders
- **Mirror witness**: W(M(z)) = 1/W(z) — public consistency proof
- **Intent mismatch = automatic rejection** (transport divergence, supply-chain drift, and intent-execution parity mismatches detected)

### Mirror Authorization Duality

Authorization policies carry a **built-in availability mirror** — security and recoverability computed from the same declared policy.

```
Policy A(S):     Monotone Boolean (e.g., (user AND device) OR (trustees))
Minimal Winners: {user, device}, {trustee1, trustee2}
Mirror M(A)(L):  1 - A(D \ L)  →  availability cutsets
Minimal Blocking: {user}, {device, trustee1, trustee2}
```

- **Security quorum** and **recovery availability** verified simultaneously
- **Policy misconfiguration caught at declaration time**
- **No single point of failure** unless explicitly chosen

### Physical Root Gate

Authorization requires **physical, non-exportable witnesses** — not bearer tokens.

```
Request State:      Untrusted workstation (online, repeatable)
Authorization:      Physical factors (FIDO2, passkey, dice, quantum token)
Split:              Workstation REQUESTS → Factors APPROVE
Binding:            h = H(domain || I || E || session || expiry)
Verification:       Check h, policy, nonce, audience, replay, revocation
```

- **No reusable bearer credentials** on general-purpose devices
- **Hardware-enforced user presence/verification**
- **Quantum-ready**: Route A (FIDO/passkey) today, Route B/C/D (quantum tokens/QSS/entanglement) tomorrow

---

## Protocol Specification: httpc/1.0

### Request Structure

```
httpc-REQUEST:
  version: "httpc/1.0"
  session_id: H(q_session || timestamp)           # 32 bytes
  generator: { q: ephemeral_scalar, L: 65536 }    # self-destructing
  path_key: H(q_session || "path")                # mixnet routing
  seam: {
    intent_hash: H(I(b))
    effect_hash: H(E(b))
    observation: { target, amount, recipient, ... }
    mirror_witness: W(M(z))                       # public consistency
  }
  dipole: {
    client_commitment: +q_session
    server_commitment: -q_session                 # verified via TLS
  }
  authorization: {
    policy_hash: H(P)
    signatures: [sigma_d1, sigma_d2, ...]
    nonce: fresh_32_bytes
    expiry: timestamp
  }
  payload: encrypted_request_bytes                # AEAD (ChaCha20-Poly1305)
```

### Response Structure

```
httpc-RESPONSE:
  version: "httpc/1.0"
  session_id: (echo)
  seam: {
    effect_hash: H(E(response))
    mirror_witness: W(M(z))
  }
  payload: encrypted_response_bytes
```

### Mixnet Layer (3-Hop Topological Mixing)

```
ENTRY NODE:
  Input:  httpc-REQUEST (encrypted to Exit via session key)
  Action: Strip outer layer, forward to Mix
  Key:    H(q_session || "entry")

MIX NODE:
  Input:  From Entry
  Action: Random delay (0-100ms), re-encrypt, forward to Exit
  Key:    H(q_session || "mix")

EXIT NODE:
  Input:  From Mix
  Action: Decrypt to server TLS endpoint, deliver
  Key:    H(q_session || "exit")

PATH ROTATION: Fresh random path every request (winding = 0)
```

---

## Why This Obsoletes VPNs

| VPN Architecture | httpc Architecture |
|------------------|-------------------|
| **Trusted tunnel** to single provider | **Trustless physics** — no intermediary |
| **Provider sees all traffic** | **No party sees both ends** (3-hop mixnet) |
| **Persistent IP = identity** | **Ephemeral dipole** — identity per-session |
| **Traffic correlation possible** | **Winding = 0** — no closed loop to correlate |
| **DNS leaks, split-tunnel risks** | **Zero DNS** — direct IP + encrypted SNI |
| **Single jurisdiction** | **Global mixnet** — no single legal exposure |

**VPN = trusted intermediary. httpc = trustless mathematical guarantees.**

---

## Boundary Verification Matrix

| Verification Axis | Legacy Limitation | httpc Boundary Invariant |
|-------------------|-------------------|--------------------------|
| **Traffic Analysis** | R0 > 1 reveals topology | R0 ≡ 1.0, winding = 0, no amplification |
| **Identity Correlation** | Persistent IP/fingerprint | Ephemeral dipole, self-destructing generator |
| **Transport Divergence** | CA compromise, cert transparency | Semantic seam (I≠E detected), dipole masking |
| **Nonconforming Epoch Replay** | Session tickets, bearer tokens | Per-request nonce + policy epoch + anti-replay |
| **Fingerprinting** | Stable TLS/HTTP signatures | Topological mixing = zero stable fingerprint |
| **Censorship / Blocking** | SNI, IP, certificate visible | Network sees only ∮E·dl=0 (indistinguishable from noise) |
| **Side Channels** | Timing, packet sizes | Fixed-size packets, constant-time mixnet |
| **Compromised CA** | Trust model broken | Self-certifying: seam + dipole = authorization |
| **Quantum (Future)** | Shor breaks ECDH | Post-quantum KEM (Kyber-1024) + quantum-token option |
| **Supply Chain** | Single codebase trust | North/South/Seam = independent decoder implementations |

---

## Post-Quantum Readiness

httpc is designed for cryptographic agility from day one:

| Layer | Classical (Today) | Post-Quantum (Ready) |
|-------|-------------------|---------------------|
| **Key Exchange** | X25519 / P-256 | Kyber-1024 (ML-KEM) |
| **Signatures** | Ed25519 / ECDSA | Dilithium / Falcon |
| **Symmetric** | ChaCha20-Poly1305 | AES-256-GCM / ChaCha20-Poly1305 |
| **Physical Factors** | FIDO2 / Passkey | Quantum tokens (Route B), QSS (Route C), Entanglement (Route D) |
| **Authorization** | Classical monotone policies | Quantum-access compilation (graph coloring of disjoint winners) |

The **quantum access compiler** (from pricklypair research) partitions any authorization policy into no-cloning-compatible quantum sectors — enabling seamless upgrade when quantum hardware is available.

---

## Deployment Model

### Self-Hosted Universal Worker (pricklypair Model)

- **Operator-controlled**: Runs on your infrastructure (Cloudflare Workers, Fly.io, bare metal, home server)
- **No central key vault**: Long-term secrets never leave your device
- **Agent-first**: AI agents receive scoped, time-bound, revocable delegations
- **open local/self-hosted software flat**: One price, no tiers, self-hosted license receipts

### Client Integration

- **Browser Extension**: Chromium, Firefox, Safari — seamless httpc upgrade
- **CLI**: `httpc request --intent "pay 0.05 BTC to addr" --policy "user AND device"`
- **API**: REST/gRPC for service integration
- **Mobile**: iOS/Android via platform passkeys

### Migration Path

1. **Phase 1**: httpc as privacy layer alongside HTTPS (dual-stack)
2. **Phase 2**: Native httpc services (payments, messaging, identity)
3. **Phase 3**: httpc-native internet — HTTPS becomes legacy compat

---

## Security objectives

1. **Identity Masking Theorem**: No polynomial-time network observer can distinguish httpc traffic from random noise without possessing both dipole halves.

2. **Anti-Amplification Theorem**: In httpc, the next-generation matrix is the identity; R0 ≡ 1.0 for all network paths.

3. **Seam Soundness**: If q_O(I) = q_O(E) and the mirror witness verifies, then the decoded effect equals the caller's intent.

4. **Forward Secrecy**: Compromise of long-term identity keys does not reveal past session generators or dipole secrets.

5. **Post-Quantum Reduction**: Kyber-1024 + quantum-token option provides IND-CCA2 under Module-LWE + no-cloning assumptions.

6. **Unlinkability**: Sessions are information-theoretically unlinkable; generator self-destruction prevents cross-session correlation.

---

## Specification Documents

| Document | Purpose |
|----------|---------|
| `HTTPC_SPEC.md` | Complete protocol specification (this document) |
| `httpc.py` | Reference implementation (all primitives verified) |
| `TRISTATE_SPEC.md` | Foundational physics (gauge fields, Hilbert topology, generators) |
| `docs/PRIMITIVE.md` | pricklypair semantic seam formalization |
| `docs/PUBLIC-STATE.md` | Public coordinate system and remote socket protocol |
| `docs/PHYSICAL-ROOT.md` | Physical factor authorization and mirror duality |
| `docs/QUANTUM-AUTHORITY.md` | Quantum access compilation and no-cloning boundaries |

---

## Getting Started

```bash
# Verify core primitives
python3 httpc.py

# Expected output: ALL httpc VERIFICATIONS PASSED
# [1] Ephemeral Generator  →  self-destructing at L
# [2] Dipole Identity      →  complete field = 0
# [3] Topological Mixnet   →  winding = 0, no amplification
# [4] Semantic Seam        →  North/South equivalence + mirror witness
# [5] Physical Root Gate   →  policy evaluation + mirror availability
# [6] Anti-Amplification   →  R0 = 1.0 exactly
# [7] Full Round-Trip      →  end-to-end seam verification
```

---

## Roadmap

| Phase | Timeline | Deliverables |
|-------|----------|--------------|
| **1. Core Physics** | Months 1-3 | Dipole identity, R0≡1 transport, ephemeral generator, 3-hop mixnet |
| **2. Semantic Layer** | Months 3-5 | North/South/Seam, observation language, mirror witness, independent decoders |
| **3. Authorization** | Months 5-7 | Physical root (FIDO/passkey/dice), policy engine, agent delegation, recovery |
| **4. Hardening** | Months 7-9 | Kyber-1024, constant-time mixnet, formal verification (Lean), red team |
| **5. Deployment** | Months 9-12 | Self-hosted worker, browser extensions, CLI/API, open local/self-hosted software flat |

---

## Conclusion

httpc is not "HTTPS with privacy features." It is a **new protocol physics** — the first internet transport where:

- **Identity is a relation**, not an attribute (dipole masking)
- **Amplification is mathematically impossible** (R0 ≡ 1.0)
- **Sessions leave no trace** (ephemeral self-destructing generators)
- **Topology changes every request** (winding = 0 topological mixing)
- **Authorization is explicit and verified** (semantic seams + physical roots)
- **Quantum readiness is native** (no-cloning compilation built-in)

**The internet was built on trust. httpc builds it on physics.**

---

*httpc — The Next-Generation Internet Protocol*
*Physics-native security. Mathematical privacy. Human-centric authorization.*
*Built from first principles. Impossible made standard.*