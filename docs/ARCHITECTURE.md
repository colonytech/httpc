# httpc architecture and verification plan

## Layering

**A. Existing standards-based channel:** TLS 1.3 over a suitable transport (QUIC where appropriate). Use authenticated endpoints, secure name resolution and ECH where available. Keep ordinary HTTPS compatibility during development.

- **ephemeral request context:** derive separated encryption and channel-binding keys from an authenticated ephemeral key exchange with unique nonces, epochs, bounded lifetimes, and explicit application memory zeroization layered over standard transport security.

**C. Privacy routing (proposed):** a minimum three-relay path (entry, mix, exit) with independently operated nodes. Entry learns sender address, exit learns destination. Global passive correlation, collusion, volume/timing signatures, active injection, long-lived connections, cover-traffic economics, availability and censorship remain design threats. Protect routes with authenticated layered encryption, replay handling, adaptive traffic shaping, path selection, batching and measured cover traffic. “Winding = 0” is a symbolic topology condition, not an anonymity proof.

**D. Semantic seam:** canonical intent and independently decoded raw operation bytes map to a common closed observation schema. Unknown effects and ambiguous encodings reject. Bind both observations, raw-byte hash, session, audience, receiver, epoch, expiry and policy digest to the authorization transcript. Each signer must be able to review meaningful semantics; a hardware touch alone does not mean the person inspected a transfer amount.

- **pricklypair authority:** reuse owner-controlled factor enrollment, scoped agent grants, denial/revocation, and permission policies so target services validate exact approved operations alongside hardware attestation when deployed on physical tokens.

## “Physics-native” vocabulary and reality checks

- **Dipole identity**: interesting identity-hiding metaphor; cancellation of +q and -q in a gauge expression does not remove IP headers, hop metadata or traffic timing. A full protocol must define precisely which observer learns what.
- **R0 ≡ 1**: one application request may be represented as an identity map. DNS, handshakes, retries, packet loss, address discovery and transport control remain measurable network events. Specify a counted event and test trace bounds instead of claiming zero branching on every network.
- **Fresh generator / self-destruct**: deletion and key rotation require implementation-level memory lifecycle tests. Hiding long-term traffic links requires unlinkable network metadata, not only a fresh scalar.
- **Zero-winding paths**: route variation can increase uncertainty under chosen threat conditions, while real mix-network anonymity depends on traffic volume, delay distributions, cryptographic layers and adversary reach.
- **Mirror witness**: mathematical consistency checks become a security control only when an independently implemented decoder covers every meaningful operation effect and witness verification is authenticated.

## Security measurements

1. **End-to-end:** independently decoded effect equals authenticated intent, under actual bytes, schema and target service. Negative tests: hidden fields, duplicate keys, unknown effects, malicious builder, substitution.
2. **Channel:** wrong hostname/RP, wrong recipient, key confirmation failure, cross-session replay, compromised coordinator, downgrade and renewal.
3. **Mixnet:** sender/recipient correlation accuracy against no-relay and ordinary TLS baselines, at low/high volume, with active adversaries, honest-majority and compromised-node cases. Record p50/p99 latency, bandwidth and cover-traffic overhead.
4. **Recovery:** individual factor compromise, quorum collusion, offline nodes, reset, epoch rollback, cold recovery and stolen device.
5. **Post-quantum:** separately test standards-based hybrid handshakes. NIST standard calls the scheme ML-KEM-1024, not an interchangeable pre-standard “Kyber-1024” wire form.
6. **Acceptance:** independent protocol audit and tested implementation before value-bearing or privacy-critical public deployment.

## Product boundaries

The colony website is a distribution and documentation surface. A later httpc transport runs under participating operators' explicit control and uses pricklypair as an independent authority provider. The company does not assume all httpc users need the same physical factor policy or that every recipient can be represented with one RP-bound FIDO key.

### Key standards and research

- TLS ECH: https://www.rfc-editor.org/rfc/rfc9849.html
- QUIC/TLS: https://www.rfc-editor.org/rfc/rfc9000.html and https://www.rfc-editor.org/rfc/rfc9001.html
- NIST ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- Mixnet baseline (Loopix): https://arxiv.org/abs/1703.00536
- `pricklypair` source: `https://git.colony.technology/pricklypair`
