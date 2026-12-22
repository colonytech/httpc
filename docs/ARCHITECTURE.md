# httpc architecture and verification plan

## Layering

**A. Existing standards-based channel:** TLS 1.3 over a suitable transport (QUIC where appropriate). Use authenticated endpoints, secure name resolution and ECH where available. Keep ordinary HTTPS compatibility during development.

**B. Ephemeral request context.** Derive separated encryption and channel-binding keys from an authenticated ephemeral key exchange with unique nonces, epochs, bounded lifetimes, and explicit application memory zeroization layered over standard transport security.

**C. Privacy routing (proposed):** a minimum three-relay path (entry, mix, exit) with independently operated nodes. Entry learns sender address, exit learns destination. Global passive correlation, collusion, volume/timing signatures, active injection, long-lived connections, cover-traffic economics, availability and censorship remain design threats. Protect routes with authenticated layered encryption, replay handling, adaptive traffic shaping, path selection, batching and measured cover traffic. Zero winding specifies the route topology. Anonymity depends on what an observer can infer from traffic under the declared threat model.

**D. Semantic seam:** canonical intent and independently decoded raw operation bytes map to a common closed observation schema. Unknown effects and ambiguous encodings reject. Bind both observations, raw-byte hash, session, audience, receiver, epoch, expiry and policy digest to the authorization transcript. Show the amount and destination to each signer. A hardware touch records presence. Confirmation of the exact operation requires a separate review of those fields.

- **pricklypair authority:** reuse owner-controlled factor enrollment, scoped agent grants, denial/revocation, and permission policies so target services validate exact approved operations alongside hardware attestation when deployed on physical tokens.

## From the physical model to the network trace

- **Dipole identity** pairs +q and −q so their sum vanishes in the gauge expression. IP headers, hop metadata and traffic timing remain observable on the network. Record the fields each participant can see at each hop.
- **R0 ≡ 1** models one application request as an identity map. Define the counted event and check its bound in the application trace. Count DNS, handshakes, retries, packet loss, address discovery and transport control separately in the network trace.
- **Fresh generator / self-destruct** requires tests of the key lifecycle in memory, including rotation and deletion. Assess the fresh scalar and the linkability of network metadata across sessions separately.
- **Zero-winding paths** vary the route under a specified threat model. Measure anonymity against traffic volume, delay distributions, cryptographic layers and the observer's reach.
- **Mirror witness** checks the relation between intent and effect. Its use as a security control requires an independent decoder covering every meaningful effect and authenticated witness verification.

## Security measurements

1. **End-to-end:** independently decoded effect equals authenticated intent, under actual bytes, schema and target service. Test rejection of hidden fields, duplicate keys, unknown effects, malicious builds and substitution.
2. **Channel:** wrong hostname/RP, wrong recipient, key confirmation failure, cross-session replay, compromised coordinator, downgrade and renewal.
3. **Mixnet:** sender/recipient correlation accuracy against no-relay and ordinary TLS baselines, at low/high volume, with active adversaries, honest-majority and compromised-node cases. Record p50/p99 latency, bandwidth and cover-traffic overhead.
4. **Recovery:** individual factor compromise, quorum collusion, offline nodes, reset, epoch rollback, cold recovery and stolen device.
5. **Post-quantum:** separately test standards-based hybrid handshakes. NIST standard calls the scheme ML-KEM-1024, not an interchangeable pre-standard “Kyber-1024” wire form.
6. **Acceptance:** independent protocol audit and tested implementation before value-bearing or privacy-critical public deployment.

## Product boundaries

colony.technology distributes the software and documentation. The proposed multi-operator transport gives participating operators control of their routes. Each operator can use pricklypair as an independent authority and select the factors, recipient identities and quorum its policy requires.

### Key standards and research

- TLS ECH: https://www.rfc-editor.org/rfc/rfc9849.html
- QUIC/TLS: https://www.rfc-editor.org/rfc/rfc9000.html and https://www.rfc-editor.org/rfc/rfc9001.html
- NIST ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- Mixnet baseline (Loopix): https://arxiv.org/abs/1703.00536
- `pricklypair` source: `https://git.colony.technology/pricklypair`
