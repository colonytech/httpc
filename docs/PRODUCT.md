# httpc private product protocol

## Wire

One HTTPS CONNECT tunnel targets a configured service alias. The client authenticates the ingress with its own trust root, then starts a second TLS 1.3 session inside that tunnel and authenticates the gateway with a different trust root. The gateway accepts POST /v1/compute with canonical JSON. Client-origin forwarding headers are rejected. The relay does not forward HTTP request headers to the gateway; it pipes encrypted TLS bytes to one configured upstream.

the ingress observes the client address and configured gateway route while the gateway observes the ingress address and canonical operation, separating transport ingress from computation execution inside nested tls `1.3`.

## Operation

Binary version 1:
- one byte version, one byte register count, two bytes big-endian gate count;
- register count bytes (values 0..11);
- gate count groups of four bytes (control index, exchange index A, exchange index B, control value).

All three indices must differ and lie within the register range. The operation length is exact; trailing data is rejected. The declared JSON program is independently compared with the decoded operation. No additional effect fields or operations are accepted.

The signed request binds the version, audience, receiver, authority epoch, expiry, nonce, complete intent, raw bytes, pinned trust configuration hash and torsion transcript hash. Authority approvals are Ed25519 signatures over a domain-separated canonical request excluding the approvals array. The gateway fixes the roster and quorum; caller-selected keys or quorum are not accepted. It checks distinct public-key fingerprints, the configured workload limits, and exact recipient and epoch. The authority keys should reside on separate controlled devices in a real deployment.

## Computation certificate

The service reserves the nonce before execution. A successful result carries a domain-separated Ed25519 signature over the request hash, wire hash, torsion hash, issued time, audience, receiver, epoch, nonce, exact output and gate counts. The client verifies all bindings and the historical authority approvals. It independently verifies the output by running the inverse on CRT rails. The service signs its own issuance time. External timestamp assurance requires an independent time source.

Nonce reservation is an exclusive file create with file flush. Persistence is demonstrated across a gateway restart with the same directory. Replicated gateways require a shared atomic reservation store and failover tests. A failed operation consumes its nonce. Use a new authorized request for retry. Keep old trust snapshots to verify historical receipts; change the authority epoch and keys when revoking authority.

## operational scope and threat model

bounded gate and register counts, payload size limits, idle timeouts, and relay tunnel lifetime bounds enforce deterministic resource isolation with zero shell or arbitrary fetch capability.

The gateway runs the bundled [pricklypair integer primitive](../evidence/SOURCES.md) before execution. The signing CLI exercises software-key authority. Live physical checkpoints and grant issuance through pricklypair remain a separate release gate.

The computation client uses HTTPS CONNECT with nested TLS. The [custody client](../deploy/CUSTODY.md) exercises blind issuance and fixed-size padded frames in a separate loopback test. The [verification register](CLAIMS.md) tracks each implementation. Computation requires separate acceptance for blind issuance, padding, batching, independent operators, ECH, post-quantum handshakes, RFC 9458 OHTTP and MASQUE.
