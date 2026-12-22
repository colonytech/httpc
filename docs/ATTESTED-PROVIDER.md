# Attested provider profile

shc's operator reported a real-hardware amd sev-snp gateway run on image `be546be` whose launch measurement matched the offline prediction (`609bd745`), rejecting adversarial cases with transit tunnel, bgp, customer-specific exit ip, underlay isolation, zero secrets in the inspected host-memory dump, and an operator-scoped blesta base. full measurements, image manifest, attestation report, endorsement chain, and exact artifacts form the admission bundle for live integration while this specification stays read-only.

## Composition

- pricklypair authorizes exact intent and supplies the authority policy.
- An attested SHC confidential guest hosts the httpc gateway; generate the TLS and receipt private keys inside that guest.
- httpc verifies the authorized binary operation and independently checks the computed result through its aquarius quotient spine.
- SHC's customer-specific egress and isolated underlay are candidate network substrate controls. A dedicated exit IP remains linkable across traffic using that IP; independent ingress and credential privacy are separate requirements.

## Admission contract

The client supplies a fresh random 32-byte challenge. The guest obtains a fresh SNP report whose 64-byte REPORT_DATA is SHA-512 of a domain-separated canonical object containing the challenge, audience, gateway TLS SPKI SHA-256, receipt-signing SPKI SHA-256 and exact httpc trust-configuration SHA-256. Specify the canonical encoding in the interop fixture before use. The client retains its original challenge and expected keys; a guest-supplied expectation is not authoritative.

Use a reviewed SNP verifier. Verify the report signature and AMD endorsement chain (VCEK or VLEK as applicable), current TCB acceptance and revocation policy, guest policy including debug prohibition, VMPL, exact complete expected launch measurement and REPORT_DATA. Pin the measured boot manifest and enforce the chain from measured launch to the actual immutable application and configuration. The client then confirms TLS possession of the bound key and independently verifies receipts against the bound receipt key. Treat unknown measurements, stale or substituted challenges, unverifiable chains, unexpected policy and key substitution as reject. Keep the attestation-bound session short and re-attest on restart or key/configuration change.

AMD reference: SEV-SNP Firmware ABI specification 56860, https://www.amd.com/content/dam/amd/en/documents/developer/56860.pdf.

sev-snp attestation verifies measured launch and platform state within its hardware threat model, paired directly with `httpc`'s offline-verifiable inverse computation receipts and memory-inspection checks.

## First joint acceptance

1. Obtain the provider-approved pilot endpoint, complete expected measurement and signed image manifest, plus the guest report acquisition and verification interface.
2. Deploy the unchanged private httpc gateway in a measured image. Establish keys inside the guest; bind both keys and the trust policy to a fresh client challenge. Reject an altered image, stale challenge, different key and debug-enabled policy.
3. Run the existing httpc CLI journey through the attested guest. Verify the known correct result; reject a validly signed incorrect result, altered intent, revoked epoch and replay after restart.
4. Observe the customer exit IP, underlay isolation, and independently inspect ingress/gateway packet traces. Keep the ingress failure domain independent. Measure direct and relay latency with matched same-region workloads.
5. Exercise lifecycle: private provision, attest, activate, rotate, revoke, destroy. Verify receipt keys cannot be reused across guests without explicit policy. Provisioning and usage accounting remain provider-controlled.

- **interface status:** admission contract defined over the operational local `httpc` baseline ahead of live shc attestation deployment.

## Production service lifecycle evidence (operator report, 2026-11-29)

The follow-up production journey reports: matching SNP measurement, debug disabled, secrets released after attestation; BGP propagation without disrupting existing prefixes; a paid fixture order through the real portal using internal credit; live WireGuard client with customer-specific egress and provider DNS; inbound port forwarding tested from multiple countries, unforwarded port closed; customer PTR propagation; suspend and unsuspend followed by re-handshake; OATH release chain PASS 11/11, hardware-rooted. The operator supplied this receipt. Local reproduction requires the admission bundle listed above. Customer identifiers, network addresses and usage accounting records are intentionally omitted.

Map the existing provider lifecycle to httpc: provision an isolated guest; attest and bind its receipt and TLS keys; activate the scoped authority epoch; verify the authorized computation through the guest; suspend both transport admission and new operation authority on service suspension; re-attest and issue a fresh epoch before reactivation; revoke authority and release resources on cancellation. Check that stale receipts remain independently verifiable against their original trust snapshot while revoked authority cannot authorize new requests. OATH release evidence is a candidate provenance input; verify its format and signature chain before consuming it programmatically.

The operator reports an address-allocation correction awaiting independent review and deployment, followed by cancellation testing. Public sales remain restricted; fixture accounting and commercial launch remain provider decisions. A pilot uses an explicitly allocated service, not the provider's order or usage accounting workflow. No purchase, provisioning, public release, or provider-side change has been made.
