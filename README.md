# httpc

**HyperText Transfer Protocol Conjugate**

Authority, operation and observation, bound across the network.

httpc preserves the observable effect of an authorized operation across different representations and execution environments. Its conjugate primitive connects exact state contraction, private credential issuance, independently decoded intent and verifiable results.

The first custody client retrieves committed web content through blind, one-use credentials and an encrypted ingress. The computation client verifies reversible programs independently of the machine executing them.

## Install

Requires Node.js 22 or later and OpenSSL. Lean 4.33.1 checks the mathematical proofs.

    git clone https://git.colony.technology/httpc.git
    cd httpc
    npm ci
    npm run demo:custody
    npm run demo

## The primitive

For a state transition F(s,a) = (o,t), the retained transition G satisfies G(π(s),a) = (o,π(t)). All finite observable traces are preserved under this projection.

The authority engine compiles the minimal observable quotient. The issuer commits its transition table; the client verifies each issuance against that commitment. A blind credential binds the authorized read to its exact operation. The gateway independently decodes the operation, checks its mirror commitment and returns a content proof.

## Results

| Measurement | Result |
|---|---:|
| Authorization states | 4,160 → 2,884 |
| Source transitions independently checked | 33,280 |
| Repeated logical transitions summarized | 10¹² in 13 table lookups, after precomputation |
| Finite reversible gate cases | 20,736 |
| Custody acceptance | 22/22 |
| Computation acceptance | 24/24 |
| Original regression tests | 14/14 |
| Lean declarations | 9 |

The repeated-transition measurement describes exact logical composition, not network requests. The custody and computation journeys run through local sockets; the custody client retrieves committed HTML.

## Verify

    npm test
    npm run accept
    npm run accept:custody
    npm run prove

## Specification

- [Conjugate primitive](docs/CONJUGATE.md)
- [First custody client](deploy/CUSTODY.md)
- [Computation protocol](docs/PRODUCT.md)
- [Aquarius mathematical transfer](docs/AQUARIUS.md)
- [Attested provider profile](docs/ATTESTED-PROVIDER.md)
- [Acceptance evidence](evidence/)
- [Original design](httpc.md)

The next network implementation connects independently operated relays, attested providers, dynamic web operations and browser clients. The objective is a native web protocol for verifiable operations and private communication.

## Connected Stack

- **minefield** (shared-state bitcoin soft-fork bip `v0.4.1`, co-rotating `184`-byte binary `HTTPC02` `0x80020000` air-gap with `O(log2 delta_k)` binary lifting, and zenodo doi `10.5281/zenodo.24793002`): `https://git.colony.technology/minefield`
- **denserender** (native `softspace` resolution-unbounded gpu render engine on apple metal and rust `wgpu`, `859x` speedup): `https://git.colony.technology/denserender`
- **particleaccelerator** (unified pass h metal/cuda cavity engine, co-rotating `HTTPC02`, `532.31 PH/s` m1 `SSTen-MCT21` 21-cycle resonance, and `34.13 TH/s @ 1.71 J/TH` tesla t4 `SSTen-B1-4B`): `https://git.colony.technology/particleaccelerator`
- **frac** (bare-metal native linux on `softspace` built on omarchy with zero gate simulation, bios 3-stage saturation, and elastic `10^15` b cavity paging): `https://git.colony.technology/frac`
- **pricklypair** (keyless boundary authority and mirror policy algebra): `https://git.colony.technology/pricklypair`
- **softspace** (`softspace` and `softerspace`, ietf `draft-lmtlssss-softspace-03` submission `173872`, zenodo doi `10.5281/zenodo.24985270`; staged `draft-lmtlssss-softspace-04` with `IMP-9` `224 B` incremental seals, `HWM1-SL2` / `Da'at-20` compact framing, and `T-N2` sparse wave tunnels; archival `-02` submission `173840`, doi `10.5281/zenodo.24959973`): `https://git.colony.technology/softspace`
- **speedrunpapi** (local universal engine for building and verifying exact native programs in `softspace`): `https://git.colony.technology/speedrunpapi`
- **aquarius** (Paper 2.2.0, `290` Lean 4.35.0 declarations across `22` modules, Theorems `A0–A26`, Concept DOI `10.5281/zenodo.24620018`): `https://github.com/aquariuslab/aquarius`

[License](LICENSE) · [Citation](CITATION.cff) · [Security](SECURITY.md)
