# httpc

**hypertext transfer protocol conjugate**

httpc binds authority, operation, and observation in uniform `4,096`-byte `HTTPC02` frames. an authorized operation keeps its observable effect across different representations and execution environments.

its conjugate primitive connects exact state contraction, private credential issuance, independently decoded intent, and verifiable results.

the first custody client retrieves committed web content through blind, one-use credentials and an encrypted ingress. the computation client verifies reversible programs independently of the machine executing them.

## install

requires node.js 22 or later and openssl. lean 4.33.1 checks the mathematical proofs.

```bash
git clone https://git.colony.technology/httpc.git
cd httpc
npm ci
npm run demo:custody
npm run demo
```

## the primitive

for a state transition `F(s,a) = (o,t)`, the retained transition `G` satisfies `G(π(s),a) = (o,π(t))`. all finite observable traces are preserved under this projection.

the authority engine compiles the minimal observable quotient. the issuer commits its transition table; the client verifies each issuance against that commitment. a blind credential binds the authorized read to its exact operation. the gateway independently decodes the operation, checks its mirror commitment, and returns a content proof.

## results

| measurement | result |
|---|---:|
| authorization states | 4,160 → 2,884 |
| source transitions independently checked | 33,280 |
| repeated logical transitions summarized | 10¹² in 13 table lookups, after precomputation |
| finite reversible gate cases | 20,736 |
| custody acceptance | 22/22 |
| computation acceptance | 24/24 |
| original regression tests | 14/14 |
| lean declarations | 9 |

the [policy run](evidence/conjugate-journey.json) precomputed 152,852 entries. thirteen lookups then gave the final state and the exact count of 64 accepted actions across 10¹² logical transitions. a separate socket test retrieved committed html. the [computation run](evidence/journey.json) verified the result across two local tls connections.

## verify

```bash
npm test
npm run accept
npm run accept:custody
npm run prove
```

## specification

- [conjugate primitive](docs/CONJUGATE.md)
- [verification register](docs/CLAIMS.md)
- [first custody client](deploy/CUSTODY.md)
- [computation protocol](docs/PRODUCT.md)
- [aquarius mathematical transfer](docs/AQUARIUS.md)
- [attested provider profile](docs/ATTESTED-PROVIDER.md)
- [acceptance evidence](evidence/)
- [original design](httpc.md)

the next network implementation connects independently operated relays, attested providers, dynamic web operations, and browser clients. the objective is a native web protocol for verifiable operations and private communication.

## connected stack

- **minefield** (shared-state bitcoin soft-fork bip `v0.4.1`, co-rotating `184`-byte binary `HTTPC02` `0x80020000` air-gap with `O(log2 delta_k)` binary lifting, and zenodo doi `10.5281/zenodo.24793002`): `https://git.colony.technology/minefield`
- **denserender** (native `softspace` resolution-unbounded gpu render engine on apple metal and rust `wgpu`, `859x` speedup): `https://git.colony.technology/denserender`
- **particleaccelerator** (unified pass h metal/cuda cavity engine, co-rotating `HTTPC02`, `532.31 PH/s` m1 `SSTen-MCT21` 21-cycle resonance, and `34.13 TH/s @ 1.71 J/TH` tesla t4 `SSTen-B1-4B`): `https://git.colony.technology/particleaccelerator`
- **frac** (bare-metal native linux on `softspace` built on omarchy with zero gate simulation, bios 3-stage saturation, and elastic `10^15` b cavity paging): `https://git.colony.technology/frac`
- **pricklypair** (keyless boundary authority and mirror policy algebra): `https://git.colony.technology/pricklypair`
- **softspace** (`softspace` and `softerspace`, ietf `draft-lmtlssss-softspace-05`, zenodo doi `10.5281/zenodo.25464671`, concept doi `10.5281/zenodo.24782016`): `https://git.colony.technology/softspace`
- **pulsar** (sovereign nested kinetic pod engine unifying hosted open-weight models and native innerface computation grounded in `aquarius 2.2.2` doi `10.5281/zenodo.25464866`, `v1.0.0`, doi `10.5281/zenodo.25465349`): `https://git.colony.technology/pulsar` · `https://github.com/aquariuslab/pulsar`
- **highwayman** (`draft-lmtlssss-highwayman-00`, `grp1` geometric round-point lateral line, doi `10.5281/zenodo.25464654`): `https://git.colony.technology/highwayman`
- **liquidlight** (`draft-lmtlssss-liquidlight-01`, display-observer optical transport, doi `10.5281/zenodo.25464699`): `https://git.colony.technology/liquidlight`
- **pbit** (constant `237,600` b dyadic petabit manifold): `https://git.colony.technology/pbit`
- **softshell** (outer language boundary membrane and `n3a = 0` shield, doi `10.5281/zenodo.25454108`): `https://git.colony.technology/softshell`
- **leanonme** (lean 4.35.0 formal specification spine `v1.1.0`, doi `10.5281/zenodo.25464635`): `https://git.colony.technology/leanonme`
- **speedrunpapi** (local universal engine for building and verifying exact native programs in `softspace`): `https://git.colony.technology/speedrunpapi`

[license](LICENSE) · [citation](CITATION.cff) · [security](SECURITY.md)
