# aquarius research transfer

- **primary source:** aquarius: exact reading and writing in a closed circulation, `1.9.0`, doi `10.5281/zenodo.24807975` (concept doi `10.5281/zenodo.24620018`; initial `v0.3.0` transfer pinned against `1.7.0`, doi `10.5281/zenodo.24660792`). source release receipt records `159` lean declarations across `19` files (theorems `a0` through `a20`), zero `sorry`, zero custom axioms (lean `4.35.0`). the published prototype `1.5.0` lives at doi `10.5281/zenodo.24665054` alongside gpu measurements and epfl circuit submissions.

## Executable mathematical transfer

A0, StateContraction.lean:
- A0_quotient_map_iff and A0_iter_contraction establish the exact quotient conditions.
- mordell12Equiv splits Z/12 into Z/3 and Z/4. Reconstruction is (4a + 9b) mod 12.
- The wire representation retains all registers and every gate. No security-relevant effect is discarded.

A14, Reversible.lean:
- A14_cswap_involutive and A14_net_perm establish the controlled-swap primitive and reversibility.
- The product generalizes the control test to a selected Z/12 value. A local proof establishes the involution when control and exchange registers are distinct.
- Adjacent equal swaps cancel. A stack reduces this identity to a fixed point in a single pass. The executor normalizes the two exchange indices before cancellation.

A18, SapphireFormFactors.lean:
- A18_form_factor_eval and A18_cross_medium_transfer require matching encodings, commuting flow and factored decoding. A18_compression_lifts_to_all_media requires those same compatibility conditions for the refinement.
- Packed execution and residue-rail verification instantiate that transfer at the digital gate level. The product's Lean proof project_gate establishes commutation for one gate, and reverse_run and output_unique establish the reverse-check implication for arbitrary finite lists of involutions.
- The verifier runs the original uncontracted program backwards, independently of the executor's contraction. If it reaches the exact authorized input, invertibility makes the claimed output unique. It rejects a wrong answer signed by the actual fixture service key.

A19, SwitchAtRest.lean:
- A19 describes a change in stiffness at zero displacement.
- The software places its own boundary at receipt issuance. Authorization, nonce reservation, execution and independent verification must all succeed before the service issues a receipt. The software check concerns transaction order. Energy measurements belong to the physical apparatus.

the paper's dark optical seam and multi-medium formalism guide the conjugate architecture, where the exact torsion witness supplies public consistency data paired with authenticated transcripts and keys for cryptographic integrity.

## verified receipts and architecture scope

the formal proof source is `proofs/Spine.lean` with checked declarations listed in `evidence/lean-axioms.txt`. the executable journey verifies all `20,736` combinations of three `z/12` registers and control value, plus a `2,001`-gate program contracting to one executed gate while the independent inverse checks all original gates.

the certificate verifies deterministic reversible programs via linear reverse execution and prepares the exact quotient-spine interface (`encoding`, `transition`, `decoding`) for `aquarius` junction hardware, gpu, and physical backends.
