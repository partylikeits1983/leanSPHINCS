# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

One on-chain verifier: **leanSphincs-layered** (`src/LeanSphincsLayeredAsm.sol`, contract `LeanSphincsLayeredAsm`),
leanSPHINCS as EthLib specifies it in Lean (ethereum/EthLib PR #152, `EthLib/Cryptography/Sphincs/` at `aa99d5f`;
**the Lean module is normative**). Research prototype, not audited. Keep the repo minimal: verifier, interface, spec,
tests, signer, deploy script. Other SPHINCS+ variants and the account contracts were removed on purpose (git history
before `leansphincs-layered-only`); do not reintroduce them.

- Keccak-256 opcode, n = 16; hypertree of 3 layers, heights 10 (top), 8, 8 (h = 26); FORS k = 24, a = 10, no root
  hash; WOTS+C v = 64, w = 4, T = 128 on every layer. 7,740-B signature, 466 keccak256 calls, ~74 K gas.
- EthLib's 16-byte address `lo4 ‖ hi3 ‖ type+32·step ‖ layer1 ‖ tree4 ‖ 0³`, hash input `P ‖ address ‖ payload`.
  Not a FIPS 205 ADRS. Byte-for-byte fixed: a change makes a different scheme.
- Keys high-aligned: `pkSeed = P ‖ 0¹⁶`, `pkRoot = root ‖ 0¹⁶`. A nonzero low half reverts "Invalid public key",
  and a length other than 7,740 reverts "Invalid sig length". Every other rejection **returns false**.
- Lifetime 2³⁰ per key (127 bits up to 1.18·10⁹ in the sphincs.art model). Nothing counts signatures.

## Verification structure (keep it intact)

- `spec/LeanSphincsLayeredSpec.sol`: the executable spec, a plain transcription of the Lean (each function names its
  Lean definition). Reference only: never deploy it, never optimise it.
- `test/LeanSphincsLayeredKernels.t.sol`: halmos proofs (`check_*`, `@custom:halmos --loop 64`) that the verifier's
  word-packing kernels equal the spec, for all inputs. `testKernelsAreTheVerifiers` checks that every proved snippet
  appears verbatim (whitespace and `//` comments aside) in the verifier source.
  **If you edit the verifier**: update the matching kernel and snippet, re-run halmos, and confirm no loop-bound
  warning. A halmos "PASS" with a loop-bound warning is not a proof.
- `test/LeanSphincsLayeredTest.t.sol`: EthLib vectors, the Lean known answer, KATs, tampering, random signatures,
  the gas ceiling (`VERIFY_GAS_MAX = 75,900`), and the verifier against `Spec.verify` (same verdict, same revert data).
- The verifier's assembly deliberately clobbers the free-memory pointer and exits only by `return`/`revert`. It is
  NOT memory-safe in the Yul sense: never add a fall-through exit or the `memory-safe` annotation. Its HASH WINDOW,
  MASKING and L/R PLACEMENT comments are the invariants the unproved part rests on.
- The 64 WOTS chains run as 16 calls to one `chainBlock` (4 chains); the 10 tree-climb levels are written out with
  literals. As loops via-IR spent ~9 K gas more; writing out all 64 chains saves ~1.5 K but costs ~1,900 lines, and
  readability won. The source guard pins the 16 call offsets. The gas bound in the tests is a zero-residual fit with
  one cost per chain (the compiler inlines some chainBlock calls and not others), so re-fit it after any change.
- `src/LeanSphincsLayeredLib.sol` is generated from the contract by `script/gen_lib.py`: regenerate after any
  verifier edit.

## Commands

```bash
git submodule update --init                 # forge-std only
pip install pycryptodome eth-abi halmos     # the FFI test needs pycryptodome on the python3 that PATH resolves
cargo test --release --manifest-path rust/Cargo.toml    # Rust signer/verifier vs EthLib vectors, Lean KA, KATs
cargo build --release --manifest-path rust/Cargo.toml   # needed by test/LeanSphincsLayeredRustFuzz.t.sol (skips without)
forge test -vv                              # 57 tests; -vv prints verify gas
python3 script/gen_lib.py --check           # src/LeanSphincsLayeredLib.sol is generated: never edit it by hand
halmos --match-contract LeanSphincsLayeredKernels                          # 9 proofs, ~7 s
python3 script/leansphincs_layered_signer.py ethlib-check test/fixtures/leansphincs-layered-ethlib.json  # ~20 s
python3 script/make_leansphincs_layered_kat.py --check
python3 -I script/ethlib_sphincs_fixture.py <ethlib-checkout-at-aa99d5f> --check
forge script script/Deploy.s.sol --rpc-url <rpc> --broadcast --private-key <key>   # CREATE2, zero salt
```

Foundry: solc 0.8.33 (pinned), via-IR, 200 runs, `bytecode_hash = "none"` and `cbor_metadata = false`, so the
bytecode and the CREATE2 address depend only on the code. `ffi = true`; read access to `test/fixtures` and `src`.

`rust/` (crate `leansphincs-layered`) ports the Python signer function for function, with the same CLI, and builds
to WASM (`--no-default-features --features wasm`). Keep the two byte-identical: testRustSignerEqualsPython and the
Rust vector tests check it. Python signer CLI (`script/leansphincs_layered_signer.py`): `sign <seed32> <msg32>`, `keygen <seed32>`, `keygen-file <path>`
(magic `LS-LYKEY`, 0600, never overwrites), `sign-key <path> <msg32>`, `verify <pk32> <msg32> <sig>`,
`ethlib-check <fixture>`. Stateless, ~0.5 M hash calls (~2.5 s) per signature.
