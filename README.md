# leanSPHINCS verifier for Ethereum (gas-optimized)

> **WARNING: research prototype, not audited, not for real funds.**

A gas-optimized version of the leanSPHINCS verifier from
[nconsigny/SPHINCS-](https://github.com/nconsigny/SPHINCS-), the original repository, whose history this one
keeps. It is cut down to the single layered verifier, with the WOTS chains and the tree climb unrolled (~82 K → ~73 K
gas per verify). It has the same scheme and the same verdicts on every signature, and it is checked against the
original's vectors, the executable spec and the halmos kernel proofs.

## Main stats

| | |
|---|---|
| **signature size** | **7,740 bytes** (public key 32 B) |
| **signing time** | **~0.04 s** per key and signature with the Rust signer (12 cores; ~0.1 s on one core), ~1.4 s with the Python reference (Apple M4 Pro). Stateless |
| **verify gas, on chain** | **~73 K** of execution (72,732–73,016 measured; 71,220–74,307 for any valid signature) |
| **standalone L1 verify transaction** | **~333 K gas**, set by the EIP-7623 calldata floor on the 7,908 B of calldata (measured on anvil, Osaka rules) |
| **USD on L1** (ETH ≈ $1,580, 3 Dec 2026) | **~$0.26** at 0.5 gwei, **~$2.10** at 4 gwei for the standalone transaction; the verifier's own 73 K inside a larger transaction is **~$0.06** at 0.5 gwei |

USD = gas × gas price × ETH price; both prices move, so recompute before relying on these. In a standalone transaction
the calldata floor (333 K) is above calldata plus execution (146 K + 73 K), so the signature's size, not the
verifier, sets the price.

One contract: a stateless post-quantum signature verifier for **leanSPHINCS as
[EthLib](https://github.com/ethereum/EthLib/pull/152) specifies it in Lean** (Keccak-256, hypertree 10+8+8, FORS
24×10, WOTS+C). It runs in plain EVM code over the native `keccak256` opcode: no precompile, no hard fork. It is
deployed once and shared, and every account passes its own key.

```solidity
interface ILeanSphincsLayered {
    function verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes calldata sig) external pure returns (bool);
}
```

| | |
|---|---|
| security | **127-bit SUF-CMA up to 1.18·10⁹ signatures per key** (2^30.1), proved in the sphincs.art Lean model |
| public key | 32 B, `root ‖ P`, passed as `pkSeed = P ‖ 0¹⁶`, `pkRoot = root ‖ 0¹⁶` |
| signature | 7,740 B |
| verify gas | **~73 K** (72,732–73,016 measured; 71,220–74,307 for any valid signature) |
| bytecode | 21,375 B (chains unrolled), no metadata hash |

## Why this verifier

This repo used to carry about twenty SPHINCS+ variants. They were cut down to the one with the largest proved
signature budget at full security:

| leanSPHINCS set | Signatures per key at ~128 bits | Proof | Sig | Verify |
|---|---|---|---|---|
| **layered 10+8+8, FORS 24×10 (this one)** | **1.18·10⁹ at 127 bits, any (stateless) signer** | Lean | 7,740 B | ~73 K |
| one tree h=26, FORS 24×10 | 1.15·10⁹ at 127 bits, only with a full 16 MiB key (22 M / 210 K pruned) | Lean | 5,684 B | ~53 K |
| one tree h=26, FORS 20×9 / 13×12 | ~1.1·10⁸ (estimates) | none | 4,660 / 4,164 B | ~44 / ~39 K |

Everything removed, including the ERC-4337 and EIP-8141 accounts, is in the git history and in [the original repository](https://github.com/nconsigny/SPHINCS-).

## Gas

| What | Gas |
|---|---|
| `verify`, verifier call frame | 72,732 – 73,016 (6 KATs + a fresh signature) |
| `verify`, any valid signature (fitted bound; the tests gate at 74,500) | 71,220 – 74,307 |
| `verify` seen from a calling contract (CALL + ABI encoding) | 74,501 – 74,785 |
| `LeanSphincsLayeredLib.verify` inline, integrator frame (vs a warm / cold call) | 73,856 (75,661 / 78,161) |
| rejection with an inadmissible bottom counter (e.g. an all-zero dummy signature) | ~38 K |
| standalone `verify` tx on mainnet rules (EIP-7623 floor on 7,908 B of calldata) | ~332 K (estimate) |
| EIP-8141 frame tx (VERIFY + transfer), ethrex testnet, measured (earlier verifier) | 516,906 |

**Calldata dominates.** The 7,740-byte signature costs about 310 K under the EIP-7623 floor, roughly 4× the
verifier's execution. Of the ~73 K, the 466 `keccak256` calls (492 Keccak-f permutations) are ~20 K. The rest is
staging 16-byte values into hash inputs, which the hand-written Yul does without masking. The WOTS chains and the
tree climb are fully unrolled with literal offsets: as loops, via-IR spent ~9 K per verify on loop variables and
stack shuffling (82 K → 73 K). That is what makes the runtime 21 KB. Fully unrolling FORS too would save ~1 K more
but needs ~33 KB, over the 24,576-byte limit; partial FORS unrolls cost gas. The unrolled blocks are the same
text as before, so the proofs and the source guard cover each copy. Estimate gas with a real
signature, not a dummy: rejections exit early.

## Correctness and formal verification

Four layers, from the Lean down:

1. **Executable spec**: `spec/LeanSphincsLayeredSpec.sol`, a plain transcription of EthLib's Lean definitions
   (each function names the definition it restates). It reproduces the Lean known answer and its intermediate
   values. It is a reference only, never deploy it: it costs millions of gas.
2. **Proved kernels**: `test/LeanSphincsLayeredKernels.t.sol` proves with halmos (SMT, every input, every path) that
   the verifier's bit-level kernels equal the spec. That covers the SWAR digit sum, the chain step counts, all
   address encodings (chain, leaf, node, message, FORS leaf, nine FORS node levels, each layer's encoding and tree
   word) and the FORS leaf indices from the byte-reversed digest. A guard test fails if any of the 63 proved snippets
   no longer appears verbatim in the verifier. Mutants of the kernels are caught with counterexamples.
3. **Differential and conformance tests**: `test/LeanSphincsLayeredTest.t.sol` runs all 24 EthLib `verify` vectors,
   the EthLib `sign` outputs, the Lean known answer, 6 KATs with per-layer target-sum edge cases, fuzzed tampering,
   random signatures with ground counters, malformed ABI, and the verifier against `Spec.verify` (same verdict,
   same revert data).
4. **Fuzzing with fresh keys**: `test/LeanSphincsLayeredRustFuzz.t.sol` signs under fuzzed seeds and messages with
   the Rust signer over FFI (~670 fresh signatures per run). The verifier, the inline library, the spec and the
   Rust verifier must accept every one within the gas ceiling, and reject every fuzzed single-byte tampering,
   other message and other key. `test/LeanSphincsLayeredLibTest.t.sol` fuzzes the library against the verifier.

Not proved: memory placement (that no stray low half of a 32-byte store reaches a hash input) and the order of hash
calls. Those are covered by the vectors, the differential tests and a 52-mutant run, and documented invariant by
invariant in the verifier (HASH WINDOW, MASKING, L/R PLACEMENT). The 127-bit bound is a theorem about the
sphincs.art model; EthLib proves functional correctness and domain separation, not the link to that model.

## Use it

```bash
git submodule update --init                  # forge-std
pip install pycryptodome eth-abi             # the Python signer, for the FFI test and the fixtures
cargo build --release --manifest-path rust/Cargo.toml   # the Rust signer (the fuzz suite signs with it)
forge test                                   # 57 tests
pip install halmos && halmos --match-contract LeanSphincsLayeredKernels   # the proofs, ~7 s
forge script script/Deploy.s.sol --rpc-url <rpc> --broadcast --private-key <key>   # CREATE2, same address everywhere
```

`script/Deploy.s.sol` deploys through the deterministic CREATE2 deployer with a zero salt. Because the bytecode carries
no metadata, the address depends only on the code and compiler settings (solc 0.8.33, via-IR, 200 runs):
`0x5c9c5020f2eCe2feacCEa2d8a7D092b57568259E`.

Signing: `rust/` is a Rust crate with the signer and an off-chain verifier. It is a function-for-function port of
the Python reference and reproduces EthLib's vectors, the Lean known answer and the KATs byte for byte. Its CLI
matches the Python one:

```bash
cd rust && cargo build --release
target/release/leansphincs-layered keygen-file my.lslk          # fresh key file (0600), prints root ‖ P
target/release/leansphincs-layered sign-key my.lslk 0x<msg32>   # abi.encode(pkSeed, pkRoot, sig), ~0.04 s
target/release/leansphincs-layered verify 0x<pk32> 0x<msg32> 0x<sig>
```

For the browser, build it to WASM (81 KB). That exports a `LeanSphincsSigner` class (`new(seed)`, `publicKey()`,
`pkSeed()`, `pkRoot()`, `sign(msg)`) plus `keyGen` and `verify`:

```bash
cargo build --release --target wasm32-unknown-unknown --no-default-features --features wasm
wasm-bindgen --target web target/wasm32-unknown-unknown/release/leansphincs_layered.wasm --out-dir pkg
```

The Python reference (`script/leansphincs_layered_signer.py`, same commands) stays the readable reference.

**Never sign more than 2³⁰ messages with one key, and never reuse a seed in another scheme.** Nothing on chain
counts signatures.

## Files

```
src/LeanSphincsLayeredAsm.sol      the verifier
src/ILeanSphincsLayered.sol        its interface
src/LeanSphincsLayeredLib.sol      the same verifier inline (generated: script/gen_lib.py)
spec/LeanSphincsLayeredSpec.sol    the executable spec (reference only)
test/LeanSphincsLayeredTest.t.sol      conformance, differential and gas tests
test/LeanSphincsLayeredKernels.t.sol   halmos proofs of the kernels + the source guard
test/LeanSphincsLayeredLibTest.t.sol   the inline library against the verifier
test/LeanSphincsLayeredRustFuzz.t.sol  fuzzing with fresh keys signed by the Rust signer
test/fixtures/                     EthLib's vectors (CC0) and the KATs
rust/                              the Rust signer and verifier (CLI, library, WASM)
script/Deploy.s.sol                CREATE2 deployment
script/leansphincs_layered_signer.py, make_leansphincs_layered_kat.py, ethlib_sphincs_fixture.py
docs/leanSphincs-layered-keccak.md the byte-level spec summary (EthLib's Lean module is normative)
docs/deployments.md                testnet deployments
```

Licensed under the terms in [LICENSE](LICENSE).
