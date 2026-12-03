# SPHINCs- — a leanSPHINCS verifier for Ethereum

> **WARNING: research prototype, not for production.** The code has **not been audited** and is **not safe to use
> with real funds**.

This repo holds one post-quantum signature verifier: **leanSphincs-layered**, which is leanSPHINCS as
[EthLib](https://github.com/ethereum/EthLib/pull/152) specifies it in Lean, over the EVM's native `keccak256`. It runs
in plain EVM code, with no new precompile, so it works today without a hard fork. Around it sit two accounts that use
it: an ERC-4337 hybrid account and an EIP-8141 frame account.

## Why this verifier

The repo used to carry about twenty SPHINCS+ variants (the C-series, SLH-DSA-128-24, SHA-256 and BLAKE2b twins, and four
leanSPHINCS parameter sets). They were cut down to the one with the largest signature budget at full security. All of
them remain in git history before the `leansphincs-layered-only` cleanup.

| leanSPHINCS set | Signatures per key at ~128-bit | Proof | Condition | Sig | Verify |
|---|---|---|---|---|---|
| **leanSphincs-layered** (10+8+8, FORS 24×10) | **1.18·10⁹ (2^30.1) at 127 bits** | Lean (sphincs.art `h26_layered`) | any signer, stateless | 7,740 B | ~82 K |
| leanSphincs (h=26, FORS 24×10) | 1.15·10⁹ at 127 bits | Lean (proposal) | only with the Full 16 MiB key; 22 M / 210 K for pruned keys | 5,684 B | ~53 K |
| leanSphincs-f (h=26, FORS 20×9) | 1.19·10⁸ (estimate) | none | Full key | 4,660 B | ~44 K |
| leanSphincs-s (h=26, FORS 13×12) | 1.03·10⁸ (estimate) | none | Full key | 4,164 B | ~39 K |

leanSphincs-layered has the largest proved lifetime. It reaches it without a 16 MiB node cache or a
15.6·10⁹-permutation keygen, and it follows the normative EthLib spec. It pays for this with a larger signature and a
higher verify cost.

## Parameters

| | |
|---|---|
| hash | Keccak-256 (the EVM opcode), outputs truncated to n = 16 bytes |
| hypertree | d = 3 layers of heights 10 (top), 8, 8; h = 26 |
| FORS | k = 24 trees of height a = 10, no root hash |
| WOTS+C | 64 chains of w = 4 positions, target sum T = 128, 4-byte counter, no checksum chains |
| public key | 32 B = `root ‖ P`, passed to the verifier as two high-aligned words `pkSeed = P ‖ 0¹⁶`, `pkRoot = root ‖ 0¹⁶` |
| signature | 7,740 B |
| verification | 466 `keccak256` calls (492 Keccak-f permutations), constant |
| lifetime | **2³⁰ signatures per key**: 127-bit SUF-CMA in the ROM up to 1,182,000,000, proved in the sphincs.art Lean model |

Spec: [docs/leanSphincs-layered-keccak.md](docs/leanSphincs-layered-keccak.md). EthLib's Lean module is normative.

## Gas

Measured with forge 1.5.1 (solc 0.8.36, via-IR) on this branch (`forge test -vv`):

| What | Gas |
|---|---|
| `verify`, verifier call frame (6 KAT signatures) | **82,012 – 82,266** |
| `verify`, any admissible signature (fitted bound, gated by the tests at 83,700) | 80,395 – 83,482 |
| `verify`, `gasleft()` delta around an external call | 83,781 – 84,035 |
| ERC-4337 `validateUserOp` (ECDSA + leanSphincs-layered, `SphincsAccount`) | 90,512 – 93,226 |
| Rejection of an inadmissible bottom-layer counter (e.g. a zero signature) | ~38 K |

Whole transactions are set by calldata, not execution:

| Transaction | Gas |
|---|---|
| Standalone `verify` tx, mainnet rules (EIP-7623 floor: 7,908-B calldata) | ~332 K (estimate) |
| EIP-8141 frame tx, VERIFY + transfer, ethrex privacy testnet (measured, `21,546 + 64 × 7,740`) | 516,906 (VERIFY frame 90,385) |

A wallet that estimates gas with a dummy signature underestimates by ~44 K, because rejections exit early: see §7 of
the spec.

## Layout

```
src/LeanSphincsLayeredAsm.sol   the verifier: verify(pkSeed, pkRoot, message, sig) → bool, stateless, pure
src/SphincsAccount.sol          ERC-4337 hybrid: ECDSA(owner) + leanSphincs-layered over userOpHash
src/SphincsAccountFactory.sol   CREATE2 factory for SphincsAccount with a shared verifier
src/SphincsFrameAccount.sol     EIP-8141 pure PQ account: keys as immutables, verified in a VERIFY frame
src/SphincsFrameVerify.yul      the EIP-8141 VERIFY-frame module (needs verbatim for the 8141 opcodes)
script/leansphincs_layered_signer.py   Python reference signer (reproduces EthLib's vectors byte for byte)
script/make_leansphincs_layered_kat.py the Forge KAT fixture
script/ethlib_sphincs_fixture.py       vendors EthLib's own vectors
script/send_frame_tx.py                sends a frame tx from a SphincsFrameAccount (ethrex testnet)
test/py/frame8141_emu.py, gen_frame_fixture.py   EIP-8141 emulator for the module and its fixture
```

The verifier is deployed once and shared. Each account passes its own key.

## Quick start

```bash
git submodule update --init
pip install pycryptodome eth-abi
forge build
forge test                                                       # 83 tests
python3 script/leansphincs_layered_signer.py ethlib-check test/fixtures/leansphincs-layered-ethlib.json
python3 script/make_leansphincs_layered_kat.py --check
```

Sign and verify from the command line:

```bash
python3 script/leansphincs_layered_signer.py keygen-file my.lslk        # fresh key file (0600), prints root ‖ P
python3 script/leansphincs_layered_signer.py sign-key my.lslk 0x<msg32> # abi.encode(pkSeed, pkRoot, sig)
```

The signer is stateless. It rebuilds the top tree and both lower trees for every signature, about half a million
Keccak-f permutations and ~2.5 s in Python. **Never sign more than 2³⁰ messages with one key, and never reuse a seed
in another scheme.** Nothing counts signatures, so the caller must.

## Deployments

| Chain | Contract | Address |
|---|---|---|
| ethrex privacy testnet (8141) | `LeanSphincsLayeredAsm` verifier | [`0xDeFd9710…0026`](https://dora.privacy.ethrex.xyz/address/0xDeFd97108a29c65968C0312573de6ef500970026) |
| ethrex privacy testnet (8141) | `SphincsFrameAccount` | [`0x08351d32…08C0`](https://dora.privacy.ethrex.xyz/address/0x08351d320f84F93D3605C5688Ff0feFbCC2F08C0) |

Details and transactions: [docs/deployments.md](docs/deployments.md).

Licensed under the terms in [LICENSE](LICENSE).
