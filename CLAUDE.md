# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

A research prototype with one post-quantum signature verifier for Ethereum: **leanSphincs-layered**
(`src/LeanSphincsLayeredAsm.sol`, contract `LeanSphincsLayeredAsm`), leanSPHINCS **as EthLib specifies it in Lean**
(ethereum/EthLib PR #152, `EthLib/Cryptography/Sphincs/` at `aa99d5f`; **the Lean module is normative**). Not audited,
not production-safe.

- Keccak-256 (the EVM opcode), n = 16; hypertree of **3 layers, heights 10 (top), 8, 8** (h = 26); FORS **k = 24,
  a = 10** with no root hash (the bottom WOTS+C key signs the 48 level-9 nodes, an 804-byte encoding input); WOTS+C
  v = 64, w = 4, **T = 128** on every layer.
- EthLib's own 16-byte address `lo4 ‖ hi3 ‖ type+32·step ‖ layer1 ‖ tree4 ‖ 0³`, hash input `P ‖ address ‖ payload`.
  It is not a FIPS 205 ADRS. Keep it byte for byte: changing it makes a different scheme.
- Digest `D_0 ‖ D_1` read as one 512-bit LE number (idx = bits 0..25, leaf_κ = bits 26+10κ..). Secrets derive from
  `keccak256("leanSPHINCS" ‖ S_0)`.
- 7,740-B signature; 466 keccak256 calls per verify; ~82 K gas (any admissible signature 80,395–83,482, gated at 83,700).
- Lifetime **2³⁰** signatures per key (the sphincs.art model proves 127 bits up to 1.18·10⁹). Nothing counts signatures.
- Spec: `docs/leanSphincs-layered-keccak.md`. Deployments: `docs/deployments.md`.

The other SPHINCS+ variants this repo used to carry (C-series, SLH-DSA-128-24, SHA-256/BLAKE2b twins, leanSphincs /
-s / -f / -23, Safe PQ owners, the Verity models) were removed. They are in git history before the
`leansphincs-layered-only` cleanup. Do not reintroduce them.

## Contracts

```
LeanSphincsLayeredAsm (deployed once, stateless, pure)
    ↑ verify(pkSeed, pkRoot, message, sig) → bool
    ├── SphincsAccount        ERC-4337 hybrid: ECDSA(owner) + PQ over userOpHash; SphincsAccountFactory (CREATE2)
    └── SphincsFrameAccount   EIP-8141 pure PQ: keys as immutables, DELEGATECALLs SphincsFrameVerify.yul in VERIFY
```

- Keys are passed high-aligned: `pkSeed = P ‖ 0¹⁶`, `pkRoot = root ‖ 0¹⁶`. A nonzero low half reverts
  ("Invalid public key"), and so does a wrong signature length. Every soundness rejection **returns false**.
- `src/SphincsFrameVerify.yul` is a standalone Yul object (it needs `verbatim` for TXPARAM/FRAMEPARAM/SIGPARAM/
  SIGDATACOPY/APPROVE), so `lint_on_build = false`. Tests load it from `out/` by path.
- On a pre-8141 EVM the module's path halts. `test/SphincsFrameModuleEmuTest.t.sol` runs it under the EIP text via
  `test/py/frame8141_emu.py` (std-lib Python mini-EVM, FFI), against the real verifier.

## Commands

```bash
git submodule update --init                 # forge-std, account-abstraction, openzeppelin-contracts
pip install pycryptodome eth-abi            # the FFI tests need pycryptodome on the python3 that PATH resolves
forge build                                 # a filtered `forge test` does not refresh the Yul module artifact
forge test -vv                              # 6 suites, 83 tests; -vv prints verify / validateUserOp gas
python3 script/leansphincs_layered_signer.py ethlib-check test/fixtures/leansphincs-layered-ethlib.json  # ~20 s
python3 script/make_leansphincs_layered_kat.py --check                    # test/fixtures/leansphincs-layered-keccak-kat.json
python3 -I script/ethlib_sphincs_fixture.py <ethlib-checkout-at-aa99d5f> --check
python3 test/py/gen_frame_fixture.py <out.json>   # regenerates test/fixtures/frame8141_two_accounts.json (deterministic)
```

Signer CLI (`script/leansphincs_layered_signer.py`): `sign <seed32> <msg32>`, `keygen <seed32>`,
`keygen-file <path>` (magic `LS-LYKEY`, 0600, never overwrites), `sign-key <path> <msg32>`,
`verify <pk32> <msg32> <sig>`, `ethlib-check <fixture>`. It is stateless (~0.5 M hash calls, ~2.5 s per signature).

`script/send_frame_tx.py <rpc> <account> <key_file> <recipient> <amount_wei>` sends an EIP-8141 frame tx on the ethrex
privacy testnet (chain 8141). It simulates first, and `DRY_RUN=1` stops after the simulation.

## Foundry config

`via_ir = true`, `optimizer_runs = 200`, `ffi = true`; read access to `test/fixtures` and `out`. Sepolia RPC from
`SEPOLIA_RPC_URL`.
