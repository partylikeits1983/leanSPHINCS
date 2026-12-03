// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Nicolas Consigny <nicolas@ethereum.org>

pragma solidity ^0.8.28;

import {ILeanSphincsLayered} from "./ILeanSphincsLayered.sol";

/**
 * @title LeanSphincsLayeredAsm
 * @notice Stateless verifier for leanSPHINCS signatures, the post-quantum hash-based signature scheme specified by
 * EthLib (ethereum/EthLib PR #152), at its layered parameter set: Keccak-256, a hypertree of three layers of heights
 * 10 (top), 8 and 8 (bottom), FORS with 24 trees of height 10, and WOTS+C with 64 chains of length 4.
 *
 * The contract has no state and no owner. Deploy it once and share it; every account passes its own public key.
 *
 * - Public key: 32 bytes, `root ‖ P`, passed high-aligned as `pkSeed = P ‖ 0^16` and `pkRoot = root ‖ 0^16`.
 * - Message: the 32-byte value that was signed (EthLib's `m`), typically a hash of the payload.
 * - Signature: 7,740 bytes.
 * - Security: 127 bits up to 1.18·10^9 signatures per key in the sphincs.art Lean model. Never sign more than 2^30
 *   messages with one key; nothing on chain counts signatures.
 *
 * @dev Specification. EthLib's Lean module `EthLib/Cryptography/Sphincs/` at commit aa99d5f is normative. Comments
 * name its definitions (`Verify.lean verify`, `Fors.lean treeRecover`, ...). `spec/LeanSphincsLayeredSpec.sol` restates
 * them in plain Solidity, and `docs/leanSphincs-layered-keccak.md` summarises the byte layouts.
 *
 * Behaviour.
 * - Reverts with `Error("Invalid sig length")` when `sig.length != 7740`.
 * - Reverts with `Error("Invalid public key")` when the low 16 bytes of `pkSeed` or `pkRoot` are not zero.
 * - Otherwise returns `true` iff the signature is valid. Every other rejection, including an inadmissible WOTS+C
 *   counter, returns `false`.
 *
 * Security considerations for integrators.
 * - A valid signature stays valid forever: bind the message to a nonce, chain id and contract (replay protection is
 *   the caller's job).
 * - Estimate gas with a real signature. Invalid ones exit early (~38 K gas for an all-zero signature).
 *
 * Tweakable hash (`TweakableHash.lean`). `Th(P, A, M) = keccak256(P ‖ A ‖ M)[0:16]`, the high 16 bytes of the word.
 * The message digest alone keeps all 32 bytes (`thFull`).
 *
 * Address (`Address.lean encodeAddress`), 16 bytes, every field little-endian:
 *
 *     bytes 0..4    lo
 *     bytes 4..7    hi (< 2^24)
 *     byte  7       type | step << 5
 *     byte  8       layer (0 bottom, 1 middle, 2 top)
 *     bytes 9..13   tree (u32)
 *     bytes 13..16  zero
 *
 * Address types used by verification:
 *
 *     type            hi                        lo
 *      1 CHAIN        chain i (step = mu)       key leaf
 *      2 LEAF         0                         key leaf
 *      3 NODE         level (1..height)         node index
 *      4 ENCODING     0                         key leaf
 *     12 MSG          call c (0, 1)             0
 *     15 FORS_LEAF    κ + 64·l                  idx
 *     17 FORS_NODE    κ + 64·(λ + 16·j)         idx
 *
 * Layer and tree are zero outside the hypertree. A layer's one-time key is `OtsKey.ofIndex`: bottom (layer 0, tree
 * idx >> 8, leaf idx mod 2^8), middle (layer 1, tree idx >> 16, leaf (idx >> 8) mod 2^8), top (layer 2, tree 0, leaf
 * idx >> 16).
 *
 * Signature layout (`Serialization.lean encodeSignature`):
 *
 *     offset                 field
 *        0                   ρ, the randomizer (16 B)
 *       16 + 176κ            FORS secret of tree κ                κ = 0..23
 *       32 + 176κ + 16ℓ      FORS path node ℓ of tree κ           ℓ = 0..9
 *     4240 / 5396 / 6552     bottom / middle / top layer:
 *       +0                   counter c, u32 little-endian (4 B)
 *       +4 + 16i             chain value σ_i                      i = 0..63
 *       +1028 + 16ℓ          tree path node ℓ                     ℓ < 8 / 8 / 10
 *
 * Work: 466 keccak256 calls (492 Keccak-f permutations) for every signature that reaches the root comparison:
 *
 *                                           calls   input bytes
 *     message digest                            2        80
 *     FORS leaves                              24        48
 *     FORS nodes (24 trees, 9 levels)         216        64
 *     bottom encoding (FORS key)                1       804
 *     middle and top encodings                  2        52
 *     chain steps (3 layers, 192 - 128)       192        48
 *     one-time leaves                           3      1056
 *     tree nodes (8 + 8 + 10)                  26        64
 *
 * Memory. The assembly uses memory 0x00..0x497 as fixed scratch:
 *
 *     0x000  0^8 ‖ P ‖ address[0..8]   prefix word of the small hash window, which starts at 0x008
 *     0x020  address[8..16]            layer ‖ tree ‖ 0^3
 *     0x028  payload                   m ‖ ρ, a FORS secret, a node pair L ‖ R, a chain value, or a root ‖ counter
 *     0x060  0^8 ‖ P ‖ address[0..8]   prefix word of the wide window (from 0x068)
 *     0x080  address[8..16]
 *     0x088  wide payload              the FORS key (768 B) and bottom counter (4 B), then each layer's 64 chain ends
 *
 * It overwrites the free memory pointer and the zero slot and exits only through `return` or `revert`, so Solidity
 * never resumes with corrupted memory. The block is therefore NOT memory-safe: do not annotate it as such and do not
 * add an exit that falls through to Solidity code.
 */
contract LeanSphincsLayeredAsm is ILeanSphincsLayered {
    /// @inheritdoc ILeanSphincsLayered
    function verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes calldata sig)
        external
        pure
        returns (bool valid)
    {
        assembly {
            // ===========================================================================================
            // Memory invariants
            // ===========================================================================================
            //
            // HASH WINDOW. A hash input `P ‖ address ‖ payload` starts 8 bytes into its prefix word. The
            // word stored at 0x00 is `0^8 ‖ P ‖ address bytes 0..7`, so the fields that change between
            // calls are its low 64 bits:
            //   bits 56..63, 48..55, 40..47, 32..39   lo bytes 0, 1, 2, 3
            //   bits 24..31, 16..23,  8..15           hi bytes 0, 1, 2
            //   bits  0.. 7                           type | step << 5
            // Address bytes 8..15 (layer ‖ tree ‖ 0^3) are memory 0x20..0x27, which no 32-byte store below
            // touches except `mstore(0x20, treeWord)` (once per layer; its other bytes land on payload that
            // is rewritten before every read). The payload starts at 0x28. The small window never reads past
            // 0x57 (its longest input is the digest's 0x50 bytes from 0x08). The wide window has the same
            // shape 0x60 higher: prefix word at 0x60, address bytes 8..15 at 0x80, payload from 0x88; it
            // never reads below 0x68.
            //
            // MASKING. 16-byte values arrive in 32-byte words with a nonzero low half: a calldataload picks
            // up the next field, a keccak256 word the 16 bytes Th drops. They are never masked; each store
            // is placed so that its low half never reaches a hash input:
            //   ρ          stored at 0x48 once for both digest calls, which read 0x08..0x57
            //   digests    D_0 and D_1 are never stored; only the bits named below are used
            //   FORS sk    stored at 0x28; the leaf hash reads 0x28..0x37
            //   nodes      FORS and tree nodes, siblings, one-time leaves: see L/R PLACEMENT
            //   FORS key   the same placement into the words at 0x88 + 32κ. Tree κ < 23's stray half lands
            //              on tree κ+1's first slot, which tree κ+1 writes next; tree 23's on 0x388..0x397
            //   counters   bottom: copied to 0x388..0x38B after the FORS loop, over tree 23's stray half;
            //              the bottom encoding reads 0x68..0x38B. Middle, top: the previous root (a raw
            //              keccak word) is stored at 0x28 and the counter copied to 0x38..0x3B over its low
            //              half; the encoding reads 0x08..0x3B
            //   encodings  only the high 16 bytes (d) are read
            //   chains     a CHAIN hash reads 0x28..0x37 only. The store of end_i at 0x88 + 16i puts its
            //              low half on end_{i+1}'s slot, which the next (ascending) store overwrites;
            //              end_63's spills to 0x488..0x497, past the LEAF payload [0x88, 0x488). The 64
            //              stores rewrite all of [0x88, 0x488), so nothing older survives into a LEAF hash
            // N_MASK is applied once, to the top root before the comparison with pkRoot. The stray halves
            // are nonzero, so breaking one of these invariants corrupts a hash input on every signature and
            // fails the known-answer tests.
            //
            // L/R PLACEMENT. A Merkle pair `L ‖ R` is the payload 0x28..0x47. The current node (a 32-byte
            // keccak word) is stored at p = 0x28 + 16·bit: the L slot when the side bit is 0, the R slot when
            // it is 1. Then the sibling's 16 calldata bytes are copied into the other slot, xor(p, 0x10).
            // calldatacopy writes exactly 16 bytes and comes second, so the node's stray half lands either on
            // the R slot (then overwritten by the sibling) or on 0x48..0x57, past the 0x40-byte input. This
            // is Merkle.climb: the side bit is the low bit of the current node's index.

            let N_MASK := 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000000000000000000000000000

            // ===========================================================================================
            // Helpers
            // ===========================================================================================

            // Chains 4k .. 4k+3 of a one-time signature (Ots.lean `otsLeaf`), with off = 64k.
            //
            // Chain i walks its signature value σ_i from position x_i up to position 3, where x_i is digit i
            // of the encoding. Each step from position mu is Th(P, A_chain(K, i, mu), value): type 1 with
            // step = mu. The step count n_i = 3 - x_i is the 2-bit complement of x_i, so the counts of chains
            // 4k..4k+3 are the 2-bit fields of nb = byte(k, h) xor 0xFF (bits 2r..2r+1 for chain 4k + r).
            // Each chain switches on its count into straight-line code. Within a chain only address byte 7
            // (type | step << 5, memory 0x1F) changes between steps, so later steps rewrite that byte with
            // mstore8: 0x01, 0x21, 0x41 are type CHAIN at steps 0, 1, 2. The chain end end_i is stored at
            // 0x88 + 16i, in ascending order (see MASKING).
            //
            //   h          the layer's encoding hash (raw word; its high 16 bytes are the digits)
            //   chainAdrs  the prefix word for type CHAIN, step 0, hi 0, lo = the key leaf
            //   wots       calldata offset of σ_0
            //   off        64k: σ_{4k} is at wots + off and end_{4k} at 0x88 + off
            function chainBlock(h, chainAdrs, wots, off) {
                let nb := xor(byte(shr(6, off), h), 0xFF)
                let ptr := add(wots, off) // σ_{4k}
                let slot := add(0x88, off) // end_{4k}
                // hi = i = 4k + r < 64 is one byte, at bits 24..31: shl(24, 4k) = shl(20, off).
                let a := or(chainAdrs, shl(20, off))
                {
                    // chain 4k + 0
                    let val := calldataload(ptr) // σ_i; unmasked, see MASKING
                    switch and(nb, 3)
                    case 0 {} // x = 3: end = σ
                    case 1 {
                        mstore(0x00, or(a, 0x40)) // step 2 → 3
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                    }
                    case 2 {
                        mstore(0x00, or(a, 0x20)) // step 1 → 2
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                        mstore8(0x1F, 0x41) // step 2 → 3
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                    }
                    default {
                        mstore(0x00, a) // step 0 → 1
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                        mstore8(0x1F, 0x21) // step 1 → 2
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                        mstore8(0x1F, 0x41) // step 2 → 3
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                    }
                    mstore(slot, val)
                }
                {
                    // chain 4k + 1
                    let val := calldataload(add(ptr, 16)) // σ_i; unmasked, see MASKING
                    switch and(shr(2, nb), 3)
                    case 0 {} // x = 3: end = σ
                    case 1 {
                        mstore(0x00, or(or(a, shl(24, 1)), 0x40)) // step 2 → 3
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                    }
                    case 2 {
                        mstore(0x00, or(or(a, shl(24, 1)), 0x20)) // step 1 → 2
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                        mstore8(0x1F, 0x41) // step 2 → 3
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                    }
                    default {
                        mstore(0x00, or(a, shl(24, 1))) // step 0 → 1
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                        mstore8(0x1F, 0x21) // step 1 → 2
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                        mstore8(0x1F, 0x41) // step 2 → 3
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                    }
                    mstore(add(slot, 16), val)
                }
                {
                    // chain 4k + 2
                    let val := calldataload(add(ptr, 32)) // σ_i; unmasked, see MASKING
                    switch and(shr(4, nb), 3)
                    case 0 {} // x = 3: end = σ
                    case 1 {
                        mstore(0x00, or(or(a, shl(24, 2)), 0x40)) // step 2 → 3
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                    }
                    case 2 {
                        mstore(0x00, or(or(a, shl(24, 2)), 0x20)) // step 1 → 2
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                        mstore8(0x1F, 0x41) // step 2 → 3
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                    }
                    default {
                        mstore(0x00, or(a, shl(24, 2))) // step 0 → 1
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                        mstore8(0x1F, 0x21) // step 1 → 2
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                        mstore8(0x1F, 0x41) // step 2 → 3
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                    }
                    mstore(add(slot, 32), val)
                }
                {
                    // chain 4k + 3 (nb is one byte, so shr(6, nb) needs no mask)
                    let val := calldataload(add(ptr, 48)) // σ_i; unmasked, see MASKING
                    switch shr(6, nb)
                    case 0 {} // x = 3: end = σ
                    case 1 {
                        mstore(0x00, or(or(a, shl(24, 3)), 0x40)) // step 2 → 3
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                    }
                    case 2 {
                        mstore(0x00, or(or(a, shl(24, 3)), 0x20)) // step 1 → 2
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                        mstore8(0x1F, 0x41) // step 2 → 3
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                    }
                    default {
                        mstore(0x00, or(a, shl(24, 3))) // step 0 → 1
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                        mstore8(0x1F, 0x21) // step 1 → 2
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                        mstore8(0x1F, 0x41) // step 2 → 3
                        mstore(0x28, val)
                        val := keccak256(0x08, 0x30)
                    }
                    mstore(add(slot, 48), val)
                }
            }

            // The root one layer's signature leads to (Verify.lean `layerRoot`): the one-time leaf from the
            // chains, then the climb up the layer's tree.
            //
            //   h         the layer's encoding hash (raw word)
            //   P         P at prefix-word bits 64..191 (see HASH WINDOW)
            //   leaf      the key's leaf index in its tree
            //   height    the tree height: 8 (bottom, middle) or 10 (top)
            //   layerPtr  calldata offset of the layer's signature
            //
            // The caller has stored the layer's address bytes 8..15 at 0x20 and 0x80. Returns the root as a
            // raw keccak word (its high 16 bytes), or ends the call with `false` if the encoding is not a
            // codeword.
            function layerRoot(h, P, leaf, height, layerPtr) -> cur {
                // codeword? (Encoding.lean): x_i is 2-bit digit i of d = h[0:16] read as a little-endian
                // u128, i.e. bits 2r..2r+1 of byte k of d for i = 4k + r; byte k of d is byte(k, h). The
                // encoding is admissible iff Σ x_i = T = 128. The sum is a SWAR reduction over the 64 fields
                // of d = h >> 128 (byte order does not change which 2-bit fields exist, so d is not
                // reversed): pairs of digits into 32 nibbles (each ≤ 6), pairs of nibbles into 16 bytes
                // (each ≤ 12), then multiplying by 0x0101…01 puts the sum of the 16 bytes in byte 15 (bits
                // 120..127). Every partial sum is ≤ 16·12 = 192 < 256, so no byte carries and byte 15 is
                // exact. An inadmissible encoding returns `false`, like a root mismatch.
                {
                    let d := shr(128, h)
                    let t :=
                        add(
                            and(d, 0x33333333333333333333333333333333),
                            and(shr(2, d), 0x33333333333333333333333333333333)
                        )
                    t := and(add(t, shr(4, t)), 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F)
                    let sum := and(shr(120, mul(t, 0x01010101010101010101010101010101)), 0xFF)
                    if iszero(eq(sum, 128)) {
                        mstore(0x00, 0)
                        return(0x00, 0x20)
                    }
                }

                // lo = LE32(leaf) in the prefix word: byte 0 at bits 56..63, byte 1 at 48..55 (leaf < 2^10,
                // so bytes 2 and 3 are zero).
                let leafLo := or(shl(56, and(leaf, 0xFF)), shl(48, shr(8, leaf)))

                // The 64 chains, in 16 blocks of 4 (one codeword byte each). A call per block costs ~1.5 K
                // gas per verify against writing the blocks out; a loop over the blocks costs ~5 K more.
                let chainAdrs := or(P, or(leafLo, 1)) // type CHAIN, step 0
                let wots := add(layerPtr, 4) // σ_i at layer offset 4 + 16i
                chainBlock(h, chainAdrs, wots, 0)
                chainBlock(h, chainAdrs, wots, 64)
                chainBlock(h, chainAdrs, wots, 128)
                chainBlock(h, chainAdrs, wots, 192)
                chainBlock(h, chainAdrs, wots, 256)
                chainBlock(h, chainAdrs, wots, 320)
                chainBlock(h, chainAdrs, wots, 384)
                chainBlock(h, chainAdrs, wots, 448)
                chainBlock(h, chainAdrs, wots, 512)
                chainBlock(h, chainAdrs, wots, 576)
                chainBlock(h, chainAdrs, wots, 640)
                chainBlock(h, chainAdrs, wots, 704)
                chainBlock(h, chainAdrs, wots, 768)
                chainBlock(h, chainAdrs, wots, 832)
                chainBlock(h, chainAdrs, wots, 896)
                chainBlock(h, chainAdrs, wots, 960)

                // One-time leaf (otsLeafHash) = Th(P, A_leaf(K), end_0 ‖ … ‖ end_63), in the wide window:
                // prefix word at 0x60 (type 2, hi 0, lo = leaf), address bytes 8..15 at 0x80 (stored by the
                // caller), 1024-byte payload at 0x88: 32 + 1024 = 0x420 bytes from 0x68.
                mstore(0x60, or(P, or(leafLo, 2)))
                cur := keccak256(0x68, 0x420) // unmasked, see L/R PLACEMENT

                // Tree.fold = Merkle.climb from (level 0, j = leaf). For ℓ = 0 .. height - 1:
                //   cur = Th(P, A_node(layer, tree, ℓ + 1, leaf >> (ℓ + 1)), L ‖ R),
                //   (L, R) = bit ℓ of leaf ? (path[ℓ], cur) : (cur, path[ℓ]),
                // with path[ℓ] at layer offset 1028 + 16ℓ. Type NODE (3), hi = ℓ + 1 (bits 24..31), lo =
                // LE32(leaf >> (ℓ + 1)) (< 2^9: bits 56..63 and 48..55). The pair and the prefix word touch
                // disjoint bytes (0x28..0x57 and 0x00..0x1F). The levels are written out with ℓ a literal: a
                // loop or a call per level costs ~1 K to ~4 K gas more per verify.
                let pathPtr := add(layerPtr, 1028)
                let nodeAdrs := or(P, 3)
                {
                    // level 0 -> 1
                    let p := add(0x28, shl(4, and(shr(0, leaf), 1)))
                    mstore(p, cur)
                    calldatacopy(xor(p, 0x10), add(pathPtr, 0), 0x10)
                    let j := shr(1, leaf)
                    mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 1))))
                    cur := keccak256(0x08, 0x40)
                }
                {
                    // level 1 -> 2
                    let p := add(0x28, shl(4, and(shr(1, leaf), 1)))
                    mstore(p, cur)
                    calldatacopy(xor(p, 0x10), add(pathPtr, 16), 0x10)
                    let j := shr(2, leaf)
                    mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 2))))
                    cur := keccak256(0x08, 0x40)
                }
                {
                    // level 2 -> 3
                    let p := add(0x28, shl(4, and(shr(2, leaf), 1)))
                    mstore(p, cur)
                    calldatacopy(xor(p, 0x10), add(pathPtr, 32), 0x10)
                    let j := shr(3, leaf)
                    mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 3))))
                    cur := keccak256(0x08, 0x40)
                }
                {
                    // level 3 -> 4
                    let p := add(0x28, shl(4, and(shr(3, leaf), 1)))
                    mstore(p, cur)
                    calldatacopy(xor(p, 0x10), add(pathPtr, 48), 0x10)
                    let j := shr(4, leaf)
                    mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 4))))
                    cur := keccak256(0x08, 0x40)
                }
                {
                    // level 4 -> 5
                    let p := add(0x28, shl(4, and(shr(4, leaf), 1)))
                    mstore(p, cur)
                    calldatacopy(xor(p, 0x10), add(pathPtr, 64), 0x10)
                    let j := shr(5, leaf)
                    mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 5))))
                    cur := keccak256(0x08, 0x40)
                }
                {
                    // level 5 -> 6
                    let p := add(0x28, shl(4, and(shr(5, leaf), 1)))
                    mstore(p, cur)
                    calldatacopy(xor(p, 0x10), add(pathPtr, 80), 0x10)
                    let j := shr(6, leaf)
                    mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 6))))
                    cur := keccak256(0x08, 0x40)
                }
                {
                    // level 6 -> 7
                    let p := add(0x28, shl(4, and(shr(6, leaf), 1)))
                    mstore(p, cur)
                    calldatacopy(xor(p, 0x10), add(pathPtr, 96), 0x10)
                    let j := shr(7, leaf)
                    mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 7))))
                    cur := keccak256(0x08, 0x40)
                }
                {
                    // level 7 -> 8
                    let p := add(0x28, shl(4, and(shr(7, leaf), 1)))
                    mstore(p, cur)
                    calldatacopy(xor(p, 0x10), add(pathPtr, 112), 0x10)
                    let j := shr(8, leaf)
                    mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 8))))
                    cur := keccak256(0x08, 0x40)
                }
                if eq(height, 10) {
                    {
                        // level 8 -> 9
                        let p := add(0x28, shl(4, and(shr(8, leaf), 1)))
                        mstore(p, cur)
                        calldatacopy(xor(p, 0x10), add(pathPtr, 128), 0x10)
                        let j := shr(9, leaf)
                        mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 9))))
                        cur := keccak256(0x08, 0x40)
                    }
                    {
                        // level 9 -> 10
                        let p := add(0x28, shl(4, and(shr(9, leaf), 1)))
                        mstore(p, cur)
                        calldatacopy(xor(p, 0x10), add(pathPtr, 144), 0x10)
                        let j := shr(10, leaf)
                        mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 10))))
                        cur := keccak256(0x08, 0x40)
                    }
                }
            }

            // ===========================================================================================
            // Input checks
            // ===========================================================================================

            // 7740 = 16 + 24·176 + 2·(4 + 64·16 + 8·16) + (4 + 64·16 + 10·16) (Constants.lean SIG_SIZE).
            if iszero(eq(sig.length, 7740)) {
                mstore(0x00, 0x08c379a000000000000000000000000000000000000000000000000000000000) // Error(string)
                mstore(0x04, 0x20)
                mstore(0x24, 18)
                mstore(0x44, "Invalid sig length")
                revert(0x00, 0x64)
            }

            // The key words are high-aligned. A nonzero low half would make pkRoot unreachable (the root is
            // N_MASK'd) and corrupt the address bytes of every prefix word built from pkSeed: revert rather
            // than return false for every signature.
            if or(shl(128, pkSeed), shl(128, pkRoot)) {
                mstore(0x00, 0x08c379a000000000000000000000000000000000000000000000000000000000) // Error(string)
                mstore(0x04, 0x20)
                mstore(0x24, 18)
                mstore(0x44, "Invalid public key")
                revert(0x00, 0x64)
            }

            let sigBase := sig.offset
            // P at word bits 64..191 (see HASH WINDOW): OR an address's low 8 bytes in to get a prefix word.
            let P := shr(64, pkSeed)
            // Address bytes 8..15 are zero (layer 0, tree 0) for the digest and FORS. This also zeroes
            // 0x28..0x3F, which is rewritten before every read.
            mstore(0x20, 0)

            // ===========================================================================================
            // 1. Message digest (Digest.lean `messageDigest`): 2 keccak256
            // ===========================================================================================
            //
            // D_c = H(P ‖ A_msg(c) ‖ m ‖ ρ) for c = 0, 1: type MSG (12), hi = c; 80 input bytes; all 32
            // output bytes kept. The two inputs differ only in hi (bits 24..31 of the prefix word).
            mstore(0x00, or(P, 12))
            mstore(0x28, message)
            mstore(0x48, calldataload(sigBase)) // ρ = sig[0:16]; unmasked, see MASKING
            let D0 := keccak256(0x08, 0x50)
            mstore(0x00, or(P, or(12, shl(24, 1)))) // hi = 1
            let D1 := keccak256(0x08, 0x50)

            // D = D_0 ‖ D_1 read as one 512-bit little-endian number (digestIndex, digestLeaves):
            //   idx      bits 0..25                     (D_0 bytes 0..3, the last & 3)
            //   leaf_κ   bits 26 + 10κ .. 35 + 10κ      κ = 0..23; leaf_23 is bits 256..265 (D_1 byte 0 and
            //                                          the low 2 bits of byte 1)
            //
            // lo = LE32(idx) for every FORS call. idx's little-endian bytes are D_0 bytes 0, 1, 2 and 3 & 3,
            // at bits 248..255, 240..247, 232..239 and 224..231 of the hash word; shifted down by 192 they
            // land exactly on the lo field. The mask keeps h = 26 bits (3 bytes and 2 bits).
            let idxLo := and(shr(192, D0), 0xFFFFFF0300000000)

            // The 24 FORS leaf indices. Y = D_0 byte-reversed is D_0's little-endian value (byte k at bits
            // 8k..8k+7): swap adjacent bytes, then 2-, 4-, 8- and 16-byte groups. U = (Y >> 26) | leaf_23 <<
            // 230 then holds leaf_κ at bits 10κ..10κ+9 for every κ (Y >> 26 has 230 = 23·10 bits: leaves
            // 0..22). Tree κ takes the low 10 bits and shifts U down.
            let U
            {
                let y := D0
                let m := 0x00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF
                y := or(and(shr(8, y), m), shl(8, and(y, m)))
                m := 0x0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF
                y := or(and(shr(16, y), m), shl(16, and(y, m)))
                m := 0x00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF
                y := or(and(shr(32, y), m), shl(32, and(y, m)))
                m := 0x0000000000000000FFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF
                y := or(and(shr(64, y), m), shl(64, and(y, m)))
                y := or(shr(128, y), shl(128, y))
                U := or(shr(26, y), shl(230, or(byte(0, D1), shl(8, and(byte(1, D1), 3)))))
            }

            // The bottom layer's address bytes 8..15 for the wide window, stored now because the FORS loop
            // only writes from 0x88 up: layer 0 at 0x80, then tree = idx >> 8 as u32 LE at 0x81..0x84, i.e.
            // D_0 bytes 1, 2 and 3 & 3, already at word bytes 1, 2, 3. The rest of the word is zero and lands
            // on 0x88..0x9F, which the FORS loop rewrites.
            mstore(0x80, and(D0, shl(224, 0xFFFF03)))

            // ===========================================================================================
            // 2. FORS (Fors.lean `forsRecover`, `treeRecover`): 24 · (1 leaf + 9 nodes) = 240 keccak256
            // ===========================================================================================
            //
            // Per tree κ, with opened leaf u = leaf_κ, secret sk and path p[0..9]:
            //   node = Th(P, A_fleaf(idx, κ, u), sk)
            //   for λ = 1..9: node = Th(P, A_fnode(idx, κ, λ, u >> λ), L ‖ R),
            //                 (L, R) = bit λ-1 of u ? (p[λ-1], node) : (node, p[λ-1])
            //   FORS key pair κ = (node, p[9]) ordered by bit 9 of u.
            // No tree has a root hash; the 48 key nodes go straight into the bottom encoding (section 3).
            //
            // FORS HI FIELD (forsHi, forsNodePosition). A leaf has hi = κ + 64u; a node at level λ, index j
            // has hi = κ + 64(λ + 16j) = κ | λ << 6 | j << 10 (disjoint fields, hi < 2^20). Little-endian:
            //   byte 0 = κ | (λ & 3) << 6           prefix bits 24..29 κ, 30..31 λ & 3
            //   byte 1 = λ >> 2 | (j & 0x3F) << 2    prefix bits 16..17 λ >> 2, 18..23 j & 0x3F
            //   byte 2 = j >> 6                      prefix bits 8..10 (j ≤ 511)
            // κ is per tree and λ a literal per level. For j = u >> λ, W = u·(2^18 + 2^2) holds two disjoint
            // copies of u, at bits 18..27 and 2..11. After shr(λ, W) the first copy has u bit λ+t at bit 18+t,
            // so its bits 18..23 are j & 0x3F; the second has u bit λ+6+t at bit 8+t, so its bits 8..(11-λ)
            // are j >> 6, which has 4 - λ bits (λ ≤ 3) or none. The masks keep bits 18..23 and those 4 - λ
            // bits: 0xFC0700, 0xFC0300, 0xFC0100, then 0xFC0000. Nothing else reaches a kept bit: the first
            // copy starts at bit 18 - λ ≥ 9 > 11 - λ, the second ends at bit 11 - λ < 18, and u < 2^10 keeps
            // the first copy below bit 28 - λ. A leaf's u part is (u & 3) << 30 | (u >> 2) << 16.
            let forsAdrs := or(P, idxLo) // lo = idx; layer and tree are zero
            for { let kappa := 0 } lt(kappa, 24) { kappa := add(kappa, 1) } {
                let u := and(U, 0x3FF)
                U := shr(10, U)
                // sk at treePtr + 16, p[ℓ] at treePtr + 32 + 16ℓ; 176 = (1 + a)·n bytes per tree.
                let treePtr := add(sigBase, mul(176, kappa))
                let treeAdrs := or(forsAdrs, shl(24, kappa)) // κ < 64 at bits 24..29
                let W := mul(u, 0x40004) // 2^18 + 2^2, see FORS HI FIELD

                // Leaf: type 15, hi = κ + 64u.
                mstore(0x00, or(treeAdrs, or(15, or(shl(30, and(u, 3)), shl(14, and(u, 0x3FC))))))
                mstore(0x28, calldataload(add(treePtr, 16))) // sk; unmasked, see MASKING
                let node := keccak256(0x08, 0x30) // unmasked, see L/R PLACEMENT

                // Levels λ = 1..9 with L/R PLACEMENT: side bit λ-1 of u, sibling p[λ-1] at treePtr + 16 +
                // 16λ, type 17 (0x11) | (λ & 3) << 30 | (λ >> 2) << 16.
                let p
                // λ = 1
                p := add(0x28, shl(4, and(u, 1)))
                mstore(0x00, or(treeAdrs, or(or(0x11, shl(30, 1)), and(shr(1, W), 0xFC0700))))
                mstore(p, node)
                calldatacopy(xor(p, 0x10), add(treePtr, 32), 0x10)
                node := keccak256(0x08, 0x40)
                // λ = 2
                p := add(0x28, shl(4, and(shr(1, u), 1)))
                mstore(0x00, or(treeAdrs, or(or(0x11, shl(30, 2)), and(shr(2, W), 0xFC0300))))
                mstore(p, node)
                calldatacopy(xor(p, 0x10), add(treePtr, 48), 0x10)
                node := keccak256(0x08, 0x40)
                // λ = 3
                p := add(0x28, shl(4, and(shr(2, u), 1)))
                mstore(0x00, or(treeAdrs, or(or(0x11, shl(30, 3)), and(shr(3, W), 0xFC0100))))
                mstore(p, node)
                calldatacopy(xor(p, 0x10), add(treePtr, 64), 0x10)
                node := keccak256(0x08, 0x40)
                // λ = 4
                p := add(0x28, shl(4, and(shr(3, u), 1)))
                mstore(0x00, or(treeAdrs, or(or(0x11, shl(16, 1)), and(shr(4, W), 0xFC0000))))
                mstore(p, node)
                calldatacopy(xor(p, 0x10), add(treePtr, 80), 0x10)
                node := keccak256(0x08, 0x40)
                // λ = 5
                p := add(0x28, shl(4, and(shr(4, u), 1)))
                mstore(0x00, or(treeAdrs, or(or(0x11, or(shl(30, 1), shl(16, 1))), and(shr(5, W), 0xFC0000))))
                mstore(p, node)
                calldatacopy(xor(p, 0x10), add(treePtr, 96), 0x10)
                node := keccak256(0x08, 0x40)
                // λ = 6
                p := add(0x28, shl(4, and(shr(5, u), 1)))
                mstore(0x00, or(treeAdrs, or(or(0x11, or(shl(30, 2), shl(16, 1))), and(shr(6, W), 0xFC0000))))
                mstore(p, node)
                calldatacopy(xor(p, 0x10), add(treePtr, 112), 0x10)
                node := keccak256(0x08, 0x40)
                // λ = 7
                p := add(0x28, shl(4, and(shr(6, u), 1)))
                mstore(0x00, or(treeAdrs, or(or(0x11, or(shl(30, 3), shl(16, 1))), and(shr(7, W), 0xFC0000))))
                mstore(p, node)
                calldatacopy(xor(p, 0x10), add(treePtr, 128), 0x10)
                node := keccak256(0x08, 0x40)
                // λ = 8
                p := add(0x28, shl(4, and(shr(7, u), 1)))
                mstore(0x00, or(treeAdrs, or(or(0x11, shl(16, 2)), and(shr(8, W), 0xFC0000))))
                mstore(p, node)
                calldatacopy(xor(p, 0x10), add(treePtr, 144), 0x10)
                node := keccak256(0x08, 0x40)
                // λ = 9
                p := add(0x28, shl(4, and(shr(8, u), 1)))
                mstore(0x00, or(treeAdrs, or(or(0x11, or(shl(30, 1), shl(16, 2))), and(shr(9, W), 0xFC0000))))
                mstore(p, node)
                calldatacopy(xor(p, 0x10), add(treePtr, 160), 0x10)
                node := keccak256(0x08, 0x40)

                // FORS key pair κ (Merkle.ordered by bit 9 of u): the level-9 node and p[9] (at 176 + 176κ)
                // form the word t_κ[0] ‖ t_κ[1] at 0x88 + 32κ, by the same placement. 0x88 + 32κ has bit 4
                // clear, so xor(p, 0x10) is the other half of that word. For the stray half see MASKING.
                p := add(add(0x88, shl(5, kappa)), shl(4, and(shr(9, u), 1)))
                mstore(p, node)
                calldatacopy(xor(p, 0x10), add(treePtr, 176), 0x10)
            }

            // ===========================================================================================
            // 3. Hypertree (Verify.lean `verify`, steps 3 to 5): bottom, middle, top
            // ===========================================================================================
            //
            // Each layer's key is OtsKey.ofIndex(layer, idx): its address bytes 8..15 (layer ‖ tree ‖ 0^3)
            // go to 0x20 and 0x80 and its leaf to lo. The encoding input is P ‖ A_enc(K) ‖ msg ‖ LE32(c):
            // type ENCODING (4), hi = 0, lo = leaf. The counter's 4 bytes are LE32(c) already and are copied,
            // never decoded.

            // Bottom: K = (layer 0, tree idx >> 8, leaf D_0 byte 0); msg = the FORS key, already at
            // 0x88..0x387 in the wide window. Input 32 + 768 + 4 = 0x324 bytes from 0x68. The counter goes to
            // 0x388..0x38B, after the FORS loop (tree 23's key store can write 0x388..0x397).
            calldatacopy(0x388, add(sigBase, 4240), 4)
            let leaf := byte(0, D0)
            mstore(0x60, or(P, or(shl(56, leaf), 4)))
            let h := keccak256(0x68, 0x324)
            let treeWord := and(D0, shl(224, 0xFFFF03)) // as stored at 0x80 above
            mstore(0x20, treeWord)
            mstore(0x80, treeWord) // rewrites only 0x88..0x9F of the FORS key, already hashed
            let root := layerRoot(h, P, leaf, 8, add(sigBase, 4240))

            // Middle: K = (layer 1, tree idx >> 16, leaf D_0 byte 1); msg = the bottom root, a 52-byte input
            // in the small window. Tree word: layer 1, then idx >> 16 as u32 LE (D_0 bytes 2 and 3 & 3).
            leaf := byte(1, D0)
            treeWord := or(shl(248, 1), and(shl(8, D0), shl(232, 0xFF03)))
            mstore(0x20, treeWord)
            mstore(0x28, root) // the root's low half is overwritten by the counter, see MASKING
            calldatacopy(0x38, add(sigBase, 5396), 4)
            mstore(0x00, or(P, or(shl(56, leaf), 4)))
            h := keccak256(0x08, 0x34)
            mstore(0x80, treeWord)
            root := layerRoot(h, P, leaf, 8, add(sigBase, 5396))

            // Top: K = (layer 2, tree 0, leaf idx >> 16 = D_0 byte 2 | (byte 3 & 3) << 8, ten bits, at lo
            // bytes 0 and 1); msg = the middle root.
            leaf := or(byte(2, D0), shl(8, and(byte(3, D0), 3)))
            treeWord := shl(248, 2)
            mstore(0x20, treeWord)
            mstore(0x28, root)
            calldatacopy(0x38, add(sigBase, 6552), 4)
            mstore(0x00, or(P, or(or(shl(56, byte(2, D0)), shl(48, and(byte(3, D0), 3))), 4)))
            h := keccak256(0x08, 0x34)
            mstore(0x80, treeWord)
            root := layerRoot(h, P, leaf, 10, add(sigBase, 6552))

            // ===========================================================================================
            // 4. The top root must be the key's (Verify.lean `verify`, step 6)
            // ===========================================================================================
            valid := eq(and(root, N_MASK), pkRoot)
            mstore(0x00, valid)
            return(0x00, 0x20)
        }
    }
}
