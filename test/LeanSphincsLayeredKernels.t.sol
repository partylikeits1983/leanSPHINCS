// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {LeanSphincsLayeredSpec as Spec} from "../spec/LeanSphincsLayeredSpec.sol";

/// @notice Proofs that the verifier's word-packing kernels compute what the spec computes, for ALL inputs.
///
///         src/LeanSphincsLayeredAsm.sol never builds an address or reads a digest field the way the Lean
///         does: it packs fields into the low 64 bits of a prefix word, reverses bytes with SWAR masks,
///         sums 2-bit digits with one multiplication, and derives the FORS hi field from a doubled copy of
///         the leaf index. Those kernels are where a packing bug could hide while the known answers still
///         pass. Each one is copied below verbatim from the verifier and proved equal to the plain
///         transcription in spec/LeanSphincsLayeredSpec.sol:
///
///           halmos --match-contract LeanSphincsLayeredKernels      (symbolic: every input, via SMT)
///
///         The `check_` functions are the proofs. Forge does not run them. `testKernelsAreTheVerifiers`
///         is the link back to the verifier: it fails if a kernel snippet below no longer appears,
///         whitespace aside, in the verifier's source. So a proof is about the deployed code, not a copy
///         that has drifted. Forge also runs each `check_` as a fuzz test (`testFuzz_*`), a fast smoke
///         test when halmos is not installed.
///
///         Prefix word: a hash input P ‖ address ‖ payload starts 8 bytes into the word stored at 0x00,
///         0^8 ‖ P ‖ address[0..8], so the low 64 bits of that word are address bytes 0..7 (lo, hi,
///         type | step << 5) and P sits in bits 64..191. The kernels below build those low 64 bits; P is
///         OR'd in by the verifier and has no low bits (P = pkSeed >> 64, pkSeed's low half is zero).
///         Address bytes 8..15 (layer ‖ tree ‖ 0^3) are the high 8 bytes of the word stored at 0x20.
///
///         What is NOT proved here: memory placement (which word each value is stored at, and that no
///         stray low half reaches a hash input) and the sequence of hash calls. Those are checked by the
///         EthLib vectors, the Lean known answer, the KATs, mutation testing and the differential tests
///         against the spec in test/LeanSphincsLayeredTest.t.sol.
///
///         The loop bound covers the longest loop on any path (the 64 digits of digitSum), so every path is
///         explored: halmos must report no loop-bound warning.
/// @custom:halmos --loop 64
contract LeanSphincsLayeredKernels is Test {
    string constant SRC = "src/LeanSphincsLayeredAsm.sol";

    // ------------------------------------------------------------------
    // Address bytes from the spec
    // ------------------------------------------------------------------

    /// Address bytes 0..7 (lo, hi, type | step << 5) as a big-endian u64: the prefix word's low 64 bits.
    function _low(bytes16 a) internal pure returns (uint256) {
        return uint64(bytes8(a));
    }

    /// Address bytes 8..15 (layer ‖ tree ‖ 0^3) at the top of a word: the word stored at 0x20.
    function _treeWord(bytes16 a) internal pure returns (uint256) {
        return uint256(uint64(uint128(a))) << 192;
    }

    function _idx(bytes32 d0) internal pure returns (uint256) {
        return Spec.digestIndex(d0, bytes32(0));
    }

    // ------------------------------------------------------------------
    // Kernels, verbatim from the verifier (see testKernelsAreTheVerifiers)
    // ------------------------------------------------------------------

    /// layerRoot: the digit sum of the encoding h (codeword?).
    function _kSum(uint256 h) internal pure returns (uint256 sum) {
        assembly {
            let d := shr(128, h)
            let t := add(
                and(d, 0x33333333333333333333333333333333),
                and(shr(2, d), 0x33333333333333333333333333333333)
            )
            t := and(add(t, shr(4, t)), 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F)
            sum := and(shr(120, mul(t, 0x01010101010101010101010101010101)), 0xFF)
        }
    }

    /// layerRoot: the step count n of chain 4k + r (off = 64k): 2-bit field r of nb.
    function _kSteps(uint256 h, uint256 off, uint256 r) internal pure returns (uint256 n) {
        assembly {
            let nb := xor(byte(shr(6, off), h), 0xFF)
            switch r
            case 0 { n := and(nb, 3) }
            case 1 { n := and(shr(2, nb), 3) }
            case 2 { n := and(shr(4, nb), 3) }
            default { n := shr(6, nb) }
        }
    }

    /// layerRoot: lo = LE32(leaf).
    function _kLeafLo(uint256 leaf) internal pure returns (uint256 leafLo) {
        assembly {
            leafLo := or(shl(56, and(leaf, 0xFF)), shl(48, shr(8, leaf)))
        }
    }

    /// layerRoot: the CHAIN address of chain 4k + r (off = 64k) at step mu, as the unrolled code writes it:
    /// step 0 `or(a, shl(24, r))`, then the low byte rewritten to 0x21 / 0x41 (mstore8 at 0x1F), or
    /// `or(…, 0x20)` / `or(…, 0x40)` when the chain starts at step 1 / 2.
    function _kChain(uint256 leafLo, uint256 off, uint256 r, uint256 mu) internal pure returns (uint256 w) {
        assembly {
            let chainAdrs := or(0, or(leafLo, 1)) // P = 0: the low 64 bits only
            let a := or(chainAdrs, shl(20, off))
            if r { a := or(a, shl(24, r)) }
            w := a
            if eq(mu, 1) { w := or(a, 0x20) }
            if eq(mu, 2) { w := or(a, 0x40) }
        }
    }

    /// layerRoot: the one-time LEAF address.
    function _kLeaf(uint256 leafLo) internal pure returns (uint256 w) {
        assembly {
            w := or(0, or(leafLo, 2))
        }
    }

    /// layerRoot: the tree NODE address at level l + 1 (index j = leaf >> (l + 1)). The verifier unrolls
    /// the climb: its level-ℓ block is this code with `add(l, 1)` replaced by the literal ℓ + 1 (pinned
    /// for ℓ = 0..9 by testKernelsAreTheVerifiers), so this proof covers each of them.
    function _kNode(uint256 leaf, uint256 l) internal pure returns (uint256 w) {
        assembly {
            let nodeAdrs := or(0, 3)
            let j := shr(add(l, 1), leaf)
            w := or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, add(l, 1))))
        }
    }

    /// The two MSG addresses (c = 0, 1).
    function _kMsg(uint256 c) internal pure returns (uint256 w) {
        assembly {
            w := or(0, 12)
            if c { w := or(0, or(12, shl(24, 1))) }
        }
    }

    /// lo = LE32(idx) for every FORS call.
    function _kIdxLo(uint256 D0) internal pure returns (uint256 idxLo) {
        assembly {
            idxLo := and(shr(192, D0), 0xFFFFFF0300000000)
        }
    }

    /// U: leaf_κ at bits 10κ..10κ+9 (D_0 byte-reversed, shifted past idx, leaf_23 from D_1).
    function _kU(uint256 D0, uint256 D1) internal pure returns (uint256 U) {
        assembly {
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
    }

    /// FORS loop: tree κ's leaf u, as the loop takes it after κ shifts of U.
    function _kForsLeafIndex(uint256 U, uint256 kappa) internal pure returns (uint256 u) {
        assembly {
            for { let i := 0 } lt(i, kappa) { i := add(i, 1) } { U := shr(10, U) }
            u := and(U, 0x3FF)
        }
    }

    /// FORS loop: the FORS_LEAF address of tree κ, leaf u.
    function _kForsLeaf(uint256 idxLo, uint256 kappa, uint256 u) internal pure returns (uint256 w) {
        assembly {
            let forsAdrs := or(0, idxLo)
            let treeAdrs := or(forsAdrs, shl(24, kappa))
            w := or(treeAdrs, or(15, or(shl(30, and(u, 3)), shl(14, and(u, 0x3FC)))))
        }
    }

    /// FORS loop: the FORS_NODE address of tree κ at level λ = 1..9 (index u >> λ), as unrolled.
    function _kForsNode(uint256 idxLo, uint256 kappa, uint256 u, uint256 lambda) internal pure returns (uint256 w) {
        assembly {
            let treeAdrs := or(or(0, idxLo), shl(24, kappa))
            let W := mul(u, 0x40004)
            switch lambda
            case 1 { w := or(treeAdrs, or(or(0x11, shl(30, 1)), and(shr(1, W), 0xFC0700))) }
            case 2 { w := or(treeAdrs, or(or(0x11, shl(30, 2)), and(shr(2, W), 0xFC0300))) }
            case 3 { w := or(treeAdrs, or(or(0x11, shl(30, 3)), and(shr(3, W), 0xFC0100))) }
            case 4 { w := or(treeAdrs, or(or(0x11, shl(16, 1)), and(shr(4, W), 0xFC0000))) }
            case 5 { w := or(treeAdrs, or(or(0x11, or(shl(30, 1), shl(16, 1))), and(shr(5, W), 0xFC0000))) }
            case 6 { w := or(treeAdrs, or(or(0x11, or(shl(30, 2), shl(16, 1))), and(shr(6, W), 0xFC0000))) }
            case 7 { w := or(treeAdrs, or(or(0x11, or(shl(30, 3), shl(16, 1))), and(shr(7, W), 0xFC0000))) }
            case 8 { w := or(treeAdrs, or(or(0x11, shl(16, 2)), and(shr(8, W), 0xFC0000))) }
            default { w := or(treeAdrs, or(or(0x11, or(shl(30, 1), shl(16, 2))), and(shr(9, W), 0xFC0000))) }
        }
    }

    /// The three layers: each one-time key's leaf, its ENCODING address and its tree word.
    function _kLayer(uint256 D0, uint256 layer)
        internal
        pure
        returns (uint256 leaf, uint256 enc, uint256 treeWord)
    {
        assembly {
            switch layer
            case 0 {
                leaf := byte(0, D0)
                enc := or(0, or(shl(56, leaf), 4))
                treeWord := and(D0, shl(224, 0xFFFF03))
            }
            case 1 {
                leaf := byte(1, D0)
                treeWord := or(shl(248, 1), and(shl(8, D0), shl(232, 0xFF03)))
                enc := or(0, or(shl(56, leaf), 4))
            }
            default {
                leaf := or(byte(2, D0), shl(8, and(byte(3, D0), 3)))
                treeWord := shl(248, 2)
                enc := or(0, or(or(shl(56, byte(2, D0)), shl(48, and(byte(3, D0), 3))), 4))
            }
        }
    }

    // ------------------------------------------------------------------
    // Proofs (halmos: every input)
    // ------------------------------------------------------------------

    /// Encoding.lean codeword?: the SWAR sum equals Σ x_i over the encoding read little endian.
    function check_digitSum(uint256 h) public pure {
        assertEq(_kSum(h), Spec.digitSum(Spec.leNumber(bytes16(bytes32(h)))));
    }

    /// otsLeaf: chain i = 4k + r takes 3 - x_i steps.
    function check_chainSteps(uint256 h, uint256 k, uint256 r) public pure {
        vm.assume(k < 16 && r < 4);
        uint256 xi = (Spec.leNumber(bytes16(bytes32(h))) >> (2 * (4 * k + r))) & 3;
        assertEq(_kSteps(h, 64 * k, r), 3 - xi);
    }

    /// addrChain(layer, tree, i, mu, leaf), bytes 0..7, for every chain, step and leaf < 2^10.
    function check_chainAddress(uint256 leaf, uint256 k, uint256 r, uint256 mu) public pure {
        vm.assume(leaf < 1024 && k < 16 && r < 4 && mu < 3);
        assertEq(_kChain(_kLeafLo(leaf), 64 * k, r, mu), _low(Spec.adr(Spec.TYPE_CHAIN, mu, 0, 0, 4 * k + r, leaf)));
    }

    /// otsLeafHash's address and every tree NODE address (Merkle.climb), for leaf < 2^10.
    function check_leafAndNodeAddress(uint256 leaf, uint256 l) public pure {
        vm.assume(leaf < 1024 && l < 10);
        assertEq(_kLeaf(_kLeafLo(leaf)), _low(Spec.adr(Spec.TYPE_LEAF, 0, 0, 0, 0, leaf)));
        assertEq(_kNode(leaf, l), _low(Spec.adr(Spec.TYPE_NODE, 0, 0, 0, l + 1, leaf >> (l + 1))));
    }

    /// messageDigest's two addresses.
    function check_msgAddress() public pure {
        assertEq(_kMsg(0), _low(Spec.adr(Spec.TYPE_MSG, 0, 0, 0, 0, 0)));
        assertEq(_kMsg(1), _low(Spec.adr(Spec.TYPE_MSG, 0, 0, 0, 1, 0)));
    }

    /// digestLeaves: tree κ's leaf from U equals bits 26 + 10κ .. 35 + 10κ of D_0 ‖ D_1.
    function check_forsLeafIndex(uint256 D0, uint256 D1, uint256 kappa) public pure {
        vm.assume(kappa < 24);
        assertEq(_kForsLeafIndex(_kU(D0, D1), kappa), Spec.forsLeaf(bytes32(D0), bytes32(D1), kappa));
    }

    /// forsLeafHash's address: type 15, hi = κ + 64u, lo = idx.
    function check_forsLeafAddress(uint256 D0, uint256 kappa, uint256 u) public pure {
        vm.assume(kappa < 24 && u < 1024);
        assertEq(
            _kForsLeaf(_kIdxLo(D0), kappa, u),
            _low(Spec.adr(Spec.TYPE_FORS_LEAF, 0, 0, 0, kappa + 64 * u, _idx(bytes32(D0))))
        );
    }

    /// forsNodeHash's address at every level λ = 1..9: type 17, hi = κ + 64·(λ + 16·(u >> λ)), lo = idx.
    function check_forsNodeAddress(uint256 D0, uint256 kappa, uint256 u, uint256 lambda) public pure {
        vm.assume(kappa < 24 && u < 1024 && lambda >= 1 && lambda <= 9);
        assertEq(
            _kForsNode(_kIdxLo(D0), kappa, u, lambda),
            _low(Spec.adr(Spec.TYPE_FORS_NODE, 0, 0, 0, Spec.forsNodeHi(kappa, lambda, u >> lambda), _idx(bytes32(D0))))
        );
    }

    /// OtsKey.ofIndex for each layer: the leaf, the ENCODING address (bytes 0..7) and the tree word
    /// (bytes 8..15: layer ‖ LE32(tree) ‖ 0^3, and nothing else in the word).
    function check_layerKeys(uint256 D0, uint256 layer) public pure {
        vm.assume(layer < 3);
        (uint256 tree, uint256 leaf) = Spec.otsKey(layer, _idx(bytes32(D0)));
        (uint256 kLeaf, uint256 kEnc, uint256 kTree) = _kLayer(D0, layer);
        bytes16 a = Spec.adr(Spec.TYPE_ENCODING, 0, layer, tree, 0, leaf);
        assertEq(kLeaf, leaf);
        assertEq(kEnc, _low(a));
        assertEq(kTree, _treeWord(a));
    }

    // ------------------------------------------------------------------
    // Forge: the same properties as fuzz tests, and the link to the verifier source
    // ------------------------------------------------------------------

    function testFuzz_digitSum(uint256 h) public pure {
        check_digitSum(h);
    }

    function testFuzz_chainSteps(uint256 h, uint256 k, uint256 r) public pure {
        check_chainSteps(h, k % 16, r % 4);
    }

    function testFuzz_chainAddress(uint256 leaf, uint256 k, uint256 r, uint256 mu) public pure {
        check_chainAddress(leaf % 1024, k % 16, r % 4, mu % 3);
    }

    function testFuzz_leafAndNodeAddress(uint256 leaf, uint256 l) public pure {
        check_leafAndNodeAddress(leaf % 1024, l % 10);
    }

    function testMsgAddress() public pure {
        check_msgAddress();
    }

    function testFuzz_forsLeafIndex(uint256 D0, uint256 D1, uint256 kappa) public pure {
        check_forsLeafIndex(D0, D1, kappa % 24);
    }

    function testFuzz_forsLeafAddress(uint256 D0, uint256 kappa, uint256 u) public pure {
        check_forsLeafAddress(D0, kappa % 24, u % 1024);
    }

    function testFuzz_forsNodeAddress(uint256 D0, uint256 kappa, uint256 u, uint256 lambda) public pure {
        check_forsNodeAddress(D0, kappa % 24, u % 1024, 1 + lambda % 9);
    }

    function testFuzz_layerKeys(uint256 D0, uint256 layer) public pure {
        check_layerKeys(D0, layer % 3);
    }

    /// Every kernel line proved above appears in the verifier, whitespace aside. If this fails, the
    /// verifier changed under a proof: update the kernel here to the new code and re-run halmos.
    function testKernelsAreTheVerifiers() public view {
        string memory src = _squash(vm.readFile(SRC));
        string[63] memory snippets = [
            // _kSum
            "let d := shr(128, h)",
            "let t := add( and(d, 0x33333333333333333333333333333333), and(shr(2, d), 0x33333333333333333333333333333333) )",
            "t := and(add(t, shr(4, t)), 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F)",
            "let sum := and(shr(120, mul(t, 0x01010101010101010101010101010101)), 0xFF)",
            "if iszero(eq(sum, 128))",
            // _kSteps
            "let nb := xor(byte(shr(6, off), h), 0xFF)",
            "switch and(nb, 3)",
            "switch and(shr(2, nb), 3)",
            "switch and(shr(4, nb), 3)",
            "switch shr(6, nb)",
            // _kLeafLo, _kChain, _kLeaf, _kNode
            "let leafLo := or(shl(56, and(leaf, 0xFF)), shl(48, shr(8, leaf)))",
            "let chainAdrs := or(P, or(leafLo, 1))",
            "let a := or(chainAdrs, shl(20, off))",
            "mstore(0x00, a)",
            "mstore(0x00, or(a, 0x20))",
            "mstore(0x00, or(a, 0x40))",
            "mstore(0x00, or(a, shl(24, 1)))",
            "mstore(0x00, or(or(a, shl(24, 1)), 0x20))",
            "mstore(0x00, or(or(a, shl(24, 1)), 0x40))",
            "mstore(0x00, or(a, shl(24, 2)))",
            "mstore(0x00, or(or(a, shl(24, 2)), 0x20))",
            "mstore(0x00, or(or(a, shl(24, 2)), 0x40))",
            "mstore(0x00, or(a, shl(24, 3)))",
            "mstore(0x00, or(or(a, shl(24, 3)), 0x20))",
            "mstore(0x00, or(or(a, shl(24, 3)), 0x40))",
            "mstore8(0x1F, 0x21)",
            "mstore8(0x1F, 0x41)",
            "mstore(0x60, or(P, or(leafLo, 2)))",
            "let nodeAdrs := or(P, 3)",
            "let j := shr(1, leaf) mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 1))))",
            "let j := shr(2, leaf) mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 2))))",
            "let j := shr(3, leaf) mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 3))))",
            "let j := shr(4, leaf) mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 4))))",
            "let j := shr(5, leaf) mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 5))))",
            "let j := shr(6, leaf) mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 6))))",
            "let j := shr(7, leaf) mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 7))))",
            "let j := shr(8, leaf) mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 8))))",
            "let j := shr(9, leaf) mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 9))))",
            "let j := shr(10, leaf) mstore(0x00, or(nodeAdrs, or(or(shl(56, and(j, 0xFF)), shl(48, shr(8, j))), shl(24, 10))))",
            // _kMsg
            "mstore(0x00, or(P, 12))",
            "mstore(0x00, or(P, or(12, shl(24, 1))))",
            // _kIdxLo, _kU, _kForsLeafIndex
            "let idxLo := and(shr(192, D0), 0xFFFFFF0300000000)",
            "y := or(shr(128, y), shl(128, y))",
            "U := or(shr(26, y), shl(230, or(byte(0, D1), shl(8, and(byte(1, D1), 3)))))",
            "let u := and(U, 0x3FF) U := shr(10, U)",
            // _kForsLeaf, _kForsNode
            "let forsAdrs := or(P, idxLo)",
            "let treeAdrs := or(forsAdrs, shl(24, kappa))",
            "let W := mul(u, 0x40004)",
            "mstore(0x00, or(treeAdrs, or(15, or(shl(30, and(u, 3)), shl(14, and(u, 0x3FC))))))",
            "mstore(0x00, or(treeAdrs, or(or(0x11, shl(30, 1)), and(shr(1, W), 0xFC0700))))",
            "mstore(0x00, or(treeAdrs, or(or(0x11, shl(30, 2)), and(shr(2, W), 0xFC0300))))",
            "mstore(0x00, or(treeAdrs, or(or(0x11, shl(30, 3)), and(shr(3, W), 0xFC0100))))",
            "mstore(0x00, or(treeAdrs, or(or(0x11, shl(16, 1)), and(shr(4, W), 0xFC0000))))",
            "mstore(0x00, or(treeAdrs, or(or(0x11, or(shl(30, 1), shl(16, 1))), and(shr(5, W), 0xFC0000))))",
            "mstore(0x00, or(treeAdrs, or(or(0x11, or(shl(30, 2), shl(16, 1))), and(shr(6, W), 0xFC0000))))",
            "mstore(0x00, or(treeAdrs, or(or(0x11, or(shl(30, 3), shl(16, 1))), and(shr(7, W), 0xFC0000))))",
            "mstore(0x00, or(treeAdrs, or(or(0x11, shl(16, 2)), and(shr(8, W), 0xFC0000))))",
            "mstore(0x00, or(treeAdrs, or(or(0x11, or(shl(30, 1), shl(16, 2))), and(shr(9, W), 0xFC0000))))",
            // _kLayer
            "let leaf := byte(0, D0) mstore(0x60, or(P, or(shl(56, leaf), 4)))",
            "let treeWord := and(D0, shl(224, 0xFFFF03))",
            "treeWord := or(shl(248, 1), and(shl(8, D0), shl(232, 0xFF03)))",
            "leaf := or(byte(2, D0), shl(8, and(byte(3, D0), 3))) treeWord := shl(248, 2)",
            "mstore(0x00, or(P, or(or(shl(56, byte(2, D0)), shl(48, and(byte(3, D0), 3))), 4)))"
        ];
        for (uint256 i = 0; i < snippets.length; i++) {
            assertTrue(vm.contains(src, _squash(snippets[i])), string.concat("not in the verifier: ", snippets[i]));
        }
        assertEq(vm.split(src, "or(0x11,").length - 1, 9, "nine FORS_NODE levels and no other");
        assertEq(vm.split(src, "or(nodeAdrs,").length - 1, 10, "ten tree NODE levels and no other");
        // The 64 chains: one chainBlock (whose kernels are proved above), called for off = 0, 64, ..., 960.
        assertEq(vm.split(src, "functionchainBlock(").length - 1, 1, "one chain block");
        assertEq(vm.split(src, "chainBlock(h,chainAdrs,wots,").length - 1, 17, "the definition and sixteen calls");
        for (uint256 k = 0; k < 16; k++) {
            string memory call = string.concat("chainBlock(h,chainAdrs,wots,", vm.toString(64 * k), ")");
            assertTrue(vm.contains(src, call), call);
        }
    }

    /// The source with every `// …` comment and all whitespace removed.
    function _squash(string memory s) internal pure returns (string memory) {
        bytes memory b = bytes(s);
        bytes memory out = new bytes(b.length);
        uint256 n;
        for (uint256 i = 0; i < b.length; i++) {
            if (b[i] == "/" && i + 1 < b.length && b[i + 1] == "/") {
                while (i < b.length && b[i] != "\n") i++;
                continue;
            }
            if (b[i] == " " || b[i] == "\n" || b[i] == "\t" || b[i] == "\r") continue;
            out[n++] = b[i];
        }
        assembly ("memory-safe") {
            mstore(out, n)
        }
        return string(out);
    }
}
