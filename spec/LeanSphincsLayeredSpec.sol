// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Nicolas Consigny <nicolas@ethereum.org>

pragma solidity ^0.8.28;

/// @title LeanSphincsLayeredSpec — the executable specification of leanSphincs-layered verification
/// @notice A plain, byte-oriented Solidity transcription of EthLib's Lean module
///         EthLib/Cryptography/Sphincs/ (ethereum/EthLib PR #152, head aa99d5f). Every function names
///         the Lean definition it restates. It is written for review against the Lean, not for gas:
///         one `verify` costs millions of gas. NEVER deploy it as a verifier.
///
///         It is the reference the optimised verifier src/LeanSphincsLayeredAsm.sol is checked
///         against: `verify` here and there must agree on every input (the same verdict, the same two
///         reverts). test/LeanSphincsLayeredTest.t.sol checks that on the EthLib vectors, the Lean known
///         answer, the KATs, tampered and random signatures; test/LeanSphincsLayeredKernels.t.sol proves
///         the verifier's word-packing kernels equal to the functions below for all inputs (halmos).
library LeanSphincsLayeredSpec {
    // Constants.lean
    uint256 internal constant N = 16;
    uint256 internal constant H = 26; //          hypertree height
    uint256 internal constant K = 24; //          FORS trees
    uint256 internal constant A = 10; //          FORS tree height
    uint256 internal constant V = 64; //          WOTS+C chains
    uint256 internal constant T = 128; //         WOTS+C target sum
    uint256 internal constant SIG_LEN = 7740;

    // Address.lean type codes used by verification.
    uint256 internal constant TYPE_CHAIN = 1;
    uint256 internal constant TYPE_LEAF = 2;
    uint256 internal constant TYPE_NODE = 3;
    uint256 internal constant TYPE_ENCODING = 4;
    uint256 internal constant TYPE_MSG = 12;
    uint256 internal constant TYPE_FORS_LEAF = 15;
    uint256 internal constant TYPE_FORS_NODE = 17;

    // Serialization.lean encodeSignature: ρ at 0; FORS tree κ's secret at 16 + 176κ and path node ℓ at
    // 32 + 176κ + 16ℓ; layer L (0 bottom, 1 middle, 2 top) at OFF_LAYER: counter (4 B), chain value σ_i
    // at +4 + 16i, tree path node ℓ at +1028 + 16ℓ.
    uint256 internal constant OFF_FORS_SK = 16;
    uint256 internal constant FORS_STRIDE = 176; // (1 + a)·n
    uint256 internal constant OFF_BOTTOM = 4240;
    uint256 internal constant OFF_MIDDLE = 5396;
    uint256 internal constant OFF_TOP = 6552;

    struct Layer {
        uint256 x; //    the 128-bit encoding as a little-endian number (digit i = bits 2i, 2i+1)
        uint256 sum; //  Σ x_i, which must be T (Encoding.lean codeword?)
        bytes16 leaf; // the one-time leaf
        bytes16 root; // the layer's tree root
    }

    // ------------------------------------------------------------------
    // Verification (Verify.lean `verify`)
    // ------------------------------------------------------------------

    /// @notice The verdict of EthLib's `verify` on the public key root ‖ P, given as the high-aligned
    ///         words pkSeed = P ‖ 0^16 and pkRoot = root ‖ 0^16. Reverts on a signature of another
    ///         length and on a key word with a nonzero low half, as the verifier does.
    function verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 m, bytes memory sig) internal pure returns (bool) {
        require(sig.length == SIG_LEN, "Invalid sig length");
        require(uint128(uint256(pkSeed)) == 0 && uint128(uint256(pkRoot)) == 0, "Invalid public key");
        (bytes32 root, uint256[3] memory sums) = rootOf(pkSeed, m, sig);
        return sums[0] == T && sums[1] == T && sums[2] == T && root == pkRoot;
    }

    /// @notice The root a signature folds to (high-aligned) and each layer's codeword sum, without the
    ///         target-sum check, so that tests can build inputs on which only that check decides.
    function rootOf(bytes32 pkSeed, bytes32 m, bytes memory sig)
        internal
        pure
        returns (bytes32 root, uint256[3] memory sums)
    {
        // Casting to bytes16 is safe because P is the high half of pkSeed (the key is high-aligned).
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes16 p = bytes16(pkSeed);
        (bytes32 d0, bytes32 d1) = digests(p, m, n16(sig, 0));
        uint256 idx = digestIndex(d0, d1);
        bytes memory layerMsg = forsKey(p, d0, d1, idx, sig);
        for (uint256 layer = 0; layer < 3; layer++) {
            Layer memory r = layerRoot(p, layer, idx, layerMsg, sig);
            sums[layer] = r.sum;
            layerMsg = abi.encodePacked(r.root);
        }
        // Casting to bytes16 is safe because layerMsg is the 16-byte top root (abi.encodePacked of a bytes16).
        // forge-lint: disable-next-line(unsafe-typecast)
        root = bytes32(bytes16(layerMsg));
    }

    // ------------------------------------------------------------------
    // Hashing and addresses
    // ------------------------------------------------------------------

    /// Address.lean encodeAddress: LE32(lo) ‖ LE24(hi) ‖ (type + 32 step) ‖ layer ‖ LE32(tree) ‖ 0^3.
    function adr(uint256 t, uint256 step, uint256 layer, uint256 tree, uint256 hi, uint256 lo)
        internal
        pure
        returns (bytes16)
    {
        require(t < 32 && step < 8 && layer < 256 && tree < 2 ** 32 && hi < 2 ** 24 && lo < 2 ** 32, "field range");
        return bytes16(
            // Casting to uint8 is safe because the require above bounds t + 32·step < 256 and layer < 256.
            // forge-lint: disable-next-line(unsafe-typecast)
            abi.encodePacked(le(lo, 4), le(hi, 3), uint8(t + 32 * step), uint8(layer), le(tree, 4), bytes3(0))
        );
    }

    /// TweakableHash.lean th: the first 16 bytes of keccak256(P ‖ A ‖ M).
    function th(bytes16 p, bytes16 a, bytes memory payload) internal pure returns (bytes16) {
        return bytes16(keccak256(abi.encodePacked(p, a, payload)));
    }

    /// Digest.lean messageDigest: D_c = keccak256(P ‖ A_msg(c) ‖ m ‖ ρ), c = 0, 1, all 32 bytes kept.
    function digests(bytes16 p, bytes32 m, bytes16 rho) internal pure returns (bytes32 d0, bytes32 d1) {
        d0 = keccak256(abi.encodePacked(p, adr(TYPE_MSG, 0, 0, 0, 0, 0), m, rho));
        d1 = keccak256(abi.encodePacked(p, adr(TYPE_MSG, 0, 0, 0, 1, 0), m, rho));
    }

    /// Bits [start, start + len) of D_0 ‖ D_1 read as one 512-bit little-endian number, bit by bit.
    function digestBits(bytes32 d0, bytes32 d1, uint256 start, uint256 len) internal pure returns (uint256 v) {
        for (uint256 t = 0; t < len; t++) {
            uint256 b = start + t;
            bytes32 w = b < 256 ? d0 : d1;
            v |= ((uint256(uint8(w[(b / 8) % 32])) >> (b % 8)) & 1) << t;
        }
    }

    /// Digest.lean digestIndex: the low h = 26 bits.
    function digestIndex(bytes32 d0, bytes32 d1) internal pure returns (uint256) {
        return digestBits(d0, d1, 0, H);
    }

    /// Digest.lean digestLeaves: leaf κ is bits 26 + 10κ .. 35 + 10κ.
    function forsLeaf(bytes32 d0, bytes32 d1, uint256 kappa) internal pure returns (uint256) {
        return digestBits(d0, d1, H + A * kappa, A);
    }

    /// Types.lean OtsKey.ofIndex: layer 0 (bottom) is (idx >> 8, idx mod 2^8), layer 1 (idx >> 16,
    /// (idx >> 8) mod 2^8), layer 2 (top) (0, idx >> 16).
    function otsKey(uint256 layer, uint256 idx) internal pure returns (uint256 tree, uint256 leaf) {
        uint256 below = layer == 0 ? 0 : layer == 1 ? 8 : 16;
        uint256 height = layerHeight(layer);
        tree = idx >> (below + height);
        leaf = (idx >> below) % 2 ** height;
    }

    // ------------------------------------------------------------------
    // FORS (Fors.lean)
    // ------------------------------------------------------------------

    /// forsRecover / treeRecover, then forsKeyBytes: the two level-9 nodes of each tree, in the order
    /// t_0[0] ‖ t_0[1] ‖ … ‖ t_23[1] (768 bytes). No tree has a root hash.
    function forsKey(bytes16 p, bytes32 d0, bytes32 d1, uint256 idx, bytes memory sig)
        internal
        pure
        returns (bytes memory key)
    {
        for (uint256 kappa = 0; kappa < K; kappa++) {
            uint256 u = forsLeaf(d0, d1, kappa);
            uint256 off = OFF_FORS_SK + FORS_STRIDE * kappa;
            // forsLeafHash: type 15, hi = κ + 64u, lo = idx.
            bytes16 node = th(p, adr(TYPE_FORS_LEAF, 0, 0, 0, kappa + 64 * u, idx), abi.encodePacked(n16(sig, off)));
            // Merkle.climb over levels 0..8: the parent of (level, j) is (level + 1, j / 2).
            uint256 j = u;
            for (uint256 level = 0; level < A - 1; level++) {
                bytes16 sib = n16(sig, off + 16 + 16 * level);
                bytes memory lr = j % 2 == 0 ? abi.encodePacked(node, sib) : abi.encodePacked(sib, node);
                // forsNodeHash: type 17, hi = κ + 64·(level + 16·index).
                node = th(p, adr(TYPE_FORS_NODE, 0, 0, 0, forsNodeHi(kappa, level + 1, j / 2), idx), lr);
                j /= 2;
            }
            bytes16 p9 = n16(sig, off + 16 + 16 * (A - 1));
            key = j % 2 == 0 ? abi.encodePacked(key, node, p9) : abi.encodePacked(key, p9, node);
        }
    }

    /// forsNodePosition: hi = κ + 64·(λ + 16·j) for the node at level λ, index j of tree κ.
    function forsNodeHi(uint256 kappa, uint256 lambda, uint256 j) internal pure returns (uint256) {
        return kappa + 64 * (lambda + 16 * j);
    }

    // ------------------------------------------------------------------
    // Layers (Ots.lean, Tree.lean, Verify.lean layerRoot)
    // ------------------------------------------------------------------

    /// Verify.lean layerRoot without the codeword? check: the encoding, the 64 chains, the one-time
    /// leaf, then Tree.fold up the layer's tree, at OtsKey.ofIndex(layer, idx).
    function layerRoot(bytes16 p, uint256 layer, uint256 idx, bytes memory layerMsg, bytes memory sig)
        internal
        pure
        returns (Layer memory r)
    {
        (uint256 tree, uint256 leaf) = otsKey(layer, idx);
        uint256 off = layerOff(layer);
        bytes16 enc = th(
            p, adr(TYPE_ENCODING, 0, layer, tree, 0, leaf), abi.encodePacked(layerMsg, le(counterAt(sig, layer), 4))
        );
        r.x = leNumber(enc);
        r.sum = digitSum(r.x);
        bytes memory ends;
        for (uint256 i = 0; i < V; i++) {
            uint256 xi = (r.x >> (2 * i)) & 3;
            bytes16 val = n16(sig, off + 4 + 16 * i);
            for (uint256 mu = xi; mu < 3; mu++) {
                // addrChain: type 1, step mu, hi = i, lo = leaf.
                val = th(p, adr(TYPE_CHAIN, mu, layer, tree, i, leaf), abi.encodePacked(val));
            }
            ends = abi.encodePacked(ends, val);
        }
        r.leaf = th(p, adr(TYPE_LEAF, 0, layer, tree, 0, leaf), ends);
        bytes16 cur = r.leaf;
        uint256 j = leaf;
        for (uint256 level = 0; level < layerHeight(layer); level++) {
            bytes16 sib = n16(sig, off + 1028 + 16 * level);
            bytes memory lr = j % 2 == 0 ? abi.encodePacked(cur, sib) : abi.encodePacked(sib, cur);
            // addrNode: type 3, hi = level + 1, lo = j / 2.
            cur = th(p, adr(TYPE_NODE, 0, layer, tree, level + 1, j / 2), lr);
            j /= 2;
        }
        r.root = cur;
    }

    /// The 16 bytes of an encoding read as a little-endian number.
    function leNumber(bytes16 enc) internal pure returns (uint256 x) {
        for (uint256 j = 0; j < 16; j++) {
            x |= uint256(uint8(enc[j])) << (8 * j);
        }
    }

    /// Encoding.lean: the sum of the 64 two-bit digits of x.
    function digitSum(uint256 x) internal pure returns (uint256 s) {
        for (uint256 i = 0; i < V; i++) {
            s += (x >> (2 * i)) & 3;
        }
    }

    // ------------------------------------------------------------------
    // Byte helpers
    // ------------------------------------------------------------------

    function layerOff(uint256 layer) internal pure returns (uint256) {
        return layer == 0 ? OFF_BOTTOM : layer == 1 ? OFF_MIDDLE : OFF_TOP;
    }

    function layerHeight(uint256 layer) internal pure returns (uint256) {
        return layer == 2 ? 10 : 8;
    }

    /// The layer's counter c, a u32 little endian.
    function counterAt(bytes memory sig, uint256 layer) internal pure returns (uint256 c) {
        uint256 off = layerOff(layer);
        for (uint256 j = 0; j < 4; j++) {
            c |= uint256(uint8(sig[off + j])) << (8 * j);
        }
    }

    /// The 16 bytes of `b` at `off`.
    function n16(bytes memory b, uint256 off) internal pure returns (bytes16 w) {
        require(off + 16 <= b.length, "out of range");
        assembly ("memory-safe") {
            w := and(mload(add(add(b, 0x20), off)), not(sub(shl(128, 1), 1)))
        }
    }

    /// x as `len` little-endian bytes.
    function le(uint256 x, uint256 len) internal pure returns (bytes memory b) {
        b = new bytes(len);
        for (uint256 j = 0; j < len; j++) {
            // Casting to uint8 keeps byte j of x, which is the intent.
            // forge-lint: disable-next-line(unsafe-typecast)
            b[j] = bytes1(uint8(x >> (8 * j)));
        }
    }
}
