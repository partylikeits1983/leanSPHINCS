// SPDX-License-Identifier: MIT
//! leanSPHINCS, layered key for 2^30 signatures, over Keccak-256: signer and verifier.
//!
//! The normative specification is EthLib's Lean module `EthLib/Cryptography/Sphincs/` (ethereum/EthLib PR #152,
//! head aa99d5f). This is a port of `script/leansphincs_layered_signer.py`, function for function; each function
//! names the Lean definition it mirrors. It reproduces EthLib's vectors and the Lean known answer byte for byte
//! (`tests/vectors.rs`), and its signatures verify on chain under `LeanSphincsLayeredAsm`.
//!
//! Parameters: n = 16, WOTS+C v = 64, w = 4, T = 128 (4-byte counter), FORS k = 24, a = 10 (no root hash),
//! hypertree of three layers of heights 10 (top), 8, 8. Public key 32 bytes (root ‖ P), signature 7,740 bytes.
//! Every hash is Ethereum's Keccak-256 (the EVM opcode).
//!
//! Signing is stateless and deterministic: the randomizer is derived from the seed and the message.
//! Never sign more than 2^30 messages with one key.

#![forbid(unsafe_code)]

use tiny_keccak::{Hasher, Keccak};

#[cfg(feature = "wasm")]
mod wasm;

// ------------------------------------------------------------------------------------------------
// Constants.lean
// ------------------------------------------------------------------------------------------------

pub const N: usize = 16;
pub const SEED_LEN: usize = 32;
pub const MESSAGE_LEN: usize = 32;
pub const RANDOMIZER_LEN: usize = 16;
pub const COUNTER_LEN: usize = 4;
const SEED_TAG: &[u8; 11] = b"leanSPHINCS";

const CHAIN_LENGTH: usize = 4;
const V: usize = 64;
const TARGET_SUM: u32 = 128;

const TOP_HEIGHT: usize = 10;
const LOWER_HEIGHT: usize = 8;
pub const LAYERS: usize = 3;
pub const HEIGHT: usize = TOP_HEIGHT + 2 * LOWER_HEIGHT; // 26

const FORS_TREES: usize = 24;
const FORS_HEIGHT: usize = 10;
const DIGEST_CALLS: usize = 2;

pub const PUB_KEY_SIZE: usize = 2 * N;
const TREE_OPENING_SIZE: usize = N + FORS_HEIGHT * N; // 176

const fn layer_sig_size(height: usize) -> usize {
    COUNTER_LEN + V * N + height * N
}

pub const SIG_SIZE: usize = RANDOMIZER_LEN
    + FORS_TREES * TREE_OPENING_SIZE
    + 2 * layer_sig_size(LOWER_HEIGHT)
    + layer_sig_size(TOP_HEIGHT);
const _: () = assert!(SIG_SIZE == 7740);

const FORS_OFFSET: usize = RANDOMIZER_LEN;
const BOTTOM_OFFSET: usize = FORS_OFFSET + FORS_TREES * TREE_OPENING_SIZE; // 4240
const MIDDLE_OFFSET: usize = BOTTOM_OFFSET + layer_sig_size(LOWER_HEIGHT); // 5396
const TOP_OFFSET: usize = MIDDLE_OFFSET + layer_sig_size(LOWER_HEIGHT); // 6552
const _: () = assert!(BOTTOM_OFFSET == 4240 && MIDDLE_OFFSET == 5396 && TOP_OFFSET == 6552);
const _: () = assert!(TOP_OFFSET + layer_sig_size(TOP_HEIGHT) == SIG_SIZE);

pub type Node = [u8; N];

/// Errors on malformed input. A well-formed signature that does not verify is `Ok(false)`, not an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    BadSeedLength(usize),
    BadMessageLength(usize),
    BadPublicKeyLength(usize),
    BadSignatureLength(usize),
    /// No admissible WOTS+C counter in 2^32 trials (probability ~0 for honest inputs).
    NoCounter,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::BadSeedLength(n) => write!(f, "bad seed size: {n}, expected {SEED_LEN}"),
            Error::BadMessageLength(n) => write!(f, "bad message size: {n}, expected {MESSAGE_LEN}"),
            Error::BadPublicKeyLength(n) => write!(f, "bad public key size: {n}, expected {PUB_KEY_SIZE}"),
            Error::BadSignatureLength(n) => write!(f, "bad signature size: {n}, expected {SIG_SIZE}"),
            Error::NoCounter => write!(f, "no codeword within the counter limit"),
        }
    }
}

impl std::error::Error for Error {}

// ------------------------------------------------------------------------------------------------
// Types.lean: layers and one-time keys
// ------------------------------------------------------------------------------------------------

const BOTTOM: usize = 0;
const MIDDLE: usize = 1;
const TOP: usize = 2;
const LAYER_HEIGHT: [usize; 3] = [LOWER_HEIGHT, LOWER_HEIGHT, TOP_HEIGHT];
const LAYER_BELOW: [usize; 3] = [0, LOWER_HEIGHT, 2 * LOWER_HEIGHT];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OtsKey {
    layer: usize,
    tree: u64,
    leaf: u64,
}

/// OtsKey.ofIndex: the key of `layer` on the way from index `idx` up.
fn ots_key_of_index(layer: usize, idx: u64) -> OtsKey {
    let (below, height) = (LAYER_BELOW[layer], LAYER_HEIGHT[layer]);
    OtsKey { layer, tree: idx >> (below + height), leaf: (idx >> below) & ((1 << height) - 1) }
}

// ------------------------------------------------------------------------------------------------
// TweakableHash.lean
// ------------------------------------------------------------------------------------------------

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak::v256();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

fn half(which: usize, full: &[u8; 32]) -> Node {
    full[16 * which..16 * which + 16].try_into().unwrap()
}

/// thFull: H(P | A | M), all 32 bytes.
fn th_full(pp: &Node, adr: &[u8; 16], payload: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak::v256();
    h.update(pp);
    h.update(adr);
    for p in payload {
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// th: Th(P, A, M) = H_0(P | A | M).
fn th(pp: &Node, adr: &[u8; 16], payload: &[&[u8]]) -> Node {
    half(0, &th_full(pp, adr, payload))
}

// ------------------------------------------------------------------------------------------------
// Address.lean
// ------------------------------------------------------------------------------------------------

const T_PRF: u8 = 0;
const T_CHAIN: u8 = 1;
const T_LEAF: u8 = 2;
const T_NODE: u8 = 3;
const T_ENCODING: u8 = 4;
const T_PARAM: u8 = 5;
const T_RND: u8 = 7;
const T_MSG: u8 = 12;
const T_FORS_PRF: u8 = 14;
const T_FORS_LEAF: u8 = 15;
const T_FORS_NODE: u8 = 17;

/// encodeAddress: [ lo: 4 | hi: 3 | type + 32 step: 1 | layer: 1 | tree: 4 | zero: 3 ], little-endian.
fn encode_address(ty: u8, step: u8, layer: usize, tree: u64, hi: u32, lo: u64) -> [u8; 16] {
    debug_assert!(ty < 32 && step < 8 && layer < 256 && hi < 1 << 24);
    let mut a = [0u8; 16];
    a[0..4].copy_from_slice(&(lo as u32).to_le_bytes()); // UInt32.ofNat
    a[4..7].copy_from_slice(&hi.to_le_bytes()[..3]);
    a[7] = ty + 32 * step;
    a[8] = layer as u8;
    a[9..13].copy_from_slice(&(tree as u32).to_le_bytes());
    a
}

fn key_address(ty: u8, step: u8, key: &OtsKey, hi: u32) -> [u8; 16] {
    encode_address(ty, step, key.layer, key.tree, hi, key.leaf)
}

fn addr_node(layer: usize, tree: u64, level: usize, j: u64) -> [u8; 16] {
    encode_address(T_NODE, 0, layer, tree, level as u32, j)
}

fn addr_msg(call: usize) -> [u8; 16] {
    encode_address(T_MSG, 0, 0, 0, call as u32, 0)
}

/// forsHi: kappa + 64 position.
fn fors_hi(kappa: usize, position: usize) -> u32 {
    debug_assert!(kappa < FORS_TREES && position < 16 << FORS_HEIGHT);
    (kappa + 64 * position) as u32
}

fn addr_fors_prf(idx: u64, kappa: usize, p: usize) -> [u8; 16] {
    encode_address(T_FORS_PRF, 0, 0, 0, fors_hi(kappa, p), idx)
}

fn addr_fors_leaf(idx: u64, kappa: usize, leaf: usize) -> [u8; 16] {
    encode_address(T_FORS_LEAF, 0, 0, 0, fors_hi(kappa, leaf), idx)
}

/// forsNodePosition: level + 16 j.
fn addr_fors_node(idx: u64, kappa: usize, level: usize, j: usize) -> [u8; 16] {
    encode_address(T_FORS_NODE, 0, 0, 0, fors_hi(kappa, level + 16 * j), idx)
}

// ------------------------------------------------------------------------------------------------
// Encoding.lean
// ------------------------------------------------------------------------------------------------

/// Internal.digits: x_i = floor(LE^-1(D) / 4^i) mod 4.
fn digits(d: &Node) -> [u8; V] {
    let mut x = [0u8; V];
    for (i, xi) in x.iter_mut().enumerate() {
        *xi = (d[i / 4] >> (2 * (i % 4))) & 3;
    }
    x
}

/// codeword?: the digits, when they sum to T.
fn codeword(d: &Node) -> Option<[u8; V]> {
    let x = digits(d);
    (x.iter().map(|&v| v as u32).sum::<u32>() == TARGET_SUM).then_some(x)
}

// ------------------------------------------------------------------------------------------------
// Ots.lean
// ------------------------------------------------------------------------------------------------

/// chainStarts: chains 2j and 2j + 1 start at the two halves of thFull(P, A_prf(K, j), S).
fn chain_starts(pp: &Node, seed: &[u8; 32], key: &OtsKey) -> [Node; V] {
    let mut starts = [[0u8; N]; V];
    for j in 0..V / 2 {
        let full = th_full(pp, &key_address(T_PRF, 0, key, j as u32), &[seed]);
        starts[2 * j] = half(0, &full);
        starts[2 * j + 1] = half(1, &full);
    }
    starts
}

/// chain: walk chain i for `steps` steps from position `start`.
fn chain(pp: &Node, key: &OtsKey, i: usize, start: usize, steps: usize, mut value: Node) -> Node {
    debug_assert!(start + steps < CHAIN_LENGTH);
    for s in 0..steps {
        value = th(pp, &key_address(T_CHAIN, (start + s) as u8, key, i as u32), &[&value]);
    }
    value
}

fn ots_leaf_hash(pp: &Node, key: &OtsKey, ends: &[Node; V]) -> Node {
    th(pp, &key_address(T_LEAF, 0, key, 0), &[ends.as_flattened()])
}

fn ots_public_leaf(pp: &Node, seed: &[u8; 32], key: &OtsKey) -> Node {
    let starts = chain_starts(pp, seed, key);
    let mut ends = [[0u8; N]; V];
    for i in 0..V {
        ends[i] = chain(pp, key, i, 0, CHAIN_LENGTH - 1, starts[i]);
    }
    ots_leaf_hash(pp, key, &ends)
}

/// encode: codeword? (Th(P, A_enc(K), M | LE_32(c))).
fn encode(pp: &Node, key: &OtsKey, msg: &[u8], counter: u32) -> Option<[u8; V]> {
    codeword(&th(pp, &key_address(T_ENCODING, 0, key, 0), &[msg, &counter.to_le_bytes()]))
}

/// Internal.findCounter from 0: the least counter whose encoding is a codeword.
fn find_counter(pp: &Node, key: &OtsKey, msg: &[u8]) -> Result<(u32, [u8; V]), Error> {
    let mut prefix = Keccak::v256();
    prefix.update(pp);
    prefix.update(&key_address(T_ENCODING, 0, key, 0));
    prefix.update(msg);
    for c in 0..=u32::MAX {
        let mut h = prefix.clone();
        h.update(&c.to_le_bytes());
        let mut out = [0u8; 32];
        h.finalize(&mut out);
        if let Some(x) = codeword(&half(0, &out)) {
            return Ok((c, x));
        }
    }
    Err(Error::NoCounter)
}

/// otsLeaf: the leaf a claimed one-time signature leads to, or None (not a codeword).
fn ots_leaf(pp: &Node, key: &OtsKey, msg: &[u8], counter: u32, y: &[Node]) -> Option<Node> {
    let x = encode(pp, key, msg, counter)?;
    let mut ends = [[0u8; N]; V];
    for i in 0..V {
        let xi = x[i] as usize;
        ends[i] = chain(pp, key, i, xi, CHAIN_LENGTH - 1 - xi, y[i]);
    }
    Some(ots_leaf_hash(pp, key, &ends))
}

// ------------------------------------------------------------------------------------------------
// Merkle/Tree.lean and Sphincs/Tree.lean
// ------------------------------------------------------------------------------------------------

#[cfg(feature = "parallel")]
fn map_range<F: Fn(usize) -> Node + Sync + Send>(n: usize, f: F) -> Vec<Node> {
    use rayon::prelude::*;
    (0..n).into_par_iter().map(f).collect()
}

#[cfg(not(feature = "parallel"))]
fn map_range<F: Fn(usize) -> Node>(n: usize, f: F) -> Vec<Node> {
    (0..n).map(f).collect()
}

/// Merkle.ordered: the low bit of j says whether `current` is the left child.
fn ordered(j: u64, current: Node, sibling: Node) -> (Node, Node) {
    if j % 2 == 0 {
        (current, sibling)
    } else {
        (sibling, current)
    }
}

/// Tree.nodeHash: Th(P, A_node(layer, tree, level mod 11, j), left | right).
fn node_hash(pp: &Node, layer: usize, tree: u64, level: usize, j: u64, l: &Node, r: &Node) -> Node {
    th(pp, &addr_node(layer, tree, level % (TOP_HEIGHT + 1), j), &[l, r])
}

/// All nodes of the tree: levels[l][j] = Merkle.node l j.
fn tree_levels(pp: &Node, seed: &[u8; 32], layer: usize, tree: u64) -> Vec<Vec<Node>> {
    let height = LAYER_HEIGHT[layer];
    let leaves = map_range(1 << height, |j| ots_public_leaf(pp, seed, &OtsKey { layer, tree, leaf: j as u64 }));
    let mut levels = vec![leaves];
    for level in 1..=height {
        let below = &levels[level - 1];
        let up: Vec<Node> =
            (0..below.len() / 2).map(|j| node_hash(pp, layer, tree, level, j as u64, &below[2 * j], &below[2 * j + 1])).collect();
        levels.push(up);
    }
    levels
}

/// Tree.fold: the root a path leads to from the leaf of key e (Merkle.climb from level 0).
fn tree_fold(pp: &Node, layer: usize, tree: u64, e: u64, leaf: Node, path: &[Node]) -> Node {
    let (mut cur, mut j) = (leaf, e);
    for (l, sib) in path.iter().enumerate() {
        let (a, b) = ordered(j, cur, *sib);
        j /= 2;
        cur = node_hash(pp, layer, tree, l + 1, j, &a, &b);
    }
    cur
}

// ------------------------------------------------------------------------------------------------
// Fors.lean
// ------------------------------------------------------------------------------------------------

fn fors_secret(pp: &Node, seed: &[u8; 32], idx: u64, kappa: usize, leaf: usize) -> Node {
    half(leaf % 2, &th_full(pp, &addr_fors_prf(idx, kappa, leaf / 2), &[seed]))
}

fn fors_leaf_hash(pp: &Node, idx: u64, kappa: usize, leaf: usize, secret: &Node) -> Node {
    th(pp, &addr_fors_leaf(idx, kappa, leaf), &[secret])
}

/// forsNodeHash: the level modulo 16, the index modulo 2^10.
fn fors_node_hash(pp: &Node, idx: u64, kappa: usize, level: usize, j: u64, l: &Node, r: &Node) -> Node {
    th(pp, &addr_fors_node(idx, kappa, level % 16, (j % (1 << FORS_HEIGHT)) as usize), &[l, r])
}

/// Levels 0..9 of FORS tree kappa (the scheme never hashes level 10).
fn fors_levels(pp: &Node, seed: &[u8; 32], idx: u64, kappa: usize) -> Vec<Vec<Node>> {
    let leaves = map_range(1 << FORS_HEIGHT, |l| fors_leaf_hash(pp, idx, kappa, l, &fors_secret(pp, seed, idx, kappa, l)));
    let mut levels = vec![leaves];
    for level in 1..FORS_HEIGHT {
        let below = &levels[level - 1];
        let up: Vec<Node> = (0..below.len() / 2)
            .map(|j| fors_node_hash(pp, idx, kappa, level, j as u64, &below[2 * j], &below[2 * j + 1]))
            .collect();
        levels.push(up);
    }
    levels
}

/// treeRecover: climb levels 0..8, then order the reached level-9 node with path[9] by bit 9.
fn tree_recover(pp: &Node, idx: u64, kappa: usize, leaf: usize, secret: &Node, path: &[Node]) -> (Node, Node) {
    let mut cur = fors_leaf_hash(pp, idx, kappa, leaf, secret);
    let mut j = leaf as u64;
    for (l, sib) in path[..FORS_HEIGHT - 1].iter().enumerate() {
        let (a, b) = ordered(j, cur, *sib);
        j /= 2;
        cur = fors_node_hash(pp, idx, kappa, l + 1, j, &a, &b);
    }
    ordered((leaf >> (FORS_HEIGHT - 1)) as u64, cur, path[FORS_HEIGHT - 1])
}

// ------------------------------------------------------------------------------------------------
// Digest.lean
// ------------------------------------------------------------------------------------------------

/// R = H_0(P | A_rnd | S | m).
fn randomizer(pp: &Node, seed: &[u8; 32], m: &[u8; 32]) -> Node {
    th(pp, &encode_address(T_RND, 0, 0, 0, 0, 0), &[seed, m])
}

/// D = D_0 | D_1, D_c = H(P | A_msg(c) | m | R).
fn message_digest(pp: &Node, m: &[u8; 32], rho: &Node) -> [u8; 64] {
    let mut d = [0u8; 64];
    for c in 0..DIGEST_CALLS {
        d[32 * c..32 * c + 32].copy_from_slice(&th_full(pp, &addr_msg(c), &[m, rho]));
    }
    d
}

/// Bits [start, start + len) of D read as a little-endian integer.
fn digest_bits(d: &[u8; 64], start: usize, len: usize) -> u64 {
    let mut v = 0u64;
    for b in 0..len {
        let bit = start + b;
        v |= (((d[bit / 8] >> (bit % 8)) & 1) as u64) << b;
    }
    v
}

fn digest_index(d: &[u8; 64]) -> u64 {
    digest_bits(d, 0, HEIGHT)
}

fn digest_leaves(d: &[u8; 64]) -> [usize; FORS_TREES] {
    let mut out = [0usize; FORS_TREES];
    for (k, o) in out.iter_mut().enumerate() {
        *o = digest_bits(d, HEIGHT + FORS_HEIGHT * k, FORS_HEIGHT) as usize;
    }
    out
}

// ------------------------------------------------------------------------------------------------
// KeyGen.lean, Sign.lean
// ------------------------------------------------------------------------------------------------

/// schemeSeed: S = H("leanSPHINCS" | S_0).
pub fn scheme_seed(seed0: &[u8]) -> Result<[u8; 32], Error> {
    if seed0.len() != SEED_LEN {
        return Err(Error::BadSeedLength(seed0.len()));
    }
    Ok(keccak(&[SEED_TAG, seed0]))
}

/// publicParamOf: P = Th(0^128, A_param, S).
fn public_param_of(seed: &[u8; 32]) -> Node {
    th(&[0u8; N], &encode_address(T_PARAM, 0, 0, 0, 0, 0), &[seed])
}

fn check_message(m: &[u8]) -> Result<&[u8; 32], Error> {
    m.try_into().map_err(|_| Error::BadMessageLength(m.len()))
}

/// A key. Building it computes the top tree (~230 K hashes); keep it to sign many messages.
pub struct Signer {
    seed: [u8; 32],
    pp: Node,
    top: Vec<Vec<Node>>,
}

impl Signer {
    /// EthLib's keyGen from the 32-byte seed S_0.
    pub fn from_seed(seed0: &[u8]) -> Result<Self, Error> {
        Ok(Self::from_scheme_seed(scheme_seed(seed0)?))
    }

    /// A key from its scheme seed S directly (the seed below the name hash, as the Lean known answer pins it).
    pub fn from_scheme_seed(seed: [u8; 32]) -> Self {
        let pp = public_param_of(&seed);
        let top = tree_levels(&pp, &seed, TOP, 0);
        Signer { seed, pp, top }
    }

    pub fn public_param(&self) -> Node {
        self.pp
    }

    pub fn root(&self) -> Node {
        self.top[TOP_HEIGHT][0]
    }

    /// encodePublicKey: root ‖ P.
    pub fn public_key(&self) -> [u8; PUB_KEY_SIZE] {
        let mut pk = [0u8; PUB_KEY_SIZE];
        pk[..N].copy_from_slice(&self.root());
        pk[N..].copy_from_slice(&self.pp);
        pk
    }

    /// The verifier's high-aligned key words: (pkSeed = P ‖ 0^16, pkRoot = root ‖ 0^16).
    pub fn key_words(&self) -> ([u8; 32], [u8; 32]) {
        let (mut s, mut r) = ([0u8; 32], [0u8; 32]);
        s[..N].copy_from_slice(&self.pp);
        r[..N].copy_from_slice(&self.root());
        (s, r)
    }

    fn sign_layer(&self, layer: usize, idx: u64, msg: &[u8], levels: &[Vec<Node>], out: &mut Vec<u8>) -> Result<(), Error> {
        let key = ots_key_of_index(layer, idx);
        let (counter, x) = find_counter(&self.pp, &key, msg)?;
        let starts = chain_starts(&self.pp, &self.seed, &key);
        out.extend_from_slice(&counter.to_le_bytes());
        for i in 0..V {
            out.extend_from_slice(&chain(&self.pp, &key, i, 0, x[i] as usize, starts[i]));
        }
        for l in 0..LAYER_HEIGHT[layer] {
            out.extend_from_slice(&levels[l][((key.leaf >> l) ^ 1) as usize]); // Merkle.path
        }
        Ok(())
    }

    /// sign: the 7,740-byte signature of a 32-byte message. Checks it verifies before returning it.
    pub fn sign(&self, m: &[u8]) -> Result<Vec<u8>, Error> {
        let m = check_message(m)?;
        let (pp, seed) = (&self.pp, &self.seed);
        let rho = randomizer(pp, seed, m);
        let d = message_digest(pp, m, &rho);
        let idx = digest_index(&d);
        let leaves = digest_leaves(&d);

        let mut sig = Vec::with_capacity(SIG_SIZE);
        sig.extend_from_slice(&rho);
        let mut fors_key = Vec::with_capacity(FORS_TREES * 2 * N);
        for (kappa, &l) in leaves.iter().enumerate() {
            let lv = fors_levels(pp, seed, idx, kappa);
            sig.extend_from_slice(&fors_secret(pp, seed, idx, kappa, l));
            for lev in 0..FORS_HEIGHT {
                sig.extend_from_slice(&lv[lev][(l >> lev) ^ 1]); // treeOpen
            }
            fors_key.extend_from_slice(&lv[FORS_HEIGHT - 1][0]);
            fors_key.extend_from_slice(&lv[FORS_HEIGHT - 1][1]);
        }
        let bottom_levels = tree_levels(pp, seed, BOTTOM, ots_key_of_index(BOTTOM, idx).tree);
        let middle_levels = tree_levels(pp, seed, MIDDLE, ots_key_of_index(MIDDLE, idx).tree);
        self.sign_layer(BOTTOM, idx, &fors_key, &bottom_levels, &mut sig)?;
        self.sign_layer(MIDDLE, idx, &bottom_levels[LOWER_HEIGHT][0], &middle_levels, &mut sig)?;
        self.sign_layer(TOP, idx, &middle_levels[LOWER_HEIGHT][0], &self.top, &mut sig)?;
        assert_eq!(sig.len(), SIG_SIZE);
        // Self-check, as every signer in this repo does before output.
        assert!(verify(&self.public_key(), m, &sig) == Ok(true), "signer self-check: the signature does not verify");
        Ok(sig)
    }
}

/// keyGen: the encoded public key root ‖ P of a 32-byte seed S_0.
pub fn key_gen(seed0: &[u8]) -> Result<[u8; PUB_KEY_SIZE], Error> {
    Ok(Signer::from_seed(seed0)?.public_key())
}

/// sign with EthLib's interface: the lengths are checked before the top tree is built.
pub fn sign(seed0: &[u8], m: &[u8]) -> Result<Vec<u8>, Error> {
    scheme_seed(seed0)?;
    check_message(m)?;
    Signer::from_seed(seed0)?.sign(m)
}

// ------------------------------------------------------------------------------------------------
// Serialization.lean and Verify.lean
// ------------------------------------------------------------------------------------------------

/// What verification computes, for the known-answer checks and for debugging.
#[derive(Debug, Clone)]
pub struct Trace {
    pub digest: [u8; 64],
    pub idx: u64,
    pub leaves: [usize; FORS_TREES],
    pub fors_key: Vec<u8>,
    /// (codeword, leaf, root) per layer, bottom first; stops at the first inadmissible layer.
    pub layers: Vec<([u8; V], Node, Node)>,
}

const LAYER_OFFSET: [usize; 3] = [BOTTOM_OFFSET, MIDDLE_OFFSET, TOP_OFFSET];

fn n16(b: &[u8], off: usize) -> Node {
    b[off..off + N].try_into().unwrap()
}

/// Verification of root ‖ P, a 32-byte message and a 7,740-byte signature, with its intermediate values.
pub fn verify_trace(pk: &[u8], m: &[u8], sig: &[u8]) -> Result<(bool, Trace), Error> {
    if pk.len() != PUB_KEY_SIZE {
        return Err(Error::BadPublicKeyLength(pk.len()));
    }
    let m = check_message(m)?;
    if sig.len() != SIG_SIZE {
        return Err(Error::BadSignatureLength(sig.len()));
    }
    let (root, pp) = (n16(pk, 0), n16(pk, N));
    let d = message_digest(&pp, m, &n16(sig, 0));
    let idx = digest_index(&d);
    let leaves = digest_leaves(&d);
    let mut fors_key = Vec::with_capacity(FORS_TREES * 2 * N);
    for (kappa, &l) in leaves.iter().enumerate() {
        let o = FORS_OFFSET + TREE_OPENING_SIZE * kappa;
        let path: Vec<Node> = (0..FORS_HEIGHT).map(|i| n16(sig, o + N + N * i)).collect();
        let (a, b) = tree_recover(&pp, idx, kappa, l, &n16(sig, o), &path);
        fors_key.extend_from_slice(&a);
        fors_key.extend_from_slice(&b);
    }
    let mut trace = Trace { digest: d, idx, leaves, fors_key, layers: Vec::new() };
    let mut msg: Vec<u8> = trace.fors_key.clone();
    for layer in [BOTTOM, MIDDLE, TOP] {
        let key = ots_key_of_index(layer, idx);
        let off = LAYER_OFFSET[layer];
        let counter = u32::from_le_bytes(sig[off..off + 4].try_into().unwrap());
        let y: Vec<Node> = (0..V).map(|i| n16(sig, off + 4 + N * i)).collect();
        let Some(x) = encode(&pp, &key, &msg, counter) else { return Ok((false, trace)) };
        let leaf = ots_leaf(&pp, &key, &msg, counter, &y).expect("admissible");
        let path: Vec<Node> = (0..LAYER_HEIGHT[layer]).map(|l| n16(sig, off + 4 + V * N + N * l)).collect();
        let r = tree_fold(&pp, layer, key.tree, key.leaf, leaf, &path);
        trace.layers.push((x, leaf, r));
        msg = r.to_vec();
    }
    Ok((msg == root, trace))
}

/// verify over encoded inputs: Err on a bad length (the EthLib vectors' null), otherwise the verdict.
pub fn verify(pk: &[u8], m: &[u8], sig: &[u8]) -> Result<bool, Error> {
    verify_trace(pk, m, sig).map(|(ok, _)| ok)
}

/// abi.encode(bytes32 pkSeed, bytes32 pkRoot, bytes sig): what the CLI's `sign` prints and Forge's FFI reads.
pub fn abi_encode_sign_output(pk_seed: &[u8; 32], pk_root: &[u8; 32], sig: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + sig.len() + 32);
    out.extend_from_slice(pk_seed);
    out.extend_from_slice(pk_root);
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&96u64.to_be_bytes());
    out.extend_from_slice(&w);
    w[24..].copy_from_slice(&(sig.len() as u64).to_be_bytes());
    out.extend_from_slice(&w);
    out.extend_from_slice(sig);
    out.resize(out.len() + (32 - sig.len() % 32) % 32, 0);
    out
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn address_layout() {
        let a = encode_address(T_CHAIN, 2, 1, 0x0403_0201, 0x07_0605, 0x0b0a_0908);
        assert_eq!(a, [8, 9, 10, 11, 5, 6, 7, 1 + 64, 1, 1, 2, 3, 4, 0, 0, 0]);
    }

    #[test]
    fn ots_keys_partition_the_index() {
        let idx = (0x2AB << 16) | (0xCD << 8) | 0xEF;
        assert_eq!(ots_key_of_index(BOTTOM, idx), OtsKey { layer: 0, tree: idx >> 8, leaf: 0xEF });
        assert_eq!(ots_key_of_index(MIDDLE, idx), OtsKey { layer: 1, tree: 0x2AB, leaf: 0xCD });
        assert_eq!(ots_key_of_index(TOP, idx), OtsKey { layer: 2, tree: 0, leaf: 0x2AB });
    }

    #[test]
    fn digest_bits_are_little_endian() {
        let mut d = [0u8; 64];
        d[3] = 0b0000_0011; // bits 24, 25: the top of idx
        d[3] |= 0b0000_0100; // bit 26: leaf 0's low bit
        assert_eq!(digest_index(&d), 3 << 24);
        assert_eq!(digest_leaves(&d)[0], 1);
    }
}
