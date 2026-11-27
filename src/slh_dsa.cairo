//! SLH-DSA-SHA2-128s signature verification (FIPS 205), pure mode with an empty context.
//!
//! Experimental and unaudited. Parameters: n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14,
//! w = 16. A signature is 7,856 bytes, passed as 1,964 big-endian u32 words; the public
//! key is PK.seed || PK.root as 8 words; the message is one felt252, signed as its
//! 32-byte big-endian encoding.
//!
//! Every tweakable hash (F, H, T_l) is SHA-256(PK.seed || 0^48 || ADRSc || data) cut to
//! 16 bytes. The first block depends only on PK.seed, so its state is computed once and
//! reused. F and H then cost a single compression each. ADRSc is 22 bytes, so the data
//! that follows it sits at a 2-byte offset inside the u32 words.

use core::gas::GasBuiltin;
use core::num::traits::DivRem;
use core::sha256::compute_sha256_u32_array;
use starknet::{SyscallResult, System};
use starknet::SyscallResultTrait;

// The core library keeps these declarations private; they are redeclared here to carry a
// SHA-256 state across calls.
pub extern type Sha256StateHandle;
impl Sha256StateHandleCopy of Copy<Sha256StateHandle>;
impl Sha256StateHandleDrop of Drop<Sha256StateHandle>;
extern fn sha256_state_handle_init(state: Box<[u32; 8]>) -> Sha256StateHandle nopanic;
extern fn sha256_state_handle_digest(state: Sha256StateHandle) -> Box<[u32; 8]> nopanic;
extern fn sha256_process_block_syscall(
    state: Sha256StateHandle, input: Box<[u32; 16]>,
) -> SyscallResult<Sha256StateHandle> implicits(GasBuiltin, System) nopanic;

pub const SIG_WORDS: u32 = 1964;
pub const PK_WORDS: u32 = 8;

const K: u32 = 14;
const A: u32 = 12;
const D: u32 = 7;
const HP: u32 = 9;
const WOTS_LEN: u32 = 35;
// One XMSS signature: 35 WOTS+ nodes and 9 authentication nodes.
const LAYER_WORDS: u32 = (35 + 9) * 4;

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
    0x5be0cd19,
];

// Address types, placed in bits 16..24 of the third ADRSc word.
const TYPE_WOTS_HASH: u32 = 0;
const TYPE_WOTS_PK: u32 = 0x10000;
const TYPE_TREE: u32 = 0x20000;
const TYPE_FORS_TREE: u32 = 0x30000;
const TYPE_FORS_ROOTS: u32 = 0x40000;

const POW16: u32 = 0x10000;
const PAD: u32 = 0x8000;
// Total message bit lengths, including the 64-byte PK.seed block.
const F_BITS: u32 = 816; // (64 + 22 + 16) * 8
const H_BITS: u32 = 944; // (64 + 22 + 32) * 8

/// A 16-byte value as four big-endian words.
#[derive(Copy, Drop, PartialEq, Serde)]
pub struct Node {
    pub a: u32,
    pub b: u32,
    pub c: u32,
    pub d: u32,
}

/// A point between two hypertree layers: `node` is the value that layer `layer` signs,
/// with the WOTS+ key at `leaf` of tree `tree`. At layer 7 the node is the root itself.
#[derive(Copy, Drop, PartialEq, Serde)]
pub struct Checkpoint {
    pub layer: u32,
    pub tree: u64,
    pub leaf: u32,
    pub node: Node,
}

/// The hashing context of one hypertree layer: the PK.seed state plus the address words
/// that are fixed for a (layer, tree) pair.
#[derive(Copy, Drop)]
struct Ctx {
    seed: Sha256StateHandle,
    w0: u32, // layer || top 3 bytes of the tree address
    w1: u32, // middle 4 bytes of the tree address
    w2: u32 // low byte of the tree address, shifted to the top byte
}

#[inline(always)]
fn split16(v: u32) -> (u32, u32) {
    DivRem::div_rem(v, 0x10000)
}

fn compress(state: Sha256StateHandle, block: [u32; 16]) -> Node {
    let state = sha256_process_block_syscall(state, BoxTrait::new(block)).unwrap_syscall();
    let [a, b, c, d, _, _, _, _] = sha256_state_handle_digest(state).unbox();
    Node { a, b, c, d }
}

/// F: one 16-byte input. `a3` and `b4` are the second and third address fields already
/// shifted left by 16; `c` is the last one (all three stay below 2^16 for this set).
fn f(ctx: Ctx, w2: u32, a3: u32, b4: u32, c: u32, v: Node) -> Node {
    let (a_hi, a_lo) = split16(v.a);
    let (b_hi, b_lo) = split16(v.b);
    let (c_hi, c_lo) = split16(v.c);
    let (d_hi, d_lo) = split16(v.d);
    compress(
        ctx.seed,
        [
            ctx.w0, ctx.w1, w2, a3, b4, c * POW16 + a_hi, a_lo * POW16 + b_hi,
            b_lo * POW16 + c_hi, c_lo * POW16 + d_hi, d_lo * POW16 + PAD, 0, 0, 0, 0, 0, F_BITS,
        ],
    )
}

/// H: two 16-byte inputs.
fn h(ctx: Ctx, w2: u32, a3: u32, b4: u32, c: u32, l: Node, r: Node) -> Node {
    let (la_hi, la_lo) = split16(l.a);
    let (lb_hi, lb_lo) = split16(l.b);
    let (lc_hi, lc_lo) = split16(l.c);
    let (ld_hi, ld_lo) = split16(l.d);
    let (ra_hi, ra_lo) = split16(r.a);
    let (rb_hi, rb_lo) = split16(r.b);
    let (rc_hi, rc_lo) = split16(r.c);
    let (rd_hi, rd_lo) = split16(r.d);
    compress(
        ctx.seed,
        [
            ctx.w0, ctx.w1, w2, a3, b4, c * POW16 + la_hi, la_lo * POW16 + lb_hi,
            lb_lo * POW16 + lc_hi, lc_lo * POW16 + ld_hi, ld_lo * POW16 + ra_hi,
            ra_lo * POW16 + rb_hi, rb_lo * POW16 + rc_hi, rc_lo * POW16 + rd_hi,
            rd_lo * POW16 + PAD, 0, H_BITS,
        ],
    )
}

/// T_l: compresses a list of nodes. The last two address fields are zero.
fn t_l(ctx: Ctx, w2: u32, a3: u32, mut nodes: Span<Node>) -> Node {
    let bits = (86 + 16 * nodes.len()) * 8;
    let mut words = array![ctx.w0, ctx.w1, w2, a3, 0];
    let mut carry = 0;
    while let Some(node) = nodes.pop_front() {
        let (hi, lo) = split16(*node.a);
        words.append(carry * POW16 + hi);
        let (hi, carry_b) = split16(*node.b);
        words.append(lo * POW16 + hi);
        let (hi, carry_c) = split16(*node.c);
        words.append(carry_b * POW16 + hi);
        let (hi, lo) = split16(*node.d);
        words.append(carry_c * POW16 + hi);
        carry = lo;
    }
    words.append(carry * POW16 + PAD);
    while words.len() % 16 != 14 {
        words.append(0);
    }
    words.append(0);
    words.append(bits);

    let mut words = words.span();
    let mut state = ctx.seed;
    while let Some(block) = words.multi_pop_front::<16>() {
        state = sha256_process_block_syscall(state, *block).unwrap_syscall();
    }
    let [a, b, c, d, _, _, _, _] = sha256_state_handle_digest(state).unbox();
    Node { a, b, c, d }
}

fn pop_node(ref words: Span<u32>) -> Node {
    let [a, b, c, d] = (*words.multi_pop_front::<4>().unwrap()).unbox();
    Node { a, b, c, d }
}

fn make_ctx(seed: Sha256StateHandle, layer: u32, tree: u64) -> Ctx {
    let (rest, low) = DivRem::div_rem(tree, 0x100);
    let (top, mid) = DivRem::div_rem(rest, 0x100000000);
    Ctx {
        seed,
        w0: layer * 0x1000000 + top.try_into().unwrap(),
        w1: mid.try_into().unwrap(),
        w2: low.try_into().unwrap() * 0x1000000,
    }
}

/// Walks an authentication path of `height` siblings read from the signature.
fn climb(
    ctx: Ctx, w2: u32, a3: u32, mut node: Node, mut index: u32, ref sig: Span<u32>, height: u32,
) -> Node {
    for level in 1..height + 1 {
        let sibling = pop_node(ref sig);
        let (parent, bit) = DivRem::div_rem(index, 2);
        index = parent;
        node =
            if bit == 0 {
                h(ctx, w2, a3, level * POW16, index, node, sibling)
            } else {
                h(ctx, w2, a3, level * POW16, index, sibling, node)
            };
    }
    node
}

fn append_nibbles(ref digits: Array<u32>, mut word: u32) -> u32 {
    let mut sum = 0;
    for _ in 0..8_u32 {
        let (digit, rest) = DivRem::div_rem(word, 0x10000000);
        digits.append(digit);
        sum += digit;
        word = rest * 16;
    }
    sum
}

/// Recomputes a WOTS+ public key from a signature over the 16-byte `msg`.
fn wots_pk_from_sig(ctx: Ctx, keypair: u32, msg: Node, ref sig: Span<u32>) -> Node {
    let mut digits = array![];
    let sum = append_nibbles(ref digits, msg.a)
        + append_nibbles(ref digits, msg.b)
        + append_nibbles(ref digits, msg.c)
        + append_nibbles(ref digits, msg.d);
    let checksum = 32 * 15 - sum;
    let (c0, rest) = DivRem::div_rem(checksum, 256);
    let (c1, c2) = DivRem::div_rem(rest, 16);
    digits.append(c0);
    digits.append(c1);
    digits.append(c2);

    let w2 = ctx.w2 + TYPE_WOTS_HASH;
    let a3 = keypair * POW16;
    let mut chain_ends = array![];
    let mut digits = digits.span();
    for chain in 0..WOTS_LEN {
        let mut node = pop_node(ref sig);
        let b4 = chain * POW16;
        for step in *digits.pop_front().unwrap()..15 {
            node = f(ctx, w2, a3, b4, step, node);
        }
        chain_ends.append(node);
    }
    t_l(ctx, ctx.w2 + TYPE_WOTS_PK, a3, chain_ends.span())
}

fn u128_to_words(value: u128) -> [u32; 4] {
    let (rest, d) = DivRem::div_rem(value, 0x100000000);
    let (rest, c) = DivRem::div_rem(rest, 0x100000000);
    let (a, b) = DivRem::div_rem(rest, 0x100000000);
    [a.try_into().unwrap(), b.try_into().unwrap(), c.try_into().unwrap(), d.try_into().unwrap()]
}

/// H_msg for the SHA-2 category 1 sets: MGF1-SHA-256(R || PK.seed || SHA-256(R ||
/// PK.seed || PK.root || M'), 30) with M' = 0x00 || 0x00 || msg.
fn h_msg(r: Node, seed: Node, root: Node, msg: felt252) -> [u32; 8] {
    let msg: u256 = msg.into();
    let [m0, m1, m2, m3] = u128_to_words(msg.high);
    let [m4, m5, m6, m7] = u128_to_words(msg.low);
    let mut input = array![
        r.a, r.b, r.c, r.d, seed.a, seed.b, seed.c, seed.d, root.a, root.b, root.c, root.d,
    ];
    let mut carry = 0;
    for word in [m0, m1, m2, m3, m4, m5, m6, m7].span() {
        let (hi, lo) = split16(*word);
        input.append(carry * POW16 + hi);
        carry = lo;
    }
    let [i0, i1, i2, i3, i4, i5, i6, i7] = compute_sha256_u32_array(input, carry, 2);
    compute_sha256_u32_array(
        array![
            r.a, r.b, r.c, r.d, seed.a, seed.b, seed.c, seed.d, i0, i1, i2, i3, i4, i5, i6, i7, 0,
        ],
        0,
        0,
    )
}

fn seed_state(seed: Node) -> Sha256StateHandle {
    let iv = sha256_state_handle_init(BoxTrait::new(SHA256_IV));
    sha256_process_block_syscall(
        iv, BoxTrait::new([seed.a, seed.b, seed.c, seed.d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    )
        .unwrap_syscall()
}

/// Verifies XMSS layers from `from.layer` up to (excluding) `until`.
fn climb_layers(
    seed_state: Sha256StateHandle, from: Checkpoint, until: u32, ref sig: Span<u32>,
) -> Checkpoint {
    let mut tree = from.tree;
    let mut leaf = from.leaf;
    let mut node = from.node;
    for layer in from.layer..until {
        let ctx = make_ctx(seed_state, layer, tree);
        node = wots_pk_from_sig(ctx, leaf, node, ref sig);
        node = climb(ctx, ctx.w2 + TYPE_TREE, 0, node, leaf, ref sig, HP);
        let (next_tree, next_leaf) = DivRem::div_rem(tree, 512);
        tree = next_tree;
        leaf = next_leaf.try_into().unwrap();
    }
    Checkpoint { layer: until, tree, leaf, node }
}

/// Words of signature consumed by the lower half when it stops below layer `split`:
/// R, the FORS signature and `split` XMSS signatures.
pub fn lower_sig_words(split: u32) -> u32 {
    4 + K * (A + 1) * 4 + split * LAYER_WORDS
}

/// Words of signature consumed by the upper half starting at layer `split`.
pub fn upper_sig_words(split: u32) -> u32 {
    (D - split) * LAYER_WORDS
}

/// Lower half: hashes the message, recomputes the FORS public key and climbs the first
/// `split` hypertree layers. Returns `None` when the inputs are malformed. The result
/// proves nothing by itself; it is only meaningful once `verify_upper` accepts it.
pub fn verify_lower(
    mut pk: Span<u32>, msg: felt252, mut sig: Span<u32>, split: u32,
) -> Option<Checkpoint> {
    if pk.len() != PK_WORDS || split > D || sig.len() != lower_sig_words(split) {
        return None;
    }
    let seed = pop_node(ref pk);
    let root = pop_node(ref pk);
    let r = pop_node(ref sig);

    let [d0, d1, d2, d3, d4, d5, d6, d7] = h_msg(r, seed, root, msg);

    // md: the first 21 bytes, read as fourteen 12-bit FORS indices.
    let (d5_top, d5_low) = DivRem::div_rem(d5, 0x1000000);
    let md: felt252 = ((((d0.into() * 0x100000000 + d1.into()) * 0x100000000 + d2.into())
        * 0x100000000
        + d3.into())
        * 0x100000000
        + d4.into())
        * 0x100
        + d5_top.into();
    let mut md: u256 = md.into();
    let mut reversed = array![];
    for _ in 0..K {
        let (rest, index) = DivRem::div_rem(md, 0x1000);
        reversed.append(index.low);
        md = rest;
    }
    let reversed = reversed.span();

    // idx_tree: the next 7 bytes cut to 54 bits; idx_leaf: the next 2 bytes cut to 9 bits.
    let tree: u64 = d5_low.into() * 0x100000000 + d6.into();
    let (_, tree) = DivRem::div_rem(tree, 0x40000000000000);
    let (leaf_bytes, _) = split16(d7);
    let (_, leaf) = DivRem::div_rem(leaf_bytes, 512);

    let seed_state = seed_state(seed);

    // FORS public key from the signature.
    let ctx = make_ctx(seed_state, 0, tree);
    let w2 = ctx.w2 + TYPE_FORS_TREE;
    let a3 = leaf * POW16;
    let mut roots = array![];
    for i in 0..K {
        let index: u32 = (*reversed.at(K - 1 - i)).try_into().unwrap();
        let index = i * 0x1000 + index;
        let node = f(ctx, w2, a3, 0, index, pop_node(ref sig));
        roots.append(climb(ctx, w2, a3, node, index, ref sig, A));
    }
    let node = t_l(ctx, ctx.w2 + TYPE_FORS_ROOTS, a3, roots.span());

    Some(climb_layers(seed_state, Checkpoint { layer: 0, tree, leaf, node }, split, ref sig))
}

/// Words of signature consumed when climbing from layer `from` up to (excluding) `until`.
pub fn middle_sig_words(from: u32, until: u32) -> u32 {
    (until - from) * LAYER_WORDS
}

/// A middle segment: climbs hypertree layers `from.layer..until` and returns the next
/// checkpoint. Returns `None` when the inputs are malformed.
pub fn verify_middle(
    mut pk: Span<u32>, from: Checkpoint, mut sig: Span<u32>, until: u32,
) -> Option<Checkpoint> {
    if pk.len() != PK_WORDS
        || until > D
        || from.layer > until
        || from.leaf >= 512
        || sig.len() != middle_sig_words(from.layer, until) {
        return None;
    }
    let seed = pop_node(ref pk);
    Some(climb_layers(seed_state(seed), from, until, ref sig))
}

/// Upper half: climbs the remaining hypertree layers from `from` and compares the result
/// with PK.root.
pub fn verify_upper(mut pk: Span<u32>, from: Checkpoint, mut sig: Span<u32>) -> bool {
    if pk.len() != PK_WORDS
        || from.layer > D
        || from.leaf >= 512
        || sig.len() != upper_sig_words(from.layer) {
        return false;
    }
    let seed = pop_node(ref pk);
    let root = pop_node(ref pk);
    climb_layers(seed_state(seed), from, D, ref sig).node == root
}

/// Returns true when `sig` is a valid SLH-DSA-SHA2-128s signature of `msg` under `pk`.
pub fn verify(pk: Span<u32>, msg: felt252, sig: Span<u32>) -> bool {
    match verify_lower(pk, msg, sig, D) {
        Some(top) => top.node == pop_node_at(pk, 4),
        None => false,
    }
}

fn pop_node_at(words: Span<u32>, start: u32) -> Node {
    let mut rest = words.slice(start, 4);
    pop_node(ref rest)
}
