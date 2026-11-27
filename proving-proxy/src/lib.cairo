//! Synthetic workload sized like one SLH-DSA-SHA2-128s verification (about 4.45M Cairo
//! steps and 2.42M bitwise builtin uses). It is NOT the verifier: an executable cannot
//! make Starknet syscalls. It only gives an order of magnitude for proving the Cairo
//! layer with stwo, without the virtual OS or the recursive wrapper.

#[executable]
fn main(iterations: u32) -> u128 {
    let mut acc: u128 = 0x243f6a8885a308d313198a2e03707344;
    let mut i: u32 = 0;
    while i != iterations {
        let x: u128 = i.into();
        acc = acc ^ x;
        acc = acc ^ 0xa4093822299f31d0082efa98ec4e6c89;
        acc = acc & 0xfffffffffffffffffffffffffffffffe;
        acc = acc ^ 0x452821e638d01377be5466cf34e90c6c;
        acc = acc | 1;
        acc = acc ^ 0xc0ac29b7c97c50dd3f84d5b5b5470917;
        acc = acc ^ x;
        acc = acc ^ 0x9216d5d98979fb1bd1310ba698dfb5ac;
        i += 1;
    }
    acc
}
