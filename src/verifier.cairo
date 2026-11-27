//! Stateless verifier meant to run inside a SNIP-36 virtual transaction.
//!
//! `attest` checks one signature and emits a single L2→L1 message. The message is the
//! only output of a virtual transaction, so its hash lands in `proof_facts`, where the
//! account contract (see `account/`) compares it with the transaction it is validating.

/// Message destination. It only acts as a domain tag inside the message hash.
pub const ATTESTATION_TO: felt252 = 'SLH_DSA_SHA2_128S';

#[starknet::interface]
pub trait ISlhDsaVerifier<TState> {
    fn verify(self: @TState, pk: Span<u32>, msg: felt252, sig: Span<u32>) -> bool;
    fn attest(ref self: TState, pk: Span<u32>, msg: felt252, sig: Span<u32>);
}

/// Commitment to a public key: Poseidon over its eight words.
pub fn pk_hash(mut pk: Span<u32>) -> felt252 {
    let mut felts: Array<felt252> = array![];
    while let Some(word) = pk.pop_front() {
        felts.append((*word).into());
    }
    core::poseidon::poseidon_hash_span(felts.span())
}

#[starknet::contract]
pub mod SlhDsaVerifier {
    use starknet::SyscallResultTrait;
    use starknet::syscalls::send_message_to_l1_syscall;
    use crate::slh_dsa;
    use super::{ATTESTATION_TO, pk_hash};

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl Verifier of super::ISlhDsaVerifier<ContractState> {
        fn verify(self: @ContractState, pk: Span<u32>, msg: felt252, sig: Span<u32>) -> bool {
            slh_dsa::verify(pk, msg, sig)
        }

        fn attest(ref self: ContractState, pk: Span<u32>, msg: felt252, sig: Span<u32>) {
            assert(slh_dsa::verify(pk, msg, sig), 'Invalid SLH-DSA signature');
            send_message_to_l1_syscall(ATTESTATION_TO, array![pk_hash(pk), msg].span())
                .unwrap_syscall();
        }
    }
}
