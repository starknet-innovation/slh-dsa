//! Two-proof variant of the verifier.
//!
//! One SLH-DSA-SHA2-128s verification costs about 1.88e9 Sierra gas, above the 1.11e9
//! cap of a virtual transaction's `__execute__`. The work is therefore cut at a
//! hypertree layer and proven as two virtual transactions:
//!
//! 1. Virtual tx 1 calls `attest_lower`: message hash, FORS and the first `split` layers.
//!    It emits the key of the checkpoint it reached.
//! 2. A real transaction carrying proof 1 calls `record_lower`, which stores that key.
//!    Anyone may send it; a recorded checkpoint proves nothing by itself.
//! 3. Virtual tx 2 calls `attest_upper` against a block where the key is recorded. It
//!    climbs the remaining layers to PK.root and emits the same `[pk_hash, msg]`
//!    attestation as the single-proof verifier, so the account contract is unchanged.
//!
//! The stwo prover profile used for these proofs also caps every trace component at 2^20
//! rows, which allows roughly 940 SHA-256 blocks per proof, so two halves are still too
//! large. `attest_middle` extends a recorded checkpoint by a few more layers and emits the
//! next key, which is recorded the same way; the verification then becomes a chain of
//! segments (for example layers 0, 1-2, 3-4, 5-6), each proven separately.
//!
//! Both halves hash under the same PK.seed and the checkpoint key commits to the public
//! key, the message, the layer, the tree and leaf indices and the node, so the two
//! halves compose to exactly the full verification.

use core::poseidon::poseidon_hash_span;
use crate::slh_dsa::Checkpoint;

/// Program hash of the virtual OS whose proofs are accepted (backend v1.4.2).
pub const VIRTUAL_OS_PROGRAM_HASH: felt252 =
    0x1c7be3225dfb33359b3ba9ffbe1542b7da27879b6d89f47b967e512463fd324;

/// Destination of the lower-half message. It differs from the attestation destination and
/// the payload has a different length, so the two messages cannot be confused.
pub const LOWER_TO: felt252 = 'SLH_DSA_LOWER';

#[starknet::interface]
pub trait ISlhDsaSplitVerifier<TState> {
    fn attest_lower(ref self: TState, pk: Span<u32>, msg: felt252, sig: Span<u32>, split: u32);
    fn attest_middle(
        ref self: TState, pk: Span<u32>, msg: felt252, from: Checkpoint, sig: Span<u32>, until: u32,
    );
    fn record_lower(ref self: TState, key: felt252);
    fn is_recorded(self: @TState, key: felt252) -> bool;
    fn attest_upper(
        ref self: TState, pk: Span<u32>, msg: felt252, from: Checkpoint, sig: Span<u32>,
    );
}

/// Commitment to everything the upper half needs to trust from the lower half.
pub fn checkpoint_key(pk_hash: felt252, msg: felt252, at: Checkpoint) -> felt252 {
    poseidon_hash_span(
        array![
            pk_hash, msg, at.layer.into(), at.tree.into(), at.leaf.into(), at.node.a.into(),
            at.node.b.into(), at.node.c.into(), at.node.d.into(),
        ]
            .span(),
    )
}

/// Hash of the lower-half message as it appears in `proof_facts`.
pub fn lower_message_hash(verifier: felt252, key: felt252) -> felt252 {
    poseidon_hash_span(array![verifier, LOWER_TO, 1, key].span())
}

/// Checks that `facts` describe one virtual-OS proof whose only message is the lower-half
/// message for `key` sent by `verifier`. Entries 4 to 6 (block number, block hash and
/// config hash) are checked by the protocol and left alone here.
pub fn assert_lower_fact(facts: Span<felt252>, verifier: felt252, key: felt252) {
    assert(facts.len() == 9, 'Expected one proof message');
    assert(*facts.at(0) == 'PROOF2', 'Wrong proof version');
    assert(*facts.at(1) == 'VIRTUAL_SNOS', 'Wrong proof variant');
    assert(*facts.at(2) == VIRTUAL_OS_PROGRAM_HASH, 'Wrong program');
    assert(*facts.at(3) == 'VIRTUAL_SNOS0', 'Wrong output version');
    assert(*facts.at(7) == 1, 'Expected one message');
    assert(*facts.at(8) == lower_message_hash(verifier, key), 'Lower proof mismatch');
}

#[starknet::contract]
pub mod SlhDsaSplitVerifier {
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess};
    use starknet::syscalls::{get_execution_info_v3_syscall, send_message_to_l1_syscall};
    use starknet::{SyscallResultTrait, get_contract_address};
    use crate::slh_dsa::{self, Checkpoint};
    use crate::verifier::{ATTESTATION_TO, pk_hash};
    use super::{LOWER_TO, assert_lower_fact, checkpoint_key};

    #[storage]
    struct Storage {
        recorded: Map<felt252, bool>,
    }

    #[abi(embed_v0)]
    impl SplitVerifier of super::ISlhDsaSplitVerifier<ContractState> {
        fn attest_lower(
            ref self: ContractState, pk: Span<u32>, msg: felt252, sig: Span<u32>, split: u32,
        ) {
            let reached = slh_dsa::verify_lower(pk, msg, sig, split).expect('Malformed lower half');
            let key = checkpoint_key(pk_hash(pk), msg, reached);
            send_message_to_l1_syscall(LOWER_TO, array![key].span()).unwrap_syscall();
        }

        fn attest_middle(
            ref self: ContractState,
            pk: Span<u32>,
            msg: felt252,
            from: Checkpoint,
            sig: Span<u32>,
            until: u32,
        ) {
            let pk_hash = pk_hash(pk);
            assert(self.recorded.read(checkpoint_key(pk_hash, msg, from)), 'Lower half not recorded');
            let reached = slh_dsa::verify_middle(pk, from, sig, until).expect('Malformed segment');
            let key = checkpoint_key(pk_hash, msg, reached);
            send_message_to_l1_syscall(LOWER_TO, array![key].span()).unwrap_syscall();
        }

        fn record_lower(ref self: ContractState, key: felt252) {
            let info = get_execution_info_v3_syscall().unwrap_syscall().tx_info.unbox();
            assert_lower_fact(info.proof_facts, get_contract_address().into(), key);
            self.recorded.write(key, true);
        }

        fn is_recorded(self: @ContractState, key: felt252) -> bool {
            self.recorded.read(key)
        }

        fn attest_upper(
            ref self: ContractState, pk: Span<u32>, msg: felt252, from: Checkpoint, sig: Span<u32>,
        ) {
            let pk_hash = pk_hash(pk);
            assert(self.recorded.read(checkpoint_key(pk_hash, msg, from)), 'Lower half not recorded');
            assert(slh_dsa::verify_upper(pk, from, sig), 'Invalid SLH-DSA signature');
            send_message_to_l1_syscall(ATTESTATION_TO, array![pk_hash, msg].span())
                .unwrap_syscall();
        }
    }
}
