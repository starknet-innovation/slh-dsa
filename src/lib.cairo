//! An account whose transactions are authorised by an SLH-DSA-SHA2-128s signature
//! (FIPS 205) that is verified on-chain by ordinary execution.
//!
//! Experimental and unaudited.
//!
//! One verification costs about 1.9 billion Sierra gas, above both the `__validate__`
//! limit (100 million) and the `__execute__` limit (1.11 billion). It is therefore cut
//! at hypertree layers and run by several transactions that anyone may send:
//!
//! 1. `verify_lower` hashes the message, checks FORS and the first layers, and stores a
//!    key that commits to the checkpoint it reached.
//! 2. `verify_middle` (optional, for a three-way split) requires a stored checkpoint,
//!    climbs more layers and stores the next key.
//! 3. The last part requires a stored checkpoint and climbs to PK.root. It comes in two
//!    forms:
//!    - `verify_upper` marks the message as approved. The account's own transaction then
//!      carries an empty signature, and `__validate__` only reads that mark.
//!    - `execute_from_outside` runs the signed calls at once, so no account transaction
//!      is needed at all.
//!
//! The verifier lives in the account class because `__validate__` may not call other
//! contracts: the approval has to be in the account's own storage, and only code running
//! at the account's address can write it there.
//!
//! What the key signs is never a bare hash. See `tx_message` and `outside_message`. The
//! first parts take the signed message as an opaque value, since they prove nothing. The
//! last part recomputes it from its own address and chain, so a signature made for one
//! account, chain or flow cannot be completed in another.

use core::poseidon::poseidon_hash_span;
use crate::slh_dsa::Checkpoint;
use starknet::ContractAddress;
use starknet::account::Call;

pub mod slh_dsa;

pub const TX_DOMAIN: felt252 = 'SLH_DSA_PLAIN_TX_V1';
pub const OUTSIDE_DOMAIN: felt252 = 'SLH_DSA_PLAIN_OUTSIDE_V1';

/// What the key signs to authorise a transaction of the account: the real transaction
/// hash under a domain tag, the chain and the account address.
///
/// The transaction hash already binds the sender, chain, nonce, calldata, tip, resource
/// bounds, paymaster data, data-availability modes and account deployment data. The
/// wrapper adds nothing to the transaction's own safety. It exists because an approval
/// pays a refund: without it, one signature could be replayed against another account
/// that uses the same key, or the same address on another chain, and collect there.
pub fn tx_message(chain_id: felt252, account: ContractAddress, tx_hash: felt252) -> felt252 {
    poseidon_hash_span(array![TX_DOMAIN, chain_id, account.into(), tx_hash].span())
}

/// What the key signs to authorise `execute_from_outside`: the domain tag, the chain, the
/// account, the account's outside nonce and the calls. No fee field is bound, because
/// the sender of that transaction pays its fee.
pub fn outside_message(
    chain_id: felt252, account: ContractAddress, nonce: felt252, calls: Span<Call>,
) -> felt252 {
    let mut serialized = array![];
    calls.serialize(ref serialized);
    poseidon_hash_span(
        array![OUTSIDE_DOMAIN, chain_id, account.into(), nonce, poseidon_hash_span(serialized.span())]
            .span(),
    )
}

/// Commitment to a public key: Poseidon over its eight words.
pub fn pk_hash(mut pk: Span<u32>) -> felt252 {
    let mut felts: Array<felt252> = array![];
    while let Some(word) = pk.pop_front() {
        felts.append((*word).into());
    }
    poseidon_hash_span(felts.span())
}

/// Commitment to everything a later part needs to trust from an earlier one.
pub fn checkpoint_key(pk_hash: felt252, msg: felt252, at: Checkpoint) -> felt252 {
    poseidon_hash_span(
        array![
            pk_hash, msg, at.layer.into(), at.tree.into(), at.leaf.into(), at.node.a.into(),
            at.node.b.into(), at.node.c.into(), at.node.d.into(),
        ]
            .span(),
    )
}

#[starknet::interface]
pub trait IERC20Transfer<TState> {
    fn transfer(ref self: TState, recipient: ContractAddress, amount: u256) -> bool;
}

#[starknet::interface]
pub trait ISlhDsaPlainAccount<TState> {
    fn __validate__(self: @TState, calls: Array<Call>) -> felt252;
    fn __execute__(ref self: TState, calls: Array<Call>) -> Array<Span<felt252>>;

    /// First part. `sig` is R, the FORS signature and the first `split` XMSS signatures.
    fn verify_lower(ref self: TState, msg: felt252, sig: Span<u32>, split: u32);
    /// Optional middle part: XMSS signatures of layers `from.layer..until`.
    fn verify_middle(ref self: TState, msg: felt252, from: Checkpoint, sig: Span<u32>, until: u32);
    /// Last part: XMSS signatures of layers `from.layer..7`. The signed message is
    /// `tx_message(chain, account, tx_hash)`; approves it.
    fn verify_upper(ref self: TState, tx_hash: felt252, from: Checkpoint, sig: Span<u32>);
    /// Last part merged with execution. The signed message is
    /// `outside_message(chain, account, nonce, calls)`.
    fn execute_from_outside(
        ref self: TState, nonce: felt252, calls: Array<Call>, from: Checkpoint, sig: Span<u32>,
    ) -> Array<Span<felt252>>;

    /// Changes the refund paid to whoever sends a successful last part. Self-call only.
    fn set_refund(ref self: TState, amount: u256);

    fn get_public_key(self: @TState) -> Span<u32>;
    fn get_refund(self: @TState) -> (ContractAddress, u256);
    fn get_outside_nonce(self: @TState) -> felt252;
    fn is_approved(self: @TState, msg: felt252) -> bool;
    fn has_checkpoint(self: @TState, msg: felt252, at: Checkpoint) -> bool;
    /// `tx_message` for this account on this chain.
    fn tx_message(self: @TState, tx_hash: felt252) -> felt252;
    /// `outside_message` for this account on this chain.
    fn outside_message(self: @TState, nonce: felt252, calls: Array<Call>) -> felt252;
}

#[starknet::contract(account)]
pub mod SlhDsaPlainAccount {
    use core::num::traits::{DivRem, Zero};
    use crate::slh_dsa::{self, Checkpoint};
    use starknet::account::Call;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::{call_contract_syscall, get_execution_info_v3_syscall};
    use starknet::{ContractAddress, SyscallResultTrait, get_caller_address, get_contract_address};
    use super::{IERC20TransferDispatcher, IERC20TransferDispatcherTrait, checkpoint_key, pk_hash};

    const TX_V3: felt252 = 3;

    #[storage]
    struct Storage {
        /// PK.seed and PK.root, each as one big-endian 128-bit value.
        pk_seed: u128,
        pk_root: u128,
        /// Poseidon over the eight public-key words; part of every checkpoint key.
        pk_hash: felt252,
        /// Checkpoints reached by `verify_lower` and `verify_middle`. A key commits to the
        /// public key, the message, the layer, the tree and leaf indices and the node.
        checkpoints: Map<felt252, bool>,
        /// Messages with a fully verified signature. Never cleared: a cleared entry
        /// could be approved again with the same signature and paid for again.
        approved: Map<felt252, bool>,
        outside_nonce: felt252,
        fee_token: ContractAddress,
        refund: u256,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        Approved: Approved,
        OutsideExecuted: OutsideExecuted,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Approved {
        #[key]
        pub msg: felt252,
        pub relayer: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct OutsideExecuted {
        #[key]
        pub msg: felt252,
        pub nonce: felt252,
        pub relayer: ContractAddress,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        pk_seed: u128,
        pk_root: u128,
        fee_token: ContractAddress,
        refund: u256,
    ) {
        self.pk_seed.write(pk_seed);
        self.pk_root.write(pk_root);
        self.pk_hash.write(pk_hash(words(pk_seed, pk_root)));
        self.fee_token.write(fee_token);
        self.refund.write(refund);
    }

    fn words(seed: u128, root: u128) -> Span<u32> {
        let mut out = array![];
        for half in [seed, root].span() {
            let (rest, d) = DivRem::div_rem(*half, 0x100000000);
            let (rest, c) = DivRem::div_rem(rest, 0x100000000);
            let (a, b) = DivRem::div_rem(rest, 0x100000000);
            out.append(a.try_into().unwrap());
            out.append(b.try_into().unwrap());
            out.append(c.try_into().unwrap());
            out.append(d.try_into().unwrap());
        }
        out.span()
    }

    #[generate_trait]
    impl Internal of InternalTrait {
        fn pk(self: @ContractState) -> Span<u32> {
            words(self.pk_seed.read(), self.pk_root.read())
        }

        fn key(self: @ContractState, msg: felt252, at: Checkpoint) -> felt252 {
            checkpoint_key(self.pk_hash.read(), msg, at)
        }

        /// Climbs from a stored checkpoint to PK.root, then clears the checkpoint.
        fn finish(ref self: ContractState, msg: felt252, from: Checkpoint, sig: Span<u32>) {
            let key = self.key(msg, from);
            assert(self.checkpoints.read(key), 'Checkpoint not stored');
            assert(slh_dsa::verify_upper(self.pk(), from, sig), 'Invalid SLH-DSA signature');
            self.checkpoints.write(key, false);
        }

        /// Pays the sender of a successful last part. Reached at most once per signature.
        fn pay_refund(ref self: ContractState, relayer: ContractAddress) {
            let amount = self.refund.read();
            if amount != 0 {
                let token = IERC20TransferDispatcher { contract_address: self.fee_token.read() };
                assert(token.transfer(relayer, amount), 'Refund failed');
            }
        }

        fn run(ref self: ContractState, calls: Array<Call>) -> Array<Span<felt252>> {
            let mut results = array![];
            for call in calls {
                results
                    .append(
                        call_contract_syscall(call.to, call.selector, call.calldata)
                            .unwrap_syscall(),
                    );
            }
            results
        }
    }

    #[abi(embed_v0)]
    impl Account of super::ISlhDsaPlainAccount<ContractState> {
        fn __validate__(self: @ContractState, calls: Array<Call>) -> felt252 {
            let info = get_execution_info_v3_syscall().unwrap_syscall().tx_info.unbox();
            assert(info.version == TX_V3, 'Unsupported tx version');
            assert(info.signature.len() == 0, 'Signature must be empty');
            let msg = super::tx_message(
                info.chain_id, get_contract_address(), info.transaction_hash,
            );
            assert(self.approved.read(msg), 'Transaction not approved');
            starknet::VALIDATED
        }

        fn __execute__(ref self: ContractState, calls: Array<Call>) -> Array<Span<felt252>> {
            assert(get_caller_address().is_zero(), 'Direct transactions only');
            let info = get_execution_info_v3_syscall().unwrap_syscall().tx_info.unbox();
            assert(info.version == TX_V3, 'Unsupported tx version');
            self.run(calls)
        }

        fn verify_lower(ref self: ContractState, msg: felt252, sig: Span<u32>, split: u32) {
            assert(!self.approved.read(msg), 'Already approved');
            let reached = slh_dsa::verify_lower(self.pk(), msg, sig, split)
                .expect('Malformed lower part');
            self.checkpoints.write(self.key(msg, reached), true);
        }

        fn verify_middle(
            ref self: ContractState, msg: felt252, from: Checkpoint, sig: Span<u32>, until: u32,
        ) {
            assert(!self.approved.read(msg), 'Already approved');
            // The checkpoint is left in place: clearing it here would let anyone destroy
            // an honest lower part by continuing it with garbage.
            assert(self.checkpoints.read(self.key(msg, from)), 'Checkpoint not stored');
            let reached = slh_dsa::verify_middle(self.pk(), from, sig, until)
                .expect('Malformed middle part');
            self.checkpoints.write(self.key(msg, reached), true);
        }

        fn verify_upper(
            ref self: ContractState, tx_hash: felt252, from: Checkpoint, sig: Span<u32>,
        ) {
            let msg = self.tx_message(tx_hash);
            assert(!self.approved.read(msg), 'Already approved');
            self.finish(msg, from, sig);
            self.approved.write(msg, true);
            let relayer = get_caller_address();
            self.emit(Approved { msg, relayer });
            self.pay_refund(relayer);
        }

        fn execute_from_outside(
            ref self: ContractState,
            nonce: felt252,
            calls: Array<Call>,
            from: Checkpoint,
            sig: Span<u32>,
        ) -> Array<Span<felt252>> {
            assert(nonce == self.outside_nonce.read(), 'Wrong outside nonce');
            let chain_id = get_execution_info_v3_syscall().unwrap_syscall().tx_info.unbox().chain_id;
            let msg = super::outside_message(chain_id, get_contract_address(), nonce, calls.span());
            self.finish(msg, from, sig);
            self.outside_nonce.write(nonce + 1);
            let relayer = get_caller_address();
            self.emit(OutsideExecuted { msg, nonce, relayer });
            self.pay_refund(relayer);
            self.run(calls)
        }

        fn set_refund(ref self: ContractState, amount: u256) {
            assert(get_caller_address() == get_contract_address(), 'Self-call only');
            self.refund.write(amount);
        }

        fn get_public_key(self: @ContractState) -> Span<u32> {
            self.pk()
        }

        fn get_refund(self: @ContractState) -> (ContractAddress, u256) {
            (self.fee_token.read(), self.refund.read())
        }

        fn get_outside_nonce(self: @ContractState) -> felt252 {
            self.outside_nonce.read()
        }

        fn is_approved(self: @ContractState, msg: felt252) -> bool {
            self.approved.read(msg)
        }

        fn has_checkpoint(self: @ContractState, msg: felt252, at: Checkpoint) -> bool {
            self.checkpoints.read(self.key(msg, at))
        }

        fn tx_message(self: @ContractState, tx_hash: felt252) -> felt252 {
            let chain_id = get_execution_info_v3_syscall().unwrap_syscall().tx_info.unbox().chain_id;
            super::tx_message(chain_id, get_contract_address(), tx_hash)
        }

        fn outside_message(self: @ContractState, nonce: felt252, calls: Array<Call>) -> felt252 {
            let chain_id = get_execution_info_v3_syscall().unwrap_syscall().tx_info.unbox().chain_id;
            super::outside_message(chain_id, get_contract_address(), nonce, calls.span())
        }
    }
}
