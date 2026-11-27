//! An account whose transactions are authorized by a SNIP-36 proof that an
//! SLH-DSA-SHA2-128s signature was verified off-chain.
//!
//! Experimental and unaudited.
//!
//! Flow: the signer signs the *intent hash* of a transaction. A virtual transaction
//! calls the verifier contract, which checks the signature and emits one L2->L1 message
//! `[pk_hash, intent_hash]` to `TO_ADDRESS`. The real transaction carries the proof;
//! `__validate__` recomputes the intent hash from the transaction fields and checks
//! that the proof facts contain exactly that message from the trusted verifier.
//!
//! The signer cannot sign the real transaction hash: that hash covers `proof_facts`,
//! which in turn would have to cover the hash. The intent hash therefore binds every
//! other field that matters (calls, nonce, fee fields, chain, account).

use core::poseidon::poseidon_hash_span;
use starknet::ContractAddress;
use starknet::account::Call;
use starknet::TxInfo;

/// Program hash of the virtual OS whose proofs this account accepts (backend v1.4.2).
pub const VIRTUAL_OS_PROGRAM_HASH: felt252 =
    0x1c7be3225dfb33359b3ba9ffbe1542b7da27879b6d89f47b967e512463fd324;

/// The `to_address` of the attestation message emitted by the verifier contract.
pub const TO_ADDRESS: felt252 = 'SLH_DSA_SHA2_128S';

pub const INTENT_DOMAIN: felt252 = 'SLH_DSA_INTENT_V1';

const PROOF_VERSION: felt252 = 'PROOF2';
const PROOF_VARIANT: felt252 = 'VIRTUAL_SNOS';
const OUTPUT_VERSION: felt252 = 'VIRTUAL_SNOS0';

/// The public-key commitment stored by the account and emitted by the verifier:
/// Poseidon over the 8 big-endian u32 words of PK.seed || PK.root, each as one felt.
pub fn pk_hash(mut pk: Span<u32>) -> felt252 {
    assert(pk.len() == 8, 'Bad public key length');
    let mut felts = array![];
    while let Some(word) = pk.pop_front() {
        felts.append((*word).into());
    }
    poseidon_hash_span(felts.span())
}

/// What the signer signs. Covers every transaction field except `signature`,
/// `transaction_hash` and `proof_facts`.
pub fn intent_hash(info: TxInfo, calls: Span<Call>) -> felt252 {
    let mut data = array![
        INTENT_DOMAIN, info.chain_id, info.account_contract_address.into(), info.nonce,
        info.tip.into(),
    ];
    let mut bounds = info.resource_bounds;
    data.append(bounds.len().into());
    while let Some(bound) = bounds.pop_front() {
        data.append(*bound.resource);
        data.append((*bound.max_amount).into());
        data.append((*bound.max_price_per_unit).into());
    }
    data.append(poseidon_hash_span(info.paymaster_data));
    data.append(info.nonce_data_availability_mode.into());
    data.append(info.fee_data_availability_mode.into());
    data.append(poseidon_hash_span(info.account_deployment_data));
    let mut serialized_calls = array![];
    calls.serialize(ref serialized_calls);
    data.append(poseidon_hash_span(serialized_calls.span()));
    poseidon_hash_span(data.span())
}

/// The hash of the attestation message as it appears in the proof facts:
/// Poseidon(from, to, payload length, payload...).
pub fn attestation_message_hash(
    verifier: ContractAddress, pk_hash: felt252, intent_hash: felt252,
) -> felt252 {
    poseidon_hash_span(array![verifier.into(), TO_ADDRESS, 2, pk_hash, intent_hash].span())
}

/// Panics unless `facts` is a virtual-OS proof statement carrying exactly one message:
/// the verifier's attestation of `intent_hash` under `pk_hash`.
///
/// `facts[4..7]` (reference block number, block hash and config hash) are not checked
/// here: the verifier is stateless, and the sequencer validates them when it accepts
/// the proof.
pub fn assert_attestation_fact(
    facts: Span<felt252>, verifier: ContractAddress, pk_hash: felt252, intent_hash: felt252,
) {
    assert(facts.len() == 9, 'Expected one proof message');
    assert(*facts.at(0) == PROOF_VERSION, 'Wrong proof version');
    assert(*facts.at(1) == PROOF_VARIANT, 'Wrong proof variant');
    assert(*facts.at(2) == VIRTUAL_OS_PROGRAM_HASH, 'Wrong program');
    assert(*facts.at(3) == OUTPUT_VERSION, 'Wrong output version');
    assert(*facts.at(7) == 1, 'Expected one message');
    assert(
        *facts.at(8) == attestation_message_hash(verifier, pk_hash, intent_hash),
        'Attestation mismatch',
    );
}

#[starknet::interface]
pub trait ISlhDsaProofAccount<TContractState> {
    fn __validate__(self: @TContractState, calls: Array<Call>) -> felt252;
    fn __execute__(self: @TContractState, calls: Array<Call>) -> Array<Span<felt252>>;
    fn get_pk_hash(self: @TContractState) -> felt252;
    fn get_verifier(self: @TContractState) -> ContractAddress;
    /// The intent hash of the current transaction for `calls`. Meant for simulation.
    fn current_intent_hash(self: @TContractState, calls: Array<Call>) -> felt252;
}

#[starknet::contract(account)]
pub mod SlhDsaProofAccount {
    use core::num::traits::Zero;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::syscalls::{call_contract_syscall, get_execution_info_v3_syscall};
    use starknet::{ContractAddress, SyscallResultTrait, get_caller_address};
    use super::{assert_attestation_fact, intent_hash};

    const TX_V3: u256 = 3;
    const QUERY_OFFSET: u256 = 0x100000000000000000000000000000000;

    #[storage]
    struct Storage {
        pk_hash: felt252,
        verifier: ContractAddress,
    }

    #[constructor]
    fn constructor(ref self: ContractState, pk_hash: felt252, verifier: ContractAddress) {
        assert(pk_hash != 0 && !verifier.is_zero(), 'Zero configuration');
        self.pk_hash.write(pk_hash);
        self.verifier.write(verifier);
    }

    #[abi(embed_v0)]
    impl Account of super::ISlhDsaProofAccount<ContractState> {
        fn __validate__(self: @ContractState, calls: Array<Call>) -> felt252 {
            let info = get_execution_info_v3_syscall().unwrap_syscall().tx_info.unbox();
            let intent = intent_hash(info, calls.span());
            assert_attestation_fact(
                info.proof_facts, self.verifier.read(), self.pk_hash.read(), intent,
            );
            starknet::VALIDATED
        }

        fn __execute__(self: @ContractState, calls: Array<Call>) -> Array<Span<felt252>> {
            assert(get_caller_address().is_zero(), 'Direct transactions only');
            let info = get_execution_info_v3_syscall().unwrap_syscall().tx_info.unbox();
            let version: u256 = info.version.into();
            assert(version == TX_V3 || version == QUERY_OFFSET + TX_V3, 'Unsupported tx version');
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

        fn get_pk_hash(self: @ContractState) -> felt252 {
            self.pk_hash.read()
        }

        fn get_verifier(self: @ContractState) -> ContractAddress {
            self.verifier.read()
        }

        fn current_intent_hash(self: @ContractState, calls: Array<Call>) -> felt252 {
            let info = get_execution_info_v3_syscall().unwrap_syscall().tx_info.unbox();
            intent_hash(info, calls.span())
        }
    }
}
