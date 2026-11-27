use slh_dsa_proof_account::{
    ISlhDsaProofAccountDispatcher, ISlhDsaProofAccountDispatcherTrait, TO_ADDRESS,
    VIRTUAL_OS_PROGRAM_HASH, assert_attestation_fact, attestation_message_hash, intent_hash,
    pk_hash,
};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_account_contract_address_global,
    start_cheat_account_deployment_data_global, start_cheat_chain_id_global,
    start_cheat_fee_data_availability_mode_global, start_cheat_nonce_data_availability_mode_global,
    start_cheat_nonce_global, start_cheat_paymaster_data_global, start_cheat_proof_facts_global,
    start_cheat_resource_bounds_global, start_cheat_tip_global,
};
use starknet::account::Call;
use starknet::TxInfo;
use starknet::{ContractAddress, ResourcesBounds as ResourceBounds};

const PK_HASH: felt252 = 0x1234;
const INTENT: felt252 = 0x5678;

fn verifier() -> ContractAddress {
    0xbeef.try_into().unwrap()
}

fn facts_for(message_hash: felt252) -> Array<felt252> {
    array![
        'PROOF2', 'VIRTUAL_SNOS', VIRTUAL_OS_PROGRAM_HASH, 'VIRTUAL_SNOS0', 100, 0xb10c, 0xc0f,
        1, message_hash,
    ]
}

fn good_facts() -> Array<felt252> {
    facts_for(attestation_message_hash(verifier(), PK_HASH, INTENT))
}

fn replaced(facts: Array<felt252>, position: u32, value: felt252) -> Array<felt252> {
    let mut out = array![];
    let mut i = 0;
    for fact in facts {
        out.append(if i == position {
            value
        } else {
            fact
        });
        i += 1;
    }
    out
}

// ---- fact check ----

#[test]
fn accepts_correct_facts() {
    assert_attestation_fact(good_facts().span(), verifier(), PK_HASH, INTENT);
}

#[test]
fn message_hash_layout() {
    let expected = core::poseidon::poseidon_hash_span(
        array![0xbeef, TO_ADDRESS, 2, PK_HASH, INTENT].span(),
    );
    assert_eq!(attestation_message_hash(verifier(), PK_HASH, INTENT), expected);
}

#[test]
#[should_panic(expected: 'Wrong proof version')]
fn rejects_wrong_version() {
    assert_attestation_fact(
        replaced(good_facts(), 0, 'PROOF1').span(), verifier(), PK_HASH, INTENT,
    );
}

#[test]
#[should_panic(expected: 'Wrong proof variant')]
fn rejects_wrong_variant() {
    assert_attestation_fact(replaced(good_facts(), 1, 'SNOS').span(), verifier(), PK_HASH, INTENT);
}

#[test]
#[should_panic(expected: 'Wrong program')]
fn rejects_wrong_program_hash() {
    assert_attestation_fact(replaced(good_facts(), 2, 0x1).span(), verifier(), PK_HASH, INTENT);
}

#[test]
#[should_panic(expected: 'Wrong output version')]
fn rejects_wrong_output_version() {
    assert_attestation_fact(replaced(good_facts(), 3, 'X').span(), verifier(), PK_HASH, INTENT);
}

#[test]
#[should_panic(expected: 'Expected one message')]
fn rejects_wrong_message_count() {
    assert_attestation_fact(replaced(good_facts(), 7, 2).span(), verifier(), PK_HASH, INTENT);
}

#[test]
#[should_panic(expected: 'Expected one proof message')]
fn rejects_extra_message() {
    let mut facts = good_facts();
    facts.append(0x1);
    assert_attestation_fact(facts.span(), verifier(), PK_HASH, INTENT);
}

#[test]
#[should_panic(expected: 'Expected one proof message')]
fn rejects_empty_facts() {
    assert_attestation_fact(array![].span(), verifier(), PK_HASH, INTENT);
}

#[test]
#[should_panic(expected: 'Attestation mismatch')]
fn rejects_wrong_pk_hash() {
    assert_attestation_fact(good_facts().span(), verifier(), PK_HASH + 1, INTENT);
}

#[test]
#[should_panic(expected: 'Attestation mismatch')]
fn rejects_wrong_intent() {
    assert_attestation_fact(good_facts().span(), verifier(), PK_HASH, INTENT + 1);
}

#[test]
#[should_panic(expected: 'Attestation mismatch')]
fn rejects_other_verifier() {
    let other: ContractAddress = 0xdead.try_into().unwrap();
    assert_attestation_fact(good_facts().span(), other, PK_HASH, INTENT);
}

#[test]
fn pk_hash_is_poseidon_of_words() {
    let words = array![1_u32, 2, 3, 4, 5, 6, 7, 8];
    let expected = core::poseidon::poseidon_hash_span(array![1, 2, 3, 4, 5, 6, 7, 8].span());
    assert_eq!(pk_hash(words.span()), expected);
}

// ---- intent hash ----

fn bounds(l2_amount: u64) -> Array<ResourceBounds> {
    array![
        ResourceBounds { resource: 'L1_GAS', max_amount: 0, max_price_per_unit: 100 },
        ResourceBounds { resource: 'L2_GAS', max_amount: l2_amount, max_price_per_unit: 200 },
        ResourceBounds { resource: 'L1_DATA', max_amount: 1000, max_price_per_unit: 300 },
    ]
}

fn account_address() -> ContractAddress {
    0xacc.try_into().unwrap()
}

fn tx_info(nonce: felt252, tip: u128, l2_amount: u64, proof_facts: Span<felt252>) -> TxInfo {
    TxInfo {
        version: 3,
        account_contract_address: account_address(),
        max_fee: 0,
        signature: array![].span(),
        transaction_hash: 0x7a5,
        chain_id: 'SN_SEPOLIA',
        nonce,
        resource_bounds: bounds(l2_amount).span(),
        tip,
        paymaster_data: array![].span(),
        nonce_data_availability_mode: 0,
        fee_data_availability_mode: 0,
        account_deployment_data: array![].span(),
        proof_facts,
    }
}

fn calls(amount: felt252) -> Array<Call> {
    array![
        Call {
            to: 0x70c3.try_into().unwrap(),
            selector: selector!("transfer"),
            calldata: array![0xb0b, amount, 0].span(),
        },
    ]
}

fn base_intent() -> felt252 {
    intent_hash(tx_info(7, 0, 5000, array![].span()), calls(1).span())
}

#[test]
fn intent_is_deterministic() {
    assert_eq!(base_intent(), intent_hash(tx_info(7, 0, 5000, array![].span()), calls(1).span()));
}

#[test]
fn intent_changes_with_nonce() {
    assert!(base_intent() != intent_hash(tx_info(8, 0, 5000, array![].span()), calls(1).span()));
}

#[test]
fn intent_changes_with_tip() {
    assert!(base_intent() != intent_hash(tx_info(7, 1, 5000, array![].span()), calls(1).span()));
}

#[test]
fn intent_changes_with_resource_bound() {
    assert!(base_intent() != intent_hash(tx_info(7, 0, 5001, array![].span()), calls(1).span()));
}

#[test]
fn intent_changes_with_call() {
    assert!(base_intent() != intent_hash(tx_info(7, 0, 5000, array![].span()), calls(2).span()));
}

#[test]
fn intent_changes_with_chain_and_account() {
    let mut info = tx_info(7, 0, 5000, array![].span());
    info.chain_id = 'SN_MAIN';
    assert!(base_intent() != intent_hash(info, calls(1).span()));
    let mut info = tx_info(7, 0, 5000, array![].span());
    info.account_contract_address = 0xacd.try_into().unwrap();
    assert!(base_intent() != intent_hash(info, calls(1).span()));
}

#[test]
fn intent_ignores_signature_hash_and_proof_facts() {
    let mut info = tx_info(7, 0, 5000, good_facts().span());
    info.signature = array![1, 2, 3].span();
    info.transaction_hash = 0x999;
    assert_eq!(base_intent(), intent_hash(info, calls(1).span()));
}

// ---- deployed account ----

fn deploy() -> ISlhDsaProofAccountDispatcher {
    let class = declare("SlhDsaProofAccount").unwrap().contract_class();
    let (address, _) = class.deploy(@array![PK_HASH, verifier().into()]).unwrap();
    ISlhDsaProofAccountDispatcher { contract_address: address }
}

/// Fixes every transaction field the intent hash reads, then returns that hash.
fn cheat_tx(account: ISlhDsaProofAccountDispatcher) -> felt252 {
    start_cheat_chain_id_global('SN_SEPOLIA');
    start_cheat_account_contract_address_global(account.contract_address);
    start_cheat_nonce_global(7);
    start_cheat_tip_global(0);
    start_cheat_resource_bounds_global(bounds(5000).span());
    start_cheat_paymaster_data_global(array![].span());
    start_cheat_nonce_data_availability_mode_global(0);
    start_cheat_fee_data_availability_mode_global(0);
    start_cheat_account_deployment_data_global(array![].span());
    let mut info = tx_info(7, 0, 5000, array![].span());
    info.account_contract_address = account.contract_address;
    intent_hash(info, calls(1).span())
}

#[test]
fn deployed_account_reads_configuration() {
    let account = deploy();
    assert_eq!(account.get_pk_hash(), PK_HASH);
    assert_eq!(account.get_verifier(), verifier());
}

#[test]
fn deployed_intent_matches_pure_function() {
    let account = deploy();
    let expected = cheat_tx(account);
    assert_eq!(account.current_intent_hash(calls(1)), expected);
}

#[test]
fn validate_accepts_matching_proof_facts() {
    let account = deploy();
    let intent = cheat_tx(account);
    let facts = facts_for(attestation_message_hash(verifier(), PK_HASH, intent));
    start_cheat_proof_facts_global(facts.span());
    assert_eq!(account.__validate__(calls(1)), starknet::VALIDATED);
}

#[test]
fn validate_baseline_setup_only() {
    // Same setup without the __validate__ call, to subtract from the test above.
    let account = deploy();
    let intent = cheat_tx(account);
    let facts = facts_for(attestation_message_hash(verifier(), PK_HASH, intent));
    start_cheat_proof_facts_global(facts.span());
}

#[test]
#[should_panic(expected: 'Expected one proof message')]
fn validate_rejects_missing_proof() {
    let account = deploy();
    cheat_tx(account);
    start_cheat_proof_facts_global(array![].span());
    account.__validate__(calls(1));
}

#[test]
#[should_panic(expected: 'Attestation mismatch')]
fn validate_rejects_proof_for_other_calls() {
    let account = deploy();
    let intent = cheat_tx(account);
    let facts = facts_for(attestation_message_hash(verifier(), PK_HASH, intent));
    start_cheat_proof_facts_global(facts.span());
    account.__validate__(calls(2));
}

#[test]
#[should_panic(expected: 'Attestation mismatch')]
fn validate_rejects_replay_at_next_nonce() {
    let account = deploy();
    let intent = cheat_tx(account);
    let facts = facts_for(attestation_message_hash(verifier(), PK_HASH, intent));
    start_cheat_proof_facts_global(facts.span());
    start_cheat_nonce_global(8);
    account.__validate__(calls(1));
}

#[test]
#[should_panic(expected: 'Attestation mismatch')]
fn validate_rejects_changed_fee_bound() {
    let account = deploy();
    let intent = cheat_tx(account);
    let facts = facts_for(attestation_message_hash(verifier(), PK_HASH, intent));
    start_cheat_proof_facts_global(facts.span());
    start_cheat_resource_bounds_global(bounds(9000).span());
    account.__validate__(calls(1));
}
