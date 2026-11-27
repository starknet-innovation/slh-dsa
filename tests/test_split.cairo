use slh_dsa_snip36::fixture;
use slh_dsa_snip36::slh_dsa::{Checkpoint, lower_sig_words, upper_sig_words, verify_lower, verify_upper};
use slh_dsa_snip36::split::{
    ISlhDsaSplitVerifierDispatcher, ISlhDsaSplitVerifierDispatcherTrait, LOWER_TO,
    VIRTUAL_OS_PROGRAM_HASH, checkpoint_key, lower_message_hash,
};
use slh_dsa_snip36::verifier::{ATTESTATION_TO, pk_hash};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, MessageToL1, MessageToL1SpyAssertionsTrait, declare,
    spy_messages_to_l1, start_cheat_proof_facts, stop_cheat_proof_facts,
};

const SPLIT: u32 = 3;

fn lower_sig() -> Span<u32> {
    fixture::sig().span().slice(0, lower_sig_words(SPLIT))
}

fn upper_sig() -> Span<u32> {
    fixture::sig().span().slice(lower_sig_words(SPLIT), upper_sig_words(SPLIT))
}

fn checkpoint() -> Checkpoint {
    verify_lower(fixture::pk().span(), fixture::MSG, lower_sig(), SPLIT).unwrap()
}

fn key_of(at: Checkpoint) -> felt252 {
    checkpoint_key(pk_hash(fixture::pk().span()), fixture::MSG, at)
}

fn deploy() -> ISlhDsaSplitVerifierDispatcher {
    let class = declare("SlhDsaSplitVerifier").unwrap().contract_class();
    let (contract_address, _) = class.deploy(@array![]).unwrap();
    ISlhDsaSplitVerifierDispatcher { contract_address }
}

fn facts_for(verifier: ISlhDsaSplitVerifierDispatcher, key: felt252) -> Array<felt252> {
    array![
        'PROOF2', 'VIRTUAL_SNOS', VIRTUAL_OS_PROGRAM_HASH, 'VIRTUAL_SNOS0', 0x1234, 0x5678, 0x9abc,
        1, lower_message_hash(verifier.contract_address.into(), key),
    ]
}

/// Records `at` the way a real transaction carrying the first proof would.
fn record(verifier: ISlhDsaSplitVerifierDispatcher, at: Checkpoint) {
    let key = key_of(at);
    start_cheat_proof_facts(verifier.contract_address, facts_for(verifier, key).span());
    verifier.record_lower(key);
    stop_cheat_proof_facts(verifier.contract_address);
}

#[test]
fn halves_compose_to_a_full_verification() {
    assert!(verify_upper(fixture::pk().span(), checkpoint(), upper_sig()));
}

#[test]
fn upper_rejects_a_changed_checkpoint() {
    let good = checkpoint();
    let pk = fixture::pk().span();
    let mut node = good.node;
    node.d = node.d ^ 1;
    assert!(!verify_upper(pk, Checkpoint { node, ..good }, upper_sig()));
    assert!(!verify_upper(pk, Checkpoint { tree: good.tree ^ 1, ..good }, upper_sig()));
    assert!(!verify_upper(pk, Checkpoint { leaf: good.leaf ^ 1, ..good }, upper_sig()));
    assert!(!verify_upper(pk, Checkpoint { layer: good.layer + 1, ..good }, upper_sig()));
}

// The next four tests are measured against each other: each `cost_*` test minus its
// baseline is the cost of one half as a contract call.

#[test]
fn baseline_lower() {
    deploy();
    assert!(fixture::pk().len() == 8 && lower_sig().len() == lower_sig_words(SPLIT));
}

#[test]
fn cost_lower() {
    deploy().attest_lower(fixture::pk().span(), fixture::MSG, lower_sig(), SPLIT);
}

#[test]
fn baseline_upper() {
    let verifier = deploy();
    record(verifier, checkpoint());
    assert!(fixture::pk().len() == 8 && upper_sig().len() == upper_sig_words(SPLIT));
}

#[test]
fn cost_upper() {
    let verifier = deploy();
    let at = checkpoint();
    record(verifier, at);
    verifier.attest_upper(fixture::pk().span(), fixture::MSG, at, upper_sig());
}

#[test]
fn full_flow_emits_the_account_attestation() {
    let verifier = deploy();
    let pk = fixture::pk().span();
    let at = checkpoint();
    let mut spy = spy_messages_to_l1();

    verifier.attest_lower(pk, fixture::MSG, lower_sig(), SPLIT);
    assert!(!verifier.is_recorded(key_of(at)));
    record(verifier, at);
    assert!(verifier.is_recorded(key_of(at)));
    verifier.attest_upper(pk, fixture::MSG, at, upper_sig());

    spy
        .assert_sent(
            @array![
                (
                    verifier.contract_address,
                    MessageToL1 {
                        to_address: LOWER_TO.try_into().unwrap(), payload: array![key_of(at)],
                    },
                ),
                (
                    verifier.contract_address,
                    MessageToL1 {
                        to_address: ATTESTATION_TO.try_into().unwrap(),
                        payload: array![pk_hash(pk), fixture::MSG],
                    },
                ),
            ],
        );
}

#[test]
#[should_panic(expected: 'Lower half not recorded')]
fn upper_needs_a_recorded_lower_half() {
    deploy().attest_upper(fixture::pk().span(), fixture::MSG, checkpoint(), upper_sig());
}

#[test]
#[should_panic(expected: 'Lower half not recorded')]
fn upper_rejects_a_record_for_another_message() {
    let verifier = deploy();
    let at = checkpoint();
    record(verifier, at);
    verifier.attest_upper(fixture::pk().span(), fixture::MSG + 1, at, upper_sig());
}

#[test]
#[should_panic(expected: 'Invalid SLH-DSA signature')]
fn upper_rejects_a_forged_lower_half() {
    // An attacker can record any checkpoint they like; the upper half must still fail.
    let verifier = deploy();
    let good = checkpoint();
    let mut node = good.node;
    node.a = node.a ^ 1;
    let forged = Checkpoint { node, ..good };
    record(verifier, forged);
    verifier.attest_upper(fixture::pk().span(), fixture::MSG, forged, upper_sig());
}

#[test]
#[should_panic(expected: 'Expected one proof message')]
fn record_needs_a_proof() {
    deploy().record_lower(key_of(checkpoint()));
}

#[test]
#[should_panic(expected: 'Lower proof mismatch')]
fn record_rejects_a_proof_for_another_key() {
    let verifier = deploy();
    let key = key_of(checkpoint());
    start_cheat_proof_facts(verifier.contract_address, facts_for(verifier, key + 1).span());
    verifier.record_lower(key);
}

#[test]
#[should_panic(expected: 'Wrong program')]
fn record_rejects_another_program() {
    let verifier = deploy();
    let key = key_of(checkpoint());
    let mut facts = facts_for(verifier, key);
    let mut changed = array![];
    let mut i = 0_u32;
    while let Some(fact) = facts.pop_front() {
        changed.append(if i == 2 {
            fact + 1
        } else {
            fact
        });
        i += 1;
    }
    start_cheat_proof_facts(verifier.contract_address, changed.span());
    verifier.record_lower(key);
}

// Four-segment chain: FORS + layer 0, layers 1-2, layers 3-4, layers 5-6. Each `seg_*`
// test stops one segment later, so consecutive differences give the cost per segment.

use slh_dsa_snip36::slh_dsa::middle_sig_words;

const CUTS: [u32; 3] = [1, 3, 5];

fn segment_sig(from: u32, until: u32) -> Span<u32> {
    fixture::sig().span().slice(lower_sig_words(from), middle_sig_words(from, until))
}

/// Runs the chain up to and including segment number `last` (0 to 3) on a fresh contract.
fn run_chain(last: u32) -> ISlhDsaSplitVerifierDispatcher {
    let verifier = deploy();
    let pk = fixture::pk().span();
    let [first, second, third] = CUTS;
    let start_sig = fixture::sig().span().slice(0, lower_sig_words(first));
    verifier.attest_lower(pk, fixture::MSG, start_sig, first);
    let at = verify_lower(pk, fixture::MSG, start_sig, first).unwrap();
    record(verifier, at);
    if last == 0 {
        return verifier;
    }
    verifier.attest_middle(pk, fixture::MSG, at, segment_sig(first, second), second);
    let at = slh_dsa_snip36::slh_dsa::verify_middle(pk, at, segment_sig(first, second), second)
        .unwrap();
    record(verifier, at);
    if last == 1 {
        return verifier;
    }
    verifier.attest_middle(pk, fixture::MSG, at, segment_sig(second, third), third);
    let at = slh_dsa_snip36::slh_dsa::verify_middle(pk, at, segment_sig(second, third), third)
        .unwrap();
    record(verifier, at);
    if last == 2 {
        return verifier;
    }
    verifier.attest_upper(pk, fixture::MSG, at, segment_sig(third, 7));
    verifier
}

#[test]
fn seg_0_start() {
    run_chain(0);
}

#[test]
fn seg_1_middle() {
    run_chain(1);
}

#[test]
fn seg_2_middle() {
    run_chain(2);
}

#[test]
fn seg_3_chain_emits_the_account_attestation() {
    let mut spy = spy_messages_to_l1();
    let verifier = run_chain(3);
    spy
        .assert_sent(
            @array![
                (
                    verifier.contract_address,
                    MessageToL1 {
                        to_address: ATTESTATION_TO.try_into().unwrap(),
                        payload: array![pk_hash(fixture::pk().span()), fixture::MSG],
                    },
                ),
            ],
        );
}

#[test]
#[should_panic(expected: 'Lower half not recorded')]
fn middle_needs_a_recorded_checkpoint() {
    let [first, second, _] = CUTS;
    let start_sig = fixture::sig().span().slice(0, lower_sig_words(first));
    let at = verify_lower(fixture::pk().span(), fixture::MSG, start_sig, first).unwrap();
    deploy().attest_middle(fixture::pk().span(), fixture::MSG, at, segment_sig(first, second), second);
}

#[test]
#[should_panic(expected: 'Malformed segment')]
fn middle_rejects_a_wrong_length() {
    let verifier = run_chain(0);
    let [first, second, _] = CUTS;
    let start_sig = fixture::sig().span().slice(0, lower_sig_words(first));
    let at = verify_lower(fixture::pk().span(), fixture::MSG, start_sig, first).unwrap();
    verifier.attest_middle(fixture::pk().span(), fixture::MSG, at, segment_sig(first, second), second + 1);
}
