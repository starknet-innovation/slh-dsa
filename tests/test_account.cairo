use slh_dsa_plain_account::{
    ISlhDsaPlainAccountDispatcher, ISlhDsaPlainAccountDispatcherTrait,
    ISlhDsaPlainAccountSafeDispatcher, ISlhDsaPlainAccountSafeDispatcherTrait, outside_message,
    tx_message,
};
use slh_dsa_plain_account::slh_dsa::{
    Checkpoint, lower_sig_words, middle_sig_words, upper_sig_words, verify, verify_lower,
    verify_middle, verify_upper,
};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_caller_address,
    start_cheat_chain_id_global, start_cheat_signature_global,
    start_cheat_transaction_hash_global, start_cheat_transaction_version_global,
    stop_cheat_caller_address,
};
use starknet::ContractAddress;
use starknet::account::Call;
use crate::mocks::{ITargetDispatcher, ITargetDispatcherTrait, ITokenDispatcher, ITokenDispatcherTrait};
use crate::{fixture_outside, fixture_tx};

pub const SPLIT: u32 = 3;
pub const TX_HASH: felt252 = 0x7c0ffee;
const CHAIN: felt252 = 'SN_SEPOLIA';
const REFUND: u256 = 1000;

fn account_address() -> ContractAddress {
    0xacc0.try_into().unwrap()
}
fn other_account_address() -> ContractAddress {
    0xacc1.try_into().unwrap()
}
fn target_address() -> ContractAddress {
    0x7a46e7.try_into().unwrap()
}
fn token_address() -> ContractAddress {
    0x70ce.try_into().unwrap()
}
fn relayer() -> ContractAddress {
    0x4e1a.try_into().unwrap()
}

fn u128_of(words: Span<u32>) -> u128 {
    let mut out: u128 = 0;
    for word in words {
        out = out * 0x100000000 + (*word).into();
    }
    out
}

fn deploy_account(at: ContractAddress, seed: u128, root: u128) -> ISlhDsaPlainAccountDispatcher {
    let class = declare("SlhDsaPlainAccount").unwrap().contract_class();
    let mut calldata = array![seed.into(), root.into(), token_address().into()];
    REFUND.serialize(ref calldata);
    let (contract_address, _) = class.deploy_at(@calldata, at).unwrap();
    ISlhDsaPlainAccountDispatcher { contract_address }
}

/// Deploys the mocks and the account, and pins the chain.
pub fn setup() -> ISlhDsaPlainAccountDispatcher {
    start_cheat_chain_id_global(CHAIN);
    declare("Target").unwrap().contract_class().deploy_at(@array![], target_address()).unwrap();
    declare("Token").unwrap().contract_class().deploy_at(@array![], token_address()).unwrap();
    let pk = fixture_tx::pk();
    deploy_account(account_address(), u128_of(pk.span().slice(0, 4)), u128_of(pk.span().slice(4, 4)))
}

fn safe(account: ISlhDsaPlainAccountDispatcher) -> ISlhDsaPlainAccountSafeDispatcher {
    ISlhDsaPlainAccountSafeDispatcher { contract_address: account.contract_address }
}

pub fn lower(sig: @Array<u32>) -> Span<u32> {
    sig.span().slice(0, lower_sig_words(SPLIT))
}

pub fn upper(sig: @Array<u32>) -> Span<u32> {
    sig.span().slice(lower_sig_words(SPLIT), upper_sig_words(SPLIT))
}

fn checkpoint(pk: Span<u32>, msg: felt252, sig: @Array<u32>) -> Checkpoint {
    verify_lower(pk, msg, lower(sig), SPLIT).unwrap()
}

pub fn tx_checkpoint() -> Checkpoint {
    checkpoint(fixture_tx::pk().span(), fixture_tx::MSG, @fixture_tx::sig())
}

pub fn outside_checkpoint() -> Checkpoint {
    checkpoint(fixture_outside::pk().span(), fixture_outside::MSG, @fixture_outside::sig())
}

pub fn calls() -> Array<Call> {
    array![Call { to: target_address(), selector: selector!("set"), calldata: array![42].span() }]
}

/// Makes the calls that follow look like the account's own transaction `hash`.
pub fn as_transaction(hash: felt252) {
    start_cheat_transaction_hash_global(hash);
    start_cheat_transaction_version_global(3);
    start_cheat_signature_global(array![].span());
}

/// Runs both parts of the transaction fixture, sent by the relayer.
pub fn approve(account: ISlhDsaPlainAccountDispatcher) {
    let sig = fixture_tx::sig();
    start_cheat_caller_address(account.contract_address, relayer());
    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);
    account.verify_upper(TX_HASH, tx_checkpoint(), upper(@sig));
    stop_cheat_caller_address(account.contract_address);
}

fn assert_err<T, +Drop<T>>(result: Result<T, Array<felt252>>, expected: felt252) {
    match result {
        Result::Ok(_) => panic!("call was accepted"),
        Result::Err(data) => assert_eq!(*data.at(0), expected),
    }
}

fn flipped(words: Span<u32>, position: u32) -> Span<u32> {
    let mut out = array![];
    let mut i = 0;
    for word in words {
        out.append(if i == position {
            *word ^ 1
        } else {
            *word
        });
        i += 1;
    }
    out.span()
}

// ---- fixtures and messages ----

#[test]
fn fixtures_sign_the_messages_the_contract_computes() {
    assert_eq!(fixture_tx::MSG, tx_message(CHAIN, account_address(), TX_HASH));
    assert_eq!(fixture_outside::MSG, outside_message(CHAIN, account_address(), 0, calls().span()));
    let account = setup();
    assert_eq!(account.tx_message(TX_HASH), fixture_tx::MSG);
    assert_eq!(account.outside_message(0, calls()), fixture_outside::MSG);
    assert_eq!(account.get_public_key(), fixture_tx::pk().span());
    assert!(fixture_tx::pk() == fixture_outside::pk());
}

#[test]
fn messages_bind_chain_account_and_content() {
    let base = tx_message(CHAIN, account_address(), TX_HASH);
    assert!(base != tx_message('SN_MAIN', account_address(), TX_HASH));
    assert!(base != tx_message(CHAIN, other_account_address(), TX_HASH));
    assert!(base != tx_message(CHAIN, account_address(), TX_HASH + 1));

    let base = outside_message(CHAIN, account_address(), 0, calls().span());
    assert!(base != outside_message('SN_MAIN', account_address(), 0, calls().span()));
    assert!(base != outside_message(CHAIN, other_account_address(), 0, calls().span()));
    assert!(base != outside_message(CHAIN, account_address(), 1, calls().span()));
    let other = array![
        Call { to: target_address(), selector: selector!("set"), calldata: array![43].span() },
    ];
    assert!(base != outside_message(CHAIN, account_address(), 0, other.span()));
    assert!(base != tx_message(CHAIN, account_address(), TX_HASH));
}

// ---- three-transaction flow: lower, upper, account transaction ----

#[test]
fn accepts_a_transaction_approved_in_two_parts() {
    let account = setup();
    let token = ITokenDispatcher { contract_address: token_address() };
    let target = ITargetDispatcher { contract_address: target_address() };
    let sig = fixture_tx::sig();

    start_cheat_caller_address(account.contract_address, relayer());
    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);
    assert!(account.has_checkpoint(fixture_tx::MSG, tx_checkpoint()));
    assert!(!account.is_approved(fixture_tx::MSG));
    assert_eq!(token.received(relayer()), 0);

    account.verify_upper(TX_HASH, tx_checkpoint(), upper(@sig));
    assert!(account.is_approved(fixture_tx::MSG));
    assert!(!account.has_checkpoint(fixture_tx::MSG, tx_checkpoint()));
    assert_eq!(token.received(relayer()), REFUND);
    assert_eq!(token.sent(account.contract_address), REFUND);

    as_transaction(TX_HASH);
    start_cheat_caller_address(account.contract_address, 0.try_into().unwrap());
    assert_eq!(account.__validate__(calls()), starknet::VALIDATED);
    account.__execute__(calls());
    assert_eq!(target.get(), 42);
    assert_eq!(target.last_caller(), account.contract_address);
}

#[test]
#[feature("safe_dispatcher")]
fn validate_rejects_without_a_full_verification() {
    let account = setup();
    as_transaction(TX_HASH);
    // Nothing verified.
    assert_err(safe(account).__validate__(calls()), 'Transaction not approved');
    // Part 1 only: a stored checkpoint proves nothing.
    account.verify_lower(fixture_tx::MSG, lower(@fixture_tx::sig()), SPLIT);
    assert_err(safe(account).__validate__(calls()), 'Transaction not approved');
}

#[test]
#[feature("safe_dispatcher")]
fn validate_rejects_everything_but_the_approved_transaction() {
    let account = setup();
    approve(account);

    // Another transaction hash: other calls, nonce or fee bounds.
    as_transaction(TX_HASH + 1);
    assert_err(safe(account).__validate__(calls()), 'Transaction not approved');

    // The same hash on another chain.
    as_transaction(TX_HASH);
    start_cheat_chain_id_global('SN_MAIN');
    assert_err(safe(account).__validate__(calls()), 'Transaction not approved');
    start_cheat_chain_id_global(CHAIN);

    start_cheat_signature_global(array![1].span());
    assert_err(safe(account).__validate__(calls()), 'Signature must be empty');
    start_cheat_signature_global(array![].span());

    start_cheat_transaction_version_global(1);
    assert_err(safe(account).__validate__(calls()), 'Unsupported tx version');
    start_cheat_transaction_version_global(0x100000000000000000000000000000003);
    assert_err(safe(account).__validate__(calls()), 'Unsupported tx version');

    start_cheat_transaction_version_global(3);
    assert_eq!(account.__validate__(calls()), starknet::VALIDATED);
}

#[test]
#[feature("safe_dispatcher")]
fn execute_rejects_calls_from_contracts() {
    let account = setup();
    as_transaction(TX_HASH);
    assert_err(safe(account).__execute__(calls()), 'Direct transactions only');
}

#[test]
#[feature("safe_dispatcher")]
fn upper_rejects_a_missing_or_changed_checkpoint() {
    let account = setup();
    let sig = fixture_tx::sig();
    let good = tx_checkpoint();

    // Wrong order: part 2 before part 1.
    assert_err(safe(account).verify_upper(TX_HASH, good, upper(@sig)), 'Checkpoint not stored');

    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);
    let mut node = good.node;
    node.d = node.d ^ 1;
    for changed in array![
        Checkpoint { node, ..good }, Checkpoint { tree: good.tree ^ 1, ..good },
        Checkpoint { leaf: good.leaf ^ 1, ..good }, Checkpoint { layer: good.layer + 1, ..good },
    ] {
        assert_err(
            safe(account).verify_upper(TX_HASH, changed, upper(@sig)), 'Checkpoint not stored',
        );
    }
    // The checkpoint belongs to one message.
    assert_err(safe(account).verify_upper(TX_HASH + 1, good, upper(@sig)), 'Checkpoint not stored');
    assert!(!account.is_approved(fixture_tx::MSG));
}

#[test]
#[feature("safe_dispatcher")]
fn rejects_a_changed_message() {
    let account = setup();
    let sig = fixture_tx::sig();
    // The signature was made for TX_HASH; try to use it for TX_HASH + 1.
    let msg = account.tx_message(TX_HASH + 1);
    account.verify_lower(msg, lower(@sig), SPLIT);
    let reached = checkpoint(fixture_tx::pk().span(), msg, @sig);
    assert!(account.has_checkpoint(msg, reached));
    assert_err(
        safe(account).verify_upper(TX_HASH + 1, reached, upper(@sig)), 'Invalid SLH-DSA signature',
    );
    assert!(!account.is_approved(msg));
}

#[test]
#[feature("safe_dispatcher")]
fn rejects_a_changed_signature() {
    let account = setup();
    let sig = fixture_tx::sig();

    // Changed in part 2.
    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);
    assert_err(
        safe(account).verify_upper(TX_HASH, tx_checkpoint(), flipped(upper(@sig), 100)),
        'Invalid SLH-DSA signature',
    );
    assert_err(
        safe(account)
            .verify_upper(TX_HASH, tx_checkpoint(), upper(@sig).slice(0, upper(@sig).len() - 1)),
        'Invalid SLH-DSA signature',
    );
    assert!(account.has_checkpoint(fixture_tx::MSG, tx_checkpoint()));

    // Changed in part 1: FORS secret value, then a WOTS+ node of layer 0.
    for position in array![4_u32, lower_sig_words(0) + 3] {
        let bad = flipped(lower(@sig), position);
        account.verify_lower(fixture_tx::MSG, bad, SPLIT);
        let reached = verify_lower(fixture_tx::pk().span(), fixture_tx::MSG, bad, SPLIT).unwrap();
        assert!(reached != tx_checkpoint());
        assert_err(
            safe(account).verify_upper(TX_HASH, reached, upper(@sig)), 'Invalid SLH-DSA signature',
        );
    }
    assert_err(
        safe(account).verify_lower(fixture_tx::MSG, lower(@sig).slice(1, 100), SPLIT),
        'Malformed lower part',
    );
    assert!(!account.is_approved(fixture_tx::MSG));
}

#[test]
#[feature("safe_dispatcher")]
fn rejects_a_changed_key() {
    start_cheat_chain_id_global(CHAIN);
    let pk = fixture_tx::pk();
    let seed = u128_of(pk.span().slice(0, 4));
    let root = u128_of(pk.span().slice(4, 4));
    let sig = fixture_tx::sig();

    // Same address, so the message is the one that was signed; only the key differs.
    let account = deploy_account(account_address(), seed, root ^ 1);
    let stored = account.get_public_key();
    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);
    let reached = checkpoint(stored, fixture_tx::MSG, @sig);
    assert_err(
        safe(account).verify_upper(TX_HASH, tx_checkpoint(), upper(@sig)), 'Checkpoint not stored',
    );
    assert_err(
        safe(account).verify_upper(TX_HASH, reached, upper(@sig)), 'Invalid SLH-DSA signature',
    );
}

#[test]
#[feature("safe_dispatcher")]
fn rejects_replay_in_the_same_account() {
    let account = setup();
    let token = ITokenDispatcher { contract_address: token_address() };
    let sig = fixture_tx::sig();
    approve(account);
    assert_eq!(token.received(relayer()), REFUND);

    start_cheat_caller_address(account.contract_address, relayer());
    assert_err(
        safe(account).verify_lower(fixture_tx::MSG, lower(@sig), SPLIT), 'Already approved',
    );
    assert_err(
        safe(account).verify_upper(TX_HASH, tx_checkpoint(), upper(@sig)), 'Already approved',
    );
    assert_eq!(token.received(relayer()), REFUND);
}

#[test]
#[feature("safe_dispatcher")]
fn rejects_replay_in_another_account_with_the_same_key() {
    let account = setup();
    let pk = fixture_tx::pk();
    let twin = deploy_account(
        other_account_address(), u128_of(pk.span().slice(0, 4)), u128_of(pk.span().slice(4, 4)),
    );
    let token = ITokenDispatcher { contract_address: token_address() };
    let sig = fixture_tx::sig();
    approve(account);

    // The first part is accepted anywhere, and proves nothing.
    start_cheat_caller_address(twin.contract_address, relayer());
    twin.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);
    // The twin recomputes the message with its own address, so the checkpoint is useless.
    assert_err(
        safe(twin).verify_upper(TX_HASH, tx_checkpoint(), upper(@sig)), 'Checkpoint not stored',
    );
    assert!(!twin.is_approved(fixture_tx::MSG));
    assert_eq!(token.sent(twin.contract_address), 0);

    // On another chain the account recomputes a different message too.
    start_cheat_chain_id_global('SN_MAIN');
    assert_err(
        safe(twin).verify_upper(TX_HASH, tx_checkpoint(), upper(@sig)), 'Checkpoint not stored',
    );
}

// ---- three-way split ----

pub fn part(sig: @Array<u32>, from: u32, until: u32) -> Span<u32> {
    sig.span().slice(lower_sig_words(from), middle_sig_words(from, until))
}

#[test]
#[feature("safe_dispatcher")]
fn accepts_a_three_way_split() {
    let account = setup();
    let sig = fixture_tx::sig();
    let pk = fixture_tx::pk().span();
    let first = verify_lower(pk, fixture_tx::MSG, sig.span().slice(0, lower_sig_words(2)), 2)
        .unwrap();
    let second = verify_middle(pk, first, part(@sig, 2, 5), 5).unwrap();

    // Missing part 1.
    assert_err(
        safe(account).verify_middle(fixture_tx::MSG, first, part(@sig, 2, 5), 5),
        'Checkpoint not stored',
    );
    account.verify_lower(fixture_tx::MSG, sig.span().slice(0, lower_sig_words(2)), 2);

    // A garbage continuation must not destroy the honest checkpoint.
    account.verify_middle(fixture_tx::MSG, first, flipped(part(@sig, 2, 5), 7), 5);
    assert!(account.has_checkpoint(fixture_tx::MSG, first));
    // Skipping the middle part.
    assert_err(
        safe(account).verify_upper(TX_HASH, second, part(@sig, 5, 7)), 'Checkpoint not stored',
    );
    assert_err(
        safe(account).verify_upper(TX_HASH, first, part(@sig, 5, 7)), 'Invalid SLH-DSA signature',
    );

    account.verify_middle(fixture_tx::MSG, first, part(@sig, 2, 5), 5);
    account.verify_upper(TX_HASH, second, part(@sig, 5, 7));
    assert!(account.is_approved(fixture_tx::MSG));
}

// ---- two-transaction flow: lower, then upper merged with execution ----

#[test]
fn executes_from_outside_in_two_parts() {
    let account = setup();
    let token = ITokenDispatcher { contract_address: token_address() };
    let target = ITargetDispatcher { contract_address: target_address() };
    let sig = fixture_outside::sig();

    start_cheat_caller_address(account.contract_address, relayer());
    account.verify_lower(fixture_outside::MSG, lower(@sig), SPLIT);
    account.execute_from_outside(0, calls(), outside_checkpoint(), upper(@sig));

    assert_eq!(target.get(), 42);
    assert_eq!(target.last_caller(), account.contract_address);
    assert_eq!(account.get_outside_nonce(), 1);
    assert_eq!(token.received(relayer()), REFUND);
    assert!(!account.has_checkpoint(fixture_outside::MSG, outside_checkpoint()));
}

#[test]
#[feature("safe_dispatcher")]
fn outside_execution_rejects_changes_and_replay() {
    let account = setup();
    let target = ITargetDispatcher { contract_address: target_address() };
    let sig = fixture_outside::sig();
    let from = outside_checkpoint();

    // Missing part 1.
    assert_err(
        safe(account).execute_from_outside(0, calls(), from, upper(@sig)), 'Checkpoint not stored',
    );
    account.verify_lower(fixture_outside::MSG, lower(@sig), SPLIT);

    let other = array![
        Call { to: target_address(), selector: selector!("set"), calldata: array![43].span() },
    ];
    assert_err(
        safe(account).execute_from_outside(0, other, from, upper(@sig)), 'Checkpoint not stored',
    );
    assert_err(
        safe(account).execute_from_outside(1, calls(), from, upper(@sig)), 'Wrong outside nonce',
    );
    assert_err(
        safe(account).execute_from_outside(0, calls(), from, flipped(upper(@sig), 9)),
        'Invalid SLH-DSA signature',
    );
    // An outside signature cannot be turned into a transaction approval.
    assert_err(
        safe(account).verify_upper(fixture_outside::MSG, from, upper(@sig)),
        'Checkpoint not stored',
    );
    assert_eq!(target.get(), 0);

    account.execute_from_outside(0, calls(), from, upper(@sig));
    assert_eq!(target.get(), 42);

    // Replay: the nonce moved, and the old nonce is refused.
    account.verify_lower(fixture_outside::MSG, lower(@sig), SPLIT);
    assert_err(
        safe(account).execute_from_outside(0, calls(), from, upper(@sig)), 'Wrong outside nonce',
    );
    assert_err(
        safe(account).execute_from_outside(1, calls(), from, upper(@sig)), 'Checkpoint not stored',
    );
}

#[test]
#[feature("safe_dispatcher")]
fn a_transaction_signature_cannot_execute_from_outside() {
    let account = setup();
    let sig = fixture_tx::sig();
    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);
    assert_err(
        safe(account).execute_from_outside(0, calls(), tx_checkpoint(), upper(@sig)),
        'Checkpoint not stored',
    );
}

// ---- configuration ----

#[test]
#[feature("safe_dispatcher")]
fn refund_is_changed_by_the_account_only() {
    let account = setup();
    let (token, amount) = account.get_refund();
    assert!(token == token_address() && amount == REFUND);
    assert_err(safe(account).set_refund(5), 'Self-call only');
    start_cheat_caller_address(account.contract_address, account.contract_address);
    account.set_refund(5);
    let (_, amount) = account.get_refund();
    assert_eq!(amount, 5);
}

// ---- the verifier by itself ----

#[test]
fn verifier_accepts_the_openssl_signatures() {
    assert!(verify(fixture_tx::pk().span(), fixture_tx::MSG, fixture_tx::sig().span()));
    assert!(
        verify(fixture_outside::pk().span(), fixture_outside::MSG, fixture_outside::sig().span()),
    );
}

#[test]
fn verifier_rejects_changes() {
    let pk = fixture_tx::pk().span();
    let sig = fixture_tx::sig().span();
    assert!(!verify(pk, fixture_tx::MSG + 1, sig));
    assert!(!verify(pk, fixture_tx::MSG, flipped(sig, 0)));
    assert!(!verify(pk, fixture_tx::MSG, flipped(sig, sig.len() - 1)));
    assert!(!verify(flipped(pk, 7), fixture_tx::MSG, sig));
    assert!(!verify(pk, fixture_tx::MSG, sig.slice(0, sig.len() - 1)));
}

#[test]
fn halves_compose_to_the_whole() {
    let pk = fixture_tx::pk().span();
    let sig = fixture_tx::sig();
    assert!(verify_upper(pk, tx_checkpoint(), upper(@sig)));
    let top = verify_lower(pk, fixture_tx::MSG, sig.span(), 7).unwrap();
    assert!(top.layer == 7 && verify_upper(pk, top, array![].span()));
}
