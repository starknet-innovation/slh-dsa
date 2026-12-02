use slh_dsa_plain_account::{
    ISlhDsaPlainAccountDispatcher, ISlhDsaPlainAccountDispatcherTrait,
    ISlhDsaPlainAccountSafeDispatcher, ISlhDsaPlainAccountSafeDispatcherTrait, OutsideExecution,
    outside_message, tx_message,
};
use slh_dsa_plain_account::slh_dsa::{
    Checkpoint, lower_sig_words, middle_sig_words, upper_sig_words, verify, verify_lower,
    verify_middle, verify_upper,
};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, start_cheat_chain_id_global, start_cheat_signature_global,
    start_cheat_transaction_hash_global, start_cheat_transaction_version_global,
    stop_cheat_caller_address,
};
use starknet::ContractAddress;
use starknet::account::Call;
use crate::mocks::{ITargetDispatcher, ITargetDispatcherTrait, ITokenDispatcher, ITokenDispatcherTrait};
use crate::{fixture_outside, fixture_tx, fixture_tx_free};

pub const SPLIT: u32 = 3;
pub const TX_HASH: felt252 = 0x7c0ffee;
const CHAIN: felt252 = 'SN_SEPOLIA';
pub const REFUND: u256 = 1000;
/// The block timestamp of the tests, and the window the fixtures were signed for.
const NOW: u64 = 1800000000;
pub const EXECUTE_AFTER: u64 = NOW - 100;
pub const EXECUTE_BEFORE: u64 = NOW + 3600;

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
pub fn relayer() -> ContractAddress {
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
    let calldata = array![seed.into(), root.into(), token_address().into()];
    let (contract_address, _) = class.deploy_at(@calldata, at).unwrap();
    // The fixtures are signed for the relayer, so it is the default sender of every call.
    start_cheat_caller_address(contract_address, relayer());
    ISlhDsaPlainAccountDispatcher { contract_address }
}

/// Deploys the mocks and the account, and pins the chain and the time.
pub fn setup() -> ISlhDsaPlainAccountDispatcher {
    setup_with_token("Token")
}

fn setup_with_token(token: ByteArray) -> ISlhDsaPlainAccountDispatcher {
    start_cheat_chain_id_global(CHAIN);
    start_cheat_block_timestamp_global(NOW);
    declare("Target").unwrap().contract_class().deploy_at(@array![], target_address()).unwrap();
    declare(token).unwrap().contract_class().deploy_at(@array![], token_address()).unwrap();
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

/// The request the outside fixture signs: only the relayer may send its last part.
pub fn outside() -> OutsideExecution {
    OutsideExecution {
        caller: relayer(),
        nonce: 0,
        execute_after: EXECUTE_AFTER,
        execute_before: EXECUTE_BEFORE,
        refund: REFUND,
        calls: calls().span(),
    }
}

/// Makes the relayer the sender of the calls that follow.
pub fn as_relayer(account: ISlhDsaPlainAccountDispatcher) {
    start_cheat_caller_address(account.contract_address, relayer());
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
    account.verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, tx_checkpoint(), upper(@sig));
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
    let signed = tx_message(CHAIN, account_address(), TX_HASH, relayer(), EXECUTE_BEFORE, REFUND);
    assert_eq!(fixture_tx::MSG, signed);
    assert_eq!(fixture_tx_free::MSG, tx_message(CHAIN, account_address(), TX_HASH, relayer(), EXECUTE_BEFORE, 0));
    assert_eq!(fixture_outside::MSG, outside_message(CHAIN, account_address(), @outside()));
    let account = setup();
    assert_eq!(account.tx_message(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND), fixture_tx::MSG);
    assert_eq!(account.outside_message(outside()), fixture_outside::MSG);
    assert_eq!(account.get_public_key(), fixture_tx::pk().span());
    assert_eq!(account.get_fee_token(), token_address());
    assert!(fixture_tx::pk() == fixture_outside::pk() && fixture_tx::pk() == fixture_tx_free::pk());
}

#[test]
fn messages_bind_every_field() {
    let account = account_address();
    let base = tx_message(CHAIN, account, TX_HASH, relayer(), EXECUTE_BEFORE, REFUND);
    assert!(base != tx_message('SN_MAIN', account, TX_HASH, relayer(), EXECUTE_BEFORE, REFUND));
    assert!(base != tx_message(CHAIN, other_account_address(), TX_HASH, relayer(), EXECUTE_BEFORE, REFUND));
    assert!(base != tx_message(CHAIN, account, TX_HASH + 1, relayer(), EXECUTE_BEFORE, REFUND));
    assert!(base != tx_message(CHAIN, account, TX_HASH, 0.try_into().unwrap(), EXECUTE_BEFORE, REFUND));
    assert!(base != tx_message(CHAIN, account, TX_HASH, account, EXECUTE_BEFORE, REFUND));
    assert!(base != tx_message(CHAIN, account, TX_HASH, relayer(), EXECUTE_BEFORE + 1, REFUND));
    assert!(base != tx_message(CHAIN, account, TX_HASH, relayer(), EXECUTE_BEFORE, REFUND + 1));
    let high: u256 = REFUND + 0x100000000000000000000000000000000;
    assert!(base != tx_message(CHAIN, account, TX_HASH, relayer(), EXECUTE_BEFORE, high));

    let good = outside();
    let base = outside_message(CHAIN, account, @good);
    assert!(base != outside_message('SN_MAIN', account, @good));
    assert!(base != outside_message(CHAIN, other_account_address(), @good));
    let other = array![
        Call { to: target_address(), selector: selector!("set"), calldata: array![43].span() },
    ];
    for changed in array![
        OutsideExecution { caller: 0.try_into().unwrap(), ..good },
        OutsideExecution { nonce: 1, ..good },
        OutsideExecution { execute_after: EXECUTE_AFTER + 1, ..good },
        OutsideExecution { execute_before: EXECUTE_BEFORE + 1, ..good },
        OutsideExecution { refund: REFUND + 1, ..good },
        OutsideExecution { calls: other.span(), ..good },
    ] {
        assert!(base != outside_message(CHAIN, account, @changed));
    }
    assert!(base != tx_message(CHAIN, account, TX_HASH, relayer(), EXECUTE_BEFORE, REFUND));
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
    assert!(account.approved_until(TX_HASH) == 0);
    assert_eq!(token.received(relayer()), 0);

    account.verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, tx_checkpoint(), upper(@sig));
    assert!(account.approved_until(TX_HASH) == EXECUTE_BEFORE);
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

    as_transaction(TX_HASH);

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
    assert_err(safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, good, upper(@sig)), 'Checkpoint not stored');

    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);
    let mut node = good.node;
    node.d = node.d ^ 1;
    for changed in array![
        Checkpoint { node, ..good }, Checkpoint { tree: good.tree ^ 1, ..good },
        Checkpoint { leaf: good.leaf ^ 1, ..good }, Checkpoint { layer: good.layer + 1, ..good },
    ] {
        assert_err(
            safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, changed, upper(@sig)), 'Checkpoint not stored',
        );
    }
    // The checkpoint belongs to one message.
    assert_err(safe(account).verify_upper(TX_HASH + 1, relayer(), EXECUTE_BEFORE, REFUND, good, upper(@sig)), 'Checkpoint not stored');
    assert!(account.approved_until(TX_HASH) == 0);
}

#[test]
#[feature("safe_dispatcher")]
fn rejects_a_changed_message() {
    let account = setup();
    let sig = fixture_tx::sig();
    // The signature was made for TX_HASH; try to use it for TX_HASH + 1.
    let msg = account.tx_message(TX_HASH + 1, relayer(), EXECUTE_BEFORE, REFUND);
    account.verify_lower(msg, lower(@sig), SPLIT);
    let reached = checkpoint(fixture_tx::pk().span(), msg, @sig);
    assert!(account.has_checkpoint(msg, reached));
    assert_err(
        safe(account).verify_upper(TX_HASH + 1, relayer(), EXECUTE_BEFORE, REFUND, reached, upper(@sig)), 'Invalid SLH-DSA signature',
    );
    assert!(account.approved_until(TX_HASH + 1) == 0);
}

#[test]
#[feature("safe_dispatcher")]
fn rejects_a_changed_signature() {
    let account = setup();
    let sig = fixture_tx::sig();

    // Changed in part 2.
    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);
    assert_err(
        safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, tx_checkpoint(), flipped(upper(@sig), 100)),
        'Invalid SLH-DSA signature',
    );
    assert_err(
        safe(account)
            .verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, tx_checkpoint(), upper(@sig).slice(0, upper(@sig).len() - 1)),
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
            safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, reached, upper(@sig)), 'Invalid SLH-DSA signature',
        );
    }
    assert_err(
        safe(account).verify_lower(fixture_tx::MSG, lower(@sig).slice(1, 100), SPLIT),
        'Malformed lower part',
    );
    assert!(account.approved_until(TX_HASH) == 0);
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
        safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, tx_checkpoint(), upper(@sig)), 'Checkpoint not stored',
    );
    assert_err(
        safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, reached, upper(@sig)), 'Invalid SLH-DSA signature',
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
    // The first part proves nothing and is accepted again; the last part is not.
    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);
    assert_err(
        safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, tx_checkpoint(), upper(@sig)),
        'Already approved',
    );
    // Nor is another signature over the same transaction with other terms.
    let free = fixture_tx_free::sig();
    account.verify_lower(fixture_tx_free::MSG, lower(@free), SPLIT);
    let from = checkpoint(fixture_tx_free::pk().span(), fixture_tx_free::MSG, @free);
    assert_err(
        safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, 0, from, upper(@free)),
        'Already approved',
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
        safe(twin).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, tx_checkpoint(), upper(@sig)), 'Checkpoint not stored',
    );
    assert!(twin.approved_until(TX_HASH) == 0);
    assert_eq!(token.sent(twin.contract_address), 0);

    // On another chain the account recomputes a different message too.
    start_cheat_chain_id_global('SN_MAIN');
    assert_err(
        safe(twin).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, tx_checkpoint(), upper(@sig)), 'Checkpoint not stored',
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
        safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, second, part(@sig, 5, 7)), 'Checkpoint not stored',
    );
    assert_err(
        safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, first, part(@sig, 5, 7)), 'Invalid SLH-DSA signature',
    );

    account.verify_middle(fixture_tx::MSG, first, part(@sig, 2, 5), 5);
    account.verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, second, part(@sig, 5, 7));
    assert!(account.approved_until(TX_HASH) == EXECUTE_BEFORE);
}

// ---- two-transaction flow: lower, then upper merged with execution ----

#[test]
fn executes_from_outside_in_two_parts() {
    let account = setup();
    let token = ITokenDispatcher { contract_address: token_address() };
    let target = ITargetDispatcher { contract_address: target_address() };
    let sig = fixture_outside::sig();

    as_relayer(account);
    account.verify_lower(fixture_outside::MSG, lower(@sig), SPLIT);
    account.execute_from_outside(outside(), outside_checkpoint(), upper(@sig));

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
    let good = outside();
    as_relayer(account);

    // Missing part 1.
    assert_err(
        safe(account).execute_from_outside(good, from, upper(@sig)), 'Checkpoint not stored',
    );
    account.verify_lower(fixture_outside::MSG, lower(@sig), SPLIT);

    // Every field of the request is signed.
    let other = array![
        Call { to: target_address(), selector: selector!("set"), calldata: array![43].span() },
    ];
    for changed in array![
        OutsideExecution { calls: other.span(), ..good },
        OutsideExecution { refund: REFUND + 1, ..good },
        OutsideExecution { refund: 0, ..good },
        OutsideExecution { execute_after: 0, ..good },
        OutsideExecution { execute_before: EXECUTE_BEFORE + 1, ..good },
        OutsideExecution { caller: 0.try_into().unwrap(), ..good },
    ] {
        assert_err(
            safe(account).execute_from_outside(changed, from, upper(@sig)), 'Checkpoint not stored',
        );
    }
    assert_err(
        safe(account).execute_from_outside(OutsideExecution { nonce: 1, ..good }, from, upper(@sig)),
        'Wrong outside nonce',
    );
    assert_err(
        safe(account).execute_from_outside(good, from, flipped(upper(@sig), 9)),
        'Invalid SLH-DSA signature',
    );
    // An outside signature cannot be turned into a transaction approval.
    assert_err(
        safe(account).verify_upper(fixture_outside::MSG, relayer(), EXECUTE_BEFORE, REFUND, from, upper(@sig)),
        'Checkpoint not stored',
    );
    assert_eq!(target.get(), 0);

    account.execute_from_outside(good, from, upper(@sig));
    assert_eq!(target.get(), 42);

    // Replay: the nonce moved, and the old nonce is refused.
    account.verify_lower(fixture_outside::MSG, lower(@sig), SPLIT);
    assert_err(safe(account).execute_from_outside(good, from, upper(@sig)), 'Wrong outside nonce');
    assert_err(
        safe(account).execute_from_outside(OutsideExecution { nonce: 1, ..good }, from, upper(@sig)),
        'Checkpoint not stored',
    );
}

#[test]
#[feature("safe_dispatcher")]
fn outside_execution_is_bound_to_its_caller_and_window() {
    let account = setup();
    let target = ITargetDispatcher { contract_address: target_address() };
    let sig = fixture_outside::sig();
    let from = outside_checkpoint();
    account.verify_lower(fixture_outside::MSG, lower(@sig), SPLIT);

    // Someone who copies the last part cannot send it in the relayer's place.
    start_cheat_caller_address(account.contract_address, other_account_address());
    assert_err(safe(account).execute_from_outside(outside(), from, upper(@sig)), 'Wrong caller');

    as_relayer(account);
    start_cheat_block_timestamp_global(EXECUTE_AFTER - 1);
    assert_err(safe(account).execute_from_outside(outside(), from, upper(@sig)), 'Too early');
    start_cheat_block_timestamp_global(EXECUTE_BEFORE);
    assert_err(safe(account).execute_from_outside(outside(), from, upper(@sig)), 'Expired');
    assert_eq!(target.get(), 0);
    assert_eq!(account.get_outside_nonce(), 0);

    start_cheat_block_timestamp_global(EXECUTE_AFTER);
    account.execute_from_outside(outside(), from, upper(@sig));
    assert_eq!(target.get(), 42);
}

#[test]
#[feature("safe_dispatcher")]
fn a_transaction_signature_cannot_execute_from_outside() {
    let account = setup();
    let sig = fixture_tx::sig();
    as_relayer(account);
    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);
    assert_err(
        safe(account).execute_from_outside(outside(), tx_checkpoint(), upper(@sig)),
        'Checkpoint not stored',
    );
}

// ---- signed terms: refund and expiry ----

#[test]
#[feature("safe_dispatcher")]
fn the_terms_of_an_approval_are_signed() {
    let account = setup();
    let token = ITokenDispatcher { contract_address: token_address() };
    let sig = fixture_tx::sig();
    let from = tx_checkpoint();
    start_cheat_caller_address(account.contract_address, relayer());
    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);

    // A relayer cannot raise the refund or stretch the expiry.
    assert_err(
        safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND + 1, from, upper(@sig)),
        'Checkpoint not stored',
    );
    assert_err(
        safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE + 1, REFUND, from, upper(@sig)),
        'Checkpoint not stored',
    );
    // Nor open the approval to another sender.
    assert_err(
        safe(account)
            .verify_upper(TX_HASH, 0.try_into().unwrap(), EXECUTE_BEFORE, REFUND, from, upper(@sig)),
        'Checkpoint not stored',
    );
    assert_eq!(account.approved_until(TX_HASH), 0);
    assert_eq!(token.sent(account.contract_address), 0);
}

/// The relayer paid for the first part. Someone who copies the last part from the
/// mempool cannot send it first and take the refund.
#[test]
#[feature("safe_dispatcher")]
fn the_refund_cannot_be_sniped() {
    let account = setup();
    let token = ITokenDispatcher { contract_address: token_address() };
    let sig = fixture_tx::sig();
    let from = tx_checkpoint();
    let sniper = other_account_address();
    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);

    start_cheat_caller_address(account.contract_address, sniper);
    // The copied call names the relayer.
    assert_err(
        safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, from, upper(@sig)),
        'Wrong caller',
    );
    // Naming itself, or nobody, changes the message, which the key did not sign.
    for claimed in array![sniper, 0.try_into().unwrap()] {
        assert_err(
            safe(account).verify_upper(TX_HASH, claimed, EXECUTE_BEFORE, REFUND, from, upper(@sig)),
            'Checkpoint not stored',
        );
    }
    assert_eq!(account.approved_until(TX_HASH), 0);
    assert_eq!(token.received(sniper), 0);

    // The honest last part still goes through and is paid.
    as_relayer(account);
    account.verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, from, upper(@sig));
    assert_eq!(token.received(relayer()), REFUND);
}

#[test]
#[feature("safe_dispatcher")]
fn an_approval_expires() {
    let account = setup();
    let token = ITokenDispatcher { contract_address: token_address() };
    let sig = fixture_tx::sig();

    // A dead signature is not approved and earns no refund.
    start_cheat_caller_address(account.contract_address, relayer());
    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);
    start_cheat_block_timestamp_global(EXECUTE_BEFORE);
    assert_err(
        safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, tx_checkpoint(), upper(@sig)),
        'Approval expired',
    );
    assert_eq!(token.received(relayer()), 0);

    // Approved in time, the transaction is valid up to the expiry and not after.
    start_cheat_block_timestamp_global(EXECUTE_BEFORE - 1);
    account.verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, tx_checkpoint(), upper(@sig));
    as_transaction(TX_HASH);
    assert_eq!(account.__validate__(calls()), starknet::VALIDATED);
    start_cheat_block_timestamp_global(EXECUTE_BEFORE);
    assert_err(safe(account).__validate__(calls()), 'Approval expired');
}

/// The account used to store its refund and change it by self-call only, so a refund it
/// could not pay blocked every last part, including the one that would have lowered it.
#[test]
#[feature("safe_dispatcher")]
fn an_unpayable_refund_does_not_lock_the_account() {
    let account = setup_with_token("BrokeToken");
    let sig = fixture_tx::sig();
    start_cheat_caller_address(account.contract_address, relayer());
    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);
    assert_err(
        safe(account).verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, tx_checkpoint(), upper(@sig)),
        'Refund failed',
    );
    assert_eq!(account.approved_until(TX_HASH), 0);

    // The owner signs the same transaction again with a refund the account can pay.
    let free = fixture_tx_free::sig();
    account.verify_lower(fixture_tx_free::MSG, lower(@free), SPLIT);
    let from = checkpoint(fixture_tx_free::pk().span(), fixture_tx_free::MSG, @free);
    account.verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, 0, from, upper(@free));
    as_transaction(TX_HASH);
    assert_eq!(account.__validate__(calls()), starknet::VALIDATED);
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
