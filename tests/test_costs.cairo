//! Cost measurements. Each `cost_*` test differs from the `base_*` test of the same name
//! by exactly one contract call, so the difference is the cost of that call.
//! `scripts/measure.py` runs them and prints the differences.

use slh_dsa_plain_account::ISlhDsaPlainAccountDispatcherTrait;
use slh_dsa_plain_account::slh_dsa::{lower_sig_words, verify_lower, verify_middle};
use snforge_std::start_cheat_caller_address;
use crate::test_account::{
    EXECUTE_BEFORE, REFUND, SPLIT, TX_HASH, approve, as_relayer, as_transaction, calls, lower,
    outside, outside_checkpoint, part, relayer, setup, tx_checkpoint, upper,
};
use crate::{fixture_outside, fixture_tx};

fn run_lower(measure: bool) {
    let account = setup();
    let sig = fixture_tx::sig();
    let part = lower(@sig);
    if measure {
        account.verify_lower(fixture_tx::MSG, part, SPLIT);
    }
}

fn run_upper(measure: bool) {
    let account = setup();
    let sig = fixture_tx::sig();
    account.verify_lower(fixture_tx::MSG, lower(@sig), SPLIT);
    let from = tx_checkpoint();
    let part = upper(@sig);
    if measure {
        account.verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, from, part);
    }
}

fn run_validate(measure: bool) {
    let account = setup();
    approve(account);
    as_transaction(TX_HASH);
    let calls = calls();
    if measure {
        account.__validate__(calls);
    }
}

fn run_execute(measure: bool) {
    let account = setup();
    as_transaction(TX_HASH);
    start_cheat_caller_address(account.contract_address, 0.try_into().unwrap());
    let calls = calls();
    if measure {
        account.__execute__(calls);
    }
}

fn run_outside(measure: bool) {
    let account = setup();
    let sig = fixture_outside::sig();
    account.verify_lower(fixture_outside::MSG, lower(@sig), SPLIT);
    let from = outside_checkpoint();
    let part = upper(@sig);
    let outside = outside();
    as_relayer(account);
    if measure {
        account.execute_from_outside(outside, from, part);
    }
}

/// Three-way split at layers 2 and 5; `stage` is the part being measured.
fn run_three_way(stage: u32, measure: bool) {
    let account = setup();
    let sig = fixture_tx::sig();
    let pk = fixture_tx::pk().span();
    let lower = sig.span().slice(0, lower_sig_words(2));
    let first = verify_lower(pk, fixture_tx::MSG, lower, 2).unwrap();
    let second = verify_middle(pk, first, part(@sig, 2, 5), 5).unwrap();
    if stage == 1 {
        if measure {
            account.verify_lower(fixture_tx::MSG, lower, 2);
        }
        return;
    }
    account.verify_lower(fixture_tx::MSG, lower, 2);
    if stage == 2 {
        if measure {
            account.verify_middle(fixture_tx::MSG, first, part(@sig, 2, 5), 5);
        }
        return;
    }
    account.verify_middle(fixture_tx::MSG, first, part(@sig, 2, 5), 5);
    if measure {
        account.verify_upper(TX_HASH, relayer(), EXECUTE_BEFORE, REFUND, second, part(@sig, 5, 7));
    }
}

#[test]
fn base_lower() {
    run_lower(false);
}
#[test]
fn cost_lower() {
    run_lower(true);
}
#[test]
fn base_upper() {
    run_upper(false);
}
#[test]
fn cost_upper() {
    run_upper(true);
}
#[test]
fn base_validate() {
    run_validate(false);
}
#[test]
fn cost_validate() {
    run_validate(true);
}
#[test]
fn base_execute() {
    run_execute(false);
}
#[test]
fn cost_execute() {
    run_execute(true);
}
#[test]
fn base_outside() {
    run_outside(false);
}
#[test]
fn cost_outside() {
    run_outside(true);
}
#[test]
fn base_three_way_1() {
    run_three_way(1, false);
}
#[test]
fn cost_three_way_1() {
    run_three_way(1, true);
}
#[test]
fn base_three_way_2() {
    run_three_way(2, false);
}
#[test]
fn cost_three_way_2() {
    run_three_way(2, true);
}
#[test]
fn base_three_way_3() {
    run_three_way(3, false);
}
#[test]
fn cost_three_way_3() {
    run_three_way(3, true);
}
