use core::num::traits::Zero;
use slh_dsa_virtual_executor::{
    ISlhDsaVirtualExecutorDispatcher, ISlhDsaVirtualExecutorDispatcherTrait,
};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_caller_address,
    start_cheat_resource_bounds, start_cheat_tip,
};
use starknet::account::Call;
use starknet::{ContractAddress, ResourcesBounds};

#[derive(Copy, Drop, Serde, PartialEq)]
pub struct Node {
    pub a: u32,
    pub b: u32,
    pub c: u32,
    pub d: u32,
}

#[derive(Copy, Drop, Serde, PartialEq)]
pub struct Checkpoint {
    pub layer: u32,
    pub tree: u64,
    pub leaf: u32,
    pub node: Node,
}

#[starknet::interface]
trait IMockVerifier<TState> {
    fn attest_lower(ref self: TState, pk: Span<u32>, msg: felt252, sig: Span<u32>, split: u32);
    fn attest_upper(
        ref self: TState, pk: Span<u32>, msg: felt252, from: Checkpoint, sig: Span<u32>,
    );
    fn other(ref self: TState);
    fn last(self: @TState) -> felt252;
}

/// Stands in for the split verifier: same entry points, records what reached it.
#[starknet::contract]
mod MockVerifier {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use super::Checkpoint;

    #[storage]
    struct Storage {
        last: felt252,
    }

    #[abi(embed_v0)]
    impl Mock of super::IMockVerifier<ContractState> {
        fn attest_lower(
            ref self: ContractState, pk: Span<u32>, msg: felt252, sig: Span<u32>, split: u32,
        ) {
            self.last.write(msg + pk.len().into() + sig.len().into() * 0x10000 + split.into());
        }

        fn attest_upper(
            ref self: ContractState, pk: Span<u32>, msg: felt252, from: Checkpoint, sig: Span<u32>,
        ) {
            self
                .last
                .write(
                    msg
                        + pk.len().into()
                        + sig.len().into() * 0x10000
                        + from.layer.into()
                        + from.node.d.into(),
                );
        }

        fn other(ref self: ContractState) {
            self.last.write('other');
        }

        fn last(self: @ContractState) -> felt252 {
            self.last.read()
        }
    }
}

const MSG: felt252 = 0x1000000000000;

fn deploy() -> (ISlhDsaVirtualExecutorDispatcher, IMockVerifierDispatcher) {
    let mock = declare("MockVerifier").unwrap().contract_class();
    let (verifier, _) = mock.deploy(@array![]).unwrap();
    let class = declare("SlhDsaVirtualExecutor").unwrap().contract_class();
    let (executor, _) = class.deploy(@array![verifier.into()]).unwrap();
    (
        ISlhDsaVirtualExecutorDispatcher { contract_address: executor },
        IMockVerifierDispatcher { contract_address: verifier },
    )
}

fn words(count: u32) -> Array<u32> {
    let mut out = array![];
    for i in 0..count {
        out.append(i);
    }
    out
}

/// Calldata of `attest_lower` at split 3: 8 key words and 1,260 signature words.
fn lower_calldata() -> Array<felt252> {
    let mut data = array![];
    words(8).span().serialize(ref data);
    MSG.serialize(ref data);
    words(1260).span().serialize(ref data);
    3_u32.serialize(ref data);
    data
}

fn upper_calldata() -> Array<felt252> {
    let mut data = array![];
    words(8).span().serialize(ref data);
    MSG.serialize(ref data);
    Checkpoint { layer: 3, tree: 7, leaf: 5, node: Node { a: 1, b: 2, c: 3, d: 4 } }
        .serialize(ref data);
    words(704).span().serialize(ref data);
    data
}

fn call(to: ContractAddress, selector: felt252, calldata: Array<felt252>) -> Call {
    Call { to, selector, calldata: calldata.span() }
}

fn bounds(price: u128) -> Span<ResourcesBounds> {
    array![
        ResourcesBounds { resource: 'L1_GAS', max_amount: 0, max_price_per_unit: 0 },
        ResourcesBounds { resource: 'L2_GAS', max_amount: 1110000000, max_price_per_unit: price },
        ResourcesBounds { resource: 'L1_DATA', max_amount: 0, max_price_per_unit: 0 },
    ]
        .span()
}

#[test]
fn constructor_stores_the_verifier() {
    let (executor, verifier) = deploy();
    assert!(executor.get_verifier() == verifier.contract_address);
}

#[test]
fn constructor_rejects_a_zero_verifier() {
    let class = declare("SlhDsaVirtualExecutor").unwrap().contract_class();
    assert!(class.deploy(@array![0]).is_err());
}

#[test]
fn validate_accepts_attest_lower() {
    let (executor, verifier) = deploy();
    start_cheat_resource_bounds(executor.contract_address, bounds(0));
    let calls = array![
        call(verifier.contract_address, selector!("attest_lower"), lower_calldata()),
    ];
    assert!(executor.__validate__(calls) == starknet::VALIDATED);
}

#[test]
fn validate_accepts_attest_upper() {
    let (executor, verifier) = deploy();
    start_cheat_resource_bounds(executor.contract_address, bounds(0));
    let calls = array![
        call(verifier.contract_address, selector!("attest_upper"), upper_calldata()),
    ];
    assert!(executor.__validate__(calls) == starknet::VALIDATED);
}

#[test]
fn baseline_validate() {
    // Same setup and calldata as `validate_accepts_attest_lower`, without the call.
    let (executor, verifier) = deploy();
    start_cheat_resource_bounds(executor.contract_address, bounds(0));
    let calls = array![
        call(verifier.contract_address, selector!("attest_lower"), lower_calldata()),
    ];
    assert!(calls.len() == 1);
}

#[test]
#[should_panic(expected: 'One call only')]
fn validate_rejects_two_calls() {
    let (executor, verifier) = deploy();
    let one = call(verifier.contract_address, selector!("attest_lower"), array![]);
    executor.__validate__(array![one, one]);
}

#[test]
#[should_panic(expected: 'One call only')]
fn validate_rejects_no_call() {
    let (executor, _) = deploy();
    executor.__validate__(array![]);
}

#[test]
#[should_panic(expected: 'Verifier only')]
fn validate_rejects_another_contract() {
    let (executor, _) = deploy();
    let elsewhere: ContractAddress = 0x1234.try_into().unwrap();
    executor.__validate__(array![call(elsewhere, selector!("attest_lower"), array![])]);
}

#[test]
#[should_panic(expected: 'Attestation calls only')]
fn validate_rejects_another_selector() {
    let (executor, verifier) = deploy();
    executor.__validate__(array![call(verifier.contract_address, selector!("other"), array![])]);
}

#[test]
#[should_panic(expected: 'Virtual execution only')]
fn validate_rejects_a_price() {
    let (executor, verifier) = deploy();
    start_cheat_resource_bounds(executor.contract_address, bounds(1));
    executor
        .__validate__(
            array![call(verifier.contract_address, selector!("attest_lower"), array![])],
        );
}

#[test]
#[should_panic(expected: 'No fee tip')]
fn validate_rejects_a_tip() {
    let (executor, verifier) = deploy();
    start_cheat_tip(executor.contract_address, 1);
    executor
        .__validate__(
            array![call(verifier.contract_address, selector!("attest_lower"), array![])],
        );
}

#[test]
#[should_panic(expected: 'Direct transactions only')]
fn execute_rejects_a_contract_caller() {
    let (executor, verifier) = deploy();
    executor
        .__execute__(
            array![call(verifier.contract_address, selector!("attest_lower"), lower_calldata())],
        );
}

#[test]
#[should_panic(expected: 'Attestation calls only')]
fn execute_checks_the_call_too() {
    let (executor, verifier) = deploy();
    start_cheat_caller_address(executor.contract_address, Zero::zero());
    executor.__execute__(array![call(verifier.contract_address, selector!("other"), array![])]);
}

#[test]
#[should_panic(expected: 'Virtual execution only')]
fn execute_rejects_a_price() {
    let (executor, verifier) = deploy();
    start_cheat_caller_address(executor.contract_address, Zero::zero());
    start_cheat_resource_bounds(executor.contract_address, bounds(1));
    executor
        .__execute__(
            array![call(verifier.contract_address, selector!("attest_lower"), lower_calldata())],
        );
}

#[test]
fn execute_forwards_attest_lower() {
    let (executor, verifier) = deploy();
    start_cheat_caller_address(executor.contract_address, Zero::zero());
    start_cheat_resource_bounds(executor.contract_address, bounds(0));
    let results = executor
        .__execute__(
            array![call(verifier.contract_address, selector!("attest_lower"), lower_calldata())],
        );
    assert!(results.len() == 1);
    assert!(verifier.last() == MSG + 8 + 1260 * 0x10000 + 3);
}

#[test]
fn execute_forwards_attest_upper() {
    let (executor, verifier) = deploy();
    start_cheat_caller_address(executor.contract_address, Zero::zero());
    start_cheat_resource_bounds(executor.contract_address, bounds(0));
    executor
        .__execute__(
            array![call(verifier.contract_address, selector!("attest_upper"), upper_calldata())],
        );
    assert!(verifier.last() == MSG + 8 + 704 * 0x10000 + 3 + 4);
}
