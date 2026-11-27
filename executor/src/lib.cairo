//! Keyless sender account for the two SNIP-36 virtual transactions of the split
//! SLH-DSA verification.
//!
//! Experimental and unaudited.
//!
//! A virtual transaction needs a sender account, but nothing about the sender needs to
//! be secret: the signature being verified is public data and the verifier contract
//! decides what is attested. This account therefore holds no key and checks no
//! signature. It is permissionless by design: anyone may use it as the sender of a
//! virtual transaction.
//!
//! What it does enforce is that it can only ever be used that way:
//! - exactly one call, to the configured verifier, to `attest_lower`, `attest_middle` or `attest_upper`;
//! - a zero tip and a zero price on every resource bound, so it cannot pay for a real
//!   transaction. It should hold no funds in any case.
//!
//! There is no chain restriction; the same class works on mainnet and Sepolia.

use starknet::ContractAddress;
use starknet::account::Call;

#[starknet::interface]
pub trait ISlhDsaVirtualExecutor<TState> {
    fn __validate__(self: @TState, calls: Array<Call>) -> felt252;
    fn __execute__(self: @TState, calls: Array<Call>) -> Array<Span<felt252>>;
    fn get_verifier(self: @TState) -> ContractAddress;
}

#[starknet::contract(account)]
pub mod SlhDsaVirtualExecutor {
    use core::num::traits::Zero;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::syscalls::call_contract_syscall;
    use starknet::{ContractAddress, SyscallResultTrait, get_caller_address, get_tx_info};

    #[storage]
    struct Storage {
        verifier: ContractAddress,
    }

    #[constructor]
    fn constructor(ref self: ContractState, verifier: ContractAddress) {
        assert(!verifier.is_zero(), 'Zero verifier');
        self.verifier.write(verifier);
    }

    /// Checks the shape of the transaction. It looks at the call's target and selector
    /// only, never at its calldata.
    fn check(self: @ContractState, calls: Span<Call>) {
        assert(calls.len() == 1, 'One call only');
        let call = calls.at(0);
        assert(*call.to == self.verifier.read(), 'Verifier only');
        let selector = *call.selector;
        assert(
            selector == selector!("attest_lower")
                || selector == selector!("attest_middle")
                || selector == selector!("attest_upper"),
            'Attestation calls only',
        );
        let info = get_tx_info().unbox();
        assert(info.tip == 0, 'No fee tip');
        for bound in info.resource_bounds {
            assert(*bound.max_price_per_unit == 0, 'Virtual execution only');
        }
    }

    #[abi(embed_v0)]
    impl Executor of super::ISlhDsaVirtualExecutor<ContractState> {
        fn __validate__(self: @ContractState, calls: Array<Call>) -> felt252 {
            check(self, calls.span());
            starknet::VALIDATED
        }

        fn __execute__(self: @ContractState, calls: Array<Call>) -> Array<Span<felt252>> {
            assert(get_caller_address().is_zero(), 'Direct transactions only');
            let calls = calls.span();
            check(self, calls);
            let call = calls.at(0);
            array![call_contract_syscall(*call.to, *call.selector, *call.calldata).unwrap_syscall()]
        }

        fn get_verifier(self: @ContractState) -> ContractAddress {
            self.verifier.read()
        }
    }
}
