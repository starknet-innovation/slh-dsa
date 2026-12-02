//! Test doubles: a call target that records what it was told, a token that records
//! transfers, and a token that refuses them.

#[starknet::interface]
pub trait ITarget<TState> {
    fn set(ref self: TState, value: felt252);
    fn get(self: @TState) -> felt252;
    fn last_caller(self: @TState) -> starknet::ContractAddress;
}

#[starknet::contract]
pub mod Target {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::{ContractAddress, get_caller_address};

    #[storage]
    struct Storage {
        value: felt252,
        caller: ContractAddress,
    }

    #[abi(embed_v0)]
    impl TargetImpl of super::ITarget<ContractState> {
        fn set(ref self: ContractState, value: felt252) {
            self.value.write(value);
            self.caller.write(get_caller_address());
        }
        fn get(self: @ContractState) -> felt252 {
            self.value.read()
        }
        fn last_caller(self: @ContractState) -> ContractAddress {
            self.caller.read()
        }
    }
}

#[starknet::interface]
pub trait IToken<TState> {
    fn transfer(ref self: TState, recipient: starknet::ContractAddress, amount: u256) -> bool;
    fn received(self: @TState, by: starknet::ContractAddress) -> u256;
    fn sent(self: @TState, by: starknet::ContractAddress) -> u256;
}

#[starknet::contract]
pub mod Token {
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess};
    use starknet::{ContractAddress, get_caller_address};

    #[storage]
    struct Storage {
        received: Map<ContractAddress, u256>,
        sent: Map<ContractAddress, u256>,
    }

    #[abi(embed_v0)]
    impl TokenImpl of super::IToken<ContractState> {
        fn transfer(ref self: ContractState, recipient: ContractAddress, amount: u256) -> bool {
            let from = get_caller_address();
            self.sent.write(from, self.sent.read(from) + amount);
            self.received.write(recipient, self.received.read(recipient) + amount);
            true
        }
        fn received(self: @ContractState, by: ContractAddress) -> u256 {
            self.received.read(by)
        }
        fn sent(self: @ContractState, by: ContractAddress) -> u256 {
            self.sent.read(by)
        }
    }
}

/// A fee token in which the account has no balance: every transfer is refused.
#[starknet::contract]
pub mod BrokeToken {
    use starknet::ContractAddress;

    #[storage]
    struct Storage {}

    #[external(v0)]
    fn transfer(ref self: ContractState, recipient: ContractAddress, amount: u256) -> bool {
        false
    }
}
