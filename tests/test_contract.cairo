use slh_dsa_snip36::fixture;
use slh_dsa_snip36::verifier::{
    ATTESTATION_TO, ISlhDsaVerifierDispatcher, ISlhDsaVerifierDispatcherTrait, pk_hash,
};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, MessageToL1, MessageToL1SpyAssertionsTrait, declare,
    spy_messages_to_l1,
};

fn deploy() -> ISlhDsaVerifierDispatcher {
    let class = declare("SlhDsaVerifier").unwrap().contract_class();
    let (contract_address, _) = class.deploy(@array![]).unwrap();
    ISlhDsaVerifierDispatcher { contract_address }
}

#[test]
fn attest_emits_one_message() {
    let verifier = deploy();
    let mut spy = spy_messages_to_l1();
    verifier.attest(fixture::pk().span(), fixture::MSG, fixture::sig().span());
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
fn baseline_deploy_only() {
    // Same setup and inputs without the call, to subtract from the test above.
    deploy();
    assert!(fixture::pk().len() == 8 && fixture::sig().len() == 1964);
}

#[test]
#[should_panic(expected: 'Invalid SLH-DSA signature')]
fn attest_rejects_other_message() {
    deploy().attest(fixture::pk().span(), fixture::MSG + 1, fixture::sig().span());
}
