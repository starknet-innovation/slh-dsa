use slh_dsa_snip36::fixture;
use slh_dsa_snip36::slh_dsa::verify;

#[test]
fn accepts_openssl_signature() {
    assert!(verify(fixture::pk().span(), fixture::MSG, fixture::sig().span()));
}

#[test]
fn baseline_inputs_only() {
    // Builds the same inputs without verifying, to subtract from the test above.
    assert!(fixture::pk().len() == 8 && fixture::sig().len() == 1964);
}

#[test]
fn rejects_other_message() {
    assert!(!verify(fixture::pk().span(), fixture::MSG + 1, fixture::sig().span()));
}

fn with_word_changed(words: Array<u32>, position: u32) -> Array<u32> {
    let mut out = array![];
    let mut i = 0;
    for word in words {
        out.append(if i == position {
            word ^ 1
        } else {
            word
        });
        i += 1;
    }
    out
}

#[test]
fn rejects_tampered_signature() {
    // One word from each part: R, FORS, the first WOTS chain, the last authentication path.
    for position in [0_u32, 100, 740, 1963].span() {
        let sig = with_word_changed(fixture::sig(), *position);
        assert!(!verify(fixture::pk().span(), fixture::MSG, sig.span()));
    }
}

#[test]
fn rejects_other_key() {
    let pk = with_word_changed(fixture::pk(), 7);
    assert!(!verify(pk.span(), fixture::MSG, fixture::sig().span()));
}

#[test]
fn rejects_wrong_length() {
    let mut sig = fixture::sig();
    sig.append(0);
    assert!(!verify(fixture::pk().span(), fixture::MSG, sig.span()));
}
