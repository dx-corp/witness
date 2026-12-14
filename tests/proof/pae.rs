use witness::dsse;

#[test]
fn pae_spec_and_utf8_lengths() {
    assert_eq!(dsse::pae("", b""), b"DSSEv1 0  0 ");
    assert_eq!(
        dsse::pae("http://example.com/HelloWorld", b"hello world"),
        b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    );
    assert_eq!(dsse::pae("x", "é".as_bytes()), "DSSEv1 1 x 2 é".as_bytes());
}
