use witness::digest;

#[test]
fn fixed_digest_vectors() {
    // The format document is the single source for fixed, independently checkable vectors.
    let documented = include_str!("../../docs/format.md");
    let vector = |input: &str| {
        documented
            .lines()
            .find(|line| line.starts_with(&format!("| {input} |")))
            .unwrap()
            .split('`')
            .nth_back(1)
            .unwrap()
    };
    assert_eq!(
        digest::sha256(&digest::members(vec![], false).unwrap()),
        vector("empty")
    );
    let ids = vec!["b".into(), "a".into(), "b".into()];
    assert_eq!(digest::members(ids, false).unwrap(), b"a\nb\n");
    assert_eq!(digest::sha256(b"a\nb\n"), vector("b,a,b"));
    assert_eq!(
        digest::members(
            vec!["Acme/Z".into(), "acme/z".into(), "ACME/A".into()],
            true
        )
        .unwrap(),
        b"acme/a\nacme/z\n"
    );
    assert!(digest::members(vec!["a\nb".into()], false).is_err());
}
