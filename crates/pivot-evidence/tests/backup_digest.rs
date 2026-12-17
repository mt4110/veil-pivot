//! Verify the five known byte strings independently of the future storage layer.
#![cfg(feature = "host")]

#[test]
fn backup_digest_vectors() -> Result<(), Box<dyn std::error::Error>> {
    use pivot_evidence::reconcile::sha256;

    let fixtures: [[&str; 3]; 5] =
        serde_json::from_str(include_str!("../../../tests/golden/backup-sha256.json"))?;
    for ([key, version, digest], expected) in fixtures.into_iter().zip([
        ("o0", "original"),
        ("o1", "original"),
        ("o2", "original"),
        ("o1", "alternate"),
        ("o2", "alternate"),
    ]) {
        assert_eq!((key, version), expected);
        let input = format!("veil-pivot/v1/{key}/{version}\n");
        assert_eq!(digest.len(), 64);
        for (index, byte) in sha256(input.as_bytes()).iter().enumerate() {
            let pos = index * 2;
            assert_eq!(*byte, u8::from_str_radix(&digest[pos..pos + 2], 16)?);
        }
    }
    Ok(())
}
