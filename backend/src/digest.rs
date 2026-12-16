//! Incremental commutative checkpoint digest over the live item set.
//!
//! `digest = sum(H128(item_id || version)) mod 2^128` over every live
//! (non-deleted) item. Modular addition is commutative and incremental: a put
//! subtracts the old item term and adds the new one, a delete subtracts the old
//! term. The cost is O(1) per write.
//!
//! This digest detects transport corruption, missed or reordered pages, client
//! divergence and accidental rollback. It is not adversarial protection
//! against a malicious server that lies consistently; that is what the opaque
//! client-generated checkpoint MAC is for.

use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const DIGEST_LEN: usize = 16;

pub fn zero_digest() -> [u8; DIGEST_LEN] {
    [0u8; DIGEST_LEN]
}

pub fn item_term(item_id: &Uuid, version: i64) -> [u8; DIGEST_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(b"NPSDigest1");
    hasher.update(item_id.as_bytes());
    hasher.update((version as u64).to_be_bytes());
    let digest = hasher.finalize();
    let mut term = [0u8; DIGEST_LEN];
    term.copy_from_slice(&digest[..DIGEST_LEN]);
    term
}

fn to_u128(bytes: &[u8; DIGEST_LEN]) -> u128 {
    u128::from_be_bytes(*bytes)
}

pub fn digest_add(accumulator: &mut [u8; DIGEST_LEN], term: &[u8; DIGEST_LEN]) {
    let sum = to_u128(accumulator).wrapping_add(to_u128(term));
    *accumulator = sum.to_be_bytes();
}

pub fn digest_sub(accumulator: &mut [u8; DIGEST_LEN], term: &[u8; DIGEST_LEN]) {
    let diff = to_u128(accumulator).wrapping_sub(to_u128(term));
    *accumulator = diff.to_be_bytes();
}

pub fn digest_hex(digest: &[u8; DIGEST_LEN]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(DIGEST_LEN * 2);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn apply_put(
    accumulator: &mut [u8; DIGEST_LEN],
    item_id: &Uuid,
    old_version: Option<i64>,
    new_version: i64,
) {
    if let Some(old) = old_version {
        digest_sub(accumulator, &item_term(item_id, old));
    }
    digest_add(accumulator, &item_term(item_id, new_version));
}

pub fn apply_delete(
    accumulator: &mut [u8; DIGEST_LEN],
    item_id: &Uuid,
    old_version: i64,
) {
    digest_sub(accumulator, &item_term(item_id, old_version));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_is_order_independent_and_incremental() {
        let first = Uuid::from_u128(1);
        let second = Uuid::from_u128(2);
        let mut forward = zero_digest();
        digest_add(&mut forward, &item_term(&first, 1));
        digest_add(&mut forward, &item_term(&second, 1));

        let mut reverse = zero_digest();
        digest_add(&mut reverse, &item_term(&second, 1));
        digest_add(&mut reverse, &item_term(&first, 1));
        assert_eq!(forward, reverse);

        // Update first 1 -> 2
        apply_put(&mut forward, &first, Some(1), 2);
        let mut direct = zero_digest();
        digest_add(&mut direct, &item_term(&first, 2));
        digest_add(&mut direct, &item_term(&second, 1));
        assert_eq!(forward, direct);

        // Delete second
        apply_delete(&mut forward, &second, 1);
        let mut only_first = zero_digest();
        digest_add(&mut only_first, &item_term(&first, 2));
        assert_eq!(forward, only_first);
    }

    #[test]
    fn digest_hex_is_lowercase_fixed_width() {
        let hex = digest_hex(&zero_digest());
        assert_eq!(hex, "0".repeat(32));
        let mut nonzero = zero_digest();
        nonzero[0] = 0xab;
        assert!(digest_hex(&nonzero).starts_with("ab"));
    }
}
