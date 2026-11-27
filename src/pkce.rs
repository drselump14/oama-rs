//! PKCE (Proof Key for Code Exchange), RFC 7636.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::Rng;
use sha2::{Digest, Sha256};

const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~";
const MAX_LEN: usize = 128;
const MIN_LEN: usize = 43;

pub struct Pkce {
    pub code_verifier: String,
    pub code_challenge: String,
    pub code_challenge_method: &'static str,
}

pub fn generate_verifier(len: usize) -> String {
    let mut rng = rand::rngs::OsRng;
    (0..len).map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char).collect()
}

pub fn make_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub fn generate() -> Pkce {
    let len = rand::rngs::OsRng.gen_range((MAX_LEN * 7).div_ceil(10)..=MAX_LEN).max(MIN_LEN);
    let v = generate_verifier(len);
    Pkce { code_challenge: make_challenge(&v), code_verifier: v, code_challenge_method: "S256" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7636_appendix_b() {
        assert_eq!(
            make_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn verifier_bounds() {
        for _ in 0..50 {
            let p = generate();
            assert!((MIN_LEN..=MAX_LEN).contains(&p.code_verifier.len()));
        }
    }
}
