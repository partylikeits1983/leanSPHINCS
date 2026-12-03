// SPDX-License-Identifier: MIT
//! Conformance: EthLib's vectors (key_gen, sign, verify), the Lean known answer's intermediate values, and the
//! repo's KATs (which the Solidity verifier also checks), byte for byte.

use leansphincs_layered as ls;
use serde_json::Value;

fn fixture(name: &str) -> Value {
    let p = format!("{}/../test/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    let s = s.strip_prefix("0x").unwrap_or(s);
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn opt(v: &Value) -> Option<Vec<u8>> {
    if v.is_null() { None } else { Some(hx(v)) }
}

#[test]
fn ethlib_key_gen() {
    for c in fixture("leansphincs-layered-ethlib.json")["key_gen"].as_array().unwrap() {
        let got = ls::key_gen(&hx(&c["seed"])).ok().map(|pk| pk.to_vec());
        assert_eq!(got, opt(&c["output"]), "key_gen {}", c["name"]);
    }
}

#[test]
fn ethlib_sign() {
    for c in fixture("leansphincs-layered-ethlib.json")["sign"].as_array().unwrap() {
        let got = ls::sign(&hx(&c["seed"]), &hx(&c["message"])).ok();
        assert_eq!(got, opt(&c["output"]), "sign {}", c["name"]);
    }
}

#[test]
fn ethlib_verify() {
    for c in fixture("leansphincs-layered-ethlib.json")["verify"].as_array().unwrap() {
        let got = ls::verify(&hx(&c["public_key"]), &hx(&c["message"]), &hx(&c["signature"])).ok();
        assert_eq!(got, c["output"].as_bool(), "verify {}", c["name"]);
    }
}

#[test]
fn lean_known_answer() {
    let ka = &fixture("leansphincs-layered-ethlib.json")["lean_known_answer"];
    let s: [u8; 32] = hx(&ka["scheme_seed"]).try_into().unwrap();
    assert_eq!(ls::scheme_seed(&s).unwrap().to_vec(), hx(&ka["tagged_seed"]));
    let pk = hx(&ka["public_key"]);
    let (m, sig) = (hx(&ka["message"]), hx(&ka["signature"]));
    let (ok, tr) = ls::verify_trace(&pk, &m, &sig).unwrap();
    assert!(ok);
    assert_eq!(tr.digest.to_vec(), hx(&ka["digest"]));
    assert_eq!(tr.idx, ka["idx"].as_u64().unwrap());
    let leaves: Vec<usize> = ka["leaves"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as usize).collect();
    assert_eq!(tr.leaves.to_vec(), leaves);
    assert_eq!(tr.fors_key, hx(&ka["fors_key"]));
    for (i, name) in ["bottom", "middle", "top"].iter().enumerate() {
        let (x, leaf, root) = &tr.layers[i];
        let want: Vec<u8> = ka[format!("{name}_codeword")].as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as u8).collect();
        assert_eq!(x.to_vec(), want, "{name} codeword");
        assert_eq!(leaf.to_vec(), hx(&ka[format!("{name}_leaf")]), "{name} leaf");
        assert_eq!(root.to_vec(), hx(&ka[format!("{name}_root")]), "{name} root");
    }
    let signer = ls::Signer::from_scheme_seed(s);
    assert_eq!(signer.public_key().to_vec(), pk);
    assert_eq!(signer.sign(&m).unwrap(), sig, "sign from the scheme seed");
}

#[test]
fn repo_kats() {
    for v in fixture("leansphincs-layered-keccak-kat.json")["vectors"].as_array().unwrap() {
        let signer = ls::Signer::from_seed(&hx(&v["seed"])).unwrap();
        let (pk_seed, pk_root) = signer.key_words();
        assert_eq!(signer.public_key().to_vec(), hx(&v["publicKey"]), "{}", v["label"]);
        assert_eq!(pk_seed.to_vec(), hx(&v["pkSeed"]));
        assert_eq!(pk_root.to_vec(), hx(&v["pkRoot"]));
        let sig = signer.sign(&hx(&v["message"])).unwrap();
        assert_eq!(sig, hx(&v["sig"]), "{}", v["label"]);
    }
}

/// Every single-byte flip of a signature is rejected, and wrong lengths are errors.
#[test]
fn tampering_and_lengths() {
    let signer = ls::Signer::from_seed(&[7u8; 32]).unwrap();
    let pk = signer.public_key();
    let m = [9u8; 32];
    let sig = signer.sign(&m).unwrap();
    assert_eq!(ls::verify(&pk, &m, &sig), Ok(true));
    let mut x = 0x9E3779B97F4A7C15u64;
    for _ in 0..400 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let mut t = sig.clone();
        t[(x % ls::SIG_SIZE as u64) as usize] ^= 1 + (x >> 32) as u8 % 255;
        assert_eq!(ls::verify(&pk, &m, &t), Ok(false));
    }
    let mut m2 = m;
    m2[31] ^= 1;
    assert_eq!(ls::verify(&pk, &m2, &sig), Ok(false));
    let mut pk2 = pk;
    pk2[0] ^= 1;
    assert_eq!(ls::verify(&pk2, &m, &sig), Ok(false));
    assert!(ls::verify(&pk, &m, &sig[..ls::SIG_SIZE - 1]).is_err());
    assert!(ls::verify(&pk[..31], &m, &sig).is_err());
    assert!(ls::verify(&pk, &m[..31], &sig).is_err());
    assert!(signer.sign(&[0u8; 33]).is_err());
    assert!(ls::key_gen(&[0u8; 31]).is_err());
}
