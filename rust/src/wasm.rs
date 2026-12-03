// SPDX-License-Identifier: MIT
//! wasm-bindgen exports (feature `wasm`). Build:
//!   cargo build --release --target wasm32-unknown-unknown --no-default-features --features wasm
//!   wasm-bindgen --target web target/wasm32-unknown-unknown/release/leansphincs_layered.wasm --out-dir pkg

use wasm_bindgen::prelude::*;

fn js(e: crate::Error) -> JsError {
    JsError::new(&e.to_string())
}

/// A key held in WASM memory. Construction builds the top tree once; `sign` then costs ~165 K hashes.
#[wasm_bindgen]
pub struct LeanSphincsSigner(crate::Signer);

#[wasm_bindgen]
impl LeanSphincsSigner {
    /// From the 32-byte seed S_0 (EthLib's keyGen). Keep the seed secret: it is the whole private key.
    #[wasm_bindgen(constructor)]
    pub fn new(seed: &[u8]) -> Result<LeanSphincsSigner, JsError> {
        crate::Signer::from_seed(seed).map(LeanSphincsSigner).map_err(js)
    }

    /// root ‖ P (32 bytes).
    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.0.public_key().to_vec()
    }

    /// pkSeed = P ‖ 0^16, the verifier's first key word.
    #[wasm_bindgen(js_name = pkSeed)]
    pub fn pk_seed(&self) -> Vec<u8> {
        self.0.key_words().0.to_vec()
    }

    /// pkRoot = root ‖ 0^16, the verifier's second key word.
    #[wasm_bindgen(js_name = pkRoot)]
    pub fn pk_root(&self) -> Vec<u8> {
        self.0.key_words().1.to_vec()
    }

    /// The 7,740-byte signature of a 32-byte message.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0.sign(message).map_err(js)
    }
}

/// root ‖ P of a 32-byte seed.
#[wasm_bindgen(js_name = keyGen)]
pub fn key_gen(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::key_gen(seed).map(|pk| pk.to_vec()).map_err(js)
}

/// The verdict on a 32-byte public key root ‖ P, a 32-byte message and a 7,740-byte signature.
#[wasm_bindgen]
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, JsError> {
    crate::verify(public_key, message, signature).map_err(js)
}
