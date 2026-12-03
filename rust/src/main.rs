// SPDX-License-Identifier: MIT
//! The CLI, interface-compatible with script/leansphincs_layered_signer.py (every hex argument may carry 0x):
//!   sign <seed32> <msg32>              0x ‖ abi.encode(bytes32 pkSeed, bytes32 pkRoot, bytes sig)
//!   sign-key <keyfile> <msg32>         the same, with the key file's seed
//!   keygen <seed32>                    the public key root ‖ P
//!   keygen-file <keyfile>              a fresh key file (magic LS-LYKEY + 32-byte seed from the OS CSPRNG, 0600,
//!                                      never overwrites); prints its public key
//!   verify <pk32> <msg32> <sig7740>    true / false

use leansphincs_layered as ls;
use std::io::Write;
use std::process::ExitCode;

const KEY_FILE_MAGIC: &[u8; 8] = b"LS-LYKEY";
const USAGE: &str = "usage: leansphincs-layered sign <seed32> <msg32> | sign-key <keyfile> <msg32> | keygen <seed32> \
| keygen-file <keyfile> | verify <pk32> <msg32> <sig>";

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if s.len() % 2 != 0 {
        return Err("odd-length hex".into());
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())).collect()
}

fn read_key_file(path: &str) -> Result<Vec<u8>, String> {
    let data = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    if data.len() != 8 + ls::SEED_LEN || &data[..8] != KEY_FILE_MAGIC {
        return Err(format!("{path}: not a leanSphincs-layered key file (magic LS-LYKEY)"));
    }
    Ok(data[8..].to_vec())
}

fn write_key_file(path: &str) -> Result<Vec<u8>, String> {
    use std::fs::OpenOptions;
    let mut seed = vec![0u8; ls::SEED_LEN];
    getrandom::getrandom(&mut seed).map_err(|e| e.to_string())?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| format!("{path}: {e}"))?;
    f.write_all(KEY_FILE_MAGIC).and_then(|_| f.write_all(&seed)).map_err(|e| e.to_string())?;
    Ok(seed)
}

fn run(args: &[String]) -> Result<String, String> {
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match a.as_slice() {
        [cmd @ ("sign" | "sign-key"), seed, msg] => {
            let seed0 = if *cmd == "sign-key" { read_key_file(seed)? } else { unhex(seed)? };
            let s = ls::Signer::from_seed(&seed0).map_err(|e| e.to_string())?;
            let sig = s.sign(&unhex(msg)?).map_err(|e| e.to_string())?;
            let (pk_seed, pk_root) = s.key_words();
            Ok(hex(&ls::abi_encode_sign_output(&pk_seed, &pk_root, &sig)))
        }
        ["keygen", seed] => Ok(hex(&ls::key_gen(&unhex(seed)?).map_err(|e| e.to_string())?)),
        ["keygen-file", path] => Ok(hex(&ls::key_gen(&write_key_file(path)?).map_err(|e| e.to_string())?)),
        ["verify", pk, msg, sig] => {
            let ok = ls::verify(&unhex(pk)?, &unhex(msg)?, &unhex(sig)?).map_err(|e| e.to_string())?;
            Ok(if ok { "true" } else { "false" }.into())
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}
