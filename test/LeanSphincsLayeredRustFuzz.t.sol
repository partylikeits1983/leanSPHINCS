// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {LeanSphincsLayeredAsm} from "../src/LeanSphincsLayeredAsm.sol";
import {Integrator} from "./LeanSphincsLayeredLibTest.t.sol";
import {LeanSphincsLayeredSpec as Spec} from "../spec/LeanSphincsLayeredSpec.sol";

/// @notice Fuzzing with fresh keys and messages: the Rust signer (rust/, ~0.05 s per key and signature) signs
///         under fuzzed seeds and messages over FFI, and the on-chain verifier, the inline library, the
///         executable spec and the Rust verifier must agree on every signature and every tampered one.
///         Build the signer first: `cargo build --release --manifest-path rust/Cargo.toml`. Without it these
///         tests skip, unless RUST_SIGNER_REQUIRED=true (CI), where they fail.
contract LeanSphincsLayeredRustFuzz is Test {
    string constant BIN = "rust/target/release/leansphincs-layered";
    string constant PY = "script/leansphincs_layered_signer.py";
    uint256 constant SIG_LEN = 7740;
    uint256 constant VERIFY_GAS_MAX = 75_900; // as LeanSphincsLayeredTest

    LeanSphincsLayeredAsm verifier;
    Integrator integrator;

    function setUp() public {
        verifier = new LeanSphincsLayeredAsm();
        integrator = new Integrator();
        if (!vm.exists(BIN)) {
            require(!vm.envOr("RUST_SIGNER_REQUIRED", false), "Rust signer not built (cargo build --release)");
            vm.skip(true);
        }
    }

    function _sign(bytes32 seed, bytes32 m) internal returns (bytes32 pkSeed, bytes32 pkRoot, bytes memory sig) {
        string[] memory a = new string[](4);
        (a[0], a[1], a[2], a[3]) = (BIN, "sign", vm.toString(seed), vm.toString(m));
        (pkSeed, pkRoot, sig) = abi.decode(vm.ffi(a), (bytes32, bytes32, bytes));
        assertEq(sig.length, SIG_LEN);
        assertEq(uint256(pkSeed) & type(uint128).max, 0, "pkSeed is high-aligned");
        assertEq(uint256(pkRoot) & type(uint128).max, 0, "pkRoot is high-aligned");
    }

    /// The Rust verifier's verdict (`verify root ‖ P, m, sig`).
    function _rustVerify(bytes32 pkSeed, bytes32 pkRoot, bytes32 m, bytes memory sig) internal returns (bool) {
        string[] memory a = new string[](5);
        bytes memory pk = abi.encodePacked(bytes16(pkRoot), bytes16(pkSeed));
        (a[0], a[1], a[2], a[3], a[4]) = (BIN, "verify", vm.toString(pk), vm.toString(m), vm.toString(sig));
        bytes memory out = vm.ffi(a);
        if (keccak256(out) == keccak256("true")) return true;
        assertEq(string(out), "false", "Rust verify output");
        return false;
    }

    /// A fresh key and message: the verifier and the library accept, within the gas ceiling.
    /// forge-config: default.fuzz.runs = 256
    function testFuzz_RustSignatureVerifies(bytes32 seed, bytes32 m) public {
        (bytes32 pkSeed, bytes32 pkRoot, bytes memory sig) = _sign(seed, m);
        assertTrue(verifier.verify(pkSeed, pkRoot, m, sig), "verifier");
        assertLe(vm.lastCallGas().gasTotalUsed, VERIFY_GAS_MAX, "gas ceiling");
        assertTrue(integrator.viaLib(pkSeed, pkRoot, m, sig), "library");
    }

    /// A fresh signature with one byte changed: rejected (false, not a revert) by the verifier, the library
    /// and the Rust verifier alike.
    /// forge-config: default.fuzz.runs = 256
    function testFuzz_RustTamperedRejected(bytes32 seed, bytes32 m, uint256 at, uint8 delta) public {
        (bytes32 pkSeed, bytes32 pkRoot, bytes memory sig) = _sign(seed, m);
        uint256 i = bound(at, 0, SIG_LEN - 1);
        sig[i] = bytes1(uint8(sig[i]) ^ uint8(bound(delta, 1, 255)));
        assertFalse(verifier.verify(pkSeed, pkRoot, m, sig), "verifier");
        assertFalse(integrator.viaLib(pkSeed, pkRoot, m, sig), "library");
        assertFalse(_rustVerify(pkSeed, pkRoot, m, sig), "Rust");
    }

    /// The right signature under another message or another key is rejected.
    /// forge-config: default.fuzz.runs = 128
    function testFuzz_RustWrongMessageOrKey(bytes32 seed, bytes32 m, bytes32 other, uint8 bit) public {
        (bytes32 pkSeed, bytes32 pkRoot, bytes memory sig) = _sign(seed, m);
        vm.assume(other != m);
        assertFalse(verifier.verify(pkSeed, pkRoot, other, sig), "other message");
        bytes32 flip = bytes32(uint256(1) << (128 + (bit % 128))); // a bit of the 16-byte value
        assertFalse(verifier.verify(pkSeed, pkRoot ^ flip, m, sig), "other root");
        assertFalse(verifier.verify(pkSeed ^ flip, pkRoot, m, sig), "other P");
    }

    /// The executable spec agrees with the verifier on fresh and tampered signatures (the spec costs millions
    /// of gas, so fewer runs).
    /// forge-config: default.fuzz.runs = 32
    function testFuzz_RustSpecAgrees(bytes32 seed, bytes32 m, uint256 at, bool tamper) public {
        (bytes32 pkSeed, bytes32 pkRoot, bytes memory sig) = _sign(seed, m);
        if (tamper) {
            uint256 i = bound(at, 0, SIG_LEN - 1);
            sig[i] = bytes1(uint8(sig[i]) ^ 1);
        }
        bool want = Spec.verify(pkSeed, pkRoot, m, sig);
        assertEq(want, !tamper, "spec verdict");
        assertEq(verifier.verify(pkSeed, pkRoot, m, sig), want, "verifier = spec");
    }

    /// The Rust and Python signers print the same bytes for the same seed and message.
    function testRustSignerEqualsPython() public {
        bytes32 seed = keccak256("rust vs python seed");
        bytes32 m = keccak256("rust vs python message");
        string[] memory a = new string[](4);
        (a[0], a[1], a[2], a[3]) = (BIN, "sign", vm.toString(seed), vm.toString(m));
        bytes memory rust = vm.ffi(a);
        string[] memory p = new string[](5);
        (p[0], p[1], p[2], p[3], p[4]) = ("python3", PY, "sign", vm.toString(seed), vm.toString(m));
        assertEq(keccak256(rust), keccak256(vm.ffi(p)), "same abi.encode(pkSeed, pkRoot, sig)");
    }
}
