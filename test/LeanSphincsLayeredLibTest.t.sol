// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {LeanSphincsLayeredAsm} from "../src/LeanSphincsLayeredAsm.sol";
import {LeanSphincsLayeredLib} from "../src/LeanSphincsLayeredLib.sol";
import {ILeanSphincsLayered} from "../src/ILeanSphincsLayered.sol";

/// @dev An integrator: verifies a signature from its own calldata, inline or through the shared verifier.
contract Integrator {
    function viaLib(bytes32 pkSeed, bytes32 pkRoot, bytes32 m, bytes calldata sig) external pure returns (bool) {
        return LeanSphincsLayeredLib.verify(pkSeed, pkRoot, m, sig);
    }

    function viaContract(address v, bytes32 pkSeed, bytes32 pkRoot, bytes32 m, bytes calldata sig)
        external
        pure
        returns (bool)
    {
        return ILeanSphincsLayered(v).verify(pkSeed, pkRoot, m, sig);
    }

    /// Verifies with `pad` bytes of patterned memory allocated before and one word after, and checks
    /// that the library left all of it, the free memory pointer and the zero slot unchanged.
    function viaLibKeepsMemory(bytes32 pkSeed, bytes32 pkRoot, bytes32 m, bytes calldata sig, uint256 pad)
        external
        pure
        returns (bool ok)
    {
        bytes memory before = new bytes(pad);
        for (uint256 i = 0; i < pad; i++) {
            before[i] = bytes1(uint8(i * 7 + 1));
        }
        bytes32 h = keccak256(before);
        uint256 fmp;
        assembly {
            fmp := mload(0x40)
        }
        ok = LeanSphincsLayeredLib.verify(pkSeed, pkRoot, m, sig);
        uint256 fmp2;
        uint256 zero;
        assembly {
            fmp2 := mload(0x40)
            zero := mload(0x60)
        }
        require(fmp2 == fmp, "free memory pointer changed");
        require(zero == 0, "zero slot changed");
        require(keccak256(before) == h, "caller memory changed");
        bytes memory afterwards = new bytes(32); // allocation still works where it should
        require(uint256(bytes32(afterwards)) == 0, "fresh memory is not zero");
    }
}

/// @notice LeanSphincsLayeredLib against the shared verifier: the same verdicts and reverts, the caller's
///         memory intact, and the gas saved. The library itself is generated (script/gen_lib.py --check).
contract LeanSphincsLayeredLibTest is Test {
    string constant FIXTURE = "test/fixtures/leansphincs-layered-keccak-kat.json";
    uint256 constant SIG_LEN = 7740;

    LeanSphincsLayeredAsm verifier;
    Integrator integrator;

    struct V {
        bytes32 pkSeed;
        bytes32 pkRoot;
        bytes32 message;
        bytes sig;
    }

    function setUp() public {
        verifier = new LeanSphincsLayeredAsm();
        integrator = new Integrator();
    }

    function _count(string memory json) internal view returns (uint256 n) {
        while (vm.keyExistsJson(json, string.concat(".vectors[", vm.toString(n), "]"))) n++;
    }

    function _v(uint256 i) internal view returns (V memory v) {
        string memory json = vm.readFile(FIXTURE);
        string memory k = string.concat(".vectors[", vm.toString(i % _count(json)), "].");
        v.pkSeed = vm.parseJsonBytes32(json, string.concat(k, "pkSeed"));
        v.pkRoot = vm.parseJsonBytes32(json, string.concat(k, "pkRoot"));
        v.message = vm.parseJsonBytes32(json, string.concat(k, "message"));
        v.sig = vm.parseJsonBytes(json, string.concat(k, "sig"));
    }

    function testLibAcceptsEveryVector() public view {
        string memory json = vm.readFile(FIXTURE);
        for (uint256 i = 0; i < _count(json); i++) {
            V memory v = _v(i);
            assertTrue(integrator.viaLib(v.pkSeed, v.pkRoot, v.message, v.sig));
            assertFalse(integrator.viaLib(v.pkSeed, v.pkRoot ^ bytes32(uint256(1) << 128), v.message, v.sig));
        }
    }

    /// Same verdict or same revert data as the shared verifier, on tampering, lengths and key words. A
    /// flip anywhere before the top layer usually makes an encoding inadmissible, which is the library's
    /// `leave` path; a flip in the top layer's chains or path keeps every codeword and reaches the root.
    /// forge-config: default.fuzz.runs = 512
    function testFuzz_LibEqualsVerifier(uint256 sel, uint256 at, uint8 delta, uint256 len, uint256 low, uint8 mode)
        public
        view
    {
        V memory v = _v(sel);
        bytes memory sig = bytes.concat(v.sig);
        uint256 i = bound(at, 0, SIG_LEN - 1);
        sig[i] = bytes1(uint8(sig[i]) ^ uint8(bound(delta, 1, 255)));
        bytes32 pkSeed = v.pkSeed;
        bytes32 pkRoot = v.pkRoot;
        if (mode % 5 == 1) sig = new bytes(bound(len, 0, 2 * SIG_LEN));
        if (mode % 5 == 2) pkSeed |= bytes32(uint256(uint128(low)));
        if (mode % 5 == 3) pkRoot |= bytes32(uint256(uint128(low)));
        if (mode % 5 == 4) sig = v.sig; // valid, under a fuzzed message bit
        bytes32 m = mode % 5 == 4 ? v.message ^ bytes32(uint256(1) << (low % 256)) : v.message;
        (bool okA, bytes memory retA) =
            address(verifier).staticcall(abi.encodeCall(LeanSphincsLayeredAsm.verify, (pkSeed, pkRoot, m, sig)));
        (bool okL, bytes memory retL) =
            address(integrator).staticcall(abi.encodeCall(Integrator.viaLib, (pkSeed, pkRoot, m, sig)));
        assertEq(okA, okL, "both revert or neither");
        assertEq(retA, retL, "same verdict / same revert data");
    }

    /// The caller's memory survives, with the free memory pointer below the scratch region (0x80 + pad <
    /// 0x4A0, where the copy goes to 0x4A0) and above it.
    function testFuzz_LibKeepsCallerMemory(uint256 sel, uint256 pad, bool tamper) public view {
        V memory v = _v(sel);
        bytes memory sig = bytes.concat(v.sig);
        if (tamper) sig[SIG_LEN - 1] = bytes1(uint8(sig[SIG_LEN - 1]) ^ 1); // the top path: reaches the root
        bool ok = integrator.viaLibKeepsMemory(v.pkSeed, v.pkRoot, v.message, sig, bound(pad, 0, 3000));
        assertEq(ok, !tamper);
    }

    function testLibKeepsCallerMemoryOnEarlyReject() public view {
        V memory v = _v(0);
        bytes memory zero = new bytes(SIG_LEN); // the bottom codeword is inadmissible: the first `leave`
        assertFalse(integrator.viaLibKeepsMemory(v.pkSeed, v.pkRoot, v.message, zero, 100));
        assertFalse(integrator.viaLibKeepsMemory(v.pkSeed, v.pkRoot, v.message, zero, 2000));
    }

    /// The gas an integrator pays per verify, inline vs through the shared verifier. The verifier is cold
    /// on the first call of this test's transaction and warm on the second. That needs the calls to share
    /// one transaction: forge 1.x runs each top-level call of a test as its own transaction by default
    /// (`isolate = true`), where the verifier would be cold on both, so isolation is off for this test.
    /// forge-config: default.isolate = false
    function testLibSavesGas() public {
        V memory v = _v(0);
        vm.cool(address(verifier));
        integrator.viaContract(address(verifier), v.pkSeed, v.pkRoot, v.message, v.sig);
        uint256 coldCall = vm.lastCallGas().gasTotalUsed;
        integrator.viaContract(address(verifier), v.pkSeed, v.pkRoot, v.message, v.sig);
        uint256 warmCall = vm.lastCallGas().gasTotalUsed;
        integrator.viaLib(v.pkSeed, v.pkRoot, v.message, v.sig);
        uint256 lib = vm.lastCallGas().gasTotalUsed;
        console.log("integrator frame, shared verifier (cold):", coldCall);
        console.log("integrator frame, shared verifier (warm):", warmCall);
        console.log("integrator frame, inline library:", lib);
        assertEq(coldCall - warmCall, 2500, "cold account access");
        assertLt(lib, warmCall, "the library is cheaper than a warm call");
    }
}
