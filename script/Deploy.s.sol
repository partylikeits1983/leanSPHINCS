// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {LeanSphincsLayeredAsm} from "../src/LeanSphincsLayeredAsm.sol";

/// @notice Deploys the verifier through the deterministic CREATE2 deployer (0x4e59b448…4956C) with a zero
///         salt. The build carries no metadata hash (foundry.toml), so the address depends only on the
///         verifier's code and the compiler settings, and is the same on every chain.
///
///         forge script script/Deploy.s.sol --rpc-url <rpc> --broadcast --private-key <key>
///
///         Without --broadcast it only prints the address. If code is already there, it checks that it
///         is this verifier's and deploys nothing.
contract Deploy is Script {
    bytes32 constant SALT = bytes32(0);

    function run() external returns (address verifier) {
        bytes memory initCode = type(LeanSphincsLayeredAsm).creationCode;
        verifier = vm.computeCreate2Address(SALT, keccak256(initCode), CREATE2_FACTORY);
        console.log("LeanSphincsLayeredAsm:", verifier);
        if (verifier.code.length != 0) {
            require(keccak256(verifier.code) == keccak256(type(LeanSphincsLayeredAsm).runtimeCode), "other code");
            console.log("already deployed");
            return verifier;
        }
        vm.broadcast();
        address deployed = address(new LeanSphincsLayeredAsm{salt: SALT}());
        require(deployed == verifier, "unexpected address");
    }
}
