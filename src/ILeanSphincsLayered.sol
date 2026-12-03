// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title ILeanSphincsLayered — the leanSphincs-layered verifier's interface, for integrators
/// @notice Stateless post-quantum signature verification (leanSPHINCS as EthLib specifies it: Keccak-256,
///         hypertree 10+8+8, FORS 24×10, WOTS+C). One shared deployment serves every account.
///
///         Keys: EthLib's 32-byte public key root ‖ P, split into two high-aligned words,
///         pkSeed = P ‖ 0^16 and pkRoot = root ‖ 0^16. A key word with a nonzero low half reverts
///         "Invalid public key". `message` is the 32-byte message (sign a hash). `sig` is 7,740 bytes;
///         any other length reverts "Invalid sig length". Every other rejection returns false.
///
///         Gas: ~82 K for a valid signature (80,395–83,482 for any admissible one); rejections exit early
///         (~38 K for an all-zero signature), so estimate gas with a real signature, not a dummy.
///         Lifetime: at most 2^30 signatures per key. The verifier cannot count them: the signer must.
interface ILeanSphincsLayered {
    function verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes calldata sig)
        external
        pure
        returns (bool valid);
}
