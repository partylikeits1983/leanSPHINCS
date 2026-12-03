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
///
///         Replay: `verify` binds the signature to `message` and nothing else. The calling contract must
///         make `message` a hash that commits to everything a signature authorises: at least the chain id,
///         the contract's own address, a nonce or other one-time value, and the action. Otherwise a
///         signature valid in one place verifies in another (another chain, account or call).
///
///         Inline use: LeanSphincsLayeredLib runs the same verification in the caller's contract, on a
///         signature in its calldata, for about 1.8 K gas less per verify (4.3 K if this verifier is cold).
interface ILeanSphincsLayered {
    function verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes calldata sig)
        external
        pure
        returns (bool valid);
}
