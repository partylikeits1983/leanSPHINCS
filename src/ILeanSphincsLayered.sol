// SPDX-License-Identifier: MIT

pragma solidity ^0.8.20;

/**
 * @title ILeanSphincsLayered
 * @notice Interface of the leanSPHINCS verifier (`LeanSphincsLayeredAsm`): stateless post-quantum signature
 * verification for leanSPHINCS as EthLib specifies it (Keccak-256, hypertree 10+8+8, FORS 24×10, WOTS+C). One shared
 * deployment serves every account.
 *
 * Security considerations for integrators:
 *
 * - Replay. `verify` binds a signature to `message` and nothing else. Make `message` a hash that commits to everything
 *   the signature authorises: at least the chain id, the verifying contract's address, a nonce or other one-time
 *   value, and the action. Otherwise a signature valid in one place also verifies in another.
 * - Lifetime. A key may sign at most 2^30 messages. The verifier cannot count signatures; the signer must.
 * - Gas. A valid signature costs ~74 K gas (72,630–75,720 for any admissible one). Rejections exit early (~38 K for an
 *   all-zero signature), so estimate gas with a real signature, not a dummy.
 * - Inline use. `LeanSphincsLayeredLib` runs the same verification inside the calling contract, on a signature in its
 *   calldata, for about 1.8 K gas less per call (4.3 K if the shared verifier is cold).
 */
interface ILeanSphincsLayered {
    /**
     * @notice Verifies a leanSPHINCS signature.
     * @dev EthLib's 32-byte public key `root ‖ P` is passed as two high-aligned words. Reverts with
     * `Error("Invalid public key")` if the low 16 bytes of either word are not zero, and with
     * `Error("Invalid sig length")` if `sig` is not 7,740 bytes. Every other rejection returns `false`.
     * @param pkSeed  `P ‖ 0^16`, the public parameter.
     * @param pkRoot  `root ‖ 0^16`, the hypertree root.
     * @param message The 32-byte signed message.
     * @param sig     The 7,740-byte signature.
     * @return valid  Whether `sig` is a valid signature of `message` under the key.
     */
    function verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes calldata sig)
        external
        pure
        returns (bool valid);
}
