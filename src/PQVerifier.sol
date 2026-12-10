// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @title QCore post quantum verifier for BNB Smart Chain
/// @notice Calls the post quantum verification precompile, which reads the Phase 0
///         algorithm identifier and dispatches on it. See bnb-chain/BEPs PR 726
///         and the precompile reference in this repository under precompile.
/// @author Paul O'Neil, founder of Quantova
library PQVerifier {
    /// @dev Proposed precompile address, to be assigned by the BEP.
    address internal constant PRECOMPILE = address(0x101);

    /// @notice Verify a post quantum signature over a 32 byte message.
    /// @param algId the 16 bit Phase 0 algorithm identifier
    /// @param publicKey the scheme public key
    /// @param message the 32 byte digest being verified
    /// @param signature the scheme signature
    /// @return true when the precompile reports the signature is valid
    function verify(uint16 algId, bytes memory publicKey, bytes32 message, bytes memory signature)
        internal
        view
        returns (bool)
    {
        bytes memory input = abi.encodePacked(algId, publicKey, message, signature);
        (bool success, bytes memory out) = PRECOMPILE.staticcall(input);
        return success && out.length == 32 && out[31] == 0x01;
    }
}
