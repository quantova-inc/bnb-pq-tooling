// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {PQVerifier} from "./PQVerifier.sol";

/// @title Post quantum account for BNB Smart Chain
/// @notice An ERC-1271 account whose credential is a post quantum public key and
///         a Phase 0 algorithm identifier. isValidSignature checks the signature
///         through the verification precompile. A smart contract wallet or an
///         ERC-4337 account can inherit this to accept post quantum signatures.
/// @author Paul O'Neil, founder of Quantova
contract PostQuantumAccount {
    bytes4 internal constant MAGIC = 0x1626ba7e;
    bytes4 internal constant INVALID = 0xffffffff;

    uint16 public immutable algId;
    bytes public publicKey;

    constructor(uint16 algId_, bytes memory publicKey_) {
        algId = algId_;
        publicKey = publicKey_;
    }

    /// @notice ERC-1271, returns the magic value when the signature is valid.
    function isValidSignature(bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        if (PQVerifier.verify(algId, publicKey, hash, signature)) {
            return MAGIC;
        }
        return INVALID;
    }
}
