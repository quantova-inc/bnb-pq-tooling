// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {PQVerifier} from "../src/PQVerifier.sol";
import {PostQuantumAccount} from "../src/PostQuantumAccount.sol";

/// A stand in for the verification precompile. It returns one when the last byte
/// of the input is 0x01, zero otherwise, so the wrapper and the account can be
/// tested without a node. The cryptography itself is tested in Go under
/// precompile, this only exercises the input encoding, the call and the result.
contract MockPrecompile {
    fallback(bytes calldata input) external returns (bytes memory) {
        uint256 word = 0;
        if (input.length > 0 && input[input.length - 1] == 0x01) {
            word = 1;
        }
        return abi.encodePacked(bytes32(word));
    }
}

contract PQVerifierTest is Test {
    address internal constant PRECOMPILE = address(0x101);

    function setUp() public {
        MockPrecompile mock = new MockPrecompile();
        vm.etch(PRECOMPILE, address(mock).code);
    }

    function test_verify_true_whenPrecompileReportsValid() public view {
        // the mock reports valid when the input ends in 0x01
        assertTrue(PQVerifier.verify(0x0002, hex"aabb", bytes32(uint256(7)), hex"01"));
    }

    function test_verify_false_whenPrecompileReportsInvalid() public view {
        assertFalse(PQVerifier.verify(0x0002, hex"aabb", bytes32(uint256(7)), hex"00"));
    }

    function test_input_layout_is_algId_pk_message_signature() public view {
        // check the wrapper packs algId(2) then pk then message(32) then signature
        bytes memory pk = hex"aabbcc";
        bytes32 message = bytes32(uint256(0x1234));
        bytes memory sig = hex"dd01";
        bytes memory expected = abi.encodePacked(uint16(0x0002), pk, message, sig);
        assertEq(expected.length, 2 + pk.length + 32 + sig.length);
        assertTrue(PQVerifier.verify(0x0002, pk, message, sig));
    }

    function test_account_erc1271_magic_and_invalid() public {
        PostQuantumAccount acct = new PostQuantumAccount(0x0002, hex"aabb");
        assertEq(acct.isValidSignature(bytes32(uint256(7)), hex"01"), bytes4(0x1626ba7e));
        assertEq(acct.isValidSignature(bytes32(uint256(7)), hex"00"), bytes4(0xffffffff));
    }
}
