// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.17;

import { Test } from "forge-std/Test.sol";
import { ECDSA } from "solady/utils/ECDSA.sol";

/// @notice Non-fork unit checks for NEARIntents EIP-712 refundRecipient binding.
contract NEARIntentsFacetRefundRecipientBindTest is Test {
    // Mirrors NEARIntentsFacet v1.0.1 typehash (includes refundRecipient).
    bytes32 internal constant NEARINTENTS_PAYLOAD_TYPEHASH =
        0x871d22b219902bcecb4bc57d1f79d0a6d9b27f0036cdfd32b2aed9a607d670f7;

    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256(
            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
        );

    function test_TypehashIncludesRefundRecipient() public pure {
        bytes32 expected = keccak256(
            "NEARIntentsPayload(bytes32 transactionId,uint256 minAmount,bytes32 receiver,address depositAddress,uint256 destinationChainId,address sendingAssetId,uint256 deadline,bytes32 quoteId,uint256 minAmountOut,address refundRecipient)"
        );
        assertEq(NEARINTENTS_PAYLOAD_TYPEHASH, expected);
    }

    function test_SwappedRefundRecipientChangesDigest() public pure {
        bytes32 digestA = _structHash(address(0xBEEF));
        bytes32 digestB = _structHash(address(0xCAFE));
        assertTrue(digestA != digestB);
    }

    function test_RecoverFailsWhenRefundRecipientSwapped() public {
        uint256 pk = 0xA11CE;
        address signer = vm.addr(pk);
        address verifyingContract = address(0x1111);

        bytes32 domainSeparator = keccak256(
            abi.encode(
                DOMAIN_TYPEHASH,
                keccak256(bytes("LI.FI NEAR Intents Facet")),
                keccak256(bytes("1")),
                block.chainid,
                verifyingContract
            )
        );

        bytes32 structHash = _structHash(address(0xBEEF));
        bytes32 digest = keccak256(
            abi.encodePacked("\x19\x01", domainSeparator, structHash)
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        bytes memory signature = abi.encodePacked(r, s, v);

        // Same signature against a struct with a different refundRecipient must not recover.
        bytes32 swappedStructHash = _structHash(address(0xCAFE));
        bytes32 swappedDigest = keccak256(
            abi.encodePacked("\x19\x01", domainSeparator, swappedStructHash)
        );
        address recovered = ECDSA.recover(swappedDigest, signature);
        assertTrue(recovered != signer);
    }

    function _structHash(
        address refundRecipient
    ) internal pure returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    NEARINTENTS_PAYLOAD_TYPEHASH,
                    bytes32(uint256(1)),
                    uint256(100),
                    bytes32(uint256(uint160(address(0x2222)))),
                    address(0x3333),
                    uint256(1),
                    address(0x4444),
                    uint256(999),
                    bytes32(uint256(7)),
                    uint256(90),
                    refundRecipient
                )
            );
    }
}
