// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

contract ConstantFixtureTest {
    function sample() internal pure returns (uint256) {
        return 7;
    }

    function testExpectedValue() external pure {
        require(sample() == 7, "expected seven");
    }

    function testDeliberatelyWrongExpectation() external pure {
        require(sample() == 8, "deliberately incorrect expectation");
    }
}
