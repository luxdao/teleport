// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./ERC20B.sol";

/*
 ___       ___  ___     ___    ___
|\  \     |\  \|\  \   |\  \  /  /|
\ \  \    \ \  \\  \  \ \  \/  / |
 \ \  \    \ \  \\  \  \ \    / /
  \ \  \____\ \  \\  \  /     \/
   \ \_______\ \_______\/  /\   \
    \|_______|\|_______/__/ /\ __\
                       |__|/ \|__|
*/

/**
 * @title LUXD
 * @notice Lux Dollar - Stablecoin representation on Lux Network
 * @dev Inherits ERC20B for bridge-controlled minting/burning
 */
contract LUXD is ERC20B {
    string public constant TOKEN_NAME = "Lux Dollar";
    string public constant TOKEN_SYMBOL = "LUXD";

    /**
     * @notice Creates a new LUXD token
     * @param admin Address that will receive DEFAULT_ADMIN_ROLE
     */
    constructor(address admin) ERC20B(TOKEN_NAME, TOKEN_SYMBOL, admin) {}
}
