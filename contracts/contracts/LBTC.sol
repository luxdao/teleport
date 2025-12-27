// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./ERC20B.sol";

/*
 __                      ____    ______  ____
/\ \                    /\  _`\ /\__  _\/\  _`\
\ \ \      __  __  __  _\ \ \L\ \/_/\ \/\ \ \/\_\
 \ \ \  __/\ \/\ \/\ \/'\ \  _ <' \ \ \ \ \ \/_/_
  \ \ \L\ \ \ \_\ \/>  </ \ \ \L\ \ \ \ \ \ \ \L\ \
   \ \____/\ \____//\_/\_\ \ \____/  \ \_\ \ \____/
    \/___/  \/___/ \//\/_/  \/___/    \/_/  \/___/
*/

/**
 * @title LuxBTC
 * @notice Bridgeable Bitcoin representation on Lux Network
 * @dev Inherits ERC20B for bridge-controlled minting/burning
 */
contract LuxBTC is ERC20B {
    string public constant TOKEN_NAME = "LuxBTC";
    string public constant TOKEN_SYMBOL = "LBTC";

    /**
     * @notice Creates a new LuxBTC token
     * @param admin Address that will receive DEFAULT_ADMIN_ROLE
     */
    constructor(address admin) ERC20B(TOKEN_NAME, TOKEN_SYMBOL, admin) {}
}
