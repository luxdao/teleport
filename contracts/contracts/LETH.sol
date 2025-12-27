// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./ERC20B.sol";

/*
 __                      ____    ______  __  __
/\ \                    /\  _`\ /\__  _\/\ \/\ \
\ \ \      __  __  __  _\ \ \L\_\/_/\ \/\ \ \_\ \
 \ \ \  __/\ \/\ \/\ \/'\ \  _\L  \ \ \ \ \  _  \
  \ \ \L\ \ \ \_\ \/>  </ \ \ \L\ \ \ \ \ \ \ \ \ \
   \ \____/\ \____//\_/\_\ \ \____/  \ \_\ \ \_\ \_\
    \/___/  \/___/ \//\/_/  \/___/    \/_/  \/_/\/_/
*/

/**
 * @title LuxETH
 * @notice Bridgeable Ether representation on Lux Network
 * @dev Inherits ERC20B for bridge-controlled minting/burning
 */
contract LuxETH is ERC20B {
    string public constant TOKEN_NAME = "LuxETH";
    string public constant TOKEN_SYMBOL = "LETH";

    /**
     * @notice Creates a new LuxETH token
     * @param admin Address that will receive DEFAULT_ADMIN_ROLE
     */
    constructor(address admin) ERC20B(TOKEN_NAME, TOKEN_SYMBOL, admin) {}
}
