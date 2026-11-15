// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// A token of the local devnet's own, with whatever decimals it is given, its whole supply minted
/// to its deployer.  (service_node_network.py copies this into the contracts checkout it builds.)
contract FakeToken is ERC20 {
    uint8 private immutable _decimals;

    constructor(string memory name_, string memory symbol_, uint256 supply_, uint8 decimals_)
            ERC20(name_, symbol_) {
        _decimals = decimals_;
        _mint(msg.sender, supply_);
    }

    function decimals() public view override returns (uint8) {
        return _decimals;
    }
}
