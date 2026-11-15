// Deploys the local devnet's further fake tokens (FakeToken, which service_node_network.py copies
// into the contracts checkout this runs from) from account 8, and prints their addresses as JSON.
//
//     npx hardhat run <path to this file> --network localhost
//
// taking from the environment TOKENS: a JSON list of [name, symbol, supply, decimals].

const { ethers } = require("hardhat");

async function main() {
    const deployer = (await ethers.getSigners())[8];
    const factory = await ethers.getContractFactory("FakeToken", deployer);
    const out = {};
    for (const [name, symbol, supply, decimals] of JSON.parse(process.env.TOKENS)) {
        const token = await factory.deploy(name, symbol, BigInt(supply), decimals);
        await token.waitForDeployment();
        out[symbol] = await token.getAddress();
    }
    console.log(JSON.stringify(out));
}

main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
