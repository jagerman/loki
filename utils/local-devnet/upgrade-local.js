// Upgrades the local devnet's contracts in place to the token-switch contracts, as the contracts'
// scripts/upgrade-devnet.js does for the live devnet, keeping every address oxend is configured
// with: deploys the fake FOLD, then upgrades the ServiceNodeRewards proxy (initializeV2 with FOLD as
// the new token) and its reward rate pool (initializeV2).
//
// Run by service_node_network.py, from a checkout of the upgraded contracts (whose hardhat config,
// artifacts and scripts/linking.js it uses), with the contracts paused:
//
//     npx hardhat run <path to this file> --network localhost
//
// taking from the environment:
//     SN_REWARDS          the ServiceNodeRewards proxy address
//     FOLD                the address the fake FOLD must get (account 9's first contract)
//     FOLD_SUPPLY         the fake FOLD's total supply, minted to account 9
//     FOLD_REQUIREMENT    the staking requirement of a node staked in FOLD
//     FOLD_CLAIM_LIMIT    the most FOLD claimable per claim cycle
//     GRANDFATHER_CUTOFF  the unix time before which registered SESH nodes may re-stake SESH
//
// The upgrade checks the new implementations' storage against the deployed ones recorded by the
// deploy in the OpenZeppelin manifest of this anvil instance (kept in the OS temporary directory).

const path = require("path");
const { ethers, upgrades } = require("hardhat");
const { linkedFactory, LINKED_LIBRARIES } = require(path.join(process.cwd(), "scripts/linking.js"));

function env(name) {
    const value = process.env[name];
    if (value === undefined || value === "") throw new Error(`${name} must be set`);
    return value;
}

async function main() {
    const snRewards = env("SN_REWARDS");

    // The fake FOLD (18 decimals) is account 9's first contract, so that its address is known in
    // advance (oxend's localdev config has it)
    const foldDeployer = (await ethers.getSigners())[9];
    if ((await ethers.provider.getTransactionCount(foldDeployer.address)) !== 0)
        throw new Error(`account 9 (${foldDeployer.address}) has already sent transactions`);
    const fold = await (await ethers.getContractFactory("MockWOXEN", foldDeployer)).deploy(
        "Fake FOLD", "FOLD", BigInt(env("FOLD_SUPPLY")));
    await fold.waitForDeployment();
    const foldAddress = await fold.getAddress();
    if (foldAddress.toLowerCase() !== env("FOLD").toLowerCase())
        throw new Error(`fake FOLD deployed at ${foldAddress}, not ${env("FOLD")}`);

    const rewardsFactory = await linkedFactory("TestnetServiceNodeRewards");
    const rewards = await upgrades.upgradeProxy(snRewards, rewardsFactory, {
        ...LINKED_LIBRARIES,
        call: {
            fn: "initializeV2",
            args: [foldAddress, BigInt(env("FOLD_REQUIREMENT")), BigInt(env("FOLD_CLAIM_LIMIT")),
                   BigInt(env("GRANDFATHER_CUTOFF"))],
        },
    });
    await rewards.waitForDeployment();

    // The upgraded rewards contract calls the v2 pool
    const poolAddress = await rewards.foundationPool();
    const poolFactory = await ethers.getContractFactory("TestnetRewardRatePool");
    const pool = await upgrades.upgradeProxy(poolAddress, poolFactory, { call: "initializeV2" });
    await pool.waitForDeployment();

    console.log(JSON.stringify({
        fold: foldAddress,
        rewards: await rewards.getAddress(),
        rewards_version: (await rewards.VERSION()).toString(),
        new_token: await rewards.newToken(),
        pool: await pool.getAddress(),
        pool_version: (await pool.VERSION()).toString(),
    }));
}

main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
