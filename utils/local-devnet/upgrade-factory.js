// Upgrades the local devnet's ServiceNodeContributionFactory proxy in place to the token-switch
// version (which adds deployNewToken, deploying contribution contracts through the linked
// ServiceNodeContributionDeployer library); the contracts' upgrade-devnet.js doesn't upgrade it.
// Its storage is unchanged and it has no new initializer.
//
//     npx hardhat run <path to this file> --network localhost
//
// from a checkout of the upgraded contracts, taking the proxy address from FACTORY.

const path = require("path");
const { upgrades } = require("hardhat");
const { linkedFactory, LINKED_LIBRARIES } = require(path.join(process.cwd(), "scripts/linking.js"));

async function main() {
    const factory = await upgrades.upgradeProxy(
        process.env.FACTORY, await linkedFactory("ServiceNodeContributionFactory"), LINKED_LIBRARIES);
    await factory.waitForDeployment();
    console.log(JSON.stringify({ factory: await factory.getAddress(), version: (await factory.VERSION()).toString() }));
}

main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
