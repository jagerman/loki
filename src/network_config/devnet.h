#pragma once

#include "mainnet.h"
#include "testnet.h"

namespace cryptonote::config::devnet {

inline constexpr std::array seeds = {
        "37.27.236.229:34602"sv,  // public.session.foundation
        "104.243.40.38:34619"sv,  // angus.oxen.io
};

// The devnet's L2, a private geth dev chain, mines a block a second
inline constexpr auto DEVNET_L2_BLOCK_TIME = 1s;

inline constexpr network_config config{
        .NETWORK_TYPE = network_type::DEVNET,
        .DEFAULT_CONFIG_SUBDIR = "devnet4"sv,
        .HEIGHT_ESTIMATE_HEIGHT = 0,
        .HEIGHT_ESTIMATE_TIMESTAMP = 1794960000,
        .PUBLIC_ADDRESS_BASE58_PREFIX = 3930,             // ~ dV1 .. dV3
        .PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX = 4442,  // ~ dVA .. dVC
        .PUBLIC_SUBADDRESS_BASE58_PREFIX = 5850,          // ~ dVa .. dVc
        .P2P_DEFAULT_PORT = 38856,
        .RPC_DEFAULT_PORT = 38857,
        .QNET_DEFAULT_PORT = 38859,
        .NETWORK_ID =
                {{0x94,
                  0xe9,
                  0x5b,
                  0x2b,
                  0xf7,
                  0x34,
                  0x44,
                  0xb8,
                  0x78,
                  0x99,
                  0xdb,
                  0x55,
                  0xc5,
                  0x1e,
                  0x3f,
                  0xd0}},
        .P2P_SEED_NODES = seeds,
        .GENESIS_TX =
                "04011e1e01ff00018080c9db97f4fb2702fa27e905f604faa4eb084ee675faca77b0cfea9adec152"
                "6da33cae5e286f31624201dae05bf3fa1662b7fd373c92426763d921cf3745e10ee43edb510f690c"
                "656f247200000000000000000000000000000000000000000000000000000000000000000000"sv,
        .GENESIS_NONCE = 100284772,
        .GOVERNANCE_REWARD_INTERVAL = mainnet::config.GOVERNANCE_REWARD_INTERVAL,
        .GOVERNANCE_WALLET_ADDRESS =
                {
                        "dV3EhSE1xXgSzswBgVioqFNTfcqGopvTrcYjs4YDLHUfU64DuHxFoEmbwoyipTidGiTXx5EuYd"
                        "gzZhDLMTo9uEv82M4A7Uimp",  // HF7-9
                        "dV3EhSE1xXgSzswBgVioqFNTfcqGopvTrcYjs4YDLHUfU64DuHxFoEmbwoyipTidGiTXx5EuYd"
                        "gzZhDLMTo9uEv82M4A7Uimp",  // HF10
                },
        .UPTIME_PROOF_TOLERANCE = mainnet::config.UPTIME_PROOF_TOLERANCE,
        .UPTIME_PROOF_STARTUP_DELAY = 5s,
        .UPTIME_PROOF_CHECK_INTERVAL = mainnet::config.UPTIME_PROOF_CHECK_INTERVAL,
        .UPTIME_PROOF_FREQUENCY = testnet::config.UPTIME_PROOF_FREQUENCY,
        .UPTIME_PROOF_VALIDITY = testnet::config.UPTIME_PROOF_VALIDITY,
        .MAX_DEACTIVATE_PER_BLOCK = testnet::config.MAX_DEACTIVATE_PER_BLOCK,
        .HAVE_STORAGE_SERVER = false,
        .HAVE_SESSION_ROUTER = false,
        .HAVE_LOKINET = false,
        .TARGET_BLOCK_TIME = 30s,
        .PULSE_STAGE_TIMEOUT = 10s,
        .PULSE_ROUND_TIMEOUT = 30s,
        .PULSE_MAX_START_ADJUSTMENT = 10s,
        .PULSE_NETWORK_MINIMUM = testnet::config.PULSE_NETWORK_MINIMUM,
        .BATCHING_INTERVAL = testnet::config.BATCHING_INTERVAL,
        .MIN_BATCH_PAYMENT_AMOUNT = mainnet::config.MIN_BATCH_PAYMENT_AMOUNT,
        .LIMIT_BATCH_OUTPUTS = mainnet::config.LIMIT_BATCH_OUTPUTS,
        .SERVICE_NODE_PAYABLE_AFTER_BLOCKS = testnet::config.SERVICE_NODE_PAYABLE_AFTER_BLOCKS,
        .DEREGISTRATION_LOCK_DURATION = testnet::config.DEREGISTRATION_LOCK_DURATION,
        .UNLOCK_DURATION = 15min,
        .HARDFORK_DEREGISTRATION_GRACE_PERIOD = 100,
        .HISTORY_ARCHIVE_INTERVAL = mainnet::config.HISTORY_ARCHIVE_INTERVAL,
        .HISTORY_ARCHIVE_KEEP_WINDOW = mainnet::config.HISTORY_ARCHIVE_KEEP_WINDOW,
        .HISTORY_RECENT_KEEP_WINDOW = mainnet::config.HISTORY_RECENT_KEEP_WINDOW,
        .HISTORY_QUORUMS_KEEP_WINDOW = mainnet::config.HISTORY_QUORUMS_KEEP_WINDOW,
        .ETH_EXIT_BUFFER = testnet::config.ETH_EXIT_BUFFER,
        .ETH_DEREG_BUFFER = testnet::config.ETH_DEREG_BUFFER,
        .ETHEREUM_CHAIN_ID = 1337,  // The devnet's private geth dev chain
        .ETHEREUM_REWARDS_CONTRACT = "0xd5aD9a00307459053B6D555181555f4a4f19534d",
        .ETHEREUM_POOL_CONTRACT = "0x516a523EA5aF3d25ce4704c80829211C6f1Fe106",
        .ETHEREUM_SESH_TOKEN = "0xF51B3F8269Bad8924610Eb186CB08b730b3804c4",
        .ETHEREUM_FOLD_TOKEN = "0xe6023F8527FaCA3B1BB2C47D73e18947C74033DA",
        .L2_REWARD_POOL_UPDATE_BLOCKS = 150s / DEVNET_L2_BLOCK_TIME,
        .L2_TRACKER_SAFE_BLOCKS = 70s / DEVNET_L2_BLOCK_TIME,
        .L2_NODE_LIST_PURGE_BLOCKS = 10min / DEVNET_L2_BLOCK_TIME,
        .L2_NODE_LIST_PURGE_MIN_OXEN_AGE = mainnet::config.L2_NODE_LIST_PURGE_MIN_OXEN_AGE,
        .DEFAULT_STAKING_URL = "https://stake-dev.getsession.org"sv,
};
}  // namespace cryptonote::config::devnet
