#!/usr/bin/python3

import daemons
from daemons import Daemon, Wallet, header_rates, rpc_amount
import ethereum
import web3.logs
from ethereum import (
    SENTContract,
    SNRewardsContract,
    SNContribContract,
    SNContribFactoryContract,
    ContractSeedServiceNode,
    ContractServiceNodeContributor,
    ContractServiceNodeStaker,
    BLSPubkey,
    BLSSignatureParams,
    ServiceNodeParams,
    ReservedContributor,
)

import enum
import json
import sys
import sqlite3

import eth_typing.evm
import eth_account.signers.local

import pathlib
import argparse
import time
import shutil
import os
import asyncio
from   datetime import datetime
import subprocess
import atexit
import concurrent.futures
import random
import re
import requests
import threading
import traceback
from typing import List

datadirectory="testdata"

class SNExitMode(enum.Enum):
    AfterWaitTime = 0
    WithSignature = 1
    Liquidation   = 2

def coins(*args):
    if len(args) != 1:
        return tuple(coins(x) for x in args)
    x = args[0]
    if type(x) in (tuple, list):
        return type(x)(coins(i) for i in x)
    return round(x * 1000000000)

# The fake FOLD: deployed (before HF23, as mainnet's FOLD exists before it) as the first contract of
# the devnet's account 9, the address localdev's config has for it.  It has 18 decimals.
FOLD_TOKEN          = '0x700b6A60ce7EaaEA56F065753d8dcB9653dbAD35'
FOLD_ACCOUNT_KEY    = '0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6'
FOLD_UNIT           = 10**18
FOLD_SUPPLY         = 100_000_000 * FOLD_UNIT
# The upgrade's FOLD settings, mainnet's (upgrade-process.md)
FOLD_REQUIREMENT    = 16_000 * FOLD_UNIT
FOLD_CLAIM_LIMIT    = 1_000_000 * FOLD_UNIT
FOLD_POOL_RATE      = 151
# The stand-in SESH swap's rate, 4 SESH : 1 FOLD: 1 SESH unit (9 decimals) to 250,000,000 FOLD units
# (18 decimals)
SWAP_RATE           = (250_000_000, 1)
# How many nodes' BLS12-381 pubkeys each loadBLS381Pubkeys call loads (mainnet loads 250 a call): few
# enough that the devnet's nodes take several calls
BLS381_LOAD_BATCH   = 4
# oxend's FOLD_EMISSION_FLAT_REWARD: FOLD's fixed emission per block, from the first HF23 block
FOLD_FLAT_REWARD    = 11_392_116_655_274_550_011
# The devnet's account 8, which deploys its further fake tokens and does nothing else
TOKEN_ACCOUNT_KEY   = '0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97'

def rate_step_range(prev):
    """oxend's rate_step_range: the lowest and highest rate a currency can have in a block whose
    previous rate for it (the voted rate, after a vote) is `prev`."""
    return prev - prev // 25_000, prev + prev // 50_000

# oxend's L2_VOTE_FULL_SCORE: the weight of a block's full vote.  get_pool_rate_votes gives votes in
# full votes, so a weight is its value times this (exactly, rounded back).
FULL_VOTE = 2520

def vote_weight(full_votes):
    return round(full_votes * FULL_VOTE)

# Whether stage 5 checks that a service node restarted mid-vote goes on voting, by the vote bits in the
# blocks it produces.  It can only pass while no restarted node's L2 tracker makes transactions for
# events in its L2 history that aren't in the chain: no other node has those, so every block it
# produced would be rejected.  (A registration in the new token under HF22 was such an event; the
# contracts no longer take one.)
CHECK_RESTARTED_SN_VOTES = True

def omq_rewards_request(address, height):
    """The data of a bls.get_rewards or bls381.get_rewards_balances OxenMQ request: the bt-encoded
    address and height."""
    return b'd7:address20:' + bytes.fromhex(address[2:]) + b'6:heighti' + str(height).encode() + b'ee'

STALE_TX_REJECTION = re.compile(r"Pulse B(\d+) R(\d+): .*Rejecting block: eth state change tx ([0-9a-f]{64}) is not in our mempool")

# Anvil's (and hardhat's) default accounts' keys, by account number
ANVIL_KEYS = {
    2: '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a',
    3: '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6',
    4: '0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a',
    5: '0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba',
    6: '0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e',
    7: '0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356',
}

# Every node the devnet registers through Oxen (i.e. before the ETH transition) uses the fixed
# localdev requirement of 100 OXEN.
OXEN_STAKING_REQUIREMENT = coins(100)
SESH_UNIT                = 10**9
# oxend's SESH staking requirement (mainnet's, which localdev uses), which the contracts' local
# deploy (at 120 SESH) is set to before anything stakes
SESH_REQUIREMENT         = 25_000 * SESH_UNIT


def wait_for(callback, timeout=10):
    expires = time.time() + timeout
    while True:
        try:
            if callback():
                return
        except:
            pass
        if time.time() >= expires:
            raise RuntimeError("task timeout expired")
        time.sleep(.25)


verbose = True
def vprint(*args, timestamp=True, **kwargs):
    global verbose
    if verbose:
        if timestamp:
            print(datetime.now(), end=" ")
        print(*args, **kwargs)

def all_service_nodes_proofed(sn):
    service_nodes = sn.json_rpc("get_n_service_nodes", {"fields": {"quorumnet_port": True, "pubkey_bls": True}}).json()['result']['service_node_states']
    result = True
    vprint("  {}".format(service_nodes), timestamp=False)
    for x in service_nodes:
        if x['quorumnet_port'] <= 0 or 'pubkey_bls' not in x or x['pubkey_bls'] is None:
            result = False
    return result

def upgraded_artifacts(upgraded_contracts_dir):
    """A loader of the upgraded contracts' test contract artifacts, by contract name."""
    def artifact(name):
        with open(pathlib.Path(upgraded_contracts_dir) / 'artifacts/contracts/test/{0}.sol/{0}.json'.format(name)) as f:
            return json.load(f)
    return artifact

def node_index_is_solo_node(index: int, num_nodes: int):
    result: bool = index > (num_nodes / 2)
    return result

def test_bls_claim_rewards(eth_sns:       list[Daemon],
                           sn_contract:   SNRewardsContract,
                           sent_contract: SENTContract,
                           staker:        eth_account.signers.local.LocalAccount,
                           beneficiary:   eth_account.signers.local.LocalAccount,
                           staker_unpaid: bool = True):
    # NOTE: BLS rewards claim ##################################################################
    # Claim rewards for beneficiary
    rewards_response = eth_sns[0].get_bls_rewards(address=beneficiary.address)
    vprint(rewards_response)
    rewardsAccount = rewards_response["result"]["address"]
    assert rewardsAccount.lower() == beneficiary.address.lower(), f"Rewards account '{rewardsAccount.lower()}' does not match beneficiary's account '{beneficiary.address.lower()}'. We have the private key for the account and use it to claim rewards from the contract"

    vprint("Beneficiary rewards before updating has ['available', 'claimed'] respectively: ",
           sn_contract.recipients(beneficiary.address),
           " for ",
           beneficiary.address)

    vprint("Foundation pool balance: {}".format(sent_contract.balanceOf(sn_contract.foundation_pool_address)))
    vprint("Rewards contract balance: {}".format(sent_contract.balanceOf(sn_contract.contract.address)))
    aggregate_pubkey = sn_contract.aggregatePubkey()
    vprint("Aggregate Public Key: {}, {}".format(hex(aggregate_pubkey[0]), hex(aggregate_pubkey[1])))

    # Extract binary parameters
    sig_str: str = rewards_response['result']['signature'];

    # Convert binary params to contract representation
    sig = BLSSignatureParams(
        sigs0=int(sig_str[   :64],  16),
        sigs1=int(sig_str[64 :128], 16),
        sigs2=int(sig_str[128:192], 16),
        sigs3=int(sig_str[192:256], 16),
    )

    # NOTE: Then update the rewards blaance
    sn_contract.updateRewardsBalance(
            recipientAddress=beneficiary.address,
            recipientAmount=rewards_response["result"]["amount"],
            blsSignature=sig,
            ids=rewards_response["result"]["non_signer_indices"])

    vprint("Beneficiary rewards update executed, has ['available', 'claimed'] now respectively: ",
           sn_contract.recipients(address=beneficiary.address),
           " for ",
           beneficiary.address)

    beneficiary_balance_before_claim = sent_contract.balanceOf(address=beneficiary.address)
    vprint("Balance for '{}' before claim {}".format(beneficiary.address, beneficiary_balance_before_claim))

    # NOTE: Now claim the rewards
    sn_contract.claimRewards(account=beneficiary)
    vprint("Beneficiary rewards after claim is now ['available', 'claimed'] respectively: ",
           sn_contract.recipients(address=beneficiary.address),
           " for ",
           beneficiary.address)

    beneficiary_balance_after_claim = sent_contract.balanceOf(address=beneficiary.address)
    vprint("Balance for '{}' after claim {}".format(beneficiary.address, beneficiary_balance_after_claim))

    assert beneficiary_balance_before_claim < beneficiary_balance_after_claim, "Beneficiary's balance did not increase after claim, claim failed (balance was {}, after {})".format(beneficiary_balance_before_claim, beneficiary_balance_after_claim)

    # NOTE: BLS rewards claim ##################################################################
    # Claim rewards for staker.  (Not once the exit tests have run: the stakes they return are the
    # staker's.)
    if not staker_unpaid:
        return
    rewards_response = eth_sns[0].get_accrued_rewards([staker.address])[0]
    vprint(vars(rewards_response))
    assert rewards_response.balance == 0, "Staker's rewards amount ({}) should be 0 because funds are being paid out to the beneficiary".format(rewards_response.balance)

def open_rewards_db(datadir):
    """Opens (read-only) the database holding a node's rewards tables: the blockchain database
    (oxen.db) when the chain is stored in SQLite, otherwise sqlite.db."""
    for name in ('oxen.db', 'sqlite.db'):
        path = os.path.join(datadir, name)
        if not os.path.isfile(path):
            continue
        db = sqlite3.connect('file:{}?mode=ro'.format(path), uri=True)
        try:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'delayed_payments'").fetchone():
                return db, path
        except sqlite3.DatabaseError:
            pass
        db.close()
    raise RuntimeError("no rewards database in {}".format(datadir))

def test_sn_exits_by_request_signature_and_liquidation(eth_sns: list[Daemon], sn_contract: SNRewardsContract, sesh, staker: eth_account.signers.local.LocalAccount, check, timeout=900, candidates=None):
    """Exits three of `eth_sns` (by signature, by liquidation and after the wait time), chosen at
    random from the indices `candidates` (all of them if None), calling `check` as each stage
    passes; an AssertionError says which stage failed.  Returns the exited nodes."""
    expiry = time.time() + timeout
    def not_expired(what):
        assert time.time() < expiry, "timed out waiting for {}".format(what)

    # Shuffle the candidates and select 3 to exit (exit w/ wait time, exit with signature and
    # liquidate).
    sn_to_exit_indexes = list(range(len(eth_sns)) if candidates is None else candidates)
    random.shuffle(sn_to_exit_indexes)
    sn_to_exit_indexes = sn_to_exit_indexes[:len(SNExitMode)] # First 3 (1 for each test)

    # Initiate the exit, this will put the node into a mode where it will eventually enter
    # the expired list when the L2 transaction is witnessed. (If we make the node wait long
    # enough it will also enter the liquidatable list!).
    for mode in SNExitMode:
        sn_to_exit_bls_pubkey  = eth_sns[sn_to_exit_indexes[mode.value]].get_service_keys().bls_pubkey
        sn_to_exit_contract_id = sn_contract.getServiceNodeID(sn_to_exit_bls_pubkey)

        # Initiate the exit, this will put the node into a mode where it will eventually enter
        # the expired list when the L2 transaction is witnessed. (If we make the node wait long
        # enough it will also enter the liquidatable list!).
        vprint("Initiating exit for node w/ BLS key {} (id {})".format(sn_to_exit_bls_pubkey, sn_to_exit_contract_id))
        sn_contract.initiateExitBLSPublicKey(sn_to_exit_contract_id)

        # Advance the Arbitrum blockchain so that Oxen witnesses it (remember that Oxen lags
        # behind the tip for safety! In localdev this is configured to 1 block of lag).
        ethereum.evm_mine();

    # Wait for the exit requests to be confirmed: a confirmed one shows as the node's requested
    # unlock height, but with localdev's unlock duration of 0 the node can leave the list a block
    # later, before we see that, so a node gone from the list counts too
    exiting = {mode: eth_sns[sn_to_exit_indexes[mode.value]].get_service_keys().pubkey for mode in SNExitMode}
    vprint(f"Waiting for confirmation of voluntary exit on Oxen, blockchain height is {eth_sns[0].height()}")
    max_requested_unlock_height = 0
    while exiting:
        r = eth_sns[0].json_rpc("get_service_nodes", {"fields": {
                "height": True, "service_node_pubkey": True, "requested_unlock_height": True}}).json()['result']
        unlocks = {st['service_node_pubkey']: st.get('requested_unlock_height', 0) for st in r['service_node_states']}
        for mode, pk in list(exiting.items()):
            if pk not in unlocks or unlocks[pk]:
                max_requested_unlock_height = max(max_requested_unlock_height, unlocks.get(pk) or r['height'])
                del exiting[mode]
        if exiting:
            not_expired("the exit requests to be confirmed on Oxen")
            time.sleep(1)
    check("voluntary exit requests confirmed on Oxen", True, "unlock by height {}".format(max_requested_unlock_height))

    vprint(f"Waiting until height {max_requested_unlock_height + 1} where all nodes are unlocked")
    while eth_sns[0].height() <= max_requested_unlock_height + 1:
        not_expired("the unlock height")
        time.sleep(1)

    def staker_stakes():
        """The staker's lifetime unlocked and liquidated SESH stakes, as eth_sns[0] has them."""
        entry = eth_sns[0].json_rpc("get_accrued_rewards", {"addresses": [staker.address]}).json()['result']['balances'][0]
        amounts = {t.lower(): v for t, v in entry.get('amounts', {}).items()}.get(sesh.contract.address.lower(), {})
        return {f: rpc_amount(amounts.get(f, 0)) for f in ('lifetime_unlocked_stakes', 'lifetime_liquidated_stakes')}
    stakes_before = staker_stakes()
    ratios = {k: sn_contract.contract.functions[k]().call() for k in ('liquidatorRewardRatio', 'poolShareOfLiquidationRatio', 'recipientRatio')}
    penalty = None

    # Do exit via signature and liquidation, aggregate signature from network and apply it on
    # the smart contract
    for mode in SNExitMode:
        sn_to_exit_pubkey      = eth_sns[sn_to_exit_indexes[mode.value]].get_service_keys().pubkey
        sn_to_exit_bls_pubkey  = eth_sns[sn_to_exit_indexes[mode.value]].get_service_keys().bls_pubkey
        sn_to_exit_contract_id = sn_contract.getServiceNodeID(sn_to_exit_bls_pubkey)
        if mode == SNExitMode.WithSignature:
            exit_request = eth_sns[0].get_exit_liquidation_request(sn_to_exit_pubkey, liquidate=False)
            vprint("Exit request aggregated: {}".format(exit_request))
            vprint("Exit request msg to sign: {}".format(exit_request["result"]["msg_to_sign"]))

            # Extract binary parameters
            key_str: str = exit_request['result']['bls_pubkey'];
            sig_str: str = exit_request['result']['signature'];

            # Convert binary params to contract representation
            key = BLSPubkey(X=int(key_str[:64], 16), Y=int(key_str[64:128], 16))
            sig = BLSSignatureParams(
                sigs0=int(sig_str[   :64],  16),
                sigs1=int(sig_str[64 :128], 16),
                sigs2=int(sig_str[128:192], 16),
                sigs3=int(sig_str[192:256], 16),
            )

            # Invoke contract
            assert sn_contract.serviceNodes(sn_to_exit_contract_id).operator == staker.address
            contract_sn_count_before = sn_contract.totalNodes()
            ethereum.evm_increaseTime(60 * 60 * 3)
            sn_contract.exitBLSPublicKeyWithSignature(key=key,
                                                             timestamp=exit_request["result"]["timestamp"],
                                                             sig=sig,
                                                             ids=exit_request["result"]["non_signer_indices"])

            contract_sn_count_after = sn_contract.totalNodes()
            vprint("Node count in contract after exit with signature, {} SNs (was {})".format(contract_sn_count_after, contract_sn_count_before))

            zero_account = "0x0000000000000000000000000000000000000000";
            assert sn_contract.serviceNodes(sn_to_exit_contract_id).operator == zero_account, "exit by signature did not remove the node from the contract"
            assert contract_sn_count_after  == contract_sn_count_before - 1, "exit by signature: {} nodes in the contract (was {})".format(contract_sn_count_after, contract_sn_count_before)
            check("exit by signature", True, "{} nodes in the contract (was {})".format(contract_sn_count_after, contract_sn_count_before))

        elif mode == SNExitMode.Liquidation:
            # This node has initiated a voluntary leave, however if the node does not leave
            # itself, after some time period (7 days on mainnet, 1 block on localdev) the node
            # can be liquidated. This is permitted because maintaining an up-to-date SNL is
            # important for the functioning of the network.
            #
            # Hence we penalise stragglers that they should not be in the list longer than
            # necessary.
            vprint(f"Sleeping now, waiting for exit buffer to elapse to qualify node for liqudation, blockchain height is {eth_sns[0].height()}")
            target_height    = eth_sns[0].height() + 5;
            total_sleep_time = 0
            sleep_time       = 8
            while eth_sns[0].height() < target_height:
                not_expired("the liquidation height")
                total_sleep_time += sleep_time
                time.sleep(sleep_time)
            vprint(f"Waking up after sleeping for {total_sleep_time}s, blockchain height is {eth_sns[0].height()}")

            # Now node was supposed to exit but hasn't in a timely fashion, it can be liquidated
            exit_request = eth_sns[0].get_exit_liquidation_request(sn_to_exit_pubkey, liquidate=True)
            vprint("Liquidate request aggregated: {}".format(exit_request))
            vprint("Liquidate request msg to sign: {}".format(exit_request["result"]["msg_to_sign"]))

            # Extract binary parameters
            key_str: str = exit_request['result']['bls_pubkey'];
            sig_str: str = exit_request['result']['signature'];

            # Convert binary params to contract representation
            key = BLSPubkey(X=int(key_str[:64], 16), Y=int(key_str[64:128], 16))
            sig = BLSSignatureParams(
                sigs0=int(sig_str[   :64],  16),
                sigs1=int(sig_str[64 :128], 16),
                sigs2=int(sig_str[128:192], 16),
                sigs3=int(sig_str[192:256], 16),
            )

            # Advance time by 3 hrs, this is neede in the liquidation test later
            # where there's a min wait time before liquidation can occur
            ethereum.evm_increaseTime(60 * 60 * 3)
            ethereum.evm_mine();

            assert sn_contract.serviceNodes(sn_to_exit_contract_id).operator == staker.address
            # The deployed contract's penalty, of the node's deposit: the liquidator's part rounded
            # down and the pool's up
            deposit = sn_contract.serviceNodes(sn_to_exit_contract_id).deposit
            liquidator_part = deposit * ratios['liquidatorRewardRatio'] // sum(ratios.values())
            pool_share = deposit * ratios['poolShareOfLiquidationRatio']
            pool_part = 0 if pool_share == 0 else (pool_share - 1) // sum(ratios.values()) + 1
            penalty = liquidator_part + pool_part
            holders = {'liquidator': staker.address, 'pool': sn_contract.foundation_pool_address, 'contract': sn_contract.contract.address}
            sesh_before = {k: sesh.balanceOf(a) for k, a in holders.items()}
            contract_sn_count_before = sn_contract.totalNodes()
            sn_contract.liquidateBLSPublicKeyWithSignature(key=key,
                                                                timestamp=exit_request["result"]["timestamp"],
                                                                sig=sig,
                                                                ids=exit_request["result"]["non_signer_indices"])
            moved = {k: sesh.balanceOf(a) - sesh_before[k] for k, a in holders.items()}
            check("a liquidation before the new token is set slashes the contract's penalty of the node's {} SESH deposit, "
                  "in SESH, to the liquidator and the pool".format(deposit / SESH_UNIT),
                  moved == {'liquidator': liquidator_part, 'pool': pool_part, 'contract': -penalty},
                  "penalty {} ({} SESH): liquidator {}, pool {}; SESH moved {}".format(
                      penalty, penalty / SESH_UNIT, liquidator_part, pool_part, moved))
            contract_sn_count_after = sn_contract.totalNodes()
            vprint("Node count in contract after liquidation, {} SNs (was {})".format(contract_sn_count_after, contract_sn_count_before))

            zero_account = "0x0000000000000000000000000000000000000000";
            assert sn_contract.serviceNodes(sn_to_exit_contract_id).operator == zero_account, "liquidation did not remove the node from the contract"
            assert contract_sn_count_after  == contract_sn_count_before - 1, "liquidation: {} nodes in the contract (was {})".format(contract_sn_count_after, contract_sn_count_before)
            check("liquidation", True, "{} nodes in the contract (was {})".format(contract_sn_count_after, contract_sn_count_before))

        # Advance the Arbitrum blockchain so that Oxen witnesses it (remember that Oxen lags
        # behind the tip for safety! In localdev this is configured to 1 block of lag).
        ethereum.evm_mine();

    #  Open SQL DB to monitor delayed payments table ###########################################
    sql, sql_path = open_rewards_db(eth_sns[0].datadir)
    vprint("Reading SQL DB at {}".format(os.path.abspath(sql_path)))
    sql_cursor = sql.cursor();

    vprint(f"Sleeping until dereg stake is confirmed into SQL DB")

    total_sleep_time = 0
    sleep_time = 1
    height_delayed_payments_row_was_added = 0
    sql_db_height = 0

    delayed_payment_last_payout_height     = 0 # The latest payout  height in the DB detected
    delayed_payment_last_height            = 0 # The latest [entry] height in the DB detected
    while True:
        not_expired("the deregistration's delayed payment")
        total_sleep_time += sleep_time
        time.sleep(sleep_time)

        sql_db_height_row = sql_cursor.execute("SELECT MAX(height) FROM rewards_snapshot_heights").fetchone()
        if sql_db_height_row[0] != sql_db_height:
            vprint("... newest rewards snapshot height changed from {}->{}".format(sql_db_height, sql_db_height_row[0]))
            sql_db_height = sql_db_height_row[0]

        liquidations = [(h, payout, int.from_bytes(amount, 'big')) for h, payout, amount in sql_cursor.execute(
                "SELECT height, payout_height, liquidation_amount FROM delayed_payments").fetchall() if int.from_bytes(amount, 'big')]
        if liquidations:
            # The node unlocked before it was liquidated: no deregistration lock, so it is paid a
            # block after its exit
            check("the liquidated node's operator is slashed the contract's penalty in its delayed payment, paid a block after "
                  "its exit", [(payout - h, amount) for h, payout, amount in liquidations] == [(1, penalty)],
                  "(height, payout height, liquidation) {}".format(liquidations))
            row_result        = sql_cursor.execute("SELECT COUNT(*) FROM delayed_payments").fetchone()
            row_count         = row_result[0] if row_result else 0
            delayed_payment_row                   = sql_cursor.execute("SELECT height FROM delayed_payments").fetchone()
            height_delayed_payments_row_was_added = delayed_payment_row[0]
            vprint("Found {} delayed payments @ height {} in SQL DB".format(row_count, height_delayed_payments_row_was_added));
            for row in sql_cursor.execute("SELECT * FROM delayed_payments").fetchall():
                vprint("  {}".format(row))

            # The pop below goes to a height between the latest payout's addition and its payout
            last_delayed_payment_row           = sql_cursor.execute("SELECT height, payout_height FROM delayed_payments ORDER BY payout_height DESC LIMIT 1").fetchone()
            delayed_payment_last_height        = last_delayed_payment_row[0]
            delayed_payment_last_payout_height = last_delayed_payment_row[1]

            delayed_payment_block_delay = delayed_payment_last_payout_height - delayed_payment_last_height
            assert delayed_payment_block_delay > 0, "Delayed payment for deregistration must be greater than 0 blocks, payout height: {}, height: {}".format(delayed_payment_last_payout_height, delayed_payment_last_height)
            check("the liquidated node's stake is a delayed payment", True, "from height {} to {}".format(delayed_payment_last_height, delayed_payment_last_payout_height))
            break

    # Pop blocks to a height such that (delayed_payments_last_height <= x <= delayed_payment_last_payout_height)
    assert (delayed_payment_last_payout_height - delayed_payment_last_height) > 0; # Must be more than 0 block apart, is deregister
    sns0_height_before_pop_blocks = eth_sns[0].height()
    target_pop_height             = int((delayed_payment_last_payout_height + delayed_payment_last_height) / 2); # Middle of the range

    num_blocks_to_pop = (sns0_height_before_pop_blocks - target_pop_height)
    eth_sns[0].json_rpc(method="pop_blocks", params={'nblocks': num_blocks_to_pop})

    # General purpose, "large" pop blocks to undo the exits ###################################/
    sns0_height_before_pop_blocks = eth_sns[0].height()
    num_blocks_to_pop             = (sns0_height_before_pop_blocks - height_delayed_payments_row_was_added) + 50 # for good measure
    eth_sns[0].json_rpc(method="pop_blocks", params={'nblocks': num_blocks_to_pop})
    vprint("Large pop blocks ({}) from SNS[0], height was {}, is {}".format(num_blocks_to_pop, sns0_height_before_pop_blocks, eth_sns[0].height()))

    # Verify that the delayed payment was removed ##############################################
    row_result = sql_cursor.execute("SELECT COUNT(*) FROM delayed_payments").fetchone()
    row_count  = row_result[0] if row_result else 0
    assert row_count == 0, "Expected the delayed payments row to be undone on pop_blocks @ height {}, found {}".format(eth_sns[0].height(), row_count)

    # Verify the rewards snapshots rewound (the live rewards are only in memory) ###############
    row_result           = sql_cursor.execute("SELECT MAX(height) FROM rewards_snapshot_heights").fetchone()
    sql_db_height        = row_result[0] if row_result and row_result[0] is not None else 0
    assert sql_db_height <= eth_sns[0].height() - 1, "Expected rewards snapshots above the popped height to be undone; newest is {}, Oxen block index is {}".format(sql_db_height, eth_sns[0].height() - 1)
    check("pop_blocks undoes the delayed payment and the rewards snapshots", True)

    # The exited stakes come back to the staker: the liquidated node's less the penalty, which is
    # recorded as liquidated
    staking_requirement = sn_contract.stakingRequirement()
    def staker_share(mode):
        return staking_requirement if node_index_is_solo_node(sn_to_exit_indexes[mode.value], len(eth_sns)) else staking_requirement // 2
    want = {'lifetime_unlocked_stakes': stakes_before['lifetime_unlocked_stakes'] + staker_share(SNExitMode.WithSignature)
                                        + staker_share(SNExitMode.Liquidation) - penalty,
            'lifetime_liquidated_stakes': stakes_before['lifetime_liquidated_stakes'] + penalty}
    while (got := staker_stakes()) != want:
        not_expired("the exited stakes to be returned")
        time.sleep(1)
    check("the exited stakes come back to the staker in SESH, the liquidated node's less the penalty, which is recorded "
          "as liquidated", True, "unlocked {}, liquidated {} (a {} SESH penalty) at height {}".format(
              got['lifetime_unlocked_stakes'] - stakes_before['lifetime_unlocked_stakes'],
              got['lifetime_liquidated_stakes'] - stakes_before['lifetime_liquidated_stakes'], penalty / SESH_UNIT,
              eth_sns[0].height() - 1))

    # Do exit 'after wait time' ################################################################
    # IMPORTANT: This test must be run last because it advances the L2 blockchain by 31 days.
    # This method of exit does _not_ require a signature. The other methods require a
    # timestamp embedded in the signature. We don't have a way to manipulate timestamps on the
    # Oxen blockchain hence the signature tests are run before this test.
    #
    # This test will advance time by 31 days. A signature that is then generated by the Session
    # node will be generated but failed to be applied because the node will generate a signature
    # with the OS clock (which has _not_ been advanced by 31 days).
    days_30_in_seconds = (60 * 60 * 24 * 31)
    ethereum.evm_increaseTime(days_30_in_seconds)
    ethereum.evm_mine()

    # Exit the node from the smart contract (after 31 days has elapsed)
    for mode in SNExitMode:
        if mode == SNExitMode.AfterWaitTime:
            sn_to_exit_pubkey      = eth_sns[sn_to_exit_indexes[mode.value]].get_service_keys().pubkey
            sn_to_exit_bls_pubkey  = eth_sns[sn_to_exit_indexes[mode.value]].get_service_keys().bls_pubkey
            sn_to_exit_contract_id = sn_contract.getServiceNodeID(sn_to_exit_bls_pubkey)

            assert sn_contract.serviceNodes(sn_to_exit_contract_id).operator == staker.address
            contract_sn_count_before = sn_contract.totalNodes()
            sn_contract.exitBLSPublicKeyAfterWaitTime(sn_to_exit_contract_id)
            contract_sn_count_after = sn_contract.totalNodes()
            vprint("Node count in contract after wait time exit, {} SNs (was {})".format(contract_sn_count_after, contract_sn_count_before))

            zero_account = "0x0000000000000000000000000000000000000000";
            assert sn_contract.serviceNodes(sn_to_exit_contract_id).operator == zero_account, "exit after the wait time did not remove the node from the contract"
            assert contract_sn_count_after  == contract_sn_count_before - 1, "exit after the wait time: {} nodes in the contract (was {})".format(contract_sn_count_after, contract_sn_count_before)
            check("exit after the wait time", True, "{} nodes in the contract (was {})".format(contract_sn_count_after, contract_sn_count_before))

            # Advance the Arbitrum blockchain so that Oxen witnesses it (remember that Oxen lags
            # behind the tip for safety! In localdev this is configured to 1 block of lag).
            ethereum.evm_mine();

    return [eth_sns[i] for i in sn_to_exit_indexes]

class SNNetwork:
    all_nodes: list[Daemon] = []
    wallets                 = []

    def __init__(self, datadir, *, oxen_bin_dir, anvil_path, eth_sn_contracts_dir, sns=12, nodes=3, keep_data_dir=False, start_at_hf20=False, stop_at_hf20=False, exit_tests=True, hf22_height=220, upgraded_contracts_dir=None, hf23_height=300, no_pool_rates=False, save_state=None, save_after=4, resume_state=None):
        begin_time = time.perf_counter()
        self.checks = []
        self.reports = []
        self.save_state = save_state
        self.save_after = save_after

        # Setup Ethereum ###########################################################################
        # Setup Anvil, a private Ethereum blockchain (if specified)
        self.anvil = None
        if anvil_path is not None:
            if os.path.exists(anvil_path):
                state_args = (('--load-state', str(pathlib.Path(resume_state) / 'anvil.json')) if resume_state else
                              # (with the past blocks' states, which oxend reads the pool at)
                              ('--dump-state', str(pathlib.Path(save_state) / 'anvil.json'), '--preserve-historical-states')
                              if save_state else ())
                os.makedirs(datadir, exist_ok=True)
                anvil_log = pathlib.Path(datadir) / 'anvil.log'
                # The contracts' hardhat scripts give every transaction to a localhost network a gas limit
                # of 60,000,000 (hardhat's own default block gas limit), which anvil refuses above its
                # block gas limit, 30,000,000 by default.
                with open(anvil_log, 'w') as log:
                    self.anvil = subprocess.Popen([anvil_path, '--gas-limit', '60000000', *state_args],
                                                  stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
            else:
                raise RuntimeError('Anvil path \'{}\' specified but does not exist. Exiting'.format(anvil_path))

        # Verify private Ethereum blockchain is reachable.  Anvil takes a couple of seconds to load a
        # saved state (hundreds of MB with its historical states), more than a fresh start.
        expiry = time.time() + 120
        while True:
            try:
                eth_chain_id = ethereum.eth_chainId()
                assert eth_chain_id == 31337, 'Private Ethereum instance did not return correct chain ID {}'.format(eth_chain_id)
                break
            except RuntimeError:
                if self.anvil is not None and self.anvil.poll() is not None:
                    with open(anvil_log, errors='replace') as log:
                        raise RuntimeError("anvil exited with {} before answering:\n{}".format(
                                self.anvil.returncode, ''.join(log.readlines()[-20:])))
                if time.time() > expiry:
                    raise
                time.sleep(0.25)

        # Deploy smart contracts from eth-sn-contracts (if specified)
        if eth_sn_contracts_dir is None:
            raise RuntimeError('eth-sn-contracts directory required')

        eth_sn_contracts_makefile_path = eth_sn_contracts_dir / 'Makefile'
        deployed = os.path.exists(eth_sn_contracts_makefile_path) and not resume_state
        if deployed:
            subprocess.run(['make', 'deploy-local'],
                           cwd=eth_sn_contracts_dir,
                           check=True)

        sn_rewards_json:         dict = {}
        sn_contrib_factory_json: dict = {}
        sn_contrib_json:         dict = {}
        reward_rate_pool_json:   dict = {}
        erc20_contract_json:     dict = {}

        with open(eth_sn_contracts_dir / 'artifacts/contracts/ServiceNodeRewards.sol/ServiceNodeRewards.json', 'r') as file:
            sn_rewards_json = json.load(file)

        with open(eth_sn_contracts_dir / 'artifacts/contracts/ServiceNodeContributionFactory.sol/ServiceNodeContributionFactory.json', 'r') as file:
            sn_contrib_factory_json = json.load(file)

        with open(eth_sn_contracts_dir / 'artifacts/contracts/ServiceNodeContribution.sol/ServiceNodeContribution.json', 'r') as file:
            sn_contrib_json = json.load(file)

        with open(eth_sn_contracts_dir / 'artifacts/contracts/RewardRatePool.sol/RewardRatePool.json', 'r') as file:
            reward_rate_pool_json = json.load(file)

        with open(eth_sn_contracts_dir / 'artifacts/contracts/SESH.sol/SESH.json', 'r') as file:
            erc20_contract_json = json.load(file)

        # NOTE: Connect proxy contracts to on-chain instances
        # SENT ERC20 token
        self.sent_contract = SENTContract(contract_json=erc20_contract_json)

        # SN Rewards
        self.sn_contract = SNRewardsContract(sn_rewards_json=sn_rewards_json,
                                             reward_rate_pool_json=reward_rate_pool_json)
        if deployed:
            ethereum.send_tx("Set the staking requirement", self.sn_contract.hardhat_account0,
                             self.sn_contract.contract.functions.setStakingRequirement(SESH_REQUIREMENT))
        if not resume_state:
            # A network-signed exit or liquidation is valid for 10 minutes by default, but the
            # liquidation checks advance the L2 clock by hours, past a contract's minimum time before
            # a liquidation, while the nodes sign with their own clocks.  (Stage 2 lengthens it again
            # once stage 1 has moved the L2 clock a month on; a resumed network keeps that.)
            self.sn_contract.setSignatureExpiry(60*60*10)
        contract_staking_requirement = self.sn_contract.stakingRequirement()

        self.sent_contract.approve(sender=self.sn_contract.hardhat_account0,
                                   spender=self.sn_contract.contract.address,
                                   value=int(999_999 * 1e9))

        # Multi-contrib Factory
        self.sn_contrib_factory = SNContribFactoryContract(contract_json=sn_contrib_factory_json);

        # Setup Oxen ###############################################################################
        # Nodes ####################################################################################
        # Setup directories
        self.datadir      = datadir
        self.oxen_bin_dir = oxen_bin_dir
        if not os.path.exists(self.datadir):
            os.makedirs(self.datadir)
        vprint("Using '{}' for data files and logs".format(datadir))

        nodeopts       = dict(oxend=str(self.oxen_bin_dir / 'oxend'), datadir=datadir)
        self.eth_sns   = [Daemon(service_node=True, **nodeopts) for _ in range(len(SNExitMode) * 2)]
        self.sns       = [Daemon(service_node=True, **nodeopts) for _ in range(sns)]
        # The first plain node keeps every block's reward record (for get_block_rewards of any block).
        # The last keeps the raw uptime proofs it receives, from which the upgrade loads the nodes'
        # BLS12-381 pubkeys, as STF nodes do for mainnet's.
        self.nodes     = [Daemon(**nodeopts, extra_args=('--full-history',) if i == 0 else
                                 ('--keep-uptime-proofs',) if i == nodes - 1 else ()) for i in range(nodes)]
        self.proof_keeper = self.nodes[-1]
        self.all_nodes = self.sns + self.nodes + self.eth_sns

        # Wallets ##################################################################################
        self.wallets = []
        for name in ('Alice', 'Bob', 'Mike'):
            self.wallets.append(Wallet(
                node=self.nodes[len(self.wallets) % len(self.nodes)],
                name=name,
                rpc_wallet=str(self.oxen_bin_dir/'oxen-wallet-rpc'),
                datadir=datadir,
                existing_wallet=keep_data_dir))

        self.alice, self.bob, self.mike = self.wallets

        self.extrawallets = []
        for name in range(9):
            self.extrawallets.append(Wallet(
                node=self.nodes[len(self.extrawallets) % len(self.nodes)],
                name="extrawallet-"+str(name),
                rpc_wallet=str(self.oxen_bin_dir/'oxen-wallet-rpc'),
                datadir=datadir,
                existing_wallet=keep_data_dir))

        # Service nodes registered in the new token after the switch to BLS12-381: solo, with several
        # contributors, and with a staking requirement over 64 bits that isn't a multiple of the
        # rounding shift.  (Made after everything else so that the others keep their ports, which
        # static-startup's keys are by.)
        self.fold_solo, self.fold_multi, self.fold_roundup = (Daemon(service_node=True, **nodeopts) for _ in range(3))
        self.all_nodes += [self.fold_solo, self.fold_multi, self.fold_roundup]
        # A service node registered in the new token after the switch that a quorum deregisters
        self.fold_dereg = Daemon(service_node=True, **nodeopts)
        self.all_nodes.append(self.fold_dereg)
        # A plain node storing the chain in LMDB, the third storage mode beside the default SQLite and
        # --full-history
        self.lmdb_node = Daemon(**nodeopts, extra_args=('--db-backend=lmdb',))
        self.all_nodes.append(self.lmdb_node)

        # Interconnections
        for i in range(len(self.all_nodes)):
            for j in (2, 3, 5, 7, 11):
                k = (i + j) % len(self.all_nodes)
                if i != k:
                    self.all_nodes[i].add_peer(self.all_nodes[k])

        # Thread Pool ##############################################################################
        thread_pool                              = concurrent.futures.ThreadPoolExecutor()
        futures: List[concurrent.futures.Future] = []

        # Start Oxen SNs ###########################################################################
        vprint("Starting new oxend service nodes with RPC".format(self.sns[0].listen_ip), end="")
        for sn in self.sns:
            futures.append(thread_pool.submit(sn.start))
        for sn in self.eth_sns:
            futures.append(thread_pool.submit(sn.start))

        concurrent.futures.wait(futures)
        futures.clear()

        for sn in self.sns:
            vprint(" {}".format(sn.rpc_port), end="", flush=True, timestamp=False)

        for sn in self.eth_sns:
            vprint(" {}".format(sn.rpc_port), end="", flush=True, timestamp=False)

        # Start Oxen Nodes #########################################################################
        vprint(timestamp=False)
        vprint("Starting new regular oxend nodes with RPC on {} ports".format(self.nodes[0].listen_ip), end="")
        for d in self.nodes:
            vprint(" {}".format(d.rpc_port), end="", flush=True, timestamp=False)
            d.start()
        vprint(timestamp=False)
        for d in (self.fold_solo, self.fold_multi, self.fold_roundup, self.fold_dereg):
            vprint("Starting new-token service node with RPC on {}".format(d.rpc_port))
            d.start()
        vprint("Starting the LMDB node with RPC on {}".format(self.lmdb_node.rpc_port))
        self.lmdb_node.start()

        vprint("Waiting for all oxend's to get ready")
        for d in self.all_nodes:
            d.wait_for_json_rpc("get_info")
        self.state_changes = self.follow_log(self.nodes[0], re.compile(
                r"(Temporary decommission|Deregistration|Recommission) for service node[^:]*: ([0-9a-f]{64})|Updated state from block (\d+)"))

        vprint("Oxends are ready. Starting wallets in parallel")
        # Start wallet executables #################################################################
        for w in self.wallets:
            vprint("Starting new RPC wallet {w.name} at {w.listen_ip}:{w.rpc_port}".format(w=w))
            futures.append(thread_pool.submit(w.start))

        for w in self.extrawallets:
            vprint("Starting new RPC wallet {w.name} at {w.listen_ip}:{w.rpc_port}".format(w=w))
            futures.append(thread_pool.submit(w.start))

        concurrent.futures.wait(futures)
        futures.clear()

        # Create wallets ###########################################################################
        for w in self.wallets:
            futures.append(thread_pool.submit(w.ready))

        for w in self.extrawallets:
            futures.append(thread_pool.submit(w.ready))

        concurrent.futures.wait(futures)
        futures.clear()

        # Refresh wallets ##########################################################################
        for w in self.wallets:
            w.refresh()
            vprint("Wallet {w.name} is ready: {a}".format(w=w, a=w.address()))

        for w in self.extrawallets:
            w.refresh()
            vprint("Wallet {w.name} is ready: {a}".format(w=w, a=w.address()))

        for w in self.wallets:
            w.wait_for_json_rpc("refresh")

        for w in self.extrawallets:
            w.wait_for_json_rpc("refresh")

        configfile=self.datadir+'config.py'
        with open(configfile, 'w') as filetowrite:
            filetowrite.write('#!/usr/bin/python3\n# -*- coding: utf-8 -*-\nlisten_ip=\"{}\"\nlisten_port=\"{}\"\nwallet_listen_ip=\"{}\"\nwallet_listen_port=\"{}\"\nwallet_address=\"{}\"\nexternal_address=\"{}\"'.format(self.sns[0].listen_ip,self.sns[0].rpc_port,self.mike.listen_ip,self.mike.rpc_port,self.mike.address(),self.bob.address()))

        if resume_state:
            self.resume_later_stages(resume_state)
            return

        if not start_at_hf20:
            # Start blockchain setup ###################################################################
            # Mine some blocks; we need 100 per SN registration, and we can nearly 600 on fakenet before
            # it hits HF16 and kills mining rewards.  This lets us submit the first 5 SN registrations a
            # SN (at height 40, which is the earliest we can submit them without getting an occasional
            # spurious "Not enough outputs to use" error).
            # to unlock and the rest to have enough unlocked outputs for mixins), then more some more to
            # earn SN rewards.  We need 100 per SN registration, and each mined block gives us an input
            # of 18.9, which means each registration requires 6 inputs.  Thus we need a bare minimum of
            # 6(N-5) blocks, plus the 30 lock time on coinbase TXes = 6N more blocks (after the initial
            # 5 registrations).
            self.sync_nodes(self.mine(46), timeout=120)
            vprint("Submitting first round of service node registrations:", flush=True)
            self.mike.refresh()
            for sn in self.sns[0:5]:
                self.mike.register_sn(sn, OXEN_STAKING_REQUIREMENT)
                vprint(".", end="", flush=True, timestamp=False)
            vprint(timestamp=False)
            if len(self.sns) > 5:
                vprint("Going back to mining", flush=True)

                self.sync_nodes(self.mine(6*len(self.sns)), timeout=120)

                self.print_wallet_balances()
                self.mike.transfer(self.alice, coins(150))
                self.mike.transfer(self.bob, coins(150))
                vprint("Submitting more service node registrations: ", end="", flush=True)
                for sn in self.sns[5:-1]:
                    self.mike.register_sn(sn, OXEN_STAKING_REQUIREMENT)
                    vprint(".", end="", flush=True, timestamp=False)
                vprint(timestamp=False)
                vprint("Done.")

            self.print_wallet_balances()

            vprint("Mining 30 blocks to height 149 (registrations + blink quorum lag) and waiting for nodes to sync")
            self.sync_nodes(self.mine(29), timeout=120)
            for wallet in self.extrawallets:
                self.mike.transfer(wallet, coins(11))
            self.sync_nodes(self.mine(1), timeout=120) # Height 149

            self.print_wallet_balances()

            # Register the last SN through Bobs wallet (Has not done any others)
            # and also get 9 other wallets to contribute the rest of the node with a 10% operator fee
            self.bob.register_sn_for_contributions(sn=self.sns[-1], cut=10, amount=coins(28), staking_requirement=OXEN_STAKING_REQUIREMENT)
            self.sync_nodes(self.mine(20), timeout=120) # Height 169
            self.print_wallet_balances()
            for wallet in self.extrawallets:
                wallet.contribute_to_sn(self.sns[-1], coins(8))

            # Submit block to enter the BLS transition ##################################################
            self.sync_nodes(self.mine(1), timeout=120) # Height 170

            if stop_at_hf20:
                # FIXME: cleaner way to exit here
                assert False, "stopping at hf20"
        else:
            time.sleep(2) # if starting from hf20, give it a couple seconds to make sure oxend and wallets are all ready to go

        vprint("Sending fake lokinet/ss pings")
        for sn in self.sns:
            sn.ping()

        vprint("Send uptime proofs at height HF20 to propagate BLS pubkeys")
        for sn in self.sns:
            sn.send_uptime_proof()

        vprint("Waiting for proofs to propagate:", flush=True)
        for sn in self.sns:
            wait_for(lambda: all_service_nodes_proofed(sn), timeout=120)
        vprint(timestamp=False)

        # Key accounts for bootstrapping the network
        staker      = self.sn_contract.hardhat_account0
        beneficiary = self.sn_contract.hardhat_account1

        transition_eth_addr_no_0x = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

        # Construct the seed list for initiating the smart contract.
        # Note all SNs up to this point (HF < feature::ETH_BLS) had a 100 OXEN staking requirement
        oxen_staking_requirement     = OXEN_STAKING_REQUIREMENT
        seed_node_list      = []
        for sn in self.sns:
            node         = ContractSeedServiceNode(sn.get_service_keys().bls_pubkey, sn.get_service_keys().ed25519_pubkey)
            contributors = sn.sn_status()["service_node_state"]["contributors"]
            total_staked = 0

            for entry in contributors:
                contributor = ContractServiceNodeContributor(ContractServiceNodeStaker(staker.address, beneficiary.address),
                                                             int((rpc_amount(entry["amount"]) / oxen_staking_requirement * contract_staking_requirement)))
                # Use the oxen amount proportionally as the SENT amount
                total_staked += contributor.stakedAmount
                node.contributors.append(contributor)

            # Assign any left over SENT to be staked to the operator
            left_over_to_be_staked = contract_staking_requirement - total_staked
            if left_over_to_be_staked > 0:
                node.contributors[0].stakedAmount += left_over_to_be_staked

            seed_node_list.append(node)

        self.sn_contract.seedPublicKeyList(seed_node_list)
        vprint("Seeded BLS public keys into contract. Contract has {} SNs".format(self.sn_contract.totalNodes()))

        # Start the rewards contract after seeding the BLS public keys
        self.sn_contract.start()
        prev_contract_sn_count = self.sn_contract.totalNodes()

        try:
            self.sync_nodes(171, timeout=10)
        except:
            # if restarting saved chain old enough, gotta kickstart with a mined block, as every
            # pulse quorum will have timed out
            self.sync_nodes(self.mine(1), timeout=10)

        # Wait for pulse to make block to enter BLS hardfork (height 171 (172 "length", ugh)) ##########################
        # Wait for one specific node to hit HF21 and check post-fork eth balance
        h = self.eth_sns[0].height()
        while h < 172:
            time.sleep(0.25)
            h = self.eth_sns[0].height()

        rewards_response = self.eth_sns[0].get_accrued_rewards([transition_eth_addr_no_0x])[0]
        # FIXME: this expected value needs to be recomputed with respect to changes made in preparation for HF21
        #transition_balance_expected = 40840330916 # 40840330916520 but RPC divides by 1000
        #assert rewards_response.address == transition_eth_addr_no_0x, "Expected one SENT address with a balance, {}".format(transition_eth_addr_no_0x)
        #assert rewards_response.balance == transition_balance_expected, "Expected {} to have balance {}, not {}".format(transition_eth_addr_no_0x, transition_balance_expected, rewards_response.balance)

        # Wait for all nodes to sync up
        self.sync_nodes(172, timeout=120)

        # The nodes the HF21 transition left without contributors: localdev's transition data leaves
        # out one staking wallet (extrawallet-5's), so the node it staked in can't transition.  It
        # fails every quorum test from then on, and is decommissioned and then deregistered as soon as
        # quorums vote on it.
        self.untransitioned = {st['service_node_pubkey'] for st in self.sns[0].json_rpc("get_service_nodes", {"fields": {
                "service_node_pubkey": True, "contributors": True}}).json()['result']['service_node_states'] if not st.get('contributors')}

        # Register a SN via the Ethereum smart contract, half as multi-contrib,
        # half as solo nodes.
        for index, sn in enumerate(self.eth_sns):

            sn_pubkey = sn.get_service_keys().pubkey
            reg_json  = sn.get_ethereum_registration_args(staker.address)

            key = BLSPubkey(
                X=int(reg_json["bls_pubkey"][:64], 16),
                Y=int(reg_json["bls_pubkey"][64:128], 16)
            )

            sig = BLSSignatureParams(
                sigs0=int(reg_json["bls_signature"][:64], 16),
                sigs1=int(reg_json["bls_signature"][64:128], 16),
                sigs2=int(reg_json["bls_signature"][128:192], 16),
                sigs3=int(reg_json["bls_signature"][192:256], 16),
            )

            params = ServiceNodeParams(
                serviceNodePubkey=    int(reg_json["service_node_pubkey"], 16),
                serviceNodeSignature1=int(reg_json["service_node_signature"][:64], 16),
                serviceNodeSignature2=int(reg_json["service_node_signature"][64:128], 16),
                fee=int(0),
            )

            # First half of the nodes will be solo-nodes
            if node_index_is_solo_node(index, len(self.eth_sns)):
                # Staker provides collateral, all rewards go to the beneficiary
                contributors: list[ContractServiceNodeContributor] = [
                    ContractServiceNodeContributor(
                        ContractServiceNodeStaker(addr=staker.address, beneficiary=beneficiary.address),
                        stakedAmount=contract_staking_requirement,
                    )
                ]

                vprint("Preparing to submit registration to Eth w/ address {} for SN {} ({})\nContributors {}".format(staker.address, sn_pubkey, reg_json, contributors))
                self.sn_contract.addBLSPublicKey(sender=self.sn_contract.hardhat_account0,
                                                 key=key,
                                                 sig=sig,
                                                 params=params,
                                                 contributors=contributors)
            else:
                # Second half is multi-contrib nodes
                reserved: list[ReservedContributor] = [
                    ReservedContributor(addr=staker.address, amount=int(contract_staking_requirement / 2)),
                    ReservedContributor(addr=beneficiary.address, amount=int(contract_staking_requirement / 2)),
                ]

                self.sn_contrib_factory.deploy(account=self.sn_contract.hardhat_account0,
                                               key=key,
                                               sig=sig,
                                               params=params,
                                               reserved=reserved,
                                               manual_finalize=False)

        # NOTE: Fund hardhat account 1 w/ enough $SENT to fund their 50% of the
        # multi-contrib contracts
        beneficiary_required_sent: int = int((contract_staking_requirement / 2) * len(self.sn_contrib_factory.deployedContracts))

        print("HH Account 0 Balance: {} $SENT".format(self.sent_contract.balanceOf(address=self.sn_contract.hardhat_account0.address)))
        print("HH Account 1 Balance: {} $SENT".format(self.sent_contract.balanceOf(address=self.sn_contract.hardhat_account1.address)))

        self.sent_contract.approve(sender=self.sn_contract.hardhat_account0,
                                   spender=self.sn_contract.hardhat_account0.address,
                                   value=beneficiary_required_sent)
        self.sent_contract.transferFrom(sender=self.sn_contract.hardhat_account0,
                                        to=self.sn_contract.hardhat_account1.address,
                                        value=beneficiary_required_sent)

        print("HH Account 0 Balance: {} $SENT".format(self.sent_contract.balanceOf(address=self.sn_contract.hardhat_account0.address)))
        print("HH Account 1 Balance: {} $SENT".format(self.sent_contract.balanceOf(address=self.sn_contract.hardhat_account1.address)))


        for contract_addr in self.sn_contrib_factory.deployedContracts:
            contract = SNContribContract(address=contract_addr, contract_json=sn_contrib_json)

            assert contract.operator() == self.sn_contract.hardhat_account0.address, "Operator ({}) should be deployer {}".format(contract.operator(), self.sn_contract.hardhat_account0.address)

            # NOTE: Hardhat account 0 funds the multi-contrib
            self.sent_contract.approve(sender=self.sn_contract.hardhat_account0,
                                       spender=ethereum.web3_client.to_checksum_address(contract_addr),
                                       value=int(contract_staking_requirement / 2));
            contract.contributeFunds(account=self.sn_contract.hardhat_account0,
                                     amount=int(contract_staking_requirement / 2),
                                     beneficiary=beneficiary.address)

            # NOTE: Hardhat account 1 funds the multi-contrib
            self.sent_contract.approve(sender=self.sn_contract.hardhat_account1,
                                       spender=ethereum.web3_client.to_checksum_address(contract_addr),
                                       value=int(contract_staking_requirement / 2));
            contract.contributeFunds(account=self.sn_contract.hardhat_account1,
                                     amount=int(contract_staking_requirement / 2),
                                     beneficiary=beneficiary.address)


        # Advance the Arbitrum blockchain so that the SN registration is observed in oxen
        ethereum.evm_mine()
        ethereum.evm_mine()
        ethereum.evm_mine()

        # NOTE: Log all the SNs in the contract ####################################################
        contract_sn_id_it = 0
        contract_sn_dump  = ""
        while True:
            contract_sn        = self.sn_contract.serviceNodes(contract_sn_id_it)
            contract_sn_dump  += "  SN ID {} {}\n".format(contract_sn_id_it, vars(contract_sn))
            contract_sn_id_it  = contract_sn.next
            if contract_sn_id_it == 0:
                break

        # Verify registration was successful
        contract_sn_count          = self.sn_contract.totalNodes()
        expected_contract_sn_count = prev_contract_sn_count + len(self.eth_sns)
        vprint("Added node via Eth. Contract has {} SNs\n{}".format(contract_sn_count, contract_sn_dump))
        assert contract_sn_count == expected_contract_sn_count, f"Expected {contract_sn_count} service nodes, received {expected_contract_sn_count}"

        # Sleep and let pulse quorum do work
        vprint(f"Sleeping now, awaiting pulse quorum to generate blocks (& rewards for node), blockchain height is {self.eth_sns[0].height()}");

        # Wait until all contract-registered nodes are eligible to receive rewards
        total_sleep_time = 0
        sleep_time       = 4
        reward_eligible = [False for _ in range(len(self.eth_sns))]
        reward_eligible_counter = 0
        while reward_eligible_counter < len(reward_eligible):
            for i in range(len(self.eth_sns)):
                if reward_eligible[i]:
                    continue
                if self.eth_sns[i].sn_is_payable():
                    reward_eligible_counter += 1
                    reward_eligible[i] = True

            total_sleep_time += sleep_time
            if reward_eligible_counter < len(self.eth_sns):
                vprint(f"Still waiting, height = {self.eth_sns[0].height()}, {reward_eligible_counter} of {len(self.eth_sns)} nodes reward eligible");
                time.sleep(sleep_time)

        # Wait 1 block to receive rewards
        target_height = self.eth_sns[0].height() + 1;
        while self.eth_sns[0].height() < target_height:
            total_sleep_time += sleep_time
            time.sleep(sleep_time)

        vprint(f"Waking up after sleeping for {total_sleep_time}s, blockchain height is {self.eth_sns[0].height()}");

        # NOTE: Do tests
        transition_addr = "0x" + transition_eth_addr_no_0x
        rewarded = (transition_addr, beneficiary.address)
        accrued_before = {r.address.lower(): r.balance for r in self.eth_sns[0].get_accrued_rewards(list(rewarded))}
        accrued_before_height = self.eth_sns[0].height()
        # Taken in the background because the exit tests can still be running when these blocks
        # go by, and a block's record of its payout is only held while the block is recent
        block_rewards = self.capture_block_rewards({"HF21": hf22_height - 10, "HF22": hf22_height + 10})
        try:
            test_bls_claim_rewards(eth_sns=self.eth_sns, sn_contract=self.sn_contract, sent_contract=self.sent_contract, staker=staker, beneficiary=beneficiary);
            self.check("claim through the contract with the single-amount signature", True)
        except AssertionError as e:
            self.check("claim through the contract with the single-amount signature", False, str(e))
        expected_sns = self.sns + self.eth_sns
        if exit_tests:
            try:
                # The last solo node stays: the stake and exit checks after HF23 exit and re-stake a solo SESH node
                exited = test_sn_exits_by_request_signature_and_liquidation(
                        eth_sns=self.eth_sns, sn_contract=self.sn_contract, sesh=self.sent_contract, staker=staker, check=self.check,
                        candidates=range(len(self.eth_sns) - 1))
                expected_sns = [d for d in expected_sns if d not in exited]
                self.check("service node exits finished before HF22 ends", self.sns[0].height() <= hf22_height + 30,
                           "at height {}".format(self.sns[0].height()))
            except AssertionError as e:
                self.check("service node exits", False, str(e))
                expected_sns = self.sns

        self.check_through_hf22(hf22_height=hf22_height, rewarded=rewarded, accrued_before=accrued_before,
                                accrued_before_height=accrued_before_height, expected_sns=expected_sns,
                                block_rewards=block_rewards)

        if upgraded_contracts_dir is not None:
            upgraded_contracts_dir = pathlib.Path(upgraded_contracts_dir)
            sesh_watch = self.watch_sesh_pool(hf23_height) if not no_pool_rates else None
            try:
                hf23 = self.cross_hf23(upgraded_contracts_dir=upgraded_contracts_dir, hf23_height=hf23_height,
                                       staker=staker, beneficiary=beneficiary, transition_addr=transition_addr)
                if hf23 is not None:
                    hf23 = self.upgrade_and_switch(hf23=hf23, upgraded_contracts_dir=upgraded_contracts_dir,
                                                   staker=staker, beneficiary=beneficiary, transition_addr=transition_addr)
            except Exception:
                hf23 = None
                self.check("the HF23, contract upgrade and BLS12-381 switch checks ran to the end", False, traceback.format_exc())
            if hf23 is not None and not no_pool_rates:
                try:
                    self.pool_rates(hf23=hf23, upgraded_contracts_dir=upgraded_contracts_dir, hf23_height=hf23_height,
                                    beneficiary=beneficiary, transition_addr=transition_addr, sesh_watch=sesh_watch)
                except Exception:
                    self.check("the pool rate checks ran to the end", False, traceback.format_exc())
            if sesh_watch is not None:
                self.close_sesh_watch(sesh_watch)

        # NOTE: Tests complete
        elapsed_time = time.perf_counter() - begin_time
        vprint("Local Devnet SN network setup complete in {}s!".format(elapsed_time))
        vprint("Communicate with daemon on ip: {} port: {}".format(self.sns[0].listen_ip,self.sns[0].rpc_port))

    def watch_sesh_pool(self, hf23_height):
        """Records, as of every block from HF23 on, what oxend has of SESH's pool rate: the SESH pool
        rate votes (pending or passed), the nodes with a SESH pool rate vote transaction in their
        pools, the header's rate for SESH (index 0), and SESH's pool reward and block payout in the
        block; and the pool contract's own SESH reading.  close_sesh_watch checks them.  Also the
        number of pool rate votes pending, which close_sesh_watch reports."""
        node = self.sns[0]
        sesh = self.sent_contract.contract.address.lower()
        seen = {}
        stop = threading.Event()
        def sesh_votes(txs):
            for tx in txs:
                extra = tx.get('extra', {})
                types = extra.get('type')
                if 'ethereum_pool_rate_vote' in (types if isinstance(types, list) else [types]) and str(extra.get('token', '')).lower() == sesh:
                    yield tx['tx_hash'][:16]
        def run():
            while not stop.wait(0.25):
                try:
                    top = node.height() - 1
                    if top < hf23_height or top in seen:
                        continue
                    votes = node.json_rpc("get_pool_rate_votes").json()['result']
                    if votes.get('height') != top:
                        continue
                    pooled = []
                    for d in self.all_nodes:
                        try:
                            txs = d.json_rpc("get_transactions", {"memory_pool": True, "tx_extra": True}).json()['result'].get('txs', [])
                        except Exception:
                            continue  # (a node stopped by a stage)
                        pooled += ["{} {}".format(d.name, t) for t in sesh_votes(txs)]
                    seen[top] = dict(votes=[v['txid'][:16] for v in votes['votes'] if v['token'].lower() == sesh], pooled=pooled,
                                     reading=self.sn_contract.seshPoolRewardRate(),
                                     pending=sum(1 for v in votes['votes'] if not v.get('passed')))
                except Exception as e:
                    vprint("SESH pool watch: {}".format(e))
        threading.Thread(target=run, daemon=True).start()
        return dict(seen=seen, stop=stop, sesh=sesh, start=hf23_height)

    def close_sesh_watch(self, watch):
        """Checks, for the blocks from HF23 to now, before and after SESH's pool rate was set to 0 on
        the contract (self.sesh_disabled_at): no SESH pool rate vote and no transaction for one in any
        node's pool (in the blocks watch_sesh_pool caught), and SESH at 0 in every header and at 0
        pool reward and payout in every block.  Does nothing if the watch is already closed."""
        if watch['stop'].is_set():
            return
        watch['stop'].set()
        node, sesh, seen = self.sns[0], watch['sesh'], watch['seen']
        end = node.height() - 1
        disabled_at = getattr(self, 'sesh_disabled_at', None)
        def part(lo, hi, what):
            heights = range(lo, hi + 1)
            if not heights:
                self.report("No blocks {}: SESH's pool rate isn't checked there".format(what))
                return
            nonzero = []
            for h in heights:
                header = node.json_rpc("get_block_header_by_height", {"height": h}).json()['result']['block_header']
                # (Only the --full-history node has every block's payout)
                rewards = {e['token'].lower(): e for e in self.nodes[0].json_rpc("get_block_rewards", {"height": h}).json()['result'].get('rewards', [])}
                r = rewards.get(sesh, {})
                got = (header_rates(header).get(sesh, 0), rpc_amount(r.get('pool_reward', 0)), rpc_amount(r.get('block_payout', 0)))
                if any(got):
                    nonzero.append((h, got))
            caught = [h for h in heights if h in seen]
            voted = {h: seen[h]['votes'] for h in caught if seen[h]['votes']}
            pooled = {h: seen[h]['pooled'] for h in caught if seen[h]['pooled']}
            readings = [seen[h]['reading'] for h in caught]
            self.check("blocks {} to {} ({}): oxend has no SESH pool rate vote, pending or passed, nor a transaction for one in "
                       "any node's pool, and SESH's header rate, pool reward and payout are 0".format(lo, hi, what),
                       not nonzero and not voted and not pooled and len(caught) > 0,
                       "the contract's SESH reading from {} to {}; votes and pools seen in {} of {} blocks; votes {}, pooled {}, "
                       "nonzero (height, (rate, pool reward, payout)) {}".format(
                           min(readings, default=None), max(readings, default=None), len(caught), len(heights),
                           dict(list(voted.items())[:3]), dict(list(pooled.items())[:3]), nonzero[:3]))
        most = max((v['pending'] for v in seen.values()), default=0)
        spans = []
        for h in sorted(h for h, v in seen.items() if v['pending'] == most):
            if spans and h == spans[-1][1] + 1:
                spans[-1][1] = h
            else:
                spans.append([h, h])
        self.report("At most {} pool rate votes pending at once from height {} (in {} blocks seen): at heights {}".format(
                most, watch['start'], len(seen), ", ".join(str(a) if a == b else "{}-{}".format(a, b) for a, b in spans)))
        if disabled_at is None:
            part(watch['start'], end, "SESH's pool rate never set to 0 on the contract")
        else:
            part(watch['start'], disabled_at, "with SESH's positive rate on the pool contract")
            part(disabled_at + 1, end, "after SESH's pool rate was set to 0 on the contract")

    def stress_pending_events(self, nodes, threads, timeout=20):
        """Starts `threads` threads per node of `nodes` calling get_pending_events (with
        include_mempool) back to back until the returned dict's `stop` is set; it counts the calls
        that answered per node, and lists those that didn't within `timeout` seconds."""
        stress = dict(stop=threading.Event(), calls={d.name: 0 for d in nodes}, slow=[], threads=[],
                      nodes=nodes, per_node=threads, timeout=timeout)
        lock = threading.Lock()
        def run(d):
            while not stress['stop'].is_set():
                try:
                    requests.post('http://{}:{}/json_rpc'.format(d.listen_ip, d.rpc_port), timeout=timeout,
                                  json={"jsonrpc": "2.0", "id": "0", "method": "get_pending_events",
                                        "params": {"include_mempool": True}}).raise_for_status()
                    with lock:
                        stress['calls'][d.name] += 1
                except requests.exceptions.Timeout:
                    with lock:
                        stress['slow'].append((d.name, time.strftime('%H:%M:%S')))
                    return
                except Exception:
                    time.sleep(0.1)
        for d in nodes:
            for _ in range(threads):
                t = threading.Thread(target=run, args=(d,), daemon=True)
                t.start()
                stress['threads'].append(t)
        return stress

    def report(self, what):
        """Records an observation that isn't a pass/fail check, for the summary."""
        self.reports.append(what)
        vprint("REPORT: {}".format(what))

    def follow_log(self, d, pattern):
        """Collects, in the background from now on, the groups of each line of `d`'s log matching the
        compiled regex `pattern`.  oxend rotates its log (oxen.log becomes oxen.1.log, and a new
        oxen.log starts) often at trace level, so it is read as it is written: through the open file
        to the end of a rotated one, then the new one.  Returns the list it fills, and an event that
        stops it."""
        found = []
        stop = threading.Event()
        path = pathlib.Path(d.datadir) / 'oxen.log'
        def run():
            f = None
            while not stop.wait(0.2):
                try:
                    if f is None:
                        f = open(path, errors='replace')
                        f.seek(0, os.SEEK_END)
                    for line in f:
                        m = pattern.search(line)
                        if m:
                            found.append(m.groups())
                    if os.stat(path).st_ino != os.fstat(f.fileno()).st_ino:
                        for line in f:
                            m = pattern.search(line)
                            if m:
                                found.append(m.groups())
                        f.close()
                        f = open(path, errors='replace')
                except FileNotFoundError:
                    pass
                except Exception as e:
                    vprint("following {}'s log: {}".format(d.name, e))
        threading.Thread(target=run, daemon=True).start()
        return found, stop

    def pool_only(self, d, others):
        """The transactions in `d`'s pool that are in none of `others`' pools, each described by its
        decoded L2 event (its type, service node and L2 height)."""
        def pool(n):
            txs = n.json_rpc("get_transactions", {"memory_pool": True, "tx_extra": True}).json()['result'].get('txs', [])
            return {tx['tx_hash']: tx.get('extra', {}) for tx in txs if tx.get('in_pool')}
        theirs = set().union(*(pool(n) for n in others))
        described = {}
        for txid, extra in pool(d).items():
            if txid not in theirs:
                types = extra.get('type')
                described[txid] = dict(
                        types=[t for t in (types if isinstance(types, list) else [types]) if t and t.startswith('ethereum')],
                        sn=str(extra.get('service_node_pubkey', '')), l2_height=extra.get('l2_height'))
        return described

    def rejected_turns(self, rejections, turns, txids):
        """How many of `turns` (heights a node produced in round 0) a validator rejected for each of
        `txids`, by the validator's STALE_TX_REJECTION lines `rejections`."""
        rejected = {}
        for h, txid in {(int(h), txid) for h, rnd, txid in rejections if rnd == '0'}:
            if h in turns and txid in txids:
                rejected[txid] = rejected.get(txid, 0) + 1
        return rejected

    def later_round(self, heights):
        """Those of `heights` whose block was made in a pulse round past the first."""
        node = self.sns[0]
        return [h for h in heights if h < node.height()
                and json.loads(node.json_rpc("get_block", {"height": h}).json()['result']['json']).get('pulse', {}).get('round', 0) > 0]

    def report_state_changes(self):
        """Reports every decommission, recommission and deregistration of the run, with the height of
        the block it was in, from the --full-history node's log."""
        found, stop = self.state_changes
        stop.set()
        # The log can have a change more than once: a rescan (stage 5 pops this node below HF23)
        # logs every change again
        changes, pending = {}, []
        for kind, pk, height in found:
            if kind:
                pending.append((kind, pk))
            elif height and pending:
                changes.update(("{} {}@{}".format({"Temporary decommission": "decommission"}.get(k, k.lower()), pk[:8], height), None)
                               for k, pk in pending)
                pending = []
        changes = list(changes)
        self.report("Service node state changes in the run: {}".format(changes or "none"))

    def report_block_cadence(self):
        """Reports the pulse part of the chain's pace, from the --full-history node: the average
        interval between blocks, and how many needed a pulse round past the first."""
        node = self.nodes[0]
        top = node.height() - 1
        stamps, rounds = {}, {}
        for h in range(1, top + 1):
            blk = json.loads(node.json_rpc("get_block", {"height": h}).json()['result']['json'])
            stamps[h] = blk['timestamp']
            pulse = blk.get('pulse') or {}
            if pulse.get('validator_bitset'):
                rounds[h] = pulse.get('round', 0)
        if not rounds:
            self.report("No pulse blocks up to height {}".format(top))
            return
        first = min(rounds)
        late = sorted(h for h, r in rounds.items() if r > 0)
        self.report("Pulse blocks {} to {}: on average {:.2f} s apart; {} of {} needed a round past the first {}".format(
                first, top, (stamps[top] - stamps[first]) / (top - first), len(late), top - first + 1,
                {h: rounds[h] for h in late[:20]}))

    def check(self, what, ok, detail=""):
        self.checks.append((what, ok, detail))
        vprint("CHECK {}: {}{}".format("PASS" if ok else "FAIL", what, " ({})".format(detail) if detail else ""))

    def capture_block_rewards(self, heights):
        """Starts recording, in the background, get_block_rewards of each of `heights` (a dict of
        name: height) as soon as the chain is past it.  Returns the dict (name: result) it fills."""
        got = {}
        node = self.sns[0]
        def run():
            expiry = time.time() + 3600
            while len(got) < len(heights) and time.time() < expiry:
                try:
                    h = node.height()
                    for name, height in heights.items():
                        if name not in got and h > height:
                            got[name] = node.json_rpc("get_block_rewards", {"height": height}).json()['result']
                except Exception as e:
                    vprint("get_block_rewards capture: {}".format(e))
                time.sleep(2)
        threading.Thread(target=run, daemon=True).start()
        return got

    def check_through_hf22(self, *, hf22_height, rewarded, accrued_before, accrued_before_height, expected_sns,
                           block_rewards, blocks_into_hf22=30, timeout=1800):
        """Waits for the chain to get `blocks_into_hf22` blocks past HF22, then checks it."""
        # The first block with 12 active service nodes, and so the first pulse block
        hf20_height = 170
        target = hf22_height + blocks_into_hf22
        node = self.sns[0]
        vprint("Waiting for height {} ({} blocks into HF22 at {})".format(target, blocks_into_hf22, hf22_height))
        expiry = time.time() + timeout
        while True:
            h = node.height()
            if h > target:
                break
            if time.time() > expiry:
                self.check("chain reaches height {}".format(target), False, "stuck at {}".format(h))
                return
            time.sleep(2)
        self.check("chain reaches height {}".format(target), True, "top {}".format(node.height() - 1))
        self.sync_nodes(target + 1, timeout=120)

        # Pulse blocks all the way: from HF20's block on, every block is made by a pulse quorum (no PoW)
        headers = node.json_rpc("get_block_header_by_height", {"heights": list(range(hf20_height, target + 1))}).json()['result']['block_headers']
        pow_blocks = [b['height'] for b in headers if not b.get('pulse', {}).get('validator_bitset')]
        self.check("every block from {} to {} is a pulse block".format(hf20_height, target), not pow_blocks,
                   "PoW blocks at {}".format(pow_blocks[:10]) if pow_blocks else "")
        info = node.json_rpc("get_info").json()['result']
        self.check("the network is at HF22", info.get('hard_fork') == 22, "hard_fork {}".format(info.get('hard_fork')))
        sns = node.json_rpc("get_service_nodes", {"fields": {"service_node_pubkey": True, "active": True, "funded": True, "contributors": True,
                                                             "last_decommission_reason_consensus_all": True}}).json()['result']['service_node_states']
        active = sum(1 for s in sns if s['active'] and s['funded'])
        self.check("at least 12 active service nodes", active >= 12, "{} active of {}".format(active, len(sns)))
        active_pks = {s['service_node_pubkey'] for s in sns if s['active'] and s['funded']}
        # The nodes the HF21 transition left without contributors are decommissioned for failing it, or
        # already deregistered (their quorums vote once they have been up for a proof's validity)
        listed = {s['service_node_pubkey']: s for s in sns}
        failed_transition = 1 << 8
        missing = [d.name for d in expected_sns if d.get_service_keys().pubkey not in active_pks | self.untransitioned]
        self.check("every service node the devnet started is active, but those the HF21 transition left without contributors, "
                   "which are decommissioned for failing the transition or already deregistered",
                   not missing and all(pk not in listed or (not listed[pk]['active'] and listed[pk].get('last_decommission_reason_consensus_all', 0)
                                                            & failed_transition) for pk in self.untransitioned),
                   "not active: {}; left without contributors at HF21: {}".format(
                       missing, {pk[:8]: (listed[pk]['active'], listed[pk].get('last_decommission_reason_consensus_all')) if pk in listed
                                 else "deregistered" for pk in self.untransitioned}))

        # Every node on the same chain
        hashes = {}
        for d in self.all_nodes:
            hashes.setdefault(d.json_rpc("get_block_header_by_height", {"height": target}).json()['result']['block_header']['hash'], []).append(d.name)
        self.check("every node has the same block at height {}".format(target), len(hashes) == 1,
                   "{} different hashes".format(len(hashes)) if len(hashes) != 1 else "")

        # Rewards accrue for the SESH nodes' addresses
        after = {r.address.lower(): r.balance for r in node.get_accrued_rewards(list(rewarded))}
        for addr in rewarded:
            b, a = accrued_before.get(addr.lower(), 0), after.get(addr.lower(), 0)
            self.check("rewards accrue to {} from height {} to {}".format(addr, accrued_before_height, target),
                       a > b, "{} -> {}".format(b, a))

        # get_block_rewards: one SESH entry in each era
        sesh = self.sent_contract.contract.address.lower()
        for era in ("HF21", "HF22"):
            r = block_rewards.get(era)
            if r is None:
                self.check("get_block_rewards of an {} block".format(era), False, "not queried")
                continue
            height = r.get('height')
            entries = r.get('rewards', [])
            ok = (len(entries) == 1 and entries[0]['token'].lower() == sesh and 'pool_reward' in entries[0]
                  and 'fixed_reward' not in entries[0]
                  and 'block_payout' in entries[0] and entries[0].get('carried') == '0x0')
            self.check("get_block_rewards of {} block {} is one SESH entry".format(era, height), ok, json.dumps(r))

    def wait_for_top(self, height, timeout=900):
        """Waits until the network's top block is at least `height`; returns False on timeout."""
        expiry = time.time() + timeout
        while self.sns[0].height() <= height:
            if time.time() > expiry:
                return False
            time.sleep(1)
        return True

    def capture_pulse_quorum_sizes(self, first, last):
        """Starts recording, in the background, the number of validators of the pulse quorum of each
        block from `first` to `last` while it is the next block's.  Returns the dict (height:
        validators) it fills."""
        sizes = {}
        node = self.sns[0]
        def run():
            expiry = time.time() + 3600
            while time.time() < expiry and (last not in sizes):
                try:
                    q = node.json_rpc("get_quorum_state", {"quorum_type": 3}).json()['result']['quorums']
                    if q and first <= q[0]['height'] <= last:
                        sizes.setdefault(q[0]['height'], len(q[0]['quorum']['validators']))
                except Exception as e:
                    vprint("pulse quorum capture: {}".format(e))
                time.sleep(1)
        threading.Thread(target=run, daemon=True).start()
        return sizes

    def omq_request(self, node, endpoint, *data):
        """Makes an OxenMQ request of `node`'s quorumnet port (through omq_request.py, run by a python
        with the oxenmq module: $OMQ_PYTHON, or the system's), returning the reply's parts."""
        keys = node.get_service_keys()
        script = pathlib.Path(__file__).resolve().parent / 'omq_request.py'
        proc = subprocess.run([os.environ.get('OMQ_PYTHON', '/usr/bin/python3'), '-I', str(script),
                               'curve://{}:{}/{}'.format(node.listen_ip, node.qnet_port, keys.x25519_pubkey),
                               endpoint, *[d.hex() for d in data]],
                              capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            raise RuntimeError("OxenMQ request {} failed: {}".format(endpoint, proc.stderr))
        return json.loads(proc.stdout)

    def deploy_fold(self, artifact):
        """Deploys the fake FOLD as account 9's first contract, at the address localdev's config has
        for it, with its whole supply held by account 9; returns it."""
        w3 = ethereum.web3_client
        fold_account = w3.eth.account.from_key(FOLD_ACCOUNT_KEY)
        if w3.eth.get_transaction_count(fold_account.address) != 0:
            raise AssertionError("account 9 ({}) has already sent transactions, so the fake FOLD can't get its address".format(
                    fold_account.address))
        woxen = artifact('MockWOXEN')
        tx = ethereum.send_tx("Deploy the fake FOLD", fold_account, w3.eth.contract(abi=woxen['abi'], bytecode=woxen['bytecode']).constructor(
                "Fake FOLD", "FOLD", FOLD_SUPPLY))
        address = w3.eth.get_transaction_receipt(tx)['contractAddress']
        if address.lower() != FOLD_TOKEN.lower():
            raise AssertionError("the fake FOLD was deployed at {}, not {}".format(address, FOLD_TOKEN))
        return ethereum.ERC20Contract(FOLD_TOKEN, woxen)

    def cross_hf23(self, *, upgraded_contracts_dir, hf23_height, staker, beneficiary, transition_addr, blocks_into_hf23=40):
        """Takes the network across HF23 on the contracts deployed before the upgrade, as mainnet
        crosses it, and checks it there: the blocks, fees, currencies and rewards across HF23, and
        SESH claims, which oxend signs with BN254 as the single SESH amount until the switch to
        BLS12-381.  Then exits from the contract the nodes that oxend has removed, as the nodes that
        did not upgrade are exited between HF23 and the upgrade."""
        node = self.sns[0]
        full = self.nodes[0]
        sesh = self.sent_contract.contract.address.lower()
        fold_token = FOLD_TOKEN.lower()
        artifact = upgraded_artifacts(upgraded_contracts_dir)

        start = node.height() - 1
        self.check("stage 2 starts at HF22, well before HF23", start < hf23_height - 25, "at height {}".format(start))
        fold = self.deploy_fold(artifact)
        fold_account = ethereum.web3_client.eth.account.from_key(FOLD_ACCOUNT_KEY)
        # The grandfather cutoff is the time the upgrade is announced, which on mainnet is ten days
        # before HF23: here, now, after stage 1's exits.
        cutoff = ethereum.web3_client.eth.get_block('latest')['timestamp']
        # Stage 1's exit after the wait time left the L2 clock a month ahead of the nodes', which
        # stamp exit and liquidation signatures with their own clocks
        self.sn_contract.setSignatureExpiry(365 * 86400)

        self.check_wallet_transfer(self.alice, self.bob, coins(5), "under HF22")

        # Crossing HF23 #############################################################################
        # Pulse quorums of past heights aren't kept, so each block's quorum size is taken while it is
        # the next block's (the active nodes, and so the size, can change from block to block)
        quorum_sizes = self.capture_pulse_quorum_sizes(hf23_height - 3, hf23_height + blocks_into_hf23)
        if not self.wait_for_top(hf23_height - 2):
            self.check("the network reaches HF23", False, "stuck at {}".format(node.height() - 1))
            return
        # The last HF22 state: wait for block HF23-1, and take the fees before HF23's block
        while node.height() < hf23_height:
            time.sleep(0.2)
        fee_fields = {"fields": {"service_node_pubkey": True, "operator_fee": True, "staking_token": True,
                                 "active": True, "contributors": True}}
        fees_before = {s['service_node_pubkey']: s['operator_fee'] for s in
                       node.json_rpc("get_service_nodes", fee_fields).json()['result']['service_node_states']}
        lifetime_before, _ = self.lifetime_rewards(node)
        sampled_at = node.height() - 1
        self.check("the fees before HF23 are those of its last HF22 block", sampled_at == hf23_height - 1,
                   "taken at height {}".format(sampled_at))

        if not self.wait_for_top(hf23_height + 1):
            self.check("the network reaches HF23", False, "stuck at {}".format(node.height() - 1))
            return
        sesh_at_hf23 = {r.address.lower(): r.balance for r in node.get_accrued_rewards([transition_addr, beneficiary.address], token=sesh)}
        fold_at_hf23 = {r.address.lower(): r.balance for r in node.get_accrued_rewards([transition_addr, beneficiary.address], token=fold_token)}
        fold_from = node.height() - 1

        target = hf23_height + blocks_into_hf23
        if not self.wait_for_top(target):
            self.check("chain reaches height {}".format(target), False, "stuck at {}".format(node.height() - 1))
            return
        end = node.height() - 1
        sesh_at_end = {r.address.lower(): r.balance for r in node.get_accrued_rewards([transition_addr, beneficiary.address], token=sesh)}
        fold_at_end = {r.address.lower(): r.balance for r in node.get_accrued_rewards([transition_addr, beneficiary.address], token=fold_token)}
        self.check("chain reaches height {} ({} blocks into HF23)".format(target, blocks_into_hf23), True, "top {}".format(end))
        self.sync_nodes(end + 1, timeout=120)
        hashes = {d.json_rpc("get_block_header_by_height", {"height": end}).json()['result']['block_header']['hash'] for d in self.all_nodes}
        self.check("every node has the same block at height {}".format(end), len(hashes) == 1)

        # The first HF23 block carries rates [0, 0]: the header lists only non-zero rates, and the
        # block rewards have an entry for each of its currencies
        header = node.json_rpc("get_block_header_by_height", {"height": hf23_height}).json()['result']['block_header']
        currencies = node.json_rpc("get_block_rewards", {"height": hf23_height}).json()['result'].get('rewards', [])
        self.check("the first HF23 block's header carries rates [0, 0]",
                   header.get('major_version') == 23 and header.get('l2_rates') == {} and len(currencies) == 2,
                   "major_version {}, l2_rates {}, {} currencies".format(header.get('major_version'), header.get('l2_rates'), len(currencies)))

        # Pulse blocks under the HF23 quorum rule: each block signed by ceil(2/3) of its quorum's
        # validators, where before HF23 there are 11 of them and 7 sign.
        headers = full.json_rpc("get_block_header_by_height", {"heights": list(range(hf23_height - 1, end + 1))}).json()['result']['block_headers']
        bad = []
        missing = []
        for b in headers:
            validators = quorum_sizes.get(b['height'])
            if validators is None:
                missing.append(b['height'])
                continue
            bitset = b.get('pulse', {}).get('validator_bitset', 0)
            required = (2 * validators + 2) // 3 if b['height'] >= hf23_height else 7
            if (not bitset or bitset >= (1 << validators) or bin(bitset).count('1') < required
                    or (b['height'] < hf23_height) != (validators == 11)):
                bad.append((b['height'], validators, bitset))
        sizes = sorted({(v, h) for h, v in quorum_sizes.items() if hf23_height - 1 <= h <= end})
        self.check("every block from {} is a pulse block under the HF23 quorum rule".format(hf23_height),
                   not bad and not missing,
                   "bad: {}; no quorum size for {}".format(bad[:5], missing[:5]) if bad or missing else
                   "quorum sizes by height: {}".format(
                       ", ".join("{} validators from {}".format(v, min(h for vv, h in sizes if vv == v)) for v in sorted({v for v, _ in sizes}))))

        # Fees in basis points (the nearest to the old portions) and SESH as every node's staking token
        states = node.json_rpc("get_service_nodes", fee_fields).json()['result']['service_node_states']
        fee_bad = [(s['service_node_pubkey'][:10], fees_before.get(s['service_node_pubkey']), s['operator_fee']) for s in states
                   if s['service_node_pubkey'] in fees_before
                   and (s['operator_fee'] % 100 != 0 or abs(s['operator_fee'] - fees_before[s['service_node_pubkey']]) > 50)]
        self.check("every node's fee is the nearest basis point to its old portions", not fee_bad,
                   "differ: {}".format(fee_bad) if fee_bad else "{} nodes, fees (millionths) {}".format(
                       len(states), sorted({s['operator_fee'] for s in states})))
        token_bad = [s['service_node_pubkey'][:10] for s in states if str(s.get('staking_token', '')).lower() != sesh]
        self.check("every node's staking token is SESH", not token_bad, "not: {}".format(token_bad) if token_bad else "")

        # get_block_rewards: one SESH entry before HF23, both currencies from it, with the payout identity
        def block_rewards(height):
            return full.json_rpc("get_block_rewards", {"height": height}).json()['result']
        before = block_rewards(hf23_height - 1)
        entries = before.get('rewards', [])
        self.check("get_block_rewards of block {} (HF22) is one SESH entry".format(hf23_height - 1),
                   len(entries) == 1 and entries[0]['token'].lower() == sesh, json.dumps(before))
        carried = {e['token'].lower(): rpc_amount(e.get('carried', 0)) for e in entries}
        problems = []
        payouts = {sesh: 0, fold_token: 0}
        for height in range(hf23_height, end + 1):
            r = block_rewards(height)
            by_token = {e['token'].lower(): e for e in r.get('rewards', [])}
            if set(by_token) != {sesh, fold_token}:
                problems.append((height, "tokens {}".format(sorted(by_token))))
                continue
            if rpc_amount(by_token[sesh]['pool_reward']) != 0:
                problems.append((height, "SESH pool_reward {}".format(by_token[sesh]['pool_reward'])))
            if rpc_amount(by_token[fold_token].get('fixed_reward', 0)) != FOLD_FLAT_REWARD:
                problems.append((height, "FOLD fixed_reward {}".format(by_token[fold_token].get('fixed_reward'))))
            for token, e in by_token.items():
                if 'block_payout' not in e or 'carried' not in e:
                    problems.append((height, "{} has no payout record".format(token)))
                    continue
                expected = (rpc_amount(e['pool_reward']) + rpc_amount(e.get('fixed_reward', 0))
                            + carried.get(token, 0) - rpc_amount(e['carried']))
                if rpc_amount(e['block_payout']) != expected:
                    problems.append((height, "{} payout {} != {}".format(token, rpc_amount(e['block_payout']), expected)))
                carried[token] = rpc_amount(e['carried'])
                if fold_from < height <= end:
                    payouts[token] += rpc_amount(e['block_payout'])
        self.check("get_block_rewards from {} to {}: SESH and FOLD, SESH's pool reward 0, FOLD's fixed reward the flat "
                   "emission, block_payout = pool_reward + fixed_reward + previous carried - carried".format(hf23_height, end),
                   not problems, "problems: {}".format(problems[:5]) if problems else "")

        # FOLD accrues from HF23, the same per node whatever its stake; SESH stops
        paying = {}
        for s in states:
            if not s.get('active'):
                continue
            beneficiaries = {c.get('beneficiary', '').lower() for c in s.get('contributors', [])}
            if len(beneficiaries) == 1:
                paying.setdefault(beneficiaries.pop(), []).append(s['service_node_pubkey'])
        per_node = {}
        for addr in (transition_addr.lower(), beneficiary.address.lower()):
            n = len(paying.get(addr, []))
            if n:
                per_node[addr] = (fold_at_end[addr] - fold_at_hf23[addr]) / n
        shares = list(per_node.values())
        self.check("FOLD accrues from HF23, the same per node whatever its stake",
                   len(shares) == 2 and min(shares) > 0 and abs(shares[0] - shares[1]) <= (end - fold_from) * 2,
                   "per node from {} to {}: {} (nodes paying each: {}; FOLD paid out {})".format(
                       fold_from, end, per_node, {a: len(v) for a, v in paying.items()}, payouts[fold_token]))
        self.check("SESH accrues no more after HF23", sesh_at_end == sesh_at_hf23,
                   "{} -> {}".format(sesh_at_hf23, sesh_at_end))

        # Claims until the switch: oxend signs any height's SESH, as the single amount, with BN254
        reply = self.omq_request(node, 'bls.get_rewards', omq_rewards_request(beneficiary.address, end - 1))
        self.check("bls.get_rewards signs an HF23 height", reply[0] == '200', "replied {}".format(reply[0]))
        resp = node.get_bls_rewards(beneficiary.address).get('result', {})
        self.check("bls_rewards_request at an HF23 height gives the single SESH amount and no balances",
                   'amount' in resp and 'balances' not in resp,
                   "at height {}: amount {}, balances {}".format(resp.get('height'), resp.get('amount'), resp.get('balances')))
        try:
            test_bls_claim_rewards(eth_sns=self.eth_sns, sn_contract=self.sn_contract, sent_contract=self.sent_contract,
                                   staker=staker, beneficiary=beneficiary, staker_unpaid=False)
            self.check("after HF23, a SESH claim with the single-amount signature succeeds against the deployed contract", True)
        except AssertionError as e:
            self.check("after HF23, a SESH claim with the single-amount signature succeeds against the deployed contract", False, str(e))

        votes = node.json_rpc("get_pool_rate_votes").json()['result']
        self.check("get_pool_rate_votes has no votes", votes.get('votes') == [], json.dumps(votes))
        accrued = node.get_accrued_rewards([beneficiary.address], token=sesh)[0]
        self.check("get_accrued_rewards gives amounts in both currencies", set(accrued.amounts) == {sesh, fold_token},
                   json.dumps(accrued.amounts))

        removed = self.exit_removed_nodes()
        return dict(artifact=artifact, fold=fold, fold_account=fold_account, cutoff=cutoff, removed=removed,
                    lifetime_before=lifetime_before, lifetime_before_height=sampled_at)

    def exit_removed_nodes(self, timeout=600):
        """Exits from the contract, each by a BN254-signed exit, every node that oxend has removed and
        that the contract still holds, as the nodes that did not upgrade are exited between HF23 and
        the upgrade; checks that oxend confirms the exits and that the contract's nodes are then
        oxend's registered nodes.  Returns, by Ed25519 pubkey, each exited node's operator
        beneficiary and the time of its exit."""
        node = self.sns[0]
        w3 = ethereum.web3_client
        in_contract = self.sn_contract.ed25519_keys()
        exited = {}
        for e in node.json_rpc("bls_exit_liquidation_list").json()['result']:
            pk = e['service_node_pubkey']
            if pk not in in_contract:
                continue
            record = self.sn_contract.serviceNodes(self.sn_contract.serviceNodeIDByEd25519(pk))
            r = node.get_exit_liquidation_request(pk, liquidate=False)['result']
            tx = self.sn_contract.exitBLSPublicKeyWithSignature(
                    key=BLSPubkey(X=int(r['bls_pubkey'][:64], 16), Y=int(r['bls_pubkey'][64:128], 16)), timestamp=r['timestamp'],
                    sig=BLSSignatureParams(*(int(r['signature'][i:i + 64], 16) for i in range(0, 256, 64))), ids=r['non_signer_indices'])
            receipt = w3.eth.get_transaction_receipt(tx)
            exited[pk] = dict(beneficiary=record.contributors[0][0][1], exit_time=w3.eth.get_block(receipt['blockNumber'])['timestamp'],
                              ok=receipt['status'] == 1, removed_as=e['type'])
        ethereum.evm_mine()
        expiry = time.time() + timeout
        while pending := [pk[:8] for pk in exited if pk in {e['service_node_pubkey'] for e in node.json_rpc("bls_exit_liquidation_list").json()['result']}]:
            if time.time() > expiry:
                break
            time.sleep(1)
        registered = {s['service_node_pubkey'] for s in node.json_rpc("get_service_nodes", {"fields": {"service_node_pubkey": True}}).json()['result']['service_node_states']}
        in_contract = self.sn_contract.ed25519_keys()
        self.check("every node oxend has removed that the contract still holds is exited by a BN254 signature, oxend confirms each "
                   "exit, and the contract's nodes are then oxend's registered nodes",
                   all(e['ok'] for e in exited.values()) and not pending and in_contract == registered,
                   "exited {}; still listed by oxend {}; in the contract only {}; registered only {}".format(
                       {pk[:8]: (e['removed_as'], e['ok']) for pk, e in exited.items()}, pending,
                       sorted(pk[:8] for pk in in_contract - registered), sorted(pk[:8] for pk in registered - in_contract)))
        return {pk: dict(beneficiary=e['beneficiary'], exit_time=e['exit_time']) for pk, e in exited.items()}

    def prepare_upgrade(self, upgraded_contracts_dir, *, cutoff, swap):
        """Runs the contracts' scripts/deploy-implementations.js against anvil, as the real upgrade is
        prepared: it checks the upgrade's preconditions, deploys the new implementations and the
        libraries they link, and prints its plan, which this returns: the owner's `transactions`, in
        order, among it."""
        env = dict(os.environ,
                   SN_REWARDS=self.sn_contract.contract.address,
                   FACTORY=self.sn_contrib_factory.contract.address,
                   FOLD_TOKEN=FOLD_TOKEN,
                   FOLD_STAKING_REQUIREMENT=str(FOLD_REQUIREMENT),
                   FOLD_CLAIM_THRESHOLD=str(FOLD_CLAIM_LIMIT),
                   FOLD_POOL_RATE=str(FOLD_POOL_RATE),
                   GRANDFATHER_CUTOFF=str(cutoff),
                   SESH_SWAP=swap,
                   # The devnet's contracts are the Testnet variants
                   REWARDS_CONTRACT='TestnetServiceNodeRewards',
                   POOL_CONTRACT='TestnetRewardRatePool',
                   SKIP_VERIFY='1')
        proc = subprocess.run(['npx', 'hardhat', 'run', 'scripts/deploy-implementations.js', '--network', 'localhost'],
                              cwd=upgraded_contracts_dir, env=env, capture_output=True, text=True, timeout=900)
        vprint("deploy-implementations.js exited with {}:\n{}{}".format(proc.returncode, proc.stdout, proc.stderr))
        start = re.search(r'^\{', proc.stdout, re.M)
        if proc.returncode != 0 or start is None:
            raise AssertionError("deploy-implementations.js exited with {}: {}".format(proc.returncode, proc.stderr.strip()[-2000:]))
        plan, _ = json.JSONDecoder().raw_decode(proc.stdout[start.start():])
        return plan

    def load_bls381_pubkeys(self, timeout=300):
        """Loads every contract node's BLS12-381 pubkey into the paused, upgraded rewards contract as
        mainnet's are loaded: the latest uptime proof of every node, from the node keeping them,
        written out by utils/dump_uptime_proofs.py and verified by oxen-bls
        --verify-bls-proofs-file, loaded BLS381_LOAD_BATCH nodes per loadBLS381Pubkeys call, each call
        sent once oxend has recorded the one before."""
        node = self.sns[0]
        owner = self.sn_contract.hardhat_account0
        rewards = self.sn_contract.contract
        keeper = self.proof_keeper
        dump = pathlib.Path(self.datadir) / 'bls_proofs.txt'
        dumped = subprocess.run([sys.executable, str(pathlib.Path(__file__).resolve().parent.parent / 'dump_uptime_proofs.py'),
                                 'http://{}:{}/'.format(keeper.listen_ip, keeper.rpc_port), '-o', str(dump)],
                                capture_output=True, text=True, timeout=120)
        vprint("dump_uptime_proofs.py exited with {}: {}{}".format(dumped.returncode, dumped.stdout, dumped.stderr))
        proc = subprocess.run([str(self.oxen_bin_dir / 'oxen-bls'), '--verify-bls-proofs-file', 'localdev', str(dump)],
                              capture_output=True, text=True, timeout=120)
        vprint("oxen-bls --verify-bls-proofs-file exited with {}:\n{}{}".format(proc.returncode, proc.stdout, proc.stderr))
        # Each line: the Ed25519 pubkey, the compressed BLS12-381 pubkey, and its point's X and Y
        verified = {ed: (x + y).lower() for ed, _, x, y in (line.split() for line in proc.stdout.splitlines() if line.strip())}
        in_contract = self.sn_contract.ed25519_keys()
        self.check("the uptime proofs written out from the node keeping them all verify with oxen-bls, and are of exactly the "
                   "contract's nodes", dumped.returncode == 0 and proc.returncode == 0 and set(verified) == in_contract,
                   "{} verified; {}; not in the contract {}, in the contract but not verified {}".format(
                       len(verified), proc.stderr.strip()[-300:], sorted(pk[:8] for pk in set(verified) - in_contract),
                       sorted(pk[:8] for pk in in_contract - set(verified))))

        fields = {"service_node_pubkey": True, "pubkey_bls381_uncompressed": True, "pubkey_bls381_proofonly": True}
        def recorded(eds):
            states = {s['service_node_pubkey']: s for s in node.json_rpc("get_service_nodes", {
                    "service_node_pubkeys": eds, "fields": fields}).json()['result']['service_node_states']}
            return all(ed in states and states[ed].get('pubkey_bls381_uncompressed', '').lower() == verified[ed]
                       and not states[ed].get('pubkey_bls381_proofonly') for ed in eds)
        to_load = sorted(ed for ed in in_contract if ed in verified)
        batches = [to_load[i:i + BLS381_LOAD_BATCH] for i in range(0, len(to_load), BLS381_LOAD_BATCH)]
        confirmed = []
        for batch in batches:
            ethereum.send_tx("Load BLS12-381 pubkeys", owner, rewards.functions.loadBLS381Pubkeys(
                    [int(ed, 16) for ed in batch], [ethereum.bytes32_words(verified[ed], 3) for ed in batch]), gas=5_000_000)
            sent_at = node.height() - 1
            expiry = time.time() + timeout
            while not recorded(batch):
                if time.time() > expiry:
                    raise AssertionError("oxend didn't record the BLS12-381 pubkeys loaded at height {} within {} s: {}".format(
                            sent_at, timeout, [ed[:8] for ed in batch]))
                time.sleep(1)
            confirmed.append("{} at {}, recorded by {}".format(len(batch), sent_at, node.height() - 1))
        states = node.json_rpc("get_service_nodes", {"fields": {"service_node_pubkey": True, "pubkey_bls381_proofonly": True}}).json()['result']['service_node_states']
        proofonly = [s['service_node_pubkey'][:8] for s in states if s.get('pubkey_bls381_proofonly')]
        key_count, total = rewards.functions.bls381KeyCount().call(), self.sn_contract.totalNodes()
        self.check("the BLS12-381 pubkeys are loaded in {} calls, each recorded by oxend before the next is sent; then no registered "
                   "node's pubkey is from its proof only, and the contract has one for each of its nodes".format(len(batches)),
                   not proofonly and key_count == total and len(batches) > 1,
                   "calls: {}; from proofs only {}; the contract has {} pubkeys for {} nodes".format(confirmed, proofonly, key_count, total))

    def upgrade_and_switch(self, *, hf23, upgraded_contracts_dir, staker, beneficiary, transition_addr, timeout=300):
        """The upgrade window, in mainnet's order (upgrade-process.md): with the rewards contract
        paused, upgrades the rewards contract, the pool and the factory and sets FOLD up in one batch,
        as the contracts' deploy-implementations.js prepares it; loads every node's BLS12-381 pubkey;
        switches the contract to BLS12-381 once oxend has every pubkey; seeds the grandfather list;
        and unpauses.  Then checks the switch, and a claim signed with BLS12-381."""
        node = self.sns[0]
        w3 = ethereum.web3_client
        owner = self.sn_contract.hardhat_account0
        sesh = self.sent_contract.contract.address.lower()
        fold_token = FOLD_TOKEN.lower()
        artifact, fold, fold_account = hf23['artifact'], hf23['fold'], hf23['fold_account']

        keys_before = self.sn_contract.bls_keys()
        # (From HF23 only FOLD accrues)
        accrued_before = {r.address.lower(): r.balance for r in node.get_accrued_rewards([transition_addr, beneficiary.address], token=fold_token)}
        height_before = node.height() - 1

        # The SESH swap that the batch sets, a stand-in for mainnet's: the contracts' MockTokenSwap,
        # paying FOLD from its own balance
        swap_json = artifact('MockTokenSwap')
        tx = ethereum.send_tx("Deploy the SESH swap", owner, w3.eth.contract(abi=swap_json['abi'], bytecode=swap_json['bytecode']).constructor(
                w3.to_checksum_address(sesh), FOLD_TOKEN, *SWAP_RATE), gas=3_000_000)
        swap = w3.eth.get_transaction_receipt(tx)['contractAddress']
        fold.transfer(fold_account, swap, 1_000 * FOLD_UNIT)

        # A live L2 makes blocks all the time, which the L2 tracker's confirmations count, where anvil
        # makes them only for transactions
        self.l2_lock = threading.Lock()
        stop_ticker = self.start_l2_ticker()
        try:
            self.sn_contract.pause()
            plan = self.prepare_upgrade(upgraded_contracts_dir, cutoff=hf23['cutoff'], swap=swap)
            # The owner's transactions in one L2 block, as the multisig's batch executes them
            with self.l2_lock:
                ethereum.evm_setAutomine(False)
                txs = [ethereum.send_calldata(t['description'], owner, t['to'], t['data'], gas=2_000_000, wait=False)
                       for t in plan['transactions']]
                ethereum.evm_mine()
                ethereum.evm_setAutomine(True)
            receipts = [w3.eth.wait_for_transaction_receipt(t) for t in txs]
            self.sesh_disabled_at = node.height() - 1
            self.sn_contract.use_abi(artifact('TestnetServiceNodeRewards'), artifact('TestnetRewardRatePool'))
            rewards = self.sn_contract.contract
            pool = self.sn_contract.foundation_pool_contract
            with open(upgraded_contracts_dir / 'artifacts/contracts/ServiceNodeContributionFactory.sol/ServiceNodeContributionFactory.json') as f:
                factory = w3.eth.contract(address=self.sn_contrib_factory.contract.address, abi=json.load(f)['abi'])
            versions = [c.functions.VERSION().call() for c in (rewards, pool, factory)]
            currencies = [c.lower() for c in pool.functions.currencies().call()]
            rates = {t: pool.functions.currencyInfo(w3.to_checksum_address(t)).call()[0] for t in currencies}
            settings = dict(fold=rewards.functions.foldToken().call().lower(), requirement=rewards.functions.foldStakingRequirement().call(),
                            cutoff=rewards.functions.grandfatherCutoff().call(), swap=rewards.functions.seshSwap().call().lower())
            self.check("while the rewards contract is paused, the owner's {} transactions from deploy-implementations.js upgrade the "
                       "rewards contract, the pool and the factory in place to version 2 in one L2 block, with FOLD the new token at "
                       "16,000 FOLD, the pool's currencies SESH at a rate of 0 (and a reading of 0) and FOLD at 151, and the SESH swap "
                       "set".format(len(txs)),
                       self.sn_contract.paused() and all(t['from'] == owner.address for t in plan['transactions'])
                       and all(r['status'] == 1 for r in receipts) and len({r['blockNumber'] for r in receipts}) == 1
                       and versions == [2, 2, 2] and currencies == [sesh, fold_token] and rates == {sesh: 0, fold_token: FOLD_POOL_RATE}
                       and self.sn_contract.poolRewardRate(sesh) == 0
                       and settings == dict(fold=fold_token, requirement=FOLD_REQUIREMENT, cutoff=hf23['cutoff'], swap=swap.lower()),
                       "{}; at height {}; versions {}; pool rates {}; {}".format(
                           [t['description'].split(':')[0].split('(')[0] for t in plan['transactions']], self.sesh_disabled_at,
                           versions, rates, settings))
            keys_after = self.sn_contract.bls_keys()
            self.check("the contract has the same service nodes after the upgrade", keys_after == keys_before,
                       "{} nodes".format(len(keys_after)))

            self.load_bls381_pubkeys(timeout=timeout)

            ethereum.send_tx("Activate BLS12-381", owner, rewards.functions.activateBLS381())
            activated_at = node.height() - 1
            pending = set()
            expiry = time.time() + timeout
            while True:
                ev = node.json_rpc("get_pending_events", {"include_mempool": True}).json()['result']
                pending |= {(e.get('total_nodes'), e.get('all_have_bls381_pubkeys')) for e in ev.get('bls381_activations', [])}
                active = {d.name: d.json_rpc("get_info").json()['result'].get('bls381_active') for d in self.all_nodes}
                if all(active.values()) or time.time() > expiry:
                    break
                time.sleep(0.5)
            self.check("oxend confirms the switch to BLS12-381: the activation is pending with every registered node's pubkey "
                       "recorded, then every node's get_info has bls381_active",
                       rewards.functions.bls381Active().call() and pending and all(ok for _, ok in pending) and all(active.values()),
                       "activated at {}, confirmed by {}; pending (total nodes, all have pubkeys) {}; not active {}".format(
                           activated_at, node.height() - 1, sorted(pending), [n for n, a in active.items() if not a]))

            # The grandfather list: the nodes registered before the cutoff that left between it and the
            # upgrade, each until the grandfather window after its exit
            window = rewards.functions.grandfatherWindow().call()
            seeds = {pk: (w3.to_checksum_address(e['beneficiary']), e['exit_time'] + window) for pk, e in hf23['removed'].items()}
            if seeds:
                ethereum.send_tx("Seed the grandfather list", owner, rewards.functions.seedGrandfathered(
                        [(int(pk, 16), seed) for pk, seed in seeds.items()]))
            got = {pk: tuple(rewards.functions.grandfathered(int(pk, 16)).call()) for pk in seeds}
            self.check("the grandfather list is seeded with the nodes that left after the cutoff, each for its operator's "
                       "beneficiary until 45 days after its exit", got == seeds and window == 45 * 86400,
                       "{} seeds: {}".format(len(seeds), {pk[:8]: v for pk, v in got.items()}))

            self.sn_contract.unpause()
        finally:
            stop_ticker.set()
        self.check("the contract is unpaused with every node's BLS12-381 pubkey",
                   not self.sn_contract.paused() and rewards.functions.bls381KeyCount().call() == self.sn_contract.totalNodes(),
                   "{} nodes".format(self.sn_contract.totalNodes()))

        # BN254 is refused from the switch on, by oxend and by the contract
        top = node.height() - 1
        refused = node.json_rpc("bls_rewards_request", {"address": beneficiary.address}).json().get('error', {}).get('message', '')
        old = self.omq_request(node, 'bls.get_rewards', omq_rewards_request(beneficiary.address, top))
        new = self.omq_request(node, 'bls381.get_rewards_balances', omq_rewards_request(beneficiary.address, top))
        reverted = ethereum.revert_selector(rewards.functions.updateRewardsBalance(beneficiary.address, 1, (0, 0, 0, 0), []), owner.address)
        self.check("after the switch oxend refuses BN254 signatures (bls_rewards_request, bls.get_rewards) and signs with BLS12-381 "
                   "(bls381.get_rewards_balances), and the contract's BN254 claim reverts with BLS381ModeActive()",
                   'BN254 signatures are no longer used' in refused and old[0] == '403' and new[0] == '200' and reverted == '0x71859816',
                   "bls_rewards_request: {}; bls.get_rewards {}, bls381.get_rewards_balances {}; updateRewardsBalance reverts {}".format(
                       refused, old[0], new[0], reverted))

        resp = node.get_bls381_rewards(beneficiary.address)['result']
        listed = {b['token'].lower(): rpc_amount(b['amount']) for b in resp.get('balances', [])}
        tx = self.sn_contract.updateRewardsBalances(resp)
        on_contract = self.sn_contract.recipientBalances(beneficiary.address, FOLD_TOKEN)
        self.check("updateRewardsBalances accepts the per-currency claim signed with BLS12-381 (SESH and FOLD)",
                   ethereum.tx_succeeded(tx) and set(listed) == {sesh, fold_token} and on_contract[0] == listed[fold_token],
                   "at height {}: {}; contract's FOLD (rewards, claimed) {}".format(resp.get('height'), listed, on_contract))

        # The first FOLD tranche: what the claim needs
        fold.transfer(fold_account, self.sn_contract.contract.address, listed.get(fold_token, 0))
        fold_wallet_before = fold.balanceOf(beneficiary.address)
        tx = self.sn_contract.claimTokenRewards(beneficiary, FOLD_TOKEN)
        fold_paid = fold.balanceOf(beneficiary.address) - fold_wallet_before
        self.check("with the contract funded with FOLD, the FOLD claim pays it", ethereum.tx_succeeded(tx) and fold_paid == listed.get(fold_token),
                   "paid {} of {}".format(fold_paid, listed.get(fold_token)))

        # Rewards keep accruing, and every node agrees, after the upgrade
        top = node.height() - 1
        accrued_after = {r.address.lower(): r.balance for r in node.get_accrued_rewards([transition_addr, beneficiary.address], token=fold_token)}
        grown = all(accrued_after[a] > accrued_before[a] for a in accrued_before)
        self.check("rewards keep accruing after the upgrade", grown,
                   "FOLD from height {} to {}: {}".format(height_before, top, {a: "{} -> {}".format(accrued_before[a], accrued_after[a]) for a in accrued_before}))
        self.sync_nodes(top + 1, timeout=120)
        hashes = {d.json_rpc("get_block_header_by_height", {"height": top}).json()['result']['block_header']['hash'] for d in self.all_nodes}
        self.check("every node has the same block after the upgrade (height {})".format(top), len(hashes) == 1)
        return hf23


    WALLET_FIELDS = ('lifetime_rewards', 'lifetime_locked_stakes', 'lifetime_unlocked_stakes',
                     'lifetime_liquidated_stakes', 'locked_stakes', 'timelocked_stakes')

    def wallet_totals(self, node):
        """Every wallet's WALLET_FIELDS added up per token (lower-case address), each wallet's own
        values (by lower-case address, then token), and the top block height they are as of."""
        while True:
            top = node.height() - 1
            balances = node.json_rpc("get_accrued_rewards", {"addresses": []}).json()['result']['balances']
            if node.height() - 1 == top:
                break
        totals, wallets = {}, {}
        for entry in balances:
            for token, amounts in entry.get('amounts', {}).items():
                t = totals.setdefault(token.lower(), dict.fromkeys(self.WALLET_FIELDS, 0))
                w = wallets.setdefault(entry['address'].lower(), {})[token.lower()] = {}
                for f in self.WALLET_FIELDS:
                    t[f] += rpc_amount(amounts.get(f, 0))
                    w[f] = rpc_amount(amounts.get(f, 0))
        return totals, wallets, top

    def lifetime_rewards(self, node):
        """Every wallet's lifetime rewards added up per token, and the top block height."""
        totals, _, top = self.wallet_totals(node)
        return {t: v['lifetime_rewards'] for t, v in totals.items()}, top

    def capture_blocks(self, addresses):
        """Starts recording, in the background, for each new top block height: the pool rate votes as
        of it, and the lifetime rewards per token of `addresses`.  Returns the dict (height: that) it
        fills, and an event that stops it."""
        snaps = {}
        stop = threading.Event()
        node = self.sns[0]
        def run():
            while not stop.is_set():
                try:
                    top = node.height() - 1
                    if top not in snaps:
                        votes = node.json_rpc("get_pool_rate_votes").json()['result']
                        accrued = node.json_rpc("get_accrued_rewards", {"addresses": addresses}).json()['result']['balances']
                        if votes.get('height') == top and node.height() - 1 == top:
                            snaps[top] = {
                                'votes': votes['votes'],
                                'lifetime': {e['address'].lower(): {t.lower(): rpc_amount(v.get('lifetime_rewards', 0))
                                                                    for t, v in e.get('amounts', {}).items()}
                                             for e in accrued}}
                except Exception as e:
                    vprint("block capture: {}".format(e))
                time.sleep(1)
        threading.Thread(target=run, daemon=True).start()
        return snaps, stop

    def start_l2_ticker(self, interval=2):
        """Mines an L2 block every `interval` seconds, as a live L2 produces them, until the returned
        event is set.  Anvil otherwise mines only when a transaction arrives, and oxend reads the pool
        at the start of each slot (every L2_REWARD_POOL_UPDATE_BLOCKS blocks), so a pool change would
        not reach oxend until enough later blocks existed.  Hold self.l2_lock to keep it from mining."""
        stop = threading.Event()
        def run():
            while not stop.wait(interval):
                with self.l2_lock:
                    ethereum.evm_mine()
        threading.Thread(target=run, daemon=True).start()
        return stop

    def pool_rates(self, *, sesh_watch, **kwargs):
        """After the switch to BLS12-381, on the upgraded contracts: FOLD and new tokens in the pool,
        step following, jump votes, a 0-rating, two votes at once, a failing vote, the payment
        threshold, stranded carry, conservation, a claim of several tokens, and agreement between the
        nodes."""
        self.l2_lock = threading.Lock()
        stop_ticker = self.start_l2_ticker()
        try:
            ctx = self.pool_rates_checks(**kwargs)
            self.later_stages(4, stop_ticker=stop_ticker, sesh_watch=sesh_watch, ctx=ctx, **kwargs)
        finally:
            stop_ticker.set()

    def later_stages(self, first, *, stop_ticker, sesh_watch, **kwargs):
        """Runs the stages after the pool rate checks from stage `first` on (4: stakes and exits in the
        new token, 5: storage modes and resilience), or, when saving, saves the network once stage
        `self.save_after` is done and stops there.  Closes `sesh_watch` (if not None) before it saves
        or once the stages are done, while the nodes it asks are up."""
        for stage, what, run in ((4, "new-token stake and exit", self.stakes_and_exits),
                                 (5, "storage mode and resilience", self.resilience)):
            if stage < first:
                continue
            if self.save_state is not None and self.save_after == stage - 1:
                stop_ticker.set()
                if sesh_watch is not None:
                    self.close_sesh_watch(sesh_watch)
                self.save_network(stage=stage - 1, **kwargs)
                return
            try:
                run(**kwargs)
            except Exception:
                self.check("the {} checks ran to the end".format(what), False, traceback.format_exc())
        if sesh_watch is not None:
            self.close_sesh_watch(sesh_watch)

    def save_network(self, *, stage, ctx, upgraded_contracts_dir, hf23_height, transition_addr, **_):
        """Saves the network as stage `stage` left it, if every check so far passed, for
        --resume-state: the nodes' and wallets' data (without logs), anvil's state (which anvil,
        started with --dump-state, writes as it exits), and what the later stages need to know.  Stops
        the network."""
        failed = [c[0] for c in self.checks if not c[1]]
        if failed:
            self.report("The network isn't saved: {} checks failed".format(len(failed)))
            return
        node = self.sns[0]
        def settled():
            ev = node.json_rpc("get_pending_events", {"include_mempool": True}).json()['result']
            return not any(v for k, v in ev.items() if isinstance(v, list))
        expiry = time.time() + 120
        while not settled():
            if time.time() > expiry:
                self.report("The network isn't saved: L2 events stayed pending")
                return
            time.sleep(1)
        top = node.height() - 1
        self.sync_nodes(top + 1, timeout=60)
        save = pathlib.Path(self.save_state)
        with open(save / 'context.json', 'w') as f:
            json.dump(dict(stage=stage, listen_ip=daemons.LISTEN_IP, height=top, hf23_height=hf23_height, transition_addr=transition_addr,
                           upgraded_contracts_dir=str(upgraded_contracts_dir),
                           tokens={k: ctx[k] for k in ('new18', 't6', 't4', 'pair')}), f, indent=2)
        self.shutdown()
        shutil.copytree(self.datadir, save / 'testdata', ignore=shutil.ignore_patterns('oxen*.log', 'anvil.log', '*.sock'))
        self.report("Saved the network after stage {} at height {} to {}".format(stage, top, save))

    def resume_later_stages(self, resume):
        """Runs the stages after the one a network was saved after by --save-state, which this run's
        nodes, wallets and anvil were started from."""
        resume = pathlib.Path(resume)
        with open(resume / 'context.json') as f:
            saved = json.load(f)
        upgraded_contracts_dir = pathlib.Path(saved['upgraded_contracts_dir'])
        ctx = self.token_context(upgraded_contracts_dir, *(saved['tokens'][k] for k in ('new18', 't6', 't4')),
                                 pair=saved['tokens'].get('pair', ()))
        self.sn_contract.use_abi(ctx['artifact']('TestnetServiceNodeRewards'), ctx['artifact']('TestnetRewardRatePool'))
        node = self.sns[0]
        # The nodes' pings and proofs are as old as the save: renew them before any block, so that no
        # quorum sees a stale proof
        service_nodes = [d for d in self.all_nodes if d.service_node]
        renewed_from = time.time() - 1
        for sn in service_nodes:
            sn.ping()
        for sn in service_nodes:
            sn.send_uptime_proof()
        def renewed(d):
            states = d.json_rpc("get_service_nodes", {"fields": {"last_uptime_proof": True}}).json()['result']['service_node_states']
            return all(st.get('last_uptime_proof', 0) >= renewed_from for st in states)
        for d in self.all_nodes:
            wait_for(lambda: renewed(d), timeout=120)
        self.l2_lock = threading.Lock()
        stop_ticker = self.start_l2_ticker()
        try:
            # Pulse resumes on its own unless the save is too old for any round, when only a mined
            # block restarts the chain
            if not self.wait_for_top(saved['height'] + 1, timeout=30):
                self.sync_nodes(self.mine(1), timeout=60)
            self.wait_for_top(node.height() - 1 + 2)
            stage = saved.get('stage', 3)
            self.report("Resumed the network saved after stage {} at height {}; stage {} starts at height {}".format(
                    stage, saved['height'], stage + 1, node.height() - 1))
            sesh_watch = self.watch_sesh_pool(saved['height'] + 1)
            if self.sn_contract.poolRewardRate(ctx['sesh']) == 0:
                self.sesh_disabled_at = saved['height']
            self.later_stages(stage + 1, stop_ticker=stop_ticker, sesh_watch=sesh_watch, ctx=ctx, hf23=None,
                              upgraded_contracts_dir=upgraded_contracts_dir, hf23_height=saved['hf23_height'],
                              beneficiary=self.sn_contract.hardhat_account1, transition_addr=saved['transition_addr'])
        finally:
            stop_ticker.set()

    def pool_rates_checks(self, *, hf23, upgraded_contracts_dir, hf23_height, beneficiary, transition_addr):
        node = self.sns[0]
        full = self.nodes[0]
        sesh = self.sent_contract.contract.address.lower()
        fold = FOLD_TOKEN.lower()
        rewards_addr = self.sn_contract.contract.address
        pool_addr = self.sn_contract.foundation_pool_address
        fold_account = hf23['fold_account']
        token_account = ethereum.web3_client.eth.account.from_key(TOKEN_ACCOUNT_KEY)
        artifact = hf23['artifact']
        watched = [transition_addr.lower(), beneficiary.address.lower()]

        # The tokens: NEW18 (18 decimals, becomes currency 2), T6 (6 decimals, for the payment
        # threshold: becomes currency 3), T4 (18 decimals, its vote is made to fail), and PAIRA and
        # PAIRB (18 decimals, created by votes passing in one block: currencies 4 and 5)
        dest = upgraded_contracts_dir / 'contracts/test/devnet'
        dest.mkdir(parents=True, exist_ok=True)
        shutil.copy(pathlib.Path(__file__).resolve().parent / 'contracts/FakeToken.sol', dest / 'FakeToken.sol')
        env = dict(os.environ, TOKENS=json.dumps([["Fake NEW18", "NEW18", str(100_000_000 * 10**18), 18],
                                                   ["Fake T6", "T6", str(10**15), 6],
                                                   ["Fake T4", "T4", str(100_000_000 * 10**18), 18],
                                                   ["Fake PAIRA", "PAIRA", str(100_000_000 * 10**18), 18],
                                                   ["Fake PAIRB", "PAIRB", str(100_000_000 * 10**18), 18]]))
        proc = subprocess.run(['npx', 'hardhat', 'run', str(pathlib.Path(__file__).resolve().parent / 'deploy-tokens.js'),
                               '--network', 'localhost'], cwd=upgraded_contracts_dir, env=env, capture_output=True, text=True, timeout=600)
        vprint("Token deploy exited with {}:\n{}{}".format(proc.returncode, proc.stdout, proc.stderr))
        addresses = json.loads(proc.stdout.strip().splitlines()[-1])
        ctx = self.token_context(upgraded_contracts_dir, *(addresses[s] for s in ('NEW18', 'T6', 'T4')),
                                 pair=(addresses['PAIRA'], addresses['PAIRB']))
        new18, t6, t4, pair, erc20, holder, name = (ctx[k] for k in ('new18', 't6', 't4', 'pair', 'erc20', 'holder', 'name'))
        for token in (fold, new18, t6, t4, *pair):
            erc20[token].approve(holder[token], pool_addr, 2**200)
        self.report("Tokens: NEW18 {}, T6 {}, T4 {}, PAIRA {}, PAIRB {}".format(new18, t6, t4, *pair))

        snaps, stop_capture = self.capture_blocks(watched)
        def votes_for(token, since=0):
            """Every vote seen for `token` (by txid): its first and last snapshot heights, last
            record, and the height it passed in, if it did."""
            seen = {}
            for h in sorted(snaps):
                if h < since:
                    continue
                for v in snaps[h]['votes']:
                    if v['token'].lower() != token:
                        continue
                    s = seen.setdefault(v['txid'], {'first': h, 'records': {}})
                    s['last'] = h
                    s['records'][h] = v
                    if v.get('passed'):
                        s['passed'] = h
            return seen
        def wait_until(what, cond, timeout=900):
            expiry = time.time() + timeout
            while not cond():
                if time.time() > expiry:
                    raise AssertionError("timed out waiting for {} (top {})".format(what, node.height() - 1))
                time.sleep(1)
        def wait_vote(token, key, since=0):
            """Waits for a vote for `token` (seen since `since`) to have `key` ('first' or 'passed');
            returns (txid, record)."""
            def find():
                for txid, s in votes_for(token, since).items():
                    if key in s:
                        return txid, s
                return None
            wait_until("a {} vote ({})".format(name[token], key), lambda: find() is not None)
            return find()

        # 1. FOLD (currency 1, a vote from 0) and NEW18 (a creating vote) into the pool in one L2 block.
        # FOLD has been a pool currency, with no balance, since the upgrade's batch: it gets its
        # deposit, and the rate of 1000 (100% a year) that the steps below are timed by.  The pool
        # reads a token's balance, so the deposits are plain transfers, which need no ordering against
        # addCurrency or setPayoutRate within the block.
        p1 = node.height() - 1
        with self.l2_lock:
            ethereum.evm_setAutomine(False)
            txs = [self.sn_contract.setPayoutRate(FOLD_TOKEN, 1000, wait=False),
                   self.sn_contract.addCurrency(new18, 1000, wait=False),
                   erc20[fold].transfer(fold_account, pool_addr, 1_000_000 * 10**18, wait=False),
                   erc20[new18].transfer(token_account, pool_addr, 1_000_000 * 10**18, wait=False)]
            ethereum.evm_mine()
            ethereum.evm_setAutomine(True)
        receipts = [ethereum.web3_client.eth.wait_for_transaction_receipt(t) for t in txs]
        self.check("FOLD's deposit and rate, and NEW18 as a currency with its deposit, enter the pool in the same L2 block",
                   all(r['status'] == 1 for r in receipts) and len({r['blockNumber'] for r in receipts}) == 1,
                   "L2 block {}, at height {}; readings FOLD {}, NEW18 {}".format(
                       receipts[0]['blockNumber'], p1, self.sn_contract.poolRewardRate(FOLD_TOKEN), self.sn_contract.poolRewardRate(new18)))
        fold_vote, _ = wait_vote(fold, 'first', p1)
        new18_vote, _ = wait_vote(new18, 'first', p1)

        # T4: into the pool, and once its vote is proposed, back to 0 before the vote can pass
        self.sn_contract.addCurrency(t4, 1000)
        erc20[t4].transfer(token_account, pool_addr, 1_000_000 * 10**18)
        t4_vote, t4_seen = wait_vote(t4, 'first', p1)
        self.sn_contract.setPayoutRate(t4, 0)
        t4_undone = node.height() - 1

        # T6: one block's pool reward about a quarter of the 1,000,000-unit payment threshold
        # (balance * rate * 120 s / (1000 * 1 year) per block, at a rate of 100% a year)
        t6_deposit = 260_000 * 262_800
        self.sn_contract.addCurrency(t6, 1000)
        erc20[t6].transfer(token_account, pool_addr, t6_deposit)
        t6_vote, _ = wait_vote(t6, 'first', p1)

        # FOLD's and NEW18's votes pass; their payouts start once 15 headers carry the rates
        _, fold_s = wait_vote(fold, 'passed', p1)
        _, new18_s = wait_vote(new18, 'passed', p1)
        n_fold, n_new18 = fold_s['passed'], new18_s['passed']
        self.wait_for_top(max(n_fold, n_new18) + 17)

        # 2. Step following: advance the pool's clock 8.76 hours, so that each reading drops by 0.1%
        # (more than a block's step, less than the 0.3% trigger), and mine past the next slot
        ethereum.evm_increaseTime(31_536)
        for _ in range(5):
            ethereum.evm_mine()
        drain = node.height() - 1
        fold_reading_after_drain = self.sn_contract.poolRewardRate(FOLD_TOKEN)

        # 3. A jump up: NEW18's pool balance up by half
        self.sn_contract.depositToPool(token_account, new18, 500_000 * 10**18)
        jump_vote, _ = wait_vote(new18, 'first', drain)

        # 4. The payment threshold: wait for T6's payouts to have run for a while
        _, t6_s = wait_vote(t6, 'passed', p1)
        n_t6 = t6_s['passed']

        # PAIRA and PAIRB into the pool in one L2 block, so that their creating votes are proposed in
        # one block and, tallied alike, pass in one block
        pair_from = node.height() - 1
        with self.l2_lock:
            ethereum.evm_setAutomine(False)
            txs = [*(self.sn_contract.addCurrency(t, 1000, wait=False) for t in pair),
                   *(erc20[t].transfer(token_account, pool_addr, 1_000_000 * 10**18, wait=False) for t in pair)]
            ethereum.evm_mine()
            ethereum.evm_setAutomine(True)
        receipts = [ethereum.web3_client.eth.wait_for_transaction_receipt(t) for t in txs]
        self.check("PAIRA and PAIRB enter the pool (with their deposits) in the same L2 block",
                   all(r['status'] == 1 for r in receipts) and len({r['blockNumber'] for r in receipts}) == 1,
                   "L2 block {}, at height {}".format(receipts[0]['blockNumber'], pair_from))
        self.wait_for_top(n_t6 + 16 + 14)

        # 5. T6 to 0 (the N, N+1, N+2 timing, then its stranded carry), then back
        zero_from = node.height() - 1
        self.sn_contract.setPayoutRate(t6, 0)
        zero_vote, _ = wait_vote(t6, 'first', zero_from)
        _, zero_s = wait_vote(t6, 'passed', zero_from)
        n_zero = zero_s['passed']
        self.wait_for_top(n_zero + 12)
        restore_from = node.height() - 1
        self.sn_contract.setPayoutRate(t6, 1000)
        restore_vote, _ = wait_vote(t6, 'first', restore_from)
        _, restore_s = wait_vote(t6, 'passed', restore_from)
        n_restore = restore_s['passed']
        _, jump_s = wait_vote(new18, 'passed', drain)
        n_jump = jump_s['passed']
        pair_votes = {t: wait_vote(t, 'passed', pair_from) for t in pair}
        n_pair = {t: s['passed'] for t, (_, s) in pair_votes.items()}
        # Past the restored payouts' start and T6's next payment, and the pair's first payouts
        self.wait_for_top(max(n_restore + 16 + 6, n_jump + 17, max(n_pair.values()) + 17))

        stop_capture.set()
        lifetime_end, end = self.lifetime_rewards(node)
        self.sync_nodes(end + 1, timeout=120)
        self.check("the pool rate scenario ran from height {} to {}".format(p1, end), True,
                   "FOLD and NEW18 passed at {} and {}, T6 created at {}, NEW18's jump passed at {}, T6 0-rated at {}, "
                   "restored at {}".format(n_fold, n_new18, n_t6, n_jump, n_zero, n_restore))

        # The headers and block rewards of the whole HF23 part, from the --full-history node
        headers = {}
        for lo in range(hf23_height - 16, end + 1, 100):
            for b in full.json_rpc("get_block_header_by_height", {"heights": list(range(lo, min(lo + 100, end + 1)))}).json()['result']['block_headers']:
                headers[b['height']] = b
        def rate(h, idx):
            return header_rates(headers[h]).get(token_at[idx], 0)
        rewards = {}
        for h in range(hf23_height - 1, end + 1):
            r = full.json_rpc("get_block_rewards", {"height": h}).json()['result']
            rewards[h] = {e['token'].lower(): e for e in r.get('rewards', [])}
        def reward(h, token, field):
            return rpc_amount(rewards[h].get(token, {}).get(field, 0))
        # Currencies created by votes passing in one block take the next indices in the order of
        # the votes' transaction ids (the SN list's rate_votes order)
        pair_order = sorted(pair, key=lambda t: pair_votes[t][0])
        index = {sesh: 0, fold: 1, new18: 2, t6: 3, **{t: 4 + i for i, t in enumerate(pair_order)}}
        token_at = {i: t for t, i in index.items()}

        # Currencies: NEW18 is index 2 from the block after its vote, T6 index 3 after its own, and
        # the pair 4 and 5 after theirs.  The header lists only non-zero rates, so the block's
        # currencies are counted from its block rewards, which have one entry per header rate.
        lengths = {h: len(rewards[h]) for h in range(hf23_height, end + 1)}
        expected_len = {h: 2 + (h > n_new18) + (h > n_t6) + sum(h > n for n in n_pair.values()) for h in lengths}
        self.check("the block has one rate per currency: NEW18 index 2 from {}, T6 index 3 from {}, the pair 4 and 5 from {}".format(
                       n_new18 + 1, n_t6 + 1, max(n_pair.values()) + 1),
                   lengths == expected_len and n_new18 < n_t6 < min(n_pair.values()),
                   "lengths {}".format(sorted(set((l, min(h for h in lengths if lengths[h] == l)) for l in lengths.values()))))

        # The pair: both creating votes pass in one block N; N+1 has two more currencies; every node
        # lists the new currencies (as its block rewards do, in index order) by their votes' txids
        n_both = n_pair[pair[0]] if len(set(n_pair.values())) == 1 else None
        orders = {}
        for d in self.all_nodes:
            listed = [e['token'].lower() for e in d.json_rpc("get_block_rewards", {"height": end}).json()['result'].get('rewards', [])]
            orders[d.name] = [name[t] for t in listed if t in pair]
        self.check("PAIRA's and PAIRB's creating votes pass in the same block, the next block has two more currencies, and every "
                   "node gives the new currencies indices in the order of their votes' txids",
                   n_both is not None and lengths[n_both + 1] == lengths[n_both] + 2
                   and all(o == [name[t] for t in pair_order] for o in orders.values()),
                   "proposed at {}, passed at {}; currencies {} at N, {} at N+1; txids {}; index {}; nodes' orders {}".format(
                       {name[t]: pair_votes[t][1]['first'] for t in pair}, {name[t]: n for t, n in n_pair.items()},
                       lengths.get(max(n_pair.values())), lengths.get(max(n_pair.values()) + 1),
                       {name[t]: pair_votes[t][0][:16] for t in pair}, {name[t]: index[t] for t in pair},
                       sorted({tuple(o) for o in orders.values()})))

        # Step rule, every block: within a step of the previous rate (the voted rate after a vote
        # passed); payout = the lowest of the previous 15 headers' rates
        passed_at = {}
        for token in (fold, new18, t6, t4, *pair):
            for txid, s in votes_for(token).items():
                if 'passed' in s:
                    passed_at[(s['passed'], token)] = rpc_amount(s['records'][s['passed']]['rate'])
        step_bad, payout_bad = [], []
        for h in range(hf23_height + 1, end + 1):
            for token, idx in index.items():
                if idx >= lengths[h]:
                    continue
                prev = passed_at.get((h - 1, token), rate(h - 1, idx))
                cur = rate(h, idx)
                lo, hi = rate_step_range(prev)
                if not (lo <= cur <= hi):
                    step_bad.append((h, name[token], prev, cur))
            for token, idx in index.items():
                expected = min(rate(k, idx) for k in range(h - 15, h))
                if reward(h, token, 'pool_reward') != expected:
                    payout_bad.append((h, name[token], reward(h, token, 'pool_reward'), expected))
        self.check("every header rate is within a step of the previous rate (the voted rate after a vote)",
                   not step_bad, "{}".format(step_bad[:5]))
        self.check("every block's pool reward is the lowest rate of the 15 headers before it",
                   not payout_bad, "{}".format(payout_bad[:5]))

        # 1. Step following: FOLD moves no faster than a step after the drain, with no vote, and catches up
        fold_votes = votes_for(fold)
        down_steps = sum(1 for h in range(drain + 1, end + 1)
                         if rate(h - 1, 1) - rate(h, 1) == rate(h - 1, 1) // 25_000 and rate(h - 1, 1) // 25_000 > 0)
        self.check("after the drain FOLD's rate follows the reading by steps, with no vote (one FOLD vote in all)",
                   len(fold_votes) == 1 and down_steps >= 5 and abs(rate(end, 1) - self.sn_contract.poolRewardRate(FOLD_TOKEN)) <= rate(end, 1) // 25_000 + 1,
                   "{} full down steps from {}; rate {} at {}, reading {} (just after the drain {})".format(
                       down_steps, drain, rate(end, 1), end, self.sn_contract.poolRewardRate(FOLD_TOKEN), fold_reading_after_drain))

        # 2. A jump: one proposal, its tally growing, the rate in the next header, the payout after 15
        def tallies(token, txid):
            records = votes_for(token)[txid]['records']
            return [(h, vote_weight(r['confirmations']), vote_weight(r['denials'])) for h, r in sorted(records.items())]
        jt = tallies(new18, jump_vote)
        new18_votes = votes_for(new18)
        x_jump = passed_at[(n_jump, new18)]
        self.check("NEW18's jump: one proposal, its yes votes growing, it passes, the header carries it next, the payout 15 blocks later",
                   len(new18_votes) == 2 and jt[-1][1] > jt[0][1]
                   and abs(rate(n_jump + 1, 2) - x_jump) <= x_jump // 25_000
                   and reward(n_jump + 15, new18, 'pool_reward') < x_jump * 9 // 10
                   and reward(n_jump + 16, new18, 'pool_reward') >= x_jump - 16 * (x_jump // 25_000),
                   "proposed at {}, passed at {} ({} to {} yes), x {}; header {} at {}; pool reward {} at {}, {} at {}".format(
                       jt[0][0], n_jump, jt[0][1], jt[-1][1], x_jump, rate(n_jump + 1, 2), n_jump + 1,
                       reward(n_jump + 15, new18, 'pool_reward'), n_jump + 15, reward(n_jump + 16, new18, 'pool_reward'), n_jump + 16))
        x_fold = passed_at[(n_fold, fold)]
        self.check("FOLD's vote from 0: its pool reward starts once all 15 headers before a block carry the rate",
                   reward(n_fold + 15, fold, 'pool_reward') == 0 and reward(n_fold + 16, fold, 'pool_reward') > 0
                   and abs(rate(n_fold + 1, 1) - x_fold) <= x_fold // 25_000,
                   "passed at {} for {}; header {} at {}; pool reward 0 at {}, {} at {}".format(
                       n_fold, x_fold, rate(n_fold + 1, 1), n_fold + 1, n_fold + 15, reward(n_fold + 16, fold, 'pool_reward'), n_fold + 16))

        # 3. 0-rating: passes in N, N+1's header is 0, N+1 still pays, N+2 pays nothing
        self.check("T6 0-rated: the vote passes in block N={}; N+1's header is 0; N+1 still has a pool reward; N+2 has none".format(n_zero),
                   rate(n_zero + 1, 3) == 0 and reward(n_zero + 1, t6, 'pool_reward') > 0 and reward(n_zero + 2, t6, 'pool_reward') == 0,
                   "header {} {}; pool reward {} at {}, {} at {}".format(
                       rate(n_zero, 3), rate(n_zero + 1, 3), reward(n_zero + 1, t6, 'pool_reward'), n_zero + 1,
                       reward(n_zero + 2, t6, 'pool_reward'), n_zero + 2))

        # 4. Two votes at once, in txid order; one bit per pending vote in every block
        together = [h for h in sorted(snaps) if {fold_vote, new18_vote} <= {v['txid'] for v in snaps[h]['votes']}]
        ordered = all([v['txid'] for v in snaps[h]['votes']] == sorted(v['txid'] for v in snaps[h]['votes']) for h in snaps)
        bits_bad = []
        for h in sorted(snaps):
            if h + 1 in headers and h + 1 >= hf23_height:
                pending = sum(1 for v in snaps[h]['votes'] if not v.get('passed'))
                bits = headers[h + 1].get('l2_rate_votes', [])
                if len(bits) != pending:
                    bits_bad.append((h + 1, len(bits), pending))
        self.check("FOLD's and NEW18's votes are pending together and both pass; votes are listed in txid order; "
                   "every block has one rate vote bit per pending vote",
                   together and ordered and not bits_bad and 'passed' in fold_s and 'passed' in new18_s,
                   "together at {} heights from {}; bits differ: {}; {} blocks captured".format(
                       len(together), together[0] if together else None, bits_bad[:5], len(snaps)))

        # 5. The undone vote fails, and T4 never becomes a currency
        t4_votes = votes_for(t4)
        t4_rec = t4_votes.get(t4_vote, {})
        t4_last = t4_rec.get('records', {}).get(t4_rec.get('last'), {})
        self.check("T4's vote, undone in the pool after it was proposed, gets no votes, fails and is gone",
                   len(t4_votes) == 1 and 'passed' not in t4_rec and t4_rec.get('last', end) < end
                   and t4_rec['last'] <= int(t4_last.get('last_height', 0)) and lengths == expected_len,
                   "proposed at {}, undone at {}, last seen at {} (confirmations {}, denials {}, last height {})".format(
                       t4_rec.get('first'), t4_undone, t4_rec.get('last'), t4_last.get('confirmations'), t4_last.get('denials'), t4_last.get('last_height')))

        # 7. The payment threshold: T6 pays only once a block's amount reaches 1,000,000
        start_t6 = n_t6 + 16
        cycles, pattern_bad, last_pay = [], [], None
        for h in range(start_t6, n_zero + 1):
            payout, carried = reward(h, t6, 'block_payout'), reward(h, t6, 'carried')
            amount = reward(h, t6, 'pool_reward') + reward(h - 1, t6, 'carried')
            if payout:
                if amount < 1_000_000 or payout != amount - carried:
                    pattern_bad.append((h, payout, amount, carried))
                if last_pay is not None:
                    cycles.append(h - last_pay)
                last_pay = h
            elif amount >= 1_000_000 or carried != amount:
                pattern_bad.append((h, payout, amount, carried))
        paying = [h for h in range(start_t6 + 1, n_zero + 1) if reward(h, t6, 'block_payout')]
        wallet_bad = [h for h in range(start_t6 + 1, n_zero + 1) if h in snaps and h - 1 in snaps
                      and (snaps[h]['lifetime'].get(watched[0], {}).get(t6, 0) != snaps[h - 1]['lifetime'].get(watched[0], {}).get(t6, 0))
                          != (h in paying)]
        self.check("T6 below the payment threshold: nothing paid and the carry growing until a block's amount reaches "
                   "1,000,000, which pays it all; the wallets change only in those blocks",
                   not pattern_bad and len(cycles) >= 2 and all(3 <= c <= 5 for c in cycles) and not wallet_bad,
                   "paying blocks {} (every {} blocks); bad {}; wallets differ at {}".format(paying, cycles, pattern_bad[:3], wallet_bad[:5]))

        # 8. Stranded carry: unchanged while T6's rate is 0, paid with its next payout
        stranded = reward(n_zero + 2, t6, 'carried')
        held = all(reward(h, t6, 'carried') == stranded and reward(h, t6, 'block_payout') == 0
                   for h in range(n_zero + 2, n_restore + 16))
        first_pay = next((h for h in range(n_restore + 16, end + 1) if reward(h, t6, 'block_payout')), None)
        self.check("T6's carry is unchanged while its rate is 0 and is paid with its next payout",
                   held and first_pay is not None and reward(first_pay, t6, 'block_payout') == reward(first_pay, t6, 'pool_reward')
                   + reward(first_pay - 1, t6, 'carried') - reward(first_pay, t6, 'carried'),
                   "carry {} from {} to {}; next paid at {}: {}".format(
                       stranded, n_zero + 2, n_restore + 15, first_pay, reward(first_pay, t6, 'block_payout') if first_pay else None))

        # 9. Dust and conservation, every currency, the whole HF23 part
        cons_bad = []
        for token in (sesh, fold, new18, t6):
            total_payout = total_in = 0
            for h in range(hf23_height, end + 1):
                e = rewards[h].get(token)
                if e is None:
                    continue
                prev_carried = reward(h - 1, token, 'carried')
                expected = reward(h, token, 'pool_reward') + reward(h, token, 'fixed_reward') + prev_carried - reward(h, token, 'carried')
                if reward(h, token, 'block_payout') != expected:
                    cons_bad.append((h, name[token], "identity"))
                total_payout += reward(h, token, 'block_payout')
                total_in += reward(h, token, 'pool_reward') + reward(h, token, 'fixed_reward')
            start_carry = reward(hf23_height - 1, token, 'carried')
            if total_payout + reward(end, token, 'carried') != total_in + start_carry:
                cons_bad.append((name[token], "sum", total_payout, reward(end, token, 'carried'), total_in, start_carry))
            gained = lifetime_end.get(token, 0) - hf23['lifetime_before'].get(token, 0)
            if gained != total_payout:
                cons_bad.append((name[token], "wallets", gained, total_payout))
        self.check("every currency, blocks {} to {}: block_payout = pool_reward + fixed_reward + previous carried - carried; "
                   "the payouts plus the last carry equal the rewards in; the payouts equal the wallets' lifetime rewards gained".format(hf23_height, end),
                   not cons_bad, "{}".format(cons_bad[:5]))

        # NEW18 balances
        accrued = node.json_rpc("get_accrued_rewards", {"addresses": watched}).json()['result']['balances']
        self.check("balances appear in NEW18 and T6", all(new18 in {t.lower() for t in e.get('amounts', {})}
                                                           and t6 in {t.lower() for t in e.get('amounts', {})} for e in accrued))

        # 10. A claim of every currency: one signed list, ascending by token address
        resp = node.get_bls381_rewards(beneficiary.address)['result']
        listed = [(b['token'].lower(), rpc_amount(b['amount'])) for b in resp.get('balances', [])]
        tx = self.sn_contract.updateRewardsBalances(resp)
        self.check("updateRewardsBalances accepts a claim of {} currencies, listed ascending by token address".format(len(listed)),
                   ethereum.tx_succeeded(tx) and len(listed) >= 3 and [t for t, _ in listed] == sorted(t for t, _ in listed),
                   "{}".format([(name.get(t, t), a) for t, a in listed]))
        unclaimed = {}
        for token, _ in listed:
            got, claimed = self.sn_contract.recipientBalances(beneficiary.address, token)
            unclaimed[token] = got - claimed
        for token in unclaimed:
            if token not in (sesh, fold):
                self.sn_contract.setClaimThreshold(token, 10**30)
        sesh_erc20 = ethereum.ERC20Contract(self.sent_contract.contract.address, artifact('MockWOXEN'))
        for token, amount in unclaimed.items():
            if token == sesh:
                sesh_erc20.transfer(self.sn_contract.hardhat_account0, rewards_addr, amount)
            else:
                erc20[token].transfer(holder[token], rewards_addr, amount)
        contracts = {sesh: sesh_erc20, **erc20}
        before = {t: contracts[t].balanceOf(beneficiary.address) for t in unclaimed}
        tx = self.sn_contract.claimRewards(beneficiary)
        paid = {t: contracts[t].balanceOf(beneficiary.address) - before[t] for t in unclaimed}
        self.check("claimRewards pays every currency's unclaimed rewards (all pool currencies now)",
                   ethereum.tx_succeeded(tx) and paid == unclaimed,
                   "paid {} of {}".format({name.get(t, t): v for t, v in paid.items()}, {name.get(t, t): v for t, v in unclaimed.items()}))

        # 11. Every node agrees, at the end
        self.check_agreement()

        self.report("An invalid pool rate vote (0 for a token that isn't a currency) isn't submitted here: making "
                    "one by hand needs a transaction serializer.  Covered by unit test rate_votes.zero_for_a_new_token "
                    "(rate_vote_valid, which the mempool uses at tx_pool.cpp, and the block refusal).")

        return ctx

    def token_context(self, upgraded_contracts_dir, new18, t6, t4, pair=()):
        """The tokens after HF23 by lower-case address (SESH, FOLD and stage 3's NEW18, T6, T4 and
        the pair created together): their contracts, the accounts holding them, their names, and the
        upgraded artifacts."""
        artifact = upgraded_artifacts(upgraded_contracts_dir)
        with open(pathlib.Path(upgraded_contracts_dir) / 'artifacts/contracts/test/devnet/FakeToken.sol/FakeToken.json') as f:
            fake_json = json.load(f)
        sesh, fold, new18, t6, t4 = (a.lower() for a in (self.sent_contract.contract.address, FOLD_TOKEN, new18, t6, t4))
        pair = [a.lower() for a in pair]
        fold_account = ethereum.web3_client.eth.account.from_key(FOLD_ACCOUNT_KEY)
        token_account = ethereum.web3_client.eth.account.from_key(TOKEN_ACCOUNT_KEY)
        return dict(sesh=sesh, fold=fold, new18=new18, t6=t6, t4=t4, pair=pair, artifact=artifact,
                    erc20={fold: ethereum.ERC20Contract(fold, artifact('MockWOXEN')),
                           **{t: ethereum.ERC20Contract(t, fake_json) for t in (new18, t6, t4, *pair)}},
                    holder={fold: fold_account, **{t: token_account for t in (new18, t6, t4, *pair)}},
                    name={sesh: "SESH", fold: "FOLD", new18: "NEW18", t6: "T6", t4: "T4",
                          **{t: "PAIR" + "AB"[i] for i, t in enumerate(pair)}},
                    fold_account=fold_account, token_account=token_account)

    def check_wallet_transfer(self, sender, receiver, amount, when):
        """An OXEN transfer from `sender` to `receiver`: once it is mined, the receiver's balance has
        grown by `amount` and the sender's has dropped by it and the fee the wallet reported, which
        is the fee of the sender's outgoing transfer."""
        for w in (sender, receiver):
            w.refresh()
        before = {w.name: w.balances()[0] for w in (sender, receiver)}
        result = sender.transfer(receiver, amount)
        txid, fee = result['tx_hash_list'][0], sum(result['fee_list'])
        def mined(w):
            w.refresh()
            tx = w.find_transfers([txid])[0]
            return tx if tx and tx.get('height', 0) > 0 else None
        expiry = time.time() + 300
        while not (mined(sender) and mined(receiver)):
            if time.time() > expiry:
                break
            time.sleep(2)
        out, into = mined(sender), mined(receiver)
        after = {w.name: w.balances()[0] for w in (sender, receiver)}
        self.check("an OXEN transfer {} is mined, the receiver gains the amount and the sender pays it and the fee".format(when),
                   out is not None and into is not None and out.get('fee') == fee
                   and after[receiver.name] - before[receiver.name] == amount
                   and before[sender.name] - after[sender.name] == amount + fee,
                   "tx {} mined at {}; fee {}; {} {:+}, {} {:+}".format(
                       txid[:16], out and out.get('height'), fee, receiver.name, after[receiver.name] - before[receiver.name],
                       sender.name, after[sender.name] - before[sender.name]))

    SN_CONSENSUS_FIELDS = ("height", "service_node_pubkey", "registration_height", "requested_unlock_height", "active",
                           "funded", "staking_requirement", "staking_token", "operator_fee", "contributors", "swarm_id",
                           "last_reward_block_height", "decommission_count")

    def agreement_state(self, d, top):
        """What every node must agree on at height `top`, as `d` has it: the block, every wallet's
        accrued rewards, the block's rewards, the pool rate votes and the service node list (its
        consensus fields); None unless all of it is as of `top`."""
        accrued = d.json_rpc("get_accrued_rewards", {"addresses": []}).json()['result']
        votes = d.json_rpc("get_pool_rate_votes").json()['result']
        sns = d.json_rpc("get_service_nodes", {"fields": dict.fromkeys(self.SN_CONSENSUS_FIELDS, True)}).json()['result']
        if not accrued.get('height') == votes.get('height') == sns.get('height') == top:
            return None
        return dict(
                hash=d.json_rpc("get_block_header_by_height", {"height": top}).json()['result']['block_header']['hash'],
                accrued=sorted((e['address'], json.dumps(e.get('amounts'), sort_keys=True)) for e in accrued['balances']),
                block_rewards=d.json_rpc("get_block_rewards", {"height": top}).json()['result'].get('rewards'),
                votes=votes['votes'],
                service_nodes=sorted(json.dumps(st, sort_keys=True) for st in sns['service_node_states']))

    def check_agreement(self, nodes=None):
        """Checks that every node (or every one of `nodes`) has the same agreement_state as the first
        service node."""
        node = self.sns[0]
        nodes = self.all_nodes if nodes is None else [node, *nodes]
        for attempt in range(5):
            top = node.height() - 1
            self.sync_nodes(top + 1, timeout=120)
            states = [self.agreement_state(d, top) for d in nodes]
            if node.height() - 1 == top and all(states):
                break
        differ = {k: len({json.dumps(st[k], sort_keys=True) for st in states}) for k in states[0]} if all(states) else {}
        self.check("{} have the same block, accrued rewards, block rewards, pool rate votes and service nodes at height {}".format(
                       "every node" if len(nodes) == len(self.all_nodes) else ", ".join(d.name for d in nodes[1:]) + " and the network",
                       top),
                   all(states) and all(n == 1 for n in differ.values()),
                   "states as of another height on {}".format([d.name for d, st in zip(nodes, states) if not st]) if not all(states)
                   else "differing: {}".format({k: n for k, n in differ.items() if n > 1}))

    def start_ledger(self):
        """Starts recording the service node list as of every block, for close_ledger's stake
        conservation: by (pubkey, registration height), so that a node registered again is another
        one, its staking token and stake.  Returns the ledger, with every wallet's totals now."""
        node = self.sns[0]
        sn_lists = {}
        stop = threading.Event()
        def watch():
            fields = {"height": True, "service_node_pubkey": True, "registration_height": True,
                      "staking_token": True, "contributors": True}
            while not stop.wait(0.25):
                try:
                    r = node.json_rpc("get_service_nodes", {"fields": fields}).json()['result']
                    if r['height'] not in sn_lists:
                        sn_lists[r['height']] = {
                                (st['service_node_pubkey'], st['registration_height']):
                                (st['staking_token'].lower(), sum(rpc_amount(c['amount']) for c in st['contributors']))
                                for st in r['service_node_states']}
                except Exception:
                    pass
        threading.Thread(target=watch, daemon=True).start()
        expiry = time.time() + 60
        while not sn_lists:
            if time.time() > expiry:
                raise AssertionError("the service node list wasn't recorded")
            time.sleep(0.25)
        totals, _, start = self.wallet_totals(node)
        return dict(sn_lists=sn_lists, stop=stop, totals=totals, start=start)

    def close_ledger(self, ledger, name, extra=None):
        """Checks the blocks since start_ledger: the payout identity on every block, the payouts equal
        to the wallets' lifetime rewards gained, and, per token, locked stakes grown by the stakes of
        the nodes registered and unlocked + liquidated stakes by those of the nodes that left
        (whichever nodes they were); `extra(delta)` lists further problems.  Reports the nodes."""
        node, full = self.sns[0], self.nodes[0]
        sn_lists, start, totals_start = ledger['sn_lists'], ledger['start'], ledger['totals']
        totals_end, _, end = self.wallet_totals(node)
        try:
            expiry = time.time() + 60
            while end not in sn_lists:
                if time.time() > expiry:
                    raise AssertionError("the service node list at height {} wasn't recorded".format(end))
                time.sleep(0.25)
        finally:
            ledger['stop'].set()
        self.sync_nodes(end + 1, timeout=120)
        payouts, identity_bad = {}, []
        prev = {e['token'].lower(): e for e in full.json_rpc("get_block_rewards", {"height": start}).json()['result'].get('rewards', [])}
        for h in range(start + 1, end + 1):
            cur = {e['token'].lower(): e for e in full.json_rpc("get_block_rewards", {"height": h}).json()['result'].get('rewards', [])}
            for t, e in cur.items():
                payout = rpc_amount(e.get('block_payout', 0))
                payouts[t] = payouts.get(t, 0) + payout
                if payout != (rpc_amount(e['pool_reward']) + rpc_amount(e.get('fixed_reward', 0))
                              + rpc_amount(prev.get(t, {}).get('carried', 0)) - rpc_amount(e.get('carried', 0))):
                    identity_bad.append((h, name.get(t, t)))
            prev = cur
        def delta(t, f):
            return totals_end.get(t, {}).get(f, 0) - totals_start.get(t, {}).get(f, 0)
        seen = {}
        first = max(x for x in sn_lists if x <= start)
        for h in sorted(sn_lists):
            if first <= h <= end:
                seen.update(sn_lists[h])
        registered = {k: v for k, v in seen.items() if start < k[1] <= end}
        left = {k: v for k, v in seen.items() if k not in sn_lists[end]}
        stake_in, stake_out = {}, {}
        for group, totals in ((registered, stake_in), (left, stake_out)):
            for token, amount in group.values():
                totals[token] = totals.get(token, 0) + amount
        self.report("Stake changes in blocks {} to {}: registered {}; left {}".format(
                start + 1, end,
                sorted("{}@{} {}".format(pk[:8], h, name.get(t, t)) for (pk, h), (t, _) in registered.items()),
                sorted("{}@{} {}".format(pk[:8], h, name.get(t, t)) for (pk, h), (t, _) in left.items())))
        cons_bad = [(name.get(t, t), "rewards", delta(t, 'lifetime_rewards'), payouts.get(t, 0))
                    for t in set(payouts) | set(totals_end) if delta(t, 'lifetime_rewards') != payouts.get(t, 0)]
        for t in set(stake_in) | set(stake_out) | set(totals_end):
            t_in, t_out = stake_in.get(t, 0), stake_out.get(t, 0)
            if delta(t, 'lifetime_locked_stakes') != t_in:
                cons_bad.append((name.get(t, t), "locked", delta(t, 'lifetime_locked_stakes'), t_in))
            if delta(t, 'lifetime_unlocked_stakes') + delta(t, 'lifetime_liquidated_stakes') != t_out:
                cons_bad.append((name.get(t, t), "unlocked+liquidated", delta(t, 'lifetime_unlocked_stakes'),
                                 delta(t, 'lifetime_liquidated_stakes'), t_out))
            if delta(t, 'locked_stakes') != t_in - t_out or totals_end.get(t, {}).get('timelocked_stakes', 0):
                cons_bad.append((name.get(t, t), "locked now", delta(t, 'locked_stakes'), totals_end.get(t, {}).get('timelocked_stakes', 0)))
        if extra:
            cons_bad += extra(delta)
        self.check("blocks {} to {}: the payout identity on every block; the payouts equal the wallets' lifetime rewards gained; "
                   "locked stakes grew by the stakes registered, unlocked + liquidated by the stakes that left, per token".format(start + 1, end),
                   not identity_bad and not cons_bad, "{} {}".format(identity_bad[:3], cons_bad[:5]))

    def stakes_and_exits(self, *, ctx, hf23, upgraded_contracts_dir, hf23_height, beneficiary, transition_addr):
        """After the pool rate checks: nodes staked in the new token (solo, several contributors, a
        requirement over 64 bits that isn't a multiple of the rounding shift), a SESH re-stake by
        grandfathering, a voluntary exit in each token, liquidations in FOLD (one with a pop of its
        delayed payment) and of a legacy SESH node (through the SESH swap), claims, and conservation
        of rewards and stakes, all with BLS12-381 keys and signatures."""
        node, full = self.sns[0], self.nodes[0]
        w3 = ethereum.web3_client
        sesh, fold, new18, name, erc20 = ctx['sesh'], ctx['fold'], ctx['new18'], ctx['name'], ctx['erc20']
        fold_account = ctx['fold_account']
        account = {i: w3.eth.account.from_key(ANVIL_KEYS[i]) for i in (2, 3, 4, 5, 6, 7)}
        solo_op, multi_op, c1, c2, round_op, dereg_op = account[6], account[5], account[4], account[3], account[7], account[2]
        operator = self.sn_contract.hardhat_account0
        rewards = self.sn_contract.contract
        req = FOLD_REQUIREMENT
        multi_stakes = {multi_op.address: req // 2, c1.address: req * 3 // 10}
        multi_stakes[c2.address] = req - sum(multi_stakes.values())
        multi_fee = 1000  # basis points
        sesh_erc20 = ethereum.ERC20Contract(self.sent_contract.contract.address, ctx['artifact']('MockWOXEN'))

        def wait_until(what, cond, timeout=600):
            expiry = time.time() + timeout
            while True:
                r = cond()
                if r:
                    return r
                if time.time() > expiry:
                    raise AssertionError("timed out waiting for {} (top {})".format(what, node.height() - 1))
                time.sleep(1)
        def sn_state(pubkey):
            states = node.json_rpc("get_service_nodes", {"service_node_pubkeys": [pubkey]}).json()['result']['service_node_states']
            return states[0] if states else None
        def reg_args(daemon, op, fee):
            """A registration's BLS12-381 pubkey, its proof of possession for operator `op`, and the
            ServiceNodeParams with the Ed25519 signature of the Ed25519 and BLS12-381 pubkeys."""
            reg = daemon.get_ethereum_registration_args(op.address)
            key = ethereum.bytes32_words(reg["bls381_pubkey"], 3)
            sig = ethereum.bytes32_words(reg["bls381_signature"], 6)
            params = (int(reg["service_node_pubkey"], 16), int(reg["service_node_signature_v2"][:64], 16),
                      int(reg["service_node_signature_v2"][64:128], 16), fee)
            return key, sig, params
        def wallet(addr, token, field, d=None):
            """`field` of `addr`'s amounts in `token` (whose keys are checksummed addresses)."""
            entry = (d or node).json_rpc("get_accrued_rewards", {"addresses": [addr]}).json()['result']['balances'][0]
            amounts = {t.lower(): v for t, v in entry.get('amounts', {}).items()}
            return rpc_amount(amounts.get(token, {}).get(field, 0))
        def signed(r):
            """The contract arguments of a bls381_exit_request result."""
            return dict(ed25519_pubkey=r['pubkey'], timestamp=r['timestamp'], signature=r['signature'], ids=r['non_signer_indices'])

        ratios = {k: rewards.functions[k]().call() for k in ('liquidatorRewardRatio', 'poolShareOfLiquidationRatio', 'recipientRatio')}
        def penalty_parts(requirement):
            """The contract's _penalty: the liquidator's and the pool's parts of the penalty of a
            liquidation in a lane with staking requirement `requirement` (the pool's rounded up)."""
            pool_share = requirement * ratios['poolShareOfLiquidationRatio']
            return (requirement * ratios['liquidatorRewardRatio'] // sum(ratios.values()),
                    0 if pool_share == 0 else (pool_share - 1) // sum(ratios.values()) + 1)

        pool_addr = self.sn_contract.foundation_pool_address
        liquidation_holders = {'liquidator': operator.address, 'pool': pool_addr, 'contract': rewards.address}
        def transfers(tx_hash, roles):
            """The SESH and FOLD transfers of the transaction `tx_hash`, as {(token, from, to): amount}
            by `roles`' names; and, apart, what the pool released to the rewards contract in it (the
            pool's deposit, which a liquidation pays it by, releases its due rewards)."""
            receipt = w3.eth.get_transaction_receipt(tx_hash)
            role = {w3.to_checksum_address(a): r for r, a in roles.items()}
            out = {}
            for t, c in ((sesh, sesh_erc20), (fold, erc20[fold])):
                for ev in c.contract.events.Transfer().process_receipt(receipt, errors=web3.logs.DISCARD):
                    if ev['address'].lower() == t:
                        k = (name[t], role.get(ev['args']['from'], ev['args']['from'][:8]), role.get(ev['args']['to'], ev['args']['to'][:8]))
                        out[k] = out.get(k, 0) + ev['args']['value']
            released = {k[0]: v for k, v in out.items() if k[1:] == ('pool', 'contract')}
            return {k: v for k, v in out.items() if k[1:] != ('pool', 'contract')}, released
        def watch_payment(addr, token):
            """Watches, from now, `addr`'s stake in `token` on the first service node: the height at
            which some of it became timelocked (its exit event's block) and the height of the block that
            paid it."""
            unlocked_from = wallet(addr, token, 'lifetime_unlocked_stakes')
            got = {}
            def run():
                expiry = time.time() + 900
                while 'paid' not in got and time.time() < expiry:
                    try:
                        r = node.json_rpc("get_accrued_rewards", {"addresses": [addr]}).json()['result']
                        a = {t.lower(): v for t, v in r['balances'][0].get('amounts', {}).items()}.get(token, {})
                        if 'exit' not in got and rpc_amount(a.get('timelocked_stakes', 0)):
                            got['exit'] = r['height']
                        if rpc_amount(a.get('lifetime_unlocked_stakes', 0)) > unlocked_from:
                            got['paid'] = r['height']
                    except Exception:
                        pass
                    time.sleep(0.2)
            threading.Thread(target=run, daemon=True).start()
            return got

        ledger = self.start_ledger()

        # The lists of get_pending_events each exit event is pending in, by service node pubkey
        # (exit events from the switch on name the node by it): exits for an event returning the
        # whole stake, liquidations for one with a slash
        pending_exits = {}
        stop_exits = threading.Event()
        def watch_exits():
            while not stop_exits.wait(0.25):
                try:
                    ev = node.json_rpc("get_pending_events", {"include_mempool": True}).json()['result']
                    for kind in ('exits', 'liquidations'):
                        for e in ev.get(kind, []):
                            pending_exits.setdefault(e['sn_pubkey'].lower(), set()).add(kind)
                except Exception:
                    pass
        threading.Thread(target=watch_exits, daemon=True).start()

        with open(upgraded_contracts_dir / 'artifacts/contracts/ServiceNodeContributionFactory.sol/ServiceNodeContributionFactory.json') as f:
            factory = w3.eth.contract(address=self.sn_contrib_factory.contract.address, abi=json.load(f)['abi'])
        with open(upgraded_contracts_dir / 'artifacts/contracts/ServiceNodeContribution.sol/ServiceNodeContribution.json') as f:
            contrib_abi = json.load(f)['abi']

        for acct, amount in ((solo_op, req), (dereg_op, req), (round_op, req + 1), *((a, v) for a, v in zip((multi_op, c1, c2), multi_stakes.values()))):
            erc20[fold].transfer(fold_account, acct.address, amount)

        # Each registration's staking token while it is pending, watched from before the first one is
        # sent since a registration can be confirmed before the last is
        fold_pks = [d.get_service_keys().pubkey for d in (self.fold_solo, self.fold_roundup, self.fold_multi, self.fold_dereg)]
        pending_seen = {}
        stop_pending = threading.Event()
        def watch_pending():
            while not stop_pending.wait(0.5):
                try:
                    for r in node.json_rpc("get_pending_events", {"include_mempool": True}).json()['result'].get('registrations', []):
                        if r['sn_pubkey'] in fold_pks:
                            pending_seen[r['sn_pubkey']] = r.get('staking_token', '').lower()
                except Exception:
                    pass
        threading.Thread(target=watch_pending, daemon=True).start()

        # A solo node staked in FOLD
        key, sig, params = reg_args(self.fold_solo, solo_op, 0)
        erc20[fold].approve(solo_op, rewards.address, req)
        ethereum.send_tx("Add BLS key (FOLD)", solo_op,
                         rewards.functions.addBLSPublicKeyFOLD(key, sig, params, [((solo_op.address, solo_op.address), req)]))
        solo_pk = self.fold_solo.get_service_keys().pubkey

        # Another solo node in FOLD, for the quorum to deregister
        key, sig, params = reg_args(self.fold_dereg, dereg_op, 0)
        erc20[fold].approve(dereg_op, rewards.address, req)
        ethereum.send_tx("Add BLS key (FOLD)", dereg_op,
                         rewards.functions.addBLSPublicKeyFOLD(key, sig, params, [((dereg_op.address, dereg_op.address), req)]))
        dereg_pk = self.fold_dereg.get_service_keys().pubkey

        # A requirement over 64 bits that isn't a multiple of 2^s, for one registration.  It goes
        # back before the contribution contract below is made (which takes the requirement as it
        # is then) and before the liquidation (whose penalty is of the requirement at that time).
        self.sn_contract.setFoldStakingRequirement(req + 1)
        key, sig, params = reg_args(self.fold_roundup, round_op, 0)
        erc20[fold].approve(round_op, rewards.address, req + 1)
        ethereum.send_tx("Add BLS key (FOLD, odd requirement)", round_op,
                         rewards.functions.addBLSPublicKeyFOLD(key, sig, params, [((round_op.address, round_op.address), req + 1)]))
        self.sn_contract.setFoldStakingRequirement(req)
        round_pk = self.fold_roundup.get_service_keys().pubkey

        # Several contributors through the factory's FOLD contribution contract, with a fee; the
        # operator contributes first
        key, sig, params = reg_args(self.fold_multi, multi_op, multi_fee)
        tx = ethereum.send_tx("Deploy FOLD contribution contract", multi_op,
                             factory.functions.deployFOLD(key, sig, params, [], False), gas=6_000_000)
        created = factory.events.NewServiceNodeContributionContractV2().process_receipt(w3.eth.get_transaction_receipt(tx))
        contrib = w3.eth.contract(address=created[0]['args']['contributorContract'], abi=contrib_abi)
        for acct in (multi_op, c1, c2):
            erc20[fold].approve(acct, contrib.address, multi_stakes[acct.address])
            ethereum.send_tx("Contribute", acct, contrib.functions.contributeFunds(multi_stakes[acct.address], acct.address))
        multi_pk = self.fold_multi.get_service_keys().pubkey
        self.check("the contribution contract in the new token stakes FOLD and finalizes when filled",
                   contrib.functions.status().call() == 3 and contrib.functions.TOKEN().call().lower() == fold
                   and created[0]['args']['token'].lower() == fold)

        # A solo SESH node registered before the upgrade exits, then re-stakes SESH by
        # grandfathering
        def solo_sesh(d):
            st = sn_state(d.get_service_keys().pubkey)
            return (st and st.get('active') and st['staking_token'].lower() == sesh and len(st['contributors']) == 1
                    and st['contributors'][0]['address'].lower() == operator.address.lower()
                    and st['contributors'][0]['beneficiary'].lower() == beneficiary.address.lower())
        sesh_node = next((d for d in self.eth_sns if solo_sesh(d)), None)
        if sesh_node is None:
            raise AssertionError("no active solo SESH node (staked by account 0 for account 1) is left to exit and re-stake")
        sesh_pk = sesh_node.get_service_keys().pubkey
        sesh_stake = rpc_amount(sn_state(sesh_pk)['contributors'][0]['amount'])
        self.sn_contract.initiateExitBLSPublicKey(self.sn_contract.serviceNodeIDByEd25519(sesh_pk))

        # The FOLD nodes: pending with FOLD as their token, then registered and active
        try:
            wait_until("the FOLD nodes to be registered", lambda: all(sn_state(pk) for pk in fold_pks))
        finally:
            stop_pending.set()
        active_at = wait_until("the FOLD nodes to be active",
                               lambda: all(sn_state(pk).get('active') for pk in fold_pks) and node.height() - 1)
        states = {pk: sn_state(pk) for pk in fold_pks}
        solo, multi = states[solo_pk], states[multi_pk]
        self.check("the FOLD nodes are pending with FOLD as their staking token, then registered and active",
                   pending_seen == {pk: fold for pk in fold_pks},
                   "pending: {}; active by {}".format({pk[:8]: name.get(t, t) for pk, t in pending_seen.items()}, active_at))
        self.check("the solo FOLD node: staking token FOLD, requirement and contribution the FOLD amounts as staked",
                   all(st['staking_token'].lower() == fold for st in states.values())
                   and solo['staking_requirement'] == hex(req) and [c['amount'] for c in solo['contributors']] == [hex(req)]
                   and states[round_pk]['staking_requirement'] == hex(req + 1),
                   "requirement {}, contributions {}; odd node's requirement {}".format(
                       solo['staking_requirement'], [c['amount'] for c in solo['contributors']], states[round_pk]['staking_requirement']))
        self.check("the FOLD node with several contributors has its fee in basis points and each contribution",
                   multi['operator_fee'] == multi_fee * 100
                   and {c['address'].lower(): rpc_amount(c['amount']) for c in multi['contributors']} == {a.lower(): v for a, v in multi_stakes.items()},
                   "fee {} millionths; contributions {}".format(multi['operator_fee'], {c['address'][:8]: c['amount'] for c in multi['contributors']}))
        stakes_of = {solo_op.address: req, dereg_op.address: req, round_op.address: req + 1, **multi_stakes}
        locked = {a: (wallet(a, fold, 'lifetime_locked_stakes'), wallet(a, fold, 'locked_stakes'), wallet(a, sesh, 'lifetime_locked_stakes'))
                  for a in stakes_of}
        self.check("each FOLD staker's locked stake is under FOLD, none under SESH",
                   locked == {a: (v, v, 0) for a, v in stakes_of.items()}, "{}".format({a[:8]: v for a, v in locked.items()}))

        # Every node logged the round-up warning once
        def log_lines(d, text):
            """The distinct lines of `d`'s log with `text`: oxend can rotate its log (oxen.log to
            oxen.1.log) between our reading the one and the other, and then a file is read twice."""
            lines = set()
            for f in pathlib.Path(d.datadir).glob('oxen*.log'):
                with open(f, errors='replace') as lf:
                    lines.update(line.rstrip('\n') for line in lf if text in line)
            return lines
        self.sync_nodes(active_at + 1, timeout=60)
        warnings = {d.name: log_lines(d, "over 64 bits by") for d in self.all_nodes}
        self.check("every node logged the warning for the odd FOLD requirement once", all(len(w) == 1 for w in warnings.values()),
                   "counts {}; {}".format(sorted({len(w) for w in warnings.values()}),
                                          {n: sorted(w) for n, w in warnings.items() if len(w) != 1}))

        # The SESH node's exit: unlock, then exit by signature, then the stake back in SESH
        wait_until("the SESH node to leave", lambda: sn_state(sesh_pk) is None)
        sesh_unlocked_before = wallet(operator.address, sesh, 'lifetime_unlocked_stakes')
        self.sn_contract.exitWithBLS381Signature(**signed(node.get_bls381_exit_request(sesh_pk, liquidate=False)['result']))
        wait_until("the SESH node's stake to be unlocked",
                   lambda: wallet(operator.address, sesh, 'lifetime_unlocked_stakes') - sesh_unlocked_before == sesh_stake
                           and wallet(operator.address, sesh, 'timelocked_stakes') == 0)
        self.check("the SESH node's exit after HF23 returns its stake in SESH", True, "{} SESH units unlocked".format(sesh_stake))

        # The re-stake: same Ed25519 key, the beneficiary it left with
        sesh_req = self.sn_contract.stakingRequirement()
        key, sig, params = reg_args(sesh_node, operator, 0)
        sesh_erc20.approve(operator, rewards.address, sesh_req)
        tx = ethereum.send_tx("Add BLS key (SESH, grandfathered)", operator,
                              rewards.functions.addBLSPublicKeySESH(key, sig, params, [((operator.address, beneficiary.address), sesh_req)]))
        wait_until("the SESH node to be registered again", lambda: (sn_state(sesh_pk) or {}).get('active'))
        again = sn_state(sesh_pk)
        self.check("a SESH node re-staking by grandfathering after HF23 is registered staked in SESH",
                   ethereum.tx_succeeded(tx) and again['staking_token'].lower() == sesh and rpc_amount(again['staking_requirement']) == sesh_req
                   and wallet(operator.address, sesh, 'locked_stakes') >= sesh_req,
                   "staking token {}, requirement {}, registration HF {}".format(
                       again['staking_token'], again['staking_requirement'], again.get('registration_hf_version')))

        # Shares over a window in which the active nodes don't change
        self.wait_for_top(node.height() - 1 + 3)
        def window_sample():
            _, wallets, top = self.wallet_totals(node)
            bens = [frozenset(c['beneficiary'].lower() for c in st['contributors'])
                    for st in node.json_rpc("get_service_nodes", {"fields": {"active": True, "contributors": True}}).json()['result']['service_node_states']
                    if st.get('active')]
            return wallets, top, sorted(map(sorted, bens))
        w0, h0, bens0 = window_sample()
        self.wait_for_top(h0 + 20)
        w1, h1, bens1 = window_sample()
        def gained(addr, token):
            return (w1.get(addr.lower(), {}).get(token, {}).get('lifetime_rewards', 0)
                    - w0.get(addr.lower(), {}).get(token, {}).get('lifetime_rewards', 0))
        blocks = h1 - h0
        share_bad = []
        if bens0 != bens1:
            share_bad.append("the active nodes changed")
        for token in (fold, new18):
            per_node = gained(solo_op.address, token)
            # Addresses that are the only beneficiary of each node they're paid by
            for addr in (beneficiary.address.lower(), transition_addr.lower()):
                own = sum(1 for b in bens1 if b == [addr])
                if own and not any(addr in b and len(b) > 1 for b in bens1) and abs(gained(addr, token) - per_node * own) > blocks * own * 2:
                    share_bad.append((name[token], addr[:8], gained(addr, token), own, per_node))
            split = {a: gained(a, token) for a in multi_stakes}
            want = {a: per_node * (10_000 - multi_fee) * v // req // 10_000 for a, v in multi_stakes.items()}
            want[multi_op.address] += per_node * multi_fee // 10_000
            if any(abs(split[a] - want[a]) > blocks * 3 for a in split) or sum(split.values()) > per_node + blocks:
                share_bad.append((name[token], "split", split, want))
            odd = gained(round_op.address, token)
            if not (per_node - blocks * 2 <= odd <= per_node):
                share_bad.append((name[token], "odd", odd, per_node))
        self.check("every node, SESH- or FOLD-staked, gets the same share per node in every token; the node with several "
                   "contributors splits it by contribution after the fee; the odd-requirement node's contributor gets no more than a node's share",
                   not share_bad and gained(solo_op.address, fold) > 0 and gained(solo_op.address, new18) > 0,
                   "blocks {} to {}: per node FOLD {}, NEW18 {}; {} active nodes; {}".format(
                       h0, h1, gained(solo_op.address, fold), gained(solo_op.address, new18), len(bens1), share_bad[:3]))

        # Two FOLD nodes stop: the quorum decommissions both; while they are decommissioned they earn
        # nothing and the active nodes share every block's payout.  One comes back and is
        # recommissioned; the other stays stopped until it is deregistered (below).
        def decommissioned(pk):
            st = sn_state(pk)
            return st is not None and st.get('funded') and not st.get('active')
        # A SESH node with several contributors registered before the upgrade stops with them, to be
        # deregistered too and liquidated (below) after the new token is set.  (Stage 1 exits three
        # of its nodes at random and the re-stake takes a solo one: only one of these is sure to be
        # left.)
        def multi_sesh(d):
            st = sn_state(d.get_service_keys().pubkey)
            return (st and st.get('active') and st['staking_token'].lower() == sesh and len(st['contributors']) > 1
                    and st['contributors'][0]['address'].lower() == operator.address.lower())
        sesh_liq = next((d for d in self.eth_sns if multi_sesh(d)), None)
        if sesh_liq is None:
            raise AssertionError("no active SESH node with several contributors (operated by account 0) is left to liquidate")
        sesh_liq_pk = sesh_liq.get_service_keys().pubkey
        sesh_liq_stakes = {}
        for c in sn_state(sesh_liq_pk)['contributors']:
            sesh_liq_stakes[c['address'].lower()] = sesh_liq_stakes.get(c['address'].lower(), 0) + rpc_amount(c['amount'])
        sesh_liq_stake = sesh_liq_stakes[operator.address.lower()]
        for d in (self.fold_roundup, self.fold_dereg, sesh_liq):
            d.stop()
        stopped_at = node.height() - 1
        wait_until("the two stopped FOLD nodes and the SESH node to be decommissioned",
                   lambda: decommissioned(round_pk) and decommissioned(dereg_pk) and decommissioned(sesh_liq_pk), timeout=900)
        dereg_state = node.json_rpc("get_service_nodes", {"service_node_pubkeys": [dereg_pk]}).json()['result']
        decomm_height = dereg_state['service_node_states'][0]['state_height']
        decomm_credit = dereg_state['service_node_states'][0]['earned_downtime_blocks'] + (dereg_state['height'] - decomm_height)
        def payable_set():
            return sorted(st['service_node_pubkey'] for st in node.json_rpc("get_service_nodes", {"fields": {
                    "service_node_pubkey": True, "payable": True}}).json()['result']['service_node_states'] if st.get('payable'))
        self.wait_for_top(node.height() - 1 + 2)
        _, idle0, i0 = self.wallet_totals(node)
        payable0 = payable_set()
        self.wait_for_top(i0 + 8)
        _, idle1, i1 = self.wallet_totals(node)
        payable1 = payable_set()
        def idle_gain(addr, token):
            return (idle1.get(addr.lower(), {}).get(token, {}).get('lifetime_rewards', 0)
                    - idle0.get(addr.lower(), {}).get(token, {}).get('lifetime_rewards', 0))
        idle_bad = [(name[t], a[:8], idle_gain(a, t)) for a in (round_op.address, dereg_op.address) for t in (fold, new18) if idle_gain(a, t)]
        for t in (fold, new18):
            payout = sum(rpc_amount(e.get('block_payout', 0)) for h in range(i0 + 1, i1 + 1)
                         for e in full.json_rpc("get_block_rewards", {"height": h}).json()['result'].get('rewards', [])
                         if e['token'].lower() == t)
            share = idle_gain(solo_op.address, t)
            # Each address's credit is rounded down on its own, so a node with several contributors is
            # credited up to a unit per contributor less than a sole operator's per block: the payout is
            # within a unit per payable node per block of a node's share times the payable nodes
            if abs(payout - share * len(payable1)) > (i1 - i0) * len(payable1):
                idle_bad.append((name[t], "share", share, len(payable1), payout))
        still = decommissioned(round_pk) and decommissioned(dereg_pk)
        self.check("two stopped FOLD nodes are decommissioned by the quorum, earn nothing while decommissioned, and the payable "
                   "nodes share every block's payout",
                   still and payable0 == payable1 and round_pk not in payable1 and dereg_pk not in payable1 and not idle_bad,
                   "stopped at {}, the node to deregister decommissioned at {} with {} blocks of credit; blocks {} to {}: {} payable nodes; {}".format(
                       stopped_at, decomm_height, decomm_credit, i0 + 1, i1, len(payable1), idle_bad))
        # What the restarted node's L2 tracker makes of its history, the blocks it produces and the
        # validators' rejections of them, as they are logged
        restarted_at = node.height() - 1
        roundup_log = self.follow_log(self.fold_roundup, re.compile(
                r"Retrieved (\d+) L2 logs for heights (\d+)-(\d+)|Transaction added to pool: txid ([0-9a-f]{64})"
                r"|We are the block producer for height (\d+) in round (\d+)"))
        rejections = self.follow_log(node, STALE_TX_REJECTION)
        self.fold_roundup.start()
        self.fold_roundup.wait_for_json_rpc("get_info")
        self.fold_roundup.send_uptime_proof()
        recomm_at = wait_until("the restarted FOLD node to be recommissioned",
                               lambda: (sn_state(round_pk) or {}).get('active') and node.height() - 1, timeout=900)
        self.check("the FOLD node that comes back is recommissioned by the quorum",
                   sn_state(round_pk).get('decommission_count') == 1, "recommissioned by {}".format(recomm_at))

        # get_pending_events (with the pool's events) in a tight loop on a few nodes, from several
        # threads at once, for as long as exits and liquidations are pending below: the RPC describes
        # pending exits from the service node list while blocks are being added
        stress = self.stress_pending_events([node, self.nodes[0], self.nodes[1]], threads=3)

        # The solo FOLD node exits; the one with several contributors is liquidated
        self.sn_contract.initiateExitBLSPublicKey(self.sn_contract.serviceNodeIDByEd25519(solo_pk), sender=solo_op)
        self.sn_contract.initiateExitBLSPublicKey(self.sn_contract.serviceNodeIDByEd25519(multi_pk), sender=multi_op)
        wait_until("the two FOLD nodes to leave", lambda: sn_state(solo_pk) is None and sn_state(multi_pk) is None)
        unlocked_before = {a: wallet(a, fold, 'lifetime_unlocked_stakes') for a in (solo_op.address, *multi_stakes)}
        liquidated_before = {a: wallet(a, fold, 'lifetime_liquidated_stakes') for a in multi_stakes}
        # The upgraded (testnet) contract won't take an exit within 2 hours of the registration
        ethereum.evm_increaseTime(2 * 3600 + 60)
        self.sn_contract.exitWithBLS381Signature(**signed(node.get_bls381_exit_request(solo_pk, liquidate=False)['result']))
        self.wait_for_top(node.height() - 1 + 5)
        multi_payment = watch_payment(multi_op.address, fold)
        tx = self.sn_contract.liquidateWithBLS381Signature(**signed(node.get_bls381_exit_request(multi_pk, liquidate=True)['result']))
        multi_moved, multi_released = transfers(tx, liquidation_holders)
        liquidator_part, pool_part = penalty_parts(req)
        penalty = liquidator_part + pool_part
        want_moved = {('FOLD', 'contract', 'liquidator'): liquidator_part, ('FOLD', 'contract', 'pool'): pool_part}

        # On a plain node, as soon as the liquidation's delayed payment has paid a contributor,
        # pop every block that could have paid it, which must put the payment back
        popper = self.nodes[1]
        c1_before = unlocked_before[c1.address]
        unpaid_top = popper.height() - 1
        expiry = time.time() + 600
        while True:
            top = popper.height() - 1
            if wallet(c1.address, fold, 'lifetime_unlocked_stakes', popper) > c1_before:
                break
            unpaid_top = top
            if time.time() > expiry:
                raise AssertionError("timed out waiting for the liquidation's delayed payment")
            time.sleep(0.5)
        paid_by = popper.height() - 1
        popper.json_rpc("pop_blocks", {"nblocks": paid_by - unpaid_top})
        after_pop = {f: wallet(c1.address, fold, f, popper) for f in ('lifetime_unlocked_stakes', 'locked_stakes', 'timelocked_stakes')}
        popped_to = popper.height() - 1
        self.check("popping the block that paid the liquidated node's delayed payment puts it back",
                   after_pop['lifetime_unlocked_stakes'] == c1_before and after_pop['locked_stakes'] == multi_stakes[c1.address]
                   and popped_to == unpaid_top,
                   "paid in blocks {} to {}; after the pop to {}: unlocked {} (was {}), locked {}, of which timelocked {}".format(
                       unpaid_top + 1, paid_by, popped_to, after_pop['lifetime_unlocked_stakes'], c1_before,
                       after_pop['locked_stakes'], after_pop['timelocked_stakes']))

        # The stakes come back in FOLD; the slash is the operator's
        def returned():
            got = {a: wallet(a, fold, 'lifetime_unlocked_stakes') - unlocked_before[a] for a in unlocked_before}
            slashed = {a: wallet(a, fold, 'lifetime_liquidated_stakes') - liquidated_before[a] for a in liquidated_before}
            return got, slashed
        want_unlocked = {solo_op.address: req, multi_op.address: multi_stakes[multi_op.address] - penalty,
                         c1.address: multi_stakes[c1.address], c2.address: multi_stakes[c2.address]}
        wait_until("the FOLD stakes to come back", lambda: returned()[0] == want_unlocked, timeout=300)
        got, slashed = returned()
        wait_until("the liquidated FOLD node's payment", lambda: 'paid' in multi_payment, timeout=300)
        # (It had unlocked before it was liquidated: no deregistration lock, so it is paid a block
        # after its exit)
        self.check("the FOLD exit returns the stake in FOLD; the liquidation slashes the contract's penalty of the {} FOLD "
                   "requirement ({} FOLD), paid in FOLD to the liquidator and the pool; oxend has it as the operator's, "
                   "liquidated under FOLD, and pays the rest a block after the exit".format(req / FOLD_UNIT, penalty / FOLD_UNIT),
                   got == want_unlocked and slashed == {multi_op.address: penalty, c1.address: 0, c2.address: 0}
                   and multi_moved == want_moved and multi_payment.get('exit') is not None
                   and multi_payment['paid'] == multi_payment['exit'] + 1,
                   "unlocked {}; liquidated {}; transfers {} (liquidator {} FOLD, pool {} FOLD; the pool released {} to the contract); "
                   "exit at {}, paid at {}".format(
                       {a[:8]: v for a, v in got.items()}, {a[:8]: v for a, v in slashed.items()}, multi_moved,
                       liquidator_part / FOLD_UNIT, pool_part / FOLD_UNIT, multi_released, multi_payment.get('exit'), multi_payment.get('paid')))

        # The stopped FOLD node's credit runs out and the quorum deregisters it (not before: from HF23
        # the chain refuses a deregistration while the node has credit left).  The network then signs
        # its liquidation; the contract slashes the operator, and the stake comes back, less the
        # slash, a DEREGISTRATION_LOCK_DURATION (10 blocks) after the deregistration, or a block after
        # the exit event if that is later.
        def left_list_at(pubkey):
            """The first height after the nodes stopped at which `pubkey` is no longer in the list."""
            sn_lists = ledger['sn_lists']
            for h in sorted(sn_lists):
                if h > stopped_at and not any(pk == pubkey for pk, _ in sn_lists[h]):
                    return h
            return None
        dereg_at = wait_until("the stopped FOLD node to be deregistered", lambda: left_list_at(dereg_pk), timeout=1800)
        # (The later checks, sync_nodes and check_agreement, query every daemon the devnet started)
        self.fold_dereg.start()
        self.fold_dereg.wait_for_json_rpc("get_info")
        self.wait_for_top(dereg_at + 1)
        def dereg_wallet():
            r = node.json_rpc("get_accrued_rewards", {"addresses": [dereg_op.address]}).json()['result']
            amounts = {t.lower(): v for t, v in r['balances'][0].get('amounts', {}).items()}.get(fold, {})
            return r['height'], {f: rpc_amount(amounts.get(f, 0)) for f in ('lifetime_unlocked_stakes', 'lifetime_liquidated_stakes', 'timelocked_stakes')}
        _, before = dereg_wallet()
        tx = self.sn_contract.liquidateWithBLS381Signature(**signed(node.get_bls381_exit_request(dereg_pk, liquidate=True)['result']))
        dereg_moved, dereg_released = transfers(tx, liquidation_holders)
        exit_at = paid_at = None
        expiry = time.time() + 600
        while paid_at is None:
            h, w = dereg_wallet()
            if exit_at is None and w['timelocked_stakes']:
                exit_at = h
            if w['lifetime_unlocked_stakes'] > before['lifetime_unlocked_stakes']:
                paid_at = h
            if time.time() > expiry:
                raise AssertionError("timed out waiting for the deregistered node's stake to come back")
            time.sleep(0.25)
        _, after = dereg_wallet()
        lock = 10
        self.check("a stopped FOLD node is deregistered by the quorum once its credit runs out; its liquidation slashes the "
                   "operator and the rest of its stake comes back in FOLD at the lock's end",
                   dereg_at >= decomm_height + decomm_credit and exit_at is not None
                   and paid_at == exit_at + max(dereg_at + lock - exit_at, 1)
                   and after['lifetime_unlocked_stakes'] - before['lifetime_unlocked_stakes'] == req - penalty
                   and after['lifetime_liquidated_stakes'] - before['lifetime_liquidated_stakes'] == penalty
                   and dereg_moved == want_moved,
                   "decommissioned at {} with {} blocks of credit, deregistered at {}; exit at {}, paid at {}; unlocked {}, liquidated {}, "
                   "transfers {} (the pool released {} to the contract)".format(
                       decomm_height, decomm_credit, dereg_at, exit_at, paid_at,
                       after['lifetime_unlocked_stakes'] - before['lifetime_unlocked_stakes'],
                       after['lifetime_liquidated_stakes'] - before['lifetime_liquidated_stakes'], dereg_moved, dereg_released))

        # A legacy SESH node's liquidation once the new token is set.  Its penalty is the new token's
        # (of the new token's requirement); the contract slashes the SESH that its SESH swap (set by
        # the upgrade) turns into that penalty (at the swap's preview of 1e36, rounded up), capped at
        # the operator's stake, swaps it, and pays out what comes back.
        sesh_dereg_at = wait_until("the stopped SESH node to be deregistered", lambda: left_list_at(sesh_liq_pk), timeout=1800)
        sesh_liq.start()
        sesh_liq.wait_for_json_rpc("get_info")
        self.wait_for_top(sesh_dereg_at + 1)
        sesh_id = self.sn_contract.serviceNodeIDByEd25519(sesh_liq_pk)
        stake_fields = ('lifetime_unlocked_stakes', 'lifetime_liquidated_stakes', 'timelocked_stakes', 'locked_stakes')
        def contributor_stakes():
            return {(a[:8], name[t], f): wallet(a, t, f) for a in sesh_liq_stakes for t in (sesh, fold) for f in stake_fields}

        swap_addr = rewards.functions.seshSwap().call()
        swap = w3.eth.contract(address=swap_addr, abi=ctx['artifact']('MockTokenSwap')['abi'])

        # What the contract's liquidation computes
        new_req = rewards.functions.foldStakingRequirement().call()
        sesh_liquidator, sesh_pool = penalty_parts(new_req)
        sesh_slash = -(-(sesh_liquidator + sesh_pool) * 10**36 // swap.functions.previewRedeem(10**36).call())
        capped = sesh_slash > sesh_liq_stake
        if capped:
            sesh_slash = sesh_liq_stake
        proceeds = swap.functions.previewRedeem(sesh_slash).call()
        if capped:
            sesh_liquidator = proceeds * ratios['liquidatorRewardRatio'] // (ratios['liquidatorRewardRatio'] + ratios['poolShareOfLiquidationRatio'])
        sesh_pool = proceeds - sesh_liquidator
        deposit = self.sn_contract.serviceNodes(sesh_id).deposit

        swap_holders = {**liquidation_holders, 'swap': swap_addr}
        sesh_payment = watch_payment(operator.address, sesh)
        stakes_held = contributor_stakes()
        tx = self.sn_contract.liquidateWithBLS381Signature(**signed(node.get_bls381_exit_request(sesh_liq_pk, liquidate=True)['result']))
        receipt = w3.eth.get_transaction_receipt(tx)
        sesh_moved, sesh_released = transfers(tx, swap_holders)
        exits = rewards.events.ServiceNodeExitV2().process_receipt(receipt, errors=web3.logs.DISCARD)
        returned = exits[0]['args']['returnedAmount'] if exits else None
        want_sesh_moved = {('SESH', 'contract', 'swap'): sesh_slash, ('FOLD', 'swap', 'contract'): proceeds,
                           ('FOLD', 'contract', 'liquidator'): sesh_liquidator, ('FOLD', 'contract', 'pool'): sesh_pool}
        self.check("a legacy SESH node's liquidation after the new token is set slashes the SESH the swap turns into the new "
                   "token's penalty ({} of {} FOLD), and pays the liquidator and the pool the FOLD it returns".format(
                       "capped at the operator's stake" if capped else "uncapped", new_req / FOLD_UNIT),
                   receipt['status'] == 1 and sesh_moved == want_sesh_moved and returned == deposit - sesh_slash,
                   "slashed {} SESH of a {} SESH stake, {} SESH returned; the swap's {} FOLD: liquidator {}, pool {} FOLD; transfers {} "
                   "(the pool released {} to the contract)".format(
                       sesh_slash / SESH_UNIT, deposit / SESH_UNIT, None if returned is None else returned / SESH_UNIT,
                       proceeds / FOLD_UNIT, sesh_liquidator / FOLD_UNIT, sesh_pool / FOLD_UNIT, sesh_moved, sesh_released))

        wait_until("the liquidated SESH node's payment", lambda: 'paid' in sesh_payment, timeout=300)
        sesh_stakes = {k: v - stakes_held[k] for k, v in contributor_stakes().items() if v != stakes_held[k]}
        want_stakes = {}
        for a, stake in sesh_liq_stakes.items():
            slash = sesh_slash if a == operator.address.lower() else 0
            want_stakes.update({(a[:8], 'SESH', 'lifetime_unlocked_stakes'): stake - slash, (a[:8], 'SESH', 'locked_stakes'): -stake})
            if slash:
                want_stakes[(a[:8], 'SESH', 'lifetime_liquidated_stakes')] = slash
        self.check("oxend has the SESH node's slash as the operator's, liquidated under SESH (nothing under FOLD), and pays the "
                   "stakes back in SESH, the operator's less the slash, at the deregistration lock's end",
                   sesh_stakes == want_stakes
                   and sesh_payment.get('exit') is not None
                   and sesh_payment['paid'] == sesh_payment['exit'] + max(sesh_dereg_at + lock - sesh_payment['exit'], 1),
                   "deregistered at {}; exit at {}, paid at {}; the contributors' changes {}".format(
                       sesh_dereg_at, sesh_payment.get('exit'), sesh_payment.get('paid'), sesh_stakes))

        stress['stop'].set()
        for t in stress['threads']:
            t.join()
        self.check("get_pending_events, called in a tight loop on {} nodes from {} threads each while exits and liquidations "
                   "are pending, always answers".format(len(stress['nodes']), stress['per_node']),
                   not stress['slow'] and all(stress['calls'].values()),
                   "calls {}; unanswered within {} s: {}".format(stress['calls'], stress['timeout'], stress['slow'][:5]))

        # The transactions only the restarted node has: on its restart its L2 tracker went over its
        # L2 history again, and makes a transaction for an event there that isn't in the chain, which
        # it then puts in the blocks it produces; L2 event transactions aren't relayed.
        for _, stop in (roundup_log, rejections):
            stop.set()
        def described(tx):
            return "{} for {} at L2 height {}".format(tx['types'], tx['sn'][:8], tx['l2_height'])
        only = {d: self.pool_only(d, (node, full)) for d in (self.fold_roundup, self.fold_dereg, sesh_node)}
        fetched = [(int(n), int(a), int(b)) for n, a, b, *_ in roundup_log[0] if n is not None]
        added = [g[3] for g in roundup_log[0] if g[3]]
        turns = sorted({int(g[4]) for g in roundup_log[0] if g[4] and g[5] == '0'})
        late = self.later_round(turns)
        rejected = self.rejected_turns(rejections[0], turns, only[self.fold_roundup])
        self.report("The restarted FOLD node {} (restarted at {}): its L2 tracker fetched {} at startup and added to its pool {}; "
                    "in its pool and in neither the validator's nor the full node's: {}; of its {} round-0 turns as producer since, "
                    "the validator rejected {} for those, and {} blocks were made in a later round ({}).  Others restarted: "
                    "{} (deregistered, restarted) has {}; {} (the re-staked SESH node, not restarted) has {}".format(
                        self.fold_roundup.name, restarted_at,
                        ["{} logs in L2 blocks {}-{}".format(n, a, b) for n, a, b in fetched if n][:4], [t[:16] for t in added],
                        {t[:16]: described(e) for t, e in only[self.fold_roundup].items()} or "none",
                        len(turns), {t[:16]: n for t, n in rejected.items()}, len(late), late,
                        self.fold_dereg.name, {t[:16]: described(e) for t, e in only[self.fold_dereg].items()} or "none",
                        sesh_node.name, {t[:16]: described(e) for t, e in only[sesh_node].items()} or "none"))

        # Claims: the FOLD node's operator, with its stake back in FOLD, and the SESH staker in SESH
        contracts = {sesh: sesh_erc20, **erc20}
        for claimant, token in ((solo_op, fold), (operator, sesh)):
            resp = node.get_bls381_rewards(claimant.address)['result']
            bals = resp.get('balances', [])
            tx = self.sn_contract.updateRewardsBalances(resp)
            unclaimed = {}
            for b in bals:
                got_r, claimed_r = self.sn_contract.recipientBalances(claimant.address, b['token'])
                unclaimed[b['token'].lower()] = got_r - claimed_r
            for t, amount in unclaimed.items():
                contracts[t].transfer(operator if t == sesh else ctx['holder'][t], rewards.address, amount)
            before = {t: contracts[t].balanceOf(claimant.address) for t in unclaimed}
            claim_tx = self.sn_contract.claimRewards(claimant)
            paid = {t: contracts[t].balanceOf(claimant.address) - before[t] for t in unclaimed}
            self.check("{}'s claim, with its stake back in {}, is signed per currency and paid".format(claimant.address[:8], name[token]),
                       ethereum.tx_succeeded(tx) and ethereum.tx_succeeded(claim_tx) and paid == unclaimed and unclaimed.get(token, 0) > 0,
                       "paid {}".format({name.get(t, t): v for t, v in paid.items()}))

        def liquidated(delta):
            want = {fold: 2 * penalty, sesh: sesh_slash}
            return [(name[t], "liquidated", delta(t, 'lifetime_liquidated_stakes'), v)
                    for t, v in want.items() if delta(t, 'lifetime_liquidated_stakes') != v]
        self.close_ledger(ledger, name, extra=liquidated)

        stop_exits.set()
        want_lists = {d: kind for kinds, kind in (((sesh_node, self.fold_solo), 'exits'), ((self.fold_multi, self.fold_dereg, sesh_liq), 'liquidations'))
                      for d in kinds}
        seen_lists = {d.name: sorted(pending_exits.get(d.get_service_keys().pubkey.lower(), ())) for d in want_lists}
        self.check("get_pending_events lists the voluntary exits' events under exits and the liquidations' under liquidations",
                   all(seen_lists[d.name] == [kind] for d, kind in want_lists.items()),
                   "pending in {} (want {})".format(seen_lists, {d.name: kind for d, kind in want_lists.items()}))
        self.check_agreement()

    def resilience(self, *, ctx, hf23, upgraded_contracts_dir, hf23_height, beneficiary, transition_addr):
        """Stage 5: the HF23 state (rates, votes, currencies, per-currency rewards, stakes) through
        restarts around a vote, pops across a passed vote, a currency's creation and HF23, and hard
        kills, in each storage mode (default SQLite, --full-history, LMDB); and OXEN still moving
        between wallets."""
        node = self.sns[0]
        new18, t4, name, erc20, holder = (ctx[k] for k in ('new18', 't4', 'name', 'erc20', 'holder'))
        pool_addr = self.sn_contract.foundation_pool_address
        default_node, full_node, lmdb_node = self.nodes[1], self.nodes[0], self.lmdb_node
        ledger = self.start_ledger()

        # The network's state as of every block: the pool rate votes (with their tallies), the block's
        # header rates and its rewards
        caps = {}
        stop_caps = threading.Event()
        def capture():
            while not stop_caps.wait(0.1):
                try:
                    top = node.height() - 1
                    if top in caps:
                        continue
                    votes = node.json_rpc("get_pool_rate_votes").json()['result']
                    if votes.get('height') != top:
                        continue
                    header = node.json_rpc("get_block_header_by_height", {"height": top}).json()['result']['block_header']
                    rewards = node.json_rpc("get_block_rewards", {"height": top}).json()['result'].get('rewards', [])
                    caps[top] = dict(votes=votes['votes'], rates=header_rates(header), rewards=rewards)
                except Exception as e:
                    vprint("stage 5 capture: {}".format(e))
        threading.Thread(target=capture, daemon=True).start()

        def wait_until(what, cond, timeout=900, interval=0.25):
            expiry = time.time() + timeout
            while True:
                r = cond()
                if r:
                    return r
                if time.time() > expiry:
                    raise AssertionError("timed out waiting for {} (top {})".format(what, node.height() - 1))
                time.sleep(interval)
        def vote_at(token, key, since=0):
            """The first height from `since` whose capture has a vote for `token` that is pending
            ('active') or passed in it ('passed'), and that vote."""
            for h in sorted(caps):
                if h < since:
                    continue
                for v in caps[h]['votes']:
                    if v['token'].lower() == token and bool(v.get('passed')) == (key == 'passed'):
                        return h, v
            return None
        def restart(d, kill=False):
            if kill:
                d.proc.kill()
                d.proc.wait()
                d.proc = None
            else:
                d.stop()
            d.start()
            d.wait_for_json_rpc("get_info")
            if d.service_node:
                d.ping()
                d.send_uptime_proof()
        def synced(d):
            return wait_until("{} to catch up".format(d.name), lambda: d.height() >= node.height(), timeout=300)
        def state_of(d):
            """`d`'s own votes, top header rates and top block rewards, and the height they are as of."""
            votes = d.json_rpc("get_pool_rate_votes").json()['result']
            h = votes['height']
            header = d.json_rpc("get_block_header_by_height", {"height": h}).json()['result']['block_header']
            rewards = d.json_rpc("get_block_rewards", {"height": h}).json()['result'].get('rewards', [])
            return h, dict(votes=votes['votes'], rates=header_rates(header), rewards=rewards)
        def same_votes(d):
            """Whether `d` has the network's pool rate votes at the height it has them as of."""
            def check():
                votes = d.json_rpc("get_pool_rate_votes").json()['result']
                return (votes['height'], votes['votes'] == caps[votes['height']]['votes']) if votes['height'] in caps else None
            return wait_until("{}'s votes at a captured height".format(d.name), check, timeout=120)
        def isolate(d):
            """Cuts `d` off from its peers (so that it doesn't sync while its own state is compared);
            returns what restores them."""
            limits = {k: d.json_rpc(k, {"set": False}).json()['result'][k] for k in ('in_peers', 'out_peers')}
            for k in limits:
                d.json_rpc(k, {"set": True, k: 0})
            wait_until("{} to have no connections".format(d.name),
                       lambda: not d.json_rpc("get_connections").json()['result'].get('connections'), timeout=60)
            def restore():
                for k, v in limits.items():
                    d.json_rpc(k, {"set": True, k: v})
            return restore
        def pop_to(d, target):
            top = d.height() - 1
            return d.json_rpc("pop_blocks", {"nblocks": top - target}, timeout=1800).json()['result']['height'] - 1

        self.check_wallet_transfer(self.alice, self.bob, coins(5), "after HF23")

        # A vote creating a currency: T4, at a rate of 0 in the pool since its vote failed in stage 3,
        # back to a rate
        self.sn_contract.setPayoutRate(t4, 1000)
        created_at, created = wait_until("T4's vote to pass", lambda: vote_at(t4, 'passed'))
        wait_until("the block after T4's creation", lambda: created_at + 1 in caps)
        self.check("T4 becomes a currency by a vote in stage 5", len(caps[created_at + 1]['rewards']) > len(caps[created_at]['rewards']),
                   "passed at {}; currencies {} -> {}".format(created_at, len(caps[created_at]['rewards']), len(caps[created_at + 1]['rewards'])))

        # A rate vote: NEW18's pool balance up by half
        erc20[new18].transfer(holder[new18], pool_addr, erc20[new18].balanceOf(pool_addr) // 2)
        active_at, _ = wait_until("NEW18's vote", lambda: vote_at(new18, 'active'))

        # Mid-vote: a service node and a plain node restart
        mid_sn, mid_plain = self.sns[2], self.nodes[2]
        producer = re.compile(r"We are the block producer for height (\d+) in round (\d+)")
        restarted_sns = {mid_sn: (node.height() - 1, self.follow_log(mid_sn, producer))}
        rejections = self.follow_log(node, STALE_TX_REJECTION)
        restarted_at = node.height() - 1
        for d in (mid_sn, mid_plain):
            restart(d)
        for d in (mid_sn, mid_plain):
            synced(d)
        compared = {d.name: same_votes(d) for d in (mid_sn, mid_plain)}
        moving = wait_until("the chain to move on", lambda: node.height() - 1 >= restarted_at + 3 and node.height() - 1, timeout=120)
        self.check("a service node and a plain node restarted mid-vote have the network's pool rate votes, and the chain moves on",
                   all(same for _, same in compared.values()),
                   "vote active from {}; restarted at {}; compared at {}; top {} after".format(active_at, restarted_at, compared, moving))

        # Just after the vote passes: a service node and a plain node stop at once, and come back
        passed_at, passed = wait_until("NEW18's vote to pass", lambda: vote_at(new18, 'passed'), interval=0.05)
        gap_sn, gap_plain = self.sns[3], self.nodes[2]
        restarted_sns[gap_sn] = (node.height() - 1, self.follow_log(gap_sn, producer))
        stopped_at = {}
        for d in (gap_sn, gap_plain):
            stopped_at[d.name] = d.height() - 1
            d.stop()
        back_at = {}
        for d in (gap_sn, gap_plain):
            d.start()
            d.wait_for_json_rpc("get_info")
            back_at[d.name] = d.height() - 1
            if d.service_node:
                d.ping()
                d.send_uptime_proof()
        wait_until("block {}".format(passed_at + 2), lambda: passed_at + 2 in caps)
        after = {}
        for d in (gap_sn, gap_plain):
            synced(d)
            h1 = d.json_rpc("get_block_header_by_height", {"height": passed_at + 1}).json()['result']['block_header']
            after[d.name] = (header_rates(h1) == caps[passed_at + 1]['rates'],
                             d.json_rpc("get_block_rewards", {"height": passed_at + 2}).json()['result'].get('rewards') == caps[passed_at + 2]['rewards'])
        new_rate = (caps[passed_at + 1]['rates'].get(new18, 0)
                    if any(e['token'].lower() == new18 for e in caps[passed_at + 1]['rewards']) else None)
        lo, hi = rate_step_range(rpc_amount(passed['rate']))
        self.check("a service node and a plain node stopped just after a vote passes take the new rate (within a step) in the next "
                   "header and agree after",
                   all(a and b for a, b in after.values()) and new_rate is not None and lo <= new_rate <= hi,
                   "passed at {} (rate {}); stopped at {}; back at {}; header {} rate {}; header and block {} rewards agree {}".format(
                       passed_at, passed['rate'], stopped_at, back_at, passed_at + 1, new_rate, passed_at + 2, after))

        # Pops, on a node of each storage mode, never on a service node: across the passed vote and
        # T4's creation, each compared with the network's state at that height before the node can
        # resync; then below HF23
        for d in (default_node, lmdb_node, full_node):
            restore = isolate(d)
            try:
                compared = {}
                for target, what in ((passed_at - 1, "before NEW18's vote passed"), (created_at - 1, "before T4's creation")):
                    top = pop_to(d, target)
                    h, st = state_of(d)
                    compared[what] = (top, h, {k: st[k] == caps[target][k] for k in st} if target in caps else {"captured": False})
                t4_gone = (created_at - 1 in caps and len(st['rewards']) == len(caps[created_at - 1]['rewards'])
                           and all(e['token'].lower() != t4 for e in st['rewards']))
            finally:
                restore()
            self.check("{} popped to before a passed vote and before a currency's creation has the network's votes, header rates and "
                       "block rewards of those heights, and no T4".format(d.name),
                       all(top == h == target and all(same.values()) for (top, h, same), target in zip(compared.values(), (passed_at - 1, created_at - 1)))
                       and t4_gone, "{}".format(compared))
            synced(d)
            self.check_agreement([d])

            log_from = {f: f.stat().st_size for f in pathlib.Path(d.datadir).glob('oxen*.log')}
            restore = isolate(d)
            try:
                popped_from = d.height() - 1
                began = time.time()
                top = pop_to(d, hf23_height - 5)
                pop_time = time.time() - began
                header = d.json_rpc("get_block_header_by_height", {"height": top}).json()['result']['block_header']
                rewards = d.json_rpc("get_block_rewards", {"height": top}).json()['result'].get('rewards', [])
                votes = d.json_rpc("get_pool_rate_votes").json()['result']
                accrued = d.json_rpc("get_accrued_rewards", {"addresses": []}).json()['result']['balances']
                beyond_sesh = sorted({t.lower() for e in accrued for t, a in e.get('amounts', {}).items()
                                      if t.lower() != ctx['sesh'] and any(rpc_amount(v) for v in a.values())})
                reference = (full_node.json_rpc("get_block_rewards", {"height": top}).json()['result'].get('rewards')
                             if d is not full_node else None)
            finally:
                restore()
            began = time.time()
            synced(d)
            resync_time = time.time() - began
            self.check("{} popped below HF23 is an HF22 node again: a version 22 top block with no rates, only SESH in its block "
                       "rewards (as the --full-history node has them), no votes, no wallet amounts but SESH".format(d.name),
                       top == hf23_height - 5 and header.get('major_version') == 22 and not header.get('l2_rates')
                       and [e['token'].lower() for e in rewards] == [ctx['sesh']] and votes.get('votes') == [] and not beyond_sesh
                       and (reference is None or reference == rewards),
                       "top {}, version {}, rates {}, block reward tokens {}, votes {}, other tokens {}{}".format(
                           top, header.get('major_version'), header.get('l2_rates'), [name.get(e['token'].lower()) for e in rewards],
                           votes.get('votes'), beyond_sesh,
                           "" if reference is None else "; the --full-history node's block rewards there {}".format(
                               "the same" if reference == rewards else reference)))
            logged = []
            pattern = re.compile(r"rescan|Rescan|detach|Detach|[Rr]eset|snapshot|Snapshot|[Rr]ewind")
            for f in pathlib.Path(d.datadir).glob('oxen*.log'):
                with open(f, errors='replace') as lf:
                    lf.seek(log_from.get(f, 0) if f.stat().st_size >= log_from.get(f, 0) else 0)
                    for line in lf:
                        if pattern.search(line):
                            msg = re.sub(r"^\[[^]]*\] \[[^]]*\] ", "", line.strip())
                            if msg not in logged:
                                logged.append(msg)
            self.report("{} popped {} blocks (from {} to {}) in {:.1f} s and resynced in {:.1f} s; it logged: {}".format(
                    d.name, popped_from - top, popped_from, top, pop_time, resync_time, logged[:8]))
            self.check_agreement([d])

        # Hard kills, of a default node and the LMDB node, while a vote is active and blocks arrive
        erc20[new18].transfer(holder[new18], pool_addr, erc20[new18].balanceOf(pool_addr) // 2)
        wait_until("another NEW18 vote", lambda: vote_at(new18, 'active', since=passed_at + 1))
        killed_at = node.height() - 1
        for d in (default_node, lmdb_node):
            restart(d, kill=True)
        for d in (default_node, lmdb_node):
            synced(d)
        compared = {d.name: same_votes(d) for d in (default_node, lmdb_node)}
        self.check("a default node and the LMDB node killed (SIGKILL) during a vote come back on their own with the network's votes",
                   all(same for _, same in compared.values()), "killed at {}; compared at {}".format(killed_at, compared))
        self.check_agreement([default_node, lmdb_node])

        # The restarted service nodes' turns as producer since their restarts (their logs say which
        # heights, in which round) and the blocks of them made in a later round; and the service node
        # restarted mid-vote's vote bits in the blocks it produced, in its own round
        rejections[1].set()
        for d, (since, (found, stop)) in restarted_sns.items():
            stop.set()
            turns = sorted({int(h) for h, rnd in found if int(h) > since and rnd == '0'})
            late = self.later_round(turns)
            only = self.pool_only(d, (node, full_node))
            self.report("The restarted service node {} (restarted at {}): in its pool and in neither the first service node's nor "
                        "the full node's: {}; of its {} round-0 turns as producer since, the first service node rejected {} for "
                        "those, and {} blocks were made in a later round ({})".format(
                            d.name, since,
                            {t[:16]: "{} for {} at L2 height {}".format(tx['types'], tx['sn'][:8], tx['l2_height'])
                             for t, tx in only.items()} or "none",
                            len(turns), {t[:16]: n for t, n in self.rejected_turns(rejections[0], turns, only).items()} or "none",
                            len(late), late))
        bits = {}
        for h, rnd in sorted({(int(h), int(r)) for h, r in restarted_sns[mid_sn][1][0]}):
            if h <= restarted_sns[mid_sn][0] or h - 1 not in caps:
                continue
            blk = json.loads(node.json_rpc("get_block", {"height": h}).json()['result']['json'])
            pending = [v['txid'] for v in caps[h - 1]['votes'] if not v.get('passed')]
            if blk.get('pulse', {}).get('round') == rnd and pending:
                bits[h] = dict(zip((t[:8] for t in pending), blk.get('l2_rate_votes', [])))
        if CHECK_RESTARTED_SN_VOTES:
            self.check("the service node restarted mid-vote goes on voting: blocks it produced since, with votes pending, carry its yes",
                       any(any(b.values()) for b in bits.values()), "blocks it produced with votes pending: {}".format(bits))
        else:
            self.report("The service node restarted mid-vote's vote bits aren't checked (CHECK_RESTARTED_SN_VOTES); blocks it "
                        "produced with votes pending: {}".format(bits))

        stop_caps.set()
        self.close_ledger(ledger, name)
        self.check_agreement()

    def shutdown(self):
        """Stops every daemon and wallet this network started, and anvil."""
        for d in self.all_nodes + self.wallets + self.extrawallets:
            d.stop()
        if self.anvil is not None:
            self.anvil.terminate()
            self.anvil.wait(timeout=10)
            self.anvil = None

    def finish(self):
        """Prints the checks' summary; returns True if all passed."""
        for what in self.reports:
            vprint("  REPORT {}".format(what), timestamp=False)
        failed = [c for c in self.checks if not c[1]]
        vprint("RESULT: {} ({} checks, {} failed)".format("PASS" if self.checks and not failed else "FAIL", len(self.checks), len(failed)))
        for what, ok, detail in self.checks:
            vprint("  {} {}{}".format("PASS" if ok else "FAIL", what, " ({})".format(detail) if detail else ""), timestamp=False)
        return bool(self.checks) and not failed

    def refresh_wallets(self, *, extra=[]):
        vprint("Refreshing wallets")
        for w in self.wallets + extra:
            w.refresh()
        vprint("All wallets refreshed")


    def mine(self, blocks=None, wallet=None, *, sync=False):
        """Mine some blocks to the given wallet (or self.mike if None) on the wallet's daemon.
        Returns the daemon's height after mining the blocks.  If blocks is omitted, mines enough to
        confirm regular transfers (i.e. 10 blocks).  If sync is specified, sync all nodes and then
        refresh all wallets after mining."""
        if wallet is None:
            wallet = self.mike
        if blocks is None:
            blocks = 10
        node = wallet.node
        vprint("Mining {} blocks to wallet {.name}".format(blocks, wallet))
        start_height = node.height()
        end_height = start_height + blocks
        node.mine_blocks(blocks, wallet)
        while node.rpc("/mining_status").json()["active"]:
            height = node.height()
            vprint("Mined {}/{}".format(height, end_height))
            time.sleep(0.05 if height >= end_height else 0.25)

        height = node.height()
        vprint("Mined {}/{}".format(height, end_height))
        assert node.height() == end_height, "Was not able to mine enough blocks because node returned mining_status not active early"

        if sync:
            self.sync_nodes(height)
            self.refresh_wallets()

        return height


    def sync_nodes(self, height=None, *, extra=[], timeout=10):
        """Waits for all nodes to reach the given height, typically invoked after mine()"""
        nodes = self.all_nodes + extra
        heights = [x.height() for x in nodes]
        if height is None:
            height = max(heights)
        if min(heights) >= height:
            vprint("All nodes already synced to height >= {}".format(height))
            return
        vprint("Waiting for all nodes to sync to height {}".format(height))
        last = None
        expiry = time.time() + timeout
        while nodes and time.time() < expiry:
            if heights[-1] < height:
                heights[-1] = nodes[-1].height()
            if heights[-1] >= height:
                heights.pop()
                nodes.pop()
                last = None
                continue
            if heights[-1] != last:
                vprint("waiting for {} [{} -> {}]".format(nodes[-1].name, heights[-1], height))
                last = heights[-1]
            time.sleep(0.1)
        if nodes:
            raise RuntimeError("Timed out waiting for node syncing")
        vprint("All nodes synced to height {}".format(height))


    def sync(self, extra_nodes=[], extra_wallets=[]):
        """Synchronizes everything: waits for all nodes to sync, then refreshes all wallets.  Can be
        given external wallets/nodes to sync."""
        self.sync_nodes(extra=extra_nodes)
        self.refresh_wallets(extra=extra_wallets)


    def print_wallet_balances(self):
        """Instructs the wallets to refresh and prints their balances (does nothing in non-verbose mode)"""
        global verbose
        if not verbose:
            return
        vprint("Balances:")
        for w in self.wallets:
            vprint(f"getting balance for wallet {w.name}")
            b = w.balances(refresh=True)
            vprint("    {:5s}: {:.9f} (total) with {:.9f} (unlocked)".format(
                w.name, b[0] * 1e-9, b[1] * 1e-9))
        for w in self.extrawallets:
            b = w.balances(refresh=True)
            vprint("    {:5s}: {:.9f} (total) with {:.9f} (unlocked)".format(
                w.name, b[0] * 1e-9, b[1] * 1e-9))


    def __del__(self):
        for n in self.all_nodes:
            n.terminate()
        for w in self.wallets:
            w.terminate()
        if hasattr(self, 'anvil') and self.anvil is not None:
            self.anvil.terminate()

snn = None

def run():
    arg_parser = argparse.ArgumentParser(formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    arg_parser.add_argument('--oxen-bin-dir',
                            help=('Set the directory where Oxen binaries (oxend, wallet rpc, ...) '
                                  'are located.'),
                            default="../../build/bin",
                            type=pathlib.Path)
    arg_parser.add_argument('--anvil-path',
                            help=('Set the path to Foundry\'s `anvil` for launching a private '
                                  'Ethereum blockchain. If omitted a private Ethereum node must be '
                                  'running at localhost:8545.'),
                            type=pathlib.Path)
    arg_parser.add_argument('--eth-sn-contracts-dir',
                            help=('Set the path to Oxen\'s `eth-sn-contracts` repository is '
                                  'located. The script will programmatically launch and deploy the '
                                  'contracts specified via `make deploy-local`. If omitted, the '
                                  'private Ethereum blockchain must already be deployed with the '
                                  'smart contracts prior to invoking this script.'),
                            type=pathlib.Path)
    arg_parser.add_argument('--keep-data-dir',
                            help=('If unset (default) and global snn is not set up, '
                                  'delete the existing datadir if present.  If set, '
                                  'use the existing directory (caveat emptor)'),
                            default=False,
                            action='store_true')
    arg_parser.add_argument('--start-at-hf20',
                            help=('With --keep-data-dir, assume the data dir used has a chain '
                                  'which is at the block before the hf21 transition.  This is '
                                  'for faster iteration of testing said transition.'),
                            default=False,
                            action='store_true')
    arg_parser.add_argument('--stop-at-hf20',
                            help=('With --keep-data-dir, stop the script when hf20 is reached. '
                                  'This is to set the chain up for --start-at-hf20 later.'),
                            default=False,
                            action='store_true')
    arg_parser.add_argument('--no-exit-tests',
                            help='Skip the service node exit and liquidation tests.',
                            default=False,
                            action='store_true')
    arg_parser.add_argument('--hf22-height',
                            help='The height of HF22 in localdev\'s hard fork table.',
                            default=220,
                            type=int)
    arg_parser.add_argument('--upgraded-contracts-dir',
                            help='A checkout of the upgraded (FOLD and BLS12-381) contracts, built: after '
                                 'the HF22 checks the network is checked across HF23 on the deployed '
                                 'contracts, which are then upgraded to these by their '
                                 'scripts/deploy-implementations.js and switched to BLS12-381.',
                            default=None)
    arg_parser.add_argument('--no-pool-rates',
                            help='After the HF23 checks, skip the pool rate, vote, new token, threshold and '
                                 'conservation checks.',
                            default=False,
                            action='store_true')
    arg_parser.add_argument('--hf23-height',
                            help='The height of HF23 in localdev\'s hard fork table.',
                            default=300,
                            type=int)
    arg_parser.add_argument('--save-state',
                            help='Once the stage given by --save-after has passed, with every check before it, save '
                                 'the network to this new directory and stop there.',
                            default=None,
                            type=pathlib.Path)
    arg_parser.add_argument('--save-after',
                            help='The stage after which --save-state saves the network: 3 (the pool rate checks) or 4 '
                                 '(the stake and exit checks in the new token).',
                            default=4,
                            type=int,
                            choices=(3, 4))
    arg_parser.add_argument('--resume-state',
                            help='Start from a network saved by --save-state and run only the stages after the one it '
                                 'was saved after.',
                            default=None,
                            type=pathlib.Path)
    arg_parser.add_argument('--keep-running',
                            help='Keep the network running after the checks (until Ctrl-C), rather '
                                 'than stopping it and exiting with their result.',
                            default=False,
                            action='store_true')
    args = arg_parser.parse_args()

    if args.start_at_hf20 and args.stop_at_hf20:
        raise RuntimeError("--start-at-hf20 and --stop-at-hf20 are mutually exclusive")
    if args.save_state and args.resume_state:
        raise RuntimeError("--save-state and --resume-state are mutually exclusive")
    if args.save_state:
        if args.upgraded_contracts_dir is None or args.no_pool_rates:
            raise RuntimeError("--save-state saves the network after the pool rate checks, which need --upgraded-contracts-dir")
        args.save_state.mkdir(parents=True)

    if args.anvil_path is not None:
        if args.eth_sn_contracts_dir is None:
            raise RuntimeError('--eth-sn-contracts-dir must be specified when --anvil-path is set')

    atexit.register(cleanup)
    global snn, verbose
    if not snn:
        if args.resume_state:
            if os.path.isdir(datadirectory+'/'):
                shutil.rmtree(datadirectory+'/')
            shutil.copytree(args.resume_state / 'testdata', datadirectory)
            # The nodes' proofs, and so the other nodes' connections to them, are by their IP
            with open(args.resume_state / 'context.json') as f:
                daemons.LISTEN_IP = json.load(f)['listen_ip']
        elif not args.keep_data_dir:
            if os.path.isdir(datadirectory+'/'):
                vprint("Removing existing directory at " + datadirectory + "/")
                shutil.rmtree(datadirectory+'/')
            # The nodes and wallets start from fixed keys: localdev's HF21 transition data
            # (src/cryptonote_core/sesh_transition/localdev.cpp) converts the stakes of these
            # wallets in these nodes, and of no others.
            # (Only their keys: a wallet's cache belongs to the chain it was made on.)
            static_startup = pathlib.Path(__file__).resolve().parent / 'static-startup'
            vprint("Copying {} to {}/".format(static_startup, datadirectory))
            shutil.copytree(static_startup, datadirectory,
                            ignore=lambda d, names: [n for n in names if n in ('wallet', 'log.txt')])
        vprint("new SNN")
        snn = SNNetwork(oxen_bin_dir=args.oxen_bin_dir,
                        anvil_path=args.anvil_path,
                        eth_sn_contracts_dir=args.eth_sn_contracts_dir,
                        datadir=datadirectory+'/',
                        keep_data_dir=True,
                        start_at_hf20=args.start_at_hf20,
                        stop_at_hf20=args.stop_at_hf20,
                        exit_tests=not args.no_exit_tests,
                        hf22_height=args.hf22_height,
                        upgraded_contracts_dir=args.upgraded_contracts_dir,
                        hf23_height=args.hf23_height,
                        no_pool_rates=args.no_pool_rates,
                        save_state=args.save_state,
                        save_after=args.save_after,
                        resume_state=args.resume_state)
    else:
        vprint("reusing SNN")
        snn.alice.new_wallet()
        snn.bob.new_wallet()

        # Flush pools because some tests leave behind impossible txes
        for n in snn.all_nodes:
            assert n.json_rpc("flush_txpool").json()['result']['status'] == 'OK'

        # Mine a few to clear out anything in the mempool that can be cleared
        snn.mine(5, sync=True)

        vprint("Alice has new wallet: {}".format(snn.alice.address()))
        vprint("Bob   has new wallet: {}".format(snn.bob.address()))

    if snn.save_state is None:
        try:
            snn.report_block_cadence()
        except Exception as e:
            snn.report("The block cadence couldn't be measured: {}".format(e))
        snn.report_state_changes()
    passed = snn.finish()
    if not args.keep_running:
        snn.shutdown()
        sys.exit(0 if passed else 1)

    input("Use Ctrl-C to exit...")
    loop = asyncio.get_event_loop()
    try:
        loop.run_forever()
    except KeyboardInterrupt:
        print(f'!!! AsyncApplication.run: got KeyboardInterrupt during start')
    finally:
        loop.close()

def cleanup():
    if snn is not None and hasattr(snn, 'anvil') and snn.anvil is not None:
        snn.anvil.terminate()

# Shortcuts for accessing the named wallets
def alice(net):
    return net.alice

def bob(net):
    return net.bob

def mike(net):
    return net.mike

if __name__ == '__main__':
    run()
