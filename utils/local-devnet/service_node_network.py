#!/usr/bin/python3

from daemons import Daemon, Wallet, rpc_amount
import ethereum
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

# The fake FOLD: deployed (by upgrade-local.js) as the first contract of the devnet's account 9, the
# address localdev's config has for it.  It has 18 decimals.
FOLD_TOKEN          = '0x700b6A60ce7EaaEA56F065753d8dcB9653dbAD35'
FOLD_ACCOUNT_KEY    = '0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6'
FOLD_UNIT           = 10**18
FOLD_SUPPLY         = 100_000_000 * FOLD_UNIT
FOLD_REQUIREMENT    = 25_000 * FOLD_UNIT
FOLD_CLAIM_LIMIT    = 1_000_000 * FOLD_UNIT
# oxend's FOLD_EMISSION_FLAT_REWARD: FOLD's fixed emission per block, from the first HF23 block
FOLD_FLAT_REWARD    = 11_392_116_655_274_550_011

# Every node the devnet registers through Oxen (i.e. before the ETH transition) uses the fixed
# localdev requirement of 100 OXEN.
OXEN_STAKING_REQUIREMENT = coins(100)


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

def test_sn_exits_by_request_signature_and_liquidation(eth_sns: list[Daemon], sn_contract: SNRewardsContract, staker: eth_account.signers.local.LocalAccount, check, timeout=900):
    """Exits three of `eth_sns` (by signature, by liquidation and after the wait time), calling
    `check` as each stage passes; an AssertionError says which stage failed.  Returns the exited
    nodes."""
    expiry = time.time() + timeout
    def not_expired(what):
        assert time.time() < expiry, "timed out waiting for {}".format(what)

    # Make a list of all the nodes, shuffle them and select 3 to exit (exit w/ wait time,
    # exit with signature and liquidate).
    sn_to_exit_indexes = []
    for i in range(len(eth_sns)):
        sn_to_exit_indexes.append(i)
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

    # Wait for confirmation of event(s)
    unlocks_confirmed = []
    for i in range(len(SNExitMode)):
        unlocks_confirmed.append(False)

    vprint(f"Sleeping now, waiting for confirmation of voluntary exit on Oxen, blockchain height is {eth_sns[0].height()}")
    total_sleep_time            = 0
    sleep_time                  = 8
    current_height              = 0
    max_requested_unlock_height = 0
    vprint("printing all service nodes\n\n")
    vprint(eth_sns[0].get_service_nodes())
    vprint("\n\n")
    while True:
        height = eth_sns[0].height()
        if current_height != height:
            current_height = height

            unlocks_confirmed_count = 0
            for index in SNExitMode:
                if unlocks_confirmed[index.value] == False:
                    status_json = eth_sns[sn_to_exit_indexes[index.value]].sn_status()
                    req_unlock_height = status_json['service_node_state'].get('requested_unlock_height', 0)
                    if req_unlock_height != 0:
                        max_requested_unlock_height = max(max_requested_unlock_height, req_unlock_height)
                        unlocks_confirmed[index.value] = True
                    else:
                        vprint(f"Still waiting on requested unlock height for {eth_sns[sn_to_exit_indexes[index.value]].name}")


                if unlocks_confirmed[index.value] == True:
                    unlocks_confirmed_count += 1

            if unlocks_confirmed_count >= len(SNExitMode):
                break

        not_expired("the exit requests to be confirmed on Oxen")
        total_sleep_time += sleep_time
        time.sleep(sleep_time)

    vprint(f"Waking up after sleeping for {total_sleep_time}s, blockchain height is {eth_sns[0].height()}, the latest requested unlock height is {max_requested_unlock_height}")
    check("voluntary exit requests confirmed on Oxen", True, "unlock by height {}".format(max_requested_unlock_height))

    # Sleep until we reach the desired unlock height ###########################################
    vprint(f"Sleeping again until height {max_requested_unlock_height + 1} where all nodes are unlocked")
    total_sleep_time = 0
    while current_height <= max_requested_unlock_height + 1:
        current_height = eth_sns[0].height()
        not_expired("the unlock height")
        total_sleep_time += sleep_time
        time.sleep(sleep_time)
    vprint(f"Waking up after sleeping for {total_sleep_time}s, blockchain height is {eth_sns[0].height()}, unlocks are complete")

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
            contract_sn_count_before = sn_contract.totalNodes()
            sn_contract.liquidateBLSPublicKeyWithSignature(key=key,
                                                                timestamp=exit_request["result"]["timestamp"],
                                                                sig=sig,
                                                                ids=exit_request["result"]["non_signer_indices"])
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

        row_result        = sql_cursor.execute("SELECT COUNT(*) FROM delayed_payments").fetchone()
        row_count         = row_result[0] if row_result else 0
        if row_count > 0:
            delayed_payment_row                   = sql_cursor.execute("SELECT height FROM delayed_payments").fetchone()
            height_delayed_payments_row_was_added = delayed_payment_row[0]
            vprint("Found {} delayed payments @ height {} in SQL DB".format(row_count, height_delayed_payments_row_was_added));
            for row in sql_cursor.execute("SELECT * FROM delayed_payments").fetchall():
                vprint("  {}".format(row))

            # The highest payout height should be a delayed payment for a deregistration to
            # which a penalty has been applied.
            last_delayed_payment_row           = sql_cursor.execute("SELECT height, payout_height FROM delayed_payments ORDER BY payout_height DESC LIMIT 1").fetchone()
            delayed_payment_last_height        = last_delayed_payment_row[0]
            delayed_payment_last_payout_height = last_delayed_payment_row[1]

            # Verify that the delay is more than 1 block. It should be more
            # than one due to it being a deregistration. The actual amount
            # depends on what is configured for devnet which will be shorter
            # than mainnet.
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

    # Verify that deregistration stake is claimable ############################################
    vprint(f"Sleeping until dereg stake is unlocked, blockchain height is {eth_sns[0].height()} (after popping, we will resync the chain)")
    total_sleep_time = 0
    stakers_reward_balance_before = eth_sns[0].get_accrued_rewards([staker.address])[0].balance

    # Calculate the upper bound on how much stake should be expected to be
    # returned to the staker. It's an upper bound because a liquidated
    # node has a penalty applied to it that we don't care to _exactly_
    # calculate precisely.
    #
    # NOTE: At this point we only exit 2 nodes (exit after 30 days is done after this step).
    staking_requirement              = sn_contract.stakingRequirement()
    staker_upperbound_returned_stake = 0
    staker_upperbound_returned_stake += staking_requirement if node_index_is_solo_node(sn_to_exit_indexes[SNExitMode.WithSignature.value], len(eth_sns)) else staking_requirement / 2
    staker_upperbound_returned_stake += staking_requirement if node_index_is_solo_node(sn_to_exit_indexes[SNExitMode.Liquidation.value],   len(eth_sns)) else staking_requirement / 2
    staker_lowerbound_returned_stake = staker_upperbound_returned_stake - coins(10)

    vprint("Expecting between {} and {} $SENT to be returned to {}".format(staker_lowerbound_returned_stake, staker_upperbound_returned_stake, staker.address))
    sns0_height = 0
    while True:
        not_expired("the exited stake to be returned")
        total_sleep_time += sleep_time
        time.sleep(sleep_time)

        # In this test we exit 3 nodes,
        #
        # - by signature
        # - by 30 day timeout
        # - by liquidation
        #
        # At this point we will have exited by signature and liquidation,
        # (30 day timeout happens after this block of code). The 3 nodes we exit are randomly
        # selected, so, we may exit a multi-contrib or solo node.

        balance_after     = eth_sns[0].get_accrued_rewards([staker.address])[0].balance
        change_in_balance = balance_after - stakers_reward_balance_before

        curr_height = eth_sns[0].height()
        if sns0_height != eth_sns[0].height():
            vprint("Staking address {} before {}, after {} (change {}, height {})".format(staker.address, stakers_reward_balance_before, balance_after, change_in_balance, curr_height))
            sns0_height = curr_height

        if change_in_balance >= staker_lowerbound_returned_stake and change_in_balance <= staker_upperbound_returned_stake:
            vprint("Staking address had a stake-like in balance")
            check("the exited stake is returned to the staker", True, "{} at height {}".format(change_in_balance, curr_height))
            break

    vprint(f"Waking up after sleeping for {total_sleep_time}s, blockchain height is {eth_sns[0].height()}")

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

    def __init__(self, datadir, *, oxen_bin_dir, anvil_path, eth_sn_contracts_dir, sns=12, nodes=3, keep_data_dir=False, start_at_hf20=False, stop_at_hf20=False, exit_tests=True, hf22_height=220, upgraded_contracts_dir=None, hf23_height=300):
        begin_time = time.perf_counter()
        self.checks = []
        self.reports = []

        # Setup Ethereum ###########################################################################
        # Setup Anvil, a private Ethereum blockchain (if specified)
        self.anvil = None
        if anvil_path is not None:
            if os.path.exists(anvil_path):
                self.anvil = subprocess.Popen(anvil_path,
                                              stdin=subprocess.DEVNULL,
                                              stdout=subprocess.DEVNULL,
                                              stderr=subprocess.DEVNULL)
            else:
                raise RuntimeError('Anvil path \'{}\' specified but does not exist. Exiting'.format(anvil_path))

        # Verify private Ethereum blockchain is reachable
        verify_private_blockchain_attempts = 4
        while verify_private_blockchain_attempts > 0:
            try:
                eth_chain_id = ethereum.eth_chainId()
                assert eth_chain_id == 31337, 'Private Ethereum instance did not return correct chain ID {}'.format(eth_chain_id)
            except RuntimeError:
                verify_private_blockchain_attempts -= 1
                time.sleep(0.25)
                if verify_private_blockchain_attempts == 0:
                    raise
            else:
                break

        # Deploy smart contracts from eth-sn-contracts (if specified)
        if eth_sn_contracts_dir is None:
            raise RuntimeError('eth-sn-contracts directory required')

        eth_sn_contracts_makefile_path = eth_sn_contracts_dir / 'Makefile'
        if os.path.exists(eth_sn_contracts_makefile_path):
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
        # The first plain node keeps every block's reward record (for get_block_rewards of any block)
        self.nodes     = [Daemon(**nodeopts, extra_args=('--full-history',) if i == 0 else ()) for i in range(nodes)]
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

        # A service node that only ever registers in the new token, through the upgraded contract.
        # (Made after everything else so that the others keep their ports, which static-startup's
        # keys are by.)
        self.fold_sn = Daemon(service_node=True, **nodeopts)
        self.all_nodes.append(self.fold_sn)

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
        vprint("Starting the new-token service node with RPC on {}".format(self.fold_sn.rpc_port))
        self.fold_sn.start()

        vprint("Waiting for all oxend's to get ready")
        for d in self.all_nodes:
            d.wait_for_json_rpc("get_info")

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
                exited = test_sn_exits_by_request_signature_and_liquidation(eth_sns=self.eth_sns, sn_contract=self.sn_contract, staker=staker, check=self.check)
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
            try:
                self.upgrade_and_cross_hf23(upgraded_contracts_dir=pathlib.Path(upgraded_contracts_dir),
                                            hf23_height=hf23_height, staker=staker, beneficiary=beneficiary,
                                            transition_addr=transition_addr, expected_sns=expected_sns)
            except Exception:
                self.check("the contract upgrade and HF23 checks ran to the end", False, traceback.format_exc())

        # NOTE: Tests complete
        elapsed_time = time.perf_counter() - begin_time
        vprint("Local Devnet SN network setup complete in {}s!".format(elapsed_time))
        vprint("Communicate with daemon on ip: {} port: {}".format(self.sns[0].listen_ip,self.sns[0].rpc_port))

    def report(self, what):
        """Records an observation that isn't a pass/fail check, for the summary."""
        self.reports.append(what)
        vprint("REPORT: {}".format(what))

    def liquidation_probe(self, bls_pubkey, when):
        """Asks the network to sign a liquidation of the contract node with `bls_pubkey` (without
        submitting it), and reports what it answers."""
        resp = self.sns[0].json_rpc("bls_exit_liquidation_request", {"bls_pubkey": bls_pubkey, "liquidate": True}).json()
        if 'result' in resp and resp['result'].get('signature'):
            non_signers = resp['result'].get('non_signer_indices', [])
            self.report("{}: the network SIGNS a liquidation of the new-token node (non-signers {} of the "
                        "contract's {} nodes)".format(when, non_signers, self.sn_contract.totalNodes()))
        else:
            self.report("{}: the network refuses to sign a liquidation of the new-token node: {}".format(
                when, json.dumps(resp.get('error', resp.get('result')))))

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
        sns = node.json_rpc("get_service_nodes", {"fields": {"service_node_pubkey": True, "active": True, "funded": True}}).json()['result']['service_node_states']
        active = sum(1 for s in sns if s['active'] and s['funded'])
        self.check("at least 12 active service nodes", active >= 12, "{} active of {}".format(active, len(sns)))
        active_pks = {s['service_node_pubkey'] for s in sns if s['active'] and s['funded']}
        missing = [d.name for d in expected_sns if d.get_service_keys().pubkey not in active_pks]
        self.check("every service node the devnet started is active", not missing,
                   "not active: {}".format(missing) if missing else "{} nodes".format(len(expected_sns)))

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
        with the oxenmq module), returning the reply's parts."""
        keys = node.get_service_keys()
        script = pathlib.Path(__file__).resolve().parent / 'omq_request.py'
        proc = subprocess.run(['/usr/bin/python3', '-I', str(script),
                               'curve://{}:{}/{}'.format(node.listen_ip, node.qnet_port, keys.x25519_pubkey),
                               endpoint, *[d.hex() for d in data]],
                              capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            raise RuntimeError("OxenMQ request {} failed: {}".format(endpoint, proc.stderr))
        return json.loads(proc.stdout)

    def upgrade_and_cross_hf23(self, *, upgraded_contracts_dir, hf23_height, staker, beneficiary,
                               transition_addr, expected_sns, blocks_into_hf23=40):
        """Upgrades the contracts in place while the network is at HF22, registers a node in the new
        token (which oxend must ignore before HF23), then checks the network across HF23."""
        node = self.sns[0]
        full = self.nodes[0]
        sesh = self.sent_contract.contract.address.lower()
        fold_token = FOLD_TOKEN.lower()
        fold_account = ethereum.web3_client.eth.account.from_key(FOLD_ACCOUNT_KEY)

        # Upgrade under HF22 ########################################################################
        start = node.height() - 1
        self.check("the contract upgrade starts at HF22, well before HF23", start < hf23_height - 25,
                   "at height {}".format(start))
        keys_before = self.sn_contract.bls_keys()
        self.sn_contract.pause()
        paused = self.sn_contract.paused()
        env = dict(os.environ,
                   SN_REWARDS=self.sn_contract.contract.address,
                   FOLD=FOLD_TOKEN,
                   FOLD_SUPPLY=str(FOLD_SUPPLY),
                   FOLD_REQUIREMENT=str(FOLD_REQUIREMENT),
                   FOLD_CLAIM_LIMIT=str(FOLD_CLAIM_LIMIT),
                   # Every node registered so far may re-stake SESH
                   GRANDFATHER_CUTOFF=str(ethereum.web3_client.eth.get_block('latest')['timestamp'] + 1))
        script = pathlib.Path(__file__).resolve().parent / 'upgrade-local.js'
        proc = subprocess.run(['npx', 'hardhat', 'run', str(script), '--network', 'localhost'],
                              cwd=upgraded_contracts_dir, env=env, capture_output=True, text=True, timeout=600)
        vprint("Upgrade script exited with {}:\n{}{}".format(proc.returncode, proc.stdout, proc.stderr))
        upgraded = None
        if proc.returncode == 0:
            try:
                upgraded = json.loads(proc.stdout.strip().splitlines()[-1])
            except (ValueError, IndexError):
                pass
        self.check("the contracts are paused and upgraded in place", paused and upgraded is not None
                   and upgraded['rewards'].lower() == self.sn_contract.contract.address.lower()
                   and upgraded['pool'].lower() == self.sn_contract.foundation_pool_address.lower(),
                   json.dumps(upgraded) if upgraded else "upgrade failed")
        if upgraded is None:
            return

        artifacts = upgraded_contracts_dir / 'artifacts/contracts'
        def artifact(name):
            with open(artifacts / 'test/{0}.sol/{0}.json'.format(name)) as f:
                return json.load(f)
        self.sn_contract.use_abi(artifact('TestnetServiceNodeRewards'), artifact('TestnetRewardRatePool'))
        fold = ethereum.ERC20Contract(FOLD_TOKEN, artifact('MockWOXEN'))
        self.sn_contract.unpause()
        self.check("the upgraded contract is version 2 with FOLD as its new token, and unpaused",
                   self.sn_contract.version() == 2 and self.sn_contract.newToken().lower() == fold_token
                   and not self.sn_contract.paused())
        keys_after = self.sn_contract.bls_keys()
        self.check("the contract has the same service nodes after the upgrade", keys_after == keys_before,
                   "{} nodes".format(len(keys_after)))

        accrued_before = {r.address.lower(): r.balance for r in node.get_accrued_rewards([transition_addr, beneficiary.address])}
        height_before = node.height() - 1
        try:
            test_bls_claim_rewards(eth_sns=self.eth_sns, sn_contract=self.sn_contract, sent_contract=self.sent_contract,
                                   staker=staker, beneficiary=beneficiary, staker_unpaid=False)
            self.check("a claim with the single-amount signature succeeds against the upgraded contract", True)
        except AssertionError as e:
            self.check("a claim with the single-amount signature succeeds against the upgraded contract", False, str(e))

        # A registration in the new token, before HF23
        reg = self.fold_sn.get_ethereum_registration_args(staker.address)
        fold.transfer(fold_account, staker.address, FOLD_REQUIREMENT)
        fold.approve(staker, self.sn_contract.contract.address, FOLD_REQUIREMENT)
        nodes_before = self.sn_contract.totalNodes()
        tx = self.sn_contract.addBLSPublicKeyNewToken(
                sender=staker,
                key=BLSPubkey(X=int(reg["bls_pubkey"][:64], 16), Y=int(reg["bls_pubkey"][64:128], 16)),
                sig=BLSSignatureParams(sigs0=int(reg["bls_signature"][:64], 16), sigs1=int(reg["bls_signature"][64:128], 16),
                                       sigs2=int(reg["bls_signature"][128:192], 16), sigs3=int(reg["bls_signature"][192:256], 16)),
                params=ServiceNodeParams(serviceNodePubkey=int(reg["service_node_pubkey"], 16),
                                         serviceNodeSignature1=int(reg["service_node_signature"][:64], 16),
                                         serviceNodeSignature2=int(reg["service_node_signature"][64:128], 16),
                                         fee=0),
                contributors=[ContractServiceNodeContributor(ContractServiceNodeStaker(staker.address, beneficiary.address), FOLD_REQUIREMENT)])
        reg_height = node.height() - 1
        self.check("the upgraded contract takes a registration in the new token before HF23",
                   ethereum.tx_succeeded(tx) and self.sn_contract.totalNodes() == nodes_before + 1,
                   "at height {}, {} nodes in the contract".format(reg_height, self.sn_contract.totalNodes()))
        ethereum.evm_mine()

        # Enough blocks for the L2 tracker to see it and for any event to be voted on
        self.wait_for_top(reg_height + 8)
        fold_pk = self.fold_sn.get_service_keys().pubkey
        seen = []
        for d in self.all_nodes:
            sns = d.json_rpc("get_service_nodes", {"fields": {"service_node_pubkey": True}}).json()['result']['service_node_states']
            pending = d.json_rpc("get_pending_events", {"include_mempool": True}).json()['result']
            if any(s['service_node_pubkey'] == fold_pk for s in sns):
                seen.append("{} (registered)".format(d.name))
            if any(r.get('sn_pubkey') == fold_pk for r in pending.get('registrations', [])):
                seen.append("{} (pending)".format(d.name))
        self.check("oxend ignores the new-token registration before HF23 (no node, no event, no tx)", not seen,
                   "seen on {}".format(seen) if seen else "on all {} nodes through height {}".format(len(self.all_nodes), node.height() - 1))

        # What oxend makes of a node the contract has and it doesn't: the L2 tracker refreshes its
        # copy of the contract's node list every L2_NODE_LIST_PURGE_BLOCKS (20) L2 blocks, which
        # anvil only mines with transactions, so mine past the next refresh first.
        fold_bls = self.fold_sn.get_service_keys().bls_pubkey
        for _ in range(21):
            ethereum.evm_mine()
        self.wait_for_top(node.height() - 1 + 2)
        self.liquidation_probe(fold_bls, "Before HF23 (height {})".format(node.height() - 1))

        # Rewards keep accruing, and every node agrees, after the upgrade
        top = node.height() - 1
        accrued_after = {r.address.lower(): r.balance for r in node.get_accrued_rewards([transition_addr, beneficiary.address])}
        grown = all(accrued_after[a] > accrued_before[a] for a in accrued_before)
        self.check("rewards keep accruing after the upgrade", grown,
                   "from height {} to {}: {}".format(height_before, top, {a: "{} -> {}".format(accrued_before[a], accrued_after[a]) for a in accrued_before}))
        self.sync_nodes(top + 1, timeout=120)
        hashes = {d.json_rpc("get_block_header_by_height", {"height": top}).json()['result']['block_header']['hash'] for d in self.all_nodes}
        self.check("every node has the same block after the upgrade (height {})".format(top), len(hashes) == 1)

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

        # The first HF23 block carries rates [0, 0]
        header = node.json_rpc("get_block_header_by_height", {"height": hf23_height}).json()['result']['block_header']
        rates = [rpc_amount(r) for r in header.get('l2_rates', [])]
        self.check("the first HF23 block's header carries rates [0, 0]", header.get('major_version') == 23 and rates == [0, 0],
                   "major_version {}, l2_rates {}".format(header.get('major_version'), header.get('l2_rates')))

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

        # Claims: each OxenMQ endpoint refuses the other era's heights; the per-currency claim
        def rewards_request(height):
            addr = bytes.fromhex(beneficiary.address[2:])
            return b'd7:address20:' + addr + b'6:heighti' + str(height).encode() + b'ee'
        old = self.omq_request(node, 'bls.get_rewards', rewards_request(end - 1))
        new = self.omq_request(node, 'bls.get_rewards_balances', rewards_request(hf23_height - 1))
        self.check("bls.get_rewards refuses an HF23 height and bls.get_rewards_balances an HF22 height",
                   old[0] == '400' and new[0] == '400', "{} / {}".format(old, new))

        resp = node.get_bls_rewards(beneficiary.address)['result']
        balances = resp.get('balances', [])
        listed = {b['token'].lower(): rpc_amount(b['amount']) for b in balances}
        blob = b''.join(bytes.fromhex(b['token'][2:]) + rpc_amount(b['amount']).to_bytes(32, 'big') for b in balances)
        sig_str = resp.get('signature', '')
        tx = self.sn_contract.updateRewardsBalances(
                recipientAddress=beneficiary.address, balances=blob,
                blsSignature=BLSSignatureParams(sigs0=int(sig_str[:64], 16), sigs1=int(sig_str[64:128], 16),
                                                sigs2=int(sig_str[128:192], 16), sigs3=int(sig_str[192:256], 16)),
                ids=resp.get('non_signer_indices', []))
        on_contract = self.sn_contract.recipientBalances(beneficiary.address, FOLD_TOKEN)
        self.check("updateRewardsBalances accepts the per-currency claim (SESH and FOLD)",
                   ethereum.tx_succeeded(tx) and set(listed) == {sesh, fold_token} and on_contract[0] == listed[fold_token],
                   "at height {}: {}; contract's FOLD (rewards, claimed) {}".format(resp.get('height'), listed, on_contract))

        fold.transfer(fold_account, self.sn_contract.contract.address, listed.get(fold_token, 0))
        fold_wallet_before = fold.balanceOf(beneficiary.address)
        tx = self.sn_contract.claimTokenRewards(beneficiary, FOLD_TOKEN)
        fold_paid = fold.balanceOf(beneficiary.address) - fold_wallet_before
        self.check("with the contract funded with FOLD, the FOLD claim pays it", ethereum.tx_succeeded(tx) and fold_paid == listed.get(fold_token),
                   "paid {} of {}".format(fold_paid, listed.get(fold_token)))
        pool_currencies = self.sn_contract.foundation_pool_contract.functions.currencies().call()
        vprint("Pool currencies (what claimRewards() pays): {}".format(pool_currencies))

        self.liquidation_probe(fold_bls, "After HF23 (height {})".format(node.height() - 1))
        seen = []
        for d in self.all_nodes:
            sns = d.json_rpc("get_service_nodes", {"fields": {"service_node_pubkey": True}}).json()['result']['service_node_states']
            pending = d.json_rpc("get_pending_events", {"include_mempool": True}).json()['result']
            if any(s['service_node_pubkey'] == fold_pk for s in sns) or any(r.get('sn_pubkey') == fold_pk for r in pending.get('registrations', [])):
                seen.append(d.name)
        self.check("after HF23, the new-token node registered before it is still unknown to oxend", not seen,
                   "known to {}".format(seen) if seen else "on all {} nodes at height {}".format(len(self.all_nodes), node.height() - 1))

        votes = node.json_rpc("get_pool_rate_votes").json()['result']
        self.check("get_pool_rate_votes has no votes", votes.get('votes') == [], json.dumps(votes))
        accrued = node.get_accrued_rewards([beneficiary.address], token=sesh)[0]
        self.check("get_accrued_rewards gives amounts in both currencies", set(accrued.amounts) == {sesh, fold_token},
                   json.dumps(accrued.amounts))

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
                            help='A checkout of the upgraded (token switch) contracts, built: after '
                                 'the HF22 checks the contracts are upgraded to it, and the network is '
                                 'checked across HF23.',
                            default=None)
    arg_parser.add_argument('--hf23-height',
                            help='The height of HF23 in localdev\'s hard fork table.',
                            default=300,
                            type=int)
    arg_parser.add_argument('--keep-running',
                            help='Keep the network running after the checks (until Ctrl-C), rather '
                                 'than stopping it and exiting with their result.',
                            default=False,
                            action='store_true')
    args = arg_parser.parse_args()

    if args.start_at_hf20 and args.stop_at_hf20:
        raise RuntimeError("--start-at-hf20 and --stop-at-hf20 are mutually exclusive")

    if args.anvil_path is not None:
        if args.eth_sn_contracts_dir is None:
            raise RuntimeError('--eth-sn-contracts-dir must be specified when --anvil-path is set')

    atexit.register(cleanup)
    global snn, verbose
    if not snn:
        if not args.keep_data_dir:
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
                        hf23_height=args.hf23_height)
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
