import web3
from web3.types import (
    TxParams as EthTxParams,
    TxReceipt as EthTxReceipt,
    TxData as EthTxData,
)

import web3.types
import typing

from hexbytes import (
    HexBytes,
)

import urllib.request
import json
import time
from eth_typing import (
    ChecksumAddress as EthChecksumAddress,
    HexStr as EthHexStr,
    HexAddress as EthHexAddress,
)
from eth_account.datastructures import (
    SignedTransaction as EthSignedTransaction,
)
from eth_account.signers.local import (
    LocalAccount as EthLocalAccount,
)

# Globals ##########################################################################################
provider_url = "http://127.0.0.1:8545"
web3_client  = web3.Web3(web3.Web3.HTTPProvider(provider_url))

# PODs #############################################################################################
class ContractServiceNodeStaker:
    addr:        EthChecksumAddress
    beneficiary: EthChecksumAddress
    def __init__(self, addr, beneficiary):
        self.addr        = addr
        self.beneficiary = beneficiary

class ContractServiceNodeContributor:
    staker:       ContractServiceNodeStaker
    stakedAmount: int = 0
    def __init__(self, staker, stakedAmount):
        self.staker       = staker
        self.stakedAmount = stakedAmount

class ContractServiceNode:
    next: int
    prev: int
    operator = None
    pubkey_x = None
    pubkey_y = None
    addedTimestamp: int
    leaveRequestTimestamp = None
    latestLeaveRequestTimestamp = None
    deposit: int
    contributors: list[ContractServiceNodeContributor] = []
    ed25519Pubkey: int

class BLSPubkey:
    X: int
    Y: int
    def __init__(self, X: int, Y: int):
        self.X = X
        self.Y = Y

class BLSSignatureParams:
    sigs0: int
    sigs1: int
    sigs2: int
    sigs3: int
    def __init__(self, sigs0: int, sigs1: int, sigs2: int, sigs3: int):
        self.sigs0 = sigs0
        self.sigs1 = sigs1
        self.sigs2 = sigs2
        self.sigs3 = sigs3

class ServiceNodeParams:
    serviceNodePubkey:     int # 32 bytes of ed25519 public key
    serviceNodeSignature1: int # Bytes [ 0:32] of ed25519 signature
    serviceNodeSignature2: int # Bytes [32:64] of ed25519 signature
    fee:                   int # Operator fee [0,1000]
    def __init__(self, serviceNodePubkey: int, serviceNodeSignature1: int, serviceNodeSignature2: int, fee: int):
        assert fee >= 0 and fee <= 1000
        self.serviceNodePubkey     = serviceNodePubkey
        self.serviceNodeSignature1 = serviceNodeSignature1
        self.serviceNodeSignature2 = serviceNodeSignature2
        self.fee                   = fee


class ReservedContributor:
    addr:   EthHexAddress # Address to reserve a contribution slot for
    amount: int           # Amount that the contributor has reserved
    def __init__(self, addr: EthHexAddress, amount: int):
        self.addr   = addr
        self.amount = amount

def bytes32_words(hex_str: str, count: int) -> list[bytes]:
    """Cuts `hex_str` into `count` consecutive 32-byte words: a 96-byte BLS12-381 pubkey (X || Y)
    becomes the contracts' bytes32[3], and a 192-byte BLS12-381 signature their bytes32[6]."""
    data = bytes.fromhex(hex_str[2:] if hex_str.startswith('0x') else hex_str)
    assert len(data) == 32 * count, "expected {} bytes, not {}".format(32 * count, len(data))
    return [data[i:i + 32] for i in range(0, len(data), 32)]

class ContractSeedServiceNode:
    def __init__(self, bls_pubkey_hex, ed25519_pubkey):
        assert len(bls_pubkey_hex) == 128, "BLS pubkey must be 128 hex characters consisting of a 64 byte X & Y component"
        assert len(ed25519_pubkey) == 64, "Ed25519 pubkey must be 64 hex characters consisting of a 32 byte X & Y component"
        self.bls_pubkey     = bls_pubkey_hex
        self.ed25519_pubkey = ed25519_pubkey
        self.contributors   = []

# Helper Functions #################################################################################
def basic_build_tx_params(account: EthLocalAccount, gas=3000000) -> EthTxParams:
    result: EthTxParams = {
        "from":  account.address,
        'gas':   gas,
        # Pending, so that transactions sent while anvil isn't mining (see evm_setAutomine) each get
        # their own nonce
        'nonce': web3_client.eth.get_transaction_count(account.address, 'pending')
    }
    return result

def submit_unsigned_tx(tx_label: str, account: EthLocalAccount, built_tx: EthTxParams, wait: bool = True) -> HexBytes:
    """Signs and sends `built_tx`; unless `wait` is False (for a transaction to be mined later, with
    anvil's automine off) waits for it to be mined, reporting why if it reverted."""
    signed_tx:  EthSignedTransaction = web3_client.eth.account.sign_transaction(built_tx, private_key=account.key)
    tx_hash:    HexBytes             = web3_client.eth.send_raw_transaction(signed_tx.raw_transaction)
    if not wait:
        return tx_hash
    tx_receipt: EthTxReceipt         = web3_client.eth.wait_for_transaction_receipt(tx_hash)
    web3_client.eth.wait_for_transaction_receipt(tx_hash)

    # NOTE: If the TX failed, replay the TX locally and catch the error to log
    # to the user
    if tx_receipt["status"] == 0:
        # build a new transaction to replay:
        tx_to_replay: EthTxData = web3_client.eth.get_transaction(tx_hash)

        assert 'to'          in tx_to_replay
        assert 'from'        in tx_to_replay
        assert 'value'       in tx_to_replay
        assert 'input'       in tx_to_replay

        replay_tx: EthTxParams = {
            'to':    tx_to_replay['to'],
            'from':  tx_to_replay['from'],
            'value': tx_to_replay['value'],
            'data':  tx_to_replay['input'],
        }

        try: # replay the transaction locally:
            assert 'blockNumber' in tx_to_replay
            web3_client.eth.call(replay_tx, tx_to_replay['blockNumber'] - 1)
        except Exception as e:
            print(f"{tx_label} TX {tx_hash} reverted: {e}")

    return tx_hash

# RPC commands
def eth_chainId():
    method = "eth_chainId"
    data = json.dumps({
        "jsonrpc": "2.0",
        "method": method,
        "params": [],
        "id": 1
    }).encode('utf-8')

    try:
        req = urllib.request.Request(provider_url, data=data, headers={'content-type': 'application/json'}, )
        with urllib.request.urlopen(req, timeout=2) as response:
            response      = response.read()
            response_json = json.loads(response)
            result        = int(response_json["result"], 16) # Parse chain ID from hex
    except Exception as e:
        raise RuntimeError("Failed to query {} from {}: {}".format(method, provider_url, e))

    return result

def evm_increaseTime(seconds):
    web3_client.provider.make_request('evm_increaseTime', [seconds])

def evm_mine():
    web3_client.provider.make_request('evm_mine', [])

def evm_setAutomine(enabled: bool):
    """With automine off, transactions sent wait to be mined together by the next evm_mine."""
    web3_client.provider.make_request('evm_setAutomine', [enabled])

# Classes ##########################################################################################
class SNContribFactoryContract:
    deployedContracts: list[EthHexAddress] = []

    def __init__(self, contract_json: dict): # NOTE: Load the (deterministically hardhat deployed) contract
        self.contract = web3_client.eth.contract(address=web3_client.to_checksum_address(EthHexStr('0xa513E6E4b8f2a923D98304ec87F64353C4D5C853')), abi=contract_json["abi"])

    def deploy(self,
               account:         EthLocalAccount,
               key:             BLSPubkey,
               sig:             BLSSignatureParams,
               params:          ServiceNodeParams,
               reserved:        list[ReservedContributor],
               manual_finalize: bool) -> EthChecksumAddress:

        # Build deploy parameters
        reserved_array: list[tuple[EthHexAddress, int]] = []
        for item in reserved:
            reserved_array.append(
                (item.addr, int(item.amount))
            )

        # Execute 'deploy'
        unsent_tx = self.contract.functions.deploy(
            (key.X, key.Y),
            (sig.sigs0, sig.sigs1, sig.sigs2, sig.sigs3),
            (params.serviceNodePubkey, params.serviceNodeSignature1, params.serviceNodeSignature2, params.fee),
            reserved_array,
            manual_finalize
        ).build_transaction(basic_build_tx_params(account=account, gas=6000000));

        tx_hash: HexBytes = submit_unsigned_tx("Deploy multi-contribution contract", account, unsent_tx)

        # Parse events
        tx_receipt: web3.types.TxReceipt              = web3_client.eth.wait_for_transaction_receipt(tx_hash)
        event_logs: typing.List[web3.types.EventData] = self.contract.events.NewServiceNodeContributionContract().process_receipt(tx_receipt)
        assert len(event_logs) == 1, "Deploy generated {} events, {}".format(len(event_logs), tx_receipt)

        event: web3.types.EventData = event_logs[0]
        assert 'contributorContract' in event['args']
        assert 'serviceNodePubkey'   in event['args']
        assert 'operator'            in event['args']

        contributorContract: EthChecksumAddress = event['args']['contributorContract']
        print("New event found! ".format(event))
        print(f"  Contract Address: {contributorContract}")
        print(f"  Service Node Public Key: {event['args']['serviceNodePubkey']:032x}")
        print(f"  Operator: {event['args']['operator']}")

        result = web3_client.to_checksum_address(contributorContract)
        self.deployedContracts.append(result)
        return result

class SNContribContract:
    def __init__(self, address: EthHexAddress, contract_json: dict): # NOTE: Load the (deterministically hardhat deployed) contract
        self.contract = web3_client.eth.contract(address=web3_client.to_checksum_address(address), abi=contract_json["abi"])

    def updateFee(self, account: EthLocalAccount, fee: int):
        unsent_tx = self.contract.functions.updateFee(fee).build_transaction(basic_build_tx_params(account))
        tx_hash   = submit_unsigned_tx("Update fee", account, unsent_tx)
        return tx_hash

    def updateBeneficiary(self, account: EthLocalAccount, newBeneficiary: EthChecksumAddress):
        unsent_tx = self.contract.functions.updateBeneficiary(newBeneficiary).build_transaction(basic_build_tx_params(account))
        tx_hash   = submit_unsigned_tx("Update beneficiary, ", account, unsent_tx);
        return tx_hash

    def contributeFunds(self, account: EthLocalAccount, amount: int, beneficiary: EthChecksumAddress):
        unsent_tx = self.contract.functions.contributeFunds(amount, beneficiary).build_transaction(basic_build_tx_params(account))
        tx_hash   = submit_unsigned_tx("Contribute funds", account, unsent_tx)
        return tx_hash

    def finalize(self, account: EthLocalAccount):
        unsent_tx = self.contract.functions.finalize().build_transaction(basic_build_tx_params(account))
        tx_hash   = submit_unsigned_tx("Finalize", account, unsent_tx)
        return tx_hash

    def reset(self, account: EthLocalAccount):
        unsent_tx = self.contract.functions.reset().build_transaction(basic_build_tx_params(account))
        tx_hash   = submit_unsigned_tx("Reset", account, unsent_tx)
        return tx_hash

    def withdrawContribution(self, account: EthLocalAccount):
        unsent_tx = self.contract.functions.reset().build_transaction(basic_build_tx_params(account))
        tx_hash   = submit_unsigned_tx("Reset", account, unsent_tx)
        return tx_hash

    def operator(self):
        return self.contract.functions.operator().call()

class SENTContract:
    def __init__(self,
                 contract_json: dict):
        assert 'abi' in contract_json, "JSON missing ABI: {}".format(contract_json)
        self.contract = web3_client.eth.contract(address=web3_client.to_checksum_address('0x5FbDB2315678afecb367f032d93F642f64180aa3'), abi=contract_json["abi"])

    def approve(self,
                sender: EthLocalAccount,
                spender: EthChecksumAddress,
                value: int):
        unsent_tx = self.contract.functions.approve(spender, value).build_transaction(basic_build_tx_params(sender))
        submit_unsigned_tx("SENT approval", sender, unsent_tx);

    def transferFrom(self, sender: EthLocalAccount, to: EthChecksumAddress, value: int):
        unsent_tx = self.contract.functions.transferFrom(sender.address, to, value).build_transaction(basic_build_tx_params(sender))
        submit_unsigned_tx("SENT approval", sender, unsent_tx);

    def balanceOf(self, address: EthChecksumAddress):
        return self.contract.functions.balanceOf(web3_client.to_checksum_address(address)).call()

class ERC20Contract:
    def __init__(self, address: EthHexAddress, contract_json: dict):
        self.contract = web3_client.eth.contract(address=web3_client.to_checksum_address(address), abi=contract_json["abi"])

    def balanceOf(self, address: EthChecksumAddress):
        return self.contract.functions.balanceOf(web3_client.to_checksum_address(address)).call()

    def transfer(self, sender: EthLocalAccount, to: EthChecksumAddress, value: int, wait: bool = True):
        unsent_tx = self.contract.functions.transfer(web3_client.to_checksum_address(to), value).build_transaction(basic_build_tx_params(sender))
        return submit_unsigned_tx("Token transfer", sender, unsent_tx, wait=wait)

    def approve(self, sender: EthLocalAccount, spender: EthChecksumAddress, value: int, wait: bool = True):
        unsent_tx = self.contract.functions.approve(web3_client.to_checksum_address(spender), value).build_transaction(basic_build_tx_params(sender))
        return submit_unsigned_tx("Token approval", sender, unsent_tx, wait=wait)

def send_tx(label: str, account: EthLocalAccount, fn, gas: int = 3000000) -> HexBytes:
    """Builds, signs and sends a contract function call `fn` from `account`, waiting for it; raises
    if it reverted."""
    tx_hash = submit_unsigned_tx(label, account, fn.build_transaction(basic_build_tx_params(account, gas=gas)))
    receipt = web3_client.eth.get_transaction_receipt(tx_hash)
    if receipt["status"] != 1:
        # (submit_unsigned_tx's replay, having no gas limit, reports nothing for running out of gas)
        raise AssertionError("{} TX {} reverted, using {} of {} gas".format(label, tx_hash.hex(), receipt["gasUsed"], gas))
    return tx_hash

def send_calldata(label: str, account: EthLocalAccount, to: EthChecksumAddress, data: str, gas: int = 3000000,
                  wait: bool = True) -> HexBytes:
    """Signs and sends a transaction from `account` calling `to` with the already encoded `data`
    (such as an owner's transaction printed by the contracts' deploy-implementations.js)."""
    tx: EthTxParams = {**basic_build_tx_params(account, gas=gas), 'to': web3_client.to_checksum_address(to), 'data': data,
                       'chainId': web3_client.eth.chain_id, 'gasPrice': web3_client.eth.gas_price}
    return submit_unsigned_tx(label, account, tx, wait=wait)

def revert_selector(fn, sender: EthChecksumAddress) -> str:
    """The 4-byte selector (as 0x hex) of the error that calling `fn` from `sender` reverts with, or
    None if the call succeeds."""
    try:
        fn.call({'from': sender})
    except web3.exceptions.ContractLogicError as e:
        data = e.data if isinstance(e.data, str) else ''
        return data[:10]
    return None

def tx_succeeded(tx_hash) -> bool:
    return web3_client.eth.get_transaction_receipt(tx_hash)["status"] == 1

class SNRewardsContract:
    def __init__(self,
                 sn_rewards_json:       dict,
                 reward_rate_pool_json: dict):

        assert 'abi' in sn_rewards_json,       "JSON missing ABI: {}".format(sn_rewards_json)
        assert 'abi' in reward_rate_pool_json, "JSON missing ABI: {}".format(reward_rate_pool_json)

        self.hardhat_skey0:    EthHexStr       = EthHexStr('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80')
        self.hardhat_skey1:    EthHexStr       = EthHexStr('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d')
        self.hardhat_account0: EthLocalAccount = web3_client.eth.account.from_key(self.hardhat_skey0)
        self.hardhat_account1: EthLocalAccount = web3_client.eth.account.from_key(self.hardhat_skey1)

        # NOTE: Load the rewards contract ##########################################################
        # NOTE: Deterministic contract address
        self.contract = web3_client.eth.contract(address=EthChecksumAddress(EthHexAddress(EthHexStr('0x5FC8d32690cc91D4c39d9d3abcBD16989F875707'))),
                                                 abi=sn_rewards_json["abi"])

        self.foundation_pool_address  = self.contract.functions.foundationPool().call();
        self.foundation_pool_contract = web3_client.eth.contract(address=self.foundation_pool_address, abi=reward_rate_pool_json["abi"])


        address_check_err_msg = ('If this assert triggers, the rewards contract ABI has been '
        'changed OR we\'re reusing a wallet and creating the contract with a different nonce. The '
        'ABI in this script is hardcoded to the instance of the contract with that hash. Verify '
        'and re-update the ABI if necessary and any auxiliary contracts if the ABI has changed or '
        'that the wallets are _not_ being reused.')
        assert self.foundation_pool_address.lower() == '0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0'.lower(), (f'{address_check_err_msg}\n\nAddress was: {self.foundation_pool_address}')

    def use_abi(self, sn_rewards_json: dict, reward_rate_pool_json: dict):
        """Talks to the same contracts through the given ABIs (after the proxies are upgraded)."""
        self.contract = web3_client.eth.contract(address=self.contract.address, abi=sn_rewards_json["abi"])
        self.foundation_pool_contract = web3_client.eth.contract(address=self.foundation_pool_address, abi=reward_rate_pool_json["abi"])

    def pause(self):
        unsent_tx = self.contract.functions.pause().build_transaction(basic_build_tx_params(self.hardhat_account0))
        return submit_unsigned_tx("Pause SN rewards", self.hardhat_account0, unsent_tx)

    def unpause(self):
        unsent_tx = self.contract.functions.unpause().build_transaction(basic_build_tx_params(self.hardhat_account0))
        return submit_unsigned_tx("Unpause SN rewards", self.hardhat_account0, unsent_tx)

    def paused(self):
        return self.contract.functions.paused().call()

    def start(self):
        unsent_tx = self.contract.functions.start().build_transaction(basic_build_tx_params(self.hardhat_account0))
        submit_unsigned_tx("Start SN rewards", self.hardhat_account0, unsent_tx);

    def stakingRequirement(self):
        return self.contract.functions.stakingRequirement().call()

    def aggregatePubkey(self):
        return self.contract.functions.aggregatePubkey().call()

    def addBLSPublicKey(self,
                        sender:       EthLocalAccount,
                        key:          BLSPubkey,
                        sig:          BLSSignatureParams,
                        params:       ServiceNodeParams,
                        contributors: list[ContractServiceNodeContributor]):
        # function addBLSPublicKey(BN256G1.G1Point blsPubkey, BLSSignatureParams blsSignature, ServiceNodeParams serviceNodeParams, Contributor[] contributors)
        contributors_array: list[tuple[tuple[EthHexAddress, EthHexAddress], int]] = []
        for item in contributors:
            contributors_array.append(
                (
                    (item.staker.addr, item.staker.beneficiary),
                    item.stakedAmount
                )
            )

        unsent_tx = self.contract.functions.addBLSPublicKey(
            (key.X, key.Y),
            (sig.sigs0, sig.sigs1, sig.sigs2, sig.sigs3),
            (params.serviceNodePubkey, params.serviceNodeSignature1, params.serviceNodeSignature2, params.fee),
            contributors_array
        ).build_transaction(basic_build_tx_params(sender))
        tx_hash = submit_unsigned_tx("Add BLS public key", sender, unsent_tx)
        return tx_hash

    def initiateExitBLSPublicKey(self, serviceNodeID: int, sender: EthLocalAccount = None):
        """Requests a node's exit, from one of its contributors (account 0 if not given)."""
        sender = sender or self.hardhat_account0
        unsent_tx = self.contract.functions.initiateExitBLSPublicKey(serviceNodeID).build_transaction(basic_build_tx_params(sender))
        tx_hash   = submit_unsigned_tx("Exit BLS public key", sender, unsent_tx)
        return tx_hash

    # The upgraded contract overloads the signed exit and liquidation with BLS12-381 forms, so the
    # BN254 forms are called by their full signatures.
    BN254_EXIT = 'exitBLSPublicKeyWithSignature((uint256,uint256),uint256,(uint256,uint256,uint256,uint256),uint64[])'
    BN254_LIQUIDATE = 'liquidateBLSPublicKeyWithSignature((uint256,uint256),uint256,(uint256,uint256,uint256,uint256),uint64[])'
    BLS381_EXIT = 'exitBLSPublicKeyWithSignature(uint256,uint256,bytes32[6],uint64[])'
    BLS381_LIQUIDATE = 'liquidateBLSPublicKeyWithSignature(uint256,uint256,bytes32[6],uint64[])'

    def exitBLSPublicKeyWithSignature(self,
                                      key:       BLSPubkey,
                                      timestamp: int,
                                      sig:       BLSSignatureParams,
                                      ids:       list[int]):
        unsent_tx = self.contract.get_function_by_signature(self.BN254_EXIT)(
            (key.X, key.Y),
            timestamp,
            (sig.sigs0, sig.sigs1, sig.sigs2, sig.sigs3),
            ids
        ).build_transaction(basic_build_tx_params(self.hardhat_account0))
        tx_hash   = submit_unsigned_tx("Exit BLS public key w/ signature", self.hardhat_account0, unsent_tx)
        return tx_hash

    def exitBLSPublicKeyAfterWaitTime(self, serviceNodeID: int):
        unsent_tx = self.contract.functions.exitBLSPublicKeyAfterWaitTime(serviceNodeID).build_transaction(basic_build_tx_params(self.hardhat_account0))
        tx_hash   = submit_unsigned_tx("Exit BLS public key after wait time", self.hardhat_account0, unsent_tx)
        return tx_hash

    def liquidateBLSPublicKeyWithSignature(self,
                                           key:       BLSPubkey,
                                           timestamp: int,
                                           sig:       BLSSignatureParams,
                                           ids:       list[int]):
        unsent_tx = self.contract.get_function_by_signature(self.BN254_LIQUIDATE)(
            (key.X, key.Y),
            timestamp,
            (sig.sigs0, sig.sigs1, sig.sigs2, sig.sigs3),
            ids
        ).build_transaction(basic_build_tx_params(self.hardhat_account0))
        tx_hash = submit_unsigned_tx("Liquidate BLS public key w/ signature", self.hardhat_account0, unsent_tx)
        return tx_hash

    def bls381_exit_call(self, liquidate: bool, ed25519_pubkey: str, timestamp: int, signature: str, ids: list[int]):
        """The BLS12-381 signed exit (or liquidation) of the node with the Ed25519 pubkey (hex)
        `ed25519_pubkey`, with the network's 192-byte `signature` (hex), as a contract function call."""
        return self.contract.get_function_by_signature(self.BLS381_LIQUIDATE if liquidate else self.BLS381_EXIT)(
            int(ed25519_pubkey, 16), timestamp, bytes32_words(signature, 6), ids)

    def exitWithBLS381Signature(self, **request):
        """Submits a BLS12-381 signed exit; `request` is bls381_exit_call's arguments but `liquidate`."""
        unsent_tx = self.bls381_exit_call(False, **request).build_transaction(basic_build_tx_params(self.hardhat_account0))
        return submit_unsigned_tx("Exit w/ BLS12-381 signature", self.hardhat_account0, unsent_tx)

    def liquidateWithBLS381Signature(self, **request):
        """Submits a BLS12-381 signed liquidation; `request` is bls381_exit_call's arguments but
        `liquidate`."""
        unsent_tx = self.bls381_exit_call(True, **request).build_transaction(basic_build_tx_params(self.hardhat_account0))
        return submit_unsigned_tx("Liquidate w/ BLS12-381 signature", self.hardhat_account0, unsent_tx)

    def seedPublicKeyList(self, seed_nodes):
        contract_seed_nodes = []
        for item in seed_nodes:
            entry = {
                'blsPubkey': {
                    'X': int(item.bls_pubkey[:64],    16),
                    'Y': int(item.bls_pubkey[64:128], 16),
                },
                'addedTimestamp': int(time.time()),
                'ed25519Pubkey': int(item.ed25519_pubkey, 16),
                'contributors': [],
            }

            for contributor in item.contributors:
                use_contributor_v1 = False

                if use_contributor_v1:
                    entry['contributors'].append({
                        'addr':         contributor.staker.addr,
                        'stakedAmount': contributor.stakedAmount,
                    })

                else:
                    entry['contributors'].append({
                        'staker': {
                            'addr':        contributor.staker.addr,
                            'beneficiary': contributor.staker.beneficiary,
                        },
                        'stakedAmount': contributor.stakedAmount,
                    })

            contract_seed_nodes.append(entry)

        print(contract_seed_nodes)

        unsent_tx = self.contract.functions.seedPublicKeyList(contract_seed_nodes).build_transaction(basic_build_tx_params(account=self.hardhat_account0, gas=6000000))
        tx_hash   = submit_unsigned_tx("Seed public key list", self.hardhat_account0, unsent_tx)
        return tx_hash

    def totalNodes(self):
        return self.contract.functions.totalNodes().call()

    def recipients(self, address: EthChecksumAddress):
        return self.contract.functions.recipients(address).call()

    def updateRewardsBalance(self,
                             recipientAddress: EthChecksumAddress,
                             recipientAmount:  int,
                             blsSignature:     BLSSignatureParams,
                             ids:              list[int]):
        unsent_tx = self.contract.functions.updateRewardsBalance(
            recipientAddress,
            recipientAmount,
            (blsSignature.sigs0, blsSignature.sigs1, blsSignature.sigs2, blsSignature.sigs3),
            ids
        ).build_transaction(basic_build_tx_params(self.hardhat_account0))
        tx_hash = submit_unsigned_tx("Update rewards balance", self.hardhat_account0, unsent_tx)
        return tx_hash


    def updateRewardsBalances(self, rewards_request: dict):
        """The upgraded contract's per-currency update, signed with BLS12-381, from the result of a
        bls381_rewards_request: its balances are each currency's token address and lifetime balance
        (20 and 32 bytes), concatenated in the order oxend lists them."""
        balances = b''.join(bytes.fromhex(b['token'][2:]) + int(b['amount'], 16).to_bytes(32, 'big')
                            for b in rewards_request['balances'])
        unsent_tx = self.contract.functions.updateRewardsBalances(
            web3_client.to_checksum_address(rewards_request['address']),
            balances,
            bytes32_words(rewards_request['signature'], 6),
            rewards_request['non_signer_indices']
        ).build_transaction(basic_build_tx_params(self.hardhat_account0))
        return submit_unsigned_tx("Update rewards balances", self.hardhat_account0, unsent_tx)

    def claimRewards(self, account: EthLocalAccount):
        # (The upgraded contract also has claimRewards(uint256))
        unsent_tx = self.contract.get_function_by_signature('claimRewards()')().build_transaction(basic_build_tx_params(account=account, gas=2000000))
        tx_hash   = submit_unsigned_tx("Claim rewards", account, unsent_tx)
        return tx_hash

    def claimTokenRewards(self, account: EthLocalAccount, token: EthChecksumAddress):
        unsent_tx = self.contract.functions.claimTokenRewards(web3_client.to_checksum_address(token)).build_transaction(basic_build_tx_params(account=account, gas=2000000))
        return submit_unsigned_tx("Claim token rewards", account, unsent_tx)

    def recipientBalances(self, address: EthChecksumAddress, token: EthChecksumAddress):
        """The upgraded contract's (rewards, claimed) of `address` in `token`."""
        return self.contract.functions.recipientBalances(web3_client.to_checksum_address(address), web3_client.to_checksum_address(token)).call()

    def foldToken(self):
        return self.contract.functions.foldToken().call()

    def setFoldStakingRequirement(self, requirement: int):
        return send_tx("Set FOLD staking requirement", self.hardhat_account0,
                       self.contract.functions.setFoldStakingRequirement(requirement))

    def setClaimThreshold(self, token: EthChecksumAddress, limit: int):
        """The most of `token` claimable per claim cycle (the upgraded contract's)."""
        unsent_tx = self.contract.functions.setClaimThreshold(web3_client.to_checksum_address(token), limit).build_transaction(basic_build_tx_params(self.hardhat_account0))
        return submit_unsigned_tx("Set claim threshold", self.hardhat_account0, unsent_tx)

    # The upgraded reward rate pool's currencies (its owner is account 0, as the rewards contract's)
    def addCurrency(self, token: EthChecksumAddress, rate: int, wait: bool = True):
        """Adds a currency to the pool at `rate` (a simple annual rate in tenths of a percent)."""
        unsent_tx = self.foundation_pool_contract.functions.addCurrency(web3_client.to_checksum_address(token), rate).build_transaction(basic_build_tx_params(self.hardhat_account0))
        return submit_unsigned_tx("Add pool currency", self.hardhat_account0, unsent_tx, wait=wait)

    def setPayoutRate(self, token: EthChecksumAddress, rate: int, wait: bool = True):
        unsent_tx = self.foundation_pool_contract.functions.setPayoutRate(web3_client.to_checksum_address(token), rate).build_transaction(basic_build_tx_params(self.hardhat_account0))
        return submit_unsigned_tx("Set pool payout rate", self.hardhat_account0, unsent_tx, wait=wait)

    def depositToPool(self, sender: EthLocalAccount, token: EthChecksumAddress, amount: int, wait: bool = True):
        """Deposits `amount` of a pool currency from `sender`, who must have approved the pool."""
        unsent_tx = self.foundation_pool_contract.functions.deposit(web3_client.to_checksum_address(token), amount).build_transaction(basic_build_tx_params(sender))
        return submit_unsigned_tx("Pool deposit", sender, unsent_tx, wait=wait)

    def poolRewardRate(self, token: EthChecksumAddress):
        """The pool's current per-block (2 minute) reward of `token`, as oxend reads it."""
        # (rewardRate() is SESH's)
        return self.foundation_pool_contract.get_function_by_signature('rewardRate(address)')(web3_client.to_checksum_address(token)).call()

    def seshPoolRewardRate(self):
        """The pool's current per-block reward of SESH, which the pool before the upgrade has too."""
        return self.foundation_pool_contract.get_function_by_signature('rewardRate()')().call()

    def version(self):
        return self.contract.functions.VERSION().call()

    def bls_keys(self):
        """The BLS pubkeys (hex) of every node in the contract."""
        keys = set()
        service_node_id = self.contract.functions.serviceNodes(0).call()[0]
        while service_node_id != 0:
            service_node = self.contract.functions.serviceNodes(service_node_id).call()
            keys.add(hex(service_node[3][0])[2:].zfill(64) + hex(service_node[3][1])[2:].zfill(64))
            service_node_id = service_node[0]
        return keys

    def ed25519_keys(self):
        """The Ed25519 pubkeys (hex) of every node in the contract."""
        keys = set()
        service_node_id = self.contract.functions.serviceNodes(0).call()[0]
        while service_node_id != 0:
            service_node = self.contract.functions.serviceNodes(service_node_id).call()
            keys.add('{:064x}'.format(service_node[9]))
            service_node_id = service_node[0]
        return keys

    def serviceNodeIDByEd25519(self, ed25519_pubkey: str):
        """The contract ID of the node with the Ed25519 pubkey (hex) `ed25519_pubkey`."""
        return self.contract.functions.ed25519ToServiceNodeID(int(ed25519_pubkey, 16)).call()

    def setSignatureExpiry(self, duration_s: int):
        unsent_tx = self.contract.functions.setSignatureExpiry(duration_s).build_transaction(basic_build_tx_params(account=self.hardhat_account0))
        tx_hash   = submit_unsigned_tx("Signature expiry", self.hardhat_account0, unsent_tx)
        return tx_hash

    def getServiceNodeID(self, bls_public_key):
        service_node_end_id = 2**64-1
        service_node_end    = self.contract.functions.serviceNodes(service_node_end_id).call()
        service_node_id     = service_node_end[0]
        while True:
            service_node = self.contract.functions.serviceNodes(service_node_id).call()
            if hex(service_node[3][0])[2:].zfill(64) + hex(service_node[3][1])[2:].zfill(64) == bls_public_key:
                return service_node_id
            service_node_id = service_node[0]
            if service_node_id == service_node_end_id:
                raise Exception("Iterated through smart contract list and could not find bls key")

    def getNonSigners(self, bls_public_keys):
        service_node_end_id = 0
        service_node_end = self.contract.functions.serviceNodes(service_node_end_id).call()
        service_node_id = service_node_end[0]
        non_signers = []
        while service_node_id != service_node_end_id:
            service_node = self.contract.functions.serviceNodes(service_node_id).call()
            bls_key = hex(service_node[3][0])[2:].zfill(64) + hex(service_node[3][1])[2:].zfill(64)
            if bls_key not in bls_public_keys:
                non_signers.append(service_node_id)
            service_node_id = service_node[0]
        return non_signers

    def serviceNodes(self, u64_id: int):
        call_result                         = self.contract.functions.serviceNodes(u64_id).call()
        result                              = ContractServiceNode()
        index                               = 0;

        result.next                         = call_result[index]
        index                              += 1;

        result.prev                         = call_result[index]
        index                              += 1;

        result.operator                     = call_result[index]
        index                              += 1;

        result.pubkey_x                     = call_result[index][0]
        result.pubkey_y                     = call_result[index][1]
        index                              += 1;

        result.addedTimestamp               = call_result[index]
        index                              += 1;

        result.leaveRequestTimestamp        = call_result[index]
        index                              += 1;

        result.latestLeaveRequestTimestamp  = call_result[index]
        index                              += 1;

        result.deposit                      = call_result[index]
        index                              += 1;

        result.contributors                 = call_result[index]
        index                              += 1;

        result.ed25519Pubkey                = call_result[index]
        index                              += 1;

        return result

