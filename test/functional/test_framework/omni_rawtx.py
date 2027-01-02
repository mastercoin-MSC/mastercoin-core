#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Walletless raw-transaction Omni helper for Core 32.1 functional tests.

Constructs, signs (via ``signrawtransactionwithkey``), and broadcasts Class C
Omni transactions using only non-wallet RPCs (``createrawtransaction``,
``omni_createpayload_*``, ``omni_createrawtx_*``, ``signrawtransactionwithkey``,
``sendrawtransaction``). Works identically on both ``ENABLE_WALLET=OFF`` and
``ENABLE_WALLET=ON`` builds without modifying any frozen consensus source.
"""

from decimal import Decimal
import struct

from test_framework.address import (
    address_to_scriptpubkey,
    output_key_to_p2tr,
)
from test_framework.wallet_util import get_generate_key

MONEYMAN_REGTEST_ADDR = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP"
DUST_LIMIT = Decimal("0.00000546")
DEFAULT_FEE = Decimal("0.00010000")


def encode_activation_payload(feature_id, activation_block, min_client_version):
    """Encode tx type 65534 (Activate Feature) payload hex."""
    return struct.pack(">HHHII", 65535, 65534, feature_id, activation_block, min_client_version).hex()


def encode_deactivation_payload(feature_id):
    """Encode tx type 65533 (Deactivate Feature) payload hex."""
    return struct.pack(">HHH", 65535, 65533, feature_id).hex()


def encode_alert_payload(alert_type, expiry_value, alert_message):
    """Encode tx type 65535 (Omni Core Alert) payload hex."""
    return (
        struct.pack(">HHHI", 65535, 65535, alert_type, expiry_value)
        + alert_message.encode("utf-8")
        + b"\x00"
    ).hex()


class OmniRawWallet:
    """Minimal deterministic key and UTXO tracker for walletless Omni tests."""

    def __init__(self, framework):
        self.framework = framework
        self.keys = {}
        self.utxos = {}

    def new_address(self, address_type="bech32"):
        """Generate a fresh regtest keypair and track its address."""
        key = get_generate_key()
        if address_type == "bech32":
            addr = key.p2wpkh_addr
            spk = key.p2wpkh_script
            redeem = None
        elif address_type == "legacy":
            addr = key.p2pkh_addr
            spk = key.p2pkh_script
            redeem = None
        elif address_type == "p2sh-segwit":
            addr = key.p2sh_p2wpkh_addr
            spk = key.p2sh_p2wpkh_script
            redeem = key.p2sh_p2wpkh_redeem_script
        elif address_type == "bech32m":
            addr = output_key_to_p2tr(bytes.fromhex(key.pubkey)[1:])
            spk = address_to_scriptpubkey(addr).hex()
            redeem = None
        else:
            raise ValueError(f"Unsupported address_type: {address_type}")

        self.keys[addr] = {
            "wif": key.privkey,
            "pubkey": key.pubkey,
            "scriptPubKey": spk,
            "redeemScript": redeem,
            "address_type": address_type,
        }
        self.utxos[addr] = []
        return addr

    def rescan(self, node):
        """Rebuild tracked UTXOs from the node's live UTXO set (e.g. after reorgs)."""
        addrs = list(self.utxos.keys())
        for addr in addrs:
            self.utxos[addr] = []
        if not addrs:
            return
        spk_to_addr = {self.keys[a]["scriptPubKey"]: a for a in addrs}
        scan = node.scantxoutset("start", [f"addr({a})" for a in addrs])
        assert scan["success"], f"scantxoutset failed: {scan}"
        for u in scan["unspents"]:
            addr = spk_to_addr.get(u["scriptPubKey"])
            if addr is not None:
                self.utxos[addr].append({
                    "txid": u["txid"],
                    "vout": u["vout"],
                    "amount": Decimal(str(u["amount"])),
                    "scriptPubKey": u["scriptPubKey"],
                    "height": u["height"],
                    "coinbase": u.get("coinbase", False),
                })

    def sync_omni(self, nodes=None):
        """Flush ValidationInterface queues so Omni DBs reflect the latest tip."""
        targets = nodes if nodes is not None else self.framework.nodes
        for n in targets:
            if getattr(n, "running", True):
                n.syncwithvalidationinterfacequeue()

    def mine(self, node, nblocks, coinbase_addr, sync_fun=None):
        """Mine blocks, sync Omni validation queues, and record coinbase UTXOs."""
        block_hashes = self.framework.generatetoaddress(
            node, nblocks, coinbase_addr, sync_fun=sync_fun
        )
        if sync_fun is None:
            self.sync_omni()
        else:
            node.syncwithvalidationinterfacequeue()

        if coinbase_addr in self.utxos:
            tip = node.getblockcount()
            start_height = tip - len(block_hashes) + 1
            for idx, bhash in enumerate(block_hashes):
                blk = node.getblock(bhash, 2)
                cb_tx = blk["tx"][0]
                for vout in cb_tx["vout"]:
                    addr = vout["scriptPubKey"].get("address")
                    if addr == coinbase_addr:
                        self.utxos[coinbase_addr].append({
                            "txid": cb_tx["txid"],
                            "vout": vout["n"],
                            "amount": Decimal(str(vout["value"])),
                            "scriptPubKey": vout["scriptPubKey"]["hex"],
                            "height": start_height + idx,
                            "coinbase": True,
                        })
        return block_hashes

    def _select_utxos(self, node, from_addr, min_needed):
        """Select mature UTXOs for ``from_addr`` totaling at least ``min_needed``."""
        height = node.getblockcount()
        candidates = [
            u for u in self.utxos[from_addr]
            if (not u["coinbase"]) or (height - u["height"] >= 100)
        ]
        # Prefer non-coinbase UTXOs first, then largest to avoid fragmentation.
        candidates.sort(key=lambda u: (u["coinbase"], -u["amount"]))
        selected = []
        total = Decimal("0")
        for u in candidates:
            selected.append(u)
            total += u["amount"]
            if total >= min_needed:
                break
        if total < min_needed:
            raise AssertionError(
                f"Insufficient mature BTC for {from_addr}: have {total}, need {min_needed}"
            )
        return selected, total

    def _record_broadcast(self, node, raw_hex, spent_utxos, from_addr):
        """Remove spent UTXOs and add newly created outputs for tracked addresses."""
        spent_set = {(u["txid"], u["vout"]) for u in spent_utxos}
        self.utxos[from_addr] = [
            u for u in self.utxos[from_addr] if (u["txid"], u["vout"]) not in spent_set
        ]
        decoded = node.decoderawtransaction(raw_hex)
        txid = decoded["txid"]
        for vout in decoded["vout"]:
            addr = vout["scriptPubKey"].get("address")
            if addr in self.utxos:
                self.utxos[addr].append({
                    "txid": txid,
                    "vout": vout["n"],
                    "amount": Decimal(str(vout["value"])),
                    "scriptPubKey": vout["scriptPubKey"]["hex"],
                    "height": node.getblockcount(),
                    "coinbase": False,
                })
        return txid

    def _make_prevtxs(self, from_addr, selected, key_field="amount"):
        key_info = self.keys[from_addr]
        prevtxs = []
        for u in selected:
            entry = {
                "txid": u["txid"],
                "vout": u["vout"],
                "scriptPubKey": u["scriptPubKey"],
                key_field: float(u["amount"]),
            }
            if key_field == "amount" and key_info["redeemScript"] is not None:
                entry["redeemScript"] = key_info["redeemScript"]
            prevtxs.append(entry)
        return prevtxs

    def _effective_fee(self, node, fee):
        """Ensure fee satisfies live mempoolminfee (e.g. after clearmempool() TrimToSize(0))."""
        info = node.getmempoolinfo()
        min_fee_rate = Decimal(str(info.get("mempoolminfee", "0.00001000")))
        # Typical 1-2 input Omni tx is ~250-350 vB; 0.5x kvB rate comfortably clears mempoolminfee
        # without compounding exponentially across repeated clearmempool() calls.
        return max(Decimal(str(fee)), (min_fee_rate * Decimal("0.5")).quantize(Decimal("0.00000001")))

    def send_btc(self, node, from_addr, outputs, fee=DEFAULT_FEE):
        """Send BTC from ``from_addr`` to ``outputs`` ({addr: amount}) with change."""
        eff_fee = self._effective_fee(node, fee)
        norm_outputs = {addr: Decimal(str(amt)) for addr, amt in outputs.items()}
        total_out = sum(norm_outputs.values(), Decimal("0"))
        selected, total_in = self._select_utxos(node, from_addr, total_out + eff_fee)

        inputs = [{"txid": u["txid"], "vout": u["vout"]} for u in selected]
        out_list = [{addr: float(amt)} for addr, amt in norm_outputs.items()]
        change = total_in - total_out - eff_fee
        if change >= DUST_LIMIT:
            out_list.append({from_addr: float(change)})

        raw = node.createrawtransaction(inputs, out_list)
        prevtxs = self._make_prevtxs(from_addr, selected, key_field="amount")
        signed = node.signrawtransactionwithkey(raw, [self.keys[from_addr]["wif"]], prevtxs)
        assert signed["complete"], f"Incomplete signature: {signed}"
        txid = node.sendrawtransaction(signed["hex"], 0)
        self._record_broadcast(node, signed["hex"], selected, from_addr)
        return txid

    def purchase_exodus(self, node, buyer_addr, btc_amount, fee=DEFAULT_FEE):
        """Send BTC from ``buyer_addr`` to MoneyMan to mint regtest MSC/TMSC."""
        return self.send_btc(
            node,
            buyer_addr,
            {MONEYMAN_REGTEST_ADDR: Decimal(str(btc_amount))},
            fee=fee,
        )

    def send_raw_omni(
        self,
        node,
        from_addr,
        payload_hex,
        reference_addr=None,
        reference_amount=None,
        fee=DEFAULT_FEE,
    ):
        """Build, sign, and broadcast a Class C Omni transaction."""
        eff_fee = self._effective_fee(node, fee)
        ref_amt = Decimal(str(reference_amount)) if reference_amount is not None else DUST_LIMIT
        min_needed = eff_fee + (ref_amt if reference_addr else Decimal("0"))
        selected, _ = self._select_utxos(node, from_addr, min_needed)

        inputs = [{"txid": u["txid"], "vout": u["vout"]} for u in selected]
        raw = node.createrawtransaction(inputs, [])
        raw = node.omni_createrawtx_opreturn(raw, payload_hex)
        if reference_addr:
            if reference_amount is not None:
                raw = node.omni_createrawtx_reference(raw, reference_addr, str(reference_amount))
            else:
                raw = node.omni_createrawtx_reference(raw, reference_addr)

        # Insert change at vout 0 so any Class C reference output remains the highest vout.
        prevtxs_change = self._make_prevtxs(from_addr, selected, key_field="value")
        raw = node.omni_createrawtx_change(raw, prevtxs_change, from_addr, float(eff_fee), 0)

        prevtxs_sign = self._make_prevtxs(from_addr, selected, key_field="amount")
        signed = node.signrawtransactionwithkey(raw, [self.keys[from_addr]["wif"]], prevtxs_sign)
        assert signed["complete"], f"Incomplete Omni tx signature: {signed}"
        txid = node.sendrawtransaction(signed["hex"], 0)
        self._record_broadcast(node, signed["hex"], selected, from_addr)
        return txid

    # --- High-level Omni transaction builders ---

    def send_issuance_fixed(
        self, node, from_addr, ecosystem, prop_type, prev_id, category, subcategory, name, url, data, amount
    ):
        payload = node.omni_createpayload_issuancefixed(
            ecosystem, prop_type, prev_id, category, subcategory, name, url, data, str(amount)
        )
        return self.send_raw_omni(node, from_addr, payload)

    def send_issuance_managed(
        self, node, from_addr, ecosystem, prop_type, prev_id, category, subcategory, name, url, data
    ):
        payload = node.omni_createpayload_issuancemanaged(
            ecosystem, prop_type, prev_id, category, subcategory, name, url, data
        )
        return self.send_raw_omni(node, from_addr, payload)

    def send_grant(self, node, from_addr, to_addr, prop_id, amount, memo=""):
        if memo:
            payload = node.omni_createpayload_grant(prop_id, str(amount), memo)
        else:
            payload = node.omni_createpayload_grant(prop_id, str(amount))
        return self.send_raw_omni(node, from_addr, payload, reference_addr=to_addr or None)

    def send_simple(self, node, from_addr, to_addr, prop_id, amount):
        payload = node.omni_createpayload_simplesend(prop_id, str(amount))
        return self.send_raw_omni(node, from_addr, payload, reference_addr=to_addr)

    def send_all(self, node, from_addr, to_addr, ecosystem):
        payload = node.omni_createpayload_sendall(ecosystem)
        return self.send_raw_omni(node, from_addr, payload, reference_addr=to_addr)

    def send_trade(self, node, from_addr, prop_for_sale, amount_for_sale, prop_desired, amount_desired):
        payload = node.omni_createpayload_trade(
            prop_for_sale, str(amount_for_sale), prop_desired, str(amount_desired)
        )
        return self.send_raw_omni(node, from_addr, payload)

    def send_dex_sell(
        self, node, from_addr, prop_for_sale, amount_for_sale, amount_desired, payment_window, min_accept_fee, action
    ):
        payload = node.omni_createpayload_dexsell(
            prop_for_sale, str(amount_for_sale), str(amount_desired), payment_window, str(min_accept_fee), action
        )
        return self.send_raw_omni(node, from_addr, payload)

    def send_dex_accept(self, node, from_addr, to_addr, prop_id, amount, fee=DEFAULT_FEE):
        payload = node.omni_createpayload_dexaccept(prop_id, str(amount))
        return self.send_raw_omni(node, from_addr, payload, reference_addr=to_addr, fee=fee)

    def send_sto(self, node, from_addr, prop_id, amount, distribution_prop=None):
        if distribution_prop is not None:
            payload = node.omni_createpayload_sto(prop_id, str(amount), distribution_prop)
        else:
            payload = node.omni_createpayload_sto(prop_id, str(amount))
        return self.send_raw_omni(node, from_addr, payload)

    def send_enable_freezing(self, node, from_addr, prop_id):
        payload = node.omni_createpayload_enablefreezing(prop_id)
        return self.send_raw_omni(node, from_addr, payload)

    def send_disable_freezing(self, node, from_addr, prop_id):
        payload = node.omni_createpayload_disablefreezing(prop_id)
        return self.send_raw_omni(node, from_addr, payload)

    def send_freeze(self, node, from_addr, to_addr, prop_id, amount):
        # Target address is encoded inside the payload; no reference output needed.
        payload = node.omni_createpayload_freeze(to_addr, prop_id, str(amount))
        return self.send_raw_omni(node, from_addr, payload)

    def send_unfreeze(self, node, from_addr, to_addr, prop_id, amount):
        # Target address is encoded inside the payload; no reference output needed.
        payload = node.omni_createpayload_unfreeze(to_addr, prop_id, str(amount))
        return self.send_raw_omni(node, from_addr, payload)

    def send_activation(self, node, from_addr, feature_id, activation_block, min_client_version):
        payload = encode_activation_payload(feature_id, activation_block, min_client_version)
        return self.send_raw_omni(node, from_addr, payload)

    def send_deactivation(self, node, from_addr, feature_id):
        payload = encode_deactivation_payload(feature_id)
        return self.send_raw_omni(node, from_addr, payload)

    def send_alert(self, node, from_addr, alert_type, expiry_value, alert_message):
        payload = encode_alert_payload(alert_type, expiry_value, alert_message)
        return self.send_raw_omni(node, from_addr, payload)
