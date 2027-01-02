#!/usr/bin/env python3
# Copyright (c) 2027 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""End-to-end regtest test for `mastercoin-output-assets` (one-way transparent
move from Omni Layer balances to Bitcoin UTXO-bound assets).

Exercises against a real `omnicored` regtest node (running WITHOUT `-txindex=1`
to confirm merkle-checked raw-block inclusion via `RpcChainView` + `parse_block`):

- Positive flow:
  * Deterministic unspendable P2SH lock derivation (`derive-lock`) cross-checked
    against an independent Python implementation.
  * Ordinary Class C Type-0 SimpleSend lock (both via `build-lock` +
    `signrawtransactionwithwallet` and via `omni_send`), 6-confirmation gate,
    mint (`build-mint` + `finalize-mint`), two transfers (`Alice -> Bob -> Carol`),
    and independent verification with a fresh stateless `verify` CLI process.
  * Assertions after mint and every transfer that `omni_getbalance` at the lock
    address equals the locked amount and that mint and transfer transactions are
    ignored by Omni (`omni_gettransaction` fails with `-5` and txids do not
    appear in `omni_listblocktransactions`).

- All required negative cases:
  1. Double lock claim: rejected by the minting CLI before broadcast, rejected
     after `omnicored` restart (and with a fresh local WAL via active-chain scan),
     and rejected by a stateless `verify` process when two valid mints are mined
     on chain while the canonical first valid mint remains valid.
  2. Unconfirmed lock (0-conf mempool, `--min-confirmations 0`, and `<6` confs),
     reorged-out transfer (`invalidateblock` + replacement empty blocks), and
     reorged-out lock (`invalidateblock` + replacement chain conflicting out the
     lock), tested for both initial minting and verification of an issued proof.
  3. Amount mismatch (higher and lower than locked amount), mismatched property
     ID, property 0, and non-fungible property rejection (both at minting CLI and
     against stateless `verify` with crafted on-chain commitments).
  4. Transfer spending a different UTXO than the current carrier (and a 2-input
     transfer with an extra input), mined on chain and rejected by `finalize-transfer`
     and stateless `verify`.
  5. Replaying a proof on another network: CLI refuses `main`, `test`, and
     `signet`; `verify` rejects mutated `network` or `genesis_hash` headers AND
     rejects a fully recomputed `test`-network proof mined on regtest using the
     shared `0xc4` P2SH Base58 version byte (both with `test` header and with a
     spoofed `regtest` header), plus malformed/version-2/trailing-byte/oversized
     proof files.
  6. Reuse after spend: previous owner's proof fails `verify` immediately (even
     once spent only in the mempool, and after confirmation), and a spent carrier
     cannot be transferred again.

If `MASTERCOIN_OUTPUT_ASSETS` is missing when `CI` is set, this test FAILS
instead of skipping so CI coverage can never silently disappear.
"""

import hashlib
import os
import shutil
import struct
import subprocess
import urllib.parse
from decimal import Decimal

from test_framework.address import byte_to_base58
from test_framework.script import hash160
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, assert_raises_rpc_error

EXODUS_CROWDSALE = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP"
TESTNET_GENESIS_HEX = "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943"
PROOF_MAGIC = b"MCOAPRF\x00"
MCOA_MARKER = b"MCOA"


def lp_bytes(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def compact_size(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def py_derive_lock_p2sh(network_tag: str, genesis_hex: str, property_id: int, owner_spk: bytes):
    pre = (
        b"Mastercoin/one-way/v1/lock"
        + lp_bytes(network_tag.encode("ascii"))
        + lp_bytes(bytes.fromhex(genesis_hex))
        + lp_bytes(struct.pack(">I", property_id))
        + lp_bytes(owner_spk)
    )
    tag_hash = hashlib.sha256(pre).digest()
    redeem_script = b"\x6a\x20" + tag_hash
    sh = hash160(redeem_script)
    lock_spk = b"\xa9\x14" + sh + b"\x87"
    ver = 0x05 if network_tag == "main" else 0xC4
    lock_addr = byte_to_base58(sh, ver)
    return redeem_script, lock_spk, lock_addr


def py_compute_mint_commitment(
    network_tag: str,
    genesis_hex: str,
    lock_txid_hex: str,
    lock_vout: int,
    property_id: int,
    amount_atomic: int,
    carrier_sats: int,
    carrier_spk: bytes,
) -> bytes:
    pre = (
        b"Mastercoin/one-way/v1/commitment"
        + lp_bytes(b"\x01")
        + lp_bytes(b"\x01")
        + lp_bytes(network_tag.encode("ascii"))
        + lp_bytes(bytes.fromhex(genesis_hex))
        + lp_bytes(bytes.fromhex(lock_txid_hex))
        + lp_bytes(struct.pack(">I", lock_vout))
        + lp_bytes(struct.pack(">I", property_id))
        + lp_bytes(struct.pack(">Q", amount_atomic))
        + lp_bytes(struct.pack(">I", 0))
        + lp_bytes(struct.pack(">Q", carrier_sats))
        + lp_bytes(carrier_spk)
    )
    return hashlib.sha256(pre).digest()


def py_compute_transfer_commitment(
    network_tag: str,
    genesis_hex: str,
    lock_txid_hex: str,
    lock_vout: int,
    property_id: int,
    amount_atomic: int,
    carrier_sats: int,
    carrier_spk: bytes,
    prev_commitment: bytes,
    prev_carrier_txid_hex: str,
    prev_carrier_vout: int,
) -> bytes:
    pre = (
        b"Mastercoin/one-way/v1/commitment"
        + lp_bytes(b"\x01")
        + lp_bytes(b"\x02")
        + lp_bytes(network_tag.encode("ascii"))
        + lp_bytes(bytes.fromhex(genesis_hex))
        + lp_bytes(bytes.fromhex(lock_txid_hex))
        + lp_bytes(struct.pack(">I", lock_vout))
        + lp_bytes(struct.pack(">I", property_id))
        + lp_bytes(struct.pack(">Q", amount_atomic))
        + lp_bytes(struct.pack(">I", 0))
        + lp_bytes(struct.pack(">Q", carrier_sats))
        + lp_bytes(carrier_spk)
        + lp_bytes(prev_commitment)
        + lp_bytes(bytes.fromhex(prev_carrier_txid_hex))
        + lp_bytes(struct.pack(">I", prev_carrier_vout))
    )
    return hashlib.sha256(pre).digest()


def py_encode_proof(
    *,
    version: int,
    network_tag: str,
    genesis_hex: str,
    lock_txid_hex: str,
    lock_vout: int,
    lock_height: int,
    lock_bhash_hex: str,
    property_id: int,
    amount_atomic: int,
    initial_owner_spk: bytes,
    steps: list,
) -> bytes:
    net_b = network_tag.encode("ascii")
    out = bytearray()
    out += PROOF_MAGIC
    out.append(version)
    out += compact_size(len(net_b)) + net_b
    out += bytes.fromhex(genesis_hex)
    out += bytes.fromhex(lock_txid_hex) + struct.pack(">I", lock_vout)
    out += struct.pack(">I", lock_height)
    out += bytes.fromhex(lock_bhash_hex)
    out += struct.pack(">I", property_id)
    out += struct.pack(">Q", amount_atomic)
    out += compact_size(len(initial_owner_spk)) + initial_owner_spk
    out += compact_size(len(steps))
    for st in steps:
        out.append(st["step_type"])
        out += bytes.fromhex(st["txid_hex"])
        out += struct.pack(">I", st["block_height"])
        out += bytes.fromhex(st["block_hash_hex"])
        out += bytes.fromhex(st["carrier_txid_hex"]) + struct.pack(">I", st["carrier_vout"])
        out += struct.pack(">Q", st["carrier_sats"])
        out += compact_size(len(st["carrier_spk"])) + st["carrier_spk"]
        out += st["commitment"]
    return bytes(out)


class OmniOutputAssetsE2ETest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # Deliberately omit -txindex=1 to verify merkle-checked raw-block
        # scanning without txindex.
        self.extra_args = [[]]

    def _resolve_cli_binary(self):
        cand = os.environ.get("MASTERCOIN_OUTPUT_ASSETS", "mastercoin-output-assets")
        found = shutil.which(cand)
        if found:
            return found
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return os.path.abspath(cand)
        return None

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        if self._resolve_cli_binary() is None:
            build_cmd = (
                "cargo build --release --manifest-path rust/Cargo.toml "
                "-p mastercoin-output-assets --bin mastercoin-output-assets"
            )
            if os.environ.get("CI"):
                raise AssertionError(
                    "mastercoin-output-assets binary missing in CI "
                    "(set MASTERCOIN_OUTPUT_ASSETS); build with: " + build_cmd
                )
            raise SkipTest(
                "mastercoin-output-assets binary not found; build with: " + build_cmd
            )

    def rpc_args(self):
        node = self.nodes[0]
        parsed = urllib.parse.urlparse(node.url)
        cookie_path = os.path.join(node.datadir, node.chain, ".cookie")
        return [
            "--rpc-url",
            f"{parsed.hostname}:{parsed.port}",
            "--rpc-cookie-file",
            cookie_path,
        ]

    def run_cli(self, subcmd: str, *extra_args, expect_ok: bool = True):
        cmd = [self.cli_bin, subcmd, *self.rpc_args(), *extra_args]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if expect_ok and proc.returncode != 0:
            raise AssertionError(
                f"CLI {subcmd} failed unexpectedly (rc={proc.returncode}):\n"
                f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
            )
        if not expect_ok and proc.returncode == 0:
            raise AssertionError(
                f"CLI {subcmd} succeeded unexpectedly when failure was required:\n"
                f"stdout: {proc.stdout}"
            )
        kv = {}
        if expect_ok:
            for line in proc.stdout.strip().splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k] = v
        return kv, proc.stderr.strip()

    def run_cli_no_rpc(self, subcmd: str, *extra_args, expect_ok: bool = True):
        cmd = [self.cli_bin, subcmd, *extra_args]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if expect_ok and proc.returncode != 0:
            raise AssertionError(f"CLI {subcmd} failed: {proc.stderr}")
        if not expect_ok and proc.returncode == 0:
            raise AssertionError(f"CLI {subcmd} unexpectedly succeeded: {proc.stdout}")
        kv = {}
        if expect_ok:
            for line in proc.stdout.strip().splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k] = v
        return kv, proc.stderr.strip()

    def sign_and_send(self, unsigned_hex: str) -> tuple[str, str]:
        node = self.nodes[0]
        signed = node.signrawtransactionwithwallet(unsigned_hex)
        assert_equal(signed["complete"], True)
        signed_hex = signed["hex"]
        txid = node.sendrawtransaction(signed_hex)
        return txid, signed_hex

    def mine_blocks(self, count: int = 1):
        node = self.nodes[0]
        hashes = self.generatetoaddress(node, count, self.coinbase_addr)
        node.syncwithvalidationinterfacequeue()
        return hashes

    def alloc_isolated_utxo(self, owner_addr: str, sats: int = 200_000) -> tuple[str, int, int]:
        """Create and lock an isolated P2WPKH UTXO so wallet auto-coin-selection
        never touches it."""
        node = self.nodes[0]
        btc_val = Decimal(sats) / Decimal(100_000_000)
        txid = node.sendtoaddress(owner_addr, btc_val)
        self.mine_blocks(1)
        wtx = node.gettransaction(txid)
        decoded = node.decoderawtransaction(wtx["hex"])
        for out in decoded["vout"]:
            if out["scriptPubKey"].get("address") == owner_addr:
                vout = out["n"]
                out_sats = int((Decimal(str(out["value"])) * Decimal(100_000_000)).to_integral_value())
                assert_equal(out_sats, sats)
                node.lockunspent(False, [{"txid": txid, "vout": vout}])
                return txid, vout, out_sats
        raise AssertionError(f"output for {owner_addr} not found in {txid}")

    def assert_not_omni_tx(self, txid: str, block_height: int):
        node = self.nodes[0]
        assert_raises_rpc_error(-5, None, node.omni_gettransaction, txid)
        block_omni_txs = node.omni_listblocktransactions(block_height)
        if txid in block_omni_txs:
            raise AssertionError(
                f"MCOA transaction {txid} was unexpectedly indexed as an Omni transaction"
            )

    def assert_locked_balance(self, lock_addr: str, prop_id: int, expected_str: str):
        bal = self.nodes[0].omni_getbalance(lock_addr, prop_id)["balance"]
        assert_equal(str(bal), expected_str)

    def spk_bytes(self, addr: str) -> bytes:
        info = self.nodes[0].getaddressinfo(addr)
        return bytes.fromhex(info["scriptPubKey"])

    def run_test(self):
        self.cli_bin = self._resolve_cli_binary()
        node = self.nodes[0]

        self.coinbase_addr = node.getnewaddress(address_type="bech32")
        self.mine_blocks(120)
        genesis_hex = node.getblockhash(0)

        # Obtain MSC (property 1) via the regtest Exodus crowdsale and move MSC +
        # a dedicated BTC UTXO onto a clean P2WPKH `sender_addr`.
        node.sendtoaddress(EXODUS_CROWDSALE, Decimal("5"))
        self.mine_blocks(1)
        holders = node.omni_getallbalancesforid(1)
        crowdsale_buyer = next(
            h["address"] for h in holders if Decimal(h["balance"]) >= Decimal("10")
        )

        sender_addr = node.getnewaddress(address_type="bech32")
        alice_addr = node.getnewaddress(address_type="bech32")
        bob_addr = node.getnewaddress(address_type="bech32")
        carol_addr = node.getnewaddress(address_type="bech32")
        eve_addr = node.getnewaddress(address_type="bech32")
        change_addr = node.getnewaddress(address_type="bech32")

        alice_spk = self.spk_bytes(alice_addr)
        bob_spk = self.spk_bytes(bob_addr)
        carol_spk = self.spk_bytes(carol_addr)
        eve_spk = self.spk_bytes(eve_addr)

        node.omni_send(crowdsale_buyer, sender_addr, 1, "10.00000000")
        # Issue a second fungible divisible property and a non-fungible property (type 5).
        prop2_txid = node.omni_sendissuancefixed(
            crowdsale_buyer, 1, 2, 0, "", "", "SECONDPROP", "", "", "1000"
        )
        nft_txid = node.omni_sendissuancemanaged(
            crowdsale_buyer, 1, 5, 0, "", "", "NFTPROP", "", ""
        )
        self.mine_blocks(1)
        prop2_id = node.omni_gettransaction(prop2_txid)["propertyid"]
        nft_id = node.omni_gettransaction(nft_txid)["propertyid"]
        assert_equal(node.omni_getproperty(nft_id)["non-fungibletoken"], True)

        # Pre-allocate isolated BTC funding UTXOs so wallet coin selection stays clean.
        sender_lock1_utxo = self.alloc_isolated_utxo(sender_addr, 250_000)
        mint1_fund_utxo = self.alloc_isolated_utxo(change_addr, 200_000)
        dup_mint_fund_utxo = self.alloc_isolated_utxo(change_addr, 200_000)
        mint2_fund_utxo = self.alloc_isolated_utxo(change_addr, 200_000)
        bad_amt_hi_utxo = self.alloc_isolated_utxo(change_addr, 200_000)
        bad_amt_lo_utxo = self.alloc_isolated_utxo(change_addr, 200_000)
        bad_prop_utxo = self.alloc_isolated_utxo(change_addr, 200_000)
        wrong_xfer_utxo = self.alloc_isolated_utxo(alice_addr, 60_000)
        extra_in_utxo_a = self.alloc_isolated_utxo(alice_addr, 60_000)
        extra_in_utxo_b = self.alloc_isolated_utxo(alice_addr, 60_000)
        foreign_mint_utxo = self.alloc_isolated_utxo(change_addr, 200_000)

        # =====================================================================
        # 1. POSITIVE FLOW: Lock -> 6 confs -> Mint -> Alice -> Bob -> Carol
        # =====================================================================
        self.log.info("1. Positive flow: derive-lock, build-lock, mint, Alice -> Bob -> Carol, stateless verify")
        derived, _ = self.run_cli(
            "derive-lock",
            "--property-id",
            "1",
            "--owner-address",
            alice_addr,
        )
        py_redeem, py_lock_spk, py_lock_addr = py_derive_lock_p2sh(
            "regtest", genesis_hex, 1, alice_spk
        )
        assert_equal(derived["network"], "regtest")
        assert_equal(derived["genesis_hash"], genesis_hex)
        assert_equal(derived["redeem_script"], py_redeem.hex())
        assert_equal(derived["lock_script_pubkey"], py_lock_spk.hex())
        assert_equal(derived["lock_address"], py_lock_addr)
        lock1_addr = derived["lock_address"]

        LOCK1_AMOUNT = 250_000_000  # 2.50000000 MSC
        built_lock, _ = self.run_cli(
            "build-lock",
            "--property-id",
            "1",
            "--amount-atomic",
            str(LOCK1_AMOUNT),
            "--owner-address",
            alice_addr,
            "--sender-utxo",
            f"{sender_lock1_utxo[0]}:{sender_lock1_utxo[1]}:{sender_lock1_utxo[2]}:p2wpkh",
            "--change-address",
            sender_addr,
        )
        assert_equal(built_lock["lock_address"], lock1_addr)
        lock1_vout = int(built_lock["lock_vout"])
        lock1_txid, _ = self.sign_and_send(built_lock["unsigned_tx_hex"])
        lock1_outpoint = f"{lock1_txid}:{lock1_vout}"

        # Confirm 6 blocks (DEFAULT_MIN_CONFIRMATIONS = 6).
        lock1_blocks = self.mine_blocks(6)
        lock1_bhash = lock1_blocks[0]
        lock1_height = node.getblock(lock1_bhash)["height"]
        assert_equal(node.omni_gettransaction(lock1_txid)["valid"], True)
        self.assert_locked_balance(lock1_addr, 1, "2.50000000")

        wal_main = os.path.join(self.options.tmpdir, "mint_claims.wal")
        alice_proof_path = os.path.join(self.options.tmpdir, "alice.proof")
        bob_proof_path = os.path.join(self.options.tmpdir, "bob.proof")
        carol_proof_path = os.path.join(self.options.tmpdir, "carol.proof")

        built_mint, _ = self.run_cli(
            "build-mint",
            "--state",
            wal_main,
            "--lock-outpoint",
            lock1_outpoint,
            "--property-id",
            "1",
            "--amount-atomic",
            str(LOCK1_AMOUNT),
            "--owner-address",
            alice_addr,
            "--funding-utxo",
            f"{mint1_fund_utxo[0]}:{mint1_fund_utxo[1]}:{mint1_fund_utxo[2]}",
            "--change-address",
            change_addr,
            "--carrier-sats",
            "50000",
            "--fee-sats",
            "1000",
        )
        mint1_txid, mint1_signed_hex = self.sign_and_send(built_mint["unsigned_tx_hex"])
        mint1_bhash = self.mine_blocks(1)[0]
        mint1_height = node.getblock(mint1_bhash)["height"]
        node.lockunspent(False, [{"txid": mint1_txid, "vout": 0}])

        fin_mint, _ = self.run_cli(
            "finalize-mint",
            "--lock-outpoint",
            lock1_outpoint,
            "--property-id",
            "1",
            "--amount-atomic",
            str(LOCK1_AMOUNT),
            "--owner-address",
            alice_addr,
            "--signed-tx-hex",
            mint1_signed_hex,
            "--mint-block-height",
            str(mint1_height),
            "--proof-out",
            alice_proof_path,
        )
        assert_equal(fin_mint["mint_txid"], mint1_txid)
        self.assert_not_omni_tx(mint1_txid, mint1_height)
        self.assert_locked_balance(lock1_addr, 1, "2.50000000")

        v_alice, _ = self.run_cli("verify", "--proof", alice_proof_path)
        assert_equal(v_alice["verified"], "true")
        assert_equal(v_alice["steps"], "1")
        assert_equal(v_alice["current_owner_address"], alice_addr)
        assert_equal(v_alice["amount_atomic"], str(LOCK1_AMOUNT))

        # Transfer 1: Alice -> Bob
        built_xfer1, _ = self.run_cli(
            "build-transfer",
            "--proof",
            alice_proof_path,
            "--to-address",
            bob_addr,
            "--fee-sats",
            "500",
        )
        xfer1_txid, xfer1_signed_hex = self.sign_and_send(built_xfer1["unsigned_tx_hex"])

        # Negative Case 6a (mempool spend): before mining xfer1, Alice's proof
        # MUST already fail `verify` (`gettxout` includes mempool spends) and
        # cannot build another transfer!
        _, err_mempool = self.run_cli("verify", "--proof", alice_proof_path, expect_ok=False)
        assert "already spent" in err_mempool, err_mempool
        self.run_cli(
            "build-transfer",
            "--proof",
            alice_proof_path,
            "--to-address",
            eve_addr,
            expect_ok=False,
        )

        xfer1_bhash = self.mine_blocks(1)[0]
        xfer1_height = node.getblock(xfer1_bhash)["height"]
        node.lockunspent(False, [{"txid": xfer1_txid, "vout": 0}])

        self.run_cli(
            "finalize-transfer",
            "--proof",
            alice_proof_path,
            "--signed-tx-hex",
            xfer1_signed_hex,
            "--transfer-block-height",
            str(xfer1_height),
            "--proof-out",
            bob_proof_path,
        )
        self.assert_not_omni_tx(xfer1_txid, xfer1_height)
        self.assert_locked_balance(lock1_addr, 1, "2.50000000")

        v_bob, _ = self.run_cli("verify", "--proof", bob_proof_path)
        assert_equal(v_bob["verified"], "true")
        assert_equal(v_bob["steps"], "2")
        assert_equal(v_bob["current_owner_address"], bob_addr)
        assert_equal(v_bob["current_carrier_sats"], "49500")

        # Transfer 2: Bob -> Carol
        built_xfer2, _ = self.run_cli(
            "build-transfer",
            "--proof",
            bob_proof_path,
            "--to-address",
            carol_addr,
            "--fee-sats",
            "500",
        )
        xfer2_txid, xfer2_signed_hex = self.sign_and_send(built_xfer2["unsigned_tx_hex"])
        xfer2_bhash = self.mine_blocks(1)[0]
        xfer2_height = node.getblock(xfer2_bhash)["height"]
        node.lockunspent(False, [{"txid": xfer2_txid, "vout": 0}])

        self.run_cli(
            "finalize-transfer",
            "--proof",
            bob_proof_path,
            "--signed-tx-hex",
            xfer2_signed_hex,
            "--transfer-block-height",
            str(xfer2_height),
            "--proof-out",
            carol_proof_path,
        )
        self.assert_not_omni_tx(xfer2_txid, xfer2_height)
        self.assert_locked_balance(lock1_addr, 1, "2.50000000")

        # Fresh independent verifier process checks Carol's 3-step proof chain:
        inspected_carol, _ = self.run_cli_no_rpc("inspect-proof", "--proof", carol_proof_path)
        assert_equal(inspected_carol["current_owner_address"], carol_addr)
        assert_equal(self.spk_bytes(inspected_carol["current_owner_address"]), carol_spk)
        v_carol, _ = self.run_cli("verify", "--proof", carol_proof_path)
        assert_equal(v_carol["verified"], "true")
        assert_equal(v_carol["steps"], "3")
        assert_equal(v_carol["current_owner_address"], carol_addr)
        assert_equal(v_carol["current_carrier_sats"], "49000")
        assert_equal(v_carol["amount_atomic"], str(LOCK1_AMOUNT))

        # Also confirm an `omni_send`-produced lock works identically:
        derived_p2, _ = self.run_cli(
            "derive-lock",
            "--property-id",
            str(prop2_id),
            "--owner-address",
            alice_addr,
        )
        omni_send_txid = node.omni_send(
            crowdsale_buyer, derived_p2["lock_address"], prop2_id, "12.50000000"
        )
        self.mine_blocks(6)
        dec_omni_send = node.decoderawtransaction(node.gettransaction(omni_send_txid)["hex"])
        omni_send_vout = next(
            o["n"]
            for o in dec_omni_send["vout"]
            if o["scriptPubKey"].get("address") == derived_p2["lock_address"]
        )
        p2_mint, _ = self.run_cli(
            "build-mint",
            "--state",
            wal_main,
            "--lock-outpoint",
            f"{omni_send_txid}:{omni_send_vout}",
            "--property-id",
            str(prop2_id),
            "--amount-atomic",
            "1250000000",
            "--owner-address",
            alice_addr,
            "--funding-utxo",
            f"{mint2_fund_utxo[0]}:{mint2_fund_utxo[1]}:{mint2_fund_utxo[2]}",
            "--change-address",
            change_addr,
        )
        p2_mint_txid, p2_mint_hex = self.sign_and_send(p2_mint["unsigned_tx_hex"])
        p2_mint_bhash = self.mine_blocks(1)[0]
        p2_mint_height = node.getblock(p2_mint_bhash)["height"]
        node.lockunspent(False, [{"txid": p2_mint_txid, "vout": 0}])
        p2_proof_path = os.path.join(self.options.tmpdir, "prop2.proof")
        self.run_cli(
            "finalize-mint",
            "--lock-outpoint",
            f"{omni_send_txid}:{omni_send_vout}",
            "--property-id",
            str(prop2_id),
            "--amount-atomic",
            "1250000000",
            "--owner-address",
            alice_addr,
            "--signed-tx-hex",
            p2_mint_hex,
            "--mint-block-height",
            str(p2_mint_height),
            "--proof-out",
            p2_proof_path,
        )
        v_p2, _ = self.run_cli("verify", "--proof", p2_proof_path)
        assert_equal(v_p2["verified"], "true")

        # =====================================================================
        # NEGATIVE CASE 6: Reuse after spend (post-confirmation)
        # =====================================================================
        self.log.info("Negative 6: old proofs fail verification and spent carriers cannot transfer again")
        for stale_proof in (alice_proof_path, bob_proof_path):
            _, err_stale = self.run_cli("verify", "--proof", stale_proof, expect_ok=False)
            assert "already spent" in err_stale, err_stale
            _, err_xfer_stale = self.run_cli(
                "build-transfer",
                "--proof",
                stale_proof,
                "--to-address",
                eve_addr,
                expect_ok=False,
            )
            assert "already spent" in err_xfer_stale, err_xfer_stale

        # Even a manually crafted raw double-spend of Bob's spent carrier is rejected by consensus:
        bob_double_commit = py_compute_transfer_commitment(
            "regtest",
            genesis_hex,
            lock1_txid,
            lock1_vout,
            1,
            LOCK1_AMOUNT,
            49_000,
            eve_spk,
            bytes.fromhex(v_bob["current_commitment"]),
            xfer1_txid,
            0,
        )
        raw_double = node.createrawtransaction(
            [{"txid": xfer1_txid, "vout": 0}],
            [
                {eve_addr: Decimal("0.00049000")},
                {"data": (MCOA_MARKER + b"\x01" + bob_double_commit).hex()},
            ],
        )
        signed_double = node.signrawtransactionwithwallet(
            raw_double,
            [
                {
                    "txid": xfer1_txid,
                    "vout": 0,
                    "scriptPubKey": bob_spk.hex(),
                    "amount": Decimal("0.00049500"),
                }
            ],
        )
        assert_equal(signed_double["complete"], True)
        assert_raises_rpc_error(-25, None, node.sendrawtransaction, signed_double["hex"])

        # =====================================================================
        # NEGATIVE CASE 1: Double lock claim (CLI, after restart, and both on chain)
        # =====================================================================
        self.log.info("Negative 1: double lock claim rejected by CLI, after restart, and by stateless verifier")
        _, err_dup_cli = self.run_cli(
            "build-mint",
            "--state",
            wal_main,
            "--lock-outpoint",
            lock1_outpoint,
            "--property-id",
            "1",
            "--amount-atomic",
            str(LOCK1_AMOUNT),
            "--owner-address",
            alice_addr,
            "--funding-utxo",
            f"{dup_mint_fund_utxo[0]}:{dup_mint_fund_utxo[1]}:{dup_mint_fund_utxo[2]}",
            "--change-address",
            change_addr,
            "--carrier-sats",
            "45000",
            expect_ok=False,
        )
        assert "already been claimed" in err_dup_cli, err_dup_cli

        # Restart omnicored and re-test both persisted WAL and fresh WAL!
        self.restart_node(0)
        node = self.nodes[0]
        # Re-lock active UTXOs in the wallet's in-memory lock table after node restart.
        for u in (
            dup_mint_fund_utxo,
            bad_amt_hi_utxo,
            bad_amt_lo_utxo,
            bad_prop_utxo,
            wrong_xfer_utxo,
            extra_in_utxo_a,
            extra_in_utxo_b,
            foreign_mint_utxo,
            (xfer2_txid, 0, 49_000),
            (p2_mint_txid, 0, 50_000),
        ):
            node.lockunspent(False, [{"txid": u[0], "vout": u[1]}])

        _, err_dup_restart = self.run_cli(
            "build-mint",
            "--state",
            wal_main,
            "--lock-outpoint",
            lock1_outpoint,
            "--property-id",
            "1",
            "--amount-atomic",
            str(LOCK1_AMOUNT),
            "--owner-address",
            alice_addr,
            "--funding-utxo",
            f"{dup_mint_fund_utxo[0]}:{dup_mint_fund_utxo[1]}:{dup_mint_fund_utxo[2]}",
            "--change-address",
            change_addr,
            "--carrier-sats",
            "45000",
            expect_ok=False,
        )
        assert "already been claimed" in err_dup_restart, err_dup_restart

        fresh_wal = os.path.join(self.options.tmpdir, "fresh_claims.wal")
        _, err_dup_onchain_precheck = self.run_cli(
            "build-mint",
            "--state",
            fresh_wal,
            "--lock-outpoint",
            lock1_outpoint,
            "--property-id",
            "1",
            "--amount-atomic",
            str(LOCK1_AMOUNT),
            "--owner-address",
            alice_addr,
            "--funding-utxo",
            f"{dup_mint_fund_utxo[0]}:{dup_mint_fund_utxo[1]}:{dup_mint_fund_utxo[2]}",
            "--change-address",
            change_addr,
            "--carrier-sats",
            "45000",
            expect_ok=False,
        )
        assert "duplicate lock claim" in err_dup_onchain_precheck, err_dup_onchain_precheck

        # Mine a second syntactically+cryptographically valid mint on chain for lock1:
        dup_commit = py_compute_mint_commitment(
            "regtest",
            genesis_hex,
            lock1_txid,
            lock1_vout,
            1,
            LOCK1_AMOUNT,
            45_000,
            alice_spk,
        )
        dup_raw = node.createrawtransaction(
            [{"txid": dup_mint_fund_utxo[0], "vout": dup_mint_fund_utxo[1]}],
            [
                {alice_addr: Decimal("0.00045000")},
                {"data": (MCOA_MARKER + b"\x01" + dup_commit).hex()},
                {change_addr: Decimal("0.00154000")},
            ],
        )
        dup_txid, _ = self.sign_and_send(dup_raw)
        dup_bhash = self.mine_blocks(1)[0]
        dup_height = node.getblock(dup_bhash)["height"]
        node.lockunspent(False, [{"txid": dup_txid, "vout": 0}])

        dup_proof_bytes = py_encode_proof(
            version=1,
            network_tag="regtest",
            genesis_hex=genesis_hex,
            lock_txid_hex=lock1_txid,
            lock_vout=lock1_vout,
            lock_height=lock1_height,
            lock_bhash_hex=lock1_bhash,
            property_id=1,
            amount_atomic=LOCK1_AMOUNT,
            initial_owner_spk=alice_spk,
            steps=[
                {
                    "step_type": 1,
                    "txid_hex": dup_txid,
                    "block_height": dup_height,
                    "block_hash_hex": dup_bhash,
                    "carrier_txid_hex": dup_txid,
                    "carrier_vout": 0,
                    "carrier_sats": 45_000,
                    "carrier_spk": alice_spk,
                    "commitment": dup_commit,
                }
            ],
        )
        dup_proof_path = os.path.join(self.options.tmpdir, "dup_second_mint.proof")
        with open(dup_proof_path, "wb") as f:
            f.write(dup_proof_bytes)

        # Independent stateless `verify` rejects the second mint...
        _, err_dup_verify = self.run_cli("verify", "--proof", dup_proof_path, expect_ok=False)
        assert "duplicate lock claim" in err_dup_verify, err_dup_verify

        # ...and the later duplicate MUST NOT invalidate Carol's proof descending from the first mint!
        v_carol_still, _ = self.run_cli("verify", "--proof", carol_proof_path)
        assert_equal(v_carol_still["verified"], "true")

        # Bounded scan check: exceeding `--max-scan-blocks` fails closed!
        _, err_bound = self.run_cli(
            "verify",
            "--proof",
            carol_proof_path,
            "--max-scan-blocks",
            "2",
            expect_ok=False,
        )
        assert "exceeds max_scan_blocks" in err_bound, err_bound

        # =====================================================================
        # NEGATIVE CASE 3: Amount mismatch (higher & lower), wrong property, prop 0, NFT
        # =====================================================================
        self.log.info("Negative 3: amount higher/lower, wrong property ID, property 0, and non-fungible rejection")
        self.run_cli(
            "derive-lock",
            "--property-id",
            "0",
            "--owner-address",
            alice_addr,
            expect_ok=False,
        )
        _, err_nft = self.run_cli(
            "build-lock",
            "--property-id",
            str(nft_id),
            "--amount-atomic",
            "1",
            "--owner-address",
            alice_addr,
            "--sender-utxo",
            f"{bad_prop_utxo[0]}:{bad_prop_utxo[1]}:{bad_prop_utxo[2]}:p2wpkh",
            "--change-address",
            change_addr,
            expect_ok=False,
        )
        assert "non-fungible" in err_nft, err_nft

        for label, claimed_prop, claimed_amt, utxo in (
            ("higher", 1, LOCK1_AMOUNT + 1, bad_amt_hi_utxo),
            ("lower", 1, LOCK1_AMOUNT - 1, bad_amt_lo_utxo),
            ("wrong_prop", prop2_id, LOCK1_AMOUNT, bad_prop_utxo),
        ):
            # Rejected by minting CLI:
            self.run_cli(
                "build-mint",
                "--state",
                fresh_wal,
                "--lock-outpoint",
                lock1_outpoint,
                "--property-id",
                str(claimed_prop),
                "--amount-atomic",
                str(claimed_amt),
                "--owner-address",
                alice_addr,
                "--funding-utxo",
                f"{utxo[0]}:{utxo[1]}:{utxo[2]}",
                "--change-address",
                change_addr,
                expect_ok=False,
            )
            # Crafted on-chain mint + candidate proof ALSO rejected by stateless `verify`:
            bad_c = py_compute_mint_commitment(
                "regtest",
                genesis_hex,
                lock1_txid,
                lock1_vout,
                claimed_prop,
                claimed_amt,
                40_000,
                alice_spk,
            )
            bad_raw = node.createrawtransaction(
                [{"txid": utxo[0], "vout": utxo[1]}],
                [
                    {alice_addr: Decimal("0.00040000")},
                    {"data": (MCOA_MARKER + b"\x01" + bad_c).hex()},
                    {change_addr: Decimal("0.00159000")},
                ],
            )
            bad_txid, _ = self.sign_and_send(bad_raw)
            bad_bhash = self.mine_blocks(1)[0]
            bad_height = node.getblock(bad_bhash)["height"]
            node.lockunspent(False, [{"txid": bad_txid, "vout": 0}])
            bad_proof_path = os.path.join(self.options.tmpdir, f"bad_{label}.proof")
            with open(bad_proof_path, "wb") as f:
                f.write(
                    py_encode_proof(
                        version=1,
                        network_tag="regtest",
                        genesis_hex=genesis_hex,
                        lock_txid_hex=lock1_txid,
                        lock_vout=lock1_vout,
                        lock_height=lock1_height,
                        lock_bhash_hex=lock1_bhash,
                        property_id=claimed_prop,
                        amount_atomic=claimed_amt,
                        initial_owner_spk=alice_spk,
                        steps=[
                            {
                                "step_type": 1,
                                "txid_hex": bad_txid,
                                "block_height": bad_height,
                                "block_hash_hex": bad_bhash,
                                "carrier_txid_hex": bad_txid,
                                "carrier_vout": 0,
                                "carrier_sats": 40_000,
                                "carrier_spk": alice_spk,
                                "commitment": bad_c,
                            }
                        ],
                    )
                )
            self.run_cli("verify", "--proof", bad_proof_path, expect_ok=False)

        # =====================================================================
        # NEGATIVE CASE 4: Transfer spending a different UTXO (+ extra input)
        # =====================================================================
        self.log.info("Negative 4: transfer spending a non-carrier UTXO or extra input rejected")
        carol_commit_bytes = bytes.fromhex(v_carol["current_commitment"])
        wrong_in_commit = py_compute_transfer_commitment(
            "regtest",
            genesis_hex,
            lock1_txid,
            lock1_vout,
            1,
            LOCK1_AMOUNT,
            48_500,
            eve_spk,
            carol_commit_bytes,
            xfer2_txid,
            0,
        )
        wrong_in_raw = node.createrawtransaction(
            [{"txid": wrong_xfer_utxo[0], "vout": wrong_xfer_utxo[1]}],
            [
                {eve_addr: Decimal("0.00048500")},
                {"data": (MCOA_MARKER + b"\x01" + wrong_in_commit).hex()},
            ],
        )
        wrong_in_txid, wrong_in_signed = self.sign_and_send(wrong_in_raw)
        wrong_in_bhash = self.mine_blocks(1)[0]
        wrong_in_height = node.getblock(wrong_in_bhash)["height"]
        node.lockunspent(False, [{"txid": wrong_in_txid, "vout": 0}])

        _, err_fin_wrong = self.run_cli(
            "finalize-transfer",
            "--proof",
            carol_proof_path,
            "--signed-tx-hex",
            wrong_in_signed,
            "--transfer-block-height",
            str(wrong_in_height),
            "--proof-out",
            os.path.join(self.options.tmpdir, "never.proof"),
            expect_ok=False,
        )
        assert "instead of current carrier" in err_fin_wrong, err_fin_wrong

        with open(carol_proof_path, "rb") as f:
            carol_raw_bytes = bytearray(f.read())
        # Append the bogus 4th step onto carol.proof's step list and verify `verify` rejects it:
        step_count_offset = (
            len(PROOF_MAGIC)
            + 1
            + 1
            + len(b"regtest")
            + 32
            + 36
            + 4
            + 32
            + 4
            + 8
            + 1
            + 22
        )
        assert_equal(carol_raw_bytes[step_count_offset], 3)
        forged_wrong_utxo = bytearray(carol_raw_bytes)
        forged_wrong_utxo[step_count_offset] = 4
        forged_wrong_utxo += (
            bytes([2])
            + bytes.fromhex(wrong_in_txid)
            + struct.pack(">I", wrong_in_height)
            + bytes.fromhex(wrong_in_bhash)
            + bytes.fromhex(wrong_in_txid)
            + struct.pack(">I", 0)
            + struct.pack(">Q", 48_500)
            + compact_size(len(eve_spk))
            + eve_spk
            + wrong_in_commit
        )
        wrong_utxo_proof_path = os.path.join(self.options.tmpdir, "wrong_utxo_xfer.proof")
        with open(wrong_utxo_proof_path, "wb") as f:
            f.write(forged_wrong_utxo)
        _, err_v_wrong = self.run_cli("verify", "--proof", wrong_utxo_proof_path, expect_ok=False)
        assert "instead of current carrier" in err_v_wrong, err_v_wrong

        # 2-input transfer (extra input) also rejected:
        extra_in_raw = node.createrawtransaction(
            [
                {"txid": extra_in_utxo_a[0], "vout": extra_in_utxo_a[1]},
                {"txid": extra_in_utxo_b[0], "vout": extra_in_utxo_b[1]},
            ],
            [
                {eve_addr: Decimal("0.00048500")},
                {"data": (MCOA_MARKER + b"\x01" + wrong_in_commit).hex()},
            ],
        )
        extra_in_txid, extra_in_signed = self.sign_and_send(extra_in_raw)
        extra_in_bhash = self.mine_blocks(1)[0]
        extra_in_height = node.getblock(extra_in_bhash)["height"]
        node.lockunspent(False, [{"txid": extra_in_txid, "vout": 0}])
        _, err_extra = self.run_cli(
            "finalize-transfer",
            "--proof",
            carol_proof_path,
            "--signed-tx-hex",
            extra_in_signed,
            "--transfer-block-height",
            str(extra_in_height),
            "--proof-out",
            os.path.join(self.options.tmpdir, "never2.proof"),
            expect_ok=False,
        )
        assert "exactly 1 input" in err_extra, err_extra

        # =====================================================================
        # NEGATIVE CASE 5: Foreign-network replay + non-regtest CLI refusal + codec bounds
        # =====================================================================
        self.log.info("Negative 5: foreign-network proof replay (including shared 0xc4 P2SH) and codec bounds")
        for forbidden_net in ("main", "test", "signet"):
            _, err_net = self.run_cli(
                "verify",
                "--network",
                forbidden_net,
                "--proof",
                carol_proof_path,
                expect_ok=False,
            )
            assert "restricted to regtest" in err_net, err_net

        # Mutate network tag in carol.proof to "test":
        mut_net_bytes = (
            bytes(carol_raw_bytes[:9])
            + compact_size(4)
            + b"test"
            + bytes(carol_raw_bytes[9 + 1 + len(b"regtest") :])
        )
        mut_net_path = os.path.join(self.options.tmpdir, "mut_net.proof")
        with open(mut_net_path, "wb") as f:
            f.write(mut_net_bytes)
        _, err_mnet = self.run_cli("verify", "--proof", mut_net_path, expect_ok=False)
        assert "network mismatch" in err_mnet, err_mnet

        # Mutate genesis hash in carol.proof to testnet genesis:
        gen_off = 9 + 1 + len(b"regtest")
        mut_gen_bytes = (
            bytes(carol_raw_bytes[:gen_off])
            + bytes.fromhex(TESTNET_GENESIS_HEX)
            + bytes(carol_raw_bytes[gen_off + 32 :])
        )
        mut_gen_path = os.path.join(self.options.tmpdir, "mut_gen.proof")
        with open(mut_gen_path, "wb") as f:
            f.write(mut_gen_bytes)
        _, err_mgen = self.run_cli("verify", "--proof", mut_gen_path, expect_ok=False)
        assert "genesis block hash mismatch" in err_mgen, err_mgen

        # Recomputed foreign-network (`test`) lock + mint actually mined on regtest
        # (possible because testnet & regtest share 0xc4 P2SH Base58 version byte!):
        _, _, foreign_p2sh_addr = py_derive_lock_p2sh(
            "test", TESTNET_GENESIS_HEX, 1, alice_spk
        )
        foreign_lock_txid = node.omni_send(
            crowdsale_buyer, foreign_p2sh_addr, 1, "0.50000000"
        )
        fl_blocks = self.mine_blocks(6)
        fl_bhash = fl_blocks[0]
        fl_height = node.getblock(fl_bhash)["height"]
        fl_dec = node.decoderawtransaction(node.gettransaction(foreign_lock_txid)["hex"])
        fl_vout = next(
            o["n"]
            for o in fl_dec["vout"]
            if o["scriptPubKey"].get("address") == foreign_p2sh_addr
        )
        foreign_commit = py_compute_mint_commitment(
            "test",
            TESTNET_GENESIS_HEX,
            foreign_lock_txid,
            fl_vout,
            1,
            50_000_000,
            42_000,
            alice_spk,
        )
        fm_raw = node.createrawtransaction(
            [{"txid": foreign_mint_utxo[0], "vout": foreign_mint_utxo[1]}],
            [
                {alice_addr: Decimal("0.00042000")},
                {"data": (MCOA_MARKER + b"\x01" + foreign_commit).hex()},
                {change_addr: Decimal("0.00157000")},
            ],
        )
        fm_txid, _ = self.sign_and_send(fm_raw)
        fm_bhash = self.mine_blocks(1)[0]
        fm_height = node.getblock(fm_bhash)["height"]
        node.lockunspent(False, [{"txid": fm_txid, "vout": 0}])

        for tag_case, n_tag, g_hex in (
            ("recomputed_test", "test", TESTNET_GENESIS_HEX),
            ("spoofed_regtest", "regtest", genesis_hex),
        ):
            fp_path = os.path.join(self.options.tmpdir, f"foreign_{tag_case}.proof")
            with open(fp_path, "wb") as f:
                f.write(
                    py_encode_proof(
                        version=1,
                        network_tag=n_tag,
                        genesis_hex=g_hex,
                        lock_txid_hex=foreign_lock_txid,
                        lock_vout=fl_vout,
                        lock_height=fl_height,
                        lock_bhash_hex=fl_bhash,
                        property_id=1,
                        amount_atomic=50_000_000,
                        initial_owner_spk=alice_spk,
                        steps=[
                            {
                                "step_type": 1,
                                "txid_hex": fm_txid,
                                "block_height": fm_height,
                                "block_hash_hex": fm_bhash,
                                "carrier_txid_hex": fm_txid,
                                "carrier_vout": 0,
                                "carrier_sats": 42_000,
                                "carrier_spk": alice_spk,
                                "commitment": foreign_commit,
                            }
                        ],
                    )
                )
            self.run_cli("verify", "--proof", fp_path, expect_ok=False)

        # Codec rejections: unknown version, trailing byte, oversized proof:
        ver2_path = os.path.join(self.options.tmpdir, "ver2.proof")
        ver2_bytes = bytearray(carol_raw_bytes)
        ver2_bytes[8] = 2
        with open(ver2_path, "wb") as f:
            f.write(ver2_bytes)
        self.run_cli("verify", "--proof", ver2_path, expect_ok=False)
        self.run_cli_no_rpc("inspect-proof", "--proof", ver2_path, expect_ok=False)

        trail_path = os.path.join(self.options.tmpdir, "trailing.proof")
        with open(trail_path, "wb") as f:
            f.write(bytes(carol_raw_bytes) + b"\x00")
        self.run_cli("verify", "--proof", trail_path, expect_ok=False)

        huge_path = os.path.join(self.options.tmpdir, "oversized.proof")
        with open(huge_path, "wb") as f:
            f.write(b"\x00" * (256 * 1024 + 1))
        self.run_cli("verify", "--proof", huge_path, expect_ok=False)

        # =====================================================================
        # NEGATIVE CASE 2: Unconfirmed lock, reorged transfer, and reorged lock
        # =====================================================================
        self.log.info("Negative 2: unconfirmed lock, reorged transfer, and reorged lock")
        reorg_sender = node.getnewaddress(address_type="bech32")
        node.omni_send(crowdsale_buyer, reorg_sender, 1, "1.00000000")
        self.mine_blocks(1)
        reorg_lock_utxo = self.alloc_isolated_utxo(reorg_sender, 250_000)
        reorg_mint_utxo = self.alloc_isolated_utxo(change_addr, 200_000)
        post_reorg_mint_utxo = self.alloc_isolated_utxo(change_addr, 200_000)

        reorg_owner = node.getnewaddress(address_type="bech32")
        reorg_built_lock, _ = self.run_cli(
            "build-lock",
            "--property-id",
            "1",
            "--amount-atomic",
            "100000000",
            "--owner-address",
            reorg_owner,
            "--sender-utxo",
            f"{reorg_lock_utxo[0]}:{reorg_lock_utxo[1]}:{reorg_lock_utxo[2]}:p2wpkh",
            "--change-address",
            reorg_sender,
        )
        reorg_lock_vout = int(reorg_built_lock["lock_vout"])
        reorg_lock_txid, _ = self.sign_and_send(reorg_built_lock["unsigned_tx_hex"])
        reorg_lock_op = f"{reorg_lock_txid}:{reorg_lock_vout}"

        reorg_wal = os.path.join(self.options.tmpdir, "reorg_claims.wal")
        # 2a. Unconfirmed lock (0 confirmations in mempool) rejected at default 6, at 1, and at 0:
        for min_c in ("6", "1", "0"):
            self.run_cli(
                "build-mint",
                "--state",
                reorg_wal,
                "--lock-outpoint",
                reorg_lock_op,
                "--property-id",
                "1",
                "--amount-atomic",
                "100000000",
                "--owner-address",
                reorg_owner,
                "--funding-utxo",
                f"{reorg_mint_utxo[0]}:{reorg_mint_utxo[1]}:{reorg_mint_utxo[2]}",
                "--change-address",
                change_addr,
                "--min-confirmations",
                min_c,
                expect_ok=False,
            )

        # Mine 5 blocks (5 confirmations < 6): still rejected at default 6 confirmations!
        reorg_lock_blocks = self.mine_blocks(5)
        b_lock_hash = reorg_lock_blocks[0]
        _, err_5conf = self.run_cli(
            "build-mint",
            "--state",
            reorg_wal,
            "--lock-outpoint",
            reorg_lock_op,
            "--property-id",
            "1",
            "--amount-atomic",
            "100000000",
            "--owner-address",
            reorg_owner,
            "--funding-utxo",
            f"{reorg_mint_utxo[0]}:{reorg_mint_utxo[1]}:{reorg_mint_utxo[2]}",
            "--change-address",
            change_addr,
            expect_ok=False,
        )
        assert "insufficient confirmations" in err_5conf, err_5conf

        # 6th confirmation block -> mint succeeds, then transfer to Bob:
        self.mine_blocks(1)
        reorg_mint, _ = self.run_cli(
            "build-mint",
            "--state",
            reorg_wal,
            "--lock-outpoint",
            reorg_lock_op,
            "--property-id",
            "1",
            "--amount-atomic",
            "100000000",
            "--owner-address",
            reorg_owner,
            "--funding-utxo",
            f"{reorg_mint_utxo[0]}:{reorg_mint_utxo[1]}:{reorg_mint_utxo[2]}",
            "--change-address",
            change_addr,
        )
        rmint_txid, rmint_signed = self.sign_and_send(reorg_mint["unsigned_tx_hex"])
        b_rmint_hash = self.mine_blocks(1)[0]
        b_rmint_height = node.getblock(b_rmint_hash)["height"]
        node.lockunspent(False, [{"txid": rmint_txid, "vout": 0}])

        reorg_mint_proof = os.path.join(self.options.tmpdir, "reorg_mint.proof")
        self.run_cli(
            "finalize-mint",
            "--lock-outpoint",
            reorg_lock_op,
            "--property-id",
            "1",
            "--amount-atomic",
            "100000000",
            "--owner-address",
            reorg_owner,
            "--signed-tx-hex",
            rmint_signed,
            "--mint-block-height",
            str(b_rmint_height),
            "--proof-out",
            reorg_mint_proof,
        )
        self.run_cli("verify", "--proof", reorg_mint_proof)

        rxfer, _ = self.run_cli(
            "build-transfer",
            "--proof",
            reorg_mint_proof,
            "--to-address",
            bob_addr,
            "--fee-sats",
            "500",
        )
        _, rxfer_signed = self.sign_and_send(rxfer["unsigned_tx_hex"])
        b_rxfer_hash = self.mine_blocks(1)[0]
        b_rxfer_height = node.getblock(b_rxfer_hash)["height"]
        reorg_xfer_proof = os.path.join(self.options.tmpdir, "reorg_xfer.proof")
        self.run_cli(
            "finalize-transfer",
            "--proof",
            reorg_mint_proof,
            "--signed-tx-hex",
            rxfer_signed,
            "--transfer-block-height",
            str(b_rxfer_height),
            "--proof-out",
            reorg_xfer_proof,
        )
        self.run_cli("verify", "--proof", reorg_xfer_proof)

        # 2b. Reorg out ONLY the transfer block (invalidate b_rxfer_hash + mine 2 empty blocks):
        node.invalidateblock(b_rxfer_hash)
        for _ in range(2):
            self.generateblock(node, output=self.coinbase_addr, transactions=[])
        node.syncwithvalidationinterfacequeue()
        self.run_cli("verify", "--proof", reorg_xfer_proof, expect_ok=False)

        # 2c. Reorg out the LOCK block itself (invalidate b_lock_hash + mine a longer
        # replacement chain that double-spends `reorg_lock_utxo` so the lock does not
        # exist on chain or in mempool):
        node.invalidateblock(b_lock_hash)
        conflict_raw = node.createrawtransaction(
            [{"txid": reorg_lock_utxo[0], "vout": reorg_lock_utxo[1]}],
            [{self.coinbase_addr: Decimal("0.00248000")}],
        )
        reorg_sender_spk = self.spk_bytes(reorg_sender)
        conflict_signed = node.signrawtransactionwithwallet(
            conflict_raw,
            [
                {
                    "txid": reorg_lock_utxo[0],
                    "vout": reorg_lock_utxo[1],
                    "scriptPubKey": reorg_sender_spk.hex(),
                    "amount": Decimal("0.00250000"),
                }
            ],
        )
        assert_equal(conflict_signed["complete"], True)
        self.generateblock(
            node, output=self.coinbase_addr, transactions=[conflict_signed["hex"]]
        )
        for _ in range(9):
            self.generateblock(node, output=self.coinbase_addr, transactions=[])
        node.syncwithvalidationinterfacequeue()

        # Already-issued proof on the reorged-out lock MUST fail verification:
        self.run_cli("verify", "--proof", reorg_mint_proof, expect_ok=False)

        # Initial minting on the reorged-out lock (with a fresh WAL) MUST also fail:
        post_reorg_wal = os.path.join(self.options.tmpdir, "post_reorg.wal")
        self.run_cli(
            "build-mint",
            "--state",
            post_reorg_wal,
            "--lock-outpoint",
            reorg_lock_op,
            "--property-id",
            "1",
            "--amount-atomic",
            "100000000",
            "--owner-address",
            reorg_owner,
            "--funding-utxo",
            f"{post_reorg_mint_utxo[0]}:{post_reorg_mint_utxo[1]}:{post_reorg_mint_utxo[2]}",
            "--change-address",
            change_addr,
            expect_ok=False,
        )

        # Meanwhile Carol's earlier unaffected asset still verifies cleanly!
        v_carol_final, _ = self.run_cli("verify", "--proof", carol_proof_path)
        assert_equal(v_carol_final["verified"], "true")
        self.assert_locked_balance(lock1_addr, 1, "2.50000000")


if __name__ == "__main__":
    OmniOutputAssetsE2ETest().main()
