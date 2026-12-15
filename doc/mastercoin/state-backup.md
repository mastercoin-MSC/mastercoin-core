# Backing up and restoring Omni state

The Omni layer keeps its own persistent state next to the Bitcoin chainstate: a set of LevelDB databases plus the `MP_persist` snapshot files. This state is derived from the blockchain, so losing it is recoverable — but recovery means a full reparse from the Exodus block, which takes far longer than copying the files while the node is stopped. There is no hot backup: the state can only be copied safely while the node is shut down.

## What the state consists of

All of it lives directly in the per-network data directory (for example `~/.omnicore/` on mainnet, or the `-datadir` you run with). There is no separate Omni subdirectory. The databases are opened during initialisation in `src/omnicore/omnicore.cpp`:

| Directory | Class | Contents |
| --- | --- | --- |
| `MP_tradelist` | `CMPTradeList` | MetaDEx trade history |
| `MP_stolist` | `CMPSTOList` | Send-to-owners distributions |
| `MP_txlist` | `CMPTxList` | Parsed Omni transaction index |
| `MP_spinfo` | `CMPSPInfo` | Property (Mastercoin asset) records |
| `Omni_TXDB` | `COmniTransactionDB` | Transaction lookup database |
| `OMNI_feecache` | `COmniFeeCache` | Fee distribution cache |
| `OMNI_feehistory` | `COmniFeeHistory` | Historical fee data |
| `OMNI_nftdb` | `CMPNonFungibleTokensDB` | Non-fungible token ranges and data |
| `OMNI_addressindex` | `COmniAddressDB` | Address index |
| `OMNI_coinscache` | `COmniCoinsCache` | Coins cache |

Alongside them, the `MP_persist` directory holds the in-memory state snapshots written by `PersistInMemoryState()` in `src/omnicore/persistence.cpp`, one set per block, named after the block they were written at:

- `balances-<blockhash>.dat`
- `offers-<blockhash>.dat`
- `accepts-<blockhash>.dat`
- `globals-<blockhash>.dat`
- `crowdsales-<blockhash>.dat`
- `mdexorders-<blockhash>.dat`

Older sets are pruned automatically (`prune_state_files()`), so in practice `MP_persist` holds one block's set of six files.

## Why copying a running node does not work

Each database directory is a live LevelDB instance. LevelDB tracks its own consistency through the `LOCK` and `CURRENT` files and its log and manifest; a file-level copy taken while the node is running can catch the database mid-compaction or mid-write, and the copy may fail to open or open at an inconsistent point. `MP_persist` is rewritten as blocks arrive, so a live copy can also mix snapshot files from different blocks. A backup taken this way looks complete and may not be.

## Backup procedure

1. Shut the node down cleanly and wait for the process to exit. Use `omnicore-cli stop` (or stop the service); do not kill the process. A clean shutdown closes every database and writes the final `MP_persist` set for the tip block.
2. Copy all ten database directories **and** the whole `MP_persist` directory, as one set, from the data directory. For example:

   ```
   cp -a MP_tradelist MP_stolist MP_txlist MP_spinfo Omni_TXDB \
         OMNI_feecache OMNI_feehistory OMNI_nftdb OMNI_addressindex \
         OMNI_coinscache MP_persist /path/to/backup/
   ```

3. Record the block height the node had reached (from `omni_getinfo` before shutdown, or the debug log). The backup is only meaningful together with the Bitcoin block database at the same height or later; if you restore onto a node whose chain is behind the state, the node will reparse forward, and if the chain is ahead it will process the difference — but a state backup does not replace backing up the wallet or the Bitcoin chain data.

Do not copy only some of the directories. The databases cross-reference each other (the transaction list, property records and the persisted balances all describe the same tip block), and `LoadMostRelevantInMemoryState()` restores the in-memory state from the block hash recorded in the property database's watermark. A partial copy — say `MP_persist` without `MP_spinfo`, or an older `balances-*.dat` against newer databases — produces inconsistent state, and if any persisted file fails its hash verification on load, the loader returns an error and the node falls back to a full reparse anyway.

## Restore procedure

1. Stop the node if it is running.
2. In the data directory, move the existing ten database directories and `MP_persist` aside (do not delete them until the restore is verified).
3. Copy the backed-up directories and `MP_persist` into the data directory, preserving permissions and ownership.
4. Start the node and let it finish initialisation.

Verify the restore before trusting it:

- The node starts without a reparse being triggered (watch the startup log; a reparse from the Exodus block means the state was rejected).
- `omni_getinfo` reports the expected block height.
- `omni_getcurrentconsensushash` matches the consensus hash of a known-good node at the same block height. `omni_getbalanceshash` and `omni_getmetadexhash` give the corresponding per-area hashes if a finer comparison is needed.

If verification fails, shut down, remove the restored directories, and put the originals back.

## If the state is lost or corrupt

Starting with `-startclean` deletes `MP_persist` and wipes all ten databases (they are all constructed with the same wipe flag, also set by `-reindex`), and the node rebuilds the entire Omni state by reparsing the blockchain from the Exodus block. The same full reparse happens automatically if persisted state fails verification and no valid set remains. This is always available as the fallback — no funds or properties are lost, because all state is derived from the chain — but on mainnet it is slow, and the node cannot answer Omni queries usefully until the reparse catches up. A stopped-node backup is what avoids it.
