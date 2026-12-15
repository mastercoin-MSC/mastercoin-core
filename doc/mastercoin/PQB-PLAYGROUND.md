# PQB signet playground: make a quantum-safe spend yourself

> **Signet only. No real BTC.** Signet coins have no value. This page walks you through a
> complete quantum-safe (QSB) spend on the Mastercoin playground signet: get coins, lock them
> in a QSB vault, outsource the grind without giving anyone a secret, check the result
> yourself, and broadcast the spend.

PQB was designed by **David Johnston** and implemented and carried out by **Bernardo Johnston**
([PQB-USE-CASE.md](PQB-USE-CASE.md)). QSB Config A comes from the QSB paper by Avihu Levy (MIT
licence), adopted into Mastercoin Core with attribution ([#65 runbook](QSB-SIGNET-MILESTONE-65.md)).

> **Status of this page:** milestone 1 of the playground. The playground signet is **not public
> yet**. The URLs below are placeholders until the maintainer publishes them:
>
> | planned URL (interim) | what it is |
> |---|---|
> | `https://signet.antonyvo.com` (`<EXPLORER_URL>`) | block explorer (web) |
> | `https://signet-api.antonyvo.com` (`<EXPLORER_API>`) | the explorer's esplora-compatible REST API |
> | `https://faucet.antonyvo.com` (`<FAUCET_URL>`) | the playground faucet |
> | `<SIGNET_CHALLENGE>` | the playground signet's challenge script (public) |
>
> The hostnames are interim: they move to `signet.` / `signet-api.` / `faucet.mastercoin.org` later.

## Why a separate signet

A bare Config A QSB script is about 9.78 KB. It is **valid under Bitcoin's consensus rules**
but **nonstandard** under default relay policy, so the public signet's nodes and miners
won't relay or mine it. The playground signet is a custom signet whose block producer runs
with `-acceptnonstdtxn=1`. Nothing about consensus is changed.

You don't need to open ports or join over P2P. Everything you need travels over HTTPS:
the explorer API carries blocks to your node and takes your transactions, and the faucet
gives you coins. **Your own node still checks every block and holds your keys.** The
explorer is only a courier: it can't forge blocks (they must carry the producer's signet
signature) and it never sees a secret.

## What you need

- A Linux or macOS machine (Windows: WSL2) that can build Mastercoin Core. There are no
  release binaries yet, so build from source: see [build-unix.md](../build-unix.md) or
  [build-osx.md](../build-osx.md). You need `src/mastercoind` and `src/mastercoin-cli`
  (the older names `omnicored` / `omnicore-cli` also work).
- Python 3.
- For the grind: a Google account (Colab), or your own NVIDIA GPU, or a rented one. Read
  [the cost note in step 5](#5-grind-anywhere-colab-your-gpu-or-a-rented-one) first.

All commands below run from the repo root.

## 1. Join the playground signet

Save this as `pqb-signet.conf` (the maintainer publishes the real challenge; it is also printed
by `contrib/mastercoin/qsb/playground/signet_up.sh join-config` on the producer):

```ini
signet=1

[signet]
signetchallenge=<SIGNET_CHALLENGE>
acceptnonstdtxn=1
connect=0
listen=0
```

Start your node and give it a short CLI alias:

```sh
mkdir -p ~/.pqb-signet
src/mastercoind -datadir=$HOME/.pqb-signet -conf=$PWD/pqb-signet.conf -daemon
alias mc="src/mastercoin-cli -datadir=$HOME/.pqb-signet -conf=$PWD/pqb-signet.conf"
mc getblockchaininfo | grep '"chain"'      # must say "signet"
```

Sync it over HTTPS (leave this running in a second terminal):

```sh
python3 contrib/mastercoin/qsb/playground/esplora_sync.py \
  --api <EXPLORER_API> --cli "src/mastercoin-cli -datadir=$HOME/.pqb-signet -conf=$PWD/pqb-signet.conf" \
  sync --follow
```

Your node checks the signet signature and every transaction in each block it is handed.
If it rejects one, the tool stops and tells you.

> Advanced: if a P2P seed is ever published, you can drop `connect=0` and add
> `signetseednode=<host:port>` instead. It isn't needed for anything on this page.

## 2. Get faucet coins

Create a wallet and two addresses: one to fund the vault, one small "helper" coin. Config A
spends use a classical helper input in `vin[0]` ([#65 runbook](QSB-SIGNET-MILESTONE-65.md)).

```sh
mc createwallet pqb
A=$(mc -rpcwallet=pqb getnewaddress)
H=$(mc -rpcwallet=pqb getnewaddress)
curl -s -X POST <FAUCET_URL>/claim -H 'Content-Type: application/json' \
  -d "{\"address\": \"$A\", \"helper_address\": \"$H\"}"
```

The faucet sends 0.003 sBTC to `A` and 0.0005 sBTC to `H` (one claim per address and per
visitor per day). Wait for the next block (about 10 minutes), then:

```sh
mc -rpcwallet=pqb listunspent      # expect 2 UTXOs
```

## 3. Create and fund a QSB vault

```sh
mc -rpcwallet=pqb qsbpoolstatus                 # wait until the pregenerated pool is ready
mc -rpcwallet=pqb createqsbaddress               # -> a qst1... address (+ a shareable qsbt1... payment code)
mc -rpcwallet=pqb fundqsbaddress <QSB_ADDR> 0.001 | tee fund.json   # JSON with txid, vout, address
FUND_TXID=$(python3 -c 'import json; print(json.load(open("fund.json"))["txid"])')
FUND_VOUT=$(python3 -c 'import json; print(json.load(open("fund.json"))["vout"])')
```

Your node has no peers, so push the funding transaction through the explorer:

```sh
python3 contrib/mastercoin/qsb/playground/esplora_sync.py --api <EXPLORER_API> \
  --cli "src/mastercoin-cli -datadir=$HOME/.pqb-signet -conf=$PWD/pqb-signet.conf" \
  push-tx --txid $FUND_TXID --rpcwallet pqb
```

Wait for one confirmation (watch `<EXPLORER_URL>/tx/$FUND_TXID`), then confirm the output
is a bare QSB output:

```sh
mc getrawtransaction $FUND_TXID true     # vout[$FUND_VOUT].scriptPubKey.type == "qsb_bare", address starts with qst1
```

Optional but recommended: make a second QSB address as the destination, so the spend goes
QSB → QSB without exposing a classical output key (`createqsbaddress` again → `<QSB_ADDR_2>`).
Keep the helper coin `H` unspent; it becomes `vin[0]`.

**One-shot vault discipline:** never reuse HORS material across more than one public
broadcast. See [PQB-VAULT-OWNER-GUIDE.md](PQB-VAULT-OWNER-GUIDE.md), section 7.

## 4. Export the grind packet (no secrets)

```sh
python3 contrib/mastercoin/qsb/qsb_signet_grind.py prepare \
  --cli "src/mastercoin-cli -datadir=$HOME/.pqb-signet -conf=$PWD/pqb-signet.conf" \
  --rpcwallet pqb --txid $FUND_TXID --vout $FUND_VOUT \
  --destination <QSB_ADDR_2_OR_CLASSICAL_ADDR> --fee-sat 31000 --out grind_bundle.json

python3 -c 'import json; print(json.load(open("grind_bundle.json"))["contains_preimages"])'   # must print False
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py audit --bundle grind_bundle.json
```

`grind_bundle.json` (made by the `exportqsbgrind` RPC) holds only public data: the transaction
template, the public ~9.78 KB script, public signatures and dummy signatures, and curve
constants. It is safe to hand to a stranger's GPU. Your HORS preimages never leave the wallet.

## 5. Grind anywhere: Colab, your GPU or a rented one

**Cost, honestly.** A Config A spend needs three searches (Pinning, Round 1, Round 2) of about
2^44.2 evaluations each. The #65 runbook estimates **about 2 to 4 hours on an 8× RTX 4090
rig, or roughly $50 to $100 of rented cloud GPU time**. One free Colab GPU is much slower than
that and will take many sessions; checkpoints let it resume. The stages run one after
another ([PQB-PROVIDER-GUIDE.md](PQB-PROVIDER-GUIDE.md)).

Pick one:

- **One-click Colab.** Make a paste token, open the notebook, paste the token into Step 1:
  ```sh
  python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider colab
  ```
  [Open qsb_colab_grinder.ipynb in Colab](https://colab.research.google.com/github/mastercoin-MSC/mastercoin-core/blob/main/contrib/mastercoin/qsb/qsb_colab_grinder.ipynb).
  Drive checkpointing is on by default, so a recycled session picks up where it stopped.
- **Your own NVIDIA GPU:**
  ```sh
  python3 contrib/mastercoin/qsb/qsb_gpu_runner.py run --bundle grind_bundle.json \
    --checkpoint grind_checkpoint.json --solution-out gpu_solution.json
  ```
- **Rented GPUs or several machines at once:** run the coordinator locally and attach workers
  (RunPod, Vast.ai, Colab, a friend's PC). See [contrib/mastercoin/qsb/README.md](../../contrib/mastercoin/qsb/README.md).
  ```sh
  python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py fleet serve --bundle grind_bundle.json
  python3 contrib/mastercoin/qsb/qsb_gpu_runner.py worker --coordinator http://<COORDINATOR>:8765 --token <TOKEN>
  ```

The result is four numbers: `sequence`, `locktime`, and two lists of 9 indices (Round 1 and
Round 2), in `gpu_solution.json`.

## 6. Check the hit yourself

Never trust the GPU. Check all three puzzles locally:

```sh
python3 contrib/mastercoin/qsb/qsb_signet_grind.py verify-hit --bundle grind_bundle.json \
  --sequence <SEQ> --locktime <LT> --round1-indices '<R1_JSON>' --round2-indices '<R2_JSON>'
```

A wrong or fake answer fails here and costs you nothing but time.

## 7. Assemble, then broadcast through the explorer

```sh
python3 contrib/mastercoin/qsb/qsb_signet_grind.py assemble \
  --cli "src/mastercoin-cli -datadir=$HOME/.pqb-signet -conf=$PWD/pqb-signet.conf" --rpcwallet pqb \
  --bundle grind_bundle.json --sequence <SEQ> --locktime <LT> \
  --round1-indices '<R1_JSON>' --round2-indices '<R2_JSON>' --test-accept
```

`assemble` re-checks the hit, signs inside your wallet (`createqsbspend`), and runs
`testmempoolaccept`. Copy the `rawtx` it prints and send it:

```sh
python3 contrib/mastercoin/qsb/playground/esplora_sync.py --api <EXPLORER_API> \
  --cli "src/mastercoin-cli -datadir=$HOME/.pqb-signet -conf=$PWD/pqb-signet.conf" \
  push-tx --hex <RAWTX>        # prints SPEND_TXID
```

If the destination was your own second QSB address, register the new output after it confirms:

```sh
mc -rpcwallet=pqb registerqsbfunding <QSB_ADDR_2> <SPEND_TXID> 0
```

## 8. See it in the explorer, and check it on your own node

Open `<EXPLORER_URL>/tx/<SPEND_TXID>`. Then verify it independently, as in the #65 runbook:

```sh
mc getrawtransaction <SPEND_TXID> true   # confirmations >= 1, vin[1] spends FUND_TXID:FUND_VOUT; QSB->QSB: vout[0] type "qsb_bare"
mc getblock <SPEND_BLOCKHASH> 2
```

That's a quantum-safe spend: the coins moved under a script whose security rests on hash
puzzles, not on an elliptic-curve key a quantum computer could break.

## Honest status

- **Signet only, no real BTC.** Mainnet QSB stays off (`QSB_BLOCK` is never-activated on mainnet;
  the QSB wallet RPCs refuse mainnet).
- **The playground signet isn't public yet.** Placeholders above get filled when the
  maintainer publishes the endpoints.
- **Grind Credits are designed, not built.** There is no Credit token, no market and no
  payment flow today. Nothing on this page involves MSC or makes any claim about its price.
- The point is the protocol: anyone can lock coins under a quantum-safe script and pay a
  stranger for the hard search without trusting them.
- Building from source is required for now; there are no release binaries.

## Next phases (design only)

- **Phase 2: provider board.** A simple public list where anyone with GPUs (or other compute)
  posts what they can grind, at what speed, and how to reach them. No payments; vault owners
  and providers arrange things directly. Hits are still checked locally, so a board needs no
  trust in the providers.
- **Phase 3: capacity Credits (design proposal, later).** A Credit would be a claim on compute
  capacity at fixed terms that **pays out only when the work is verified**. PQB fits this well
  because a hit is cheap to check. **General compute markets don't get that for free:** each
  job type needs either cheap verification, redundant runs by independent providers, or
  escrow backed by reputation. This is a design direction to be written up and discussed in
  the open, not something that exists.

## Running the playground yourself

Operators (block producer, faucet, explorer, tunnel template) see
[contrib/mastercoin/qsb/playground/README.md](../../contrib/mastercoin/qsb/playground/README.md).

**Explorer choice: placeholder.** Recommended first step is self-hosted esplora (Blockstream
electrs REST API + esplora web UI) pointed at the playground signet, because the HTTPS path
needs esplora's `/block/:hash/raw` and `POST /tx`. Self-hosted mempool.space is the heavier
alternative. To be decided and verified before going public.
