# HPPLite

**A crash-safe, encrypted, replayable write log for SQLite, kept at a store in seconds and anchored on a chain.**

HPPLite is a SQLite extension. It captures what each commit wrote - the
database pages, read from the WAL - cuts that into batches and seals them
with a key derived from your wallet key.

- **Soft tier:** each batch goes to a store within seconds, under its
  height and signed by the sequencer.
- **Hard tier:** every 30 minutes, at HPP's own cadence, one transaction
  anchors everything since the last anchor on an Ethereum-compatible chain:
  the chain hash, the state root (a Merkle root over the database), and the
  manifest.

Open an empty file with the same key and the database rebuilds itself from
the chain and the store, checking every root on the way. A replica follows
the sequencer within a flush interval, not an anchor interval. A sequencer
that dies loses at most what it hadn't flushed: its successor recovers the
rest from the store.

Stock SQLite, loadable extension, no patches. One sequencer posts. The
store is paid in USDC.e, CHIP or HPP by the rollup's funding wallet, by
permit as the bytes accrue. A wallet with no ETH can run a rollup through a relay that
sends its transactions, paid per call over x402.

What HPPLite is **not**:
- Not a multi-writer database: one sequencer per rollup.
- Not a public log: batches are encrypted, so only the wallet key or a
  granted viewing key can read and replay them.
- Not trustless storage: a batch that never reached a store is the
  sequencer's to lose, and one that reached a single store and wasn't
  anchored yet is only as safe as that store (#180).

See [Versions](#versions).

## Quick Start

```c
// Just use SQLite with a special URI - that's it!
sqlite3 *db;
sqlite3_open_v2(
    "file:myapp.db?hpplite=on&l1=hpp-sepolia"
    "&privkey=0xYOUR_PRIVATE_KEY",
    &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL);

// Use SQLite normally - batches auto-submit to L1
sqlite3_exec(db, "CREATE TABLE users(id INT, name TEXT)", NULL, NULL, NULL);
sqlite3_exec(db, "INSERT INTO users VALUES(1, 'alice')", NULL, NULL, NULL);

// Close - state persists on L1
sqlite3_close(db);
```

`l1=hpp-sepolia` selects the RPC endpoint, factory contract and batch interval (30 minutes, the chain's own cadence; `interval=5s` for development) for HPP Sepolia (see Contracts). On first open, the factory auto-deploys your rollup contracts (~3s). Without a store, the batches go on the chain itself. With `store=` (`on`, or an `hpplite-store/2` store's URL), they go to the store within seconds, and the chain gets one anchor per `anchor=` interval (see [Stores and commitments](#stores-and-commitments)).

The same works from the stock `sqlite3` shell after `.load ./hpplite`, and
from any language whose SQLite binding can load extensions.

## How it works

```
┌──────────────────────────────────────────────────────────────────────────┐
│  your process                                                            │
│                                                                          │
│  app ──► SQLite (WAL) ──► the commit's pages, read from the WAL file     │
│                                │                                         │
│               timer / close    ▼                                         │
│        batch = page diffs ──► deflate ──► ChaCha20-Poly1305              │
│                                │                                         │
│               ┌────────────────┴──────────────────┐                      │
│               ▼ seconds (soft)                    ▼ every 30 min (hard)  │
│     store: by content + under <rollup>-<height>,  chain: one range anchor│
│     signed by the sequencer, paid over x402       (chain hash, Merkle    │
│                                                   root, manifest)        │
└──────────────────────────────────────────────────────────────────────────┘
  replica: the chain up to the anchor, the store past it; rebuilds itself if
           the chain later commits another batch than the store served
```

- **Transparent** - `sqlite3_open_v2()` with URI parameters, or `.load`
- **Stock SQLite** - no core patches; loadable extension against any SQLite >= 3.24
- **Nothing to lose** - the capture reads each commit's pages from the WAL
  before they can be checkpointed away, and the sequencer keeps a read
  transaction pinned so SQLite never restarts the WAL over a frame it has
  not read. What the file holds and the chain does not is shipped at the
  next open. A crash or a failed submission never loses or duplicates a
  batch
- **Encrypted by default** - batches are sealed before they leave the
  process, with a key derived from your wallet key; the store and the chain
  see ciphertext. Readers can be granted their own viewing keys (#15)
- **Factory deploy** - one wallet, one rollup, created on first open; a
  named database (`dbname=`) gets its own rollup under the same wallet
- **Rebuild and check** - an empty file with the same key reconstructs from
  the chain and the store and compares every posted state root along the way;
  `hpplite-verify` does it in a separate process and reports the soft tier too

### The capture: pages (#146, the one capture since v0.8, #253)

HPPLite records *which pages* each commit wrote, as Litestream and LiteFS
do. After each commit the connection's WAL hook has HPPLite read the
commit's frames from the WAL file and queue the pages; the sequencer's
timer also reads the frames other connections and processes commit, and
keeps a read transaction pinned so SQLite never restarts the WAL over a
frame it has not read. A flush turns the queue into a **page batch**: every
page the batch's commits touched, once, as the whole page the first time a
replica sees it and as an XOR diff against the last posted image after,
deflated and sealed. The batch's root is a Merkle root over the hashes of
every page in the file (`root_version` 4), so a replica that applied the
same pages has the same root. Nothing is logged in the application's file:
the bookkeeping (height, roots, the batch in flight, the posted copies kept
for a reorg, the rows waiting for an anchor) lives in a sidecar beside it,
`<db>-hpplite.db`. The application's connection carries an authorizer that
keeps the file in WAL mode, keeps `wal_autocheckpoint` HPPLite's, refuses
`ATTACH` and reserves the `_hpplite_` prefix, and a trace that only tells a
`VACUUM` apart and polls the WAL at the end of a statement whose commit ran
without the hook (a `RETURNING` stepped once, a driver's `.get()`). A
replica writes the pages into its file under an exclusive lock, in
rollback-journal mode so its readers see every batch through the change
counter, and compares the root.

What this means for an application: a transaction costs what SQLite
charges for it plus about 30 µs (the OLTP numbers in
[doc/performance.md](doc/performance.md): within 1% of plain SQLite's write
rate, p99 0.16 ms against 0.14), and any SQL replicates - non-deterministic
functions, the clock, application-registered functions, virtual tables,
incremental blob writes, `VACUUM` - because the pages are what is shipped,
not the statements. Several connections and processes on one file work
alike: the sequencer captures what the others commit, a follower that is
the last connection out takes over and ships what the file holds beyond the
chain. A commit that dirties more pages than fit under the posting limit is
posted as a series of pieces, each under the limit, and a replica holds its
lock from the first piece to the last so its readers never see half a
commit (#152; a single page is the unit, so the limit must hold at least
one deflated page). A crash between a submit and its finalize is recovered
from the sidecar's record of the batch in flight; a sequencer reopened on a
file whose root is not the one its sidecar recorded (it died with commits
unposted, or something wrote the file while it was closed) ships the file
whole again. `hpplite_status.capture` says `pages`; a named database's
first batch carries the name.

## Why one writer?

SQLite apps expect read-your-writes. Distributed writes would need write
forwarding, eventual consistency or append-only restrictions; HPPLite keeps
full SQL by having one sequencer process per database. The chain is the
history, not a consensus layer: it makes the log durable, ordered and
checkable, and it is what a second machine rebuilds from.

## What is HPP?

HPP is the Ethereum-compatible network HPPLite is built for. HPP Mainnet
is chain id **190415**, RPC `https://mainnet.hpp.io`, explorer
`https://explorer.hpp.io`; its Sepolia testnet is chain id **181228**, RPC
`https://sepolia.hpp.io`, explorer `https://sepolia-explorer.hpp.io`. The
`hpp-mainnet` and `hpp-sepolia` aliases bake those in together with the
factories below and the canonical store and relay of each network
(`store=on`, `relay=on`). Base Sepolia (chain id **84532**, RPC
`https://sepolia.base.org`) has the alias `base-sepolia` with its factory
below, the limits measured there (#434, part of #431) and its canonical store
and relay (#437), paid there in Circle's USDC. Any EVM chain works with `rpc=` plus
`factory=` (or `contract=`) once the contracts in `contracts/` are deployed
there. You need a funded wallet for gas; the integration runner derives a
fresh test wallet from the key in `.env` for each run.

## Contracts

Deployed on **HPP Sepolia** (Chain ID: 181228, RPC: `https://sepolia.hpp.io`):

| Contract | Address | Description |
|----------|---------|-------------|
| HPPLiteFactory | `0xbce61e56f84620bc4365e95126f82b51faed7b4e` | Creates rollups (one per wallet, plus one per named database); built into the `hpp-sepolia` alias. Contract VERSION 10 with DA version 3 (#171, deployed 2026-11-04: a deadline in lease signatures, `createRollupFor` and `setCheckpointIntervalFor` for a wallet with no ETH, the EIP-712 domain cached; VERSION 9's ranges and anchors as before). Rollups from the two factories before it keep working with the rules they were created with - give their factory with `factory=` (`0x7748552e…`: VERSION 9 with DA version 3, #164: range commitments, the anchor as the checkpoint, the lease duration the owner's to set, an hour by default, no storage that grows with the history; `0xa80365fd…`: VERSION 8 with DA version 2, #33: batch bytes in the log, the rolling chain hash, signed forms of every sequencer call, a five-minute lease; `0xac18df18…`: VERSION 8 too, deployed and superseded the same day, 2026-11-01: its DA recorded Ethereum Sepolia's block numbers (HPP is Arbitrum-style, #128), so no replica can fetch its logs). Factories before VERSION 8 (`0xc0fa50eb…` VERSION 7, `0xd1aaa8d1…` VERSION 6, `0x9c6abd03…` VERSION 5, `0x9cfacba5…` with the permissionless claim; batches in contract storage) are refused at connect since v0.8 (#252): v0.7 is the last release that reads them |
| HPPLite | *(per rollup)* | Your rollup's coordination contract: sequencer lease (only the owner-set sequencer wallet can claim it), checkpoints |
| HPPLiteDA | *(per rollup)* | Your rollup's data-availability contract: batch data |

Deployed on **HPP Mainnet** (Chain ID: 190415, RPC: `https://mainnet.hpp.io`) since 2026-11-19 (#337):

| Contract | Address | Description |
|----------|---------|-------------|
| HPPLiteFactory | `0x76A2922e179c0F21B7e4eC1D0c43Fe1db753AFc4` | The same contracts as HPP Sepolia's factory (VERSION 10, DA version 3); built into the `hpp-mainnet` alias, with the mainnet store (`https://store.hpplite.hpp.io`) and relay (`https://relay.hpplite.hpp.io`) |

Deployed on **Base Sepolia** (Chain ID: 84532, RPC: `https://sepolia.base.org`) since 2026-12-17 (#431):

| Contract | Address | Description |
|----------|---------|-------------|
| HPPLiteFactory | `0x439E1dafcA33BD60839bFB955fB22144Ba005bDF` | Built into the `base-sepolia` alias; the same contracts as HPP Mainnet's factory (VERSION 10, DA version 3) |

The factory addresses live in one place in code (`da_uri.c`, `HPPLITE_NETWORKS`); `ctest` fails if this README disagrees with either, or leaves one out (`tools/check_docs.sh`).

## URI Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `hpplite` | Yes | Set to `on` to enable |
| `l1` | Yes* | Network alias (`hpp-sepolia`, `hpp-mainnet`, `base-sepolia`): sets `rpc` and `factory`. `file:///path`: a directory instead of a chain - lease, checkpoints and batches as files, no wallet needed (#35, see Stores and commitments). `local`: no chain, batches are finalized in the file and the history is kept nowhere (#38) |
| `rpc` | Yes* | L1 RPC URL (if no `l1`) |
| `factory` | Yes* | Factory contract address (if no `l1`) |
| `contract` | No | The rollup to post on or read, by address: a rollup this key does not own (the sequencer the owner named, a verifier), or any rollup when the by-name lookup is not wanted. Wins over any factory set beside it - the alias's (`l1=hpp-sepolia`), `HPPLITE_FACTORY`, `factory=` (#271) - so an app on a platform's rollup never gets a rollup of its own |
| `privkey` | Yes | Private key for signing (or `keyfile=/path`; see Keys) |
| `chainid` | With `rpc` | Chain id of the RPC (set by `l1`) |
| `role` | No | `verify`: an audit connection - rebuilds and compares, never posts, claims the lease or creates a rollup (what `hpplite-verify` uses, #5). `list`: a verifier that applies nothing - its rollup's batches are listed, not rebuilt (`hpplite-verify --list`, #397). Any other value refuses the open (#248); a sequencer needs no `role=` |
| `snapshot` | No | With `store=` on a chain with ranges: how often the sequencer snapshots the database at an anchor - `24h`, `1h`; `0` (default) never (#221). The snapshot is the file at the anchored height, sealed like a batch, at the store in chunks under an index the anchor's manifest names, so a replica can start there instead of at batch 1. After a full copy, a snapshot is the pages changed since it (#450). Also `HPPLITE_SNAPSHOT`. See Stores and commitments |
| `store` | No | `on` for the network's canonical store (`l1=hpp-sepolia`: `https://store.sepolia.hpplite.hpp.io`; `l1=hpp-mainnet`: `https://store.hpplite.hpp.io`; `l1=base-sepolia`: `https://store.base-sepolia.hpplite.hpp.io`; a network without one refuses to open, #192), or `http://host:port` of a store speaking `hpplite-store/2` (`operators/store/hpplite_store.py`, or the canonical one): the rollup's bucket, kept while its funding wallet covers it (#214). The batch bytes go there and the chain holds the commitment - hash, reference, and with each anchor the store's signed bucket statement (#11, #33). A replica needs the same `store=` to rebuild. The protocol: [doc/store-protocol.md](doc/store-protocol.md). Also `HPPLITE_STORE` |
| `funder` | No | `0x…`: the bucket's funding wallet is another's - a platform's treasury, bound to the bucket and given its permit from the platform's control plane (#272). The node derives no funding key, binds nothing, gives no permit and pays no 402: a bucket not bound to that wallet, or an uncovered account, keeps the batches pending with `waiting for the funder 0x…` (said once), and the write resumes when the platform has bound or covered it. `store_funder` shows the external wallet. A platform that owns the rollup binds the bucket alone (a Bind signed by the funder when the funder is the rollup's `owner()` on chain, #273); otherwise `SELECT hpplite_bind_signature('0x<funder>', issuedAt)` gives the app's half of the binding. The funder may bound the bucket's day (`Cap`, doc/store-protocol.md, #274: writes and bytes per rolling day; a batch is one write, its name, #296); past it the store answers 429, the node keeps the batch pending with `the bucket's daily cap is reached` and tries again at its next flush. Also `HPPLITE_FUNDER`. Default: the node's own derived funding wallet |
| `relay` | No | `on` for the network's canonical relay (`l1=hpp-sepolia`: `https://relay.sepolia.hpplite.hpp.io`; `l1=hpp-mainnet`: `https://relay.hpplite.hpp.io`; `l1=base-sepolia`: `https://relay.base-sepolia.hpplite.hpp.io`, #192), or `http://host:port` of a relay ([operators/relay](operators/relay/README.md), #170): every write to the chain goes there as its EIP-712 signed form, paid over x402 like the store: creating the rollup (VERSION 10 factories), the lease, anchors, commitments, checkpoints. A node with USDC.e and no ETH runs this way: the token goes on the node's funding wallet, the one that pays the store (`relay_payer` in `hpplite_status`; derived from the key, #371), and the node key's own wallet is asked where the relay refuses that one - a node set up before #371 still pays, and says which wallet did. With `funder=` there is no funding wallet and the key's own pays. When the relay fails, the wallet sends the plain transaction itself if it holds ETH; otherwise the write waits and `last_error` says why (#126). A platform may pay the relay for its apps' rollups instead of each app's key (#276, doc/relay-protocol.md "Accounts and sponsorship"): the treasury gives the relay a permit and sponsors the rollup - the rollup's owner or sequencer signing beside it, unless the treasury is one of them - and the app's calls are answered without a 402; the node needs no setting for it (`operators/relay/sponsor.py` is the treasury's side from the command line). The protocol: [doc/relay-protocol.md](doc/relay-protocol.md) (#188). Also `HPPLITE_RELAY` |
| `anchor` | No | With `store=` on a chain that takes ranges (VERSION 9 and later, #164, the `hpp-sepolia` factory): how often the batches the store holds are anchored on the chain in one commitment: `5m`, `30m` (default: HPP's cadence), `1h`, `1d`, counted from the last anchor on chain, not from the process's start, so a sequencer restarted more often than this still anchors (#308); `0` = at close and on `hpplite_anchor()` only (`anchorclose=off` takes the close out too). Also `HPPLITE_ANCHOR`. See Stores and commitments |
| `keeplease` | No | `on`: a sequencer closing as the last connection to its file leaves its lease running instead of releasing it (#265). For a sidecar whose app sleeps and wakes: the next open is the same instance (the id is the file's and the host's), finds the lease its own and sends nothing while over half of it is left, so a cycle costs no claim and no release; a database rebuilt into a fresh file or moved to another host waits the lease out, unless its platform gives the instance (`instancefile=`, #378) or the owner expires the lease (`hpplite_expire_lease()`, #267). Default `off`. Also `HPPLITE_KEEP_LEASE` |
| `instancefile` | No | A file with the sequencer's instance, given by a platform (#378): 32 bytes, or 64 hex digits. It takes the place of the random seed beside the database, and the machine's host name is left out of the id, so the id is keccak(seed) wherever the sequencer runs (`HPPLITE_HOST_NAME`, where set, still enters). A host rebuilt on an empty volume with the same key and the same file is the instance the chain's lease names: it claims nothing, waits for nothing, and what its app writes is at the store within a flush. The seed is no secret (an instance is of use only with the wallet's key) and is kept beside the database from then on; a file that cannot be read or is no seed is said on stderr and the instance is the one beside the database. One instance is one running host: that the old one is gone is the platform's to know - two live hosts with one instance both post. Also `HPPLITE_INSTANCE_FILE` |
| `adopt` | No | `on`, for one start: a sequencer's file that is not its rollup's history - a platform's copy restored onto a new host, a key that sequenced another file before - is taken as the state (#380). It acts where the file has no bookkeeping beside it (`<file>-hpplite.db`), holds at least one table, and the rollup has a history: the history is read and kept, none of it is written to the file, and the file goes whole as the next height, the application's connection open throughout. Without it the history is written over the file, or, with the application's connection open, the sequencer stops. It is the owner's word that this file is the database: rows the history held and the file does not are in no state after it. Elsewhere it changes nothing - a file with its bookkeeping, an empty file (rebuilt from the history), a new rollup, a replica. See [A restored file](#a-restored-file-380). Also `HPPLITE_ADOPT` |
| `anchorclose` | No | `on` (default): a close with batches at the store since the last anchor anchors them. `off`: the close flushes what is pending to the store and leaves the anchor to the timer (`anchor=`) or `hpplite_anchor()` (#266) - for an app that sleeps and wakes, one anchor a day (`anchor=24h`) instead of one per cycle; until the timer, the last day's writes rest on the store alone, the soft tier `hpplite-verify` reports; what a run left at the store waits for the next run's cadence too (with the default, a run that died before its close-anchor is anchored soon after the next open, #270). Also `HPPLITE_ANCHOR_CLOSE` |
| `datadir` | No | Where the per-wallet spending ledger `spend-<wallet>.json` lives (`HPPLITE_SPEND_CAP`, #173). It spans every database the wallet writes, so it cannot live in a database's sidecar, where everything else HPPLite keeps is. Default `/tmp/hpplite`. Also `HPPLITE_DATA_DIR` |
| `keep` | No | With `snapshot=`: how long the store keeps the history behind a snapshot - `all` (default: every batch, an audit log) or `7d`, `24h`, `30m` (#223). After each anchor the sequencer signs a `Prune` at the newest full copy among the snapshots made at least that long ago (#450); the store lets go of the batches and older snapshots below it. Each manifest names the latest snapshot and the oldest still kept; the ones between are the sequencer's own bookkeeping, in its sidecar (#257: no list to overflow, any `keep` with any `snapshot=` opens). The current state stays provable (that snapshot's root is anchored, then the batches after it); what is lost is replaying how the state got there, and `hpplite-verify --to`/`--at` before it. Also `HPPLITE_KEEP` |
| `interval` | No | Batch flush interval: `500ms`, `5s`, `1m`, `1h`; `0` = no timer (flush on `hpplite_flush()` or close). A duration - here and for `anchor`, `snapshot` and `keep` - is a whole number with `ms`, `s`, `m`, `h` or `d` (no unit: seconds; for `keep`, days and no `ms`), up to 24 days for a timer; one that does not parse (`anchor=1.5h`, `keep=1w`) refuses the open and names the setting, where it used to leave the default without a word (#393). The default is 5 s, except that `l1=hpp-sepolia` (and `hpp-mainnet`) makes it 30 min for a node without a store, the chain's own cadence (HPP anchors to L1 every 30 minutes, so a batch posted more often only waits in the queue, and each batch costs its own commitment; see Gas Costs). With `store=` the chain's cadence goes to `anchor` instead and the interval stays 5 s: the batches reach the store in seconds, the chain gets one commitment per anchor (#164). Seconds for development, the chain's cadence in production. The timer also flushes early once the pending log reaches half the DA limit, so a busy writer posts as it goes (#143) |
| `encrypt` | No | `on` (default when a key is present) or `off` |
| `compress` | No | `on` (default): the page batch is deflated before it is sealed or posted when that shrinks it (#12); `off`: posted as is. Every reader takes both forms. Also `HPPLITE_COMPRESS` |
| `checkpoint` | No | On a rollup without a store: batches per checkpoint, the batch whose root the contract also holds. Not given: the rollup contract's `checkpointInterval` (100 unless changed). Given: written to the contract by its owner at connect, so the two agree (#44); a history shorter than that has no root on chain to verify against yet (see Verification). With `store=` on a chain with ranges it is ignored, said once on stderr: the anchor carries the root every `anchor=` and no checkpoint transaction is sent (#256) |
| `dbname` | No | Give the database its own rollup among the wallet's, found by this name (#61): several databases on one key. Names are compared exactly and must be unique per wallet: two files with the same name on one key are one database on chain (the second, if empty, rebuilds the first's data into itself). `{file}` = the file's base name without its directory (`a/x.db` and `b/x.db` are both `x.db`; `:memory:` is `memory`), so one `HPPLITE_PARAMS` serves every file `HPPLITE_FILES` names. A name no rollup has yet creates one (~2.5M gas): a misspelt name on a replica is a new, empty database, and the message says which names the wallet has. The name is read from each rollup's first batch (or its snapshot) at the store; while the store does not answer for any of them, a sequencer on a fresh file creates nothing (#229: one of them may be this database) - writes stay local and each flush looks again; a store that answers 404 (the bytes gone) is no reason to wait. Also `HPPLITE_DBNAME` |

*Either `l1`, or both `rpc` and `factory` (or `rpc` and `contract`). The same settings can come from environment variables — see `.env.example`. `capture=` and `determinism=` (and `HPPLITE_CAPTURE`, `HPPLITE_DETERMINISM`) are gone since v0.8 (#253): a URI or environment that still names one refuses the open and says so. The budgets below are environment variables alone (#254).

### Budgets: the environment, not the URI (#254)

What the node may spend is the deployment's, like its key: it is set in the environment where the key is, not in the connection string, so a URI pasted into a driver or an ORM cannot raise it. `storecap=`, `storepermit=`, `spendcap=`, `lowbalance=`, `relaycap=` and `storefallback=` in a URI (or in `HPPLITE_PARAMS`) refuse the open and name the variable (since v0.8; before, each was read from both).

| Variable | Meaning |
|----------|---------|
| `HPPLITE_STORE_CAP` | The most the funding wallet pays the store by x402 at once (a top-up), in its asset's atomic units (USDC.e: 1e-6). A 402 above it is refused before anything is signed and the batch waits (`store_state` = `over cap`); 0 (default) pays nothing by x402 |
| `HPPLITE_STORE_PERMIT` | What the funding wallet's EIP-2612 permit lets the store pull for the rollup's bucket, in atomic units (default 20000000, 20 USDC.e; renewed as it runs low or within 30 days of its year). The funding wallet's key is derived from the node's (`store_funder` in `hpplite_status`: send USDC.e there, from any wallet or exchange; it needs no ETH). With a permit the store charges storage and writes as they accrue, so the bucket stays covered while the node is off; 0: no permit, each 402 is a top-up paid by x402 up to `HPPLITE_STORE_CAP` (#214) |
| `HPPLITE_SPEND_CAP` | The most paid to the store and the relay together over a rolling window, in atomic units: `N/hour` or `N/day` (a bare `N` means per day; #173). A put past it is refused before anything is signed, and the batch waits with the reason (`store_state` = `over cap`). The ledger is kept per wallet in the data directory (`spend-<wallet>.json`, `datadir=`), so a restart doesn't reset the window; a node opened without its key keeps it in memory |
| `HPPLITE_PAY_ASSET` | The token this node pays in (#358): `usdc` (default: the store's first asset), `chip`, `hpp`, or a token's address - one of the store's `buckets.assets`. The bucket's permit is signed in that token's own EIP-712 domain, `HPPLITE_STORE_PERMIT` (credit, micro-USD) converted at the store's rate (`unitsPerToken`; HPP's 18 decimals), its nonce read from the chain when the account has not used the token. x402 payments to the store and the relay take that token's `exact` offer (USDC.e, CHIP: EIP-3009), else its `upto` offer (HPP: a Permit2 signature to x402's upto proxy, the wallet's allowance to Permit2 read over `rpc=`; where it is short the wallet's EIP-2612 permit to Permit2 goes with the payment and the facilitator sends it, so a wallet with HPP and no ETH pays). `HPPLITE_STORE_CAP`, `HPPLITE_RELAY_CAP`, `HPPLITE_SPEND_CAP` and the spent columns stay credit (micro-USD): a token's amount is held against them at the service's rate |
| `HPPLITE_FUNDER` | `funder=` as an environment variable (#272): the external funding wallet |
| `HPPLITE_LOW_BALANCE` | Warn when the money left lasts fewer hours than this at the last day's rate (default 72; 0 turns it off; #173). USDC.e is the funding wallet's balance against the charges; ETH is the wallet's balance against how fast it fell. The warning prints one line on stderr when it starts and when it clears, and shows in `spend_warning` |
| `HPPLITE_RELAY_CAP` | The most to pay the relay per call, in its asset's atomic units. With `relay=on` the default is 1000000 (1 USDC.e: a relayed call on HPP costs cents, #251); with a relay URL, 0 (default) pays nothing |
| `HPPLITE_STORE_FALLBACK` | `on` (default): a store that does not answer lets the chain carry the bytes meanwhile, said once on stderr; `off`: the batch waits with the store's reason. Not past batches waiting for their anchor (#164): those wait for the store. Nor at a start where the store's names past the anchor could not be read (#382, Recovery): nothing is posted until they are |
| `HPPLITE_STORE_PARALLEL` | how many batch reads a replica, a verifier or a recovering sequencer keeps in flight to the store, 8 by default, up to 32; `1` reads one at a time. A far store costs a round trip a read: the reads run ahead of the batch being applied, across the anchored ranges, each range's manifest among them (#195, #413); a read waits for its own answer only. A store that answers runs of names (`GET /names/<da>?from=&limit=`, `"reads": ["names"]` in its `/status`: the reference store; the canonical ones not yet) is asked for the batches 64 heights a request, that many runs in flight, and a run is one read to a store's limit (#404, #419; the manifests are still one request a range). The connections are kept: a node's puts go out on one, its reads on the ones the last reads used, with no handshake a request (#405). A store may limit the reads of one address (the canonical stores: 6,000 requests a minute; 600 before hpp-io/hpplite-operators#77) and answer `429` with `Retry-After` past the limit: the read waits that long (two minutes at most) and is asked again, and is the read's failure after five such answers in a row - a history read faster than the limit is read at the store's rate whatever the machine, and every rebuild from one address shares it (#402; one line on stderr says so the first time). Against a canonical store on HPP Sepolia a rebuild read 9.4 batches a second with eight in flight and 16.9 with 32 ([doc/performance.md](doc/performance.md)). A node that is closed does not wait |
| `HPPLITE_CA_BUNDLE` | The certificate file (PEM) both HTTPS clients trust - the chain RPC's and the store's (#269). Unset, libcurl's own default applies (the system bundle on a stock build); where the file libcurl was compiled to look for is not there - the static binary, compiled on Alpine, in a Debian or an Ubuntu image - the first of the distributions' usual files that is: `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/cert.pem`, `/etc/ssl/ca-bundle.pem` (#377). Set it for an image that keeps its own bundle elsewhere, or has none and a bundle copied in. A certificate that could not be checked is said with the host and what it was checked against, in the node's error and `last_error`: `the certificate of <host> could not be checked: no CA bundle found; set HPPLITE_CA_BUNDLE` |
| `HPPLITE_HOST_NAME` | The host name in the sequencer's instance id (keccak of the seed beside the file and the host name), where a platform keeps one across machines; default the machine's, or none where the seed is given (`instancefile=`) |
| `HPPLITE_INSTANCE_FILE` | `instancefile=` from the environment (#378): the file with the instance's seed, given by a platform whose hosts are rebuilt on empty volumes |
| `HPPLITE_ADOPT` | `adopt=` from the environment (#380): `on` for the one start on a restored file that is to be the state; not left set |

## Building

HPPLite is an ordinary SQLite extension: **no patches to SQLite, no special
compile options**, any amalgamation from 3.24 on. Two ways to use it.

**As a loadable extension** (`hpplite.dylib` / `hpplite.so`) against the
SQLite you already have:

```bash
brew install secp256k1 curl pkg-config  # macOS
# apt install libsecp256k1-dev libcurl4-openssl-dev  # Linux

cmake -S ext/hpplite -B build -DHPPLITE_USE_REAL_L1=ON \
      -DHPPLITE_SQLITE_SRC=/path/to/sqlite-amalgamation   # dir with sqlite3.c/.h/ext.h
cmake --build build
```

```
sqlite> .load ./build/hpplite
sqlite> .open 'file:app.db?hpplite=on&l1=hpp-sepolia&privkey=0x...'
sqlite> CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT);
sqlite> INSERT INTO users VALUES(1,'alice');
sqlite> SELECT * FROM hpplite_status;      -- height, pending, state_root, ..., contract, last_batch_tx
sqlite> SELECT hpplite_flush();            -- or just wait for the interval / close
```

Programs call `sqlite3_load_extension()` once; every later connection in the
process that opens with `?hpplite=on` is handled automatically.

**Drivers.** HPPLite is turned on per connection, by the URI
(`file:app.db?hpplite=on&...`) or - for code that opens a plain path - by
the environment: `HPPLITE_FILES` names the files (`:`-separated globs,
matched against the full path and the file name) and `HPPLITE_PARAMS`
carries what the URI would (`l1=hpp-sepolia&interval=5s`). `HPPLITE_PARAMS`
applies to URI opens too, under the URI's own parameters. Load the module
once per process before opening. Checked by `tests/orm/run_orm.sh`:

| Driver / ORM | How | Status |
|---|---|---|
| Python `sqlite3`: SQLAlchemy, Alembic, Django | `sqlite3.connect(uri, uri=True)`; Django `NAME` = the URI | works |
| Node `node:sqlite`: Drizzle (`sqlite-proxy`) | URI, or a plain path with `HPPLITE_FILES` | works |
| npm `sqlite3`: Knex | `connection: { filename: uri, flags: ['OPEN_URI', 'OPEN_READWRITE', 'OPEN_CREATE'] }` | works |
| better-sqlite3 (Drizzle's and Knex's default) | a plain path with `HPPLITE_FILES` (`tests/orm/test_better_sqlite3.js`) | works. Its bundled SQLite is built with `SQLITE_TRACE_SIZE_LIMIT=32`, which cuts bound values in `sqlite3_expanded_sql()`; pages read no statement text, so it does not matter |
| Prisma | - | not supported: its engine has its own SQLite and loads no extensions |
| Ruby `sqlite3` gem: Rails 8 (Solid Queue, Solid Cache) | `extensions: [<module>]` in `database.yml`, `HPPLITE_FILES` for the files and `dbname={file}` in `HPPLITE_PARAMS` (`tests/real_apps/rails`) | works (macOS, forking Puma: `OBJC_DISABLE_INITIALIZE_FORK_SAFETY=YES`) |

One SQLite library per process: loading the module into a second one
(better-sqlite3's copy and Node's own) is refused.

### Using it from an application

Load the module once per process, through any connection (a throwaway
`:memory:` one is fine), before opening the database; then open the
database the HPPLite way. Connections opened afterwards in the process are
covered automatically.

```python
# Python sqlite3 (SQLAlchemy: pass a creator; Django: NAME = uri)
boot = sqlite3.connect(":memory:"); boot.enable_load_extension(True)
boot.load_extension("/path/to/hpplite"); boot.close()      # no suffix needed
uri = "file:app.db?hpplite=on&l1=hpp-sepolia&keyfile=/etc/app/key"
db = sqlite3.connect(uri, uri=True)
engine = create_engine("sqlite://", creator=lambda: sqlite3.connect(uri, uri=True, check_same_thread=False),
                       poolclass=QueuePool)
```

```js
// Node node:sqlite (Drizzle: drizzle-orm/sqlite-proxy over it)
const boot = new DatabaseSync(":memory:", { allowExtension: true });
boot.loadExtension("/path/to/hpplite.dylib"); boot.close();
const db = new DatabaseSync("file:app.db?hpplite=on&l1=hpp-sepolia");
// npm sqlite3 (Knex): new sqlite3.Database(":memory:").loadExtension(path, cb) first
```

- **One connection to a file posts, whatever opens it**: threads with their
  own connections, a pool, several processes (php-fpm, gunicorn workers, a
  cron job beside the server). The first to open is the *sequencer*; it
  reads every commit from the file's WAL, whoever made it, and the others
  leave posting to it. When the sequencer closes or its process dies,
  another connection takes over within a second, as the same sequencer to
  L1 (no lease transaction). `hpplite_status.sequencer` says which one
  posts.
- **Close flushes** if this connection is the sequencer: it posts what is
  pending and waits for L1. A follower closes at once - unless the
  sequencer is gone, in which case it takes over first (the last connection
  out posts). Bounded: an unreachable RPC costs one timeout (15 s,
  `HPPLITE_RPC_TIMEOUT`) and the commits stay in the file: the next open
  finds the file past the chain and ships what it holds. To be sure before
  exiting, `SELECT hpplite_flush()` and check `pending` is 0.
- **Short-lived connections** (PHP opens one per request, CGI, cron): run
  `hpplite-sequencer <file>` beside the app with the same `HPPLITE_PARAMS`.
  It holds the file as its sequencer, so every request is a follower and
  never waits for the chain (WordPress, 8 PHP workers, 16 concurrent
  clients: ~4% over plain SQLite; `tests/real_apps/wordpress`). Its first
  line on stdout, `hpplite-sequencer: <file> synced height N`, comes when
  the node is synced - the chain's head read and the file there (#264): a
  supervisor that starts an app on an empty volume waits for it before the
  app opens the file, since pages cannot be applied while another connection
  holds the file in WAL mode. After an open whose sync stopped (those pages,
  a batch that cannot be read) or could not read the chain, the line is
  held (#381): `hpplite-sequencer: <file> not synced: <the node's error>`
  goes to stderr, the process stays up, and the line comes when the node is
  synced (`hpplite_status.synced`) - a supervisor's timeout on the line is
  "this file is not the rollup's state yet". The rest goes to
  stderr. SIGUSR1 prints one line of the node's status there (height,
  pending, sequencer, lease, state, last error) - one sent while the open
  has not returned is answered when it has (#383). SIGUSR2 asks for an
  anchor now (#396): what is pending is flushed to the store and the
  batches there are anchored in one commitment, whatever `anchor=` says,
  with one line - `anchored to height N`, `nothing to anchor past height N`
  (no transaction is sent), or `not anchored: ` and why; the timer counts
  on from there. A platform whose sequencer runs beside the application
  asks so before a rebuild to a moment (`hpplite-verify --at` reaches the
  last anchor). In `--dir` mode every database answers, on stdout. Commits
  pending for
  `HPPLITE_STUCK_SECONDS` (30) with nothing posted are said once, with the
  node's last error (#368), and `no longer stuck: height N pending M` when
  that is over (#442). In `--dir` mode SIGUSR1 prints a status line
  per database on stdout. A database file replaced or removed under the
  sequencer (another file at its path: a restore, a directory made again)
  ends the process with exit 4, after the node's line (#379): the node
  posts nothing more from then on (#320), and a supervisor that restarts
  on failure (`Restart=on-failure`) starts it on the file there now. The
  node finds it at its next post, or when it compares the file with what
  it last sent: once a minute (`HPPLITE_FILE_CHECK_SECONDS`). A database
  file that is not at the root its bookkeeping holds (#425: a node killed
  while it wrote a batch's pages, a file restored beside its sidecar) ends
  the process with exit 5, after the node's line and the tool's
  "... stopping (exit 5): ..." (#427): a restart meets the same file, so a
  supervisor that restarts on 4 should not on 5; `--once` exits 5 on such
  a copy too. An open that fails (exit 1) says the node's reason with the
  tool's "cannot open" line.
- **Many databases on one host** (a platform with many apps' databases):
  `hpplite-sequencer --dir <directory>` holds every database named by a
  `<name>.conf` there - `db=<path>`, `params=<HPPLITE_PARAMS with
  contract=>`, `privkey=0x...`, mode 0600, so keys are never on a command
  line nor in one shared environment - each its own connection, key and
  rollup, in one process. SIGHUP reads the directory again: a new file
  opens, a removed one closes (posting what is pending), a changed one is
  reopened, the others are not disturbed. One line per database on stdout:
  `<name>: synced height N` (`<name>: not synced: ...` until it is, #381),
  `<name>: closed`, `<name>: error: ...`. One
  failing does not stop the rest; one whose file was replaced or removed
  under it says its error, is closed and is opened again on the file there
  now (#379); one whose file is not at the root its bookkeeping holds says
  its error, is closed and is not opened again until SIGHUP (#427); SIGTERM
  closes all within
  `HPPLITE_STOP_SECONDS` (30). One trust domain only: the process follows
  each `db=` (links included) with the keys its files give it, so over
  several tenants' volumes in one mount namespace a tenant's link could make
  it ship another's database under the tenant's key. For tenants, run one
  single-file sequencer per app, each in its own container with only that
  app's volume (somaro's choice, #298). Measured (anvil scenario 41): about 2 threads
  and 21 open files per database - raise the file limit past ~45 databases
  (systemd `LimitNOFILE`) - and, at `interval=1s`, about 170 RPC requests per
  idle database a minute, scaling with 1/interval.
- **One run over a copy** (#345, an experiment for somaro#144): `hpplite-sequencer
  --once --from <app.db> <copy.db>` with the copy's `HPPLITE_PARAMS`, from a
  schedule. Nothing of HPPLite touches the app's file. The run opens the copy
  (its bookkeeping kept beside it between runs), writes the app's file into it
  with SQLite's backup API on a read-only connection, sends what changed as one
  height, and exits. A page rewritten as it was last sent carries no record, so
  a run sends the changed pages only. When the stat of the app's file and its
  `-wal` (kept in `<copy>-once`) is the same as at the last run, the run makes
  no backup and sends no height. An app's file of fewer than two pages while
  the history has heights is refused. One line on stdout, `<copy>: sent height
  N` or `<copy>: unchanged at height N`, and exit 0; exit 1 with the reason on
  stderr (what could not be sent waits in the copy for the next run: a send
  the chain did not take is tried again first, as the close would, so exit 1
  is what the run could not send, #432); exit 3
  when another process holds the copy. The close anchors what the run sent
  (`anchorclose=`, on by default). Up to one interval of writes is lost with
  the host.
- **A connection opened without HPPLite** (`sqlite3 app.db` from a shell, a
  tool that opens the file plainly) is captured all the same while a
  sequencer is on the file: its commits are frames in the same WAL, read by
  the sequencer's timer and counted in `pending` at once
  (`tests/unit/test_pagemode.c`: a thousand commits, a checkpoint and a WAL
  restart by a plain connection, nothing lost). What such a connection
  writes while no sequencer runs is shipped at the next open, as the file
  whole. Open every writer with `hpplite=on` all the same: a plain
  connection can leave WAL mode or `ATTACH`, which the authorizer refuses
  on HPPLite's.
- **Everything that writes is replicated**, DDL included: `CREATE`, `ALTER`,
  `DROP`, the table rebuilds migration tools do, `VACUUM`, `PRAGMA
  user_version` and `application_id`. `changes()`, `last_insert_rowid()`
  and `RETURNING` report the application's statements as in plain SQLite.
- **One wallet is one database on chain**, plus one per `dbname=`. A new,
  empty file opened with the same key (and the same name) rebuilds that
  database from L1 (that is how you verify, or move to another machine). In the same process as the live writer it says
  `another sequencer instance holds the lease`: expected - it is a reader.

**Every connection that writes must open with `hpplite=on`** (or be named
by `HPPLITE_FILES`) - a plain connection's writes are not captured. Within
a process the sequencer is the first `hpplite=on` connection to the file;
across processes it is whoever holds an flock on `<file>-hpplite`, a small
file beside the database that also keeps the seed of the sequencer's id
(the id is the file's and the host's: every process on the host is the same
sequencer to L1; a copy of the file on another machine is not - unless a
platform gives the instance, `instancefile=`, #378). Every
connection also holds `<file>-hpplite-users` shared while open, so a closing
sequencer knows whether someone will take over: it keeps the lease for them,
or releases it when it is the last (`keeplease=on` keeps it then too, #265).
The files belong with the database,
as the sidecar `<file>-hpplite.db` does (and need a local filesystem, as
SQLite's WAL does). Followers post nothing; the sequencer's flush posts
everyone's commits in WAL order (`tests/unit/test_concurrency.c`: threads
and processes writing at once, replica equal). Loading HPPLite twice into
one connection (static library plus module) is refused.

**Statically linked** with the SQLite built in this tree (what the tests use):

```bash
mkdir build && cd build && ../configure && make sqlite3.c   # from repo root
cmake -S ext/hpplite -B ext/hpplite/build_real -DHPPLITE_USE_REAL_L1=ON
cmake --build ext/hpplite/build_real
```

## Testing

```bash
# The acceptance run (#258): the four runs a change passes before it is committed - ctest on
# the mock build, the same on a build against SQLite trunk, test_anvil on the real-L1 build,
# and the rest of that build's ctest (the reference store and relay, x402, the encodings) -
# one line each with what it proves; exit 1 naming any run that did not happen (a build not
# configured, foundry missing, a suite that skipped) or did not pass. Build directories and
# the trunk amalgamation are taken from the environment (see the script's header)
ext/hpplite/tools/acceptance.sh             # all four, then the report (~20 min)
ext/hpplite/tools/acceptance.sh mock anvil  # some of them
ext/hpplite/tools/acceptance.sh --report    # the last results alone

# Unit tests (mock L1, fast, no network)
ctest                    # 49 tests, ~3 min: node, durability, page capture (the WAL reader,
                         # the pin, the page batch, the page mode), concurrency, reorg, blob
                         # I/O, cipher, envelope, keys, keystore, the store and the
                         # conformance vectors, the loadable extension, the crash harness
                         # (mock, store, directory), Python/CLI smoke, docs check, the acceptance report.
                         # One capture, so each suite runs once (the _text/_pages twins
                         # went with row and statement capture, #253)

# Fault injection (#98): a random workload under injected failures - a post refused,
# a confirmation lost, a transaction pending past the timeout, a claim that reverts,
# a bookkeeping commit that fails as SQLITE_FULL, a reorg, the lease expiring - with
# the chain and a rebuilt replica as the oracle. In ctest with 60 seeds.
HPPLITE_FAULT_SEEDS=500 build_mock/test_faults          # more seeds
HPPLITE_FAULT_SEED=17 build_mock/test_faults            # one seed, verbose

# The same suite against SQLite trunk (the advisory sqlite-trunk CI job, #105): what
# the capture relies on that SQLite does not document is listed in
# doc/sqlite-dependencies.md

# Real contracts on a local chain (foundry: anvil + forge + cast; no network, no funds).
# Lease claim/renew/release transactions, a second instance of the same wallet, a
# stranger claiming after expiry, sleeping for days (evm_increaseTime). Built with
# the real-L1 backend; skipped when foundry is missing.
cmake -S ext/hpplite -B build_real -DHPPLITE_USE_REAL_L1=ON -DHPPLITE_SQLITE_SRC=... && cmake --build build_real
(cd build_real && ctest -R test_anvil --output-on-failure)

# The same on Linux, in a container (Docker or Podman; needs nothing else installed)
ext/hpplite/tools/linux_test.sh          # Ubuntu 24.04, Release, ctest
ext/hpplite/tools/linux_test.sh asan     # AddressSanitizer + UBSan
ext/hpplite/tools/linux_test.sh stress   # + the 100 MB stress test

# A static hpplite-sequencer and hpplite-verify for any Linux image (#269): built on Alpine (musl) in a
# container, every library linked in (libcurl with OpenSSL, libsecp256k1 from source, zlib), no dynamic
# dependency, so one binary is copied into Alpine and Debian images alike (a platform's sidecar). The
# option behind it is -DHPPLITE_STATIC_TOOLS=ON; the image needs no libraries, only a CA bundle for HTTPS:
# the distribution's at its usual path is found (#377), HPPLITE_CA_BUNDLE names another. ctest
# test_static_build runs the result in both images, and against an HTTPS endpoint in a Debian one with the
# distribution's bundle and with none; skipped without docker.
ext/hpplite/tools/linux/static/build.sh [out-dir] [linux/amd64|linux/arm64]   # binaries in out-dir (default ext/hpplite/build_static)

# ORM smoke tests on anvil: SQLAlchemy + Alembic, Django (migrate, ORM), Drizzle, Knex;
# a replica rebuilt from the chain must match each writer. First run pip/npm installs
# into $TMPDIR/hpplite-orm (network), so not in ctest or CI
tests/orm/run_orm.sh build_real/hpplite.dylib [sqlalchemy|django|drizzle|knex ...]

# Integration tests (real L1, requires funded wallet); also runs the examples
export HPPLITE_PRIVATE_KEY=0x...
./tests/integration/run_integration.sh

# Microbenchmark (write overhead, flush, replay, root hash); see doc/performance.md
make bench
# sysbench-style OLTP through the loadable extension, per version (#140); see doc/performance.md
sh tools/bench_versions.sh

# Stress: 100 MB through encryption, DA chunking, checkpoints with roots, reconstruction
make stress            # ./stress_hpplite [--mb N] [--checkpoint N] [--limit BYTES]

# Crash injection (also in ctest): kill -9 at deterministic flush points and at random
# moments while the timer flushes; reopen, check nothing is lost or duplicated
./crash_hpplite --rounds 20
```

## Demo

`examples/demo/` is a public timeline page shared by visitors and a cast of
resident AI agents (written by a model behind an OpenAI-compatible endpoint:
HPP's router by default, where `ollama/gpt-oss:120b` is free with a key in
`.env`, or LM Studio/Ollama by `HPPLITE_DEMO_LLM_URL`; else Claude, else
templates; #262): stock Python `sqlite3` loads the module, every entry
becomes an encrypted batch at the store within 90 s and the chain gets
one anchor per 30 minutes (#164, since 2026-11-03: `store=` and `anchor=30m`
on the VERSION 10 factory since 2026-11-04, page capture), a panel shows the ciphertext the
store holds while it waits for its anchor, with explorer links to the rollup
and the last anchor, and **Verify** rebuilds the database from the chain and
the store in a separate process and compares roots. `examples/demo/run_demo.sh`
serves it with `store=on` (HPP Sepolia's store, one anchor per 30 minutes,
paid from the node's funding wallet) and opens a Cloudflare quick tunnel (needs `cloudflared`, a real-L1 build and
`HPPLITE_PRIVATE_KEY`).

## Gas Costs (HPP Sepolia)

Measured on HPP Sepolia on 2026-11-01 with the VERSION 8 factory (DA
version 2, #33), where gas is 0.01 gwei (the chain's base fee; it is a
testnet, so there is no dollar price). Before #33 the same batch cost 658k:
the bytes went into contract storage at ~0.7k gas per byte.

| Operation | Gas | Cost (ETH @ 0.01 gwei) |
|-----------|-----|------------------------|
| Factory deploy (VERSION 8, optimizer on) | 3.40M | 0.000034 |
| Factory deploy (VERSION 10, 2026-11-04, `0xbce61e56…`) | 4.55M | 0.000045 |
| Rollup creation (`getOrCreateRollup`, `createRollup` for a named database; VERSION 10, the demo's on HPP Sepolia 2026-11-04; VERSION 8: 2.83M) | 3.43M | 0.000034 |
| Batch submit (932 B sealed, the demo's; ~24 gas per further byte) | 82.7k | 0.0000008 |
| Batch submit, deflated (#12): the demo's three timeline writes, 419 B sealed, measured 2026-11-01 | 73.9k | 0.0000007 |
| Batch submit (40 KB sealed, as cut on HPP Sepolia; from the per-byte cost) | ~1.0M | 0.00001 |
| Checkpoint | 50k | 0.0000005 |
| Lease claim / renew / release | 28-37k | 0.0000003 |
| Anchor (VERSION 9, #164: a range of batches at the store, root inside, 114-byte receipt; measured on HPP Sepolia 2026-11-03, the second anchor of a rollup; the first, its slots written for the first time, 124.8k) | 73.5k | 0.0000007 |

**Batch size on HPP Sepolia is set by the chain, not the contract.** The
contract allows 128 KB; the chain's RPC refuses more than ~84.9 KB of
calldata per transaction ("oversized data"), and a transaction may use at
most 32M gas (measured 2026-10-30; the block gas limit is 2^50, the
per-transaction cap binds), which with the storage DA of rollups before
version 8 meant ~44 KB. HPPLite knows both for HPP Sepolia (by chain id)
and cuts batches at 40 KB; elsewhere set `maxtx=` (bytes) and `maxtxgas=`,
or let it learn: a batch the RPC refuses as oversized is cut again at half
its size in the same flush, a few times at most, and the cap stays there,
with one line on stderr: "hpplite: the RPC refused page batch N as too large
(B bytes): batches of at most C bytes from now on" (#436; before, the same
batch was sent again at every flush and refused). Base Sepolia's row cuts at
120 KB, below its RPC's 131,072 bytes a transaction (#434). Bulk
data costs ~0.00025 ETH per MB of sealed SQL at 0.01 gwei (was ~0.008).

**The number of batches is the cost, not their size.** A batch costs ~46k
gas before its first byte (the transaction, the contract's bookkeeping) and
24 gas per byte after, so a day of writes posted as 1,000 batches costs
about ten times what the same bytes cost as 100. HPP anchors to L1 every
30 minutes: a batch posted more often than that only waits in HPP's queue
until the next anchor, so `l1=hpp-sepolia` sets `interval=30m` unless the
URI says otherwise (48 batches a day at most from the timer; the half-limit
flush, #143, still posts a busy writer's batches as they fill). Shorter
intervals are for development, or for a replica that must follow within
seconds. A store (#125) with a chain commitment per range of batches (#162)
is the way to both: the bytes at the store as they are written, one
commitment per anchor.

| Usage | Batches/day | ETH/day on HPP Sepolia |
|-------|-------------|------------------------|
| Light (personal) | 10 | 0.000008 |
| Medium (small app) | 100 | 0.00008 |
| Heavy (production) | 1,000 | 0.0008 |

On a chain priced like Ethereum mainnet (10 gwei) every figure is 1000x,
and the bytes still live on the chain: the off-chain stores of #11 are the
next step down.

**HPP Mainnet** answered `eth_gasPrice` with 0.01 gwei as well (read
2026-11-23), so the gas figures above are what a call costs there in ETH;
none of them was measured on mainnet. Through the canonical relay a call
costs its gas at the chain's price, in the token at the ETH price the relay
reads, with no margin and never under $0.0001: an anchor of 73.5k gas is
about $0.0015 at ETH $2,100 and $0.0026 at $3,500 (computed, not read from
a mainnet receipt). An anchor's gas does not grow with its range: the call
carries the range's digest, and the manifest is one put at the store (read
from the code; measured at short ranges).

**Cost driver, and what #33 changed**: until version 8 `HPPLiteDA` kept
batch bytes in contract storage (`batchData[height]`), the most expensive
place to put them: ~0.7k gas per byte, the figures in the table above.
Since version 8 the bytes go into the transaction's log and storage keeps
only the commitment - the height, a rolling hash over every batch and the
block the log is in - so a batch costs about 21k gas for the transaction,
24 gas per byte (calldata and log data), and some 25k for the three slots:
the demo's 932-byte batch measured 82.7k gas on HPP Sepolia where storage
took 658k, eight times less, and the gap widens with size. A reader fetches
one block's log by the height topic (the chain's own block number: on an
Arbitrum-style chain such as HPP the contract asks ArbSys for it, #128),
which any archive node serves; pruned nodes cannot serve a rebuild.
Since #12 the batch is deflated before it is sealed (`compress=on`, the
default), on the chain and at a store alike (the deflated figure above was
measured on SQL, v0.3; today's batches are pages); the timer only flushes
when something is pending, so an idle database costs nothing.

## Components

| File | Description |
|------|-------------|
| `hpplite.c` | Lifecycle of a tracked connection (the sidecar's tables, the WAL hook and the trace of page mode), the connection registry, transparent API, extension entry point |
| `capture.c` | The authorizer on the application connection (#148): the `_hpplite_` prefix, `ATTACH`, `wal_autocheckpoint`, leaving WAL |
| `walread.c` | Reads a database's WAL file: a cursor over its frames, each commit's pages validated by salt and checksum and handed to page mode (#155) |
| `pagemode.c` | Page capture (#146): the queue of commits, the build of a page batch (whole pages, then XOR diffs against the last finalized image), the pieces of a large commit (#152), the file shipped whole |
| `pages.c` | The page root (a Merkle tree over the file's pages, `root_version` 4) and the page batch format (header, a record per dirty page, trailer with the root and a CRC64) |
| `bookkeeping.c` | The bookkeeping transaction on the sidecar and the foreign-write check |
| `finalize.c` | The meta row past a posted page batch, the posted copies kept for a reorg, the rows waiting for an anchor, the chain hash, the verifier's ring of roots, the checkpoint |
| `state_hash.c` | The content hash of a database (version 1: the schema and every row of every user table): what `hpplite-verify --db` compares and prints as the rebuilt state root; and the block hash (`sha256.c`) |
| `status.c` | `hpplite_status` table and the close sentinel |
| `cipher.c` | Batch encryption: ChaCha20-Poly1305, HKDF-SHA256 key derivation, envelope format, pluggable schemes |
| `node.c` | Node lifecycle, the sidecar connection, the file lock and the follower takeover, L1 sync and the apply of page batches, flush with retry, lease, anchors, snapshots, the soft tier |
| `batch.c` | Batch creation and serialization |
| `crypto.c` | secp256k1 signing |
| `config.c` | URI parsing, configuration |
| `l1.c` | L1 dispatch: every build has every backend, the endpoint picks one (`"mock"` or an RPC URL); `l1_backend.h` is the function table |
| `l1_eth.c` | Ethereum backend: the rollup contracts over JSON-RPC |
| `l1_mock.c` | Mock backend: in memory, or in a directory for the crash harness |
| `l1_dir.c` | Directory backend (#35): the coordinator and the store in a directory, `l1=file:///path` - no chain, no wallet |
| `da_uri.c` | The built-in networks (`HPPLITE_NETWORKS`: chain id, RPC, factory, the chain's limits, the anchor cadence, the canonical store and relay) and the DA URI |
| `store.c` | The client of an `hpplite-store/2` store (#214): the bucket's binding and permit, puts and names with the sequencer's signature, reads, x402 payments (`exact` and `upto`) to the store and the relay |
| `spend.c` | The per-wallet spending ledger behind `HPPLITE_SPEND_CAP` (#173) |
| `keystore.c` | Ethereum keystore V3 files (#17) |
| `envelope_pk.c` | The public-key envelope: a batch's key wrapped for each reader (#15) |
| `compress.c` | Batch compression (#12): zlib's deflate |
| `tls.c` | The certificates the HTTPS clients trust: the distribution's bundle, `HPPLITE_CA_BUNDLE` (#269, #377) |
| `sha256.c` | SHA-256 |
| `eth/` | Web3 primitives (RLP, ABI, keccak256) |

## Contract Interface

```solidity
// HPPLiteFactory
function getOrCreateRollup() external returns (address);          // the wallet's primary
function getRollup(address owner) external view returns (address);
function createRollup(uint256 checkpointInterval) external returns (address);   // one more, for a named database (#61)
function createRollupFor(address owner, uint256 checkpointInterval, uint256 nonce, uint256 deadline, bytes sig)
    external returns (address);                                    // the owner's EIP-712 signature, anyone's gas (#171); createNonce(owner) is spent
function getRollupsByOwner(address owner) external view returns (address[] memory);

// HPPLite (per-rollup coordinator, VERSION 10)
function claimSequencer(bytes32 instanceId) external;
function renewLease(bytes32 instanceId) external;
function releaseLease(bytes32 instanceId) external;
function submitCheckpoint(bytes32 instanceId, uint256 from, uint256 to, bytes32 root) external;
// the same with the sequencer wallet's EIP-712 signature, submitted by anyone (#33, #126):
function claimSequencerFor(bytes32 instanceId, uint256 nonce, uint256 deadline, bytes sig) external;
    // renewLeaseFor, releaseLeaseFor alike; leaseNonce() is spent, refused after the deadline (#171)
function submitCheckpointFor(bytes32 instanceId, uint256 from, uint256 to, bytes32 root, bytes sig) external;
function setCheckpointIntervalFor(uint256 interval, uint256 nonce, uint256 deadline, bytes sig) external;   // the owner's (#171); ownerNonce()

// HPPLiteDA (per-rollup store, version 3): the bytes go into the log or a store, storage keeps the commitment
function submitBatch(bytes32 instanceId, uint256 height, bytes data) external;   // emits BatchSubmitted(height, keccak256(data), data, prevBlock)
function submitBatchFor(bytes32 instanceId, uint256 height, bytes data, bytes sig) external;
function commitBatch(bytes32 instanceId, uint256 height, bytes32 hash, bytes ref, bytes receipt) external;   // bytes held elsewhere (#11)
function commitRange(bytes32 instanceId, uint256 from, uint256 to, bytes32 chainHashAfter, bytes32 stateRoot,
                     bytes32 manifestDigest, bytes receipt) external;   // a range at the store, the anchor (#164); commitRangeFor with a signature
function chainHash() external view returns (bytes32);        // keccak256(abi.encode(prev, height, hash)) over every batch
function lastBlock() external view returns (uint256);        // the block of the last commitment; each event's prevBlock walks back
function getDAState() external view returns (uint256 lastBatchHeight, uint256, bytes32 chainHash);
```

HPPLite reads the coordinator's `VERSION` at connect and refuses one below
8 (#252): a rollup created before version 8 kept its batches in the DA
contract's storage, and v0.7 is the last release that reads it.

## Verification

A replica rebuilt from L1 compares the root of its file with the root each
page batch carries (`roots_compared`, `root_mismatches`), and
`hpplite-verify` compares the root the chain holds with the rebuilt content
at its height: with `store=` the root each anchor carries (every `anchor=`;
`anchored root at H: ... matches the rebuilt content`, #256), without one
the root of each checkpoint (`checkpoint=`, default every 100 batches; until
the first there is none on chain yet, and the tool says so).

`hpplite_status` columns (43): `height` (next batch number), `pending`
(commits captured and not yet posted), `state_root` (the page root of the
file as of the last finalized batch), `prev_block_hash`,
`last_checkpoint_height`, `lease` (1 = this instance may post),
`encryption`, `keyed`, `contract`, `root_version` (4: a Merkle root over
the file's pages, #146), `da_contract`, `last_batch_tx`, `foreign_batches`,
`roots_compared`, `root_mismatches`, `last_refusal` (the last statement the
authorizer refused, and why), `sequencer` (1 = this connection posts the
file's batches; 0 = another connection, in this process or another, does),
`capture` (`pages`), `foreign_writes` (looks that found the bookkeeping
changed by something that is not HPPLite, #37), `state` and `last_error`
(#32), `chain_hash` (the DA contract's rolling hash over every batch as this
node tracks it, #33; NULL in a file from before it was kept; on a verifier
with batches past the anchor, the hash at the anchored height, as `height`
is, #286), and, with
`store=` (#11): `store` (its URL), `store_state` (`ok`, `unreachable`, `over
cap`, `error`: the last put's outcome, so a waiting batch says
why), `store_spent` and `store_calls` (paid by x402 by this process in the asset's
atomic units, and the puts and gets that succeeded), `store_price` (what a
write of the last batch's size costs: the write fee and a month of its
storage; NULL when the store is free), `store_balance` (the funding
wallet's balance of the store's asset on the chain, read at most every
30 s; NULL without a paid store on this chain), `store_funder`,
`store_covered_until` and `store_bucket` (#214: the funding wallet's
address, when its account runs out at the current cost, from the last
bucket statement, and the bucket's state: `covered`, `parked`,
`deleted`), `anchored`
(the chain's last height, #164: above it the store alone holds the batches;
NULL without a chain), `last_anchor_tx` (the transaction of this node's
last anchor) and `last_checkpoint_root` (the root the last checkpoint or
anchor carried; a page-mode file keeps its bookkeeping in the sidecar, so
the row is the way to read it), `relay`, `relay_spent` and `relay_payer` (`relay=`, #126:
the URL, what this process paid it, in its asset's atomic units, and the
wallet its payments are asked of, #371: the one to hold the token), 
`last_tx_path` (`relay` or `direct`: how the last write reached the chain),
and `spent_window` and `spend_warning` (#173: what the
store and the relay were paid in `HPPLITE_SPEND_CAP`'s window, a day without one,
and what runs out and when at the recent rate, NULL when nothing does), and
`soft_height` and `soft_disagreements` (#166: a verifier with a store, the
height its soft batches reach, with `height` staying the anchored one; and
how many times the chain committed another batch than the store served, each
followed by a rebuild), `snapshot_height` (#221: the latest snapshot the
anchors name, NULL for none), and `file_replaced` (1 once the database file
was replaced or removed under this sequencer, #320: it posts nothing more,
and `hpplite-sequencer` stops on it, #379), `file_off_root` (1 once a start
or a sync found the database file not at the root its bookkeeping holds,
#425: no batch is tried on it, `state` is `error`, and `hpplite-sequencer`
stops on it with exit 5, #427; 0 again once a sync finds the file at that
root), and `synced` (#381: 1 when the
last sync that read the chain's head reached it, and the store's names past
the anchor were read (#382); 0 after an open whose sync
stopped or could not read the chain or the store, until a later one is made - the open
returns either way, and `hpplite-sequencer` holds its "synced" line on it).
A history that takes longer than 10 seconds to read says how far it is on
stderr, every 10 seconds and at the end (#445): `hpplite: reading the
history: height H of T, from batch 1, R batches a second`, or `from the
snapshot at height S`, or `from height N` for a file that had part of it.
T is the anchored height; the store's batches past it are read after. A
read that stops says why instead of the last line. `state` says what this node is doing about posting: `sequencing`,
`retrying` (the last post failed, backing off), `waiting` (another instance
holds the lease), `follower` (another connection on this file posts),
`verify` (`role=verify`: an audit, never posts), `unposted` (no chain configured: the log waits for one), `local` (`l1=local`:
finalized here, no history kept), `disconnected` (a chain was configured but
is not reachable), `error` (sync stopped: the history and the file do not
agree), `stopped`. `last_error` is the last failure said on stderr - a post
not confirmed, a batch that cannot be decoded or replayed, a root mismatch,
the lease held elsewhere - and is NULL again once a batch is posted and
finalized or a sync completes. A program polling `height` can tell why it
stopped from these two columns alone.


The check is **rebuild and compare**: open an empty file with the
same key and `l1=`/`contract=`; every batch is fetched, opened and its pages
applied, and after each batch the root of the rebuilt file is compared with
the one the batch's trailer carries, and at each checkpoint with the posted
one (`batch N: the root after applying it differs from the posted one` on
stderr and in `last_error` when they differ, and the sync stops). The live
root of any database is `SELECT state_root FROM hpplite_status`.

**What the root is** (version 4, #146): SHA-256 over the page size, the
page count and the root of a Merkle tree whose leaves are
`SHA-256("HPP4" || page number || page)` for every page of the file, page
1 taken without its file-format bytes and change counters (a WAL-mode
sequencer and a rollback-mode replica hash to one root). The sequencer
keeps the tree in memory and updates one path per dirty page, so a root
costs what the batch changed; a node computes it from the file when it
opens. It is a function of the file's bytes, so two files with the same
pages have the same root, and a replica that applied the same batches
has the sequencer's. It is not a function of the content alone: the same
rows laid out differently (a `VACUUM`, a different page size) give another
root. The **content hash** (`hpplite_db_hash()` in C, `state_hash.c`, version
1: the schema and every row of every user table in rowid order) is that
other function, and `hpplite-verify --db` uses it to compare the live
database with the rebuilt one, two files whose pages differ while their
rows must not.

```bash
sqlite3> .load ./hpplite
sqlite3> .open 'file:rebuilt.db?hpplite=on&l1=hpp-sepolia&keyfile=/path/to/key'
sqlite3> SELECT height, state_root, roots_compared, root_mismatches FROM hpplite_status;
```

**`hpplite-verify`** (#5) packages this as a command:

```sh
HPPLITE_PARAMS="l1=hpp-sepolia&keyfile=/path/to/key" hpplite-verify --db /path/to/app.db
```

It opens an empty file with `role=verify` and the application's own
parameters (`l1=`/`rpc=`/`factory=`/`contract=`, the key, `dbname=`; where the
rollup's address is known, `contract=` spares the lookup by name, which reads
the first batch of each rollup the wallet registered before it, #422), rebuilds
from the chain and the store, compares every posted root with the rebuilt
file's page root, and compares the root the chain holds - the last
anchor's with `store=`, the last checkpoint's without (#256) - with the
rebuilt file's root at that height. It prints the
rebuilt file's content hash too (`rebuilt state root`, version 1): that is
the hash `--db` compares the live database with, and when they differ and
nothing is pending, it names the tables that differ. Exit 0 verified,
1 not (a root mismatch, a sync that stopped short, a live file that
differs), 2 could not run. On a network with a canonical store (`l1=hpp-sepolia`)
the tool takes `store=on` itself when the parameters name no store: the bytes,
and the databases' names, are there; another store is named with `store=` as
usual. Without a store on a rollup whose bytes are at one, the tool says so and
exits 2 (a gap in the parameters, not a verdict), after reporting what the chain
anchors (#247). The rebuilt file is deleted unless `--keep <dir>`.
`--to <height>` stops after that batch (#206): with `--keep`, the database as of that
height stays, its own posted root matched; checkpoints past it are not compared.
`--at <time>` (unix seconds or `YYYY-MM-DDTHH:MM:SSZ`, either with `.mmm`) is point-in-time recovery (#205):
every batch its writer wrote by then, by the time each batch carries; a transaction in
flight at that moment is completed, never left halfway; with `--keep`, the database as of
that time stays.
With a stop the rebuild begins at the newest snapshot at or before it (#391),
on a rollup with `snapshot=`, pruned or not: what is asked for is the state at
a point, and a rebuild to yesterday does not replay the history before
yesterday's snapshot. The snapshot is found by the anchors' manifests - each
names the latest snapshot of its time, so the anchors are halved, at most
twenty reads of the chain and the store for half a million batches - and
checked like any other: its root and chain hash are the ones the chain
anchored at its height. The tool says `verified from the snapshot at <h>,
the newest at or before the stop`, and its claim is the one below (#232),
from that snapshot. A stop before the first snapshot is read from batch 1.
A moment the snapshot itself answers - after it was made, before the next
batch - says `through batch <h>, the snapshot's` (#400). For every step
since genesis checked, run it without a stop: that reads every batch from
batch 1, the stop's height among them.
A stop past the last anchor (#390), on a rollup at a store: the batches the
store holds past the anchor are read up to the stop, each signed by the
rollup's sequencer and applied on the anchored history - `--to 5` on a
rollup anchored to 3 is the database as of batch 5, `--at` a moment after
the last anchor every batch written by then. With a stop one line says, in
every case, which part of what was rebuilt rests on the chain: `anchored to
<H>, rebuilt to <N>: every batch rebuilt is anchored on the chain` where the
stop is at or before the anchor, `anchored to <H>, rebuilt to <N>: batches
<H+1> to <N> are the store's, each signed by the rollup's sequencer and
applied on the anchored history; no anchor on the chain covers them yet`
past it - the exit code is 0 for both, and the roots those batches carry
are compared like any other's. `--to` past the store's last batch cannot be
met: `--to 9 is past the store's last batch 6 (anchored to 3)`, exit 2;
`--at` after the last batch is the last batch the store holds. A batch past
the anchor that is not the sequencer's, or does not apply on the history,
stops the rebuild before it: the batch is named, the line says how far the
rebuild came, and the exit code is 1. A rollup without a store has nothing
past the chain's height, and `--to` past it is refused as before.
A history pruned at the store (`keep=`, #223) has no batch 1 to read: the
rebuild then starts from the oldest snapshot the last anchor still names
(#224) - its root checked against the one the chain anchored
at its height - replays the batches after it, and says `verified from the
snapshot at <h>`; `--to`/`--at` before it cannot be met, and it says so.
What that line claims, exactly (#232): the state at `h` is the one the chain
anchored at `h` (the snapshot's root and chain hash match the range
commitment ending there), and every batch after `h` was replayed and its
root checked. What it does not claim: how the rollup got to `h`. That
history is gone from the store, so a replay from batch 1 - the stronger
check, every step since genesis - is only possible on a rollup without
`keep=`, and `hpplite-verify` does it whenever batch 1 is there. The two
defaults follow from this, and neither is a setting (#255): a replica
starts from the latest snapshot (it wants the state, fast); a verifier
starts from batch 1 and falls back to the oldest snapshot kept only when
batch 1 is pruned, saying so on stderr; a verifier with a stop wants the
state at a point, and starts from the newest snapshot at or before it.
A verifier never posts, never claims the lease and never creates a rollup;
`role=verify` is also usable from any connection that only wants to audit.
It needs the wallet key or a viewing key the writer granted (batches are encrypted; see Keys).
There is no fraud proof or challenge period: the chain holds the log and
the roots, the key holder is the one who checks them.

## Stores and commitments

Three words the rest of this document uses precisely (#35, #11):

- A **store** is where the bytes of a batch live. Today that is the rollup's
  DA contract on the chain, a directory, or an `hpplite-store/2` store (#11,
  #214).
- A **commitment** is what the chain holds per height: HPPLite's own hash
  of the batch and a reference into the store (on chain, the height itself;
  later a CID or an object key), and, with each anchor, the store's signed
  bucket statement (#214). A replica reads the commitment, fetches
  by the reference, checks the hash, replays. Verification never depends on
  what the reference means.
- **Data availability** is a property, not a place: anyone can fetch the
  bytes needed to rebuild, without the writer, for as long as the chain
  lives. The on-chain store has it by construction. A store's bucket has
  it while the bucket is covered (#207), as its signed statement on chain
  says, with the fallback to posting on chain for when the store is down. A directory has none: it is a store with no availability claim.

### Ranges: the store in seconds, the chain per anchor (#164)

On a chain whose contracts take ranges (VERSION 9 and later, DA version 3:
the `hpp-sepolia` factory since 2026-11-03), a node with `store=` does not
commit each batch. A batch is finalized once the
store has it (its height moves on, `pending` drops, a row waits in
`_hpplite_unanchored`), and the **anchor**, every `anchor=` (30 min on HPP,
the chain's own cadence), at close, and on `SELECT hpplite_anchor()`, writes
a **manifest** to the store naming every batch since the last anchor (height,
hash, reference, receipt, and since v0.12.0 the time its head carries and
its bytes at the store: what `hpplite-verify --list` reads, #397) and commits the range in one transaction: the
chain hash after it (the same fold the per-batch path keeps), the state root
after its last batch (the anchor is the checkpoint, and renews the lease: a
node that anchors sends no checkpoint or lease transactions of its own), the
manifest's sha-256 and the store's signed bucket statement (#214). A
replica reaching a height inside a range fetches the manifest by its
digest's CID, refuses one whose batches do not fold to the anchored chain
hash, and fetches each batch by the manifest's reference, checked against
its hash as before. `hpplite_status.anchored` is the chain's height; above
it the store alone holds the batches, for one anchor interval at most. What
a run leaves at the store, the next run anchors first.

With `snapshot=` (page capture, #221), an anchor whose last snapshot is
older than that (less a minute, or a tenth of it when that is shorter, so
that an anchor a moment early does not leave it to the next, #449) makes a
new one: the database as of the anchored height,
taken from the images the page mode keeps after the last finalized batch
(never a read of the live file, so it is that height's state exactly),
encoded as a page batch with every page whole, compressed, and sealed as a
batch at that height is (the same recipients: the wallet, the owner, the
readers). It goes to the rollup's bucket in chunks of 8 MiB, then an index,
`{v, height, root, chain, block, at, bytes, chunks: [{ref, sha256}], name}`: the
root and chain hash are the ones the range commitment ending at that height
carries. The manifest names it, `"snapshot": {height, index, at, sha256}`
(the index's hash: whatever store serves it, a reader checks it, and each
chunk by its own), and every later
manifest names the latest one, so the last anchor always does; a restart
finds it in the last anchor's manifest. An anchor the chain refuses drops
the snapshot it made. Each chunk is a write at a paid store.

After such a full copy, the next snapshots are made on it (#450): only the
pages that differ from it now, each whole, sealed at their own height. The
index then has no `chunks` of its own but `parts`, in order, `{v: 2, height,
root, chain, block, at, parts: [{height, root, chunks, bytes, sha256},
{height, root, chunks, bytes}], name}`: the full copy by its chunks at the
store (and its index's hash), then the changes. A reader takes any number
of parts, fetches and checks all of them before it writes, applies them in
order, and compares the root with the anchored one after the last. Each
snapshot is made on the full copy and not on the one before it, so two
parts are the most this sequencer writes, and it makes a full copy again
when

- the changed pages are half as many as the full copy's,
- the full copy is 7 days old,
- a reader was granted or revoked since: one granted could not open it, or
- it does not know which pages changed: `<db>-hpplite-base` beside the
  database, with the full copy's page hashes (32 bytes a page), is gone, is
  damaged or is of another snapshot, as on a new host.

A reader before v0.14.0 refuses an index in parts ("its index is
malformed") and replays from batch 1, or on a pruned history from the
oldest snapshot kept, which is always a full copy: right, and slower. So
upgrade the readers first, then the sequencer. And with `keep=`, do not go back to
an older sequencer once a snapshot in parts was made: it could prune the
full copy that one needs.

Once the chain has the anchor the sequencer says so on stderr, once for
each snapshot made (#448): `hpplite: snapshot at height N: B bytes, in the
anchor of batches F-T`, and for one made on a full copy `B bytes, the
changes since the full copy at height H, in the anchor of ...`. `snapshot_height` in `hpplite_status` is the newest
one the anchors name, NULL for none. The sidecar's `_hpplite_snapshots` is
no list of them: it holds the older ones `keep=` still keeps, and is empty
while there is one.

Without `snapshot=`, once 10,000 batches are anchored past the last
snapshot, or past batch 1 when there is none, the sequencer says so at an
anchor, once a run (#447): a rebuild would replay them all, some 4 minutes
at 40 batches a second and longer with every batch. `height` less
`snapshot_height` in `hpplite_status` is how many.

A new replica (a node without `role=verify` on an empty file, #222)
starts there: it reads the snapshot the last anchor's manifest names,
checks the index against the manifest's hash and each chunk against the
index's, the root and chain hash against the range commitment ending at
that height on the chain, and the image's root before writing anything;
then the file is the image, the bookkeeping is at that height (the root a
checkpoint), and the sync goes on with the batches after it - a replica of
a long history reads one image and an anchor interval or so of batches. A
snapshot that fails a check is said on stderr and the replica replays from
batch 1. `snapshot_height` in a replica's `hpplite_status` is the one it
started from.

With `keep=<duration>` (#223) the history is bounded: the manifests also
name the oldest snapshot still kept (`"earliest": {...}`, #257: where a
verifier starts when batch 1 is pruned; the snapshots between it and the
latest are the sequencer's own list, in its sidecar's `_hpplite_snapshots`),
and at each anchor the sequencer signs a `Prune` (hpplite-store/2) at the
height of the newest full copy among its snapshots that is at least
`keep` old (#450: a snapshot in parts needs the one it is made on, so what
is kept goes back up to 7 days further than `keep`, a full copy's longest
use) - decided before that anchor's manifest is written, so it names
only what is kept (#227), sent once the chain has accepted the anchor, so
an anchor the chain refuses leaves the store as the manifest on chain
describes it (#238) - and the store deletes the bucket's batches, names
and older snapshots below it, never on its own judgement. Batch 1, which
names a `dbname=` database (#160), goes too: the index's `name` - the name
sealed like a batch, as a page batch with no pages - is where a named
lookup finds it then (#226). The bucket then holds the database about once per
full copy kept, what changed since it for each snapshot between, and the
window's batches. With `keep=all` (the default)
nothing is pruned and snapshots only speed replicas up - and each one
stays in the bucket, paid for, the replaced ones named by nothing (#242):
`snapshot=` without `keep=` adds to the bucket with every snapshot
made, so give it a `keep=` unless the history must stay whole.

Each batch is also stored **under its rollup's name**, `<da contract hex>-<height>`,
with the sequencer's EIP-712 `Batch` signature appended (#165: the one
`commitBatchFor` takes, in the DA contract's domain, over the instance, the
height and the bytes' keccak), so a reader finds batches by height before the
anchor and knows who claims them; `hpplite_store_batch_signer()` recovers the
wallet. A `hpplite-store/2` store takes a name only into the rollup's bucket,
from the sequencer the chain names and the instance its lease names. The hard
tier does not depend on the name: a store that refuses it is said once on stderr.

**Recovery (#167).** A sequencer that dies with batches at the store and not
yet anchored loses none of them: the next sequencer with the same key, on
the same file or a fresh one on another machine, replays the chain, then
reads the names past the anchored height, takes each batch whose signature
recovers to its own wallet and that applies on its history, and anchors them
with its own. It stops at the first height without a name, or at one signed
by another wallet. A batch with the wallet's signature that does not apply -
its pages do not give the root it carries: a name left at the store from
another history of the rollup - stops it too, "batch N at the store does not
apply on this history; recovery stops before it", and the file is as it was
before that batch (#424): the pages it wrote over are kept in a file beside
the database until its root is compared (at most what the batch writes, gone
with the comparison) and put back where it differs, so the node's next batch
takes the name and carries nothing of it. A verifier that follows the store
does the same. A file that is not the state its bookkeeping holds is another
matter, and no batch is tried on it (#425): a node killed while it writes a
batch's pages - a rebuild, a recovery, a replica's sync - leaves half of the
batch in the file, since the pages go into the file in place and the
bookkeeping moves when all of them are in. The next start says "the database
file is not at the root its bookkeeping (...) recorded at height N: remove
the sidecar with the file, or restore the file", its state is "error" and it
posts nothing; where the batch made the file longer the node may not start
on the file at all ("cannot read the database: database disk image is
malformed"). Either way the file is not repaired: remove it with its sidecar
(`<db>-hpplite.db`) and start on an empty file, which rebuilds it from the
history. `hpplite_status.file_off_root` is 1 on such a file and
`hpplite-sequencer` ends on it with exit 5 (#427). A height without a name is the store's 404: a store that
does not answer, or answers anything else (a 5xx, a 429, a parked bucket's
410), has not said there is none (#382), and the successor then posts
nothing, to the store or to the chain (`HPPLITE_STORE_FALLBACK` does not
apply: a batch posted there would take the height of one waiting at the
store). `last_error` says "the store did not give batch N (...): the batches
past the anchor are not read; nothing is posted until they are", `synced`
is 0, the application goes on writing to its file, and the names are asked
for again at each flush until the store answers; a rollup whose lease nobody
ever held has none and is not held back. Where the application committed
meanwhile and the store, answering again, holds batches the file does not
have, neither is written over: the node posts nothing and says "the store
holds batch N past the anchor, which this file does not have, and the file
has commits of its own" - restart it on an empty file to rebuild from the
history, or with `adopt=on` to keep the file as the state after it. A batch
the store gave whose pages cannot be written yet - the application's
connection holds the file in WAL - is owed the same way (#387): "batch N at
the store is not applied (the file is held by another connection): the
batches past the anchor are not read; nothing is posted until they are",
tried again at each flush and recovered once the file is free. A sequencer
that died with its batch at the store and not yet in its bookkeeping finds
it there when it starts again (#388) - the sidecar knows the batch it left
in flight - and takes it as posted; what the application committed
meanwhile follows as the next height. What is
lost is what never reached the store: at most one flush interval. A successor that is another instance - a fresh file has a
seed of its own - waits out the dead one's lease (an hour since VERSION 9)
before it can post: what its app writes during the wait is in its file and
not at the store, and a second loss inside that hour takes it. A platform
that rebuilds hosts gives the instance (`instancefile=`, #378): the
successor is then the instance the lease names, waits for nothing, and its
writes are at the store within a flush. Where it cannot, the owner expires
the lease (`hpplite_expire_lease()`, #267).

<a id="a-restored-file-380"></a>
**A restored file (#380).** Recovery rebuilds a lost file from the history.
A platform that keeps its own copies has the other case: its newest copy,
restored onto a new host, is the database, and the key's rollup has a
history that is not this file's - the lost host's, or a trial's. Such a
file has no bookkeeping beside it (`<file>-hpplite.db`), so its sequencer
is behind the chain and applies the history over it; with the
application's connection open it cannot, and stops ("pages cannot be
applied while other connections hold the file in WAL mode"). `adopt=on`,
given for that one start, says the file is the state. The history is read
as a recovery reads it - the chain's batches against the chain hash, then
the store's past the last anchor, signed by this wallet, kept for the next
anchor - and none of it is written to the file. The file then goes whole
as the next height, and what the application commits meanwhile follows
it. One line on stderr says so:

    hpplite: <file> adopted as the state after height N (adopt=on): the history is kept, the file goes whole as height N+1

The history is not rewritten and no new rollup is made. A replica, or
`hpplite-verify`, reading from height 1 passes through the old heights,
each root compared as posted, takes every page of the file at height N+1,
and arrives at the adopted file: the roots hold across the adopted
height, and a host rebuilt on an empty volume afterwards (no `adopt=`)
gets the adopted file and what was written since. A history that ends
between two pieces of a commit its sequencer never finished is adopted
onto the same way. What `adopt=on` does not do: it changes nothing where
the file has its bookkeeping (a second start with it is an ordinary
start), where the file has no table (it is rebuilt from the history, and
a line says so), on a new rollup, or on a replica. Nor does it check the
store's batches past the last anchor against the history (#408): it takes
each by its signature and its height and applies none of them, so no root
is compared. A batch there that the wallet signed for its height on
another history of the rollup - a name a store kept from a chain that came
back older - is taken with the rest, the next anchor commits it, and a
rebuild or `hpplite-verify` from batch 1 then ends at it ("the root after
applying it differs from the posted one"). The state is not lost: the file
is whole in the batch after. A start without `adopt=on` applies each of
those batches, and stops before one that does not apply. A file with its
bookkeeping that is behind the history - carried with its sidecar from
somewhere else - has the history applied to it as at any start, and with
`adopt=on` given a line says that it was not adopted (#398):

    hpplite: <file> is not adopted (adopt=on): it has its bookkeeping beside it (<file>-hpplite.db, at height N), and the history past that height is applied to the file. For the file to be the state, start it with adopt=on and without that bookkeeping

Where the anchors name a snapshot (`snapshot=`), the history is read from
the latest one's height, as a new replica reads it (#395): its index
alone - the root and the chain hash it carries are the ones the chain
anchored at that height - and none of its pages; then the batches after
it. So a rollup whose old batches are pruned at the store (`keep=`) is
adopted onto as any other, and a long history costs the adopt no more
than a short one. A line says where the reading began:

    hpplite: adopt=on: the history is read from the snapshot at height N (its root and chain hash are the ones the chain anchored there); the snapshot's pages are not read, the file is left

A snapshot that cannot be used (its index gone, or not the anchored one)
is said, and the history is read from height 1.

**What there is to go back to (#397).** `hpplite-verify --list` lists the
rollup's batches and rebuilds nothing: a JSON line a batch on stdout, oldest
first.

    {"height":41,"time":"2026-11-22T09:15:02.118Z","time_ms":1795338902118,"bytes":1873,"anchored":true}

`time` is the time the batch's head carries, the one `--at` goes by: `--at`
with a line's `time` rebuilds through that batch, as `--to` with its
`height` does. `bytes` is the batch as the store holds it (deflated,
sealed). `anchored` says whether a range on the chain covers it: the lines
past the last anchor say `false` - the store's names, read one by one, each
signed by the rollup's sequencer (its time is absent where the key given
does not open the batch). Of the anchored history one object a range is
read, its manifest, checked against the chain as a rebuild checks it (the
digest the chain anchored, its batches folding to the anchored chain hash)
- and no batch. The times and the bytes are what the sequencer wrote in the
manifest: nothing compares them with the batches, and a rebuild `--at` goes
by the batches themselves. A manifest written before v0.12.0 names neither,
and its range is one line, `{"from":1,"to":20,"batches":20,"anchored":true}`;
a range the store no longer holds (`keep=`) is that line with
`"held":false`. Exit 0: listed to the end; 1: the listing stopped (why on
stderr); 2: could not run. A rollup whose batches are on the chain itself
is not listed.

**Going back and going on (#392).** The two together are a database taken
back to a moment and written from there, on its own rollup:

    kill -USR2 <the sequencer's pid>              # with a long anchor=: the heights up to now are anchored (#396)
    hpplite-verify '<uri>' --at <time> --keep <dir>
    # stop the application and its sequencer
    rm -f app.db app.db-wal app.db-shm app.db-hpplite.db* app.db-hpplite-base
    cp <dir>/rebuilt.db app.db
    hpplite-sequencer app.db '<params>&adopt=on'  # this one start; the next is an ordinary one

Of what `--keep` leaves in `<dir>`, `rebuilt.db` alone is carried: the
other files are the verifier's bookkeeping, and a file with bookkeeping
beside it is not adopted (a line says so, #398). The moment may be past the
last anchor: `--at` reads the store's batches up to it (#390), and its line
`anchored to <H>, rebuilt to <N>` says which part of the file rests on the
chain; the anchor asked for first makes that all of it. `rebuilt.db` is in SQLite's rollback mode
(`journal_mode` says `delete`); an application that runs in WAL switches
it as it does a new file, before its sequencer starts or after. The
history stays one line: the heights left behind are in it, the file as of
`<time>` goes whole as the next height - with no write after it too, a
height of its own - and what is written since follows. `--at` asked later
answers by the time of each height: a moment before the going back is the
database as it was then, with the rows that were left behind; a moment
after it is the database gone back. Going back a second time, to before
the first, is the same steps. A replica, a host on an empty volume and
`hpplite-verify` from batch 1 arrive at the application's file. One
scenario on the real contracts holds all of it (test_anvil 70). On a
history pruned at the store (`keep=`) the steps are the same for a moment
inside what is kept - `--at` rebuilds from the newest snapshot at or
before the moment (#391) and cannot answer for a moment before the oldest
kept was made - and a second scenario holds that (test_anvil 71, #395).

**The soft tier for a replica (#166).** A `role=verify` connection with
`store=` doesn't wait for the anchor. Past the anchored height, it reads the
batches the store holds under the rollup's names, as they arrive. It takes
each one signed by the coordinator's `sequencerWallet()` that applies on its
history, so it follows the sequencer within a flush interval. `height` stays
the anchored, hard height; `soft_height` is where the replica is with the
soft batches included. When an anchor lands, its range commitment must name
the chain hash the replica computed at that height, and if it does, the soft
batches up to it are hard.

If it names another hash, the store served batches the chain didn't commit:
a sequencer that equivocated, or a store that lost a batch and a successor
that wrote another at that height. The replica says so and rebuilds itself:
a second verifier rebuilds it from the chain and the store in
`<db>-rebuild.db`, and the result is copied into the replica's file: the
pages as they are (not through `sqlite3_backup`, which would move the
schema cookie the next diff of page 1 lands on), with page 1's change
counter moved so the replica's readers notice, and the sidecar by
`sqlite3_backup`. `soft_disagreements` counts these events. With `syncto=`
or `syncat=` (`hpplite-verify --to`, `--at`) a verifier reads the soft tier
up to the stop and no further (#390): a stop asks for the history as of a
point, and the point is as often past the last anchor as before it.

`hpplite-verify` verifies the hard tier as before. It then reports the soft
tier ("stored to S, anchored to H"), or nothing past the anchor; with a
stop, "anchored to H, rebuilt to N" and whether the batches past the anchor
are the store's.

What it costs: one anchor on HPP Sepolia is 73.5k gas (the first of a
rollup 124.8k, its slots written for the first time), about what one
per-batch commitment cost, so a database writing all day pays 48 anchors instead of 17 000
commitments. A store that is down holds the anchor too: the fallback to
posting bytes on the chain applies only while nothing waits for an anchor,
since the chain takes only the next height. The lease lasts an hour by
default since VERSION 9 (`setLeaseDuration`, the owner's), longer than the
anchor interval; a sequencer that dies without releasing is replaced after
that long. `l1=file://` keeps the single cadence.

Every build carries every backend; the `l1=` value picks one at run time
(`l1.c`, `l1_backend.h`): a network alias or `rpc=` is the Ethereum client,
`file:///path` the directory, `mock` the tests' mock.

### A directory instead of a chain: `l1=file:///path`

```
sqlite> .open 'file:app.db?hpplite=on&l1=file:///var/lib/app/log&encrypt=off'
```

The directory is the rollup: the lease, the latest checkpoint, the height
and every batch are files in it (`lease`, `checkpoint`, `height`,
`batch-N.bin`, `config` with the checkpoint interval and lease duration),
each written to a temporary name and renamed into place, so a crash leaves
the old or the new content and never a torn file. Nothing is cached: a
writer, replicas (`role=verify`, or a second file opened on the same
directory after the writer's lease ends) and `hpplite-verify` read the same
files and see one state, as they would see one chain. The lease works as
on chain - one instance posts, by the wall clock, a crashed writer's lease
expires after `leaseDuration` (300 s by default; the owner key can expire it
at once) - and `hpplite-verify` audits a directory the way it audits a
rollup:

```
HPPLITE_PARAMS="l1=file:///var/lib/app/log&encrypt=off" hpplite-verify --db /var/lib/app/app.db
```

No wallet is needed: without a key the batches are plaintext (`encrypt=off`
must say so), with one they are sealed exactly as on chain, and the key is
also what makes a connection the directory's owner. There is no factory and
`dbname=` does not apply: one directory, one database. What it is for: a
Litestream-like log of a database with a content-hash checkpoint and no
chain, the offline fixture for `hpplite-verify`, and the crash harness
(`crash_hpplite --l1 dir`). What it is not: data availability - the
directory is as available as the disk it is on. The crash harness and the
directory test (`test_l1_dir`) run against it in every build.

### No ETH: a relay (#126, #170)

With `store=` and `relay=`, a node needs no ETH at all: its funding wallet
holds USDC.e (or CHIP, or HPP: `HPPLITE_PAY_ASSET`), the store is paid per
put and the relay per transaction, both over x402 and both by that one
wallet (#371) - `store_funder` and `relay_payer` in `hpplite_status` name
it, and it is derived from the node's key (keccak256 of `hpplite funding
key` and the key), so nothing else is kept. Before #371 the relay was paid
by the node key's own wallet, a second balance to keep; that wallet is
still asked when the relay refuses the funding wallet's payment, the node
says on stderr which wallet paid instead, and asks that one first from
then on (`relay_payer` follows). The relay ([operators/relay](operators/relay/README.md)) takes each
write as the contract's signed form: `createRollupFor` at the first open
(VERSION 10 factories), `claimSequencerFor`/`renewLeaseFor`/`releaseLeaseFor`
(the lease signature carries a ten-minute deadline), `commitRangeFor` per
anchor, and the others where they apply. It pays the gas and settles the
payment once the transaction has landed. The contracts check every
signature, so a relay cannot forge, alter or misattribute a write; it can
only delay one. If it doesn't answer, an anchor waits with the relay's
reason in `last_error` and goes through at the next anchor; a wallet that
holds ETH sends the plain call itself instead. On anvil (scenario 27) a
wallet with MockUSDC and 0 ETH creates its rollup, writes, anchors and
releases, and a replica rebuilds.

### A storage provider: `operators/store/`

The reference store (`hpplite_store.py`, #213) speaks `hpplite-store/2`
([doc/store-protocol.md](doc/store-protocol.md)): a **bucket** per rollup,
named by its DA address, kept while its **funding wallet** covers it - no
per-item expiry, nothing to renew. The node binds the bucket with its own
key (the rollup's sequencer) and its funding key (derived from it), gives
the store an EIP-2612 permit (`HPPLITE_STORE_PERMIT`), and writes: each batch's
bytes and its name, the anchors' manifests, each signed for the bucket.
Storage (bytes held x time) and a fee per write accrue to the funding
wallet's account; the store pulls what is owed with the permit, so the
bucket stays covered while the node is off for months. Without a permit
(`HPPLITE_STORE_PERMIT=0`), a write the account cannot cover answers 402 and the
node pays a top-up by x402 from the funding wallet, up to `HPPLITE_STORE_CAP`. A
refused pull (the wallet empty, the permit spent or revoked) parks the
bucket - not served, restorable by paying - for 30 days, then deletes it;
the store's own failures never do. The funding wallet needs no ETH: top it
up by sending USDC.e to `store_funder` (or CHIP or HPP where the store takes
them and `HPPLITE_PAY_ASSET` names one, #358). One Python file, standard library
only; ctest runs it free and without a chain (`test_store`), and on anvil
with real rollups, the permit and x402 (`test_store_buckets`, anvil
scenarios 19, 20 and 30).

With each anchor the chain gets the store's signed **bucket statement**
(138 bytes: version 2, the store's signer and domain, the heights held,
covered until, signature), checked against the signer the store publishes
before it is committed. A replica with the same `store=` reads the
commitment, fetches by the CID (a name's bytes are content too), checks
the hash, replays; one without says `batch N is in a store (...) and no
store= names one` and rebuilds nothing. A store that does not answer never
holds a batch back: the chain carries the bytes meanwhile
(`HPPLITE_STORE_FALLBACK=on`, the default); anvil scenario 21 runs it with the store
down. A store you run yourself is `operators/store/hpplite_store.py` in
front of your own disk, at a price of zero: the same protocol, names,
bucket statement and snapshots as the canonical one (`store=kubo://` and
`store=s3://`, which took no payment, no names and gave no statement, were
removed in v0.8, #250).
`tools/topup.sh AMOUNT` tops the wallet up: it bridges that many USDC from
Ethereum Sepolia to USDC.e on HPP Sepolia through HPP's gateway with `cast`
(approve, then `outboundTransfer` with a retryable ticket it prices from the
chain; `--dry-run` prints the two transactions and sends nothing, `--to`
sends to a node's wallet). Its price is per MiB-month (default $0.03 per GiB-month)
plus a small fee per put, and the node's `store_price` is exactly what the next
402 will ask (#172; the costs in [its README](operators/store/README.md)).

## Versions

Scope is tied to versions. v0.1.1 is the last of the v0.1 line (end of
life). **v0.2.0 is tagged** (2026-11-01): row capture by default, `hpplite
verify`, several writers per file, the fault harness as the acceptance
test, an inventory of the SQLite behaviours the capture relies on with a CI
build against SQLite trunk. **v0.3.0 is tagged** (2026-11-02): batches
deflated, the state root kept as per-table Merkle trees so a checkpoint
costs what changed, the bytes of a batch in a store (a pin service paid
over x402, a Kubo node, an S3 bucket) with the commitment on the chain, the
status row saying what the store costs, the soak running through a store
too. Key roles and viewing keys moved to v0.4.
**v0.4.0 is tagged** (2026-11-03): key roles and provisioning (#17),
viewing keys and the public-key envelope (#15), page capture (#146) as the
default for a new rollup, the application suites (WordPress, Ghost, Rails 8,
Home Assistant) in containers and run under it, the OLTP benchmark per
version (#140) and the three writer stalls it found, fixed. **v0.5.0 is
tagged** (2026-11-04). It covers HPP economics:
- **Persistence and commitment (#162):** the store in seconds (soft), one
  range anchor every 30 minutes (hard); replicas that follow the soft tier
  and rebuild on a disagreement (#166); recovery of a lost sequencer from the
  store (#167).
- **Payments:** the store and the relay paid by voucher over x402's
  batch-settlement (#135, #179; channels removed again in v0.8, #251: the
  store is paid by permit, the relay per call); store pricing per MiB-month (#172).
- **A node that holds only USDC.e (#126):** its transactions go through a
  relay (#170) on factory VERSION 10 (#171).
- **Spending caps and low-balance warnings (#173).**

**v0.6** brought the operators (#181: the canonical store and relay, their
protocols and conformance vectors) and **v0.7** the buckets paid by permit
(#214) and snapshots with `keep=` (#203); neither was tagged, and v0.8.0
carries them. **v0.8.0 is tagged** (2026-11-09), "One capture": the
persona review of 2026-11-08 took out what no deployment used. Pages are
the one capture (#253): row and statement capture, `capture=` and
`determinism=`, the clock VFS, the per-table trees and the in-file log are
gone, and with them the refusals of non-deterministic SQL; a v0.7 file
whose history is rows or statements is refused at open, and v0.7 is the
last release that reads it. Also gone: the `kubo://` and `s3://` store
kinds (#250), the x402 batch-settlement channels at the relay, which is
paid per call (#251), the factories before VERSION 8, refused at connect
(#252), the HPE1 envelope and the `hpplite-store/1` per-item receipt
(#249); `role=` takes `verify` and nothing else (#248), and
`hpplite-verify` exits 2 on a rollup whose bytes are at a store the
parameters do not name (#247). The budgets - `storecap`, `storepermit`,
`spendcap`, `lowbalance`, `relaycap`, `storefallback` - are environment
variables alone, refused in a URI (#254; `HPPLITE_STORE_FALLBACK` is new).
`from=` and `soft=` are gone (#255): a replica starts from the latest
snapshot, a verifier from batch 1 and, when the store has pruned it, from
the oldest snapshot kept - the fallback `hpplite-verify` used to retry with
is the node's now - and the soft tier follows unless a stop is given.
Under `store=` on a chain with ranges `checkpoint=` writes no contract
(#256): the anchor is the one root cadence, and `hpplite-verify` checks
the anchored root instead of saying there is no checkpoint yet. A manifest
names the latest snapshot and the oldest kept (`"earliest"`), not a list of
up to 64 (#257): the sequencer keeps its list in the sidecar, and the #231
cap on `keep=` with `snapshot=` is gone. Manifests from v0.7 that carry
`"earlier"` are read for their latest snapshot only. The acceptance run is
a script, `tools/acceptance.sh` (#258): four runs, each saying what it
proves, and no pass reported while one is missing; its real-L1 build
compiles the examples CI compiles (#261).

**v0.14.0** (2026-12-30): a snapshot of only what changed.

**Upgrade the readers first** - replicas, `hpplite-verify`, whatever rebuilds a database - then the sequencer. A reader from before this version refuses a snapshot of changes ("its index is malformed") and replays the history instead: right, and slower.

- **A snapshot after the first holds the pages changed since the last full copy (#450)**, not the whole database. At 200 MB with 1% of the rows changed: 2 MB put, for 206 MB. A new full copy is made when half as many pages differ as the copy has, when it is 7 days old, when the readers changed, or when the file beside the database that knows its pages (`<db>-hpplite-base`) is missing or damaged. `keep=` prunes only at a full copy, so it may hold more history than before, never less.
- **An anchor a moment early makes the snapshot that is due (#449).** With `snapshot=1h` and an anchor every 30 minutes they came 90 minutes apart.
- **The sequencer says when a snapshot is made (#448)**, and once a run when a long history has none to rebuild from (#447).
- **A history being read says how far it is (#445)**, every 10 seconds on stderr.
- **Known:** no anchor is made while a backlog is being posted, whatever `anchor=` says (#451); `hpplite-verify --to` a height inside a commit cut over several batches waits a minute and says "NOT verified" with no reason, and the history is sound (#452); a stop before a pruned history may name the wrong snapshot as the oldest kept (#453).
- The contract, the store's protocol and the relay's are unchanged.

**v0.13.2** (2026-12-30): a write followed at once by a `VACUUM`, and Base Sepolia.

- **A batch that does not replay is no longer posted after a `VACUUM` (#444).** A write and a `VACUUM` that made the file shorter, taken as one batch that was then over the chain's size limit: the next try took the write alone and made its root with the pages the `VACUUM` had cut off missing. `hpplite-verify`, a rebuild and `adopt=on` stop at such a batch ("the root after applying it differs from the posted one"). The app's own file was not damaged. The fix makes no more of them; a log that has one stays as it is, and `hpplite-verify` names the height. Any app that runs a plain `VACUUM` should take this version and verify its log once. Not tried: a batch given back by a failed post, on a store.
- **Base Sepolia is a network (#434, #437):** `l1=base-sepolia`, with HPP's store and relay there for `store=on` and `relay=on`, paid in Circle's USDC, CHIP or HPP. Base itself is not a network of this version.
- **An `l1=` this build does not know refuses the open (#435).** It was ignored, and the node ran on HPP Sepolia. A configuration with a misspelt network opened before and does not now.
- **A batch the RPC refuses as too large is cut smaller in the same flush (#436)**; the node sent it again as it was and posted nothing more.
- **`hpplite-sequencer`:** `--once` tries again before it says "kept pending" (#432); the "nothing posted" line has the node's state when there is no error (#441); "no longer stuck: height N pending M" is said once when a stuck it reported is over (#442).
- **A sponsor that cannot pay is named (#439):** the refusal begins "the rollup's sponsor 0x... does not cover it: <why>". The reference relay's account of a sponsor with no permit, or an expired one, reads "uncovered" with why (#440).
- **Relay protocol:** a call's price has the L1 data fee an OP Stack chain charges (#433); it is 0 on HPP, where no price changes.
- No format change: nothing on a chain or at a store is read differently.

**v0.13.1** (2026-11-24): a file a kill left with half a batch.

- **A file that is not at the root its bookkeeping holds is no batch's fault (#425).** A node killed while it writes a batch's pages - a rebuild, a recovery, a replica's sync - leaves half of the batch in the file. Where the file still reads, the next start found it off the root its bookkeeping holds; for an anchored batch that ended the sync with the state "error", but a sequencer's recovery reading a batch by name took it for a batch of another history (#424's words, "batch N at the store does not apply on this history; recovery stops before it"), went on sequencing and posted and anchored its own batch N with the half-written pages in it; a verifier that follows the store stayed in the state "verify". Both now end with the node's line ("the database file is not at the root its bookkeeping (...) recorded at height N: remove the sidecar with the file, or restore the file", unchanged), the state "error" and nothing posted. The file is not repaired: set it aside with its sidecar and start on an empty file, which is rebuilt from the history. Where the batch made the file longer the file may not open at all, as before. Shown on the mock chain with the reference store, a kill at half of one batch's pages; other moments of a kill, and a power loss, are not shown by a test.
- **`hpplite-sequencer` ends on such a file with exit 5 (#427).** It stayed up, the node's line at every sync, and a restart met the same file. `hpplite_status` has a column `file_off_root`; the tool ends after the node's line and "... stopping (exit 5): ..." (`--once` too; `--dir` closes that database and does not open it again until SIGHUP). A supervisor that restarts on exit 4 should not on 5. An open that fails says the node's reason in place of "(HPPLITE_PARAMS?)": "cannot open <file> with HPPLite: cannot read the database: ..." (exit 1, as before).
- **A refused setting no longer prints the settings (#428).** Where the configuration refuses a setting, `hpplite_open` - the tools open through it - said "hpplite: cannot open <URI>: <reason>" on stderr with the whole URI, and the URI holds every setting of `HPPLITE_PARAMS`: a `privkey=` given there, and an `rpc=` URL with a provider's key in it. The line now names the file and the reason. A host that passes `privkey=` (not `keyfile=`) and has that line in a log has the key in the log: look for "hpplite: cannot open file:".
- The suites' `kill()` refuses a pid of 0 or below (#426): a test whose store did not start signalled every process of the user.
- No format or protocol change. Messages a platform may match: the two readers by name no longer say "does not apply on this history" for a file off its bookkeeping's root (they do for a batch of another history, as in v0.13.0); "stopping (exit 5)" is new; the tool's "cannot open" line ends in the reason where the node gives one; the library's "hpplite: cannot open" line names the file where it named the URI.

**v0.13.0** (2026-11-24): a history read in runs, and a batch that does not apply.

- **A batch at the store that does not apply is taken back (#424).** A batch read by name past the last anchor - a sequencer's recovery, a verifier or replica that follows the store - was written to the file before its root was compared. Where the root differed the node said "batch N at the store does not apply on this history" and stopped before it, with N's pages in the file: a sequencer's next batch carried them. The way to such a batch is a store that holds a name of another history of the rollup (a dev chain that came back older; none known on the canonical stores). What the batch writes over is now kept until the root is compared and put back where it differs: the file is as it was before the batch. Not crash recovery: a node killed while it writes a batch's pages leaves part of the batch in the file, as before.
- **A history is read in runs (#404, #417-#419).** A rebuild, a replica's sync and a sequencer's recovery asked a store for one batch a request. A store that lists `"names"` among its reads in `/status` answers `GET /names/<da>?from=&limit=`, up to 64 batches in one answer ([doc/store-protocol.md](doc/store-protocol.md), with a framing vector), and the node asks for its history that way, up to `HPPLITE_STORE_PARALLEL` runs in flight; each batch is still checked against the manifest's hash, and one a run did not give is read by its reference. The reference store answers the call; the canonical store on HPP Sepolia does since `sepolia-v0.19.0`, the one on HPP Mainnet not yet, and a store without the call is read as before.
- **Runs in flight (#420, #421).** What was asked ahead and found no free slot is begun when one comes free, and a reading that knows where it ends asks for its runs together from the first.
- **A file opened by `dbname=` (#423)** keeps the chain client its lookup read the rollup with: the rollup's commitments are walked once, not twice. The lookup still reads the first batch of each rollup the wallet registered before the named one (#422, open); `contract=` spares it.
- **Measured** on HPP Sepolia from a Mac in Korea on 2026-11-24, the demo rollup of 17,041 anchored batches in ranges of 20, the default eight in flight, the whole command. `hpplite-verify --to 2000` on the rollup found by its name: 149.3 s before the store answered runs, 95.0 s in runs the same hour, 46.2 to 52.2 s later that day with #420 (six turns, 51.7 to 64.4 s without it, turn about). By `contract=`: 34.7 to 39.4 s without #421 and 31.8 to 33.7 s with it, and `--to 100` 13.2 to 18.5 s without and 11.0 to 14.2 s with (three turns each, turn about). The store's time for a run of 64 varied by the hour (3.3 to 10 s), so the numbers of different hours are not one comparison; [doc/performance.md](doc/performance.md) has each step.
- **What `adopt=on` does not check (#408)** is said in its paragraph: the store's batches past the anchor are taken by signature and height, none applied.
- The README names HPP Mainnet beside HPP Sepolia and the three tokens (#416).
- One addition to the store protocol (the run of names; a store need not answer it). No format change; no message a platform may match is changed.

**v0.12.1** (2026-11-22): a snapshot at a store that limits writes.

- **An anchor's put answered 429 waits and is made again (#407).** A snapshot's chunk a store's rate limit refused ended the snapshot, and the next anchor began another from its first chunk: past about 60 chunks (480 MiB deflated) the canonical stores' 60 writes a minute a bucket would refuse one at every try, and no snapshot was ever made (computed; shown against the reference store). A snapshot's chunks, its name, its index and the anchor's manifest now wait the answer's `Retry-After` out and are put again, as a read does since v0.11.0: five such answers in a row at most, two minutes a wait, none while the node is closing. The flushes wait behind the anchor meanwhile: a 1 GiB snapshot is about two minutes of waits at the canonical stores (computed). The funder's daily cap is not waited for, and a batch's put waits for the next flush as before.
- A snapshot that is not made says how many of its chunks stay at the store.
- No protocol or format changes; no message a platform may match is changed. A v0.11 binary opened on a sidecar that v0.12 has opened reads its rows by name and passes over the two new columns (read from the code, not tried).

**v0.12.0** (2026-11-22): what there is to go back to.

- **`hpplite-verify --list` (#397).** The rollup's batches listed, nothing rebuilt: a JSON line a batch on stdout - its height, the time its head carries (the one `--at` goes by), its bytes at the store, whether a range on the chain covers it. Of the anchored history it reads one object a range, the manifest, checked against the chain as a rebuild checks it, and no batch; past the last anchor, the store's names one by one, each signed by the rollup's sequencer. The connection is `role=list`, a verifier that applies nothing (`hpplite_node_list`).
- **The manifest names each batch's time and bytes.** A sequencer of v0.12.0 writes `"t"` (ms) and `"n"` beside each batch's height, hash and reference, about 28 bytes more a batch (computed). A manifest written before names neither and its range is one line; v0.11 readers pass over the two keys. The sidecar's `_hpplite_unanchored` gains two columns at the first open.
- **`--at` takes milliseconds** (`.mmm` after either form), so a listed line's `time` rebuilds through that batch.
- **Measured** on HPP Sepolia from a Mac in Korea, the demo rollup (its sequencer is v0.11, so a line a range): 15,414 batches listed in 60 s with the default eight in flight - 771 ranges and the 13 batches past the anchor - where v0.11.2's rebuild of 15,353 of them took 387 s at 32 in flight.
- `role=` now takes `verify` or `list`; the refusal of any other says both. No other message a platform may match is changed.

**v0.11.2** (2026-11-22): a rebuild's reads run ahead.

- **The reads run ahead across the ranges (#413).** The reads ahead were groups inside one anchored range, each waited for whole: a group waited for its slowest, nothing was in flight while the node applied what it read, and a history of short ranges - a batch or a few an anchor - was read a round trip after another. A window of reads now stays in flight ahead of the batch being applied, across the ranges, each range's manifest among them, and a read waits for its own answer only. Nothing read ahead is relied on: every manifest and batch is checked where the reading comes to it, as before.
- **A range's log is asked for with those after it (#412).** The chain client asked `eth_getLogs` once a range; it asks for a span of blocks and keeps the ranges the answer holds. A history of 30 ranges of one batch asked 31 times, and asks twice.
- **What it comes to,** measured on HPP Sepolia from a Mac in Korea, the same rollup (15,353 batches by now, ranges of 20): from batch 1 in 387 s with `HPPLITE_STORE_PARALLEL=32`, 39.7 batches a second, where v0.11.1 took 854 s for 14,401, 16.9 a second; its first 2,000 batches with the default eight in flight in 139 s, where v0.11.1 took 212.66 s. With 32 in flight a rebuild makes about 2,500 store reads a minute there (computed from what it read), under the canonical stores' 6,000; past a limit the node waits the `429` out, as before. [doc/performance.md](doc/performance.md) has it.
- `HPPLITE_STORE_PARALLEL=1` asks for nothing ahead, as before. No protocol or format changes; no message a platform may match is changed.

**v0.11.1** (2026-11-21): a rebuild on a real chain.

- **A rebuild asks the chain about once a range (#410).** A batch inside an anchored range was looked up on the chain three times on its way, each lookup asking whether the chain had grown, and its range's log was read again for every batch: four RPC calls a batch. A height the index covers now asks the chain nothing, and a range's log is read once.
- **An open walks the index in a few requests (#411).** The chain client learned where each commitment is by asking `eth_getLogs` for one block at a time, a request a commitment down to genesis, at every open. It asks for a span of blocks and follows the names inside the answer; an RPC that refuses a span, or leaves a named block out of one, is asked for less.
- **What it comes to,** measured on HPP Sepolia from a Mac in Korea, a rollup of 14,401 batches in about 720 ranges: v0.11.0 rebuilt it from batch 1 in 11,518 s, 0.8 s a batch; this version in 854 s with `HPPLITE_STORE_PARALLEL=32`, 16.9 batches a second, and 9.4 a second with the default eight in flight (over its first 2,000 batches). The store's reads are the time now. [doc/performance.md](doc/performance.md) has it; its rebuild times on the mock chain never showed the chain's part.
- The canonical stores' read limit is 6,000 requests a minute an address, where it was 600 (hpp-io/hpplite-operators#77, on HPP Sepolia and mainnet since 2026-11-21).
- No protocol or format changes; no message a platform may match is changed.

**v0.11.0** (2026-11-21): going back to a moment.

- **A stop reaches past the last anchor (#390).** `hpplite-verify --to` and `--at` read the store's batches past the anchor up to the stop, each signed by the rollup's sequencer and applied on the anchored history; one line says which part of what was rebuilt rests on the chain. `--to` a height past the anchor was refused before, and `--at` a moment after it answered with the anchor's batch.
- **A stop begins at the newest snapshot at or before it (#391),** on a pruned history or not: a rebuild to a point costs what lies between the point and the snapshot before it, at most a day's batches with `snapshot=24h`. Without a stop every batch is read as before. `--at` a moment the snapshot itself answers says so (#400). Measured on a 7-day and a 30-day history in [doc/performance.md](doc/performance.md): 11 to 13 s to the worst stop on either, 80 s and 409 s from batch 1, against a store on the same machine.
- **An anchor when asked (#396).** SIGUSR2 to `hpplite-sequencer` flushes and anchors now and says what came of it; `hpplite_anchor_now` is the call under it.
- **`adopt=on` (#380) for a platform's going back:** onto a history pruned at the store, read from the latest snapshot's index (#395); a file carried with its bookkeeping is not adopted, and one line says so (#398); going back and going on twice over, in one scenario on the real contracts (#392).
- **A duration that does not parse refuses the open, and `d` is a unit (#393).** `anchor=1d` anchored every 30 minutes and `keep=1w` kept everything, without a word. A duration is a whole number with ms, s, m, h or d; anything else is refused, naming the setting and its value. A configuration with such a value started before and does not now.
- **A store that limits reads (#402).** A read answered 429 with Retry-After is waited out and asked again; a rebuild longer than the limit ended in state error before. At the canonical stores' 600 requests a minute an address that is about 10 batches a second (computed from their configuration). The messages for a read that failed say "the store did not give ..." where they said "the store has no ...".
- **A sync that stopped midway goes on at the next try (#403).** A new host whose first sync met one failed read stayed at that height until the process was started again ("its pages could not be written (rc=5)").
- **A node keeps its connections to the store (#405):** one for its requests and eight for its reads ahead, where every request made its own.
- **A batch at the store and not in the bookkeeping (#388).** A sequencer killed between the store's answer and its own record takes the batch as posted when it starts again; it wrote other bytes under the name before.
- **The reference store** (`operators/store/hpplite_store.py`; the canonical stores are not this code): what a bucket holds is in `index.db`, a row an object, taken over from the bucket's record at the first start - a store from before must not be run on the directory afterwards (#401); it answers HTTP/1.1 and keeps the connection (#405); its hourly sweep holds no put up (#409).
- **A day in one range, measured (#394):** `anchor=24h` at a batch every 5 s, 17,280 batches in one manifest of 2.7 MB - the anchor, a verifier, a lost host's successor, the prune - and what a snapshot costs at a canonical store, in [doc/performance.md](doc/performance.md).
- Open, not in this version: a read of several batches a request (#404), a snapshot's chunk refused by a store's write limit (#407), `adopt=on` beside batches of another timeline at the store (#408).
- No protocol or format changes; the canonical stores and the relays are unchanged.

**v0.10.6** (2026-11-20): what a sync made late leaves behind.

- **The history applied onto a file the node had read before (#384).** A sequencer opened on a restored copy the application held in WAL applies the history once the connection has closed (#381). Where the two files' header counters met, the file was left with the restored schema over the history's pages, the node saying "synced"; and the node's own connection could keep the restored file's schema. The file is the history's now, to every connection. `adopt=on` starts were not affected: they write nothing of the history to the file.
- **"error" for the life of the process (#386).** A sync that stopped and was made later left `hpplite_status.state` at "error" beside `synced` 1, and the writer asked the chain at every tick (the idle rule, #292, is for a running node). The state is taken back when the sync reaches the head.
- **A batch at the store the node cannot apply yet (#387).** With the application holding the file, a batch the store gave past the node's height was taken for the end of the history: "synced", and the node's next batch took its name. It is owed, as a store that did not answer is (#382): "batch N at the store is not applied (the file is held by another connection): the batches past the anchor are not read; nothing is posted until they are", `synced` 0, tried again at each flush.
- No protocol or format changes; the stores and the relays are unchanged.

**v0.10.5** (2026-11-20): a restored file, and a start that says what it knows.

- **A restored file as the state (#380).** `adopt=on` (`HPPLITE_ADOPT`), given for one start: a sequencer's file with no bookkeeping beside it and at least one table, on a rollup whose history is not this file's (a platform's newest copy restored onto a new host), is taken as the state. The history is read and kept, none of it written to the file; the file goes whole as the next height, and the node says "adopted as the state after height N". Without it such a file is overwritten by the history, as before. See [A restored file](#a-restored-file-380).
- **"synced" only when the node is (#381).** `hpplite-sequencer` printed "synced height N" when the open had returned, also after a sync that stopped or could not read the chain. `hpplite_status.synced` says it; the tool holds the line until it is 1, says "not synced: <the node's error>" on stderr meanwhile and stays up. A supervisor's timeout on the line means the file is not the rollup's state yet.
- **A store that did not answer is not a store with no batches (#382).** A successor that started while the store was away went on at the anchored height, and the lost host's batches at the store - a day of them with `anchor=24h` - were written over or left out of the history. Only the store's 404 ends the read of the names now; otherwise the node is not synced, posts nothing to the store or the chain, and asks again at each flush. With commits of the application's made meanwhile it posts nothing and says so; `adopt=on` or an empty file is the way on.
  - A sequencer that restarts with the store away, all of its batches anchored, also waits for the store before it posts (`HPPLITE_STORE_FALLBACK` does not apply to that start): its file cannot tell the two cases apart. A rollup whose lease nobody ever held is not held back.
- **SIGUSR1 during the open (#383).** Sent to `hpplite-sequencer <file>` before the open had returned it ended the process; it is kept and answered once the open has returned.
- No protocol or format changes; the stores and the relays are unchanged.

**v0.10.4** (2026-11-20): a sequencer on a platform's host - rebuilt, restored, on a stock image.

- **The instance a platform gives (#378).** `instancefile=<path>` (`HPPLITE_INSTANCE_FILE`) names a file with the instance's seed, 32 bytes or 64 hex digits. The id is then keccak(seed) wherever the sequencer runs: a host rebuilt on an empty volume with the same key and seed is the instance the chain's lease names, so it claims nothing, waits for nothing, and its writes are at the store within a flush. Without it the rebuilt host waited out the lost one's lease, an hour, its writes in its file and not at the store.
  - `HPPLITE_HOST_NAME`, where set, still enters the id. A host whose platform wrote the 32 bytes beside the database and set that name keeps its instance when it moves to `instancefile=` with the same seed.
- **A replaced file ends the sequencer (#379).** A database file replaced or removed under its sequencer (a restore, a directory made again) was said once and nothing more was posted, the process still up. `hpplite-sequencer` on one file now exits 4 after the node's line, for a supervisor to start it on the file there now; with `--dir` that database is closed and opened anew, the others undisturbed. `hpplite_status` has `file_replaced`. The node finds the replacement at its next post, or within a minute (`HPPLITE_FILE_CHECK_SECONDS`).
- **The static binary finds the distribution's CA bundle (#377).** Compiled on Alpine, it looked for `/etc/ssl/cert.pem`, which a Debian or an Ubuntu does not have, and every HTTPS call failed without `HPPLITE_CA_BUNDLE`. Unset, the distributions' usual files are now tried. A certificate that could not be checked is said, with the host and the remedy: `the certificate of <host> could not be checked: no CA bundle found; set HPPLITE_CA_BUNDLE`.
- No protocol or format changes; the stores and the relays are unchanged.

**v0.10.3** (2026-11-20): one wallet pays the store and the relay.

- **The funding wallet pays the relay too (#371).** A node paid its store from the funding wallet derived from its key and its relay from the key's own wallet: two balances, and nothing said which was asked. The token now goes on one wallet, the funding wallet (`store_funder`; `relay_payer` in `hpplite_status` names the wallet the relay's payments are asked of).
  - A node with the token on its key's own wallet keeps running: that wallet is asked when the relay refuses the funding wallet's payment, the node says on stderr which wallet paid instead, and asks it first from then on. Move the token to the funding wallet when convenient.
  - Where neither wallet pays, the refusal names the funding wallet first and says the key's own was asked too. On a sponsored rollup it begins with the sponsor and why its account does not cover the call (#439). With `funder=` the key's own wallet pays a relay, as before.
  - Checked on HPP Sepolia: a key whose own wallet holds nothing created its rollup, took the lease, wrote to the store and anchored, the funding wallet paying both; a key with USDC.e on its own wallet alone still paid the relay, and said so.
- No protocol or format changes; the relays are unchanged. The protocol text now says that a payment's payer need not be the call's signer.

**v0.10.2** (2026-11-19): a creation paid by a funder, and what a node says when it stops.

- **A key that holds nothing creates its rollup (#376).** A funder signs `SponsorCreate` for a key's creation, the key beside it (`sponsor.py … create`), and the relay charges that key's `createRollupFor` to the funder's account; the rollup is sponsored by the funder from its first call.
  - One message pays one creation. A named database (`dbname=`) is a second rollup of the key and takes a second message, at nonce 1.
  - The relay protocol gains `POST /sponsor/create` (additive, still `hpplite-relay/1`); the node's code is unchanged. `vectors.json` gains two `SponsorCreate` vectors.
  - Checked on HPP Sepolia: a key with no ETH and no token created its rollup, took the lease and committed twice, 0.067 USDC.e from the treasury's account.
- **A refused send and an unmined transaction are said (#370):** the RPC's refusal where the rollup was not created, the transaction's hash where a batch is not confirmed.
- **A refused payment names the wallet asked,** which of the node's two it is, and the token (#372).
- **A file another SQLite wrote stays the state of the height synced (#374),** and a rollup begun on a file with no table is not taken for an emptied one (#373).
- No format changes.

**v0.10.1** (2026-11-19): the node pays in CHIP and HPP.

- **`HPPLITE_PAY_ASSET`** (`usdc`, `chip`, `hpp` or a token's address) names the token a node pays its store and its relay in (#358).
  - The bucket's permit is signed in that token; `HPPLITE_STORE_PERMIT` and the caps stay micro-USD, converted at the service's rate.
  - A 402 is paid by the token's `exact` offer (USDC.e, CHIP), else by its `upto` offer (HPP): a Permit2 signature, the wallet's approval of Permit2 a permit carried with the payment. A wallet with HPP and no ETH pays.
  - Checked on HPP Sepolia against HPP's facilitator: a wallet with CHIP and no ETH created its rollup, flushed and anchored by `upto`; a wallet with HPP and no ETH took and released its lease.
- **`rpc=` without `chainid=`** signs for the RPC's chain; a `chainid=` the RPC contradicts is an error at open (#369).
- **`hpplite-sequencer`** prints its status on SIGUSR1 and says once when commits wait with nothing posted (#368).
- No protocol or format changes. `vectors.json` gains `permit2Messages` (additive).

**v0.10.0** (2026-11-19), "Memory and mainnet":

- **A node's memory no longer grows with its database or its backlog (#364, #365).**
  - Each page's posted image lives in `<db>-hpplite-posted` (one more copy on disk).
  - The queue keeps `HPPLITE_QUEUE_MEM` (32 MiB) in memory and spills the rest to `<db>-hpplite-queue`.
  - Snapshots stream to the store and back in 8 MiB chunks.
  - At 1 GB, peak memory before the anchor fell from 718 MB to 76 MB, and the snapshot adds 12 MB instead of 1.4 GB (doc/performance.md).
- **Databases past 1 GiB get their snapshots and agree on their root (#363).** SQLite's lock-byte page is not content.
- **HPP Mainnet:** `l1=hpp-mainnet` with `store=on` / `relay=on` reaches the mainnet store, relay and factory (#337).
- **Payments:**
  - One store and one relay per network take USDC.e, CHIP and HPP (#357, #361).
  - A funder may be a smart account (ERC-1271, #356).
  - The store and relay take x402 `upto` (Permit2) for HPP. The node's own `upto` signer is still to come (#358).
- **The node and its tools:**
  - `hpplite-sequencer --once` (#345).
  - Store reads run ahead in parallel (#195).
  - `hpplite-verify` past 64 soft batches (#362).
  - A database file made again under a running sequencer (#320).
- **Fleet mode** was tried and removed again (#314-#318, #352-#354).
- **Formats:** the batch, index and chunk formats are unchanged. Snapshots are now always deflated. A reader older than this release refuses a snapshot past the lock-byte page and replays from batch 1 instead.

**v0.9.1** (2026-11-10) fixes `hpplite-verify` on a store-backed rollup
between anchors, which v0.9.0 called "NOT verified" although the rollup
was right (#286), and says a bucket's daily cap once, not at every flush
(#288). No protocol changes.

**v0.9.0 is tagged** (2026-11-10), "A platform's sidecar": what the first
client needed (#263, a platform that runs one sequencer beside each app's
database and pays for its apps from one treasury). The node: the
sequencer's "synced" line (#264), `keeplease=on` (#265), `anchorclose=off`
(#266), the owner's lease calls (#267), a static build of the tools (#269),
`funder=` (#272). The store protocol: a Bind by the rollup's owner alone
(#273), the funder's daily cap (#274), a release that deletes (#275). The
relay protocol: accounts and sponsorship (#276). The canonical operators
carry all of it from `sepolia-v0.4.0`.

The canonical stores and relays take USDC.e, CHIP and HPP, and a node pays
in the one `HPPLITE_PAY_ASSET` names (#175, #357, #361, #358).

| Version | Scope | Database size | DA |
|---------|-------|---------------|----|
| **v0.1** | Library + loadable extension on stock SQLite, crash-safe local file, reconstruction from L1, batches cut at the DA limit, root at checkpoint cadence, encrypted batches, one writer process | per-tenant / single-tenant, up to ~100 MB | on-chain (contract storage) |
| v0.2 | Row capture by default (#19), validated on suites and real applications (WordPress, Ghost, Rails 8), several writers per file, `hpplite verify` (#5) | same | same |
| v0.3 | Off-chain stores with L1 commitments (#11: pin service over x402, Kubo, S3), incremental (Merkle) state root (#9), batch compression (#12) | GB range | a store + L1 commitments |
| v0.4 | Key roles and provisioning (#17), viewing keys and the public-key envelope (#15), page capture (#146: the pages each commit wrote, a Merkle root over the file's pages, the default for a new rollup) | same | same |
| v0.5 | HPP economics: store-based persistence and soft commitment, one chain anchor every 30 minutes (#162, #164-#167); replicas on the soft tier (#166); a node with USDC.e and no ETH through a relay (#126, #170); store and relay paid by voucher (#135, #179), spending caps (#173) | same | a store (soft) + one L1 commitment per 30 min (hard) |
| v0.6 | Operators (#181): the canonical store and relay, `store=on` / `relay=on`, the protocols and their conformance vectors | same | same |
| v0.7 | Buckets paid by the funding wallet's permit (#214), snapshots and `keep=` (#203) | same | same |
| v0.8 | One capture (#253): pages, nothing else; the persona review's removals (#247-#252, #254-#258) | same | same |
| v0.9 | A platform's sidecar (#263: one sequencer per app database, apps that sleep): the sequencer says when the file is synced (#264), `keeplease=on` (#265), `anchorclose=off` (#266), the owner's `hpplite_set_lease_duration()` and `hpplite_expire_lease()` (#267), the platform shape end to end on anvil (#268), the first-tick anchor fixed (#270), the static musl build of the tools and `HPPLITE_CA_BUNDLE` (#269), `contract=` wins over a factory set beside it (#271), `funder=` for a bucket paid by a platform's treasury (#272), a Bind by the rollup's owner alone (#273), the funder's daily cap on a bucket (#274), a release that deletes the bucket now (#275), relay accounts and sponsorship - a treasury pays the relay for its apps' rollups (#276), a store's rate limit reported as that and not as the funder's daily cap (#280) | same | same |
| v0.10 | Memory and mainnet: memory independent of the database's size (#364, #365), databases past 1 GiB (#363), HPP Mainnet's store, relay and factory (#337), several tokens per store and relay (#357, #361), smart-account funders (#356) | same | same |
| v0.11 | Going back to a moment (somaro's rewind): `hpplite-verify --to` / `--at` past the last anchor (#390), from the newest snapshot before the stop (#391), an anchor when asked (#396), `adopt=on` onto a pruned history (#395), durations checked and `d` a unit (#393); a rebuild on a real chain at 39.7 batches a second with 32 reads in flight where v0.11.0 made 1.25 (#410-#413, HPP Sepolia), a store's read limit waited out (#402) | same | same |
| v0.12 | What there is to go back to: `hpplite-verify --list` and the manifest's time and bytes per batch (#397); an anchor's puts wait out a store's write limit (#407) | same | same |
| v0.13 | A history read in runs of names where the store answers them (#404, #417-#421), the lookup by name's chain client kept (#423); a batch at the store that does not apply is taken back out of the file (#424) | same | same |
| v1.0 | Frozen batch / meta / URI formats, language bindings | — | — |

Why the size bound in v0.1: its state root was a content hash, O(database
size) per computation (~9 ms/MB), computed once per checkpoint interval;
v0.3's per-table trees and v0.4's page root (one path per dirty page) lifted
it. See [doc/architecture.md](doc/architecture.md#state-root).

v0.1.x is end-of-life and v0.2-v0.7 with it as far as their histories go:
a rows or statements history is read by v0.7 and nothing later (#253), so
a database that must keep one stays on v0.7.

Issues are grouped by [milestone](https://github.com/hpp-io/hpplite/milestones).

## What is refused

The pages each commit wrote replicate whatever SQL produced them, so
nothing is refused for replay's sake: `random()`, the clock and
`'localtime'`, functions the application registered, `last_insert_rowid()`
in a write, virtual tables (FTS5, R*Tree), triggers and foreign-key
cascades, `PRAGMA` connection state, incremental blob writes
(`sqlite3_blob_write`, Python's `blobopen`), transactions and statements of
any size, `VACUUM` - all of it lands in the file as pages and ships as
pages. What the authorizer on the application's connection refuses, with
`SQLITE_AUTH` (`not authorized` to the driver: in Python an
`OperationalError`, in Node an `Error` with that text), a line on stderr
and the reason in `hpplite_status.last_refusal`:

| Refused | Why | Do this instead |
|---------|-----|-----------------|
| `ATTACH` of a named database | writes to another file are not captured (the unnamed one `VACUUM` attaches to copy through is let past) | one database per file |
| writes that name `_hpplite_*` tables, or creating one (`CREATE TABLE _hpplite_x`, a trigger on one, `RENAME TO _hpplite_x`) | the prefix is HPPLite's (#18) | any other name |
| `PRAGMA wal_autocheckpoint` | the connection's WAL hook is the capture's; the pragma would replace it with SQLite's own, and HPPLite checkpoints the file itself (#155) | leave it to HPPLite |
| `PRAGMA journal_mode` to anything but `wal` | the WAL frames are what is captured | the file stays in WAL |

```sql
SELECT last_refusal FROM hpplite_status;
-- ATTACH: writes to another file are not captured: /tmp/other.db (the driver reports "not authorized")
```

Two things are refused at open, with the reason in `sqlite3_errmsg()` and
on stderr: an in-memory database (`an in-memory database has no WAL to
capture: HPPLite needs a file`), and a file from v0.7 or earlier that
carries HPPLite's tables in itself (`this file's history is statements or
rows (v0.7 and earlier), which this release does not read (#253): v0.7 is
the last release that does; a page-capture database starts from a fresh
file`). A replica whose chain holds a batch that is not a page batch stops
with `batch N is not a page batch`. A URI or environment that still names
`capture=` or `determinism=` refuses the open as well, saying both are gone,
and so does a URI carrying a budget (`storecap=`, `storepermit=`,
`spendcap=`, `lowbalance=`, `relaycap=`, `storefallback=`): the refusal
names the environment variable that sets it (#254). `from=` and `soft=`
(and `HPPLITE_FROM`, `HPPLITE_SOFT`) are gone too (#255): where a rebuild
starts and whether the soft tier is followed are what the node is, not
settings, and the refusal says what it does.

## Keys

One wallet key does everything by default: it owns the rollup contract, posts
batches (the sequencer) and the batch cipher key is derived from it. The
roles can be split (#17): the **owner** (cold: `transferOwnership`,
`setCheckpointInterval`, `forceExpireLease`, naming the sequencer) names a
**sequencer** wallet (hot: the lease, batches, checkpoints) with
`SELECT hpplite_set_sequencer('0x...')` on a connection keyed with the owner's
key; the running lease expires, the owner's own node posts no more, and a
node keyed with the sequencer's key (`privkey=`, a keystore, or a signer)
posts on the rollup named with `contract=`. The owner's lease calls have SQL
forms too (#267): `SELECT hpplite_set_lease_duration(86400)` sets how long a
claim or a renewal runs on this rollup (a minute to 30 days, the contract's
bounds; an hour by default), and `SELECT hpplite_expire_lease()` ends the
running lease now, whoever holds it - a dead host's at failover, so a
successor claims at once instead of waiting it out. Both are the owner's own
transactions (no signed form in VERSION 10: the owner key holds ETH), so a
platform runs them from its control plane, not from the apps. Anvil scenario
37 (#268) runs that platform shape end to end: the owner creates the rollup
and names the app's key with a day's lease; the app writes through a plain
connection with `hpplite-sequencer` beside it (`contract=`, a store,
`keeplease=on`, `anchorclose=off`); two sleep/wake cycles send nothing; the
host is killed, the owner expires the lease, a successor on another path
rebuilds from the store and claims; the old host, back, keeps its late write
pending. The app's key sends two transactions in all, one claim per host,
and the successor reads the predecessor's batches with the same key - no
batch key is handed over when the owner never wrote one. The sequencer's key derives a
different batch cipher key, so the owner hands the **batch key** over
(`SELECT hpplite_batch_key('0x...')` on the sequencer's node, 32 bytes: what
`hpplite_cipher_derive_key()` gives for the owner's key, or any key chosen
when the rollup starts) and every replica with the owner's key still reads.
Viewing keys that read without any power to act are #15. A key reaches
HPPLite before open, in order of precedence:

| How | Use for |
|-----|---------|
| `keyfile=/path` or `HPPLITE_PRIVATE_KEY_FILE` | **production**: a file with the hex key, mode `0600`; group/world-readable files are refused (like ssh) |
| `HPPLITE_PRIVATE_KEY` | containers / process managers |
| `privkey=0x...` in the URI | **development only**: SQLite keeps the query string next to the filename, so anyone with the `sqlite3*` can read it back via `sqlite3_uri_parameter()`, and URIs end up in logs |
| `keystore=/path.json` or `HPPLITE_KEYSTORE`, passphrase in `HPPLITE_KEYSTORE_PASSWORD`; or `SELECT hpplite_keystore('/path.json', 'passphrase')` after open | **an Ethereum keystore V3 file** (#17): what `cast wallet new`, geth and MetaMask exports write; scrypt or PBKDF2-SHA256, AES-128-CTR, the Keccak MAC checked before anything is used (a wrong passphrase is refused as such). Vendored, like the batch cipher. |
| `hpplite_node_set_signer()` (C API) with `SELECT hpplite_batch_key('0x...')` | **the sequencer key in a KMS or HSM** (#17): a callback signs the lease, batch and checkpoint transactions, the key never in the process; the batch cipher key cannot be derived from it, so it is given apart (32 bytes), or `encrypt=off`. A signer creates no rollup (create it once with the key, or name `contract=`) and pays no store. |
| `viewkey=0x...`, `HPPLITE_VIEW_KEY`, or `SELECT hpplite_viewkey('0x...')` after open | **a reader's viewing key** (#15): a secp256k1 private key whose public key the writer granted; opens batches sealed to it, rebuilds and verifies, signs nothing. See Privacy. |
| `ownerkey=0x02...` (or `HPPLITE_OWNER_KEY`) on a sequencer that is not the owner | **the owner's public key** (#209, 33 bytes compressed): every batch is sealed to it too - a recovery key no node holds - so the owner reads the whole history with its own key (a verifier with `privkey=` the owner's), whichever sequencer wrote it and whatever readers were granted. A successor sequencer that must read its predecessor's batches is given the owner's key as its `viewkey=`. |
| `SELECT hpplite_key('0x...')` or `hpplite_keyfile('/path')` after open | **applications that hold keys themselves** (#17): the SQLite-extension idiom, nothing in the URI or the environment. Until then the connection captures and posts nothing; with the call the node is keyed, a chain named at open is connected and its rollup resolved, the lease taken, and the next flush posts. The same file rules as `keyfile=`. A different key while keyed is refused (rotation is not this). |

Without a key the database works and keeps capturing, but nothing is posted
(`hpplite_status.keyed = 0`): with an L1 configured the batches stay pending
until a key arrives. With no L1 configured at all (`hpplite=on` alone) the
log is kept pending too - the first flush says so once on stderr, and
`hpplite_status.state` is `unposted` - and posts in full once `l1=` names a
chain. `l1=local` is the explicit development mode: batches are finalized in
the file and the history is kept nowhere (#38). `l1=file:///path` needs no
key at all: the directory is the chain, and `encrypt=off` posts plaintext
there, or a key seals the batches as on chain. `encrypt=off`
is the only way to post plaintext and must be explicit. A URI with
`hpplite=on` that cannot be honoured (unreadable key file, malformed key)
makes `sqlite3_open_v2()` fail rather than open without capture, and so does
a file this SQLite cannot read: one encrypted at the page level (SQLCipher,
SEE) is refused at open with a message that says so (#139 is the support
for keying HPPLite's own connection; until then, HPPLite runs on files the
library it is loaded into can read). Keys can
also be given after open (`hpplite_key()`, `hpplite_keyfile()`, above). v0.4
splits the roles (owner / sequencer / data / viewing keys) and adds Ethereum
keystore V3 files and KMS-held signers - see issues #17 and #15.

## Privacy

Everything posted to L1 is public, so batch payloads are **encrypted before
posting** whenever a private key is present (`encrypt=off` or
`HPPLITE_ENCRYPT=off` to disable). The scheme is ChaCha20-Poly1305 with a key
derived from the wallet private key (`HKDF-SHA256`), so whoever can write the
rollup can read it and there is no extra secret to manage; reconstruction and
verification work from the same `privkey=`. Each batch is sealed with a fresh
nonce and bound to its height. `SELECT encryption FROM hpplite_status` shows
the active scheme; schemes are pluggable (`cipher.h`).

**Readers and viewing keys** (#15): `SELECT hpplite_grant('0x<33-byte
compressed public key>')` on the writer names a reader; from the next batch
series on, batches are sealed to the wallet and to every reader (envelope
`HPE3`: one random data key per series seals the payload, wrapped once per
recipient with an ephemeral secp256k1 key, ECDH and HKDF-SHA256; recipients
are named by a 4-byte fingerprint of their key). A reader opens them with
its own private key alone, `viewkey=0x...` (or `HPPLITE_VIEW_KEY`, or
`SELECT hpplite_viewkey('0x...')` after open), and can rebuild and verify
with `role=verify` but never sign, post or claim: read without the power to
act. `hpplite_revoke()` ends it at the next series; history stays as it was
sealed, readable by whoever could read it, and a reader granted later cannot
read what came before (sealed under the symmetric key). The wallet is always
a recipient, so `privkey=` alone still rebuilds everything.
`hpplite_status.readers` counts them. A node whose key lives in a signer
(#17) seals with its batch key and no readers.

What stays public on L1: heights, batch sizes and timing, batch hashes, the
state roots in checkpoints (content hashes that reveal *when* content
changed, not what), and, with readers, how many there are and their
fingerprints.

## Durability

HPPLite writes nothing into your database file. What it keeps is in a
sidecar beside it, `<db>-hpplite.db`: the height, the roots, the batch in
flight (height and root, so a submit the process did not survive is
recognised at the next open), the posted copies kept for a reorg, the rows
waiting for an anchor, the readers. The commits themselves are in the
database and its WAL, where SQLite put them; the capture reads them from
there and the sequencer's pinned read transaction keeps SQLite from
checkpointing a frame away before it has been read. Kill the process at
any point and reopen: the sidecar says where the chain is, the file says
what it holds, and what the file holds beyond the chain is shipped, whole
if need be; nothing is posted twice. A batch that L1 does not confirm stays
pending and is retried at the same height.

File databases are switched to WAL mode on open and get a 5 s busy
timeout; the sidecar is a second connection. The application's WAL hook is
HPPLite's: it reads the commit's frames, and at 1000 frames - where
SQLite's own hook would checkpoint - it runs the sequencer's WAL upkeep
instead (the pin moved on, the WAL polled, a passive checkpoint on a plain
connection of the node's own, once a second at most), so the application's
commit never pays for a checkpoint and the pins keep the frames a batch
still needs; that is why `PRAGMA wal_autocheckpoint` is refused (#144, #155).
A write that cannot take the write lock within the
timeout (another process holds it) fails with `SQLITE_BUSY` after one wait,
as it would without HPPLite. An in-memory database is refused at open:
it has no WAL to capture.

See [doc/architecture.md](doc/architecture.md#local-durability).

## Trust model

The sequencer is your process; it is trusted to execute SQL. What the chain
adds is a history it cannot quietly rewrite: batches are posted in order
under a lease, roots are anchored, and anyone holding the key can rebuild
from the chain and the store and compare. Nothing here punishes a divergent
sequencer - there are no funds, bonds or fraud proofs here - it makes the
divergence detectable, and a lost disk recoverable. The lease keeps two
copies of your process from posting at once, and only the rollup's
sequencer wallet (the owner, unless set apart) can take it - a rollup can
sleep for days and nobody else can claim it. A batch posted by someone
else (it fails our authentication, so it is provably not ours - a rotated
sequencer's, #208) is stepped over by every key holder the same way instead
of stopping reconstruction.

**Soft and hard.** A batch at the store carries the sequencer's signature
over its height and bytes, and the store's signed bucket statement. That is the
sequencer's claim, checkable by anyone with the key against the wallet the
coordinator names, but not yet settled. Two signed batches at one height are
proof of equivocation. A pin service with `--rpc` refuses names from an
instance that doesn't hold the lease, so a partitioned old sequencer can't
write over its successor.

The anchor settles the claim. A replica on the soft tier that finds the chain
committing something else says so (`soft_disagreements`) and rebuilds itself
to what the chain committed. What the anchor rules out is the sequencer
changing its story at all.

See [doc/architecture.md](doc/architecture.md) for details.

## License

See parent SQLite project for license terms.
