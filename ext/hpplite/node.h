/*
** HPPLite Node - Singleton Sequencer Implementation
**
** Single sequencer model - all writes go through sequencer.
** L1 contract handles coordination (lease/lock mechanism).
** No peer-to-peer networking - all data flows through L1.
*/

#ifndef HPPLITE_NODE_H
#define HPPLITE_NODE_H

#include "hpplite.h"
#include "batch.h"
#include "crypto.h"
#include "l1_interface.h"
#include "cipher.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
** Node state
*/
typedef enum {
    HPPLITE_STATE_INIT = 0,
    HPPLITE_STATE_RUNNING,
    HPPLITE_STATE_SYNCING,
    HPPLITE_STATE_STOPPED,
    HPPLITE_STATE_ERROR
} HppliteNodeState;

/*
** Node configuration
*/
/* A signer whose key lives elsewhere (#17); see hpplite_node_set_signer() */
typedef struct HppliteSigner {
    int (*sign)(void *arg, const unsigned char hash[32], unsigned char sig[64], int *recid);
    void *arg;
    unsigned char address[20];
} HppliteSigner;

/* a snapshot an anchor's manifest names (#221). base: the full copy it is made on (#450), its own height when it is one */
#define HPPLITE_SNAP_BASE_UNKNOWN UINT64_MAX
typedef struct HppliteSnapRef { uint64_t height; char index[64]; unsigned char sha[32]; int64_t at; uint64_t base; } HppliteSnapRef;

typedef struct HppliteNodeConfig {
    /* Identity */
    char *nodeId;                   /* Human-readable node ID */
    unsigned char privkey[32];      /* Node's private key */
    int hasPrivkey;                 /* Whether privkey is set */
    unsigned char viewkey[32];      /* A viewing key (#15): opens batches sealed to its public key; signs nothing */
    int hasViewKey;
    unsigned char ownerPub[33];     /* ownerkey= (#209): the owner's public key, a recipient of every batch */
    int hasOwnerPub;

    /* Paths */
    char *dataDir;                  /* Data directory */
    char *dbPath;                   /* SQLite database path */
    char *dbName;                   /* Its own rollup among the wallet's, by this name (#61);
                                    ** "{file}": the database file's name */

    /* L1 Connection */
    char *rpcUrl;                   /* L1 RPC endpoint */
    unsigned char factory[20];      /* Factory contract address */
    int hasFactory;                 /* Whether factory is set */
    unsigned char contract[20];     /* Direct contract address */
    int hasContract;                /* Whether contract is set */

    /* Sequencer Settings */
    int checkpointInterval;         /* Batches between L1 checkpoints */
    int batchIntervalMs;            /* Auto-flush interval (0 = disabled) */
    uint64_t chainId;               /* L1 chain id for signing (0 = library default, HPP Sepolia) */
    int chainIdGiven;               /* chainid= or an l1= alias said it (#369): else the RPC says it */
    size_t maxBatchBytes;           /* DA size limit (0 = from L1 / default 128 KB) */
    int noEncrypt;                  /* Post plaintext batches (default: sealed when a key exists) */
    int noCompress;                 /* compress=off: post the batch JSON as is (#12); default: deflate when it shrinks */
    int localOnly;                  /* l1=local: finalize batches locally, keep no history (#38) */
    int verifyOnly;                 /* role=verify: rebuild and compare, never post, claim or create (#5) */
    int listOnly;                   /* role=list: a verifier that applies nothing; its history is listed (hpplite_node_list, #397) */
    size_t maxTxBytes;              /* Largest batch per transaction (0 = by chain id, else unknown) */
    char *storeUrl;                 /* store=: where batch bytes live instead of the chain (#11); NULL = on chain */
    uint64_t storeCap;              /* HPPLITE_STORE_CAP: the most to pay a store per call, atomic units (0 = pay nothing) */
    uint64_t storePermit;           /* HPPLITE_STORE_PERMIT: what the funding wallet's permit lets the store pull (0: none, #214) */
    unsigned char funder[20];       /* funder= (#272): the bucket's funding wallet is external; the node binds nothing, gives no permit */
                     int hasFunder;
    unsigned char instanceSeed[32]; /* instancefile= (#378): the instance's seed, given: it takes the place of the random one beside the file */
                     int hasInstance;
    int64_t keepSeconds;            /* keep= (#223): batches older than this behind a snapshot are pruned at the store; 0: never */
    int fromSnapshot;               /* a new replica (no role=verify, an empty file) starts from the latest snapshot (#222); a verifier
                                    ** reads batch 1 and, when the store has pruned it, starts from the oldest snapshot kept (#224, #255) */
    uint64_t syncTo;                /* syncto=: a verifier applies no batch past this height (#206); 0: none */
    uint64_t syncAtMs;              /* syncat=: ...none written after this time (ms since the epoch, #205); 0: none */
    uint64_t spendCap, spendWindow; /* HPPLITE_SPEND_CAP: the most paid to the store and the relay in the window (seconds); 0 = none (#173) */
    int lowBalanceHours;            /* HPPLITE_LOW_BALANCE: warn below this many hours of money at the recent rate; 0 = 72, -1 = off */
    char *relayUrl;                 /* relay=: the signed forms of the writes go through it (#126); NULL = the wallet sends them */
    uint64_t relayCap;              /* HPPLITE_RELAY_CAP: the most to pay the relay per call (0 = pay nothing) */
    int storeFallback;              /* HPPLITE_STORE_FALLBACK: a store that does not answer lets the chain carry the bytes (default on) */
    int snapshotIntervalMs;         /* snapshot=: a snapshot at an anchor when the last is older than this (#221); 0: never */
    int anchorIntervalMs;           /* anchor=: how often the batches at the store are anchored on the chain (#164) */
    int keepLease;                  /* keeplease=on: a sequencer closing alone lets its lease run instead of releasing it (#265) */
    int adopt;                      /* adopt=on: a sequencer's file that is not the state its bookkeeping names (none: a restored copy, a key used
                                    ** before) is taken as the state - the history read and not applied, the file whole as the next height (#380) */
    int noAnchorAtClose;            /* anchorclose=off: the close flushes to the store and leaves the anchor to the timer or hpplite_anchor() (#266) */
    uint64_t maxTxGas;              /* Gas cap per transaction (0 = by chain id, else unknown) */
} HppliteNodeConfig;

/*
** Main node structure (simplified - sequencer only)
*/
#define NODE_AHEAD_RANGES 32            /* ranges whose manifests are known ahead of the reading (#413) */

typedef struct HppliteNode {
    /* Configuration */
    HppliteNodeConfig config;

    /* State */
    HppliteNodeState state;

    /* Instance ID for lease (unique per process) */
    unsigned char instanceId[32];
    int hasLease;                   /* We claimed the lease and have not released it */
    int64_t leaseRecheckAt;         /* Next time to read the lease from L1 (ms, monotonic) */
    int64_t idleSyncAt;             /* An idle lease holder asks the chain again at this time, not at every tick (#292) */
    uint64_t leaseDuration;         /* Seconds, learned from the contract (default 300) */
    int warnedForeignLease;         /* "someone else holds the lease" said once */
    char claimWhy[200];             /* why the last lease claim did not take: the RPC's refusal, the transaction unmined (#370) */
    int leaseHeldElsewhere;         /* The last look found another instance's lease (hpplite_status.state = waiting) */
    int lastFetchForeign;           /* The last fetch found a batch that fails our authentication */
    int failStreak;                 /* Consecutive flushes that did not reach L1 */
    int cutSmaller;                 /* The RPC refused the last batch as too large and the cap was halved: cut again now (#436) */
    uint8_t *postedCopy;            /* The bytes of the batch being finalized (kept for a reorg, #49) */
    int wrongRollup;                /* The database's history is on another rollup: never post or replay */
    int64_t retryAt;                /* Timer does not retry before this (ms, monotonic) */
    int walPages;                   /* WAL frames after the last bookkeeping commit (the wal hook), for the timer's checkpoint (#144) */
    int64_t walCheckAt;             /* the timer's next look at the WAL without the hook's say-so (ms, monotonic) */

    /* Database and context */
    sqlite3 *db;
    sqlite3 *bkDb;                  /* Bookkeeping connection (NULL for :memory:) */
    sqlite3 *ckDb;                  /* page mode: a plain connection to the file for the WAL checkpoint, the bookkeeping being a sidecar (#151) */
    sqlite3 *pinDb[2];              /* page mode: two plain connections taking turns holding a read transaction at or before the WAL reader's cursor, so no restart drops an unread frame (#155) */
    int pinActive;                  /* which of the two holds it now */
    void *walMaintMutex;            /* one WAL maintenance (pins, poll, checkpoint) at a time: the timer's and a commit hook's */
    HppliteCtx *ctx;
    struct HpplitePageMode *pm;     /* page mode (#146): the commits queued and the batches built from them */
    unsigned pageDeflateRatio;      /* raw page bytes per posted byte seen on the last page batch: the next build's budget */
    int pagesSnapshotDecided;       /* the first flush decided whether the file goes whole first */
    int adoptNotSaid;               /* adopt=on on a file with its bookkeeping: the line that it is not adopted, said once (#398) */
    int adoptDecided, adopting;     /* adopt=on (#380), decided once where the node is behind the chain: the history's batches move the
                                    ** bookkeeping and leave the file */
    int64_t fileCheckAt;            /* the next check of the file against what was last sent, while running (ms) */
    uint64_t fileKey[4];            /* ...the file's stat (dev, inode, size, mtime ns) when it last matched */
    int fileMatched;                /* ...and whether fileKey is set */
    sqlite3 *pieceDb;               /* a commit cut over batches (#152): the connection holding the exclusive lock from the first piece to the last */
    sqlite3_file *piecePf;
    int undoArmed;                  /* the batch being applied was read by name past the anchor (#424): what it writes over is kept until its root is compared */
    int undoOn, undoFd;             /* ...in a file beside the database, unlinked while it is open: one commit's, over its pieces */
    int fileOffRoot;                /* the batch last given to apply was not applied because the file is not at the root its bookkeeping holds (#425): the file's fault, not the batch's */
    int fileOffRootSeen;            /* ...and stays 1 until an apply finds the file at that root: hpplite_status.file_off_root, for the process to stop on (#427) */
    sqlite3_int64 undoSize;         /* ...the file's length before the commit */
    sqlite3_int64 undoBytes;        /* ...and how much is kept */
    int pagesWalSuspended;          /* a WAL node in rollback-journal mode while chain pages are applied */

    /* L1 connection */
    HppliteL1 *l1;
    struct HppliteStore *store;     /* the batch bytes' store when store= is given (#11); the chain commits hash, ref, receipt */
    struct HppliteStore *relay;     /* relay= (#126): the signed forms of the writes go through it, paid like the store */
    int warnedStoreDown;            /* said once per outage that batches go on the chain meanwhile */
    int warnedFunder;               /* funder= (#272): the wait on the external funder is said once per episode */
    int warnedNames;                /* said once that the store takes no names (#165) */
    int softWalked;                 /* the store's names past the chain were read once (#167) */
    int walkOwed;                   /* ...and could not be: the store did not answer (1: asked again before anything is posted), or it holds batches
                                    ** this file does not have beside commits of its own (2: nothing is posted) (#382) */
    int atHead;                     /* the last sync that read the chain's head reached it: hpplite_status.synced (#381) */
    int syncStopped;                /* the state is "error" because a sync stopped; a sync that reaches the head takes it back (#386) */
    int stateBeforeStop;            /* ...to this */
    int inflightMine;               /* the sidecar's in-flight mark was written by this process, not left by one before it (#388) */
    /* the soft tier (#166): what a verifier applied from the store past the anchored height */
    uint64_t softFirst;             /* the first soft height; 0: nothing soft */
    unsigned char (*softChain)[32]; /* the chain hash after each soft height, from softFirst */
    unsigned char softBase[32];     /* the chain hash before softFirst: at the anchored height, the contract's (#286) */
    size_t nSoft, nSoftAlloc;
    int softStopped;                /* the soft tier disagreed with the chain: not followed (#166) */
    uint64_t softRefused;           /* a batch at the store past the anchor that is not the sequencer's or does not apply; the soft tier stopped before it (#390). 0: none */
    int softDisagreements;          /* ...times it did, each followed by a rebuild (status soft_disagreements) */
    uint8_t storeBalance[32];       /* the wallet's balance of the store's asset, as last read (status row); 30 s old at most */
    int storeBucketSet;             /* the store told the rollup its bucket is for (#214) */
    struct HppliteSpend *spend;     /* what the store and the relay were paid, ETH samples (#173) */
    char spendWarning[200];         /* what runs out and when; "" when nothing does (status spend_warning) */
    long spendCheckedAt;
    int storeBalanceOk;
    long storeBalanceAt;            /* seconds (time()) */

    /* Ranges (#164): the store holds the batches, the chain one commitment per anchor */
    int64_t anchorAt;               /* the timer anchors at this time (ms, monotonic); 0 = not yet decided */
    uint64_t anchoredHeight;        /* the chain's last height as last read: above it, the store alone holds the batches */
    uint64_t rootsKeptAt;           /* a verifier: the anchored height its kept roots were last named for (#362) */
    int fileKnown;                  /* the database file's identity as first flushed, to see it replaced under us (#320) */
    int fileReplaced;               /* ...and it was: nothing more is posted; hpplite_status.file_replaced, for the process to stop on (#379) */
    /* a replica's reads ahead from the store (#195, #413): the height it read last from a range and whose rollup,
    ** how many heights from there are asked ahead (it grows while the reads come in order), the ranges after the one
    ** it is reading (their manifests are asked ahead too, and name the batches to ask for), and a height the chain
    ** had no range at: the reads ahead do not ask about it again before the reading comes to it */
    uint64_t aheadLast, aheadNone;
    int aheadWin;
    char aheadOf[43];
    struct { uint64_t from, to; unsigned char digest[32]; int bad; struct cJSON *m; } aAheadRange[NODE_AHEAD_RANGES];
    int nAheadRange;
    uint64_t namesFrom, namesNext;  /* ...and the store's names asked ahead: [namesFrom, namesNext) */
    /* a store that answers runs of names (#404): the anchored heights below runNext have been asked for in runs (the
    ** height runExpect is one a run should give), runMiss anchored batches in a row came by their references where a
    ** run should have given them, and below runsOffTo the batches are asked for by their references as before; and
    ** the names past the anchor read in a row, which is how far their runs are asked ahead */
    uint64_t runNext, runExpect, runsOffTo;
    uint64_t readTo;                /* ...and the height a reading in progress reads to, where it is known (#421): the window is what is left of it */
    int runMiss, namesRow;
    unsigned long long fileDev, fileIno;
    uint64_t syncTo;                /* a verifier's stop (hpplite-verify --to, #206): no batch past it is applied; 0: none */
    uint64_t syncAtMs;              /* ...by time (--at, #205): no batch written after it begins (a transaction in flight completes) */
    uint64_t lastAppliedMs;         /* the writer's time of the last batch applied (ms) */
    int syncAtReached;              /* the batch after the time was met: nothing more is applied */
    int syncAtInFlight;             /* the last batch applied leaves a transaction open: its rest follows */
    char lastAnchorTx[80];
    HppliteAnchorRow anchorRow;     /* the commitment of the batch being finalized, for _hpplite_unanchored */
    char *zAnchorRef;
    unsigned char anchorReceipt[114];   /* HPPLITE_RECEIPT_SIZE */
    /* Snapshots (#221): the latest one the anchors name, carried forward to each new manifest */
    uint64_t snapHeight;            /* 0: none */
    int triedOldestSnapshot;        /* a verifier whose batch 1 could not be read tried the oldest snapshot kept (#255): once */
    uint64_t snapshotPastStop;      /* the snapshot a start was refused for because syncto=/syncat= is before it (#206); 0: none */
    char snapIndex[64];             /* the index's CID at the store */
    unsigned char snapIndexSha[32]; /* ...and its sha-256, in the manifest: a reader checks the index it is served */
    int64_t snapAt;                 /* when it was made (seconds) */
    int snapLooked;                 /* the latest anchor's manifest was read for it (a process that did not make it) */
    int warnedSnapshot;             /* said once why no snapshot is made */
    uint64_t longLog;               /* so many batches past the last snapshot, and no snapshot= : said once (#447) */
    int warnedLongLog;
    int64_t progressMs;             /* a history being read says how far it is this often (#445) */
    unsigned char snapRoot[32];     /* the latest snapshot's root */
    uint64_t snapBase;              /* the full copy the latest snapshot is made on (#450): its own height, or an earlier one's; HPPLITE_SNAP_BASE_UNKNOWN */
    unsigned char snapBaseSha[32];  /* ...and the sha-256 of that one's index */
    char *snapFull;                 /* the index of a full copy made here, until the chain has its anchor and the base file is written */
    uint64_t snapFullHeight;
    int64_t fullCopyAge;            /* a full copy this old (seconds) is not built on: the next snapshot is a new one (#450) */
    HppliteSnapRef spare;           /* a snapshot made for an anchor the chain refused (#237): reused when the retry anchors the same height and root */
    unsigned char spareRoot[32];
    uint64_t snapBytes;             /* the bytes of the last one made here, for the line that says it (#448) */
    HppliteSnapRef *aEarlier;       /* keep= (#223): the older snapshots still kept, oldest first - the sequencer's own list, in the
                                    ** sidecar's _hpplite_snapshots (#257); the manifest names the oldest of them as "earliest" */
    int nEarlier, nEarlierAlloc;
    uint64_t prunedHeight;          /* the last Prune the store took (#223); 0: none */
    uint64_t prunePlanned;          /* the Prune this anchor sends once the chain accepts it (#238); 0: none */
    int snapApply;                  /* a replica writing a snapshot (#222): the bookkeeping set to its height, not advanced by a batch */
    unsigned char snapChain[32], snapBlock[32];
    struct cJSON *manifest;         /* a replica: the manifest of the range it is reading */
    uint64_t manifestFrom, manifestTo;
    char manifestOf[43];            /* ...and whose rollup: the lookup by name reads other rollups' ranges (#234) */

    /* Crypto */
    HppliteCrypto *crypto;
    HppliteKeypair keypair;
    HppliteSigner signer;           /* the sequencer's signer when the key lives elsewhere (#17) */
    int hasSigner;

    /* Batch encryption: key derived from the wallet key, NULL cipher = plaintext */
    const HppliteCipher *cipher;
    unsigned char encKey[HPPLITE_CIPHER_KEY_SIZE];
    int hasEncKey;
    unsigned char viewKey[32];      /* a reader's own key (#15) */
    int hasViewKey;
    uint8_t *aReaders;              /* the readers granted (#15): 33-byte compressed public keys, from _hpplite_readers */
    int nReaders;
    int readersLoaded;              /* ...0: read them again before the next seal (a grant or revoke happened) */
    uint8_t seriesDek[32];          /* the data key of the batch series in progress (#15) */
    int seriesDekValid;
    int warnedNoKey;                /* "no key, not posting" said once */
    int wantsL1;                    /* Config named an L1 (contract/factory): local-only flush is not OK */
    char lastBatchTx[80];           /* Transaction hash of the last confirmed batch (status table) */
    int warnedNoL1;                 /* "L1 requested but not connected" said once */
    char l1Why[300];                /* why no connection came: the RPC's refusal of the create, a create not mined (#370), a certificate not checked (#377) */
    int64_t l1RetryAt;              /* a connection that did not come at open is tried again at a flush, not before this (ms) (#229) */
    int warnedNoChain;              /* "no chain configured, the log is kept" said once (#38) */
    int checkpointGiven;            /* The configuration named an interval (else the contract's is used, #44) */
    int checkpointSynced;           /* ... and it was compared with the contract's once */

    /* Checkpoint tracking */
    uint64_t lastCheckpointHeight;
    unsigned char lastCheckpointRoot[HPPLITE_HASH_SIZE];
    int batchesSinceCheckpoint;

    /* Callbacks */
    void *callbackArg;
    void (*onBatchPosted)(void *arg, uint64_t height, const char *txHash);
    void (*onCheckpointSubmitted)(void *arg, uint64_t fromHeight, uint64_t toHeight, const char *txHash);

    /* Statistics */
    uint64_t batchesProduced;

    /* Auto-flush timer thread */
    void *timerThread;              /* pthread_t (opaque) */
    void *flushMutex;               /* pthread_mutex_t */
    volatile int timerRunning;
    void *timerWake;                /* pthread_cond_t: stop wakes the timer at once */
    void *timerWakeMutex;           /* pthread_mutex_t for it */
    int64_t lastFlushTime;

    /* Ownership flags */
    int ownsDb;
    int ownsL1;

    /* One sequencer per file: later hpplite=on connections to the same file,
    ** in this process or another, capture into the shared log and post
    ** nothing. Across processes the sequencer is whoever holds an flock on
    ** <file>-hpplite; a follower takes over when it is gone. */
    char *canonicalPath;
    int follower;
    int lockFd;                     /* the held lock file, -1 if none */
    int usersFd;                    /* shared lock on <file>-hpplite-users while open, -1 if none */
    int64_t promoteAt;              /* follower: next try to take over */
} HppliteNode;

/*
** Create a node with configuration.
** Returns NULL on failure.
*/
HppliteNode *hpplite_node_create(const HppliteNodeConfig *config);

/*
** Create a node using an existing database connection.
** The node does NOT own the db (won't close it on destroy).
*/
HppliteNode *hpplite_node_create_with_db(sqlite3 *db, const HppliteNodeConfig *config);

/*
** Free a node and all resources.
*/
void hpplite_node_destroy(HppliteNode *node);

/*
** Start auto-flush timer thread.
** Periodically flushes pending SQL based on config.batchIntervalMs.
*/
void hpplite_node_start_timer(HppliteNode *node);

/*
** Stop auto-flush timer thread.
*/
void hpplite_node_stop_timer(HppliteNode *node);

/*
** Claim sequencer lease on L1.
** Returns 0 on success, -1 if lease unavailable.
*/
int hpplite_node_claim_lease(HppliteNode *node);

/*
** Renew sequencer lease on L1.
** Returns 0 on success, -1 on failure.
*/
int hpplite_node_renew_lease(HppliteNode *node);

/*
** Release our sequencer lease on L1 (called on graceful shutdown so a
** restart does not have to wait for the lease to expire).
** Returns 0 on success, -1 on failure.
*/
int hpplite_node_release_lease(HppliteNode *node);

/*
** Check if our lease is still active.
** Returns 1 if active, 0 if expired/not held.
*/
int hpplite_node_has_lease(HppliteNode *node);

/* The wallet's balance of the store's asset on the chain (#11), 32 big-endian bytes, read at
** most every 30 s and after every put. -1 without a store that charges, a chain it is on, or a key. */
int hpplite_node_store_balance(HppliteNode *node, uint8_t out[32]);

/*
** Start the node (claim lease and begin operations).
*/
int hpplite_node_start(HppliteNode *node);

/*
** Stop the node.
*/
void hpplite_node_stop(HppliteNode *node);

/*
** Execute SQL (queued for next batch).
*/
int hpplite_node_exec(HppliteNode *node, const char *sql, char **errMsg);

/*
** Flush pending SQL to create a batch and post to L1. Several batches are
** produced when the DA size limit splits the pending SQL. When the batch
** closes a checkpoint interval it carries the state root and the checkpoint
** is submitted right after it.
** Returns the last confirmed height, or 0 if nothing was pending or the
** batch could not be confirmed on L1 (pending rows are kept and retried).
*/
uint64_t hpplite_node_flush_batch(HppliteNode *node);
/* The money the node pays with, against its recent spending (#173): an ETH sample, spend_warning set, a stderr line when it starts or clears */
void hpplite_node_spend_check(HppliteNode *node);

/*
** Fetch the batch at `height` from L1 and decode it: opens the envelope
** with this node's key when the batch is sealed, parses plaintext JSON
** otherwise. NULL if absent, if sealed and this node has no key, or if the
** key does not open it. Replay, adoption and tests all go through this.
*/
HppliteBatch *hpplite_node_fetch_batch(HppliteNode *node, uint64_t height);
/* bytes as posted at a height (a batch, or a snapshot sealed at it, #221), opened with this node's keys and decoded; NULL: not ours */
HppliteBatch *hpplite_node_decode(HppliteNode *node, uint64_t height, const uint8_t *data, size_t len);

/*
** Bring the local database up to date with L1: batches already on L1 that
** match local pending rows are finalized; batches beyond local history are
** replayed. With useTxn, each transaction group is replayed in its own
** transaction (use 0 when called from inside a statement).
** Returns the number of batches processed, or -1 if local and L1 history
** have diverged.
*/
int hpplite_node_sync_from_l1(HppliteNode *node, int useTxn);

/*
** A rollup's batches listed without a rebuild (#397): fn is called for each
** in order - a batch, or a whole anchored range where its manifest names no
** times (written before v0.12.0) or the store no longer holds it (keep=).
** 0 listed to the end; -1 stopped, last_error says why; else what fn returned.
*/
typedef struct HppliteListed {
    uint64_t from, to;              /* a batch: both its height; a range listed whole: its bounds */
    uint64_t timeMs;                /* the time the batch's head carries, ms since the epoch; 0: not known */
    uint64_t bytes;                 /* the batch's bytes at the store; 0: not known */
    int anchored;                   /* 1: in a range the chain anchored; 0: at the store under its name, past the last anchor */
    int held;                       /* 0: an anchored range whose manifest the store no longer holds (keep=, #223) */
} HppliteListed;
typedef int (*HppliteListFn)(void *arg, const HppliteListed *b);
int hpplite_node_list(HppliteNode *node, HppliteListFn fn, void *arg);

/*
** Get number of pending SQL statements.
*/
int hpplite_node_pending_count(HppliteNode *node);

/*
** Check if node should create a checkpoint.
** Returns 1 if checkpoint interval reached.
*/
int hpplite_node_should_checkpoint(HppliteNode *node);

/* Anchor every batch the store holds since the last anchor (#164): the last height anchored, 0 when nothing was or the chain refused */
uint64_t hpplite_node_anchor(HppliteNode *node);
/* the same, saying which: 1 anchored, 0 nothing past the last anchor, -1 the store or the chain did not take it (the
** node's error says), -2 a node that does not anchor (no store, a verifier, a chain without ranges); *pHeight the
** anchored height after (#396) */
int hpplite_node_anchor_rc(HppliteNode *node, uint64_t *pHeight);

/*
** Create and submit checkpoint to L1.
** Returns transaction hash or NULL on error.
*/
char *hpplite_node_submit_checkpoint(HppliteNode *node);

/*
** Set the L1 connection for this node.
*/
void hpplite_node_set_l1(HppliteNode *node, HppliteL1 *l1);

/* A signer whose key lives elsewhere (#17): a KMS, an HSM, another process.
** It signs the sequencer's transactions (lease, batches, checkpoints); the
** batch cipher key is not derivable from it, so the node seals nothing until
** hpplite_node_set_batch_key() (SELECT hpplite_batch_key('0x...')) gives one,
** or encrypt=off posts plaintext. A store is not paid for (that signs with
** the raw key). A rollup is not created by a signer: create it once with the
** key, or name contract=. */
int hpplite_node_set_signer(HppliteNode *node, const HppliteSigner *signer);   /* 0; -1; -2 keyed already */
int hpplite_node_set_batch_key(HppliteNode *node, const unsigned char key[32]);  /* the 256-bit batch cipher key as is */

/* A viewing key (#15): opens batches sealed to its public key; the node signs and posts nothing with it */
int hpplite_node_set_view_key(HppliteNode *node, const unsigned char privkey[32]);
/* The readers granted: a grant or revoke happened, read them again before the next seal */
void hpplite_node_readers_changed(HppliteNode *node);

/* The key given after open (#17): the node signs, seals and pays with it from
** here on; a chain the configuration named but could not be reached without
** a key is connected now, the rollup resolved, the lease taken. 0 keyed;
** -1 not a key; -2 keyed already with another key (rotation is not this). */
int hpplite_node_set_key(HppliteNode *node, const unsigned char privkey[32]);

/*
** Get current block height.
*/
uint64_t hpplite_node_get_height(HppliteNode *node);

/*
** Get current state root.
*/
void hpplite_node_get_state_root(HppliteNode *node, unsigned char *out);

/*
** Get node's public key.
*/
void hpplite_node_get_pubkey(HppliteNode *node, unsigned char *out);

/*
** Get node's Ethereum address.
*/
void hpplite_node_get_address(HppliteNode *node, unsigned char *out);

/*
** Get node's instance ID (32 bytes).
*/
void hpplite_node_get_instance_id(HppliteNode *node, unsigned char *out);

/*
** Get node statistics as JSON string.
** Caller must free with sqlite3_free().
*/
char *hpplite_node_get_stats(HppliteNode *node);

/*
** Register node with global registry for SQL functions.
** Called internally during node creation.
*/
void hpplite_register_node(sqlite3 *db, HppliteNode *node);

#ifdef __cplusplus
}
#endif

#endif /* HPPLITE_NODE_H */
