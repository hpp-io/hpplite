/*
** HPPLite Node - Singleton Sequencer Implementation
**
** Single sequencer model - all writes go through sequencer.
** L1 contract handles coordination (lease/lock mechanism).
** No peer-to-peer networking - all data flows through L1.
**
** Durability: the node keeps nothing in memory that is not also in the
** database. Pending SQL lives in _hpplite_pending (written inside the user's
** own transactions), height/roots in _hpplite_meta. Bookkeeping runs on a
** second connection so the background flush never touches the application's
** transaction state.
*/

#include "node.h"
#include "envelope_pk.h"
#include "hpplite_int.h"
#include "store.h"
#include "compress.h"
#include "sha256.h"
#include "pagemode.h"
#include "pages.h"
#include "walread.h"

static int node_apply_pages(HppliteNode *node, const HppliteBatch *batch);
typedef struct PageSrc PageSrc;
static int node_apply_pagesrc(HppliteNode *node, const HppliteBatch *batch, HpplitePageBatch *b, PageSrc *src);
static int node_start_pages(HppliteNode *node, const char *zFile);
static int node_adopt_pages(HppliteNode *node, const HppliteBatch *batch);
static void node_ck_open(HppliteNode *node);
static void node_checkpoint_wal(HppliteNode *node, int64_t now);
static void node_ck_close(HppliteNode *node);
static void node_pins_close(HppliteNode *node);
static void node_wal_maintenance(void *pArg);
static int node_ranges(HppliteNode *node);
static int node_inflight_here(HppliteNode *node);
static int node_anchor(HppliteNode *node);
static uint64_t node_unanchored_above(HppliteNode *node, uint64_t lastBatch);
static uint8_t *node_fetch_from_range(HppliteNode *node, HppliteL1 *l1, uint64_t height, size_t *pLen);
static void node_names_ahead(HppliteNode *node, uint64_t h, uint64_t last);
static uint8_t *node_get_named(HppliteNode *node, uint64_t h, const char *name, size_t *pLen, uint8_t sig[65], unsigned char inst[32]);
static void node_ahead_ranges_clear(HppliteNode *node, uint64_t upTo);
static int node_check_rollup(HppliteNode *node);
static char *node_snapshot_name(HppliteNode *node, HppliteL1 *l1);
static uint8_t *node_store_get_checked(HppliteNode *node, const char *zRef, const unsigned char want[32], size_t *pLen);
static struct cJSON *node_snapshot_index(HppliteNode *node, const char *zIndex, const unsigned char sha[32]);
#include "da_uri.h"
#include "cJSON.h"
static void node_cap_batch_limit(HppliteNode *node);
static uint8_t *node_fetch_bytes(HppliteNode *node, HppliteL1 *l1, uint64_t height, size_t *pLen);
static int node_check_rollup(HppliteNode *node);
#include <sys/stat.h>
#include <stdarg.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <limits.h>
#include <stdio.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/time.h>
#include <sys/file.h>
#include <fcntl.h>
#include "eth/keccak256.h"
#include "eth/eth_client.h"
#include "spend.h"
#include "tls.h"

/*
** Helper: duplicate a string using sqlite3_malloc
*/
static char *node_strdup(const char *s) {
    if (!s) return NULL;
    size_t len = strlen(s) + 1;
    char *dup = sqlite3_malloc((int)len);
    if (dup) memcpy(dup, s, len);
    return dup;
}

/*
** Helper: get current time in milliseconds
*/
/* the chain's time, for what the chain checks against it (a payment's validity window): its latest block; 0 unread */
static uint64_t node_chain_time(void *pArg) {
    HppliteNode *node = pArg;
    if (!node) return 0;
    if (node->l1) return hpplite_l1_chain_time(node->l1);
    return node->config.rpcUrl ? hpplite_l1_rpc_chain_time(node->config.rpcUrl) : 0;    /* before the L1: a rollup made at the open */
}

static int64_t node_current_time_ms(void) {
    /* Monotonic: a wall-clock step must not delay or double a flush */
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Wait for a transaction and say where it did not land (#370), for the caller's message: the RPC's refusal of the
** send where no hash came of it, a revert, or not mined in the time waited - a chain can take a transaction and
** never mine it (#369), and the wait then ended without a word. zWhy is empty where it landed, or where nothing
** is known. The wait's answer: 1 landed, 0 reverted, -1 neither */
static int node_tx_landed(HppliteL1 *l1, const char *txHash, int secs, char *zWhy, size_t n) {
    int64_t t0 = node_current_time_ms();
    int rc;
    zWhy[0] = 0;
    if (!txHash) {
        const char *zRefused = hpplite_l1_tx_error();
        if (zRefused) snprintf(zWhy, n, "the transaction was not sent: %s", zRefused);
        return -1;
    }
    rc = hpplite_l1_wait_for_tx(l1, txHash, secs);
    if (rc == 0) snprintf(zWhy, n, "transaction %s reverted", txHash);
    else if (rc != 1) snprintf(zWhy, n, "transaction %s is not mined after %d s", txHash, (int)((node_current_time_ms() - t0) / 1000));
    return rc;
}

/*
** Generate a unique instance ID for this process.
** Combines: timestamp + pid + random bytes
*/
static void generate_instance_id(unsigned char *out) {
    struct timeval tv;
    gettimeofday(&tv, NULL);

    /* First 8 bytes: timestamp */
    uint64_t ts = (uint64_t)tv.tv_sec * 1000000 + tv.tv_usec;
    for (int i = 0; i < 8; i++) {
        out[i] = (ts >> (56 - i * 8)) & 0xFF;
    }

    /* Next 4 bytes: PID */
    pid_t pid = getpid();
    out[8] = (pid >> 24) & 0xFF;
    out[9] = (pid >> 16) & 0xFF;
    out[10] = (pid >> 8) & 0xFF;
    out[11] = pid & 0xFF;

    /* Remaining 20 bytes: random */
    FILE *urandom = fopen("/dev/urandom", "rb");
    size_t got = 0;
    if (urandom) {
        got = fread(out + 12, 1, 20, urandom);
        fclose(urandom);
    }
    if (got < 20) {
        /* Fallback: use more timestamp bits */
        for (int i = 12; i < 32; i++) {
            out[i] = (unsigned char)(rand() ^ (tv.tv_usec >> (i % 20)));
        }
    }
}

/*
** Initialize common node fields from config.
*/
static int node_init_common(HppliteNode *node, const HppliteNodeConfig *config) {
    int rc;

    /* Copy configuration */
    node->config.nodeId = node_strdup(config->nodeId);
    memcpy(node->config.privkey, config->privkey, 32);
    node->config.hasPrivkey = config->hasPrivkey;
    memcpy(node->config.viewkey, config->viewkey, 32);
    node->config.hasViewKey = config->hasViewKey;
    memcpy(node->config.ownerPub, config->ownerPub, 33);
    node->config.hasOwnerPub = config->hasOwnerPub;
    if (config->hasViewKey) { memcpy(node->viewKey, config->viewkey, 32); node->hasViewKey = 1; }
    node->config.dataDir = node_strdup(config->dataDir);
    node->config.dbPath = node_strdup(config->dbPath);
    node->config.dbName = node_strdup(config->dbName);
    node->config.rpcUrl = node_strdup(config->rpcUrl);
    memcpy(node->config.factory, config->factory, 20);
    node->config.hasFactory = config->hasFactory;
    memcpy(node->config.contract, config->contract, 20);
    node->config.hasContract = config->hasContract;
    node->config.checkpointInterval = config->checkpointInterval > 0 ? config->checkpointInterval : 100;
    node->checkpointGiven = config->checkpointInterval > 0;
    node->config.batchIntervalMs = config->batchIntervalMs;
    node->config.maxBatchBytes = config->maxBatchBytes ? config->maxBatchBytes : 128 * 1024;
    node->progressMs = 10000;
    node->fullCopyAge = 7 * 86400;                  /* #450 */
    node->longLog = 10000;                          /* some 4 minutes of a rebuild, at the 40 batches a second measured on Sepolia (#447) */
    node->config.chainId = config->chainId;
    node->config.maxTxBytes = config->maxTxBytes;
    node->config.maxTxGas = config->maxTxGas;
    node->config.storeUrl = node_strdup(config->storeUrl);
    node->config.storeCap = config->storeCap;
    node->config.storePermit = config->storePermit;
    memcpy(node->config.funder, config->funder, 20);
    node->config.hasFunder = config->hasFunder;
    memcpy(node->config.instanceSeed, config->instanceSeed, 32);
    node->config.hasInstance = config->hasInstance;
    node->syncTo = config->syncTo;
    node->syncAtMs = config->syncAtMs;
    node->config.spendCap = config->spendCap;
    node->config.spendWindow = config->spendWindow;
    node->config.lowBalanceHours = config->lowBalanceHours;
    node->config.storeFallback = config->storeFallback;
    node->config.anchorIntervalMs = config->anchorIntervalMs;
    node->config.keepLease = config->keepLease;
    node->config.adopt = config->adopt;
    node->config.noAnchorAtClose = config->noAnchorAtClose;
    node->config.snapshotIntervalMs = config->snapshotIntervalMs;
    node->config.fromSnapshot = config->fromSnapshot;
    node->config.keepSeconds = config->keepSeconds;
    node->config.relayUrl = node_strdup(config->relayUrl);
    node->config.relayCap = config->relayCap;
    if (node->config.relayUrl) {
        /* the relay (#126): an x402-paid service like the store, its /commit takes the signed forms */
        if (strncmp(node->config.relayUrl, "http://", 7) != 0 && strncmp(node->config.relayUrl, "https://", 8) != 0) node->relay = NULL;
        else node->relay = hpplite_store_open(node->config.relayUrl, config->hasPrivkey ? config->privkey : NULL, config->relayCap);
        if (node->relay) { hpplite_store_set_relay(node->relay, config->hasFunder); hpplite_store_set_chain_time(node->relay, node_chain_time, node); hpplite_store_set_rpc(node->relay, config->rpcUrl); }
        if (!node->relay) {
            fprintf(stderr, "hpplite: relay=%s: not a relay URL (http://host:port of operators/relay or a service like it)\n", node->config.relayUrl);
            return -1;
        }
    }
    if (node->config.storeUrl) {
        /* the batch bytes' store (#11): the chain will hold commitments only */
        node->store = hpplite_store_open(node->config.storeUrl, config->hasPrivkey ? config->privkey : NULL, config->storeCap);
        if (node->store && config->hasFunder) hpplite_store_set_funder(node->store, config->funder);   /* an external account (#272) */
        if (node->store) { hpplite_store_set_chain_time(node->store, node_chain_time, node); hpplite_store_set_rpc(node->store, config->rpcUrl); }
        if (!node->store) {
            fprintf(stderr, "hpplite: store=%s: not a store HPPLite knows: store=on for the network's canonical store, or http(s)://host[:port] of an hpplite-store/2 store (operators/store/hpplite_store.py in front of your own disk; kubo:// and s3:// were removed in v0.8, #250)\n", node->config.storeUrl);
            return -1;
        }
    }
    if (node->store || node->relay) {
        /* what they are paid, over time (#173): a cap over a window, the rate a warning reads */
        /* the wallet's money: one ledger per wallet in the data directory, whatever rollups it has there;
        ** a node opened without its key (hpplite_key later, #17) keeps it in memory */
        char *zLedger = NULL;
        unsigned char me[20];
        if (node->config.dataDir && config->hasPrivkey && eth_address_from_privkey(config->privkey, me) == 0) {
            char hex[41];
            hpplite_bytes_to_hex(me, 20, hex);
            zLedger = sqlite3_mprintf("%s/spend-%s.json", node->config.dataDir, hex);
        }
        node->spend = hpplite_spend_open(zLedger, node->config.spendCap, node->config.spendWindow);
        sqlite3_free(zLedger);
        hpplite_store_set_spend(node->store, node->spend);
        hpplite_store_set_spend(node->relay, node->spend);
    }
    node_cap_batch_limit(node);
    node->config.noEncrypt = config->noEncrypt;
    node->config.noCompress = config->noCompress;
    node->config.localOnly = config->localOnly;
    node->config.verifyOnly = config->verifyOnly;
    node->config.listOnly = config->listOnly;

    /* Generate unique instance ID (a file's sequencer replaces it with the
    ** file's own, node_take_file_lock) */
    generate_instance_id(node->instanceId);
    node->lockFd = -1;
    node->usersFd = -1;
    node->leaseDuration = 300;

    /* One flush at a time, timer or not (two hpplite_flush() calls from two
    ** threads used to run concurrently on a timer-less node) */
    {
        pthread_mutex_t *mutex = sqlite3_malloc(sizeof(pthread_mutex_t));
        if (!mutex) return -1;
        pthread_mutex_init(mutex, NULL);
        node->flushMutex = mutex;
    }
    {
        pthread_mutex_t *m = sqlite3_malloc(sizeof(pthread_mutex_t));
        if (!m) return -1;
        pthread_mutex_init(m, NULL);
        node->walMaintMutex = m;
    }

    /* Initialize state */
    node->state = HPPLITE_STATE_INIT;

    /* Initialize crypto */
    node->crypto = hpplite_crypto_init();
    if (!node->crypto) {
        return -1;
    }

    /* Initialize keypair from private key */
    if (config->hasPrivkey) {
        rc = hpplite_crypto_keypair_from_privkey(node->crypto, &node->keypair, config->privkey);
        if (rc != 0) {
            return -1;
        }
        /* Batch key: whoever can write the rollup can read it */
        hpplite_cipher_derive_key(config->privkey, node->encKey);
        node->hasEncKey = 1;
        if (!config->noEncrypt) node->cipher = hpplite_cipher_default();
    }

    return 0;
}

/*
** Set up HPPLite tracking on node->db plus the bookkeeping connection.
**
** File databases are switched to WAL so the bookkeeping connection's reads
** never block the application's writes (and vice versa), and both connections
** get a busy timeout so the brief bookkeeping writes wait instead of failing.
*/
/* Tell the capture path how long a statement may be: what fits in one DA
** batch after the envelope and the JSON framing. */
/* Who a batch is sealed to with the public-key envelope (#15): the wallet first, the owner when it is another
** key (ownerkey=, #209: a recovery key no node holds), then the readers granted (the owner once). The count, and
** the keys (malloc'd, 33 bytes each) when aTo is given; 1 means the wallet alone: the symmetric envelope */
static int node_recipients(HppliteNode *node, uint8_t **paTo) {
    int n = 1, owner = node->config.hasOwnerPub && memcmp(node->config.ownerPub, node->keypair.pubkey, 33) != 0, i;
    uint8_t *a;
    if (owner) n++;
    for (i = 0; i < node->nReaders; i++) if (!owner || memcmp(node->aReaders + 33 * i, node->config.ownerPub, 33) != 0) n++;
    if (!paTo) return n;
    *paTo = a = malloc((size_t)n * 33);
    if (!a) return 0;
    memcpy(a, node->keypair.pubkey, 33);
    n = 1;
    if (owner) memcpy(a + 33 * n++, node->config.ownerPub, 33);
    for (i = 0; i < node->nReaders; i++)
        if (!owner || memcmp(node->aReaders + 33 * i, node->config.ownerPub, 33) != 0) memcpy(a + 33 * n++, node->aReaders + 33 * i, 33);
    return n;
}

/* What the envelope adds: the symmetric one, or the public-key one when the batch has readers besides the wallet */
static size_t node_envelope_overhead(HppliteNode *node) {
    if (!node->cipher) return 0;
    if (node->config.hasPrivkey && node_recipients(node, NULL) > 1) return hpplite_envelope_pk_overhead(node->cipher, node_recipients(node, NULL));
    return hpplite_envelope_overhead(node->cipher);
}


/*
** Across processes, a file's sequencer is whoever holds an exclusive flock on
** <file>-hpplite: a file of its own, since SQLite's POSIX locks on the
** database are dropped when any descriptor of it is closed. The OS lets go
** when the holder exits or crashes. The lock file keeps a random seed, and
** the instance id is keccak(seed, host name): every process on this host is
** the same sequencer to L1 - a handover needs no lease transaction - while a
** copy of the file on another host is a different one.
**
** instancefile= (#378): a platform gives the seed. It is written to the lock
** file with a byte after it that says so, and the machine's host name is left
** out of the id (HPPLITE_HOST_NAME, where set, still enters): a host rebuilt
** with the same key and the same seed is the instance the chain's lease
** names - it claims nothing and waits for nothing. That the old host is gone
** for good is the platform's to know: two hosts alive with one instance both
** post.
**
** Returns 1 if this node may sequence (lock held, or no lock possible: then
** as before), 0 if another process holds it.
*/
static void node_file_instance_id(HppliteNode *node, const unsigned char seed[32], int given) {
    unsigned char buf[32 + 256];
    memcpy(buf, seed, 32);
    const char *zHost = getenv("HPPLITE_HOST_NAME");          /* a host name the platform keeps across machines (somaro): it wins */
    if (zHost && zHost[0]) snprintf((char *)buf + 32, 255, "%s", zHost);
    else if (given || gethostname((char *)buf + 32, 255) != 0) buf[32] = 0;
    buf[32 + 255] = 0;
    keccak256(buf, 32 + strlen((char *)buf + 32), node->instanceId);
}
static int node_take_file_lock(HppliteNode *node) {
    char path[PATH_MAX + 16];
    unsigned char rec[33];                    /* the seed, and 1 where a platform gave it */
    ssize_t n;
    int fd;
    if (node->lockFd >= 0 || !node->canonicalPath) return 1;
    snprintf(path, sizeof(path), "%s-hpplite", node->canonicalPath);
    fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) {                             /* no lock possible here (read-only directory) */
        if (node->config.hasInstance) node_file_instance_id(node, node->config.instanceSeed, 1);
        return 1;
    }
    memset(rec, 0, sizeof rec);
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        /* a follower: the file's id already, for when it takes over (the
        ** holder wrote the seed when it took the lock) */
        if (node->config.hasInstance) node_file_instance_id(node, node->config.instanceSeed, 1);
        else if (pread(fd, rec, 33, 0) >= 32) node_file_instance_id(node, rec, rec[32] == 1);
        close(fd);
        return 0;
    }
    n = pread(fd, rec, 33, 0);
    if (node->config.hasInstance) {
        if (n != 33 || rec[32] != 1 || memcmp(rec, node->config.instanceSeed, 32) != 0) {
            memcpy(rec, node->config.instanceSeed, 32);
            rec[32] = 1;
            if (pwrite(fd, rec, 33, 0) != 33) fprintf(stderr, "hpplite: could not write %s\n", path);
            fsync(fd);
        }
    } else if (n < 32) {
        generate_instance_id(rec);
        rec[32] = 0;
        if (pwrite(fd, rec, 32, 0) != 32) fprintf(stderr, "hpplite: could not write %s\n", path);
        fsync(fd);
    }
    node_file_instance_id(node, rec, rec[32] == 1);
    node->lockFd = fd;
    return 1;
}

/*
** Is another connection already sequencing this file - in this process (the
** registry) or in another (the lock file)? Then this one only captures: the
** log lives in the file and is shared, the sequencer's flush posts everyone's
** rows. No L1 or lease here; a timer, if any, only waits to take over.
*/
static void node_detect_follower(HppliteNode *node) {
    const char *zFile = sqlite3_db_filename(node->db, "main");
    char resolved[PATH_MAX], users[PATH_MAX + 24];
    if (!zFile || !zFile[0]) return;
    if (!realpath(zFile, resolved)) return;
    node->canonicalPath = node_strdup(resolved);
    /* Every connection holds <file>-hpplite-users shared while open: a
    ** sequencer that closes can tell whether anyone is left to take over */
    snprintf(users, sizeof(users), "%s-hpplite-users", resolved);
    node->usersFd = open(users, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (node->usersFd >= 0 && flock(node->usersFd, LOCK_SH | LOCK_NB) != 0) {
        /* a closing sequencer is looking: wait for it rather than be missed */
        if (flock(node->usersFd, LOCK_SH) != 0) { close(node->usersFd); node->usersFd = -1; }
    }
    if (hpplite_find_sequencer(resolved) || !node_take_file_lock(node)) node->follower = 1;
}

/* Page mode (#146): the application's connection gets no hook; the bookkeeping
** lives in a sidecar file beside the database (<db>-hpplite.db); the VFS
** hands the connection's commits to the page mode, started on the file as it
** is after a checkpoint. */
/* The journal mode switched, page 1 otherwise as it was (#374): the switch is a write of SQLite's own to page 1, and
** with the mode bytes and the change counters, which the root leaves out, it stamps its SQLITE_VERSION_NUMBER at
** offset 96, which the root does not. Where another SQLite version wrote the file (the app's own, beside
** hpplite-sequencer) the file was then no longer the state of the height just synced, and a rebuilt file went whole
** again as the next height. The four bytes go back as they were: nothing reads them, the next write of page 1 through
** the WAL stamps them again and is captured like any other. */
static int node_journal_mode(HppliteNode *node, const char *zPragma) {
    unsigned char was[4], now[4];
    sqlite3_file *pf = NULL;
    int rc, had;
    /* out of WAL: page 1 as the file has it once its WAL is in it (the switch checkpoints it anyway) */
    if (strstr(zPragma, "DELETE")) hppliteInternalExec(node->ctx, node->db, "PRAGMA wal_checkpoint(TRUNCATE)");
    had = sqlite3_file_control(node->db, "main", SQLITE_FCNTL_FILE_POINTER, &pf) == SQLITE_OK && pf && pf->pMethods
          && pf->pMethods->xRead(pf, was, 4, 96) == SQLITE_OK;
    rc = hppliteInternalExec(node->ctx, node->db, zPragma);
    if (had && pf->pMethods->xRead(pf, now, 4, 96) == SQLITE_OK && memcmp(was, now, 4) != 0
        && pf->pMethods->xWrite(pf, was, 4, 96) == SQLITE_OK) pf->pMethods->xSync(pf, SQLITE_SYNC_NORMAL);
    return rc;
}

static int node_init_pages(HppliteNode *node, const char *zFile) {
    char *zSide = sqlite3_mprintf("%s-hpplite.db", zFile);
    char resolved[PATH_MAX];
    int rc;
    if (!zSide) return SQLITE_NOMEM;
    hpplite_internal_open_begin();
    rc = sqlite3_open_v2(zSide, &node->bkDb, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
    hpplite_internal_open_end();
    sqlite3_free(zSide);
    if (rc != SQLITE_OK) { if (node->bkDb) sqlite3_close(node->bkDb); node->bkDb = NULL; return rc; }
    sqlite3_busy_timeout(node->bkDb, 5000);
    sqlite3_exec(node->bkDb, "PRAGMA journal_mode=WAL", NULL, NULL, NULL);
    sqlite3_exec(node->bkDb, "PRAGMA synchronous=NORMAL", NULL, NULL, NULL);
    rc = hpplite_init_pages(node->db, node->bkDb, &node->ctx);
    if (rc != SQLITE_OK) return rc;
    node->ctx->bTrackRoots = node->config.verifyOnly;
    if (node->config.dbName && node->config.dbName[0]) {
        /* {file}: the file's own name, as the row path reads it (#61) */
        if (strcmp(node->config.dbName, "{file}") == 0) {
            const char *slash = strrchr(zFile, '/');
            node->ctx->zDbName = sqlite3_mprintf("%s", slash ? slash + 1 : zFile);
        } else {
            node->ctx->zDbName = sqlite3_mprintf("%s", node->config.dbName);
        }
    }
    (void)resolved;
    if (node->config.verifyOnly) {
        /* a replica: pages are written into its file under an exclusive lock and
        ** its readers see them by the change counter, which rollback-journal
        ** mode checks at every transaction and WAL mode does not */
        node_journal_mode(node, "PRAGMA journal_mode=DELETE");
    } else {
        /* the frames are what is captured: the file must be in WAL mode, and a
        ** switch another connection's transaction prevents (busy past the
        ** timeout) must not leave a connection that captures nothing */
        sqlite3_stmt *q = NULL;
        int wal = 0;
        node_journal_mode(node, "PRAGMA journal_mode=WAL");
        if (sqlite3_prepare_v2(node->db, "PRAGMA journal_mode", -1, &q, NULL) == SQLITE_OK && sqlite3_step(q) == SQLITE_ROW)
            wal = sqlite3_column_text(q, 0) && strcasecmp((const char *)sqlite3_column_text(q, 0), "wal") == 0;
        sqlite3_finalize(q);
        if (!wal) {
            hpplite_set_init_error("page capture needs the database in WAL mode and it could not be switched (another connection holds it?)");
            return SQLITE_BUSY;
        }
    }
    return SQLITE_OK;
}

/* Once, with the chain seen: a new rollup's first batch is the file as it is;
** a sequencer back on a file whose root is not the last it posted (commits
** captured and lost with the process, a file changed while it was away)
** ships the file whole again: the chain can always rebuild it. Decided here
** so the file counts as pending before any flush asks. */
static void node_pages_decide_snapshot(HppliteNode *node) {
    unsigned char have[32];
    if (!node->pm || node->pagesSnapshotDecided || node->config.verifyOnly || node->follower) return;
    hpplite_pagemode_root(node->pm, have);
    if (node->ctx->blockHeight <= 1 || memcmp(have, node->ctx->stateRoot, 32) != 0) {
        hpplite_pagemode_snapshot(node->pm);
    }
    node->pagesSnapshotDecided = 1;
}

/* adopt=on (#380): is the file to be taken as it is? Asked where a sequencer is behind the chain and the history would
** be written over the file. Decided once: the file is adopted where no bookkeeping
** stands beside it (a copy restored onto a new host, a key that was used before) and it holds something. A file with
** no table is rebuilt from the history, as without the parameter; so is a file with its bookkeeping, which says what
** the file was when it was last sent */
static int node_adopting(HppliteNode *node) {
    sqlite3_stmt *st = NULL;
    int nSchema = 0;
    if (node->adoptDecided) return node->adopting;
    node->adoptDecided = 1;
    if (!node->config.adopt || !node->pm || node->config.verifyOnly || node->follower || node->lockFd < 0 || node->ctx->blockHeight != 1) return 0;
    if (sqlite3_prepare_v2(node->db, "SELECT count(*) FROM sqlite_schema", -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) nSchema = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    if (nSchema == 0) {
        fprintf(stderr, "hpplite: adopt=on: %s holds nothing to adopt: the history is applied to it, as without the parameter\n", sqlite3_db_filename(node->db, "main"));
        return 0;
    }
    node->adopting = 1;
    return 1;
}
/* ...the history read, none of it written to the file: said once, and the file is the state from here - the first
** flush's decision finds its root is not the last height's and queues it whole */
static void node_adopt_done(HppliteNode *node) {
    unsigned char have[32];
    const char *zFile = sqlite3_db_filename(node->db, "main");
    unsigned long long last = (unsigned long long)(node->ctx->blockHeight - 1);
    if (!node->adopting) return;
    node->adopting = 0;
    if (last == 0) return;                               /* no history: a new rollup, the file its first height as ever */
    hpplite_pagemode_root(node->pm, have);
    if (memcmp(have, node->ctx->stateRoot, 32) != 0)
        fprintf(stderr, "hpplite: %s adopted as the state after height %llu (adopt=on): the history is kept, the file goes whole as height %llu\n", zFile, last, last + 1);
    else fprintf(stderr, "hpplite: %s adopted as the state after height %llu (adopt=on): it is the history's last state, nothing is sent\n", zFile, last);
}

/* The file against what this sequencer last sent, while it runs (after #327): the check its start makes, so a
** divergence the WAL never showed (frames missed, a write past SQLite) goes whole as the next height without waiting
** for a restart, weeks away for an always-on application. From the timer every HPPLITE_FILE_CHECK_SECONDS (60), and
** sound only when the node's state is the file's: nothing pending, its own passive checkpoint put the whole WAL in
** the file, and no commit arrived while the file was read (the WAL polled again after). A file whose stat is the one
** last found matching is not read again: an idle database costs a stat */
static void node_stat_key(const char *zFile, uint64_t key[4], int *pOk) {
    struct stat st;
    *pOk = stat(zFile, &st) == 0;
    if (!*pOk) return;
    key[0] = (uint64_t)st.st_dev; key[1] = (uint64_t)st.st_ino; key[2] = (uint64_t)st.st_size;
#ifdef __APPLE__
    key[3] = (uint64_t)st.st_mtimespec.tv_sec * 1000000000ull + (uint64_t)st.st_mtimespec.tv_nsec;
#else
    key[3] = (uint64_t)st.st_mtim.tv_sec * 1000000000ull + (uint64_t)st.st_mtim.tv_nsec;
#endif
}
static void node_check_file(HppliteNode *node) {
    const char *zFile;
    uint64_t key[4];
    unsigned char have[32], file[32];
    HpplitePageRoot *pr;
    int nLog = -1, nCkpt = -1, ok, rc, empty;
    if (!node->pm || node->follower || node->config.verifyOnly || !node->hasLease || !node->pagesSnapshotDecided || !node->ckDb
        || node->state != HPPLITE_STATE_RUNNING || !node->ctx || !node->ctx->zWalKey || node->ctx->openTxnId) return;
    zFile = node->ctx->zWalKey;
    node_stat_key(zFile, key, &ok);
    if (!ok || (node->fileMatched && memcmp(key, node->fileKey, sizeof key) == 0)) return;
    hpplite_walread_poll(zFile, 0);
    if (hpplite_pagemode_pending(node->pm) || hpplite_pagemode_piece_open(node->pm)) return;     /* the next flush first */
    if (sqlite3_wal_checkpoint_v2(node->ckDb, "main", SQLITE_CHECKPOINT_PASSIVE, &nLog, &nCkpt) != SQLITE_OK || nLog < 0 || nCkpt != nLog) return;
    node_stat_key(zFile, key, &ok);
    if (!ok) return;
    pr = key[2] ? hpplite_pageroot_from_file(zFile, NULL) : NULL;
    if (key[2] && !pr) return;
    empty = !pr || hpplite_pageroot_pages(pr) <= 1;
    hpplite_pageroot_get(pr, file);
    hpplite_pageroot_free(pr);
    hpplite_walread_poll(zFile, 0);
    if (hpplite_pagemode_pending(node->pm)) return;                                              /* a commit meanwhile: the next check */
    hpplite_pagemode_root(node->pm, have);
    /* the state last sent - an empty file too, where the history is a file with no table yet (#373) */
    if (memcmp(have, file, 32) == 0) { memcpy(node->fileKey, key, sizeof key); node->fileMatched = 1; return; }
    if (node->ctx->blockHeight > 1 && empty) {
        /* #330: emptied under the node (no table needs fewer than two pages) - never the database's newest state */
        memcpy(node->fileKey, key, sizeof key);
        node->fileMatched = 1;                                   /* said once for this file; a file changed again is looked at again */
        hpplite_error(node->ctx, "%s is empty and its bookkeeping says the history has %llu heights: not sent; restore the file",
                      sqlite3_db_filename(node->db, "main"), (unsigned long long)(node->ctx->blockHeight - 1));
        return;
    }
    node->fileMatched = 0;
    fprintf(stderr, "hpplite: %s is not the state of height %llu it last sent: the file goes whole as height %llu\n",
            sqlite3_db_filename(node->db, "main"), (unsigned long long)(node->ctx->blockHeight - 1), (unsigned long long)node->ctx->blockHeight);
    if ((rc = hpplite_pagemode_resync(node->pm)) != SQLITE_OK)
        hpplite_error(node->ctx, "the file could not be read again to go whole (rc=%d): it goes whole at the next start", rc);
}

/* The page mode on this node's file: a sequencer's (its commits watched), or
** a verifier's (applying what it is sent). A follower has none: its commits
** go through the same VFS to the same file, and the sequencer's watch sees
** them; a follower that takes over starts its own then. */
static int node_start_pages(HppliteNode *node, const char *zFile) {
    char resolved[PATH_MAX];
    if (node->pm) return SQLITE_OK;
    if (!realpath(zFile, resolved)) snprintf(resolved, sizeof resolved, "%s", zFile);
    if (node->config.verifyOnly) {
        node->pm = hpplite_pagemode_start(resolved, 0, 0);
    } else {
        /* the file holds everything once checkpointed: the page mode reads it
        ** once; what a checkpoint could not fold in (another connection's
        ** read) stays in the WAL, and the reader delivers it from the frame
        ** after the last one the file holds */
        int nLog = 0, nCkpt = 0;
        if (sqlite3_wal_checkpoint_v2(node->db, "main", SQLITE_CHECKPOINT_TRUNCATE, &nLog, &nCkpt) != SQLITE_OK) sqlite3_wal_checkpoint_v2(node->db, "main", SQLITE_CHECKPOINT_PASSIVE, &nLog, &nCkpt);
        node->pm = hpplite_pagemode_start(resolved, 1, nCkpt > 0 ? (unsigned)nCkpt : 0);
        if (node->pm && node->ctx) { node->ctx->xWalMaint = node_wal_maintenance; node->ctx->pWalMaintArg = node; }
        if (node->pm && node->ctx) hpplite_walread_poll(resolved, 0);        /* what the WAL holds beyond the file, now */
        if (node->pm && node->ctx) node_wal_maintenance(node);                /* the first pin: from here no restart drops an unread frame */
    }
    if (!node->pm) { fprintf(stderr, "hpplite: page mode could not start on %s\n", zFile); return SQLITE_ERROR; }
    if (node->config.localOnly) node_pages_decide_snapshot(node);      /* no chain to sync from: decided now */
    return SQLITE_OK;
}

/* A file from v0.7 and earlier carries HPPLite's tables in the file itself: its history is statements or rows,
** which this release does not read (#253) */
static int node_file_has_log(sqlite3 *db) {
    return sqlite3_table_column_metadata(db, "main", "_hpplite_meta", "next_height", NULL, NULL, NULL, NULL, NULL) == SQLITE_OK;
}

/* Page capture is the one capture (#253): the pages each commit wrote, read from the WAL, the bookkeeping in a
** sidecar. It needs a file: an in-memory database has no WAL and no path */
static int node_init_tracking(HppliteNode *node) {
    const char *zFile = sqlite3_db_filename(node->db, "main");
    int rc;

    if (!zFile || !zFile[0]) {
        hpplite_set_init_error("an in-memory database has no WAL to capture: HPPLite needs a file (page capture, v0.8, #253)");
        fprintf(stderr, "hpplite: %s\n", hpplite_init_error());
        return SQLITE_MISUSE;
    }
    if (node_file_has_log(node->db)) {
        hpplite_set_init_error("this file's history is statements or rows (v0.7 and earlier), which this release does not read (#253): "
                               "v0.7 is the last release that does; a page-capture database starts from a fresh file");
        fprintf(stderr, "hpplite: %s\n", hpplite_init_error());
        return SQLITE_ERROR;
    }
    sqlite3_busy_timeout(node->db, 5000);
    rc = node_init_pages(node, zFile);
    if (rc != SQLITE_OK) return rc;

    node->lastCheckpointHeight = node->ctx->lastCheckpointHeight;
    memcpy(node->lastCheckpointRoot, node->ctx->lastCheckpointRoot, HPPLITE_HASH_SIZE);
    /* Batches confirmed since the last checkpoint are in _hpplite_meta
    ** (heights), so the cadence survives a restart: a process that opens,
    ** writes a few batches and exits still reaches a checkpoint eventually */
    if (node->ctx->blockHeight > node->lastCheckpointHeight + 1)
        node->batchesSinceCheckpoint = (int)(node->ctx->blockHeight - 1 - node->lastCheckpointHeight);
    node->lastFlushTime = node_current_time_ms();
    node_detect_follower(node);
    if (!node->follower) {
        rc = node_start_pages(node, zFile);
        if (rc != SQLITE_OK) return rc;
    }
    return SQLITE_OK;
}

static void node_learn_batch_limit(HppliteNode *node);

/*
** Auto-connect to L1 and sync state.
*/
static int node_ensure_lease(HppliteNode *node);
static void node_load_readers(HppliteNode *node);

static HppliteBatch *node_decode_batch(HppliteNode *node, uint64_t height,
                                       const uint8_t *data, size_t dataLen);

/*
** A named database's rollup among its wallet's (#61): the one it is bound to
** already; else the one whose first batch carries its name (a replica, or a
** writer that lost its file); else a new one. 1 with the address, 0 not.
** *pL1: the chain client that read the first batch of the rollup found, for the
** node to keep (#423) - it has walked the rollup's commitments back to batch 1,
** and a second client would walk them again. NULL where none read it.
*/
/* Why the factory gave this wallet no rollup (#370): said where it is met, once while it stays the same (the
** connection is tried again every ten seconds), and kept for the 'not connected' line of the flushes after */
static void node_no_rollup(HppliteNode *node, const char *zFmt, ...) {
    char z[sizeof node->l1Why];
    va_list ap;
    va_start(ap, zFmt);
    vsnprintf(z, sizeof z, zFmt, ap);
    va_end(ap);
    if (strcmp(z, node->l1Why) == 0) return;
    memcpy(node->l1Why, z, sizeof z);
    hpplite_error(node->ctx, "%s", z);
}

/* The wallet's create at the factory did not go out: the RPC's word for it */
static void node_create_refused(HppliteNode *node) {
    const char *zWhy = hpplite_l1_tx_error();
    node_no_rollup(node, "the rollup was not created: the wallet's transaction to the factory was not sent (%s)", zWhy ? zWhy : "no reason given");
}

static int node_named_rollup(HppliteNode *node, const HppliteNodeConfig *config,
                             const char *factoryHex, uint8_t rollup[20], HppliteL1 **pL1) {
    const char *zName = node->ctx->zDbName;
    const char *colon = strchr(node->ctx->zRollup, ':');
    uint8_t (*all)[20] = NULL;
    int n, i;
    if (node->ctx->zRollup[0] && colon && strlen(colon + 1) == 42) {
        for (i = 0; i < 20; i++) {
            unsigned v;
            if (sscanf(colon + 3 + 2 * i, "%2x", &v) != 1) return 0;
            rollup[i] = (uint8_t)v;
        }
        return 1;
    }
    all = sqlite3_malloc(256 * 20);
    if (!all) return 0;
    n = hpplite_l1_factory_list_my_rollups(config->rpcUrl, factoryHex, config->privkey, all, 256);
    char *zOthers = NULL;                 /* the wallet's databases, for the message below (#79) */
    int nUnread = 0;                      /* ...and how many could not be read (#228) */
    int nNoAnswer = 0;                    /* ...of those, because the store did not answer (#229): no new rollup then */
    int nEmpty = 0;                       /* ...and how many have no batches yet (the wallet's unused primary): not databases (#241) */
    char *zTail = NULL;                   /* the message's end: what could not be read, and why */
    if (node->store) hpplite_store_take_status(node->store);
    node->ctx->zQuietError[0] = 0;
    for (i = 0; i < n; i++) {
        char hex[43];
        HppliteL1 *l1;
        snprintf(hex, sizeof(hex), "0x");
        for (int k = 0; k < 20; k++) snprintf(hex + 2 + 2 * k, 3, "%02x", all[i][k]);
        l1 = hpplite_l1_connect(config->rpcUrl, hex);
        if (l1) {
            size_t len = 0;
            uint8_t *data;
            HppliteBatch *b;
            char *zSnap;
            uint64_t last = 0, total = 0;
            unsigned char latest[32];
            if (hpplite_l1_get_da_state(l1, &last, &total, latest) == 0 && last == 0) {
                nEmpty++;                            /* nothing to read: no batch names it (#241) */
                hpplite_l1_disconnect(l1);
                continue;
            }
            node->ctx->quiet = 1;                    /* another rollup's bytes, or ours pruned: not this open's failure (#228) */
            data = node_fetch_bytes(node, l1, 1, &len);
            b = data ? node_decode_batch(node, 1, data, len) : NULL;
            zSnap = (!b && hpplite_l1_has_ranges(l1)) ? node_snapshot_name(node, l1) : NULL;   /* batch 1 pruned: the snapshot names it (#226) */
            node->ctx->quiet = 0;
            if (!b && !zSnap) {
                long st = node->store ? hpplite_store_take_status(node->store) : -1;
                nUnread++;
                if (st == 0 || st >= 500) nNoAnswer++;   /* no answer, or the store failing: its bytes may well be there */
            }
            const char *zHas = b && b->zDbName ? b->zDbName : zSnap;
            int match = zHas && strcmp(zHas, zName) == 0;
            if (zHas && !match) zOthers = sqlite3_mprintf("%z%s\"%s\"", zOthers, zOthers ? ", " : "", zHas);
            sqlite3_free(zSnap);
            hpplite_batch_free(b);
            free(data);
            if (match) {
                memcpy(rollup, all[i], 20);
                sqlite3_free(all);
                sqlite3_free(zOthers);
                *pL1 = l1;
                return 1;
            }
            hpplite_l1_disconnect(l1);
        }
    }
    sqlite3_free(all);
    if (n < 0) { sqlite3_free(zOthers); return 0; }   /* could not list: do not create a second one */
    zTail = sqlite3_mprintf("%s%s", nUnread ? "; some could not be read: " : "",
                            nUnread ? (node->ctx->zQuietError[0] ? node->ctx->zQuietError : "(no reason recorded)") : "");
    if (nEmpty) zTail = sqlite3_mprintf("%z; %d rollup%s with no batches", zTail, nEmpty, nEmpty == 1 ? "" : "s");
    /* The factory makes a wallet's first rollup its primary - the one an
    ** unnamed database uses. A named database's must never be it: the
    ** primary comes first (getOrCreateRollup is idempotent, also when two
    ** processes ask at once) */
    if (hpplite_l1_factory_get_my_rollup(config->rpcUrl, factoryHex, config->privkey, rollup) == 0 && node->relay
        && hpplite_l1_factory_create_rollup_for(config->rpcUrl, factoryHex, config->privkey, node->relay,
                                                config->checkpointInterval > 0 ? (uint64_t)config->checkpointInterval : 100, rollup) == 0) {
        /* the primary, through the relay (#126) */
    }
    if (hpplite_l1_factory_get_my_rollup(config->rpcUrl, factoryHex, config->privkey, rollup) == 0) {
        char *txHash = hpplite_l1_factory_get_or_create_rollup(config->rpcUrl, factoryHex, config->privkey, rollup);
        if (txHash) {
            HppliteL1 *tempL1 = hpplite_l1_connect(config->rpcUrl, factoryHex);
            if (tempL1) {
                char zWhy[200];
                if (node_tx_landed(tempL1, txHash, 60, zWhy, sizeof zWhy) != 1) node_no_rollup(node, "the rollup was not created: %s", zWhy);
                hpplite_l1_disconnect(tempL1);
            }
            sqlite3_free(txHash);
        } else node_create_refused(node);
        if (hpplite_l1_factory_get_my_rollup(config->rpcUrl, factoryHex, config->privkey, rollup) != 1) { sqlite3_free(zOthers); sqlite3_free(zTail); return 0; }
    }
    if (node->config.verifyOnly) {
        hpplite_error(node->ctx, "role=verify: no rollup of this wallet is database \"%s\" (its databases: %s%s); nothing to verify",
                      zName, zOthers ? zOthers : "none named", zTail);
        sqlite3_free(zOthers); sqlite3_free(zTail);
        return 0;
    }
    if (nNoAnswer) {
        /* the store did not answer for some: one of them may be this database, and a second rollup under the
        ** name would be a second history (#229). Writes stay local; the next flush looks again */
        hpplite_error(node->ctx, "no rollup of this wallet is database \"%s\" among those readable (its databases: %s), and %d could not be read"
                      " because the store did not answer (%s): not creating one until it does",
                      zName, zOthers ? zOthers : "none named", nNoAnswer, node->ctx->zQuietError);
        sqlite3_free(zOthers); sqlite3_free(zTail);
        return 0;
    }
    /* a misspelt name would be a new database: say which exist (#79) */
    fprintf(stderr, "hpplite: no rollup of this wallet is database \"%s\" yet (its databases: %s%s); creating one\n",
            zName, zOthers ? zOthers : "none named", zTail);
    sqlite3_free(zOthers); sqlite3_free(zTail);
    if (node->relay) {
        int rc = hpplite_l1_factory_create_rollup_for(config->rpcUrl, factoryHex, config->privkey, node->relay,
                                                      config->checkpointInterval > 0 ? (uint64_t)config->checkpointInterval : 100, rollup);
        if (rc == 0) return 1;
        if (rc == -1) return 0;
    }
    if (hpplite_l1_factory_create_rollup(config->rpcUrl, factoryHex, config->privkey,
                                         config->checkpointInterval > 0 ? (uint64_t)config->checkpointInterval : 100, rollup)) return 1;
    if (hpplite_l1_tx_error()) node_create_refused(node);
    return 0;
}

static void node_connect_l1(HppliteNode *node, const HppliteNodeConfig *config) {
    if (node->follower) return;
    if (!config->rpcUrl) return;
    if (config->hasContract || config->hasFactory) {
        /* the chain to sign for is the RPC's (#369): not given, it is asked - a bare rpc= once signed for HPP Sepolia's
        ** 181228 whatever the chain, and every transaction was refused; given, the RPC must agree */
        uint64_t rpcChain = hpplite_l1_rpc_chain_id(config->rpcUrl);
        if (rpcChain && !config->chainIdGiven) node->config.chainId = rpcChain;
        else if (rpcChain && config->chainId && rpcChain != config->chainId) {
            node->wantsL1 = 1;
            hpplite_error(node->ctx, "chainid=%llu but the RPC at %s is chain %llu: not connected (give the RPC's chain id, or none)",
                          (unsigned long long)config->chainId, config->rpcUrl, (unsigned long long)rpcChain);
            return;
        }
    }
    if (node->config.chainId) hpplite_l1_set_default_chain_id(node->config.chainId);
    if (!config->hasContract && !config->hasFactory) return;
    node->wantsL1 = 1;

    /* contract= names the rollup and wins over any factory beside it - the alias's (l1=hpp-sepolia), HPPLITE_FACTORY,
    ** factory= (#271): the factory only finds or creates a rollup when none is named */
    if (config->hasFactory && config->hasPrivkey && !config->hasContract) {
        /* Use factory to find/create rollup */
        char factoryHex[43];
        snprintf(factoryHex, sizeof(factoryHex), "0x");
        for (int i = 0; i < 20; i++) {
            snprintf(factoryHex + 2 + i*2, 3, "%02x", config->factory[i]);
        }

        /* Check if rollup exists */
        unsigned char rollup[20];
        HppliteL1 *found = NULL;        /* the lookup's client of the rollup it found (#423) */
        int named = node->ctx && node->ctx->zDbName;
        int result = named ? node_named_rollup(node, config, factoryHex, rollup, &found)
                           : hpplite_l1_factory_get_my_rollup(config->rpcUrl, factoryHex, config->privkey, rollup);
        if (result == 1 && !named && node->ctx->blockHeight <= 1) {
            /* an empty file, unnamed, on a wallet with named databases: it
            ** gets the primary rollup - a forgotten dbname= would rebuild
            ** nothing, silently (#79) */
            uint8_t (*all)[20] = sqlite3_malloc(256 * 20);
            int n = all ? hpplite_l1_factory_list_my_rollups(config->rpcUrl, factoryHex, config->privkey, all, 256) : 0;
            sqlite3_free(all);
            if (n > 1) fprintf(stderr, "hpplite: this wallet has %d rollups (named databases, dbname=); this open is unnamed"
                               " and uses the wallet's primary rollup\n", n);
        }

        if (result == 0 && config->verifyOnly) {
            fprintf(stderr, "hpplite: role=verify: this wallet has no rollup on this factory; nothing to verify\n");
            return;
        }
        if (result == 0 && !named && node->relay) {
            /* through the relay (#126): createRollupFor, the wallet's signature, the relay's gas */
            int rc = hpplite_l1_factory_create_rollup_for(config->rpcUrl, factoryHex, config->privkey, node->relay,
                                                          config->checkpointInterval > 0 ? (uint64_t)config->checkpointInterval : 100, rollup);
            if (rc == 0) result = hpplite_l1_factory_get_my_rollup(config->rpcUrl, factoryHex, config->privkey, rollup);
            /* -2: created from the wallet below (a factory before VERSION 10, or the relay failed and the wallet can pay) */
            else if (rc == -1) result = -1;
        }
        if (result == 0 && !named) {
            /* No rollup exists - create one */
            char *txHash = hpplite_l1_factory_get_or_create_rollup(
                config->rpcUrl, factoryHex, config->privkey, rollup);

            if (txHash) {
                /* Wait for transaction to be mined */
                HppliteL1 *tempL1 = hpplite_l1_connect(config->rpcUrl, factoryHex);
                if (tempL1) {
                    char zWhy[200];
                    if (node_tx_landed(tempL1, txHash, 60, zWhy, sizeof zWhy) != 1) node_no_rollup(node, "the rollup was not created: %s", zWhy);
                    hpplite_l1_disconnect(tempL1);
                }
                sqlite3_free(txHash);

                /* Try again to get rollup address */
                result = hpplite_l1_factory_get_my_rollup(
                    config->rpcUrl, factoryHex, config->privkey, rollup);
            } else node_create_refused(node);
        }

        if (result == 1 && named) {
            /* its own rollup, not the wallet's first */
            char rollupHex[43];
            snprintf(rollupHex, sizeof(rollupHex), "0x");
            for (int i = 0; i < 20; i++) snprintf(rollupHex + 2 + i * 2, 3, "%02x", rollup[i]);
            node->l1 = found ? found : hpplite_l1_connect(config->rpcUrl, rollupHex);
            if (node->l1) hpplite_l1_set_privkey(node->l1, config->privkey);
            node->ownsL1 = (node->l1 != NULL);
        } else if (result == 1) {
            /* Connect to the rollup */
            node->l1 = hpplite_l1_connect_factory(
                config->rpcUrl, factoryHex, config->privkey);
            node->ownsL1 = (node->l1 != NULL);
        }
    } else if (config->hasFactory && node->hasSigner && !config->hasContract) {
        /* a signer's wallet: its rollup on the factory, found by address; a signer creates none (#17) */
        char factoryHex[43], rollupHex[43];
        unsigned char rollup[20];
        int i;
        snprintf(factoryHex, sizeof(factoryHex), "0x");
        for (i = 0; i < 20; i++) snprintf(factoryHex + 2 + i * 2, 3, "%02x", config->factory[i]);
        if (hpplite_l1_factory_get_rollup(config->rpcUrl, factoryHex, node->signer.address, rollup) == 1) {
            snprintf(rollupHex, sizeof(rollupHex), "0x");
            for (i = 0; i < 20; i++) snprintf(rollupHex + 2 + i * 2, 3, "%02x", rollup[i]);
            node->l1 = hpplite_l1_connect(config->rpcUrl, rollupHex);
            node->ownsL1 = (node->l1 != NULL);
            if (node->l1) hpplite_l1_set_signer(node->l1, node->signer.sign, node->signer.arg, node->signer.address);
        } else {
            fprintf(stderr, "hpplite: this signer's wallet has no rollup on the factory, and a signer creates none:"
                            " create it once with the key, or name contract=\n");
        }
    } else if (config->hasContract) {
        /* Direct contract connection */
        char contractHex[43];
        snprintf(contractHex, sizeof(contractHex), "0x");
        for (int i = 0; i < 20; i++) {
            snprintf(contractHex + 2 + i*2, 3, "%02x", config->contract[i]);
        }
        node->l1 = hpplite_l1_connect(config->rpcUrl, contractHex);
        node->ownsL1 = (node->l1 != NULL);

        if (node->l1 && config->hasPrivkey) {
            hpplite_l1_set_privkey(node->l1, config->privkey);
        } else if (node->l1 && node->hasSigner) {
            hpplite_l1_set_signer(node->l1, node->signer.sign, node->signer.arg, node->signer.address);
        }
    }

    /* Catch up with whatever is already on L1, then take the lease now
    ** rather than at the first write: a restart has no window in which the
    ** rollup is unclaimed, and lease trouble shows at open */
    if (node->l1) {
        node->l1Why[0] = 0;
        node_learn_batch_limit(node);
        if (hpplite_node_sync_from_l1(node, 1) < 0) {
            node->state = HPPLITE_STATE_ERROR;
        } else if (!node->follower && !node->config.verifyOnly && (node->cipher || node->config.noEncrypt)) {
            node_ensure_lease(node);          /* an audit never takes it (#5) */
        }
    }
}

/* ...and where no connection came of it because a certificate could not be checked - the RPC's, or the store's a
** named database's rollup is looked up in - that is the reason: said once, and kept for the 'not connected' line
** of the flushes after (#377). A static binary on a host with no CA bundle said only 'not connected' */
static void node_auto_connect_l1(HppliteNode *node, const HppliteNodeConfig *config) {
    const char *zTls;
    hpplite_tls_why_clear();
    node_connect_l1(node, config);
    zTls = hpplite_tls_why();
    if (!node->l1 && node->wantsL1 && zTls && !strstr(node->l1Why, zTls)) node_no_rollup(node, "%s", zTls);
}

/*
** Is any other connection on this file left (one that would take over the
** sequencer)? Our shared lock on the users file goes; if an exclusive one is
** then granted, nobody else holds it.
*/
static int node_others_on_file(HppliteNode *node) {
    int others;
    if (node->usersFd < 0) return 0;
    flock(node->usersFd, LOCK_UN);
    others = flock(node->usersFd, LOCK_EX | LOCK_NB) != 0;
    if (!others) flock(node->usersFd, LOCK_UN);
    return others;
}

/*
** A follower whose sequencer is gone (its process exited or crashed, or it
** closed) takes over: the lock, then what the sequencer moved on in the file
** since this connection opened (height, checkpoint, carry: our copy is from
** then), then L1 and the lease - the same instance id, so the lease is ours
** if it is still running. Called under the flush mutex. Returns 1 if this
** node now sequences.
*/
static int node_try_promote(HppliteNode *node) {
    if (!node->follower || !node->canonicalPath || !node->ctx) return 0;
    if (hpplite_find_sequencer(node->canonicalPath)) return 0;
    if (node->lockFd < 0 && !node_take_file_lock(node)) return 0;
    if (node->lockFd < 0) return 0;
    node->follower = 0;
    if (!node->pm) {
        hppliteLoadMeta(node->ctx);                   /* the sidecar as the sequencer left it */
        node_start_pages(node, sqlite3_db_filename(node->db, "main"));
    }
    hpplite_set_bookkeeping_db(node->ctx, node->bkDb);
    node->lastCheckpointHeight = node->ctx->lastCheckpointHeight;
    memcpy(node->lastCheckpointRoot, node->ctx->lastCheckpointRoot, HPPLITE_HASH_SIZE);
    node->batchesSinceCheckpoint = node->ctx->blockHeight > node->lastCheckpointHeight + 1
        ? (int)(node->ctx->blockHeight - 1 - node->lastCheckpointHeight) : 0;
    if (!node->l1) {
        node_auto_connect_l1(node, &node->config);
    } else if (hpplite_node_sync_from_l1(node, 1) < 0) {
        node->state = HPPLITE_STATE_ERROR;
    } else {
        node->leaseRecheckAt = 0;
        node_ensure_lease(node);
    }
    return 1;
}

/*
** Initialize a node with configuration.
*/
HppliteNode *hpplite_node_create(const HppliteNodeConfig *config) {
    HppliteNode *node;
    int rc;

    if (!config) return NULL;

    node = sqlite3_malloc(sizeof(HppliteNode));
    if (!node) return NULL;
    memset(node, 0, sizeof(HppliteNode));

    /* Initialize common fields */
    if (node_init_common(node, config) != 0) {
        hpplite_node_destroy(node);
        return NULL;
    }

    /* Open database */
    hpplite_internal_open_begin();          /* this node is the HPPLite instance, not an auto-enabled one */
    rc = sqlite3_open(config->dbPath, &node->db);
    hpplite_internal_open_end();
    if (rc != SQLITE_OK) {
        hpplite_node_destroy(node);
        return NULL;
    }
    node->ownsDb = 1;

    if (node_init_tracking(node) != SQLITE_OK) {
        hpplite_node_destroy(node);
        return NULL;
    }

    /* Auto-connect to L1 */
    node_auto_connect_l1(node, config);

    /* Register node with global registry */
    hpplite_register_node(node->db, node);

    return node;
}

/*
** Initialize a node using an existing database connection.
*/
HppliteNode *hpplite_node_create_with_db(sqlite3 *db, const HppliteNodeConfig *config) {
    HppliteNode *node;

    if (!db || !config) return NULL;

    node = sqlite3_malloc(sizeof(HppliteNode));
    if (!node) return NULL;
    memset(node, 0, sizeof(HppliteNode));

    /* Use existing db, don't own it */
    node->db = db;
    node->ownsDb = 0;

    /* Initialize common fields */
    if (node_init_common(node, config) != 0) {
        hpplite_node_destroy(node);
        return NULL;
    }

    if (node_init_tracking(node) != SQLITE_OK) {
        hpplite_node_destroy(node);
        return NULL;
    }

    /* Auto-connect to L1 */
    node_auto_connect_l1(node, config);

    /* Register node with global registry */
    hpplite_register_node(node->db, node);

    return node;
}

/*
** Free a node and all resources.
*/
void hpplite_node_destroy(HppliteNode *node) {
    if (!node) return;

    /* Stop timer thread first */
    hpplite_node_stop_timer(node);

    /* A follower whose sequencer is gone takes over to post what is left:
    ** the last connection out posts */
    /* (a page-mode follower keeps no queue of its own: it takes over whenever
    ** the sequencer is gone, and its page mode then finds what the file holds
    ** beyond the chain) */
    if (node->follower && node->ctx && !node->ctx->bDbClosed
        && (hpplite_node_pending_count(node) > 0 || !node->pm) && node->flushMutex) {
        pthread_mutex_lock((pthread_mutex_t *)node->flushMutex);
        node_try_promote(node);
        pthread_mutex_unlock((pthread_mutex_t *)node->flushMutex);
    }

    /* Flush any pending data before cleanup (not when bookkeeping shared a
    ** connection that is already closed: nothing can run there any more) */
    if (node->ctx && !(node->ctx->bDbClosed && node->ctx->bkDb == node->ctx->db)
        && hpplite_node_pending_count(node) > 0) {
        hpplite_node_flush_batch(node);
    }

    /* Stop if running */
    if (node->state == HPPLITE_STATE_RUNNING) {
        hpplite_node_stop(node);
    }

    /* the batches the store holds since the last anchor get theirs (#164) -
    ** unless anchorclose=off (#266): then the timer anchors on its cadence and
    ** the close leaves the rows waiting, for an app that sleeps and wakes to
    ** pay one anchor a day rather than one per cycle */
    if (node->l1 && node->ctx && !node->ctx->bDbClosed && node->flushMutex && node_ranges(node) && !node->config.noAnchorAtClose) {
        pthread_mutex_lock((pthread_mutex_t *)node->flushMutex);
        node_anchor(node);
        pthread_mutex_unlock((pthread_mutex_t *)node->flushMutex);
    }
    if (node->manifest) { cJSON_Delete(node->manifest); node->manifest = NULL; }
    node_ahead_ranges_clear(node, UINT64_MAX);
    free(node->softChain);
    free(node->aEarlier);
    free(node->snapFull);
    free(node->zAnchorRef);
    node->zAnchorRef = NULL;

    /* Let go of the sequencer lease so a restart need not wait it out (a
    ** database rebuilt into a fresh file, another host) - unless another
    ** connection to this file is still open: it takes over as the same
    ** sequencer (the id is the file's), and a release would only cost it a
    ** claim. keeplease=on (#265) keeps it in every case: a sidecar whose app
    ** sleeps and wakes is the same instance at the next open and finds the
    ** lease its own, so the cycle sends no claim and no release */
    if (node->l1 && node->hasLease && !node->config.keepLease && !(node->lockFd >= 0 && node_others_on_file(node))) {
        hpplite_node_release_lease(node);
    }

    /* Disconnect L1 only if we own it */
    if (node->l1 && node->ownsL1) {
        hpplite_l1_disconnect(node->l1);
    }
    if (node->store) {
        hpplite_store_close(node->store);
        node->store = NULL;
    }
    if (node->relay) {
        hpplite_store_close(node->relay);
        node->relay = NULL;
    }
    hpplite_spend_close(node->spend);           /* after the handles that wrote to it */
    node->spend = NULL;

    /* Shutdown HPPLite context */
    if (node->ctx) {
        if (node->pm) { hpplite_pagemode_stop(node->pm); node->pm = NULL; }
        node->ctx->xWalMaint = NULL; node->ctx->pWalMaintArg = NULL;     /* before the context goes */
        hpplite_shutdown(node->ctx);
        node->ctx = NULL;
    }

    if (node->pieceDb) { sqlite3_exec(node->pieceDb, "ROLLBACK", NULL, NULL, NULL); sqlite3_close(node->pieceDb); node->pieceDb = NULL; }
    if (node->undoOn) { close(node->undoFd); node->undoOn = 0; }
    node_ck_close(node);
    node_pins_close(node);
    if (node->bkDb) {
        sqlite3_close(node->bkDb);
    }

    /* Close database only if we own it. Unregister first so the close
    ** (which disconnects hpplite_status) does not tear this node down again. */
    if (node->db && node->ownsDb) {
        hpplite_unregister_node(node->db);
        sqlite3_close(node->db);
    }

    /* The locks last: everything this sequencer had to do in the file is done */
    if (node->lockFd >= 0) {
        close(node->lockFd);
        node->lockFd = -1;
    }
    if (node->usersFd >= 0) {
        close(node->usersFd);
        node->usersFd = -1;
    }

    if (node->timerWake) {
        pthread_cond_destroy((pthread_cond_t *)node->timerWake);
        pthread_mutex_destroy((pthread_mutex_t *)node->timerWakeMutex);
        sqlite3_free(node->timerWake);
        sqlite3_free(node->timerWakeMutex);
        node->timerWake = node->timerWakeMutex = NULL;
    }

    /* Free crypto */
    if (node->crypto) {
        hpplite_crypto_free(node->crypto);
    }

    /* Free config strings */
    sqlite3_free(node->config.nodeId);
    sqlite3_free(node->config.dataDir);
    sqlite3_free(node->config.dbPath);
    sqlite3_free(node->config.dbName);
    sqlite3_free(node->config.storeUrl);
    sqlite3_free(node->config.relayUrl);
    free(node->aReaders);
    memset(node->viewKey, 0, sizeof node->viewKey);
    memset(node->seriesDek, 0, sizeof node->seriesDek);
    sqlite3_free(node->config.rpcUrl);
    sqlite3_free(node->canonicalPath);
    if (node->flushMutex) {
        pthread_mutex_destroy((pthread_mutex_t *)node->flushMutex);
        sqlite3_free(node->flushMutex);
        node->flushMutex = NULL;
    }
    if (node->walMaintMutex) {
        pthread_mutex_destroy((pthread_mutex_t *)node->walMaintMutex);
        sqlite3_free(node->walMaintMutex);
        node->walMaintMutex = NULL;
    }
    /* Key material does not outlive the node */
    memset(node->config.privkey, 0, sizeof(node->config.privkey));
    memset(node->encKey, 0, sizeof(node->encKey));

    sqlite3_free(node);
}

/*
** ============================================================================
** Batches
** ============================================================================
*/

/*
** Take the DA size limit from the contract's system config, if it has one.
*/
/* The contract's batch limit is not the only one: the chain's RPC takes so
** much calldata per transaction (HPP Sepolia: ~84.9 KB, below the contract's
** 128 KB). submitBatch adds 4 + 5*32 bytes of ABI and pads to 32. */
#define SUBMIT_ABI_OVERHEAD (4 + 5 * 32 + 31)
static void node_cap_batch_limit(HppliteNode *node) {
    size_t tx = node->config.maxTxBytes ? node->config.maxTxBytes
                                        : hpplite_network_max_tx_bytes(node->config.chainId);
    /* a transaction's calldata limit is the chain's (the mock stands in for it); a directory has none (#35) */
    if (node->l1 && strcmp(hpplite_l1_backend_name(node->l1), "dir") == 0) return;
    if (tx > SUBMIT_ABI_OVERHEAD && node->config.maxBatchBytes > tx - SUBMIT_ABI_OVERHEAD) {
        node->config.maxBatchBytes = tx - SUBMIT_ABI_OVERHEAD;
    }
}

static void node_learn_batch_limit(HppliteNode *node) {
    HppliteSystemConfig *cfg;
    if (!node || !node->l1) return;
    if (node->relay) hpplite_l1_set_relay(node->l1, node->relay);     /* before the interval write-back below (#126) */
    cfg = hpplite_l1_get_system_config(node->l1);
    if (cfg) {
        if (cfg->batchSizeLimit > 0) node->config.maxBatchBytes = (size_t)cfg->batchSizeLimit;
        if (cfg->leaseDuration > 0) node->leaseDuration = cfg->leaseDuration;
        /* The contract's checkpointInterval is the configuration of record
        ** (#44): a node given none takes it; one given its own writes it
        ** back (the owner's transaction, once per node), so that what the
        ** chain says and what the node does agree. */
        if (cfg->checkpointInterval > 0 && !node->checkpointSynced) {
            node->checkpointSynced = 1;
            if (node_ranges(node)) {
                /* with a store on a chain with ranges the anchor carries the root (#164) and no checkpoint transaction
                ** is sent: checkpoint= would buy one contract write and nothing else, so it is ignored, said once (#256) */
                if (node->checkpointGiven && (uint64_t)node->config.checkpointInterval != cfg->checkpointInterval)
                    fprintf(stderr, "hpplite: checkpoint=%d ignored: with a store the anchor carries the root (every anchor=) and no checkpoint "
                                    "transaction is sent; the contract's interval (%llu) is left as it is\n",
                            node->config.checkpointInterval, (unsigned long long)cfg->checkpointInterval);
                node->config.checkpointInterval = (int)cfg->checkpointInterval;
            } else if (!node->checkpointGiven) {
                node->config.checkpointInterval = (int)cfg->checkpointInterval;
            } else if ((uint64_t)node->config.checkpointInterval != cfg->checkpointInterval && !node->config.verifyOnly) {
                char *tx = hpplite_l1_set_checkpoint_interval(node->l1, (uint64_t)node->config.checkpointInterval);
                if (tx) {
                    hpplite_l1_wait_for_tx(node->l1, tx, 30);
                    sqlite3_free(tx);
                    fprintf(stderr, "hpplite: checkpoint interval on the contract set to %d (was %llu)\n",
                            node->config.checkpointInterval, (unsigned long long)cfg->checkpointInterval);
                } else {
                    fprintf(stderr, "hpplite: the contract's checkpoint interval is %llu, this node's %d; could not set it "
                                    "(the owner's transaction) - the node's value is used\n",
                            (unsigned long long)cfg->checkpointInterval, node->config.checkpointInterval);
                }
            }
        }
        hpplite_l1_system_config_free(cfg);
    }
    node_cap_batch_limit(node);
    hpplite_l1_set_max_tx_gas(node->l1, node->config.maxTxGas ? node->config.maxTxGas
                                         : hpplite_network_max_tx_gas(node->config.chainId));
    node_check_rollup(node);
}

/*
** A database's history is on one rollup. Opened against another - a new
** wallet, another chain, a copied file - it must not post its batches there
** (nor re-post kept ones after "a reorg" that is no reorg), and must not
** replay a stranger's: it stops and says which rollup is its own. Bound the
** first time the rollup is known (a fresh wallet's is created at its first
** post, so this runs again before every submission). 1 ok, 0 not known
** yet, -1 another rollup.
*/
static int node_check_rollup(HppliteNode *node) {
    char c[43], d[43], z[80];
    int rc;
    if (node->wrongRollup) return -1;
    if (!node->l1 || !node->ctx || hpplite_l1_get_addresses(node->l1, c, d) != 0 || !c[0]) return 0;
    if (strcmp(c, "0x0000000000000000000000000000000000000000") == 0) return 0;
    snprintf(z, sizeof(z), "%llu:%s", (unsigned long long)node->config.chainId, c);
    rc = hpplite_bind_rollup(node->ctx, z);
    if (rc == -1) {
        hpplite_error(node->ctx, "this database's history is on rollup %s, not %s (another wallet, chain or "
                "copy?); not posting or replaying - open it with its own rollup, or start a new database",
                node->ctx->zRollup, z);
        node->wrongRollup = 1;
        node->state = HPPLITE_STATE_ERROR;
        return -1;
    }
    return rc == -2 ? 0 : 1;
}

/* the bytes inside an envelope: a page batch by its magic (#146), else JSON */
static HppliteBatch *node_batch_from_plain(uint64_t height, const uint8_t *plain, size_t n) {
    if (hpplite_pagebatch_is(plain, n)) {
        HppliteBatch *b = sqlite3_malloc64(sizeof(*b));
        if (!b) return NULL;
        memset(b, 0, sizeof(*b));
        b->height = height;
        b->bPages = 1;
        b->pPagesRaw = sqlite3_malloc64((sqlite3_uint64)n);
        if (!b->pPagesRaw) { sqlite3_free(b); return NULL; }
        memcpy(b->pPagesRaw, plain, n);
        b->nPagesRaw = n;
        /* every page batch carries its root in the trailer: what reads batches
        ** (the checkpoint flow, verify, the demo) sees it as the batch's (#154) */
        { HpplitePageBatch *pb = hpplite_pagebatch_decode(plain, n);
          if (pb) { memcpy(b->postStateRoot, pb->root, 32); b->hasRoot = 1; if (pb->nName) b->zDbName = sqlite3_mprintf("%.*s", (int)pb->nName, pb->zName); hpplite_pagebatch_free(pb); } }
        return b;
    }
    return NULL;                       /* a statements or rows batch (v0.7 and earlier): not read (#253) */
}

/*
** Decode batch bytes from L1: open the envelope if sealed, else plaintext JSON.
*/
static HppliteBatch *node_decode_batch(HppliteNode *node, uint64_t height,
                                       const uint8_t *data, size_t dataLen) {
    HppliteBatch *batch = NULL;
    node->lastFetchForeign = 0;
    if (!data || dataLen == 0) return NULL;
    if (hpplite_envelope_is_pk(data, dataLen)) {
        /* sealed to readers' public keys (#15): the wallet's key or a viewing key opens it */
        uint8_t *plain = NULL;
        size_t plainLen = 0;
        int foreign = 0, encoding;
        if (node->config.hasPrivkey) plain = hpplite_envelope_open_pk(node->config.privkey, height, data, dataLen, &plainLen, &foreign, NULL);
        if (!plain && node->hasViewKey) plain = hpplite_envelope_open_pk(node->viewKey, height, data, dataLen, &plainLen, &foreign, NULL);
        if (!plain) {
            /* the wallet is always among its own batches' readers, so one it is not among was
            ** posted by another sequencer: foreign, skipped (#39). A viewing key alone proves
            ** nothing of the kind: revoked or never granted, it stops here. */
            node->lastFetchForeign = node->config.hasPrivkey ? foreign : 0;
            hpplite_error(node->ctx, "batch %llu: %s", (unsigned long long)height,
                    (node->config.hasPrivkey || node->hasViewKey)
                        ? "sealed to readers this key is not among (revoked, or posted by another sequencer)"
                        : "sealed to readers' keys and this node has none (privkey= or viewkey=)");
            return NULL;
        }
        encoding = hpplite_envelope_pk_encoding(data, dataLen);
        if (encoding == HPPLITE_ENCODING_DEFLATE) {
            size_t n2 = 0;
            uint8_t *inflated = hpplite_inflate(plain, plainLen, &n2);
            free(plain);
            if (!inflated) { hpplite_error(node->ctx, "batch %llu: sealed and compressed, but the compressed bytes do not inflate", (unsigned long long)height); return NULL; }
            plain = inflated; plainLen = n2;
        } else if (encoding != HPPLITE_ENCODING_NONE) {
            free(plain);
            hpplite_error(node->ctx, "batch %llu uses encoding %d, which this version does not know", (unsigned long long)height, encoding);
            return NULL;
        }
        batch = node_batch_from_plain(height, plain, plainLen);
        free(plain);
    } else if (hpplite_envelope_is_sealed(data, dataLen)) {
        const HppliteCipher *scheme = NULL;
        uint8_t *plain;
        if (!node->hasEncKey) {
            hpplite_error(node->ctx, "batch %llu is encrypted and this node has no key",
                    (unsigned long long)height);
            return NULL;
        }
        size_t plainLen = 0;
        plain = hpplite_envelope_open(node->encKey, height, data, dataLen, &plainLen, &scheme);
        if (!plain) {
            /* A known scheme that fails our tag was sealed with another key:
            ** posted under a lease we did not hold. Provably not ours. */
            node->lastFetchForeign = (scheme != NULL);
            hpplite_error(node->ctx, "batch %llu: %s", (unsigned long long)height,
                    scheme ? "not sealed with our key (posted by another sequencer)" : "unknown encryption scheme");
            return NULL;
        }
        {
            /* what the envelope's encoding byte says is inside (#12) */
            int encoding = hpplite_envelope_encoding(data, dataLen);
            if (encoding == HPPLITE_ENCODING_DEFLATE) {
                size_t n2 = 0;
                uint8_t *inflated = hpplite_inflate(plain, plainLen, &n2);
                free(plain);
                if (!inflated) {
                    hpplite_error(node->ctx, "batch %llu: sealed and compressed, but the compressed bytes do not inflate", (unsigned long long)height);
                    return NULL;
                }
                plain = inflated; plainLen = n2;
            } else if (encoding != HPPLITE_ENCODING_NONE) {
                free(plain);
                hpplite_error(node->ctx, "batch %llu uses encoding %d, which this version does not know", (unsigned long long)height, encoding);
                return NULL;
            }
        }
        batch = node_batch_from_plain(height, plain, plainLen);
        free(plain);
    } else if (node->cipher) {
        /* An encrypting node never posts plaintext, so a plaintext batch at
        ** its height was posted by someone else: unauthenticated SQL that
        ** every replica would run. Foreign, like a batch with a wrong tag.
        ** (encrypt=off nodes still read plaintext history.) */
        node->lastFetchForeign = 1;
        hpplite_error(node->ctx, "batch %llu is plaintext on an encrypting rollup: not ours", (unsigned long long)height);
        return NULL;
    } else if (hpplite_is_plain_compressed(data, dataLen)) {
        size_t n2 = 0;
        uint8_t *inflated = hpplite_inflate(data + HPPLITE_PLAIN_MAGIC_LEN, dataLen - HPPLITE_PLAIN_MAGIC_LEN, &n2);
        if (!inflated) {
            hpplite_error(node->ctx, "batch %llu: compressed plaintext that does not inflate", (unsigned long long)height);
            return NULL;
        }
        batch = node_batch_from_plain(height, inflated, n2);
        free(inflated);
    } else {
        batch = node_batch_from_plain(height, data, dataLen);
    }
    if (batch && batch->height != height) {
        /* the slot is the truth; a batch claiming another height is corrupt */
        hpplite_error(node->ctx, "batch at height %llu claims height %llu; corrupt",
                (unsigned long long)height, (unsigned long long)batch->height);
        hpplite_batch_free(batch);
        return NULL;
    }
    if (!batch) {
        hpplite_error(node->ctx, "batch %llu is not a page batch (%zu bytes): a statements or rows history from v0.7 or earlier, which this release does not read (#253)",
                (unsigned long long)height, dataLen);
    }
    return batch;
}

/*
** The batch at our next height is not ours (fails our authentication): it was
** posted by whoever held the lease. Nobody with our key can read it, so every
** key holder skips the height the same way and reconstruction goes on. The
** raw bytes are hashed into the chain of block hashes so the skip is part of
** the history, not an omission.
*/
static int node_skip_foreign_height(HppliteNode *node, uint64_t height) {
    size_t len = 0;
    uint8_t *raw;
    unsigned char h[32];
    int rc;
    /* Every batch failing our tag from height 1 on is not an intruder, it is
    ** the wrong key on our side (or someone else's rollup): never skip that. */
    if (height <= 1) {
        hpplite_error(node->ctx, "batch 1 is not sealed with our key: wrong key or wrong rollup");
        return -1;
    }
    raw = node_fetch_bytes(node, node->l1, height, &len);
    if (!raw) return -1;
    hpplite_sha256(raw, len, h);
    {
        unsigned char k[32];
        hpplite_keccak256(raw, len, k);          /* what the contract hashed into its chain (#33) */
        free(raw);
        rc = hpplite_skip_height(node->ctx, height, h, k);
    }
    if (rc == SQLITE_OK) {
        fprintf(stderr, "hpplite: batch %llu was posted by another sequencer; skipped (%llu so far)\n",
                (unsigned long long)height, (unsigned long long)node->ctx->nForeignBatches);
    }
    return rc == SQLITE_OK ? 0 : -1;
}

/*
** The posted bytes of a height: from the chain, or, for a height the chain
** only commits to (#11), from the store by the committed reference, checked
** against the committed hash. malloc'd, terminated; NULL with the reason in
** last_error when the bytes are in a store this node cannot reach.
*/
static uint8_t *node_fetch_bytes(HppliteNode *node, HppliteL1 *l1, uint64_t height, size_t *pLen) {
    uint8_t *data;
    data = hpplite_l1_get_batch(l1, height, pLen);
    unsigned char hash[32], got[32];
    char *zRef = NULL;
    uint8_t *receipt = NULL;
    size_t nReceipt = 0;
    if (data) return data;
    if (hpplite_l1_get_commitment(l1, height, hash, &zRef, &receipt, &nReceipt) != 0) return node_fetch_from_range(node, l1, height, pLen);   /* inside an anchored range (#164)? */
    sqlite3_free(receipt);                        /* verified where it is reported (hpplite-verify); the hash is the check here */
    if (!node->store) {
        hpplite_error(node->ctx, "batch %llu is in a store (%s) and no store= names one", (unsigned long long)height, zRef);
    } else {
        data = hpplite_store_get(node->store, zRef, pLen);
        if (!data) {
            hpplite_error(node->ctx, "batch %llu: the store did not give %s: %s", (unsigned long long)height, zRef, hpplite_store_error(node->store));
        } else {
            hpplite_keccak256(data, *pLen, got);
            if (memcmp(got, hash, 32) != 0) {
                hpplite_error(node->ctx, "batch %llu: the store's bytes for %s are not what the chain committed to", (unsigned long long)height, zRef);
                free(data);
                data = NULL;
                *pLen = 0;
            }
        }
    }
    sqlite3_free(zRef);
    return data;
}

int hpplite_node_store_balance(HppliteNode *node, uint8_t out[32]) {
    unsigned char asset[20], me[20];
    uint64_t chainId = 0;
    time_t now = time(NULL);
    if (!node || !node->store || !node->l1 || !out) return -1;
    if (hpplite_store_payment(node->store, asset, &chainId, NULL, NULL) != 0) return -1;
    if (chainId == 0 || hpplite_l1_chain_id(node->l1) != chainId) return -1;      /* the asset is on another chain: not from here */
    if (!node->storeBalanceOk || now - node->storeBalanceAt >= 30) {
        if (hpplite_store_funder(node->store, me) != 0 && hpplite_l1_get_my_address(node->l1, me) != 0) return -1;
        if (hpplite_l1_token_balance(node->l1, asset, me, node->storeBalance) != 0) return -1;
        node->storeBalanceOk = 1;
        node->storeBalanceAt = now;
    }
    memcpy(out, node->storeBalance, 32);
    return 0;
}

HppliteBatch *hpplite_node_fetch_batch(HppliteNode *node, uint64_t height) {
    size_t dataLen = 0;
    uint8_t *data;
    HppliteBatch *batch;
    if (!node || !node->l1) return NULL;
    data = node_fetch_bytes(node, node->l1, height, &dataLen);
    batch = node_decode_batch(node, height, data, dataLen);
    if (batch) {
        /* the sealed bytes stay with the batch: adopted, it is kept as
        ** posted, so a reorg that drops it can be repaired (#99) */
        batch->pPosted = data;
        batch->nPosted = dataLen;
        batch->bOwnsPosted = 1;
    } else {
        free(data);
    }
    return batch;
}

HppliteBatch *hpplite_node_decode(HppliteNode *node, uint64_t height, const uint8_t *data, size_t len) {
    return node && data ? node_decode_batch(node, height, data, len) : NULL;
}

static HppliteBatch *node_fetch_batch(HppliteNode *node, uint64_t height) {
    return hpplite_node_fetch_batch(node, height);
}

/*
** If L1 already holds a batch at our next height, it was produced from this
** file's pending rows by an earlier attempt (process died after submitting,
** or the RPC reply was lost). Adopt it so we neither resubmit nor skip it.
** Returns 1 if adopted, 0 if L1 has nothing at that height, -1 on divergence.
*/
/*
** L1 has fewer batches than we finalized: a chain reorganisation dropped
** the last ones (#49). Every later submission would fail as non-sequential.
** Post the lost heights again from the bytes kept at finalize, unchanged
** (same bytes, same block hashes: replicas that saw them before agree). A
** height no longer kept cannot be restored: stop rather than post past a
** gap. Returns 1 when L1 is caught up, 0 to try again later, -1 to stop.
*/
static int node_repost_lost(HppliteNode *node, uint64_t lastBatch) {
    uint64_t h;
    if (node_check_rollup(node) < 0) return -1;    /* not a reorg: another rollup */
    for (h = lastBatch + 1; h < node->ctx->blockHeight; h++) {
        size_t len = 0;
        uint8_t *bytes = hpplite_posted_batch(node->ctx, h, &len);
        char *txHash, zWhy[200];
        int ok;
        if (!bytes) {
            hpplite_error(node->ctx, "L1 has %llu batches but this database finalized %llu (a chain "
                    "reorganisation?), and batch %llu is no longer kept to post again; stopping rather "
                    "than post past the gap", (unsigned long long)lastBatch,
                    (unsigned long long)(node->ctx->blockHeight - 1), (unsigned long long)h);
            node->state = HPPLITE_STATE_ERROR;
            node->syncStopped = 0;
            return -1;
        }
        if (!node_ensure_lease(node)) { free(bytes); return 0; }
        txHash = hpplite_l1_submit_batch(node->l1, node->instanceId, h, bytes, len);
        free(bytes);
        ok = node_tx_landed(node->l1, txHash, 30, zWhy, sizeof zWhy) == 1;
        sqlite3_free(txHash);
        if (!ok) {
            if (zWhy[0]) hpplite_error(node->ctx, "L1 lost batch %llu and it could not be posted again: %s", (unsigned long long)h, zWhy);
            return 0;
        }
        fprintf(stderr, "hpplite: L1 lost batch %llu (a chain reorganisation?); posted it again\n",
                (unsigned long long)h);
    }
    return 1;
}

static int node_adopt_existing(HppliteNode *node) {
    uint64_t lastBatch = 0, totalBatches = 0;
    unsigned char latestHash[32];
    HppliteBatch *batch;
    int rc;

    if (hpplite_l1_get_da_state(node->l1, &lastBatch, &totalBatches, latestHash) != 0) return 0;
    {
        /* the batches the store holds above the chain's height are not lost: they wait for the anchor (#164) */
        uint64_t floor = lastBatch + node_unanchored_above(node, lastBatch);
        if (floor + 1 < node->ctx->blockHeight) {
            node_repost_lost(node, lastBatch);
            return 0;                  /* the batch at our height is still to post */
        }
    }
    if (lastBatch < node->ctx->blockHeight) return 0;

    batch = node_fetch_batch(node, node->ctx->blockHeight);
    if (!batch) {
        /* someone else's batch sits at our height: step over it and post after it */
        if (node->lastFetchForeign && node_skip_foreign_height(node, node->ctx->blockHeight) == 0) return 1;
        return 0;
    }
    rc = node_adopt_pages(node, batch);
    hpplite_batch_free(batch);
    if (rc == SQLITE_OK) {
        node->batchesProduced++;
        node->batchesSinceCheckpoint++;
        return 1;
    }
    /* It matched but could not be finalized now (an application statement or
    ** transaction is open: the gate) - a deferral, not a fork: next flush.
    ** Told apart from "nothing at our height": the batch is on L1, and
    ** posting another at this height would only be refused (#90) */
    if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) return 2;
    /* The batch matched too, but its finalize could not be written (a full
    ** disk, an I/O error): a local failure, retried at the next flush - not
    ** a fork, which only a mismatch is (#119) */
    if (rc != SQLITE_MISMATCH) {
        hpplite_error(node->ctx, "could not finalize L1 batch %llu (%s): retried",
                (unsigned long long)node->ctx->blockHeight, sqlite3_errstr(rc));
        return 2;
    }
    hpplite_error(node->ctx, "L1 batch %llu does not match local pending SQL",
            (unsigned long long)node->ctx->blockHeight);
    return -1;
}

/*
** Build, submit and finalize one batch. *pMore is set when pending SQL
** remains because the batch was cut at the size limit.
** Returns the confirmed height, or 0.
*/
/*
** Make sure this instance holds the sequencer lease before it posts.
**
** The contract lets anyone claim an expired lease, so "a lease is active"
** is not "our lease is active": a batch submitted under a foreign lease
** reverts (and costs gas every interval). The lease is read from L1, renewed
** when ours is past half its life, claimed when free, and left alone when
** someone else holds it. Returns 1 when posting is allowed.
*/
static int node_ensure_lease(HppliteNode *node) {
    int64_t now = node_current_time_ms();
    HppliteL1State *st;
    uint64_t chainNow, remaining;
    int ours;

    if (now < node->leaseRecheckAt) return node->hasLease;

    hpplite_tls_why_clear();
    st = hpplite_l1_get_state(node->l1);
    if (!st) {
        const char *zTls = hpplite_tls_why();         /* the RPC's certificate could not be checked (#377) */
        hpplite_error(node->ctx, "cannot read the sequencer lease from L1%s%s; not posting", zTls ? ": " : "", zTls ? zTls : "");
        node->leaseRecheckAt = now + 5000;
        return 0;
    }
    chainNow = st->currentTimestamp ? st->currentTimestamp : (uint64_t)time(NULL);
    remaining = st->leaseExpiry > chainNow ? st->leaseExpiry - chainNow : 0;
    ours = remaining > 0 && memcmp(st->sequencerInstance, node->instanceId, 32) == 0;
    if (st->leaseDuration > 0) node->leaseDuration = st->leaseDuration;
    {
        /* Another wallet's lease: the chain names the sequencer (only that wallet claims, VERSION 5 and later), so
        ** it is the sequencer the owner set - after a rotation (#208) this node is the old one. Nothing is evicted
        ** (#252: the pre-VERSION-5 eviction went with those factories); a sibling instance of our own wallet is
        ** left alone too - no takeover */
        unsigned char me[20];
        int stranger = remaining > 0 && !ours && hpplite_l1_get_my_address(node->l1, me) == 0
                       && memcmp(st->sequencerWallet, me, 20) != 0;
        hpplite_l1_state_free(st);
        if (stranger) hpplite_error(node->ctx, "another wallet holds the lease: the chain names it as the sequencer (a rotation, #208?); not posting");
    }

    if (getenv("HPPLITE_TRACE_LEASE"))
        fprintf(stderr, "hpplite: lease check: remaining %llu, ours %d, hasLease %d\n", (unsigned long long)remaining, ours, node->hasLease);
    if (remaining > 0 && !ours) {
        if (!node->warnedForeignLease) {
            hpplite_error(node->ctx, "another sequencer instance holds the lease (%llu s left); "
                            "batches are kept pending until it expires", (unsigned long long)remaining);
            node->warnedForeignLease = 1;
        }
        node->hasLease = 0;
        node->leaseHeldElsewhere = 1;
        node->leaseRecheckAt = now + (int64_t)(remaining < 30 ? remaining : 30) * 1000;
        return 0;
    }
    node->warnedForeignLease = 0;

    if (ours && remaining * 2 < node->leaseDuration) {
        if (hpplite_node_renew_lease(node) == 0) remaining = node->leaseDuration;
    } else if (!ours) {
        if (hpplite_node_claim_lease(node) != 0) {
            if (getenv("HPPLITE_TRACE_LEASE")) fprintf(stderr, "hpplite: lease check: claim failed\n");
            node->leaseRecheckAt = now + 5000;
            return 0;
        }
        if (getenv("HPPLITE_TRACE_LEASE")) fprintf(stderr, "hpplite: lease check: claim ok\n");
        /* a mined claim can still have reverted (this wallet is not the
        ** sequencer the owner named, #17): the chain says whose it is */
        st = hpplite_l1_get_state(node->l1);
        if (st) {
            chainNow = st->currentTimestamp ? st->currentTimestamp : (uint64_t)time(NULL);
            ours = st->leaseExpiry > chainNow && memcmp(st->sequencerInstance, node->instanceId, 32) == 0;
            hpplite_l1_state_free(st);
            if (!ours) {
                hpplite_error(node->ctx, "the lease claim did not take: this wallet is not the rollup's sequencer; batches are kept pending");
                node->hasLease = 0;
                node->leaseRecheckAt = now + 30000;
                return 0;
            }
        }
        remaining = node->leaseDuration;
    }
    node->hasLease = 1;
    node->leaseHeldElsewhere = 0;
    /* Look again well before the renewal point, never later than a minute */
    {
        uint64_t s = remaining / 4;
        if (s < 1) s = 1;
        if (s > 60) s = 60;
        node->leaseRecheckAt = now + (int64_t)s * 1000;
    }
    return 1;
}

/*
** Deterministic crash points for the crash harness (tests/stress/crash_hpplite.c):
** HPPLITE_TEST_CRASH_AT=after_submit|after_finalize|mid_series makes the
** process die (like kill -9) at that point of a flush, and mid_apply with
** half of a batch's pages written into the file (#425). Compiled only into
** mock-L1 builds.
*/
#ifdef HPPLITE_TEST_HOOKS
static void test_crash_point(const char *zName) {
    const char *z = getenv("HPPLITE_TEST_CRASH_AT");
    if (z && strcmp(z, zName) == 0) _exit(137);
}
#else
#define test_crash_point(zName) ((void)0)
#endif

/* Page mode (#146): a batch of pages from the queued commits, deflated and
** sealed as any batch, posted, finalized in the sidecar. */
/* Raw page records deflate about this many times as diffs: the build's budget
** of raw bytes for a posted limit, corrected when a batch comes out over it */
#define HPPLITE_PAGE_DEFLATE_GUESS 8
#define HPPLITE_IDLE_SYNC_MS (10 * 60 * 1000)   /* an idle writer holding the lease looks at the chain this often (#292) */

/* A replica takes a page batch into its file (#146): the records applied at
** their offsets (a diff XORed onto the page as it is), the file cut to the
** batch's size, page 1 marked rollback-journal with the change counter moved
** so the connections reading the file notice, all under SQLite's exclusive
** lock taken through a connection of our own; then the root, compared with
** the batch's trailer, and the meta row. */
/* A batch's records, one at a time (#364): from a batch in memory, or read from a file (a snapshot's image, never whole
** in memory). xNext: 1 and the record (its body valid until the next call), or -1 */
struct PageSrc {
    int (*xNext)(PageSrc *, unsigned *pPgno, unsigned *pFlags, const unsigned char **pBody);
    const HpplitePageBatch *b; unsigned i;                     /* in memory */
    int fd; sqlite3_int64 off; unsigned pageSize;               /* or a file: the records from off */
    unsigned char *buf; size_t n, at; unsigned last;            /* ...read a few at a time; the page before, for the order */
};
static int pagesrc_mem(PageSrc *s, unsigned *pPgno, unsigned *pFlags, const unsigned char **pBody) {
    const HpplitePageRec *r = &s->b->aPage[s->i++];
    *pPgno = r->pgno; *pFlags = r->flags; *pBody = r->body;
    return 1;
}
#define PAGESRC_RECS 64
static int pagesrc_file(PageSrc *s, unsigned *pPgno, unsigned *pFlags, const unsigned char **pBody) {
    size_t rec = 6 + (size_t)s->pageSize;
    unsigned char *r;
    if (s->at >= s->n) {
        ssize_t k = pread(s->fd, s->buf, PAGESRC_RECS * rec, (off_t)s->off);
        if (k < (ssize_t)rec) return -1;
        s->n = (size_t)k - (size_t)k % rec; s->at = 0; s->off += (sqlite3_int64)s->n;
    }
    r = s->buf + s->at; s->at += rec;
    *pPgno = ((unsigned)r[0] << 24) | ((unsigned)r[1] << 16) | ((unsigned)r[2] << 8) | r[3];
    *pFlags = ((unsigned)r[4] << 8) | r[5];
    *pBody = r + 6;
    if (*pPgno == 0 || *pPgno <= s->last) return -1;           /* in page order, as the decoder holds a batch in memory */
    s->last = *pPgno;
    return 1;
}

static int node_apply_pages(HppliteNode *node, const HppliteBatch *batch) {
    HpplitePageBatch *b = hpplite_pagebatch_decode(batch->pPagesRaw, batch->nPagesRaw);
    PageSrc src;
    memset(&src, 0, sizeof src);
    src.xNext = pagesrc_mem; src.b = b;
    return node_apply_pagesrc(node, batch, b, &src);
}

/* A batch read by name past the anchor may not be this history's (#424): the store gave it, no anchor names it, and
** only the root its pages give says whether it applies. What it writes over is kept until that root is compared -
** each page as it was, in a file beside the database, unlinked while it is open - and put back, the last kept first,
** where the root is not the posted one: left in the file, a sequencer's next batch carried the pages of a batch it
** had said it stopped before. One commit's, over its pieces (#152) */
static int node_undo_begin(HppliteNode *node, sqlite3_file *pf) {
    char *z = sqlite3_mprintf("%s-hpplite-undo", sqlite3_db_filename(node->db, "main"));
    if (!z) return SQLITE_NOMEM;
    node->undoFd = open(z, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (node->undoFd >= 0) unlink(z);
    sqlite3_free(z);
    if (node->undoFd < 0) return SQLITE_CANTOPEN;
    if (pf->pMethods->xFileSize(pf, &node->undoSize) != SQLITE_OK) { close(node->undoFd); return SQLITE_IOERR; }
    node->undoBytes = 0;
    node->undoOn = 1;
    return SQLITE_OK;
}
static void node_undo_end(HppliteNode *node) {
    if (node->undoOn) close(node->undoFd);
    node->undoOn = 0;
}
/* page pgno is about to be written or cut off: kept as it is. A page past the file's end as it was before the
** commit is not: the file's length put back takes it away. buf: 4 + pageSize bytes */
static int node_undo_keep(HppliteNode *node, sqlite3_file *pf, unsigned pgno, unsigned pageSize, unsigned char *buf) {
    sqlite3_int64 off = (sqlite3_int64)(pgno - 1) * (sqlite3_int64)pageSize;
    int rc;
    if (!node->undoOn || off >= node->undoSize) return SQLITE_OK;
    buf[0] = (unsigned char)(pgno >> 24); buf[1] = (unsigned char)(pgno >> 16); buf[2] = (unsigned char)(pgno >> 8); buf[3] = (unsigned char)pgno;
    memset(buf + 4, 0, pageSize);
    rc = pf->pMethods->xRead(pf, buf + 4, (int)pageSize, off);
    if (rc == SQLITE_IOERR_SHORT_READ) rc = SQLITE_OK;
    if (rc != SQLITE_OK) return rc;
    if (pwrite(node->undoFd, buf, 4 + (size_t)pageSize, (off_t)node->undoBytes) != (ssize_t)(4 + (size_t)pageSize)) return SQLITE_IOERR_WRITE;
    node->undoBytes += 4 + (sqlite3_int64)pageSize;
    return SQLITE_OK;
}
/* the commit taken back: the file, its length and the page tree as they were before it */
static int node_undo_back(HppliteNode *node, sqlite3_file *pf, unsigned pageSize, unsigned char *buf) {
    sqlite3_int64 rec = 4 + (sqlite3_int64)pageSize, at;
    int rc = SQLITE_OK;
    for (at = node->undoBytes - rec; rc == SQLITE_OK && at >= 0; at -= rec) {
        unsigned pgno;
        if (pread(node->undoFd, buf, (size_t)rec, (off_t)at) != (ssize_t)rec) { rc = SQLITE_IOERR_READ; break; }
        pgno = ((unsigned)buf[0] << 24) | ((unsigned)buf[1] << 16) | ((unsigned)buf[2] << 8) | buf[3];
        rc = pf->pMethods->xWrite(pf, buf + 4, (int)pageSize, (sqlite3_int64)(pgno - 1) * (sqlite3_int64)pageSize);
        if (rc == SQLITE_OK) rc = hpplite_pagemode_applied(node->pm, pgno, buf + 4);
    }
    if (rc == SQLITE_OK) rc = pf->pMethods->xTruncate(pf, node->undoSize);
    if (rc == SQLITE_OK) rc = hpplite_pagemode_applied_size(node->pm, (unsigned)(node->undoSize / (sqlite3_int64)pageSize));
    if (rc == SQLITE_OK) rc = pf->pMethods->xSync(pf, SQLITE_SYNC_NORMAL);
    return rc;
}

static int node_apply_pagesrc(HppliteNode *node, const HppliteBatch *batch, HpplitePageBatch *b, PageSrc *src) {
    const char *zFile = sqlite3_db_filename(node->db, "main");
    sqlite3 *adb = NULL;
    sqlite3_file *pf = NULL;
    unsigned char *page = NULL, *undo = NULL, root[32];
    unsigned i, counter = 0;
    int rc, fresh = node->ctx->blockHeight == 1, differs = 0, urc = SQLITE_OK;
    if (!b) { hpplite_error(node->ctx, "batch %llu: page batch that does not decode", (unsigned long long)batch->height); return SQLITE_CORRUPT; }
    if (!node->pm) { hpplite_pagebatch_free(b); hpplite_error(node->ctx, "batch %llu is a page batch and this node is not in page mode (capture=pages)", (unsigned long long)batch->height); return SQLITE_MISMATCH; }
    node->fileOffRoot = 0;
    if (batch->height > 1 && batch->height == node->ctx->blockHeight && b->piece <= 1 && !node->ctx->openTxnId) {
        /* the file must be where the sidecar says the last batch left it: a
        ** file deleted or restored while its sidecar stayed would take diffs
        ** onto the wrong pages (the root check below catches that, this says why).
        ** Not between the pieces of one commit, nor after a series the sequencer
        ** did not finish (open_txn in the sidecar): the sidecar holds the commit's
        ** final root from its first piece on (#152). A node killed while it wrote
        ** a batch's pages leaves such a file too (#425): the callers that read a
        ** batch by name must not take this for a batch of another history */
        hpplite_pagemode_root(node->pm, root);
        if (memcmp(root, node->ctx->stateRoot, 32) != 0) {
            node->fileOffRoot = node->fileOffRootSeen = 1;
            hpplite_pagebatch_free(b);
            hpplite_error(node->ctx, "the database file is not at the root its bookkeeping (%s-hpplite.db) recorded at height %llu: remove the sidecar with the file, or restore the file", zFile, (unsigned long long)node->ctx->blockHeight);
            return SQLITE_MISMATCH;
        }
        node->fileOffRootSeen = 0;
    }
    if (!node->config.verifyOnly) {
        /* a node that may post later keeps WAL for its own writes; pages are
        ** applied in rollback-journal mode (its readers check the change
        ** counter, and no WAL shadows the file), so for the sync it switches:
        ** possible only while its connection is the file's only one, which
        ** the open is */
        char mode[16];
        sqlite3_stmt *q = NULL;
        mode[0] = 0;
        if (sqlite3_prepare_v2(node->db, "PRAGMA journal_mode", -1, &q, NULL) == SQLITE_OK && sqlite3_step(q) == SQLITE_ROW) snprintf(mode, sizeof mode, "%s", sqlite3_column_text(q, 0));
        sqlite3_finalize(q);
        if (strcasecmp(mode, "wal") == 0) {
            node_ck_close(node);
            node_pins_close(node);
            hpplite_pagemode_pause(node->pm);
            if (node_journal_mode(node, "PRAGMA journal_mode=DELETE") != SQLITE_OK) {
                hpplite_pagemode_resume(node->pm);
                hpplite_pagebatch_free(b);
                hpplite_error(node->ctx, "batch %llu: pages cannot be applied while other connections hold the file in WAL mode", (unsigned long long)batch->height);
                return SQLITE_BUSY;
            }
            node->pagesWalSuspended = 1;
        }
    }
    if (node->pieceDb) {
        /* a piece after the first (#152): the lock held since */
        adb = node->pieceDb; pf = node->piecePf; rc = SQLITE_OK;
    } else {
    hpplite_internal_open_begin();
    rc = sqlite3_open_v2(zFile, &adb, SQLITE_OPEN_READWRITE, NULL);
    hpplite_internal_open_end();
    if (rc != SQLITE_OK) { if (adb) sqlite3_close(adb); hpplite_pagebatch_free(b); return rc; }
    sqlite3_busy_timeout(adb, 5000);
    rc = sqlite3_exec(adb, "BEGIN EXCLUSIVE", NULL, NULL, NULL);
    if (rc == SQLITE_OK) rc = sqlite3_file_control(adb, "main", SQLITE_FCNTL_FILE_POINTER, &pf);
    }
    page = sqlite3_malloc64((sqlite3_uint64)b->pageSize);
    if (rc == SQLITE_OK && (!pf || !pf->pMethods || !page)) rc = SQLITE_ERROR;
    /* read by name past the anchor (#424): what this commit writes over is kept, from its first piece. A commit
    ** before it that its sequencer never finished stays as it is, and so does one whose first pieces were not read
    ** by name: taken back to its middle the file would be no height's state either */
    if (node->undoOn && (!node->undoArmed || b->piece <= 1)) node_undo_end(node);
    if (node->undoArmed && !node->snapApply && (node->undoOn || b->piece <= 1)) {
        undo = sqlite3_malloc64(4 + (sqlite3_uint64)b->pageSize);
        if (rc == SQLITE_OK && !undo) rc = SQLITE_NOMEM;
        if (rc == SQLITE_OK && !node->undoOn) rc = node_undo_begin(node, pf);
    }
    if (rc == SQLITE_OK) {
        /* this file's change counter, before anything is written: the one written at the end is past it (#384) */
        unsigned char c[4];
        if (pf->pMethods->xRead(pf, c, 4, 24) == SQLITE_OK) counter = ((unsigned)c[0] << 24) | ((unsigned)c[1] << 16) | ((unsigned)c[2] << 8) | c[3];
    }
    for (i = 0; rc == SQLITE_OK && i < b->nPages; i++) {
        unsigned rPgno = 0, rFlags = 0, k;
        const unsigned char *rBody = NULL;
        sqlite3_int64 off;
        if (src->xNext(src, &rPgno, &rFlags, &rBody) != 1) { rc = SQLITE_CORRUPT; break; }
        if (node->snapApply && (rFlags != HPPLITE_PAGE_FULL || rPgno > b->commitSize)) { rc = SQLITE_CORRUPT; break; }   /* a snapshot's pages are whole, and in the file */
        off = (sqlite3_int64)(rPgno - 1) * (sqlite3_int64)b->pageSize;
        if (rFlags & HPPLITE_PAGE_DIFF) {
            rc = pf->pMethods->xRead(pf, page, (int)b->pageSize, off);
            if (rc == SQLITE_IOERR_SHORT_READ) rc = SQLITE_OK;          /* a diff onto a page the file does not have yet reads as zeros */
            if (rc != SQLITE_OK) break;
            for (k = 0; k < b->pageSize; k++) page[k] ^= rBody[k];
        } else memcpy(page, rBody, b->pageSize);
        if (rPgno == 1) page[18] = page[19] = 1;
        rc = node_undo_keep(node, pf, rPgno, b->pageSize, undo);
        if (rc == SQLITE_OK) rc = pf->pMethods->xWrite(pf, page, (int)b->pageSize, off);
        if (rc == SQLITE_OK) rc = hpplite_pagemode_applied(node->pm, rPgno, page);
#ifdef HPPLITE_TEST_HOOKS
        if (rc == SQLITE_OK && i + 1 == (b->nPages + 1) / 2) {
            /* the crash harness: dead with half the pages of batch HPPLITE_TEST_CRASH_HEIGHT (any batch, where it is not set) in the file (#425) */
            const char *zh = getenv("HPPLITE_TEST_CRASH_HEIGHT");
            if (!zh || strtoull(zh, NULL, 10) == batch->height) test_crash_point("mid_apply");
        }
#endif
    }
    if (rc == SQLITE_OK) {
        /* page 1 as the file has it, rollback-journal mode, its change counter moved past the one this file had
        ** - not past the batch's (#384): a connection that read the file before, this node's own among them, would
        ** take its cached pages for current where the two counters met, and the node's switch back to WAL, which
        ** writes page 1, put the old page 1 over the one applied (a restored file under the history's pages) */
        rc = node_undo_keep(node, pf, 1, b->pageSize, undo);
        if (rc == SQLITE_OK) rc = pf->pMethods->xRead(pf, page, (int)b->pageSize, 0);
        if (rc == SQLITE_OK) {
            counter++;
            page[24] = (unsigned char)(counter >> 24); page[25] = (unsigned char)(counter >> 16); page[26] = (unsigned char)(counter >> 8); page[27] = (unsigned char)counter;
            memcpy(page + 92, page + 24, 4);
            page[18] = page[19] = 1;
            rc = pf->pMethods->xWrite(pf, page, (int)b->pageSize, 0);
            if (rc == SQLITE_OK) rc = hpplite_pagemode_applied(node->pm, 1, page);
        }
    }
    if (rc == SQLITE_OK && node->undoOn) {
        /* the pages the commit cuts off */
        sqlite3_int64 size = 0;
        unsigned pg, last;
        rc = pf->pMethods->xFileSize(pf, &size);
        last = (unsigned)(size / (sqlite3_int64)b->pageSize);
        for (pg = b->commitSize + 1; rc == SQLITE_OK && pg <= last; pg++)
            if (pg != hpplite_lock_page((int)b->pageSize)) rc = node_undo_keep(node, pf, pg, b->pageSize, undo);
    }
    if (rc == SQLITE_OK) rc = pf->pMethods->xTruncate(pf, (sqlite3_int64)b->commitSize * (sqlite3_int64)b->pageSize);
    if (rc == SQLITE_OK) rc = hpplite_pagemode_applied_size(node->pm, b->commitSize);
    if (rc == SQLITE_OK) rc = pf->pMethods->xSync(pf, SQLITE_SYNC_NORMAL);
    /* a piece with more after it carries the whole commit's root: checked at the last piece (#152) */
    if (rc == SQLITE_OK && !b->bMore) { hpplite_pagemode_root(node->pm, root); differs = memcmp(root, b->root, 32) != 0; }
    if (node->undoOn) {
        /* not this history's, or not written: taken back while the lock is held (#424) */
        if ((rc != SQLITE_OK || differs) && pf && pf->pMethods) urc = undo ? node_undo_back(node, pf, b->pageSize, undo) : SQLITE_NOMEM;
        if (rc != SQLITE_OK || !b->bMore) node_undo_end(node);
    }
    if (rc == SQLITE_OK && b->bMore) {
        /* a piece with more after it: the lock stays until the last, so no
        ** reader of this replica sees half a commit */
        node->pieceDb = adb; node->piecePf = pf;
    } else {
        sqlite3_exec(adb, "ROLLBACK", NULL, NULL, NULL);          /* nothing of SQLite's to commit; the lock goes */
        sqlite3_close(adb);
        node->pieceDb = NULL; node->piecePf = NULL;
    }
    sqlite3_free(page);
    sqlite3_free(undo);
    if (urc != SQLITE_OK) {
        hpplite_error(node->ctx, "batch %llu does not apply and what it wrote could not be taken back (rc=%d): the file is not the state at any height. Rebuild it from the history on an empty file", (unsigned long long)batch->height, urc);
        node->state = HPPLITE_STATE_ERROR;
    }
    /* the first of the history onto this file: whatever this node's connection read of the file before was another
    ** file's (a restored copy the application held at the open), and a schema cookie equal in both - two files with
    ** one CREATE each - would keep that schema on the connection (#384). Once the lock has gone: between the pieces
    ** of a commit it is held, and the connection would wait on it */
    if (fresh && !node->pieceDb) hppliteInternalExec(node->ctx, node->db, "PRAGMA writable_schema=RESET");
    if (rc != SQLITE_OK) { hpplite_pagebatch_free(b); if (urc == SQLITE_OK) hpplite_error(node->ctx, "batch %llu: its pages could not be written (rc=%d)", (unsigned long long)batch->height, rc); return rc; }
    if (!b->bMore) node->ctx->nRootsCompared++;
    if (differs) {
        node->ctx->nRootMismatches++;
        if (urc == SQLITE_OK) {
            char hr[65], hb[65];
            hpplite_bytes_to_hex(root, 32, hr); hpplite_bytes_to_hex(b->root, 32, hb);
            hpplite_error(node->ctx, "batch %llu: the root after applying it differs from the posted one (applied 0x%.16s.., posted 0x%.16s..)",
                          (unsigned long long)batch->height, hr, hb);
        }
        hpplite_pagebatch_free(b);
        return SQLITE_MISMATCH;
    }
    node->ctx->rootCmpHeight = batch->height;          /* for the verifier: compared with the on-chain checkpoint (#5) */
    memcpy(node->ctx->rootCmp, b->root, 32);
    if (node->snapApply) { if (!b->bMore) rc = hppliteSetMetaAt(node->ctx, batch->height, node->snapBlock, node->snapChain, b->root); }   /* a snapshot: the bookkeeping at its height (#222), once its last part is in (#450) */
    else rc = hppliteAdvanceMetaPages(node->ctx, batch->height, batch->pPosted, batch->nPosted, b->root, b->bMore);   /* the posted bytes: the chain hash (#33) */
    hpplite_pagebatch_free(b);
    return rc;
}

/* The sequencer finds its own page batch on the chain, not finalized here (a
** commit that failed, a crash): the same commits, still queued, build the
** same pages; the roots must agree, then the chain's bytes are the posted copy */
static int node_adopt_pages(HppliteNode *node, const HppliteBatch *batch) {
    HpplitePageBatch *b = hpplite_pagebatch_decode(batch->pPagesRaw, batch->nPagesRaw);
    unsigned char *bytes = NULL, root[32];
    size_t len = 0;
    int more = 0, rc;
    if (!b) return SQLITE_CORRUPT;
    if (!node->pm || b->lastCommit < b->firstCommit) { hpplite_pagebatch_free(b); return SQLITE_MISMATCH; }
    if (node->ctx->inflightHeight == batch->height && memcmp(node->ctx->inflightRoot, b->root, 32) == 0) {
        /* the sidecar says this node posted it and died before finalizing: the
        ** file is at or past it (it is where the pages came from), so it is taken
        ** as posted; whatever the file holds beyond it, the first flush sees in
        ** the root and ships the file whole again. The queue, if the process is
        ** the same, holds the commits it was built from: settled too. */
        rc = hppliteAdvanceMetaPages(node->ctx, batch->height, batch->pPosted, batch->nPosted, b->root, b->bMore);
        if (rc == SQLITE_OK && hpplite_pagemode_pending(node->pm) > 0) {
            unsigned char r2[32]; int more2 = 0; unsigned char *bytes2 = NULL; size_t len2 = 0;
            if (hpplite_pagemode_build_n(node->pm, (unsigned)(b->lastCommit - b->firstCommit + 1), b->piece ? b->nPages : 0, &bytes2, &len2, r2, &more2) == SQLITE_OK) {
                if (memcmp(r2, b->root, 32) == 0) hpplite_pagemode_finalized(node->pm); else hpplite_pagemode_failed(node->pm);
                sqlite3_free(bytes2);
            }
        }
        hpplite_pagebatch_free(b);
        return rc;
    }
    if (node_adopting(node)) {
        /* adopt=on (#380): the file is what its owner says the state is. The batch moves the bookkeeping - the
        ** height, the chain hash, its root - and the file is left; once the history is read its root is not the
        ** file's, and the file goes whole as the next height. What the application commits meanwhile is captured and
        ** follows it */
        rc = hppliteAdvanceMetaPages(node->ctx, batch->height, batch->pPosted, batch->nPosted, b->root, b->bMore);
        hpplite_pagebatch_free(b);
        return rc;
    }
    if (hpplite_pagemode_captured(node->pm) == 0) {
        /* nothing of this node's own was captured: it is behind the chain (a
        ** fresh file, a file resumed elsewhere), whatever the file as opened
        ** holds; the batch is applied, as a replica would, and the file as
        ** opened (queued whole in case it was ahead) is dropped: the chain
        ** rebuilds it */
        if (node->config.adopt && !node->adoptNotSaid && node->ctx->blockHeight > 1 && !node->config.verifyOnly && !node->follower && node->lockFd >= 0) {
            /* adopt=on was given and the file has its bookkeeping (#398): it is not adopted, and nothing said so */
            const char *zFile = sqlite3_db_filename(node->db, "main");
            node->adoptNotSaid = 1;
            fprintf(stderr, "hpplite: %s is not adopted (adopt=on): it has its bookkeeping beside it (%s-hpplite.db, at height %llu), and the history past that height is applied to the file. For the file to be the state, start it with adopt=on and without that bookkeeping\n",
                    zFile, zFile, (unsigned long long)(node->ctx->blockHeight - 1));
        }
        hpplite_pagemode_discard(node->pm);
        hpplite_pagebatch_free(b);
        return node_apply_pages(node, batch);
    }
    rc = hpplite_pagemode_build_n(node->pm, (unsigned)(b->lastCommit - b->firstCommit + 1), b->piece ? b->nPages : 0, &bytes, &len, root, &more);
    if (rc != SQLITE_OK) { hpplite_pagebatch_free(b); return rc == SQLITE_DONE ? SQLITE_MISMATCH : rc; }
    if (memcmp(root, b->root, 32) != 0) {
        hpplite_pagemode_failed(node->pm);
        sqlite3_free(bytes); hpplite_pagebatch_free(b);
        hpplite_error(node->ctx, "page batch %llu on the chain is not what this node would post (a fork?)", (unsigned long long)batch->height);
        return SQLITE_MISMATCH;
    }
    rc = hppliteAdvanceMetaPages(node->ctx, batch->height, batch->pPosted, batch->nPosted, b->root, b->bMore);
    if (rc == SQLITE_OK) hpplite_pagemode_finalized(node->pm); else hpplite_pagemode_failed(node->pm);
    sqlite3_free(bytes); hpplite_pagebatch_free(b);
    return rc;
}


/*
** ============================================================================
** Ranges (#164): the store holds the batches, the chain one commitment per
** anchor interval. A sequencer with a store on a chain that takes ranges
** (DA v3) does not commit each batch: the batch is finalized once the store
** has it (a row in _hpplite_unanchored), and the anchor, on its own timer,
** at close, or on hpplite_anchor(), writes a manifest naming every batch
** since the last anchor to the store and commits the range: the chain hash
** after it, the state root (the anchor is the checkpoint), the manifest's
** digest, the store's receipt. A replica reaching a height inside a range
** fetches the manifest by the digest's CID, checks that it folds to the
** anchored chain hash, and the batch by the manifest's reference.
** ============================================================================
*/

/* a sequencer whose batches go to a store on a chain with ranges */
static int node_ranges(HppliteNode *node) {
    return node && node->store && node->l1 && !node->config.verifyOnly && hpplite_l1_has_ranges(node->l1);
}

/* the commitment of the batch being flushed, kept for the finalize's row */
static void node_anchor_row(HppliteNode *node, const unsigned char hash[32], const char *zRef, const uint8_t *receipt, size_t nReceipt, uint64_t timeMs, size_t bytes) {
    free(node->zAnchorRef);
    node->zAnchorRef = strdup(zRef);
    memcpy(node->anchorRow.hash, hash, 32);
    node->anchorRow.timeMs = timeMs;
    node->anchorRow.bytes = bytes;
    node->anchorRow.zRef = node->zAnchorRef;
    node->anchorRow.receipt = NULL;
    node->anchorRow.nReceipt = 0;
    if (receipt && nReceipt && nReceipt <= sizeof node->anchorReceipt) {
        memcpy(node->anchorReceipt, receipt, nReceipt);
        node->anchorRow.receipt = node->anchorReceipt;
        node->anchorRow.nReceipt = nReceipt;
    }
}

/* The store's bucket is the rollup's (hpplite-store/2, #214): named by the DA address, bound and
** given the funding wallet's permit (HPPLITE_STORE_PERMIT) at the first write, once the addresses are known. */
static void node_store_bucket(HppliteNode *node) {
    char c[43], d[43];
    const char *zDa;
    unsigned char da[20];
    /* whatever the store speaks (#244): whether it keeps buckets is learnt from its /status, which a store down
    ** at open has not answered yet; the address is only recorded, a store that keeps no buckets ignores it */
    if (node->storeBucketSet || !node->store) return;
    if (!node->l1 || hpplite_l1_get_addresses(node->l1, c, d) != 0) return;
    zDa = d[0] ? d : c;
    if (strlen(zDa) != 42 || hpplite_hex_to_bytes(zDa + 2, da, 20) != 20) return;
    hpplite_store_set_bucket(node->store, da, node->config.storePermit);
    node->storeBucketSet = 1;
}

/* The batch under its rollup's name at the store (#165): the bytes with the sequencer's
** signature, so a reader finds it by height before the anchor. Best effort: a store that
** takes no names, or refuses, is said once; the hard tier does not depend on it. */
/* The batch under its name: 1 written, 0 not attempted (no addresses, no key to sign with), -1 the store refused it */
static int node_name_batch(HppliteNode *node, uint64_t height, const uint8_t *payload, size_t payloadLen) {
    char c[43], d[43], name[80];
    unsigned char da[20];
    uint8_t sig[65];
    const char *zDa;
    uint64_t chainId;
    if (!node->store || !node->l1 || hpplite_l1_get_addresses(node->l1, c, d) != 0) return 0;
    zDa = d[0] ? d : c;
    if (strlen(zDa) != 42 || hpplite_hex_to_bytes(zDa + 2, da, 20) != 20) return 0;
    chainId = hpplite_l1_chain_id(node->l1);
    if (!chainId) chainId = hpplite_l1_default_chain_id();          /* a backend on no chain (the mock): the signing domain still needs one */
    if (hpplite_store_sign_batch(node->store, da, chainId, node->instanceId, height, payload, payloadLen, sig) != 0) return 0;   /* no raw key here: the content put stands alone */
    snprintf(name, sizeof name, "%.40s-%llu", zDa + 2, (unsigned long long)height);
    { char *p; for (p = name; *p && *p != '-'; p++) if (*p >= 'A' && *p <= 'F') *p = (char)(*p - 'A' + 'a'); }
    return hpplite_store_put_named(node->store, name, node->instanceId, payload, payloadLen, sig) == 0 ? 1 : -1;
}

/* how many batches above the chain's height the store holds (rows of _hpplite_unanchored) */
static uint64_t node_unanchored_above(HppliteNode *node, uint64_t lastBatch) {
    sqlite3_stmt *q = NULL;
    uint64_t n = 0;
    int saved;
    if (!node->ctx || !node->ctx->bkDb) return 0;
    saved = hppliteBkEnter(node->ctx);
    if (sqlite3_prepare_v2(node->ctx->bkDb, "SELECT count(*) FROM _hpplite_unanchored WHERE height > ?1", -1, &q, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(q, 1, (sqlite3_int64)lastBatch);
        if (sqlite3_step(q) == SQLITE_ROW) n = (uint64_t)sqlite3_column_int64(q, 0);
    }
    sqlite3_finalize(q);
    hppliteBkLeave(node->ctx, saved);
    return n;
}

static void hex32(const unsigned char *b, char out[67]) { out[0] = '0'; out[1] = 'x'; hpplite_bytes_to_hex(b, 32, out + 2); }

/* The manifest the range commitment ending at `height` names, fetched by its digest's CID and checked against it; NULL: none */
static cJSON *node_range_manifest_on(HppliteNode *node, HppliteL1 *l1, uint64_t height) {
    HppliteRange r;
    char cid[64];
    uint8_t *text;
    size_t n = 0;
    cJSON *m = NULL;
    memset(&r, 0, sizeof r);
    if (!node->store || !l1 || height == 0 || hpplite_l1_get_range(l1, height, &r) != 0) return NULL;
    hpplite_store_cid_from_sha256(r.manifestDigest, cid);
    text = node_store_get_checked(node, cid, r.manifestDigest, &n);
    if (text) m = cJSON_ParseWithLength((const char *)text, n);
    free(text);
    hpplite_l1_range_clear(&r);
    return m;
}

/* a snapshot's index (#221) by its CID, checked against the sha-256 the manifest names; parsed, or NULL */
static cJSON *node_snapshot_index(HppliteNode *node, const char *zIndex, const unsigned char sha[32]) {
    size_t n = 0;
    uint8_t *text = node_store_get_checked(node, zIndex, sha, &n);
    cJSON *ix = text ? cJSON_ParseWithLength((const char *)text, n) : NULL;
    free(text);
    return ix;
}

static cJSON *node_range_manifest(HppliteNode *node, uint64_t height) { return node_range_manifest_on(node, node->l1, height); }

/* a 32-byte hex field of a manifest or index (#240): a string, 0x and 64 hex digits (or the 64 alone); never read
** past a short one */
static int json_hex32(const cJSON *j, unsigned char out[32]) {
    return cJSON_IsString(j) && j->valuestring && hpplite_hex_to_bytes(j->valuestring, out, 32) == 32;
}

/* a snapshot a manifest names - "snapshot" the latest, "earliest" the oldest still kept (#257): 0 and its height, -1 none */
static int node_manifest_snapshot_key(const cJSON *m, const char *zKey, uint64_t *pHeight, char zIndex[64], int64_t *pAt, unsigned char sha[32]) {
    const cJSON *sn = m ? cJSON_GetObjectItemCaseSensitive(m, zKey) : NULL;
    const cJSON *h = sn ? cJSON_GetObjectItemCaseSensitive(sn, "height") : NULL;
    const cJSON *ix = sn ? cJSON_GetObjectItemCaseSensitive(sn, "index") : NULL;
    const cJSON *at = sn ? cJSON_GetObjectItemCaseSensitive(sn, "at") : NULL;
    const cJSON *sh = sn ? cJSON_GetObjectItemCaseSensitive(sn, "sha256") : NULL;
    if (!cJSON_IsNumber(h) || h->valuedouble < 1 || !cJSON_IsString(ix) || strlen(ix->valuestring) >= 64
        || !json_hex32(sh, sha)) return -1;
    *pHeight = (uint64_t)h->valuedouble;
    snprintf(zIndex, 64, "%s", ix->valuestring);
    if (pAt) *pAt = cJSON_IsNumber(at) ? (int64_t)at->valuedouble : 0;
    return 0;
}
static int node_manifest_snapshot(const cJSON *m, uint64_t *pHeight, char zIndex[64], int64_t *pAt, unsigned char sha[32]) {
    return node_manifest_snapshot_key(m, "snapshot", pHeight, zIndex, pAt, sha);
}

/* The older snapshots still kept (#223): the sequencer's own list, oldest first, in the sidecar's _hpplite_snapshots
** (#257) - a restart on this file has it; the manifest names only the latest and the oldest. */
static int node_earlier_push(HppliteNode *node, uint64_t height, const char *zIndex, const unsigned char sha[32], int64_t at, uint64_t base) {
    HppliteSnapRef *e;
    if (node->nEarlier == node->nEarlierAlloc) {
        int n = node->nEarlierAlloc ? node->nEarlierAlloc * 2 : 8;
        HppliteSnapRef *a = realloc(node->aEarlier, (size_t)n * sizeof *a);
        if (!a) return -1;
        node->aEarlier = a;
        node->nEarlierAlloc = n;
    }
    e = &node->aEarlier[node->nEarlier++];
    e->height = height;
    snprintf(e->index, sizeof e->index, "%s", zIndex);
    memcpy(e->sha, sha, 32);
    e->at = at;
    e->base = base;
    return 0;
}
/* the list from the sidecar, oldest first; entries below `floor` are gone from the store (a prune this file did not
** record: the chain's manifest, which names the oldest kept, is right about it) */
static void node_snapshots_load(HppliteNode *node, uint64_t floor) {
    sqlite3_stmt *q = NULL;
    node->nEarlier = 0;
    if (!node->ctx || !node->ctx->bkDb) return;
    if (sqlite3_prepare_v2(node->ctx->bkDb, "SELECT height, idx, sha, at, CASE base WHEN 0 THEN height ELSE base END FROM _hpplite_snapshots WHERE height >= ?1 ORDER BY height", -1, &q, NULL) != SQLITE_OK) return;
    sqlite3_bind_int64(q, 1, (sqlite3_int64)floor);
    while (sqlite3_step(q) == SQLITE_ROW) {
        const char *ix = (const char *)sqlite3_column_text(q, 1);
        if (ix && sqlite3_column_bytes(q, 2) == 32 && strlen(ix) < 64)
            node_earlier_push(node, (uint64_t)sqlite3_column_int64(q, 0), ix, sqlite3_column_blob(q, 2), sqlite3_column_int64(q, 3), (uint64_t)sqlite3_column_int64(q, 4));
    }
    sqlite3_finalize(q);
}
static void node_snapshots_save(HppliteNode *node) {
    sqlite3_stmt *q = NULL;
    int i;
    if (!node->ctx || !node->ctx->bkDb) return;
    sqlite3_exec(node->ctx->bkDb, "DELETE FROM _hpplite_snapshots", NULL, NULL, NULL);
    if (sqlite3_prepare_v2(node->ctx->bkDb, "INSERT INTO _hpplite_snapshots(height, idx, sha, at, base) VALUES(?1, ?2, ?3, ?4, ?5)", -1, &q, NULL) != SQLITE_OK) return;
    for (i = 0; i < node->nEarlier; i++) {
        sqlite3_bind_int64(q, 1, (sqlite3_int64)node->aEarlier[i].height);
        sqlite3_bind_text(q, 2, node->aEarlier[i].index, -1, SQLITE_STATIC);
        sqlite3_bind_blob(q, 3, node->aEarlier[i].sha, 32, SQLITE_STATIC);
        sqlite3_bind_int64(q, 4, (sqlite3_int64)node->aEarlier[i].at);
        sqlite3_bind_int64(q, 5, (sqlite3_int64)node->aEarlier[i].base);
        sqlite3_step(q);
        sqlite3_reset(q);
    }
    sqlite3_finalize(q);
}

#define HPPLITE_SNAPSHOT_CHUNK (8u << 20)     /* well under a store's size limit (16 MiB on Sepolia) */

/* bytes compressed (at this deflate level) and sealed as a batch at `height` is - the same recipients, its own
** data key - or framed plain without a key (#221); malloc'd, NULL on failure */
static uint8_t *node_seal_at(HppliteNode *node, uint64_t height, const uint8_t *in, size_t len, int level, size_t *pLen) {
    const uint8_t *payload = in;
    size_t payloadLen = len;
    uint8_t *packed = NULL, *out = NULL;
    uint8_t encoding = HPPLITE_ENCODING_NONE;
    if (!node->config.noCompress) {
        size_t n = 0;
        uint8_t *c = hpplite_deflate_level(payload, payloadLen, level, &n);
        if (c && n + HPPLITE_PLAIN_MAGIC_LEN < payloadLen) { packed = c; payload = c; payloadLen = n; encoding = HPPLITE_ENCODING_DEFLATE; } else free(c);
    }
    if (node->cipher && node->config.hasPrivkey && node_recipients(node, NULL) > 1) {
        uint8_t *aTo = NULL, dek[32];
        int nTo = node_recipients(node, &aTo);
        hpplite_random_bytes(dek, 32);                  /* its own data key: a batch series' is not disturbed */
        if (aTo && nTo > 1) out = hpplite_envelope_seal_pk(node->cipher, dek, aTo, nTo, height, encoding, payload, payloadLen, &payloadLen);
        free(aTo);
    } else if (node->cipher) {
        out = hpplite_envelope_seal(node->cipher, node->encKey, height, encoding, payload, payloadLen, &payloadLen);
    } else {
        out = malloc((encoding == HPPLITE_ENCODING_DEFLATE ? HPPLITE_PLAIN_MAGIC_LEN : 0) + payloadLen);
        if (out && encoding == HPPLITE_ENCODING_DEFLATE) { memcpy(out, HPPLITE_PLAIN_MAGIC, HPPLITE_PLAIN_MAGIC_LEN); memcpy(out + HPPLITE_PLAIN_MAGIC_LEN, payload, payloadLen); payloadLen += HPPLITE_PLAIN_MAGIC_LEN; }
        else if (out) memcpy(out, payload, payloadLen);
    }
    free(packed);
    *pLen = out ? payloadLen : 0;
    return out;
}

/* A snapshot streamed to the store (#364): the image's bytes deflated, sealed and cut into chunks as they come, one
** chunk in memory at a time - the bytes node_seal_at would make of the whole, but always deflated (the stream cannot
** know in advance whether that is smaller; incompressible pages cost zlib's stored blocks, 0.03%) */
typedef struct SnapStream {
    HppliteNode *node;
    uint64_t height;
    uint8_t *chunk; size_t nChunk;      /* the chunk being filled, HPPLITE_SNAPSHOT_CHUNK bytes */
    cJSON *chunks;                      /* the index's chunks: each one's ref and sha-256 */
    uint64_t total;                     /* bytes put */
    HppliteSealStream *seal;            /* NULL: not sealed */
    HppliteDeflateStream *deflate;      /* NULL: not deflated */
} SnapStream;

static int snap_put_chunk(SnapStream *s) {
    char *zRef, hx[67];
    unsigned char d[32];
    cJSON *ch;
    if (s->nChunk == 0) return 0;
    zRef = hpplite_store_put_at_waiting(s->node->store, s->height, s->chunk, s->nChunk);
    if (!zRef) { hpplite_error(s->node->ctx, "snapshot at %llu: the store did not take a chunk: %s", (unsigned long long)s->height, hpplite_store_error(s->node->store)); return -1; }
    /* each chunk with its sha-256: a reader checks what any store serves */
    ch = cJSON_CreateObject();
    hpplite_store_sha256(s->chunk, s->nChunk, d);
    cJSON_AddStringToObject(ch, "ref", zRef);
    hex32(d, hx); cJSON_AddStringToObject(ch, "sha256", hx);
    cJSON_AddItemToArray(s->chunks, ch);
    sqlite3_free(zRef);
    s->total += s->nChunk; s->nChunk = 0;
    return 0;
}
/* the posted bytes, as they come: into chunks */
static int snap_emit(SnapStream *s, const uint8_t *p, size_t n) {
    while (n > 0) {
        size_t k = HPPLITE_SNAPSHOT_CHUNK - s->nChunk < n ? HPPLITE_SNAPSHOT_CHUNK - s->nChunk : n;
        memcpy(s->chunk + s->nChunk, p, k);
        s->nChunk += k; p += k; n -= k;
        if (s->nChunk == HPPLITE_SNAPSHOT_CHUNK && snap_put_chunk(s) != 0) return -1;
    }
    return 0;
}
/* the payload's bytes (deflated or not): sealed, then into chunks */
static int snap_payload(void *pArg, const uint8_t *p, size_t n) {
    SnapStream *s = pArg;
    uint8_t buf[16384];
    if (!s->seal) return snap_emit(s, p, n);
    while (n > 0) {
        size_t k = n < sizeof buf ? n : sizeof buf;
        hpplite_seal_stream_update(s->seal, p, buf, k);
        if (snap_emit(s, buf, k) != 0) return -1;
        p += k; n -= k;
    }
    return 0;
}
/* the image's bytes: deflated, or the payload as they are */
static int snap_image(void *pArg, const unsigned char *p, size_t n) {
    SnapStream *s = pArg;
    return s->deflate ? hpplite_deflate_stream_write(s->deflate, p, n) : snap_payload(s, p, n);
}

/* A rollup's name from its latest snapshot (#226): batch 1, which names it (#160), may be pruned (keep=, #223).
** The manifest the last anchor names, its snapshot's index, the sealed name object - each checked by its hash. */
static char *node_snapshot_name(HppliteNode *node, HppliteL1 *l1) {
    uint64_t last = 0, total = 0, h = 0;
    unsigned char latest[32], ixSha[32];
    char zIndex[64], *zName = NULL;
    int64_t at = 0;
    cJSON *m = NULL, *ix = NULL;
    uint8_t *bytes = NULL;
    size_t n = 0;
    const cJSON *nm, *ref, *sha;
    if (!node->store || !l1 || hpplite_l1_get_da_state(l1, &last, &total, latest) != 0 || last == 0) return NULL;
    m = node_range_manifest_on(node, l1, last);
    if (!m || node_manifest_snapshot(m, &h, zIndex, &at, ixSha) != 0) goto done;
    ix = node_snapshot_index(node, zIndex, ixSha);
    nm = ix ? cJSON_GetObjectItemCaseSensitive(ix, "name") : NULL;
    ref = nm ? cJSON_GetObjectItemCaseSensitive(nm, "ref") : NULL;
    sha = nm ? cJSON_GetObjectItemCaseSensitive(nm, "sha256") : NULL;
    if (!cJSON_IsString(ref) || !json_hex32(sha, latest)) goto done;
    bytes = node_store_get_checked(node, ref->valuestring, latest, &n);
    if (bytes) {
        HppliteBatch *b = node_decode_batch(node, h, bytes, n);
        if (b && b->zDbName) zName = sqlite3_mprintf("%s", b->zDbName);
        hpplite_batch_free(b);
    }
done:
    free(bytes);
    cJSON_Delete(ix); cJSON_Delete(m);
    return zName;
}

/*
** The full copy a snapshot is made on (#450), in <db>-hpplite-base: its index as the store has it, and the hash of each
** page it holds, so that the next snapshot is the pages whose hash is another now. Written once the chain has the
** anchor that names the full copy; what it says is used only for that one (node_base_load).
**   "HPBASE1\n", the index's length, the pages, the page size (4 bytes each, big-endian), the readers' hash (32),
**   the index, the page hashes (32 each), the sha-256 of all before it
*/
static int read_full(int fd, uint8_t *p, size_t n, uint64_t off);
#define BASE_MAGIC "HPBASE1\n"
#define BASE_HEAD (8 + 12 + 32)
typedef struct SnapBase {
    uint8_t *file;                      /* the file's bytes; aLeaf points into it */
    const unsigned char *aLeaf;
    unsigned nPages;
    cJSON *ix;                          /* the full copy's index */
} SnapBase;

/* who a snapshot is sealed to: a reader granted later does not open a full copy from before, so its hash is kept with it */
static int node_readers_hash(HppliteNode *node, unsigned char out[32]) {
    uint8_t *aTo = NULL;
    int n = node->cipher && node->config.hasPrivkey ? node_recipients(node, &aTo) : 0;
    SHA256_CTX c;
    unsigned char sealed = node->cipher != NULL;
    if (node->cipher && node->config.hasPrivkey && !aTo) return -1;
    hpplite_sha256_init(&c);
    hpplite_sha256_update(&c, &sealed, 1);
    if (n) hpplite_sha256_update(&c, aTo, (size_t)n * 33);
    hpplite_sha256_final(&c, out);
    free(aTo);
    return 0;
}
static char *node_base_path(HppliteNode *node, const char *zTail) {
    const char *zDb = sqlite3_db_filename(node->db, "main");
    return zDb && zDb[0] ? sqlite3_mprintf("%s-hpplite-base%s", zDb, zTail) : NULL;
}
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint32_t get32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }

/* the chain has the full copy made at node->snapFullHeight, and the page mode is still there. Not written: the next
** snapshot is a full copy again, no worse */
static void node_base_save(HppliteNode *node, const unsigned char root[32]) {
    unsigned char now[32];
    unsigned nPages = 0;
    const unsigned char *aLeaf = hpplite_pagemode_leaves(node->pm, &nPages);
    size_t nText = strlen(node->snapFull), at = 0, len = BASE_HEAD + nText + (size_t)nPages * 32 + 32;
    char *zTmp = node_base_path(node, "-tmp"), *zFile = node_base_path(node, "");
    uint8_t *b = malloc(len);
    int fd = -1, ok = 0;
    hpplite_pagemode_root(node->pm, now);
    if (zTmp && zFile && b && aLeaf && memcmp(now, root, 32) == 0) {
        memcpy(b, BASE_MAGIC, 8);
        put32(b + 8, (uint32_t)nText); put32(b + 12, nPages); put32(b + 16, (uint32_t)hpplite_pagemode_page_size(node->pm));
        if (node_readers_hash(node, b + 20) == 0) {
            memcpy(b + BASE_HEAD, node->snapFull, nText);
            memcpy(b + BASE_HEAD + nText, aLeaf, (size_t)nPages * 32);
            hpplite_sha256(b, len - 32, b + len - 32);
            fd = open(zTmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        }
        while (fd >= 0 && at < len) {
            ssize_t k = write(fd, b + at, len - at);
            if (k <= 0) break;
            at += (size_t)k;
        }
        ok = fd >= 0 && at == len && fsync(fd) == 0;
        if (fd >= 0 && close(fd) != 0) ok = 0;
        if (ok && rename(zTmp, zFile) != 0) ok = 0;
        if (!ok && fd >= 0) unlink(zTmp);
    }
    if (!ok) fprintf(stderr, "hpplite: snapshot at height %llu: its page hashes could not be kept beside the database: the next snapshot is a full copy again\n", (unsigned long long)node->snapFullHeight);
    free(b);
    sqlite3_free(zTmp); sqlite3_free(zFile);
}

static void node_base_free(SnapBase *b) { free(b->file); cJSON_Delete(b->ix); memset(b, 0, sizeof *b); }

/* The full copy the next snapshot may be made on (#450): the one the latest snapshot the chain names is made on, while
** this file knows its pages, today's readers open it and it is not old. 1 and *b, or 0: a full copy is due */
static int node_base_load(HppliteNode *node, SnapBase *b) {
    char *zFile;
    struct stat st;
    unsigned char h[32];
    const cJSON *jh, *jat;
    uint32_t nText;
    int fd, ok = 0;
    memset(b, 0, sizeof *b);
    if (!node->snapHeight || node->snapBase == HPPLITE_SNAP_BASE_UNKNOWN) return 0;
    zFile = node_base_path(node, "");
    fd = zFile ? open(zFile, O_RDONLY | O_CLOEXEC) : -1;
    sqlite3_free(zFile);
    if (fd < 0) return 0;
    if (fstat(fd, &st) == 0 && st.st_size >= BASE_HEAD + 32 && (b->file = malloc((size_t)st.st_size)) && read_full(fd, b->file, (size_t)st.st_size, 0) == 0) {
        size_t len = (size_t)st.st_size;
        nText = get32(b->file + 8); b->nPages = get32(b->file + 12);
        hpplite_sha256(b->file, len - 32, h);
        if (memcmp(b->file, BASE_MAGIC, 8) == 0 && memcmp(h, b->file + len - 32, 32) == 0 && len == (size_t)BASE_HEAD + nText + (size_t)b->nPages * 32 + 32
            && b->nPages > 0 && get32(b->file + 16) == (uint32_t)hpplite_pagemode_page_size(node->pm)
            && node_readers_hash(node, h) == 0 && memcmp(h, b->file + 20, 32) == 0) {
            b->aLeaf = b->file + BASE_HEAD + nText;
            hpplite_store_sha256(b->file + BASE_HEAD, nText, h);
            if (memcmp(h, node->snapBaseSha, 32) == 0) b->ix = cJSON_ParseWithLength((const char *)b->file + BASE_HEAD, nText);
        }
    }
    close(fd);
    jh = b->ix ? cJSON_GetObjectItemCaseSensitive(b->ix, "height") : NULL;
    jat = b->ix ? cJSON_GetObjectItemCaseSensitive(b->ix, "at") : NULL;
    if (cJSON_IsNumber(jh) && (uint64_t)jh->valuedouble == node->snapBase && cJSON_IsNumber(jat)
        && (int64_t)time(NULL) - (int64_t)jat->valuedouble < node->fullCopyAge) ok = 1;
    if (!ok) node_base_free(b);
    return ok;
}

/* The image - all of it, or on a base (#450) the pages that differ from it - deflated, sealed at `height` and put in
** chunks, which go to `chunks` with the bytes put. 0, or -1 */
static int node_snapshot_put(HppliteNode *node, uint64_t height, const SnapBase *base, uint64_t imgLen, cJSON *chunks, uint64_t *pBytes) {
    /* deflated unless compression is off or the image passes the form's 4-byte length */
    uint8_t encoding = !node->config.noCompress && imgLen <= 0xFFFFFFFFull ? HPPLITE_ENCODING_DEFLATE : HPPLITE_ENCODING_NONE;
    SnapStream ss;
    int rc = -1;
    memset(&ss, 0, sizeof ss);
    ss.node = node; ss.height = height; ss.chunks = chunks;
    ss.chunk = malloc(HPPLITE_SNAPSHOT_CHUNK);
    if (!ss.chunk) goto done;
    /* the envelope's header first - per recipient, one key - or the plain form's magic before deflated bytes */
    if (node->cipher && node->config.hasPrivkey && node_recipients(node, NULL) > 1) {
        uint8_t *aTo = NULL, dek[32], *hdr = NULL;
        size_t hl = 0;
        int nTo = node_recipients(node, &aTo);
        hpplite_random_bytes(dek, 32);                  /* its own data key, as node_seal_at's */
        if (aTo && nTo > 1) ss.seal = hpplite_seal_stream_new_pk(node->cipher, dek, aTo, nTo, height, encoding, &hdr, &hl);
        free(aTo);
        memset(dek, 0, sizeof dek);
        if (!ss.seal || snap_emit(&ss, hdr, hl) != 0) { free(hdr); goto done; }
        free(hdr);
    } else if (node->cipher) {
        uint8_t hdr[64];
        size_t hl = 0;
        ss.seal = hpplite_seal_stream_new(node->cipher, node->encKey, height, encoding, hdr, &hl);
        if (!ss.seal || snap_emit(&ss, hdr, hl) != 0) goto done;
    } else if (encoding == HPPLITE_ENCODING_DEFLATE) {
        if (snap_emit(&ss, (const uint8_t *)HPPLITE_PLAIN_MAGIC, HPPLITE_PLAIN_MAGIC_LEN) != 0) goto done;
    }
    if (encoding == HPPLITE_ENCODING_DEFLATE && !(ss.deflate = hpplite_deflate_stream_new(imgLen, 6, snap_payload, &ss))) goto done;
    if (hpplite_pagemode_image_stream(node->pm, base ? base->aLeaf : NULL, base ? base->nPages : 0, snap_image, &ss) != SQLITE_OK) goto done;
    if (ss.deflate) { int drc = hpplite_deflate_stream_finish(ss.deflate); ss.deflate = NULL; if (drc != 0) goto done; }
    if (ss.seal) {
        uint8_t tag[16];
        hpplite_seal_stream_final(ss.seal, tag); ss.seal = NULL;
        if (snap_emit(&ss, tag, node->cipher->tagLen) != 0) goto done;
    }
    if (snap_put_chunk(&ss) != 0) goto done;
    *pBytes = ss.total;
    rc = 0;
done:
    hpplite_deflate_stream_free(ss.deflate); hpplite_seal_stream_free(ss.seal); free(ss.chunk);
    return rc;
}

/*
** A snapshot (#221): the database as of `height` - the anchored height, the
** last batch finalized - from the page mode's images (exact by construction,
** no read of the live file), a page batch with every page full, compressed
** and sealed as a batch at that height is, to the same recipients. Its bytes
** go to the store in chunks (content puts at the height), then an index
** naming them with the height, the root, the chain hash and the block hash
** there; the anchor's manifest names the index. 0 made, -1 not (said once).
** With a full copy known (#450) only the pages that differ from it are put,
** and the index names two parts: that copy, by its own chunks, and these. A
** new full copy when they are half as many as its pages, or it is old.
*/
static int node_make_snapshot(HppliteNode *node, uint64_t height, const unsigned char root[32]) {
    HppliteCtx *ctx = node->ctx;
    unsigned char imgRoot[32];
    uint64_t imgLen = 0, bytes = 0;
    unsigned nPages = 0;
    SnapBase base;
    cJSON *ix = NULL, *chunks = NULL, *part;
    char *text = NULL, *zRef = NULL, hx[67];
    const char *why = NULL;
    int rc = -1, prc, on = 0;
    memset(&base, 0, sizeof base);
    if (!node->pm) why = "the rollup is not in page mode (capture=pages)";
    else if (ctx->blockHeight != height + 1 || ctx->openTxnId) why = "a commit is cut over batches at the anchored height";
    if (!why) {
        on = node_base_load(node, &base);
        prc = hpplite_pagemode_image_begin(node->pm, on ? base.aLeaf : NULL, base.nPages, &imgLen, &nPages, imgRoot);
        if (prc == SQLITE_OK && on && (uint64_t)nPages * 2 >= base.nPages) {
            on = 0;
            prc = hpplite_pagemode_image_begin(node->pm, NULL, 0, &imgLen, &nPages, imgRoot);
        }
        if (prc != SQLITE_OK) why = prc == SQLITE_BUSY ? "the whole file is still queued" : "the image could not be built";
    }
    if (!why && memcmp(imgRoot, root, 32) != 0) why = "the image's root is not the anchored one";
    if (why) {
        if (!node->warnedSnapshot) { fprintf(stderr, "hpplite: no snapshot at height %llu: %s\n", (unsigned long long)height, why); node->warnedSnapshot = 1; }
        node_base_free(&base);
        return -1;
    }
    ix = cJSON_CreateObject();
    cJSON_AddNumberToObject(ix, "v", on ? 2 : 1);
    cJSON_AddNumberToObject(ix, "height", (double)height);
    hex32(root, hx); cJSON_AddStringToObject(ix, "root", hx);
    hex32(ctx->chainHash, hx); cJSON_AddStringToObject(ix, "chain", hx);
    hex32(ctx->prevBlockHash, hx); cJSON_AddStringToObject(ix, "block", hx);
    cJSON_AddNumberToObject(ix, "at", (double)time(NULL));
    part = ix;
    if (on) {
        /* no chunks at the top: a reader from before parts refuses the index and replays, rather than take the
        ** changed pages for the whole */
        static const char *const aKey[] = { "height", "root", "chunks", "bytes" };
        cJSON *parts = cJSON_AddArrayToObject(ix, "parts"), *full = cJSON_CreateObject();
        size_t k;
        for (k = 0; k < sizeof aKey / sizeof aKey[0]; k++) cJSON_AddItemToObject(full, aKey[k], cJSON_DetachItemFromObjectCaseSensitive(base.ix, aKey[k]));
        hex32(node->snapBaseSha, hx); cJSON_AddStringToObject(full, "sha256", hx);
        cJSON_AddItemToArray(parts, full);
        part = cJSON_CreateObject();
        cJSON_AddNumberToObject(part, "height", (double)height);
        hex32(root, hx); cJSON_AddStringToObject(part, "root", hx);
        cJSON_AddItemToArray(parts, part);
    }
    chunks = cJSON_AddArrayToObject(part, "chunks");
    node_store_bucket(node);
    if (node_snapshot_put(node, height, on ? &base : NULL, imgLen, chunks, &bytes) != 0) goto done;
    cJSON_AddNumberToObject(part, "bytes", (double)bytes);
    if (ctx->zDbName && ctx->zDbName[0]) {
        /* the database's name (#160) as batch 1 carries it, sealed: a named rollup is found by it once
        ** batch 1 is pruned (#226) - a page batch with no pages, small to read for a lookup */
        HpplitePageBatch nb;
        unsigned char *nbytes;
        size_t nlen = 0, slen = 0;
        uint8_t *nsealed;
        memset(&nb, 0, sizeof nb);
        nb.pageSize = (unsigned)hpplite_pagemode_page_size(node->pm);
        memcpy(nb.root, root, 32);
        nb.zName = ctx->zDbName; nb.nName = (unsigned)strlen(ctx->zDbName);
        const char *zNameWhy = "the name could not be sealed";
        nbytes = hpplite_pagebatch_encode(&nb, &nlen);
        nsealed = nbytes ? node_seal_at(node, height, nbytes, nlen, 1, &slen) : NULL;
        sqlite3_free(nbytes);
        if (nsealed) {
            zNameWhy = hpplite_store_error(node->store);
            zRef = hpplite_store_put_at_waiting(node->store, height, nsealed, slen);
            if (zRef) {
                cJSON *nm = cJSON_AddObjectToObject(ix, "name");
                unsigned char d[32];
                hpplite_store_sha256(nsealed, slen, d);
                cJSON_AddStringToObject(nm, "ref", zRef);
                hex32(d, hx); cJSON_AddStringToObject(nm, "sha256", hx);
                sqlite3_free(zRef); zRef = NULL;
            }
            free(nsealed);
        }
        if (!cJSON_GetObjectItemCaseSensitive(ix, "name")) {
            /* without the name a pruned rollup could not be found by dbname= (#226), silently (#235): no snapshot
            ** this anchor; the next one tries again */
            hpplite_error(ctx, "snapshot at %llu: the store did not take its name: %s", (unsigned long long)height,
                          zNameWhy);
            goto done;
        }
    }
    text = cJSON_PrintUnformatted(ix);
    if (!text) goto done;
    zRef = hpplite_store_put_at_waiting(node->store, height, (const uint8_t *)text, strlen(text));
    if (!zRef || strlen(zRef) >= sizeof node->snapIndex) { hpplite_error(ctx, "snapshot at %llu: the store did not take its index: %s", (unsigned long long)height, hpplite_store_error(node->store)); goto done; }
    node->snapHeight = height;
    snprintf(node->snapIndex, sizeof node->snapIndex, "%s", zRef);
    hpplite_store_sha256((const uint8_t *)text, strlen(text), node->snapIndexSha);
    memcpy(node->snapRoot, root, 32);
    node->snapAt = (int64_t)time(NULL);
    node->snapBytes = bytes;
    if (!on) {
        node->snapBase = height;
        memcpy(node->snapBaseSha, node->snapIndexSha, 32);
        free(node->snapFull);
        node->snapFull = text; text = NULL;             /* cJSON's malloc: written beside the file once the chain has it */
        node->snapFullHeight = height;
    }
    node->snapLooked = 1;
    node->warnedSnapshot = 0;
    rc = 0;
done:
    /* what a snapshot that was not made leaves (#407): its chunks are content at the store, in no index */
    if (rc != 0 && cJSON_GetArraySize(chunks) > 0)
        fprintf(stderr, "hpplite: snapshot at %llu not made: %d of its chunks are at the store, named by no index, until a prune lets them go; the next anchor's snapshot begins from its first\n",
                (unsigned long long)height, cJSON_GetArraySize(chunks));
    node->storeBalanceOk = 0;
    sqlite3_free(zRef);
    free(text);
    cJSON_Delete(ix);
    node_base_free(&base);
    return rc;
}

/* The full copy the latest snapshot is made on (#450), from its index: itself, or the first of its parts. An index that
** cannot be read says nothing: the next snapshot is a full copy, and no prune is at this one */
static void node_snapshot_base(HppliteNode *node) {
    cJSON *ix = node->store ? node_snapshot_index(node, node->snapIndex, node->snapIndexSha) : NULL;
    const cJSON *parts = ix ? cJSON_GetObjectItemCaseSensitive(ix, "parts") : NULL, *p = parts ? cJSON_GetArrayItem(parts, 0) : NULL,
                *h = p ? cJSON_GetObjectItemCaseSensitive(p, "height") : NULL;
    node->snapBase = HPPLITE_SNAP_BASE_UNKNOWN;
    if (ix && !parts) { node->snapBase = node->snapHeight; memcpy(node->snapBaseSha, node->snapIndexSha, 32); }
    else if (cJSON_IsNumber(h) && h->valuedouble >= 1 && json_hex32(cJSON_GetObjectItemCaseSensitive(p, "sha256"), node->snapBaseSha)) node->snapBase = (uint64_t)h->valuedouble;
    cJSON_Delete(ix);
}

static void node_prune_plan(HppliteNode *node);

/* The snapshot this anchor's manifest names (#221): a new one when snapshot= says the last is old
** enough, else the latest an earlier anchor named (read once from that anchor's manifest) */
static void node_anchor_snapshot(HppliteNode *node, cJSON *m, uint64_t lastBatch, uint64_t to, const unsigned char root[32]) {
    cJSON *sn;
    if (!node->snapLooked) {
        cJSON *prev = NULL;
        if (lastBatch) {
            long st;
            if (node->store) hpplite_store_take_status(node->store);
            prev = node_range_manifest(node, lastBatch);
            st = node->store ? hpplite_store_take_status(node->store) : -1;
            if (!prev && (st == 0 || st >= 500)) {
                /* the store did not answer (#236): nothing is decided - taking "no snapshot known" would make a
                ** fresh one at the next anchor and drop the list; the next anchor reads again, this one names none */
                fprintf(stderr, "hpplite: snapshot: the previous anchor's manifest could not be read (%s); nothing decided until it can\n", hpplite_store_error(node->store));
                return;
            }
        }
        if (prev && node_manifest_snapshot(prev, &node->snapHeight, node->snapIndex, &node->snapAt, node->snapIndexSha) != 0) node->snapHeight = 0;
        if (prev && node->snapHeight) {
            /* keep= (#223): the older snapshots still kept - this file's list (#257), below the oldest the chain's
            ** manifest names nothing is kept; a fresh file (a sequencer rebuilt, #167) knows the oldest from the manifest
            ** and nothing between it and the latest: those go when the latest is pruned */
            uint64_t eh = 0; int64_t eat = 0; char eIndex[64]; unsigned char eSha[32];
            int named = node_manifest_snapshot_key(prev, "earliest", &eh, eIndex, &eat, eSha) == 0 && eh < node->snapHeight;
            node_snapshots_load(node, named ? eh : node->snapHeight);
            if (named && node->nEarlier == 0) {
                node_earlier_push(node, eh, eIndex, eSha, eat, HPPLITE_SNAP_BASE_UNKNOWN);    /* no prune at it: the ones between are made on it for all this file knows (#450) */
                fprintf(stderr, "hpplite: snapshots: this file's bookkeeping has none; the anchor's manifest names the oldest kept (%llu) and the latest (%llu) - "
                                "any between them are kept at the store until the latest is pruned\n", (unsigned long long)eh, (unsigned long long)node->snapHeight);
            }
        }
        cJSON_Delete(prev);
        if (node->snapHeight && (node->config.snapshotIntervalMs > 0 || node->config.keepSeconds > 0)) node_snapshot_base(node);
        node->snapLooked = 1;
    }
    /* the anchors come at their own spacing: one a moment before snapshot= is full makes it, or a multiple of anchor=
    ** would wait for the anchor after (#449): a tenth of snapshot= early, a minute at most */
    int64_t due = (int64_t)node->config.snapshotIntervalMs, early = due / 10 < 60000 ? due / 10 : 60000;
    if (due > 0 && (node->snapHeight == 0 || ((int64_t)time(NULL) - node->snapAt) * 1000 >= due - early)) {
        uint64_t ph = node->snapHeight, pBase = node->snapBase;
        char pIndex[64];
        unsigned char pSha[32];
        int64_t pAt = node->snapAt;
        int made;
        snprintf(pIndex, sizeof pIndex, "%s", node->snapIndex);
        memcpy(pSha, node->snapIndexSha, 32);
        if (node->spare.height == to && memcmp(node->spareRoot, root, 32) == 0 && (node->spare.base == to || node->spare.base == node->snapBase)) {
            /* the one made for the anchor the chain refused (#237): the same height and root, its bytes at the store */
            node->snapHeight = node->spare.height;
            snprintf(node->snapIndex, sizeof node->snapIndex, "%s", node->spare.index);
            memcpy(node->snapIndexSha, node->spare.sha, 32);
            memcpy(node->snapRoot, root, 32);
            node->snapAt = node->spare.at;
            node->snapBase = node->spare.base;
            if (node->spare.base == to) memcpy(node->snapBaseSha, node->spare.sha, 32);
            made = 0;
        } else made = node_make_snapshot(node, to, root);
        node->spare.height = 0;
        if (made == 0 && ph && node->config.keepSeconds > 0)
            node_earlier_push(node, ph, pIndex, pSha, pAt, pBase);    /* keep= (#223): the one it replaces stays kept until a prune passes it */
    }
    if (node->snapHeight == 0) return;
    node_prune_plan(node);                          /* keep= (#223): decided before the manifest, so it names only what is kept; sent once the chain accepts (#238) */
    sn = cJSON_AddObjectToObject(m, "snapshot");
    cJSON_AddNumberToObject(sn, "height", (double)node->snapHeight);
    cJSON_AddStringToObject(sn, "index", node->snapIndex);
    cJSON_AddNumberToObject(sn, "at", (double)node->snapAt);
    { char hx[67]; hex32(node->snapIndexSha, hx); cJSON_AddStringToObject(sn, "sha256", hx); }
    if (node->config.keepSeconds > 0 && node->nEarlier > 0) {
        /* the oldest snapshot still kept (#257): where a verifier starts when batch 1 is pruned (#224); the ones
        ** between it and the latest are the sequencer's own bookkeeping */
        cJSON *e = cJSON_AddObjectToObject(m, "earliest");
        char hx[67];
        cJSON_AddNumberToObject(e, "height", (double)node->aEarlier[0].height);
        cJSON_AddStringToObject(e, "index", node->aEarlier[0].index);
        cJSON_AddNumberToObject(e, "at", (double)node->aEarlier[0].at);
        hex32(node->aEarlier[0].sha, hx); cJSON_AddStringToObject(e, "sha256", hx);
    }
}

/*
** keep= (#223): at an anchor, the history behind the newest snapshot made at
** least `keep` ago is let go - the sequencer signs a Prune at its height, the
** store deletes the bucket's batches and older snapshots below it. Decided
** before the manifest is written, so it names only the snapshots kept; sent
** once the chain has accepted the anchor (#238: a refused anchor leaves the
** store as the manifest on chain describes it, and node_anchor restores the
** list). Only a snapshot an earlier anchor named qualifies (one made now is
** not that old). The state stays provable from that snapshot on; the
** commitments stay on chain. A Prune the store did not take is planned again
** at the next anchor (the list is already without what it lets go).
** Only at a full copy (#450): below a snapshot made on one, that one would go.
*/
static void node_prune_plan(HppliteNode *node) {
    int64_t cutoff;
    uint64_t p = 0;
    int i, k;
    node->prunePlanned = 0;
    if (node->config.keepSeconds <= 0 || !node->store || !node->snapHeight) return;
    cutoff = (int64_t)time(NULL) - node->config.keepSeconds;
    for (i = 0; i < node->nEarlier; i++) if (node->aEarlier[i].at <= cutoff && node->aEarlier[i].base == node->aEarlier[i].height && node->aEarlier[i].height > p) p = node->aEarlier[i].height;
    if (node->snapAt <= cutoff && node->snapBase == node->snapHeight && node->snapHeight > p) p = node->snapHeight;
    if (p <= node->prunedHeight) return;
    node->prunePlanned = p;
    for (i = 0, k = 0; i < node->nEarlier; i++) if (node->aEarlier[i].height >= p) node->aEarlier[k++] = node->aEarlier[i];
    node->nEarlier = k;
}

static void node_prune_send(HppliteNode *node) {
    uint64_t p = node->prunePlanned;
    node->prunePlanned = 0;
    if (!p || !node->store) return;
    if (hpplite_store_prune(node->store, p) != 0) {
        fprintf(stderr, "hpplite: keep=: the store did not prune below the snapshot at %llu: %s\n", (unsigned long long)p, hpplite_store_error(node->store));
        return;
    }
    node->prunedHeight = p;
}

/* bytes the store holds under zRef, checked against a sha-256 from an authenticated source (#222) */
static uint8_t *node_store_get_checked(HppliteNode *node, const char *zRef, const unsigned char want[32], size_t *pLen) {
    unsigned char got[32];
    uint8_t *data = hpplite_store_get(node->store, zRef, pLen);
    if (!data) return NULL;
    hpplite_store_sha256(data, *pLen, got);
    if (memcmp(got, want, 32) != 0) { free(data); *pLen = 0; return NULL; }
    return data;
}

/*
** A new replica starts from the latest snapshot (#222): the one the last
** anchor's manifest names, its index and chunks checked against the hashes
** that manifest and index carry, its root and chain hash against the range
** commitment ending at its height on the chain, its image's root against
** that root before anything is written; then written as the file, the
** bookkeeping at that height, and the sync goes on from the next batch.
** 1 started there; 0 not (from batch 1; why said when a snapshot was
** refused); -1 the file could not be written.
*/
/* A file written as bytes come */
#define PB_TAIL_MAX (40 + 255)                  /* a page batch's trailer and its longest name */
typedef struct SnapFile { int fd; uint64_t off; } SnapFile;
static int snap_file_out(void *pArg, const uint8_t *p, size_t n) {
    SnapFile *f = pArg;
    size_t put = 0;
    while (put < n) {
        ssize_t k = pwrite(f->fd, p + put, n - put, (off_t)(f->off + put));
        if (k <= 0) return -1;
        put += (size_t)k;
    }
    f->off += n;
    return 0;
}
/* a chunk as it comes: hashed and written at its place in the file */
typedef struct SnapChunk { SnapFile f; SHA256_CTX sha; int failed; } SnapChunk;
static int snap_chunk_out(void *pArg, const uint8_t *p, size_t n) {
    SnapChunk *c = pArg;
    hpplite_sha256_update(&c->sha, p, n);
    if (snap_file_out(&c->f, p, n) != 0) { c->failed = 1; return -1; }
    return 0;
}
static int read_full(int fd, uint8_t *p, size_t n, uint64_t off) {
    size_t got = 0;
    while (got < n) {
        ssize_t k = pread(fd, p + got, n - got, (off_t)(off + got));
        if (k <= 0) return -1;
        got += (size_t)k;
    }
    return 0;
}

/* A snapshot's posted bytes, kept in a file, opened into its image in another (#364: never whole in memory): the keys as
** node_decode_batch tries them, the tag checked over the whole before a byte of it is used, then opened and inflated as
** a stream. NULL, and *pImgLen the image's length; or why not */
static const char *node_snapshot_open_file(HppliteNode *node, uint64_t h, const char *zSealed, uint64_t len, const char *zImage, uint64_t *pImgLen) {
    int fd = open(zSealed, O_RDONLY | O_CLOEXEC), encoding = HPPLITE_ENCODING_NONE, foreign = 0, rc;
    uint8_t head[4096], tag[16], *buf = NULL;
    size_t avail = 0, headLen = 0, tagLen = 0, n;
    HppliteSealStream *mac = NULL, *dec = NULL;
    const HppliteCipher *scheme = NULL;
    HppliteInflateStream *inf = NULL;
    SnapFile out = { -1, 0 };
    uint64_t at, end = 0;
    const char *why = NULL;
    *pImgLen = 0;
    if (fd < 0) return "its chunks could not be read back";
    avail = len < sizeof head ? (size_t)len : sizeof head;
    if (read_full(fd, head, avail, 0) != 0) why = "its chunks could not be read back";
    else if (hpplite_envelope_is_pk(head, avail)) {
        /* sealed to readers' keys (#15): the wallet's key, then a viewing key */
        const uint8_t *aKey[2] = { node->config.hasPrivkey ? node->config.privkey : NULL, node->hasViewKey ? node->viewKey : NULL };
        int k;
        for (k = 0; k < 2 && !mac; k++) {
            if (!aKey[k]) continue;
            mac = hpplite_envelope_open_stream_pk(aKey[k], h, head, avail, len, &headLen, &encoding, &foreign);
            if (mac) dec = hpplite_envelope_open_stream_pk(aKey[k], h, head, avail, len, &headLen, &encoding, &foreign);
        }
        if (!mac || !dec) why = "it is sealed to readers this node's keys are not among";
        tagLen = 16;
    } else if (hpplite_envelope_is_sealed(head, avail)) {
        if (!node->hasEncKey) why = "it is encrypted and this node has no key";
        else {
            mac = hpplite_envelope_open_stream(node->encKey, h, head, avail, len, &headLen, &encoding, &scheme);
            dec = hpplite_envelope_open_stream(node->encKey, h, head, avail, len, &headLen, &encoding, &scheme);
            if (!mac || !dec) why = scheme ? "it does not open with this node's keys" : "an unknown encryption scheme";
        }
        tagLen = 16;
    } else if (node->cipher) why = "it is plaintext on an encrypting rollup";
    else if (hpplite_is_plain_compressed(head, avail)) { headLen = HPPLITE_PLAIN_MAGIC_LEN; encoding = HPPLITE_ENCODING_DEFLATE; }
    if (!why && len < headLen + tagLen) why = "it is too short";
    if (!why && encoding != HPPLITE_ENCODING_DEFLATE && encoding != HPPLITE_ENCODING_NONE) why = "it uses an encoding this version does not know";
    if (!why && !(buf = malloc(1 << 20))) why = "out of memory";
    end = len - tagLen;
    if (!why && mac) {
        /* the tag over the whole first: nothing is written from bytes it does not cover */
        for (at = headLen; !why && at < end; at += n) {
            n = end - at < (1u << 20) ? (size_t)(end - at) : (1u << 20);
            if (read_full(fd, buf, n, at) != 0) why = "its chunks could not be read back";
            else hpplite_open_stream_mac(mac, buf, n);
        }
        if (!why && read_full(fd, tag, 16, end) != 0) why = "its chunks could not be read back";
        rc = why ? -1 : hpplite_open_stream_final(mac, tag);
        if (why) hpplite_seal_stream_free(mac);
        mac = NULL;
        if (!why && rc != 0) why = "it does not open with this node's keys";
    }
    if (!why && (out.fd = open(zImage, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600)) < 0) why = "its image could not be written to disk";
    if (!why && encoding == HPPLITE_ENCODING_DEFLATE && !(inf = hpplite_inflate_stream_new(snap_file_out, &out))) why = "out of memory";
    for (at = headLen; !why && at < end; at += n) {
        n = end - at < (1u << 20) ? (size_t)(end - at) : (1u << 20);
        if (read_full(fd, buf, n, at) != 0) { why = "its chunks could not be read back"; break; }
        if (dec) hpplite_open_stream_update(dec, buf, buf, n);
        if ((inf ? hpplite_inflate_stream_write(inf, buf, n) : snap_file_out(&out, buf, n)) != 0) why = inf ? "its compressed bytes do not inflate" : "its image could not be written to disk";
    }
    if (inf) { rc = hpplite_inflate_stream_finish(inf); inf = NULL; if (!why && rc != 0) why = "its compressed bytes do not inflate"; }
    hpplite_seal_stream_free(mac);
    hpplite_seal_stream_free(dec);                         /* its tag was checked by the pass before */
    free(buf);
    close(fd);
    if (out.fd >= 0) { if (!why && fsync(out.fd) != 0) {} close(out.fd); }
    (void)foreign;
    *pImgLen = out.off;
    return why;
}

/* The newest snapshot at or before a verifier's stop (#391). A manifest names the latest snapshot of its anchor's
** time (and the oldest kept); the ones between are named by the manifests of the anchors of their time, and both a
** snapshot's height and the time it was made only grow from one anchor to the next. So the anchors are halved: the
** manifest of the range a height is inside names a snapshot at or before the stop - it or a later one is the answer -
** or one past it, or none (pruned below the oldest kept, or from before snapshot= was set: none below it either).
** A manifest the store does not give is taken as none: what is found is at or before the stop whatever was missed,
** and it is checked against the chain like any other. 0 and the snapshot, -1 none */
static int node_snapshot_before_stop(HppliteNode *node, uint64_t lastBatch, uint64_t *pHeight, char zIndex[64], int64_t *pAt, unsigned char sha[32]) {
    uint64_t lo = 1, hi = node->syncTo && node->syncTo < lastBatch ? node->syncTo : lastBatch;
    int found = -1;
    while (lo <= hi) {
        uint64_t mid = lo + (hi - lo) / 2, h = 0, from, to;
        int64_t at = 0;
        char ix[64], cid[64];
        unsigned char ixSha[32];
        HppliteRange r;
        uint8_t *text;
        size_t n = 0;
        cJSON *m = NULL;
        memset(&r, 0, sizeof r);
        if (hpplite_l1_get_range(node->l1, mid, &r) != 0 || r.fromHeight == 0 || r.fromHeight > mid || r.toHeight < mid) {
            hpplite_l1_range_clear(&r);
            lo = mid + 1;                                   /* a batch on the chain itself: no anchor here names a snapshot */
            continue;
        }
        from = r.fromHeight; to = r.toHeight;
        hpplite_store_cid_from_sha256(r.manifestDigest, cid);
        text = node_store_get_checked(node, cid, r.manifestDigest, &n);
        if (text) m = cJSON_ParseWithLength((const char *)text, n);
        free(text);
        hpplite_l1_range_clear(&r);
        if (m && node_manifest_snapshot(m, &h, ix, &at, ixSha) == 0 && h >= 2) {
            if ((node->syncTo && h > node->syncTo) || (node->syncAtMs && (uint64_t)at * 1000 > node->syncAtMs)) hi = from - 1;
            else {
                *pHeight = h; *pAt = at; snprintf(zIndex, 64, "%s", ix); memcpy(sha, ixSha, 32);
                found = 0;
                lo = to + 1;
            }
        } else lo = to + 1;
        cJSON_Delete(m);
    }
    return found;
}

/* A snapshot's part as it is read (#450): its image in a file beside the database, the batch it is */
#define SNAP_PARTS_MAX 64
typedef struct SnapPart {
    uint64_t height;                    /* what it is sealed at */
    unsigned char root[32];             /* the state's once it is applied */
    char *zImage;
    int fd;                             /* the image; -1 none */
    HpplitePageBatch *pb;
    size_t recOff;
} SnapPart;
static void snap_part_free(SnapPart *p) {
    hpplite_pagebatch_free(p->pb);
    if (p->fd >= 0) close(p->fd);
    if (p->zImage) { unlink(p->zImage); sqlite3_free(p->zImage); }
    p->pb = NULL; p->fd = -1; p->zImage = NULL;
}

/* Part i of n fetched and opened: jp names its chunks and bytes, p its height and root. NULL, or why not */
static const char *node_snapshot_part(HppliteNode *node, const cJSON *jp, int i, int n, SnapPart *p) {
    const char *zDb = sqlite3_db_filename(node->db, "main"), *why = NULL;
    const cJSON *chunks = cJSON_GetObjectItemCaseSensitive(jp, "chunks"), *jn = cJSON_GetObjectItemCaseSensitive(jp, "bytes"), *c;
    char *zSealed;
    size_t total = 0, got = 0, nHead, nTail;
    uint64_t imgLen = 0;
    uint8_t head[64], tail[PB_TAIL_MAX];
    int fd;
    if (!cJSON_IsArray(chunks) || !cJSON_IsNumber(jn)) return "its index is malformed";
    /* the chunks to a file beside the database, one in memory at a time (#364), each checked by its sha-256 */
    zSealed = sqlite3_mprintf("%s-hpplite-snapshot", zDb);
    p->zImage = i ? sqlite3_mprintf("%s-hpplite-image-%d", zDb, i + 1) : sqlite3_mprintf("%s-hpplite-image", zDb);
    fd = zSealed && p->zImage ? open(zSealed, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600) : -1;
    if (fd < 0) why = "its chunks could not be kept on disk";
    cJSON_ArrayForEach(c, chunks) {
        const cJSON *ref = cJSON_GetObjectItemCaseSensitive(c, "ref"), *sha = cJSON_GetObjectItemCaseSensitive(c, "sha256");
        unsigned char want[32], have[32];
        SnapChunk sc;
        if (why) break;
        memset(&sc, 0, sizeof sc);
        sc.f.fd = fd; sc.f.off = total;
        hpplite_sha256_init(&sc.sha);
        got = 0;
        if (!cJSON_IsString(ref) || !json_hex32(sha, want) || hpplite_store_get_to(node->store, ref->valuestring, snap_chunk_out, &sc, &got) != 0 || sc.failed)
            { why = sc.failed ? "its chunks could not be kept on disk" : "a chunk is not at the store, or not the one the index names"; break; }
        hpplite_sha256_final(&sc.sha, have);
        if (memcmp(have, want, 32) != 0) { why = "a chunk is not at the store, or not the one the index names"; break; }
        total += got;
    }
    if (fd >= 0) close(fd);
    if (!why && total != (size_t)jn->valuedouble) why = "its chunks do not add up to its size";
    if (!why) why = node_snapshot_open_file(node, p->height, zSealed, total, p->zImage, &imgLen);
    if (zSealed) unlink(zSealed);
    sqlite3_free(zSealed);
    if (why) return why;
    /* the image's header and trailer: every page, but the lock-byte page within the file (#363) - in a later part the
    ** changed ones - at the root the index names */
    nHead = imgLen < sizeof head ? (size_t)imgLen : sizeof head; nTail = imgLen < sizeof tail ? (size_t)imgLen : sizeof tail;
    p->fd = open(p->zImage, O_RDONLY | O_CLOEXEC);
    if (p->fd < 0 || read_full(p->fd, head, nHead, 0) != 0 || read_full(p->fd, tail, nTail, imgLen - nTail) != 0
        || !(p->pb = hpplite_pagebatch_decode_ends(head, nHead, tail, nTail, imgLen, &p->recOff)))
        return "it is not a page image";
    p->pb->zName = NULL;                                /* it pointed into tail */
    if (p->pb->bMore || memcmp(p->pb->root, p->root, 32) != 0
        || (i == 0 ? p->pb->nPages + (hpplite_lock_page((int)p->pb->pageSize) <= p->pb->commitSize) != p->pb->commitSize : p->pb->nPages > p->pb->commitSize))
        return "its image is not the anchored state";
    /* applied as the pieces of one commit are (#152): one lock over them, the root compared once the last is in */
    p->pb->piece = n > 1 ? (unsigned)i + 1 : 0;
    p->pb->bMore = i + 1 < n;
    return NULL;
}

/* `which`: 0 the latest snapshot, 1 the oldest still kept, 2 the newest at or before the stop */
static int node_start_from_snapshot_at(HppliteNode *node, uint64_t lastBatch, int which, int adopting) {
    HppliteCtx *ctx = node->ctx;
    cJSON *m, *ix = NULL, *parts = NULL;
    uint64_t h = 0;
    int64_t at = 0;
    char zIndex[64];
    SnapPart aPart[SNAP_PARTS_MAX];
    int nPart = 1, i;
    unsigned char root[32], chain[32], block[32], ixSha[32];
    HppliteRange r;
    HppliteBatch *batch = NULL;
    const char *why = NULL;
    node->snapshotPastStop = 0;
    if (which == 2) {
        if (node_snapshot_before_stop(node, lastBatch, &h, zIndex, &at, ixSha) != 0) return 0;
        goto chosen;
    }
    m = node_range_manifest(node, lastBatch);
    if (!m || node_manifest_snapshot(m, &h, zIndex, &at, ixSha) != 0 || h < 2) { cJSON_Delete(m); return 0; }
    if (which == 1) {
        /* the oldest snapshot still kept (keep=, #223; #224, "earliest" #257) - the most history verified */
        uint64_t eh = 0; int64_t eat = 0; char eIndex[64]; unsigned char eSha[32];
        if (node_manifest_snapshot_key(m, "earliest", &eh, eIndex, &eat, eSha) == 0 && eh >= 2 && eh < h) {
            h = eh; at = eat; snprintf(zIndex, sizeof zIndex, "%s", eIndex); memcpy(ixSha, eSha, 32);
        }
    }
    cJSON_Delete(m);
    if (node->syncTo && h > node->syncTo) { node->snapshotPastStop = h; return 0; }                         /* a stop before it (#206): from batch 1 */
    if (node->syncAtMs && (uint64_t)at * 1000 > node->syncAtMs) { node->snapshotPastStop = h; return 0; }  /* ...or a time before it was made (#205) */
chosen:
    memset(&r, 0, sizeof r);
    memset(aPart, 0, sizeof aPart);
    for (i = 0; i < SNAP_PARTS_MAX; i++) aPart[i].fd = -1;
    ix = node_snapshot_index(node, zIndex, ixSha);
    if (!ix) why = "its index is not at the store, or not the one the anchor named";
    else {
        const cJSON *jh = cJSON_GetObjectItemCaseSensitive(ix, "height"), *jr = cJSON_GetObjectItemCaseSensitive(ix, "root"),
                    *jc = cJSON_GetObjectItemCaseSensitive(ix, "chain"), *jb = cJSON_GetObjectItemCaseSensitive(ix, "block");
        parts = cJSON_GetObjectItemCaseSensitive(ix, "parts");
        if (!cJSON_IsNumber(jh) || (uint64_t)jh->valuedouble != h || !cJSON_IsString(jr) || !cJSON_IsString(jc) || !cJSON_IsString(jb)
            || !json_hex32(jr, root) || !json_hex32(jc, chain) || !json_hex32(jb, block))
            why = "its index is malformed";
        else if (!parts) { aPart[0].height = h; memcpy(aPart[0].root, root, 32); }                     /* one full copy, its chunks at the top */
        else if (!cJSON_IsArray(parts) || (nPart = cJSON_GetArraySize(parts)) < 1 || nPart > SNAP_PARTS_MAX) { why = "its index is malformed"; nPart = 0; }
        else {
            /* a full copy and what changed since (#450), in order, the last at the snapshot's own height and root */
            for (i = 0; i < nPart && !why; i++) {
                const cJSON *p = cJSON_GetArrayItem(parts, i), *ph = cJSON_GetObjectItemCaseSensitive(p, "height");
                if (!cJSON_IsNumber(ph) || ph->valuedouble < 1 || !json_hex32(cJSON_GetObjectItemCaseSensitive(p, "root"), aPart[i].root)
                    || (i && (uint64_t)ph->valuedouble <= aPart[i - 1].height)) why = "its index is malformed";
                else aPart[i].height = (uint64_t)ph->valuedouble;
            }
            if (!why && (aPart[nPart - 1].height != h || memcmp(aPart[nPart - 1].root, root, 32) != 0)) why = "its last part is not at its height and root";
        }
        if (why) {}
        else if (hpplite_l1_get_range(node->l1, h, &r) != 0 || r.toHeight != h) why = "no range commitment ends at its height";
        else if (memcmp(r.stateRoot, root, 32) != 0) why = "its root is not the one the chain anchored there";
        else if (memcmp(r.chainHashAfter, chain, 32) != 0) why = "its chain hash is not the one the chain anchored there";
    }
    hpplite_l1_range_clear(&r);
    if (!why && adopting) {
        /* adopt=on (#395): the file is the state and none of the history is written to it; what the adopt needs is
        ** where the history ends, and a history pruned at the store (keep=) has no batch 1 to begin from. The
        ** bookkeeping begins where a new replica's does - the snapshot's height, with the root and the chain hash the
        ** chain anchored there - and no chunk of the snapshot is read */
        int rc = hppliteSetMetaAt(ctx, h, block, chain, root);
        cJSON_Delete(ix);
        if (rc != SQLITE_OK) return -1;
        hpplite_set_checkpoint(ctx, h, root);
        node->lastCheckpointHeight = h;
        node->snapHeight = h;
        fprintf(stderr, "hpplite: adopt=on: the history is read from the snapshot at height %llu (its root and chain hash are the ones the chain anchored there); "
                        "the snapshot's pages are not read, the file is left\n", (unsigned long long)h);
        return 1;
    }
    /* every part read and checked before anything is written */
    for (i = 0; i < nPart && !why; i++) {
        why = node_snapshot_part(node, parts ? cJSON_GetArrayItem(parts, i) : ix, i, nPart, &aPart[i]);
        if (!why && aPart[i].pb->pageSize != aPart[0].pb->pageSize) why = "its parts differ in page size";
    }
    cJSON_Delete(ix);
    if (!why && !(batch = sqlite3_malloc64(sizeof(*batch)))) why = "out of memory";
    if (why) {
        for (i = 0; i < nPart; i++) snap_part_free(&aPart[i]);
        fprintf(stderr, "hpplite: the snapshot at height %llu is not used (%s): replaying from batch 1\n", (unsigned long long)h, why);
        return 0;
    }
    memset(batch, 0, sizeof(*batch));
    batch->height = h; batch->bPages = 1;
    node->snapApply = 1; memcpy(node->snapChain, chain, 32); memcpy(node->snapBlock, block, 32);
    {
        unsigned char *buf = malloc(PAGESRC_RECS * (6 + (size_t)aPart[0].pb->pageSize));
        int arc = buf ? SQLITE_OK : SQLITE_NOMEM;
        for (i = 0; i < nPart && arc == SQLITE_OK; i++) {
            PageSrc src;
            HpplitePageBatch *pb = aPart[i].pb;
            memset(&src, 0, sizeof src);
            src.xNext = pagesrc_file; src.fd = aPart[i].fd; src.off = (sqlite3_int64)aPart[i].recOff; src.pageSize = pb->pageSize;
            src.buf = buf;
            aPart[i].pb = NULL;                         /* node_apply_pagesrc frees it */
            arc = node_apply_pagesrc(node, batch, pb, &src);
        }
        free(buf);
        for (i = 0; i < nPart; i++) snap_part_free(&aPart[i]);
        node->snapApply = 0;
        hpplite_batch_free(batch);
        if (arc != SQLITE_OK) return -1;
    }
    hpplite_set_checkpoint(ctx, h, root);           /* the root the chain anchored there: as a checkpoint */
    node->lastCheckpointHeight = h;
    node->snapHeight = h;
    fprintf(stderr, "hpplite: started from the snapshot at height %llu (anchored root matched); replaying from %llu\n", (unsigned long long)h, (unsigned long long)(h + 1));
    return 1;
}

static int node_start_from_snapshot(HppliteNode *node, uint64_t lastBatch, int earliest) {
    int rc = node_start_from_snapshot_at(node, lastBatch, earliest, 0);
    if (rc == 0 && earliest) rc = node_start_from_snapshot_at(node, lastBatch, 0, 0);   /* the oldest was not usable: the latest (#224) */
    return rc;
}

/*
** The anchor: every row of _hpplite_unanchored above the chain's height,
** in one manifest at the store and one commitment on the chain. 1 anchored,
** 0 nothing to anchor, -1 the chain or the store refused (the rows stay;
** the next tick tries again).
*/
static int node_anchor_once(HppliteNode *node) {
    uint64_t lastBatch = 0, total = 0, from = 0, to = 0, expect;
    unsigned char latest[32], chainAfter[32], root[32], digest[32], payTo[20];
    uint8_t compact[HPPLITE_STATEMENT_SIZE];   /* the /2 bucket statement */
    cJSON *m = NULL, *batches;
    sqlite3_stmt *q = NULL;
    char *text = NULL, *zRef = NULL, *txHash = NULL, cid[64], hx[67], zTxWhy[200];
    HppliteRange r;
    int saved, rc = -1, nCompact = -1, hasRoot = 0, confirmed = 0;
    HppliteCtx *ctx = node->ctx;
    if (!node_ranges(node) || !ctx || !ctx->bkDb) return 0;
    if (hpplite_l1_get_da_state(node->l1, &lastBatch, &total, latest) != 0) { hpplite_error(ctx, "anchor: the chain's state could not be read"); return -1; }
    node->anchoredHeight = lastBatch;
    /* rows the chain already covers (an anchor confirmed after the delete failed, or a restart);
    ** a bookkeeping transaction, so the write is not taken for a foreign one (#37) */
    if (node_unanchored_above(node, 0) > node_unanchored_above(node, lastBatch)) {
        int trc = hppliteBkBegin(ctx, 1);
        if (trc == SQLITE_OK) {
            saved = hppliteBkEnter(ctx);
            if (sqlite3_prepare_v2(ctx->bkDb, "DELETE FROM _hpplite_unanchored WHERE height <= ?1", -1, &q, NULL) == SQLITE_OK) { sqlite3_bind_int64(q, 1, (sqlite3_int64)lastBatch); trc = sqlite3_step(q) == SQLITE_DONE ? SQLITE_OK : SQLITE_ERROR; }
            sqlite3_finalize(q); q = NULL;
            hppliteBkLeave(ctx, saved);
            hppliteBkEnd(ctx, trc);
        }
    }
    saved = hppliteBkEnter(ctx);
    m = cJSON_CreateObject();
    batches = cJSON_AddArrayToObject(m, "batches");
    cJSON_AddNumberToObject(m, "v", 1);
    hex32(node->instanceId, hx); cJSON_AddStringToObject(m, "instance", hx);
    expect = lastBatch + 1;
    if (sqlite3_prepare_v2(ctx->bkDb, "SELECT height, hash, ref, receipt, chain_after, root, chain_before, time_ms, bytes FROM _hpplite_unanchored ORDER BY height", -1, &q, NULL) == SQLITE_OK) {
        while (sqlite3_step(q) == SQLITE_ROW) {
            uint64_t h = (uint64_t)sqlite3_column_int64(q, 0);
            cJSON *b;
            if (h != expect) {
                hpplite_error(ctx, "anchor: batch %llu is at the store but %llu is not: the batches since the chain's height %llu are not whole",
                              (unsigned long long)h, (unsigned long long)expect, (unsigned long long)lastBatch);
                hppliteBkLeave(ctx, saved); sqlite3_finalize(q); cJSON_Delete(m); return -1;
            }
            if (from == 0) { from = h; if (sqlite3_column_bytes(q, 6) == 32) { hex32(sqlite3_column_blob(q, 6), hx); cJSON_AddStringToObject(m, "chain_before", hx); } }
            to = h; expect = h + 1;
            b = cJSON_CreateObject();
            cJSON_AddNumberToObject(b, "h", (double)h);
            if (sqlite3_column_bytes(q, 1) == 32) { hex32(sqlite3_column_blob(q, 1), hx); cJSON_AddStringToObject(b, "hash", hx); }
            cJSON_AddStringToObject(b, "ref", (const char *)sqlite3_column_text(q, 2));
            if (sqlite3_column_type(q, 3) == SQLITE_BLOB && sqlite3_column_bytes(q, 3) > 0) {
                char *rx = malloc((size_t)sqlite3_column_bytes(q, 3) * 2 + 3);
                if (rx) { rx[0] = '0'; rx[1] = 'x'; hpplite_bytes_to_hex(sqlite3_column_blob(q, 3), (size_t)sqlite3_column_bytes(q, 3), rx + 2); cJSON_AddStringToObject(b, "receipt", rx); free(rx); }
            }
            /* each batch's time and bytes (#397): a listing reads them here, a manifest a range, and no batch. The
            ** sequencer's word, under the digest the chain anchors; a row from before has neither */
            if (sqlite3_column_int64(q, 7) > 0 && sqlite3_column_int64(q, 8) > 0) {
                cJSON_AddNumberToObject(b, "t", (double)sqlite3_column_int64(q, 7));
                cJSON_AddNumberToObject(b, "n", (double)sqlite3_column_int64(q, 8));
            }
            if (sqlite3_column_bytes(q, 4) == 32) memcpy(chainAfter, sqlite3_column_blob(q, 4), 32);
            if (sqlite3_column_bytes(q, 5) == 32) { memcpy(root, sqlite3_column_blob(q, 5), 32); hasRoot = 1; } else hasRoot = 0;
            cJSON_AddItemToArray(batches, b);
        }
    }
    sqlite3_finalize(q);
    hppliteBkLeave(ctx, saved);
    if (from == 0) { cJSON_Delete(m); return 0; }
    if (!hasRoot) hpplite_get_state_root(ctx, root);     /* the root after the last finalized batch */
    cJSON_AddNumberToObject(m, "from", (double)from);
    cJSON_AddNumberToObject(m, "to", (double)to);
    hex32(chainAfter, hx); cJSON_AddStringToObject(m, "chain_after", hx);
    hex32(root, hx); cJSON_AddStringToObject(m, "root", hx);
    node_anchor_snapshot(node, m, lastBatch, to, root);
    text = cJSON_PrintUnformatted(m);
    cJSON_Delete(m);
    if (!text) return -1;
    hpplite_store_sha256((const uint8_t *)text, strlen(text), digest);
    hpplite_store_cid_from_sha256(digest, cid);
    node_store_bucket(node);
    zRef = hpplite_store_put_at_waiting(node->store, to, (const uint8_t *)text, strlen(text));
    node->storeBalanceOk = 0;
    if (!zRef) {
        hpplite_error(ctx, "anchor: the store did not take the manifest of batches %llu-%llu: %s", (unsigned long long)from, (unsigned long long)to, hpplite_store_error(node->store));
        free(text); return -1;
    }
    if (strcmp(zRef, cid) != 0) {
        /* a replica finds the manifest by the digest the chain carries: the store must name it so */
        hpplite_error(ctx, "anchor: the store names the manifest %s, not its digest's CID %s: replicas could not find it; not anchored", zRef, cid);
        free(text); sqlite3_free(zRef); return -1;
    }
    nCompact = hpplite_store_is_bucket(node->store) ? hpplite_store_statement(node->store, compact) : -1;   /* /2: the bucket statement (#214); a store without buckets commits none */
    memset(&r, 0, sizeof r);
    r.fromHeight = from; r.toHeight = to;
    memcpy(r.chainHashAfter, chainAfter, 32);
    memcpy(r.stateRoot, root, 32);
    memcpy(r.manifestDigest, digest, 32);
    if (nCompact > 0) { r.receipt = compact; r.nReceipt = (size_t)nCompact; }
    if (!node_ensure_lease(node)) { free(text); sqlite3_free(zRef); return -1; }
    txHash = hpplite_l1_commit_range(node->l1, node->instanceId, &r);
    confirmed = node_tx_landed(node->l1, txHash, 30, zTxWhy, sizeof zTxWhy) == 1;
    if (confirmed) snprintf(node->lastAnchorTx, sizeof node->lastAnchorTx, "%s", txHash);
    sqlite3_free(txHash);
    if (!confirmed) {
        /* the transaction may have landed despite the lost answer: the chain's height says */
        uint64_t nowLast = 0;
        if (hpplite_l1_get_da_state(node->l1, &nowLast, &total, latest) == 0 && nowLast >= to) confirmed = 1;
    }
    if (confirmed) {
        int trc = hppliteBkBegin(ctx, 1);
        if (trc == SQLITE_OK) {
            saved = hppliteBkEnter(ctx);
            if (sqlite3_prepare_v2(ctx->bkDb, "DELETE FROM _hpplite_unanchored WHERE height <= ?1", -1, &q, NULL) == SQLITE_OK) { sqlite3_bind_int64(q, 1, (sqlite3_int64)to); trc = sqlite3_step(q) == SQLITE_DONE ? SQLITE_OK : SQLITE_ERROR; }
            sqlite3_finalize(q); q = NULL;
            hppliteBkLeave(ctx, saved);
            trc = hppliteBkEnd(ctx, trc);
        }
        if (trc != SQLITE_OK) hpplite_error(ctx, "anchor: batches %llu-%llu are anchored but their rows could not be cleared (rc=%d); cleared at the next anchor", (unsigned long long)from, (unsigned long long)to, trc);
        node->anchoredHeight = to;
        /* one made at this anchor is at its height, one carried forward is below it (#448) */
        if (node->snapHeight == to) {
            char zOn[80] = "";
            if (node->snapBase != to) snprintf(zOn, sizeof zOn, ", the changes since the full copy at height %llu", (unsigned long long)node->snapBase);
            fprintf(stderr, "hpplite: snapshot at height %llu: %llu bytes%s, in the anchor of batches %llu-%llu\n",
                    (unsigned long long)to, (unsigned long long)node->snapBytes, zOn, (unsigned long long)from, (unsigned long long)to);
            if (node->snapBase == to && node->snapFull && node->snapFullHeight == to) node_base_save(node, root);     /* the next is made on it (#450) */
        }
        /* a rebuild replays all past the last snapshot (#447); known once the last anchor's manifest was read */
        if (node->config.snapshotIntervalMs <= 0 && node->snapLooked && !node->warnedLongLog && to - node->snapHeight >= node->longLog) {
            if (node->snapHeight)
                fprintf(stderr, "hpplite: the last snapshot is at height %llu, and %llu batches anchored since: a rebuild replays them all; snapshot=<duration> makes one at an anchor\n",
                        (unsigned long long)node->snapHeight, (unsigned long long)(to - node->snapHeight));
            else
                fprintf(stderr, "hpplite: no snapshot, and %llu batches anchored: a rebuild replays them all; snapshot=<duration> makes one at an anchor\n", (unsigned long long)to);
            node->warnedLongLog = 1;
        }
        /* the anchor is the checkpoint */
        hpplite_set_checkpoint(ctx, to, root);
        node->lastCheckpointHeight = to;
        memcpy(node->lastCheckpointRoot, root, HPPLITE_HASH_SIZE);
        node->batchesSinceCheckpoint = 0;
        if (node->onCheckpointSubmitted) node->onCheckpointSubmitted(node->callbackArg, from, to, node->lastAnchorTx);
        hpplite_error_clear(ctx);
        rc = 1;
    } else {
        const char *zRelay = hpplite_l1_relay_error(node->l1);    /* why the relay did not take it (#126) */
        const char *zWhy = zRelay ? zRelay : zTxWhy;               /* or the RPC the wallet's own transaction, or the chain left it unmined (#370) */
        hpplite_error(ctx, "anchor: the chain did not take the commitment of batches %llu-%llu%s%s%s; tried again at the next anchor",
                      (unsigned long long)from, (unsigned long long)to, zWhy[0] ? (zRelay ? " (relay: " : " (") : "", zWhy, zWhy[0] ? ")" : "");
        rc = -1;
    }
    free(text); sqlite3_free(zRef);
    return rc;
}

static int node_anchor(HppliteNode *node) {
    uint64_t was = node->snapHeight, wasBase = node->snapBase;
    char wasIndex[64];
    unsigned char wasSha[32], wasBaseSha[32];
    int64_t wasAt = node->snapAt;
    int rc, wasN = node->nEarlier, wasLooked = node->snapLooked;
    HppliteSnapRef *wasEarlier = wasN ? malloc((size_t)wasN * sizeof *wasEarlier) : NULL;
    snprintf(wasIndex, sizeof wasIndex, "%s", node->snapIndex);
    memcpy(wasSha, node->snapIndexSha, 32);
    memcpy(wasBaseSha, node->snapBaseSha, 32);
    if (wasEarlier) memcpy(wasEarlier, node->aEarlier, (size_t)wasN * sizeof *wasEarlier);
    rc = node_anchor_once(node);
    if (rc == 1) {
        node_snapshots_save(node);                  /* the list the manifest on chain describes (#257) */
        node_prune_send(node);                      /* keep= (#223, #238): the chain has the anchor; now the store lets go */
        free(wasEarlier);
    } else {
        /* the list as it was (a planned prune filtered it, #238; a snapshot made now was pushed to it) */
        node->prunePlanned = 0;
        if (wasN) { memcpy(node->aEarlier, wasEarlier, (size_t)wasN * sizeof *wasEarlier); }
        node->nEarlier = wasN;
        free(wasEarlier);
        if (node->snapHeight != was) {
            /* a snapshot made for a range the chain did not take: no commitment ends at its height for a
            ** replica to check it against; the one before stands. Kept aside (#237): the retry, anchoring the
            ** same height and root, names it instead of uploading the image again */
            node->spare.height = node->snapHeight;
            snprintf(node->spare.index, sizeof node->spare.index, "%s", node->snapIndex);
            memcpy(node->spare.sha, node->snapIndexSha, 32);
            node->spare.at = node->snapAt;
            node->spare.base = node->snapBase;
            memcpy(node->spareRoot, node->snapRoot, 32);
            node->snapHeight = was; snprintf(node->snapIndex, sizeof node->snapIndex, "%s", wasIndex); node->snapAt = wasAt; memcpy(node->snapIndexSha, wasSha, 32);
        }
        node->snapBase = wasBase; memcpy(node->snapBaseSha, wasBaseSha, 32);
        /* the first anchor of a process reads the previous manifest inside node_anchor_once: what was saved above is
        ** "nothing known", and a restart whose first anchor the chain refused forgot the snapshot kept (#259) - the
        ** retry reads the manifest again */
        if (!wasLooked) node->snapLooked = 0;
    }
    return rc;
}

int hpplite_node_anchor_rc(HppliteNode *node, uint64_t *pHeight) {
    pthread_mutex_t *mutex;
    int rc;
    if (pHeight) *pHeight = 0;
    if (!node) return -2;
    mutex = (pthread_mutex_t *)node->flushMutex;
    if (mutex) pthread_mutex_lock(mutex);
    if (node->state == HPPLITE_STATE_INIT) hpplite_node_start(node);
    rc = node_ranges(node) ? node_anchor(node) : -2;
    if (pHeight) *pHeight = node->anchoredHeight;
    if (node->config.anchorIntervalMs > 0) node->anchorAt = node_current_time_ms() + node->config.anchorIntervalMs;
    if (mutex) pthread_mutex_unlock(mutex);
    return rc;
}

uint64_t hpplite_node_anchor(HppliteNode *node) {
    uint64_t h = 0;
    return hpplite_node_anchor_rc(node, &h) == 1 ? h : 0;
}

/* the ranges known ahead that begin at or before upTo: forgotten */
static void node_ahead_ranges_clear(HppliteNode *node, uint64_t upTo) {
    int k = 0;
    for (int i = 0; i < node->nAheadRange; i++) {
        if (node->aAheadRange[i].from <= upTo) { if (node->aAheadRange[i].m) cJSON_Delete(node->aAheadRange[i].m); }
        else node->aAheadRange[k++] = node->aAheadRange[i];
    }
    node->nAheadRange = k;
}

/* The store's reads for the heights after `height`, asked ahead (#195, #413). The batches of a range were read in
** groups that began again at each range: a history of short ranges - a batch or a few an anchor, what a quiet
** database writes - was read one round trip after another, a manifest, then its batches, then the next range's.
** Now a window of heights runs ahead of the reading and across the ranges: the batches left in this range, then
** for each range after it its manifest, and once that has come (and is the bytes the chain's digest names) its
** batches. Every call names the whole window; the store client starts what is not held or in flight, as many as
** HPPLITE_STORE_PARALLEL lets be in flight. Nothing read ahead is relied on here: a manifest is checked whole and
** a batch against it where the reading comes to them, as before.
** The window is one height at a read out of order and twice as many at each read in order, up to
** HPPLITE_STORE_PARALLEL: the lookup by name reads batch 1 of each of the wallet's rollups and nothing after it.
** `b` is the manifest's entry for `height`.
** A store that answers runs of names (#404; `da40` its rollup's names, NULL: none) is asked for the batches in runs
** of HPPLITE_STORE_RUN_MAX heights where it was asked for each by its reference: a run for the heights after this
** one, then each range's manifest - by its reference still, a manifest has no name - and the runs that reach its
** end, in the order of the heights, so a history of short ranges has its one run and its manifests in flight
** together. A run is asked for once (runNext: the store client says how many of the window it came to), and none
** past a verifier's stop at a height: a stop by time is not known ahead, and a run reaches up to 63 batches past it. The
** window grows by two heights at each read in order, to HPPLITE_STORE_PARALLEL runs: a reading of a few batches
** asks for one run. Where the reading knows the height it reads to (readTo: a rebuild, a sync, a recovery, a stop at
** a height) the window is what is left to it, to the same bound (#421): at a far store a run takes seconds whatever
** its length, and a window that grew from one height had the first run asked for alone and waited for */
static void node_range_ahead(HppliteNode *node, HppliteL1 *l1, const HppliteRange *r, const char *of, uint64_t height, const cJSON *b, const char *da40) {
    HppliteStoreAhead a[3 * HPPLITE_STORE_AHEAD_MAX];
    char cids[NODE_AHEAD_RANGES][64];
    int n = 0, nc = 0, win = 1, par = hpplite_store_parallel(), done;
    uint64_t end, next, k, rn;
    uint64_t stop = l1 == node->l1 ? node->syncTo : 0;      /* a verifier's stop (--to): no run is asked for past it */
    const cJSON *e;
    memset(a, 0, sizeof a);
#define AHEAD_REF(z) do { if (n < 3 * HPPLITE_STORE_AHEAD_MAX) a[n++].zRef = (z); } while (0)
#define AHEAD_RUNS(to) do { \
        for (; da40 && rn <= (to) && (!stop || rn <= stop) && n < 3 * HPPLITE_STORE_AHEAD_MAX; rn += (uint64_t)a[n].limit, n++) { \
            a[n].zDa = da40; a[n].from = rn; \
            a[n].limit = stop && stop - rn + 1 < HPPLITE_STORE_RUN_MAX ? (int)(stop - rn + 1) : HPPLITE_STORE_RUN_MAX; \
        } \
    } while (0)
    if (node->aheadLast && height == node->aheadLast + 1 && strcmp(of, node->aheadOf) == 0) {
        if (da40) win = node->aheadWin + 2 > par * HPPLITE_STORE_RUN_MAX ? par * HPPLITE_STORE_RUN_MAX : node->aheadWin + 2;
        else win = node->aheadWin * 2 > par ? par : node->aheadWin * 2;
        node_ahead_ranges_clear(node, r->toHeight);
    } else {
        node_ahead_ranges_clear(node, UINT64_MAX);
        node->aheadNone = 0;
        node->runNext = 0;
        snprintf(node->aheadOf, sizeof node->aheadOf, "%s", of);
    }
    if (da40 && l1 == node->l1 && node->readTo >= height) {
        uint64_t left = node->readTo - height + 1, most = (uint64_t)par * HPPLITE_STORE_RUN_MAX;
        if (left > most) left = most;
        if ((uint64_t)win < left) win = (int)left;
    }
    node->aheadLast = height;
    node->aheadWin = win;
    node->runExpect = 0;
    if (node->aheadNone && r->toHeight >= node->aheadNone) node->aheadNone = 0;     /* the chain has grown past it */
    if (win <= 1) return;
    end = height + (uint64_t)win - 1;
    rn = node->runNext > height ? node->runNext : height + 1;
    AHEAD_RUNS(r->toHeight < end ? r->toHeight : end);
    for (k = height; !da40 && b && k <= r->toHeight && k <= end; k++, b = b->next) {
        e = cJSON_GetObjectItemCaseSensitive(b, "ref");
        if (cJSON_IsString(e)) AHEAD_REF(e->valuestring);
    }
    for (next = r->toHeight + 1; next <= end && (!node->aheadNone || next < node->aheadNone); ) {
        int i;
        for (i = 0; i < node->nAheadRange && node->aAheadRange[i].from != next; i++);
        if (i == node->nAheadRange) {
            HppliteRange r2;
            if (i == NODE_AHEAD_RANGES) break;
            memset(&r2, 0, sizeof r2);
            if (hpplite_l1_get_range(l1, next, &r2) != 0) { node->aheadNone = next; break; }
            memset(&node->aAheadRange[i], 0, sizeof node->aAheadRange[i]);
            node->aAheadRange[i].from = r2.fromHeight;
            node->aAheadRange[i].to = r2.toHeight;
            memcpy(node->aAheadRange[i].digest, r2.manifestDigest, 32);
            hpplite_l1_range_clear(&r2);
            if (node->aAheadRange[i].from != next || node->aAheadRange[i].to < next) break;     /* not a range that begins here: left to the reading */
            node->nAheadRange++;
        }
        if (!node->aAheadRange[i].m && !node->aAheadRange[i].bad && nc < NODE_AHEAD_RANGES) {
            size_t len = 0;
            uint8_t *text, digest[32];
            hpplite_store_cid_from_sha256(node->aAheadRange[i].digest, cids[nc]);
            if ((text = hpplite_store_ahead_copy(node->store, cids[nc], &len))) {
                hpplite_store_sha256(text, len, digest);
                if (memcmp(digest, node->aAheadRange[i].digest, 32) == 0) node->aAheadRange[i].m = cJSON_ParseWithLength((const char *)text, len);
                if (!node->aAheadRange[i].m) node->aAheadRange[i].bad = 1;      /* not the chain's manifest: the reading says so when it comes to it */
                free(text);
            } else if (n < 3 * HPPLITE_STORE_AHEAD_MAX) {
                a[n++].zRef = cids[nc++];
            }
        }
        AHEAD_RUNS(node->aAheadRange[i].to < end ? node->aAheadRange[i].to : end);
        if (!da40 && node->aAheadRange[i].m) {
            e = cJSON_GetObjectItemCaseSensitive(node->aAheadRange[i].m, "batches");
            b = cJSON_IsArray(e) ? e->child : NULL;
            for (k = next; b && k <= node->aAheadRange[i].to && k <= end; k++, b = b->next) {
                e = cJSON_GetObjectItemCaseSensitive(b, "ref");
                if (cJSON_IsString(e)) AHEAD_REF(e->valuestring);
            }
        }
        next = node->aAheadRange[i].to + 1;
    }
#undef AHEAD_REF
#undef AHEAD_RUNS
    done = hpplite_store_ahead(node->store, a, n);
    if (!da40) return;
    for (rn = node->runNext > height ? node->runNext : height + 1; done > 0; done--)
        if (!a[done - 1].zRef) { rn = a[done - 1].from + (uint64_t)a[done - 1].limit; break; }
    node->runNext = rn;
    if (rn > height + 1) node->runExpect = height + 1;
    if (l1 == node->l1 && rn > node->namesNext) {
        /* the names past the anchor are in these runs too: the reading of them does not ask again */
        node->namesFrom = height;
        node->namesNext = rn;
        node->namesRow = 0;
    }
}

/* A range's manifest from the bytes the store gave (#164): they must be the ones the chain's digest names, its batches
** named in order and folding from its chain_before to the anchored chain hash. `at` (or NULL): the chain hash the
** reader's history holds before the range, which the manifest must begin from. NULL: why is said */
static cJSON *node_manifest_checked(HppliteNode *node, const HppliteRange *r, const uint8_t *text, size_t n, const unsigned char *at) {
    uint8_t digest[32];
    unsigned char chain[32], hash[32], got[32];
    char hx[67];
    cJSON *m, *arr;
    const cJSON *cb, *e;
    uint64_t h = r->fromHeight;
    hpplite_store_sha256(text, n, digest);
    if (memcmp(digest, r->manifestDigest, 32) != 0) { hpplite_error(node->ctx, "range %llu-%llu: the store's manifest is not the one the chain anchored", (unsigned long long)r->fromHeight, (unsigned long long)r->toHeight); return NULL; }
    m = cJSON_ParseWithLength((const char *)text, n);
    arr = m ? cJSON_GetObjectItemCaseSensitive(m, "batches") : NULL;
    cb = m ? cJSON_GetObjectItemCaseSensitive(m, "chain_before") : NULL;
    if (!arr || !cJSON_IsArray(arr) || !json_hex32(cb, chain)) {
        hpplite_error(node->ctx, "range %llu-%llu: the manifest is malformed", (unsigned long long)r->fromHeight, (unsigned long long)r->toHeight);
        cJSON_Delete(m); return NULL;
    }
    if (at && memcmp(chain, at, 32) != 0) {
        hpplite_error(node->ctx, "range %llu-%llu: the manifest starts from a chain hash that is not this history's at %llu", (unsigned long long)r->fromHeight, (unsigned long long)r->toHeight, (unsigned long long)(h - 1));
        cJSON_Delete(m); return NULL;
    }
    cJSON_ArrayForEach(e, arr) {
        const cJSON *hh = cJSON_GetObjectItemCaseSensitive(e, "h"), *hs = cJSON_GetObjectItemCaseSensitive(e, "hash");
        if (!cJSON_IsNumber(hh) || (uint64_t)hh->valuedouble != h || !json_hex32(hs, hash)) {
            hpplite_error(node->ctx, "range %llu-%llu: the manifest does not name batch %llu in order", (unsigned long long)r->fromHeight, (unsigned long long)r->toHeight, (unsigned long long)h);
            cJSON_Delete(m); return NULL;
        }
        hpplite_chain_hash_next(chain, h, hash, got);
        memcpy(chain, got, 32);
        h++;
    }
    if (h != r->toHeight + 1 || memcmp(chain, r->chainHashAfter, 32) != 0) {
        hex32(r->chainHashAfter, hx);
        hpplite_error(node->ctx, "range %llu-%llu: the manifest's batches do not fold to the anchored chain hash %s", (unsigned long long)r->fromHeight, (unsigned long long)r->toHeight, hx);
        cJSON_Delete(m); return NULL;
    }
    return m;
}

/* a replica: the bytes of a height inside an anchored range, by the manifest the chain's digest names */
static uint8_t *node_fetch_from_range(HppliteNode *node, HppliteL1 *l1, uint64_t height, size_t *pLen) {
    HppliteRange r;
    uint8_t *data = NULL;
    cJSON *b = NULL, *e;
    unsigned char want[32], got[32];
    const char *zRef = NULL;
    if (hpplite_l1_get_range(l1, height, &r) != 0) return NULL;
    if (!node->store) {
        hpplite_error(node->ctx, "batch %llu is in a store (anchored in range %llu-%llu) and no store= names one",
                      (unsigned long long)height, (unsigned long long)r.fromHeight, (unsigned long long)r.toHeight);
        hpplite_l1_range_clear(&r);
        return NULL;
    }
    char of[43] = "", da[43];
    hpplite_l1_get_addresses(l1, of, da);
    if (!node->manifest || node->manifestFrom != r.fromHeight || node->manifestTo != r.toHeight || strcmp(node->manifestOf, of) != 0) {
        /* the manifest, by its digest's CID; it must be the bytes the chain named, and its batches must fold to the anchored chain hash.
        ** Keyed by the rollup too (#234): the lookup by name reads batch 1 of each of the wallet's rollups through here, and two
        ** rollups' first ranges have the same bounds more often than not */
        char cid[64];
        size_t n = 0;
        uint8_t *text;
        unsigned char zero[32] = {0};
        cJSON *m;
        hpplite_store_cid_from_sha256(r.manifestDigest, cid);
        text = hpplite_store_get(node->store, cid, &n);
        if (!text) { hpplite_error(node->ctx, "range %llu-%llu: the store did not give the manifest %s: %s", (unsigned long long)r.fromHeight, (unsigned long long)r.toHeight, cid, hpplite_store_error(node->store)); hpplite_l1_range_clear(&r); return NULL; }
        /* a history that holds a chain hash before the range: the manifest begins from it */
        m = node_manifest_checked(node, &r, text, n, r.fromHeight == node->ctx->blockHeight && memcmp(node->ctx->chainHash, zero, 32) != 0 ? node->ctx->chainHash : NULL);
        free(text);
        if (!m) { hpplite_l1_range_clear(&r); return NULL; }
        if (node->manifest) cJSON_Delete(node->manifest);
        node->manifest = m;
        node->manifestFrom = r.fromHeight;
        node->manifestTo = r.toHeight;
        snprintf(node->manifestOf, sizeof node->manifestOf, "%s", of);
    }
    node->anchoredHeight = r.toHeight > node->anchoredHeight ? r.toHeight : node->anchoredHeight;
    b = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(node->manifest, "batches"), (int)(height - r.fromHeight));
    e = b ? cJSON_GetObjectItemCaseSensitive(b, "ref") : NULL;
    zRef = cJSON_IsString(e) ? e->valuestring : NULL;
    e = b ? cJSON_GetObjectItemCaseSensitive(b, "hash") : NULL;
    if (!zRef || !json_hex32(e, want)) { hpplite_l1_range_clear(&r); return NULL; }
    {
        /* A store that answers runs of names (#404): the batch is the one a run gave under its name, where it is
        ** the bytes the manifest names, and is read by its reference where no run gave it or gave other bytes.
        ** Three in a row that a run should have given and did not - a store whose names do not reach this history,
        ** a run it refused - and the next heights are asked for by their references as before, then by runs again */
        char name[80] = "";
        int runs = hpplite_store_runs(node->store) && height >= node->runsOffTo && strlen(da[0] ? da : of) == 42;
        int expected = runs && node->runExpect == height && strcmp(of, node->aheadOf) == 0;
        if (runs) {
            char *p;
            snprintf(name, sizeof name, "%.40s-%llu", (da[0] ? da : of) + 2, (unsigned long long)height);
            for (p = name; *p && *p != '-'; p++) if (*p >= 'A' && *p <= 'F') *p = (char)(*p - 'A' + 'a');
            name[40] = 0;
        }
        node_range_ahead(node, l1, &r, of, height, b, runs ? name : NULL);
        if (runs) {
            name[40] = '-';
            if ((data = hpplite_store_take_named(node->store, name, pLen))) {
                hpplite_keccak256(data, *pLen, got);
                if (memcmp(got, want, 32) != 0) { free(data); data = NULL; *pLen = 0; }
            }
            if (data) {
                node->runMiss = 0;
                hpplite_l1_range_clear(&r);
                return data;
            }
        }
        data = hpplite_store_get(node->store, zRef, pLen);
        if (data && expected && ++node->runMiss >= 3) {
            node->runMiss = 0;
            node->runsOffTo = height + 1 + HPPLITE_STORE_RUN_MAX;
        }
    }
    if (!data) {
        hpplite_error(node->ctx, "batch %llu: the store did not give %s: %s", (unsigned long long)height, zRef, hpplite_store_error(node->store));
    } else {
        hpplite_keccak256(data, *pLen, got);
        if (memcmp(got, want, 32) != 0) {
            hpplite_error(node->ctx, "batch %llu: the store's bytes for %s are not what the manifest names", (unsigned long long)height, zRef);
            free(data); data = NULL; *pLen = 0;
        }
    }
    hpplite_l1_range_clear(&r);
    return data;
}

/* A connection that did not come at open - the lookup by name could not tell this database's rollup from
** the others' while the store did not answer (#229), or the RPC was down - is tried again at a flush, at most
** every ten seconds, as a key given after open tries it (hpplite_node_set_key). Nothing is finalized meanwhile */
static void node_retry_l1(HppliteNode *node) {
    int64_t now = node_current_time_ms();
    if (node->l1 || !node->wantsL1 || node->follower || !(node->config.hasPrivkey || node->hasSigner)) return;
    if (node->l1RetryAt && now < node->l1RetryAt) return;
    node->l1RetryAt = now + 10000;
    node_auto_connect_l1(node, &node->config);
    if (node->l1) node->warnedNoL1 = 0;
}

static uint64_t node_flush_pages(HppliteNode *node, int *pMore, size_t maxBytes) {
    HppliteCtx *ctx = node->ctx;
    unsigned char *bytes = NULL, root[32];
    size_t len = 0, budget, overhead = node->cipher ? node_envelope_overhead(node) : HPPLITE_PLAIN_MAGIC_LEN;
    if (maxBytes > 0) maxBytes = maxBytes > overhead ? maxBytes - overhead : 1;      /* what the envelope adds is posted too (#150) */
    budget = maxBytes * (node->pageDeflateRatio ? node->pageDeflateRatio : HPPLITE_PAGE_DEFLATE_GUESS);
    uint64_t height = ctx->blockHeight;
    const uint8_t *payload = NULL; size_t payloadLen = 0;
    uint8_t *sealed = NULL, *packed = NULL, *framed = NULL;
    uint8_t encoding = HPPLITE_ENCODING_NONE;
    int rc, confirmed = 0, tries;
    char zStoreWhy[240], zTxWhy[200];
    int storedOnly = 0;
    zStoreWhy[0] = zTxWhy[0] = 0;
    node_wal_maintenance(node);                         /* frames another connection or process committed since (#153); the pins moved */
    node_pages_decide_snapshot(node);                   /* if nothing decided it yet */
    node_retry_l1(node);
    if (!node->l1 && node->wantsL1) {
        /* l1=/contract=/factory= was given but no connection came of it (no key,
        ** bad RPC): finalizing locally would move the height past batches the
        ** chain never saw; everything stays pending, as the row flush keeps it (#156) */
        if (!node->warnedNoL1) {
            hpplite_error(ctx, "L1 was configured but is not connected%s%s; batches are kept pending (check the key and the RPC endpoint)",
                          node->l1Why[0] ? ": " : "", node->l1Why);
            node->warnedNoL1 = 1;
        }
        *pMore = 0; return 0;
    }
    if (node->l1) {
        if (!node->cipher && !node->config.noEncrypt) {
            if (!node->warnedNoKey) { hpplite_error(ctx, "no private key: batches are kept pending and not posted (set privkey=/keyfile=/HPPLITE_PRIVATE_KEY, or encrypt=off to post plaintext)"); node->warnedNoKey = 1; }
            *pMore = 0; return 0;
        }
        if (!node_ensure_lease(node)) { *pMore = 0; return 0; }          /* only the lease holder posts */
        if (node_check_rollup(node) < 0) { *pMore = 0; return 0; }
    }
    hpplite_pagemode_set_name(node->pm, height == 1 ? ctx->zDbName : NULL);     /* batch 1 names the database (#160) */
    for (tries = 0; ; tries++) {
        rc = hpplite_pagemode_build(node->pm, budget, &bytes, &len, root, pMore);
        if (rc != SQLITE_OK) { if (rc != SQLITE_DONE) hpplite_error(ctx, "page batch %llu could not be built (rc=%d)", (unsigned long long)height, rc); return 0; }
        if (height > 1 && !*pMore && !hpplite_pagemode_piece_open(node->pm) && memcmp(root, ctx->stateRoot, 32) == 0) {
            /* the commits leave the file as last sent (every page rewritten as it was, #345): no height to send. Not
            ** a series' last piece, whose root the pieces before it already carried */
            hpplite_pagemode_finalized(node->pm);
            sqlite3_free(bytes);
            return 0;
        }
        payload = bytes; payloadLen = len; encoding = HPPLITE_ENCODING_NONE; packed = NULL;
        if (!node->config.noCompress) {
            size_t n = 0;
            uint8_t *c = hpplite_deflate_level(payload, payloadLen, 1, &n);      /* diffs are mostly zeros: level 1 is nearly as small and several times faster */
            if (c && n + HPPLITE_PLAIN_MAGIC_LEN < payloadLen) { packed = c; payload = c; payloadLen = n; encoding = HPPLITE_ENCODING_DEFLATE; } else free(c);
        }
        if (payloadLen > 0) { unsigned r = (unsigned)(len / payloadLen); node->pageDeflateRatio = r < 1 ? 1 : r > 64 ? 64 : r; }   /* what these pages deflate to: the next budget */
        /* over the posted limit: the guess was optimistic for these pages; half the
        ** raw budget and build again, down to a single commit (which posts whatever its size) */
        /* only a chain taking the bytes itself has a hard limit; a store takes any size */
        if (maxBytes > 0 && payloadLen > maxBytes && node->l1 && !node->store && budget > (size_t)hpplite_pagemode_page_size(node->pm) + 96 && tries < 12) {
            hpplite_pagemode_failed(node->pm);
            sqlite3_free(bytes); free(packed); bytes = NULL; packed = NULL;
            budget /= 2;
            continue;
        }
        break;
    }
    if (node->cipher && node->config.hasPrivkey && node_recipients(node, NULL) > 1) {
        /* readers besides the wallet (#15) - the owner (#209), the keys granted: sealed to every one of them and
        ** to the wallet, under the series' data key, as the row flush does (#150) */
        uint8_t *aTo = NULL;
        int nTo = node_recipients(node, &aTo);
        if (aTo && nTo > 1) {
            if (!node->seriesDekValid) { hpplite_random_bytes(node->seriesDek, 32); node->seriesDekValid = 1; }
            sealed = hpplite_envelope_seal_pk(node->cipher, node->seriesDek, aTo, nTo, height, encoding, payload, payloadLen, &payloadLen);
            free(aTo);
            if (!*pMore) node->seriesDekValid = 0;       /* the series ends with this batch: a new key next */
        }
        payload = sealed;
    } else if (node->cipher) {
        sealed = hpplite_envelope_seal(node->cipher, node->encKey, height, encoding, payload, payloadLen, &payloadLen);
        payload = sealed;
    } else if (encoding == HPPLITE_ENCODING_DEFLATE) {
        framed = malloc(HPPLITE_PLAIN_MAGIC_LEN + payloadLen);
        if (framed) { memcpy(framed, HPPLITE_PLAIN_MAGIC, HPPLITE_PLAIN_MAGIC_LEN); memcpy(framed + HPPLITE_PLAIN_MAGIC_LEN, payload, payloadLen); payload = framed; payloadLen += HPPLITE_PLAIN_MAGIC_LEN; }
    }
    if (!payload) { hpplite_pagemode_failed(node->pm); sqlite3_free(bytes); free(packed); return 0; }
    if (node->l1) {
        char *txHash;
        /* the sidecar knows the batch before the chain does: a process that dies
        ** between the submit and the finalize finds it its own on reopen */
        node->inflightMine = 1;                 /* this process's post: what became of it is the flush's to find out, not the walk's (#388) */
        if (hppliteMarkInflightPages(ctx, height, root) != SQLITE_OK) { hpplite_pagemode_failed(node->pm); sqlite3_free(bytes); free(packed); free(sealed); free(framed); *pMore = 0; return 0; }
        if (node->store) {
            /* the bytes to the store, the commitment to the chain (#11), as the row flush does */
            char *zRef = NULL;
            int named = 0;
            node_store_bucket(node);
            /* one write per batch (#296): a bucket store under ranges takes the batch by its name, which carries the
            ** bytes, and holds them under their CID - the ref, computed here. Without a key to sign the name, the
            ** content put and a name after it, as before */
            if (node_ranges(node) && hpplite_store_is_bucket(node->store)) named = node_name_batch(node, height, payload, payloadLen);
            if (named == 1) {
                uint8_t sha[32];
                char cid[64];
                hpplite_store_sha256(payload, payloadLen, sha);
                hpplite_store_cid_from_sha256(sha, cid);
                zRef = sqlite3_mprintf("%s", cid);
            } else if (named == 0) zRef = hpplite_store_put_at(node->store, height, payload, payloadLen);
            node->storeBalanceOk = 0;
            if (!zRef) {
                if (node->config.storeFallback && hpplite_store_last_failure(node->store) == HPPLITE_STORE_FAIL_UNREACHABLE
                    && !(node_ranges(node) && node_unanchored_above(node, node->anchoredHeight))) {      /* not past batches waiting for their anchor (#164) */
                    txHash = hpplite_l1_submit_batch(node->l1, node->instanceId, height, payload, payloadLen);
                    if (!node->warnedStoreDown) {
                        fprintf(stderr, "hpplite: store %s does not answer (%s): page batch %llu %s on the chain instead\n",
                                hpplite_store_url(node->store), hpplite_store_error(node->store), (unsigned long long)height, txHash ? "posted" : "could not be posted");
                        node->warnedStoreDown = 1;
                    }
                } else {
                    snprintf(zStoreWhy, sizeof zStoreWhy, "the store did not take it: %s", hpplite_store_error(node->store));
                    txHash = NULL;
                }
            } else {
                unsigned char h[32];
                node->warnedStoreDown = 0;
                node->warnedFunder = 0;
                hpplite_keccak256(payload, payloadLen, h);
                if (node_ranges(node)) {
                    uint64_t ms = 0;
                    hpplite_pagebatch_meta(bytes, len, &ms, NULL);      /* the time in the batch's head, the one --at goes by: named in the manifest with the bytes as stored (#397) */
                    node_anchor_row(node, h, zRef, NULL, 0, ms, payloadLen);   /* the chain's commitment comes with the anchor (#164); the store's word is its bucket statement there */
                    if (named == 0 && node_name_batch(node, height, payload, payloadLen) < 0 && !node->warnedNames) {
                        fprintf(stderr, "hpplite: the store did not take batch %llu under its name (%s): readers find it only through the anchor\n",
                                (unsigned long long)height, hpplite_store_error(node->store));
                        node->warnedNames = 1;
                    }
                    txHash = NULL;
                    storedOnly = 1;
                } else {
                    txHash = hpplite_l1_commit_batch(node->l1, node->instanceId, height, h, zRef, NULL, 0);
                    if (!txHash) hpplite_error(ctx, "the chain did not take the commitment of page batch %llu (ref %s)", (unsigned long long)height, zRef);
                }
            }
            sqlite3_free(zRef);
        } else {
            txHash = hpplite_l1_submit_batch(node->l1, node->instanceId, height, payload, payloadLen);
        }
        if (!storedOnly) confirmed = node_tx_landed(node->l1, txHash, 30, zTxWhy, sizeof zTxWhy) == 1;
        if (txHash) { if (confirmed) snprintf(node->lastBatchTx, sizeof(node->lastBatchTx), "%s", txHash); if (confirmed && node->onBatchPosted) node->onBatchPosted(node->callbackArg, height, txHash); sqlite3_free(txHash); }
        if (storedOnly) confirmed = 1;
        if (confirmed) test_crash_point("after_submit");
    } else {
        confirmed = 1;                          /* l1=local: finalized here, kept nowhere */
    }
    if (!confirmed) {
        /* the transaction may have landed despite the lost answer (#49): the
        ** commits back in the queue, then what the chain holds at our height,
        ** which the adoption rebuilds from them and compares */
        int adopted;
        /* a batch the RPC refused as too large was never sent and never will be at that size (#436): the cap goes
        ** below it, by half, and the flush cuts again at once - an RPC's limit below what the network's row or the
        ** contract says (a provider's, a chain with no row) left a node that posted nothing again */
        int oversized = !storedOnly && !zStoreWhy[0] && node->l1 && hpplite_l1_submit_was_oversized(node->l1) && payloadLen > 2048;
        if (oversized) {
            size_t cap = payloadLen / 2;
            if (node->config.maxBatchBytes == 0 || cap < node->config.maxBatchBytes) node->config.maxBatchBytes = cap;
            fprintf(stderr, "hpplite: the RPC refused page batch %llu as too large (%zu bytes): batches of at most %zu bytes from now on\n",
                    (unsigned long long)height, payloadLen, node->config.maxBatchBytes);
            node->cutSmaller = 1;
        }
        hpplite_pagemode_failed(node->pm);
        adopted = node_adopt_existing(node);
        if (adopted == 1) { sqlite3_free(bytes); free(packed); free(sealed); free(framed); return height; }
        if (node->failStreak < 6) node->failStreak++;
        node->retryAt = node_current_time_ms() + (node->config.batchIntervalMs > 0 ? node->config.batchIntervalMs : 5000);
        if (zStoreWhy[0] && node->store && hpplite_store_retry_after(node->store) * 1000LL > node->retryAt - node_current_time_ms())
            node->retryAt = node_current_time_ms() + hpplite_store_retry_after(node->store) * 1000LL;     /* a 429's Retry-After (somaro#48) */
        if (zStoreWhy[0]) {
            /* an external funder's refusal (#272) and a bucket's daily cap (#288) are the funder's to lift: said once per episode, not at every flush */
            int funder = node->store && hpplite_store_waiting_on_funder(node->store);
            if (!(funder && node->warnedFunder)) hpplite_error(ctx, "page batch %llu kept pending: %s", (unsigned long long)height, zStoreWhy);
            node->warnedFunder = funder;
        } else hpplite_error(ctx, "page batch %llu not confirmed on L1%s%s%s, kept pending", (unsigned long long)height,
                             zTxWhy[0] ? " (" : "", zTxWhy, zTxWhy[0] ? ")" : "");
        sqlite3_free(bytes); free(packed); free(sealed); free(framed);
        *pMore = 0;
        return 0;
    }
    ctx->pAnchorRow = storedOnly ? &node->anchorRow : NULL;
    rc = hppliteAdvanceMetaPages(ctx, height, node->l1 ? payload : NULL, node->l1 ? payloadLen : 0, root, hpplite_pagemode_piece_more(node->pm));
    ctx->pAnchorRow = NULL;
    if (rc == SQLITE_OK) {
        hpplite_pagemode_finalized(node->pm);
        node->batchesProduced++;
        node->batchesSinceCheckpoint++;
        node->failStreak = 0;
        node->retryAt = 0;
        hpplite_error_clear(ctx);
        test_crash_point(*pMore ? "mid_series" : "after_finalize");
    } else {
        /* on the chain, not finalized here: the next flush adopts it (#90) */
        hpplite_pagemode_failed(node->pm);
        node->retryAt = 0;
        hpplite_error(ctx, "page batch %llu could not be finalized (rc=%d); adopted at the next flush", (unsigned long long)height, rc);
        height = 0;
        *pMore = 0;
    }
    sqlite3_free(bytes); free(packed); free(sealed); free(framed);
    return height;
}

static uint64_t node_flush_one(HppliteNode *node, int *pMore) {
    HppliteCtx *ctx = node->ctx;
    int frc;
    HppliteBatch *batch;
    sqlite3_int64 maxId = 0;
    uint64_t height;
    *pMore = 0;
    /* The DA limit applies to the posted bytes: leave room for the envelope */
    size_t maxBytes = node->config.maxBatchBytes;
    if (node->cipher && maxBytes > 0) {
        size_t overhead;
        if (!node->readersLoaded) node_load_readers(node);         /* the readers decide the envelope, the envelope the budget (#15) */
        overhead = node_envelope_overhead(node);
        maxBytes = maxBytes > overhead ? maxBytes - overhead : 1;
    }
    node_retry_l1(node);
    if (!node->l1 && node->wantsL1) {
        /* l1=/contract=/factory= was given but no connection came of it
        ** (no key, bad RPC, ...): finalizing locally would advance the
        ** height past batches L1 never saw. Keep everything pending. */
        if (!node->warnedNoL1) {
            hpplite_error(node->ctx, "L1 was configured but is not connected%s%s; batches are kept pending (check the key and the RPC endpoint)",
                          node->l1Why[0] ? ": " : "", node->l1Why);
            node->warnedNoL1 = 1;
        }
        return 0;
    }

    if (!node->l1 && !node->config.localOnly) {
        /* No chain at all. Finalizing here would delete the log - the one
        ** thing this is for - with nothing anywhere else. Keep it until a
        ** chain is configured; l1=local is the explicit throw-away mode (#38). */
        if (!node->warnedNoChain) {
            fprintf(stderr, "hpplite: no chain configured: the log is kept pending (%lld rows) until l1= names one; "
                            "l1=local finalizes batches locally and keeps no history\n",
                    (long long)hpplite_node_pending_count(node));
            node->warnedNoChain = 1;
        }
        *pMore = 0;
        return 0;
    }

    return node_flush_pages(node, pMore, maxBytes);
}

/* The file at the database's path is still the one this node opened (#320): removed and made again there, the node's
** descriptors (SQLite's, the page capture's) still point at the removed one, whose commits it would send as the
** rollup's while the new file gets nothing. The identity is taken at the first flush; a path that names another file,
** or none, stops the posting with one line */
static int node_file_still_ours(HppliteNode *node) {
    const char *zFile = node->db ? sqlite3_db_filename(node->db, "main") : NULL;
    struct stat st;
    if (!zFile || !zFile[0]) return 1;                                  /* an in-memory or temporary database */
    if (stat(zFile, &st) == 0) {
        if (!node->fileKnown) { node->fileKnown = 1; node->fileDev = (unsigned long long)st.st_dev; node->fileIno = (unsigned long long)st.st_ino; return 1; }
        if ((unsigned long long)st.st_dev == node->fileDev && (unsigned long long)st.st_ino == node->fileIno) return 1;
    } else if (!node->fileKnown) return 1;
    if (node->state != HPPLITE_STATE_ERROR)
        hpplite_error(node->ctx, "the database file %s was replaced or removed under this sequencer: its commits go to the file it opened, "
                      "no longer at that path; nothing more is posted - restart it on the file there now", zFile);
    node->state = HPPLITE_STATE_ERROR;
    node->syncStopped = 0;
    node->fileReplaced = 1;
    return 0;
}

static uint64_t node_flush_unlocked(HppliteNode *node) {
    uint64_t height = 0, h;
    int more;

    if (!node->ctx) return 0;
    /* a node the open hook made and no timer started (interval=0: the
    ** application flushes) starts at its first flush (#118) */
    if (node->state == HPPLITE_STATE_INIT) hpplite_node_start(node);
    if (node->config.verifyOnly) return 0;      /* a verifier rebuilds and compares; it posts nothing (#5) */
    if (!node_file_still_ours(node)) return 0;
    /* the sequencer connection posts - unless it is gone: then this one does */
    if (node->follower && !node_try_promote(node)) return 0;
    if (node->l1 && node_check_rollup(node) < 0) return 0;
    node->lastFlushTime = node_current_time_ms();

    /* Finish anything a previous attempt left on L1. With pending SQL, a
    ** batch at our height must be ours (adopt) or the chain has forked
    ** (refuse). With nothing pending it is simply history we have not seen
    ** yet - another process of this wallet posted while we were idle (a
    ** rebuild running beside the live sequencer, a resumed machine): replay
    ** it, as open does. */
    if (node->l1) {
        int rc;
        if (hpplite_node_pending_count(node) == 0 || node->walkOwed == 1 || (node_inflight_here(node) && !node->softWalked)) {
            if (hpplite_node_sync_from_l1(node, 1) < 0) {
                node->state = HPPLITE_STATE_ERROR;
                return 0;
            }
        }
        if (node->walkOwed) return 0;    /* the store's batches past the anchor are not read: nothing of ours goes before them (#382) */
        while ((rc = node_adopt_existing(node)) == 1) { }
        if (rc < 0) {
            node->state = HPPLITE_STATE_ERROR;
            node->syncStopped = 0;
            return 0;
        }
        if (rc == 2) return 0;           /* ours is on L1, waiting for the gate: nothing to post (#90) */
    }

    /* One batch per call normally; several when the size limit splits them, and again at once smaller when the RPC
    ** refused one as too large (#436: a few times at most, each half the last) */
    int cuts = 0;
    do {
        h = node_flush_one(node, &more);
        if (h == 0 && node->cutSmaller && cuts++ < 6) { node->cutSmaller = 0; node->retryAt = 0; more = 1; continue; }
        node->cutSmaller = 0;
        if (h == 0) break;
        height = h;
    } while (more);

    /* Anchor the state root on L1 once an interval of batches is complete */
    if (height && node->l1 && !node_ranges(node) && hpplite_node_should_checkpoint(node)) {
        char *txHash = hpplite_node_submit_checkpoint(node);
        if (txHash) {
            sqlite3_free(txHash);
        } else {
            hpplite_error(node->ctx, "checkpoint after batch %llu not submitted; will retry",
                    (unsigned long long)height);
        }
    }
    return height;
}

/*
** Flush pending SQL to create a batch and post to L1.
*/
uint64_t hpplite_node_flush_batch(HppliteNode *node) {
    pthread_mutex_t *mutex;
    uint64_t height;

    if (!node) return 0;
    mutex = (pthread_mutex_t *)node->flushMutex;
    if (mutex) pthread_mutex_lock(mutex);
    /* An explicit flush reads the lease afresh; only the timer uses the cache */
    node->leaseRecheckAt = 0;
    node->retryAt = 0;
    height = node_flush_unlocked(node);
    hpplite_node_spend_check(node);
    if (mutex) pthread_mutex_unlock(mutex);
    return height;
}

void hpplite_node_spend_check(HppliteNode *node) {
    time_t now = time(NULL);
    char w[200] = "";
    int hours = node && node->config.lowBalanceHours ? node->config.lowBalanceHours : 72;
    double wei = -1;
    uint64_t span = 0;
    /* a rate from five minutes of history at least (a burst at start is not a rate), checked every 30 s;
    ** HPPLITE_SPEND_CHECK_SECONDS sets both (tests) */
    const char *zTest = getenv("HPPLITE_SPEND_CHECK_SECONDS");
    long every = zTest && atol(zTest) > 0 ? atol(zTest) : 30;
    uint64_t minSpan = zTest && atol(zTest) > 0 ? (uint64_t)atol(zTest) : 300;
    if (!node || !node->l1 || !node->spend || now - node->spendCheckedAt < every) return;
    node->spendCheckedAt = now;
    if (hpplite_l1_eth_balance(node->l1, &wei) == 0) hpplite_spend_eth_sample(node->spend, wei);
    else wei = -1;
    if (hours > 0) {
        uint64_t spent = hpplite_spend_since(node->spend, 86400, &span);
        uint8_t b[32];
        static const uint8_t zero24[24];
        if (spent && span >= minSpan && hpplite_node_store_balance(node, b) == 0 && memcmp(b, zero24, 24) == 0) {
            uint64_t bal = 0;
            for (int i = 24; i < 32; i++) bal = (bal << 8) | b[i];
            double perHour = (double)spent * 3600.0 / (double)span, left = (double)bal / perHour;
            if (left < hours) snprintf(w, sizeof w, "USDC.e for about %.0f h at the recent rate (%llu left, %.0f an hour)", left, (unsigned long long)bal, perHour);
        }
        double ethSpent = hpplite_spend_eth_spent(node->spend, &span);
        if (ethSpent > 0 && span >= minSpan && wei >= 0) {
            double perHour = ethSpent * 3600.0 / (double)span, left = wei / perHour;
            size_t n = strlen(w);
            if (left < hours) snprintf(w + n, sizeof w - n, "%sETH for about %.0f h at the recent rate (%.6f ETH left)", n ? "; " : "", left, wei / 1e18);
        }
    }
    if (w[0] && strcmp(w, node->spendWarning) != 0 && !node->spendWarning[0]) fprintf(stderr, "hpplite: warning: %s (HPPLITE_LOW_BALANCE=%d)\n", w, hours);
    else if (!w[0] && node->spendWarning[0]) fprintf(stderr, "hpplite: the balance warning cleared\n");
    snprintf(node->spendWarning, sizeof node->spendWarning, "%s", w);
}

/*
** Bring the local database up to date with L1.
*/
/*
** Recovery (#167): the batches the store holds above the chain's height,
** read by their names, applied, and taken as this node's own, so a sequencer
** that starts where the last one died (another machine, a fresh file) loses
** nothing that reached the store. A name is taken only when its signature
** recovers to this node's wallet (the one sequencer key) and the batch
** applies on top of what is already here; the walk stops at the first height
** without one. Each recovered batch gets its _hpplite_unanchored row (the
** content reference, the chain hash before and after), so the next anchor
** names it. Once per node: a restart on the same file starts past them.
*/
/* The sidecar's in-flight mark, left by a process before this one, is at this node's height: a batch posted and not
** finalized - the process died between the two (#388). The chain's side of it is node_adopt_existing's; a store under
** ranges may hold it under its name, which the walk reads - past the anchored height too, and with commits pending:
** the application's, made while the sequencer was down, go after it. Made again from the file it took the name with
** other bytes, and a replica that had read the first was on a batch the history no longer had */
static int node_inflight_here(HppliteNode *node) {
    return node->pm && node->lockFd >= 0 && !node->inflightMine && node_ranges(node)
           && node->ctx->inflightHeight && node->ctx->inflightHeight == node->ctx->blockHeight;
}
/* ...and the bytes the store gave under that name are that batch: the root the mark recorded */
static int node_inflight_at_store(HppliteNode *node, uint64_t h, const uint8_t *data, size_t n) {
    HppliteBatch *batch;
    HpplitePageBatch *b;
    int same;
    if (!node_inflight_here(node) || h != node->ctx->inflightHeight || !(batch = node_decode_batch(node, h, data, n))) return 0;
    b = hpplite_pagebatch_decode(batch->pPagesRaw, batch->nPagesRaw);
    same = b && memcmp(node->ctx->inflightRoot, b->root, 32) == 0;
    if (b) hpplite_pagebatch_free(b);
    hpplite_batch_free(batch);
    return same;
}

static int node_soft_walk(HppliteNode *node) {
    char c[43], d[43], name[80], *p, cid[64];
    const char *zDa;
    unsigned char da[20], me[20], who[20], inst[32], k[32], before[32], after[32], digest[32];
    uint8_t sig[65];
    uint64_t first = 0, last = 0;
    int owed = 0;
    if (node->softWalked || !node_ranges(node) || node->follower || !node->ctx) return 0;
    if (hpplite_l1_get_addresses(node->l1, c, d) != 0 || hpplite_l1_get_my_address(node->l1, me) != 0) {
        node->walkOwed = 1;                                          /* the chain did not say whose names to read: not "no names" (#382) */
        return 0;
    }
    node->softWalked = 1;
    zDa = d[0] ? d : c;
    if (strlen(zDa) != 42 || hpplite_hex_to_bytes(zDa + 2, da, 20) != 20) return 0;
    uint64_t start = node->ctx->blockHeight;                    /* where the walk starts: read ahead only past it */
    for (;;) {
        uint64_t h = node->ctx->blockHeight, chainId, ms = 0;
        size_t n = 0;
        uint8_t *data;
        HppliteBatch *batch;
        int rc, saved, held;
        sqlite3_stmt *q = NULL;
        snprintf(name, sizeof name, "%.40s-%llu", zDa + 2, (unsigned long long)h);
        for (p = name; *p && *p != '-'; p++) if (*p >= 'A' && *p <= 'F') *p = (char)(*p - 'A' + 'a');
        if (h > start) node_names_ahead(node, h, 0);                 /* past the first name found, the rest together (#195); a fresh rollup asks for one */
        hpplite_store_take_status(node->store);
        data = node_get_named(node, h, name, &n, sig, inst);
        if (!data) {
            /* the first height the store has no name for (its 404; a store that is not a pin store says nothing,
            ** -1): the end. A store that did not answer, or answered anything else (a 5xx, a 429, a parked bucket's
            ** 410), has not said so (#382): taken for the end, a successor went on at this height and its first
            ** batch took the name of the lost host's - every batch past the anchor gone from the history. The walk
            ** is owed: nothing is posted, to the store or the chain, until it is made */
            long st = hpplite_store_take_status(node->store);
            if (st != 404 && st != -1 && h == start) {
                /* ...unless nobody ever held this rollup's lease: a name is signed by the sequencer holding it, so
                ** a new rollup has none at any store, and the chain carries its batches while the store is away */
                static const unsigned char zero[32];
                HppliteL1State *ls = hpplite_l1_get_state(node->l1);
                if (ls && memcmp(ls->sequencerInstance, zero, 32) == 0) st = 404;
                if (ls) hpplite_l1_state_free(ls);
            }
            if (st != 404 && st != -1) {
                owed = 1;
                if (!strstr(node->ctx->zLastError, "past the anchor are not read"))
                    hpplite_error(node->ctx, "the store did not give batch %llu (%s): the batches past the anchor are not read; nothing is posted until they are",
                                  (unsigned long long)h, hpplite_store_error(node->store));
                node->retryAt = node_current_time_ms() + (node->config.batchIntervalMs > 5000 ? node->config.batchIntervalMs : 5000);
            }
            break;
        }
        if ((hpplite_node_pending_count(node) > 0 || node_inflight_here(node)) && !node_adopting(node) && !node_inflight_at_store(node, h, data, n)) {
            /* the walk made late, the application's commits already in the file: the store's batches are not in it,
            ** and a batch of this file would take their place in the history. Neither is written over (#382). The
            ** batch this node left in flight is in the file, whatever came after it: taken as posted below (#388);
            ** another batch under its name is not, and the in-flight commit is one of the file's own */
            hpplite_error(node->ctx, "the store holds batch %llu past the anchor, which this file does not have, and the file has commits of its own: nothing is posted. "
                          "Restart on an empty file to rebuild it from the history, or with adopt=on to keep this file as the state", (unsigned long long)h);
            node->state = HPPLITE_STATE_ERROR;
            owed = 2;
            free(data);
            break;
        }
        chainId = hpplite_l1_chain_id(node->l1);
        if (!chainId) chainId = hpplite_l1_default_chain_id();
        if (hpplite_store_batch_signer(da, chainId, inst, h, data, n, sig, who) != 0 || memcmp(who, me, 20) != 0) {
            char zw[41];
            hpplite_bytes_to_hex(who, 20, zw);
            hpplite_error(node->ctx, "batch %llu at the store under its name is signed by 0x%s, not this wallet: not recovered, nothing past it either", (unsigned long long)h, zw);
            free(data);
            break;
        }
        batch = node_decode_batch(node, h, data, n);
        if (!batch) { hpplite_error(node->ctx, "batch %llu at the store could not be read; recovery stops before it", (unsigned long long)h); free(data); break; }
        batch->pPosted = data; batch->nPosted = n; batch->bOwnsPosted = 1;
        memcpy(before, node->ctx->chainHash, 32);
        held = strstr(node->ctx->zLastError, "the file is held by another connection") != NULL;
        if (held) { node->ctx->quiet = 1; node->ctx->zQuietError[0] = 0; }   /* said already: tried again without saying it at every flush */
        node->undoArmed = 1;                                         /* the store's word alone: taken back where it does not apply (#424) */
        node->fileOffRoot = 0;
        rc = (node->pm && !node->config.verifyOnly && node->lockFd >= 0) ? node_adopt_pages(node, batch) : node_apply_pages(node, batch);
        node->undoArmed = 0;
        node->ctx->quiet = 0;
        if (rc == SQLITE_BUSY) {
            /* the store gave the batch and its pages cannot be written yet: the application holds the file. Not the
            ** end of the names either (#387): taken for it, the node said "synced" and its next batch took this name.
            ** Owed, as a store that did not answer is */
            owed = 1;
            if (!held)
                hpplite_error(node->ctx, "batch %llu at the store is not applied (the file is held by another connection): the batches past the anchor are not read; nothing is posted until they are",
                              (unsigned long long)h);
            node->retryAt = node_current_time_ms() + (node->config.batchIntervalMs > 5000 ? node->config.batchIntervalMs : 5000);
            hpplite_batch_free(batch);
            break;
        }
        if (held && rc != SQLITE_OK && node->ctx->zQuietError[0]) hpplite_error(node->ctx, "%s", node->ctx->zQuietError);
        if (rc != SQLITE_OK && node->fileOffRoot) {
            /* the file is no height's state (a kill while a batch's pages were written, a file restored beside its
            ** sidecar), and the batch was not tried on it: not a name to write over. A batch of this file would put
            ** half of another into the history (#425). The reason is said where it was found */
            node->state = HPPLITE_STATE_ERROR;
            owed = 2;
            hpplite_batch_free(batch);
            break;
        }
        if (rc != SQLITE_OK || node->ctx->blockHeight != h + 1) {
            hpplite_error(node->ctx, "batch %llu at the store does not apply on this history (rc=%d); recovery stops before it", (unsigned long long)h, rc);
            hpplite_batch_free(batch);
            break;
        }
        hpplite_keccak256(data, n, k);
        hpplite_chain_hash_next(before, h, k, after);
        hpplite_store_sha256(data, n, digest);
        hpplite_store_cid_from_sha256(digest, cid);
        hpplite_pagebatch_meta(batch->pPagesRaw, batch->nPagesRaw, &ms, NULL);     /* for the manifest, as the flush that wrote it would have kept (#397) */
        rc = hppliteBkBegin(node->ctx, 1);
        if (rc == SQLITE_OK) {
            saved = hppliteBkEnter(node->ctx);
            rc = sqlite3_prepare_v2(node->ctx->bkDb, "INSERT OR REPLACE INTO _hpplite_unanchored(height, hash, ref, receipt, chain_before, chain_after, root, time_ms, bytes) VALUES(?1, ?2, ?3, NULL, ?4, ?5, NULL, ?6, ?7)", -1, &q, NULL);
            if (rc == SQLITE_OK) {
                sqlite3_bind_int64(q, 6, (sqlite3_int64)ms);
                sqlite3_bind_int64(q, 7, (sqlite3_int64)n);
                sqlite3_bind_int64(q, 1, (sqlite3_int64)h);
                sqlite3_bind_blob(q, 2, k, 32, SQLITE_STATIC);
                sqlite3_bind_text(q, 3, cid, -1, SQLITE_STATIC);
                sqlite3_bind_blob(q, 4, before, 32, SQLITE_STATIC);
                sqlite3_bind_blob(q, 5, after, 32, SQLITE_STATIC);
                rc = sqlite3_step(q) == SQLITE_DONE ? SQLITE_OK : SQLITE_ERROR;
            }
            sqlite3_finalize(q);
            hppliteBkLeave(node->ctx, saved);
            rc = hppliteBkEnd(node->ctx, rc);
        }
        hpplite_batch_free(batch);
        if (rc != SQLITE_OK) { hpplite_error(node->ctx, "batch %llu recovered but its row for the anchor could not be written (rc=%d)", (unsigned long long)h, rc); break; }
        if (!first) first = h;
        last = h;
        node->batchesProduced++;
        node->batchesSinceCheckpoint++;
    }
    if (first) {
        fprintf(stderr, "hpplite: recovered batches %llu-%llu from the store (signed by this wallet, not yet anchored): the next anchor takes them\n",
                (unsigned long long)first, (unsigned long long)last);
        node->anchorAt = 0;                                          /* the timer anchors them soon */
    }
    if (node->walkOwed == 1 && !owed && strstr(node->ctx->zLastError, "past the anchor are not read")) hpplite_error_clear(node->ctx);   /* made now: its line is taken back */
    node->walkOwed = owed;
    if (owed == 1) node->softWalked = 0;                             /* made again, from the height it reached */
    return first ? (int)(last - first + 1) : 0;
}

/*
** The soft tier for a verifier (#166): the batches the store holds under the
** rollup's names past the anchored height, applied as they arrive, so a
** replica follows within a flush interval instead of an anchor interval.
** Each one must be signed by the coordinator's sequencerWallet() and apply on
** this history; the chain hash after each is kept, and the next range
** commitment that lands inside them must name the same one - else the store
** served batches the chain did not commit (equivocation, a stale store) and
** this replica's soft state is not the rollup's.
*/
static int node_soft_follows(HppliteNode *node) {
    /* with a stop too (#390): --to and --at past the last anchor read the store's batches up to the stop */
    return node && node->config.verifyOnly && node->store && node->l1 && !node->softStopped && hpplite_l1_has_ranges(node->l1);
}

static int node_soft_push(HppliteNode *node, uint64_t h, const unsigned char before[32], const unsigned char after[32]) {
    if (!node->softFirst) { node->softFirst = h; node->nSoft = 0; memcpy(node->softBase, before, 32); }
    if (node->nSoft == node->nSoftAlloc) {
        size_t n = node->nSoftAlloc ? node->nSoftAlloc * 2 : 64;
        unsigned char (*a)[32] = realloc(node->softChain, n * 32);
        if (!a) return -1;
        node->softChain = a;
        node->nSoftAlloc = n;
    }
    memcpy(node->softChain[node->nSoft++], after, 32);
    return 0;
}

static void node_soft_clear(HppliteNode *node) {
    node->softFirst = 0;
    node->nSoft = 0;
}

/* the name of height h at the store: "<da hex, lower case>-<h>" */
static int node_store_name(HppliteNode *node, uint64_t h, char name[80], unsigned char da[20]) {
    char c[43], d[43], *p;
    const char *zDa;
    if (hpplite_l1_get_addresses(node->l1, c, d) != 0) return -1;
    zDa = d[0] ? d : c;
    if (strlen(zDa) != 42 || hpplite_hex_to_bytes(zDa + 2, da, 20) != 20) return -1;
    snprintf(name, 80, "%.40s-%llu", zDa + 2, (unsigned long long)h);
    for (p = name; *p && *p != '-'; p++) if (*p >= 'A' && *p <= 'F') *p = (char)(*p - 'A' + 'a');
    return 0;
}

/* The store's names from h on, asked ahead (#195, #413): a window of HPPLITE_STORE_PARALLEL names runs ahead of the
** reading, and each call asks for the names it has not asked for yet - a name is asked ahead once, since a name
** past the last one the store holds is a 404, which is not kept. A read out of the window begins it again at h.
** A store that answers runs of names (#404) is asked for runs of them: the names are asked ahead twice as far as
** they have been read in a row, to HPPLITE_STORE_PARALLEL runs - one run for a sync that finds a few batches - and
** a read by name the store did not answer (node_get_named) begins the window again after it, since the runs asked
** for past the last name gave nothing */
static void node_names_ahead(HppliteNode *node, uint64_t h, uint64_t last) {
    char names[HPPLITE_STORE_AHEAD_MAX][80];
    const char *z[HPPLITE_STORE_AHEAD_MAX];
    unsigned char da[20];
    int n = 0, want = hpplite_store_parallel();
    uint64_t k;
    if (want <= 1) return;
    if (h < node->namesFrom || h > node->namesNext) { node->namesNext = h; node->namesRow = 0; }
    node->namesFrom = h;
    if (hpplite_store_runs(node->store)) {
        HppliteStoreAhead a[HPPLITE_STORE_AHEAD_MAX];
        uint64_t reach = 2 * (uint64_t)++node->namesRow;
        if (node_store_name(node, h, names[0], da) != 0) return;
        names[0][40] = 0;
        if (reach > (uint64_t)want * HPPLITE_STORE_RUN_MAX) reach = (uint64_t)want * HPPLITE_STORE_RUN_MAX;
        memset(a, 0, sizeof a);
        for (k = node->namesNext; k < h + reach && (!last || k <= last) && n < want; k += HPPLITE_STORE_RUN_MAX, n++) {
            a[n].zDa = names[0];
            a[n].from = k;
            a[n].limit = last && last - k + 1 < HPPLITE_STORE_RUN_MAX ? (int)(last - k + 1) : HPPLITE_STORE_RUN_MAX;
        }
        if ((n = hpplite_store_ahead(node->store, a, n)) > 0) node->namesNext = a[n - 1].from + (uint64_t)a[n - 1].limit;
        return;
    }
    for (k = node->namesNext; k < h + (uint64_t)want && (!last || k <= last); k++) {
        if (node_store_name(node, k, names[n], da) != 0) break;
        z[n] = names[n]; n++;
    }
    hpplite_store_ahead_names(node->store, z, n);
    node->namesNext = k > node->namesNext ? k : node->namesNext;
}

/* the batch the store holds under height h's name. One it does not give ends the names asked ahead in runs there
** (#404): the next reading asks from the height after it, where a name asked ahead singly is asked for once */
static uint8_t *node_get_named(HppliteNode *node, uint64_t h, const char *name, size_t *pLen, uint8_t sig[65], unsigned char inst[32]) {
    uint8_t *data = hpplite_store_get_named(node->store, name, pLen, sig, inst);
    if (!data && node->namesNext > h && hpplite_store_runs(node->store)) node->namesNext = h;
    return data;
}

/* The chain hash the range commitment ending at `height` names (0 when none ends there; height 0: zero) */
static int node_range_chain(HppliteNode *node, uint64_t height, unsigned char out[32]) {
    HppliteRange r;
    int ok;
    if (height == 0) { memset(out, 0, 32); return 0; }
    memset(&r, 0, sizeof r);
    if (hpplite_l1_get_range(node->l1, height, &r) != 0) return -1;
    ok = r.toHeight == height;
    if (ok) memcpy(out, r.chainHashAfter, 32);
    hpplite_l1_range_clear(&r);
    return ok ? 0 : -1;
}

/* A soft state from before this process (the file is past the anchored height): its chain hashes again,
** from the store's names folded on the chain's hash at the anchored height; they must end at the file's */
static int node_soft_recount(HppliteNode *node, uint64_t anchored) {
    unsigned char chain[32], after[32], k[32], da[20], inst[32];
    uint8_t sig[65];
    char name[80];
    uint64_t h;
    if (node_range_chain(node, anchored, chain) != 0) return -1;
    node_soft_clear(node);
    for (h = anchored + 1; h < node->ctx->blockHeight; h++) {
        size_t n = 0;
        uint8_t *data;
        node_names_ahead(node, h, node->ctx->blockHeight - 1);
        if (node_store_name(node, h, name, da) != 0 || !(data = node_get_named(node, h, name, &n, sig, inst))) return -1;
        hpplite_keccak256(data, n, k);
        free(data);
        hpplite_chain_hash_next(chain, h, k, after);
        if (node_soft_push(node, h, chain, after) != 0) return -1;
        memcpy(chain, after, 32);
    }
    return memcmp(chain, node->ctx->chainHash, 32) == 0 ? 0 : -1;
}

/* A page-mode replica's file from another one, page by page (#166): the sequencer's bytes as they are -
** sqlite3_backup would move the schema cookie, and the next batch's diffs on page 1 would land on another
** page than the sequencer's. Page 1's change counter moves past this file's, so its readers notice. */
static int node_copy_pages_raw(HppliteNode *node, HppliteNode *from) {
    const char *zFile = sqlite3_db_filename(node->db, "main");
    sqlite3 *adb = NULL;
    sqlite3_file *pf = NULL, *pf2 = NULL;
    sqlite3_int64 size = 0, off;
    unsigned char *page = NULL, hdr[100];
    unsigned counter = 0;
    int ps, rc;
    if (!node->pm || !from->pm || (ps = hpplite_pagemode_page_size(from->pm)) <= 0) return SQLITE_MISUSE;
    hpplite_internal_open_begin();
    rc = sqlite3_open_v2(zFile, &adb, SQLITE_OPEN_READWRITE, NULL);
    hpplite_internal_open_end();
    if (rc != SQLITE_OK) { if (adb) sqlite3_close(adb); return rc; }
    sqlite3_busy_timeout(adb, 5000);
    rc = sqlite3_exec(adb, "BEGIN EXCLUSIVE", NULL, NULL, NULL);
    if (rc == SQLITE_OK) rc = sqlite3_file_control(adb, "main", SQLITE_FCNTL_FILE_POINTER, &pf);
    if (rc == SQLITE_OK) rc = sqlite3_file_control(from->db, "main", SQLITE_FCNTL_FILE_POINTER, &pf2);
    if (rc == SQLITE_OK && (!pf || !pf->pMethods || !pf2 || !pf2->pMethods || !(page = sqlite3_malloc(ps)))) rc = SQLITE_ERROR;
    if (rc == SQLITE_OK) rc = pf2->pMethods->xFileSize(pf2, &size);
    if (rc == SQLITE_OK) {
        int r1 = pf->pMethods->xRead(pf, hdr, 100, 0);
        if (r1 == SQLITE_OK) counter = ((unsigned)hdr[24] << 24) | ((unsigned)hdr[25] << 16) | ((unsigned)hdr[26] << 8) | hdr[27];
    }
    for (off = 0; rc == SQLITE_OK && off < size; off += ps) {
        rc = pf2->pMethods->xRead(pf2, page, ps, off);
        if (rc == SQLITE_OK && off == 0) {
            counter++;
            page[24] = (unsigned char)(counter >> 24); page[25] = (unsigned char)(counter >> 16); page[26] = (unsigned char)(counter >> 8); page[27] = (unsigned char)counter;
            memcpy(page + 92, page + 24, 4);
            page[18] = page[19] = 1;
        }
        if (rc == SQLITE_OK) rc = pf->pMethods->xWrite(pf, page, ps, off);
    }
    if (rc == SQLITE_OK) rc = pf->pMethods->xTruncate(pf, size);
    if (rc == SQLITE_OK) rc = pf->pMethods->xSync(pf, SQLITE_SYNC_NORMAL);
    sqlite3_exec(adb, "ROLLBACK", NULL, NULL, NULL);             /* nothing of SQLite's to commit; the lock goes */
    sqlite3_close(adb);
    sqlite3_free(page);
    return rc;
}

/* After a disagreement (#166 step 3): this replica again, from the chain and the store. A second
** verifier builds it in <db>-rebuild.db with this node's key and chain connection; sqlite3_backup
** copies it into this connection's database - atomic for readers, the connections stay open - or, a
** page-mode file, its pages are copied as they are and the sidecar by backup; the bookkeeping is
** reloaded. One edge: a page-mode copy keeps the sequencer's schema cookie, so another connection
** holding a schema parsed at that same cookie number from the other history would not reparse it. 0, or -1 with this node as it was. */
static int node_soft_rebuild(HppliteNode *node) {
    HppliteNodeConfig cfg;
    HppliteNode *n2;
    char *zTmp;
    static const char *aSuffix[] = { "", "-wal", "-shm", "-hpplite.db", "-hpplite.db-wal", "-hpplite.db-shm", NULL };
    int rc = -1, saved, i;
    if (!node->config.verifyOnly || !node->config.dbPath || !node->db) return -1;
    zTmp = sqlite3_mprintf("%s-rebuild.db", node->config.dbPath);
    if (!zTmp) return -1;
    for (i = 0; aSuffix[i]; i++) { char *z = sqlite3_mprintf("%s%s", zTmp, aSuffix[i]); if (z) unlink(z); sqlite3_free(z); }
    cfg = node->config;
    cfg.dbPath = zTmp;
    cfg.verifyOnly = 1;
    n2 = hpplite_node_create(&cfg);
    if (n2) {
        if (node->hasViewKey) hpplite_node_set_view_key(n2, node->viewKey);
        else if (node->hasEncKey && !node->config.hasPrivkey) hpplite_node_set_batch_key(n2, node->encKey);
        hpplite_node_set_l1(n2, node->l1);
        n2->ownsL1 = 0;
        if (hpplite_node_sync_from_l1(n2, 1) >= 0 && n2->state != HPPLITE_STATE_ERROR) {
            sqlite3_backup *b;
            saved = hppliteInternalBegin(node->ctx);          /* HPPLite's own write: no capture, no commit-hook refusal */
            if (node->pm && n2->pm) rc = node_copy_pages_raw(node, n2) == SQLITE_OK ? 0 : -1;
            else {
                b = sqlite3_backup_init(node->db, "main", n2->db, "main");
                rc = b && sqlite3_backup_step(b, -1) == SQLITE_DONE ? 0 : -1;
                if (b) sqlite3_backup_finish(b);
            }
            if (rc == 0 && node->ctx->bkDb && node->ctx->bkDb != node->db && n2->ctx->bkDb && n2->ctx->bkDb != n2->db) {
                b = sqlite3_backup_init(node->ctx->bkDb, "main", n2->ctx->bkDb, "main");
                rc = b && sqlite3_backup_step(b, -1) == SQLITE_DONE ? 0 : -1;
                if (b) sqlite3_backup_finish(b);
            }
            hppliteInternalEnd(node->ctx, saved);
            if (rc == 0) {
                hppliteLoadMeta(node->ctx);
                if (node->pm && n2->pm) hpplite_pagemode_take_root(node->pm, n2->pm);   /* the file's page tree is the copy's */
                node_soft_clear(node);
                for (size_t k = 0; k < n2->nSoft; k++) node_soft_push(node, n2->softFirst + k, k ? n2->softChain[k - 1] : n2->softBase, n2->softChain[k]);
                node->softStopped = 0;
                node->state = HPPLITE_STATE_RUNNING;
                hpplite_error_clear(node->ctx);
                fprintf(stderr, "hpplite: rebuilt from the chain and the store: height %llu, soft to %llu\n",
                        (unsigned long long)(node->softFirst ? node->softFirst : node->ctx->blockHeight), (unsigned long long)node->ctx->blockHeight);
            }
        }
        n2->l1 = NULL;
        hpplite_node_destroy(n2);
    }
    for (i = 0; aSuffix[i]; i++) { char *z = sqlite3_mprintf("%s%s", zTmp, aSuffix[i]); if (z) unlink(z); sqlite3_free(z); }
    sqlite3_free(zTmp);
    return rc;
}

/* The anchor moved to `anchored`: the soft batches up to it are hard if the chain names what was applied */
static int node_soft_settle(HppliteNode *node, uint64_t anchored) {
    uint64_t end = node->softFirst + node->nSoft - 1;
    unsigned char chain[32];
    if (!node->softFirst || anchored < node->softFirst) return 0;
    if (anchored > end) { node_soft_clear(node); return 0; }      /* past them: the replay from end+1 and the final check compare */
    if (node_range_chain(node, anchored, chain) != 0) return 0;   /* asked again at the next sync */
    if (memcmp(chain, node->softChain[anchored - node->softFirst], 32) != 0) {
        node->softStopped = 1;
        node->state = HPPLITE_STATE_ERROR;
        hpplite_error(node->ctx, "the chain's commitment at height %llu names another chain hash than the batches the store served past height %llu: "
                      "this replica's soft state from %llu on is not the rollup's (equivocation, or a stale store); rebuilding it",
                      (unsigned long long)anchored, (unsigned long long)(node->softFirst - 1), (unsigned long long)node->softFirst);
        node->softDisagreements++;
        return node_soft_rebuild(node) == 0 ? 1 : -1;
    }
    if (anchored == end) node_soft_clear(node);
    else {
        size_t drop = (size_t)(anchored - node->softFirst + 1);
        memcpy(node->softBase, node->softChain[drop - 1], 32);
        memmove(node->softChain, node->softChain + drop, (node->nSoft - drop) * 32);
        node->nSoft -= drop;
        node->softFirst = anchored + 1;
    }
    return 0;
}

/* Past the anchored height: the store's next names, checked, applied */
static int node_soft_follow(HppliteNode *node) {
    HppliteL1State *st;
    unsigned char seq[20], da[20], who[20], inst[32], k[32], before[32], after[32];
    uint8_t sig[65];
    char name[80];
    int applied = 0;
    if (!node_soft_follows(node) || !(st = hpplite_l1_get_state(node->l1))) return 0;
    memcpy(seq, st->sequencerWallet, 20);
    hpplite_l1_state_free(st);
    node->softRefused = 0;
    for (;;) {
        uint64_t h = node->ctx->blockHeight, chainId = hpplite_l1_chain_id(node->l1);
        size_t n = 0;
        uint8_t *data;
        HppliteBatch *batch;
        int rc;
        if (!chainId) chainId = hpplite_l1_default_chain_id();
        if ((node->syncTo && h > node->syncTo) || node->syncAtReached) break;    /* a verifier's stop (#390), as on the chain */
        if (applied) node_names_ahead(node, h, 0);    /* past the first new batch, the rest together (#195); an idle sync asks for one */
        if (node_store_name(node, h, name, da) != 0 || !(data = node_get_named(node, h, name, &n, sig, inst))) break;
        if (hpplite_store_batch_signer(da, chainId, inst, h, data, n, sig, who) != 0 || memcmp(who, seq, 20) != 0) {
            fprintf(stderr, "hpplite: batch %llu at the store is not signed by the rollup's sequencer: the soft tier stops before it\n", (unsigned long long)h);
            free(data);
            node->softRefused = h;
            break;
        }
        batch = node_decode_batch(node, h, data, n);
        if (!batch) { free(data); node->softRefused = h; break; }
        batch->pPosted = data; batch->nPosted = n; batch->bOwnsPosted = 1;
        if (node->syncAtMs) {
            /* a stop by time (#205), past the anchor (#390): the same rule as for the chain's batches */
            uint64_t ms = 0;
            int more = 0;
            hpplite_pagebatch_meta(batch->pPagesRaw, batch->nPagesRaw, &ms, &more);
            if (ms > node->syncAtMs && !node->syncAtInFlight) { hpplite_batch_free(batch); node->syncAtReached = 1; break; }
            node->syncAtInFlight = more;
            node->lastAppliedMs = ms;
        }
        hpplite_keccak256(data, n, k);
        memcpy(before, node->ctx->chainHash, 32);
        hpplite_chain_hash_next(before, h, k, after);
        node->undoArmed = 1;                          /* as the sequencer's walk: taken back where it does not apply (#424) */
        node->fileOffRoot = 0;
        rc = node_apply_pages(node, batch);
        node->undoArmed = 0;
        hpplite_batch_free(batch);
        if (rc != SQLITE_OK && node->fileOffRoot) {
            /* the file's fault and not the batch's (#425): what this replica serves is no height's state */
            node->state = HPPLITE_STATE_ERROR;
            node->softRefused = h;
            break;
        }
        if (rc != SQLITE_OK || node->ctx->blockHeight != h + 1) {
            fprintf(stderr, "hpplite: batch %llu at the store does not apply on this history (rc=%d): the soft tier stops before it\n", (unsigned long long)h, rc);
            node->softRefused = h;
            break;
        }
        if (node_soft_push(node, h, before, after) != 0) break;
        applied++;
    }
    return applied;
}

/*
** A rollup's batches listed without a rebuild (#397): what a platform shows a person choosing a moment for
** hpplite-verify --at. The anchored ranges' manifests are read - each the bytes the chain's digest names, folding
** to the anchored chain hash and beginning from the range's before it; one read a range, a window of them asked
** ahead (#413) - and every batch of a manifest that names each one's time and bytes (the sequencer writes them
** since v0.12.0) is an entry; a range whose manifest names none is one entry, as is one the store no longer holds
** (keep=, #223). Past the last anchor the store's names are read one by one, each signed by the rollup's sequencer,
** the time from the batch's head. No batch of an anchored range is read: a manifest's times and sizes are the
** sequencer's word, under the digest the chain anchored, and no rebuild checks them against the batches.
*/
int hpplite_node_list(HppliteNode *node, HppliteListFn fn, void *arg) {
    HppliteRange w[HPPLITE_STORE_AHEAD_MAX];
    char cids[HPPLITE_STORE_AHEAD_MAX][64], name[80];
    const char *refs[HPPLITE_STORE_AHEAD_MAX];
    unsigned char prev[32] = {0}, seq[20], da[20], who[20], inst[32];
    uint8_t sig[65];
    uint64_t anchored = 0, total = 0, next = 1, h, chainId;
    HppliteL1State *st;
    pthread_mutex_t *mutex;
    int nw = 0, par = hpplite_store_parallel(), rc = 0, i, named = 0;
    if (!node || !node->ctx || !fn) return -1;
    mutex = (pthread_mutex_t *)node->flushMutex;
    if (mutex) pthread_mutex_lock(mutex);
    if (!node->l1 || !node->store || !hpplite_l1_has_ranges(node->l1)) {
        hpplite_error(node->ctx, "list: a listing reads a rollup whose batches are at a store, anchored in ranges: %s",
                      !node->l1 ? "no chain connection" : !node->store ? "no store= names one" : "this chain takes no ranges");
        rc = -1;
    } else if (hpplite_l1_get_da_state(node->l1, &anchored, &total, NULL) != 0) {
        hpplite_error(node->ctx, "list: the chain's state could not be read");
        rc = -1;
    }
    if (par < 1) par = 1;
    if (par > HPPLITE_STORE_AHEAD_MAX) par = HPPLITE_STORE_AHEAD_MAX;
    while (rc == 0) {
        HppliteListed e;
        size_t n = 0;
        uint8_t *text;
        while (nw < par && next <= anchored) {
            memset(&w[nw], 0, sizeof w[nw]);
            if (hpplite_l1_get_range(node->l1, next, &w[nw]) != 0 || w[nw].fromHeight != next || w[nw].toHeight < next) {
                hpplite_l1_range_clear(&w[nw]);
                hpplite_error(node->ctx, "list: batch %llu is not the first of a range the chain anchored (a listing reads a rollup whose batches are at a store)", (unsigned long long)next);
                rc = -1;
                break;
            }
            hpplite_store_cid_from_sha256(w[nw].manifestDigest, cids[nw]);
            next = w[nw].toHeight + 1;
            nw++;
        }
        if (rc != 0 || nw == 0) break;
        for (i = 0; i < nw; i++) refs[i] = cids[i];
        hpplite_store_ahead_refs(node->store, refs, nw);
        memset(&e, 0, sizeof e);
        e.from = w[0].fromHeight; e.to = w[0].toHeight; e.anchored = 1;
        text = hpplite_store_get(node->store, cids[0], &n);
        if (!text) {
            if (hpplite_store_take_status(node->store) == 404) rc = fn(arg, &e);        /* let go of at the store (keep=) */
            else {
                hpplite_error(node->ctx, "list: range %llu-%llu: the store did not give the manifest %s: %s", (unsigned long long)e.from, (unsigned long long)e.to, cids[0], hpplite_store_error(node->store));
                rc = -1;
            }
        } else {
            /* the first range's begins from whatever it says, as a rebuild from batch 1 takes it */
            cJSON *m = node_manifest_checked(node, &w[0], text, n, e.from > 1 ? prev : NULL);
            const cJSON *b, *arr = m ? cJSON_GetObjectItemCaseSensitive(m, "batches") : NULL;
            int all = 1;
            free(text);
            e.held = 1;
            cJSON_ArrayForEach(b, arr) {
                const cJSON *t = cJSON_GetObjectItemCaseSensitive(b, "t"), *nb = cJSON_GetObjectItemCaseSensitive(b, "n");
                if (!cJSON_IsNumber(t) || !cJSON_IsNumber(nb) || t->valuedouble < 1 || nb->valuedouble < 1) { all = 0; break; }
            }
            if (!m) rc = -1;
            else if (!all) rc = fn(arg, &e);            /* a manifest from before the times: the range */
            else {
                h = e.from;
                cJSON_ArrayForEach(b, arr) {
                    e.from = e.to = h++;
                    e.timeMs = (uint64_t)cJSON_GetObjectItemCaseSensitive(b, "t")->valuedouble;
                    e.bytes = (uint64_t)cJSON_GetObjectItemCaseSensitive(b, "n")->valuedouble;
                    if ((rc = fn(arg, &e)) != 0) break;
                }
            }
            cJSON_Delete(m);
        }
        memcpy(prev, w[0].chainHashAfter, 32);
        hpplite_l1_range_clear(&w[0]);
        nw--;
        memmove(&w[0], &w[1], (size_t)nw * sizeof w[0]);
        memmove(cids[0], cids[1], (size_t)nw * sizeof cids[0]);
    }
    for (i = 0; i < nw; i++) hpplite_l1_range_clear(&w[i]);
    if (rc == 0 && !(st = hpplite_l1_get_state(node->l1))) {
        hpplite_error(node->ctx, "list: the rollup's sequencer could not be read from the chain");
        rc = -1;
    } else if (rc == 0) {
        memcpy(seq, st->sequencerWallet, 20);
        hpplite_l1_state_free(st);
        chainId = hpplite_l1_chain_id(node->l1);
        if (!chainId) chainId = hpplite_l1_default_chain_id();
        for (h = anchored + 1; rc == 0; h++) {
            HppliteListed e;
            HppliteBatch *batch;
            size_t n = 0;
            uint8_t *data;
            if (named) node_names_ahead(node, h, 0);    /* past the first, a window of them (#195): an anchored history's listing asks for one */
            if (node_store_name(node, h, name, da) != 0) break;
            if (!(data = node_get_named(node, h, name, &n, sig, inst))) {
                if (hpplite_store_take_status(node->store) != 404) {
                    hpplite_error(node->ctx, "list: the store did not give batch %llu under its name: %s", (unsigned long long)h, hpplite_store_error(node->store));
                    rc = -1;
                }
                break;                                  /* 404: the last name is the one before */
            }
            if (hpplite_store_batch_signer(da, chainId, inst, h, data, n, sig, who) != 0 || memcmp(who, seq, 20) != 0) {
                hpplite_error(node->ctx, "list: batch %llu at the store is not signed by the rollup's sequencer: the listing ends before it", (unsigned long long)h);
                free(data);
                rc = -1;
                break;
            }
            memset(&e, 0, sizeof e);
            e.from = e.to = h; e.bytes = n; e.held = 1;
            if ((batch = node_decode_batch(node, h, data, n))) {       /* one this key does not open is listed without its time */
                hpplite_pagebatch_meta(batch->pPagesRaw, batch->nPagesRaw, &e.timeMs, NULL);
                hpplite_batch_free(batch);
            }
            free(data);
            named = 1;
            rc = fn(arg, &e);
        }
    }
    if (mutex) pthread_mutex_unlock(mutex);
    return rc;
}

/* *pHead: 1 the chain's head was read and the file is there, 0 the sync stopped before it, left as it is where the
** head could not be read (nothing learned) */
/* How far a history being read is (#445): the height, where it ends, what it began from, every progressMs on stderr */
typedef struct {
    int64_t startMs, saidMs;
    uint64_t from;                  /* the height before the first batch read here */
    int said;
} HistoryProgress;

static void node_history_progress(HppliteNode *node, HistoryProgress *p, uint64_t to, int end) {
    int64_t now = node_current_time_ms(), ms = now - p->startMs;
    uint64_t at = node->ctx->blockHeight - 1;
    char zFrom[64];
    if (end ? !p->said : now - p->saidMs < node->progressMs) return;
    if (p->from == 0) snprintf(zFrom, sizeof zFrom, "batch 1");
    else snprintf(zFrom, sizeof zFrom, "%sheight %llu", p->from == node->snapHeight ? "the snapshot at " : "", (unsigned long long)p->from);
    fprintf(stderr, "hpplite: %s: height %llu of %llu, from %s, %.1f batches a second\n", end ? "the history is read" : "reading the history",
            (unsigned long long)at, (unsigned long long)to, zFrom, (double)(at - p->from) * 1000.0 / (double)(ms > 0 ? ms : 1));
    p->saidMs = now;
    p->said = 1;
}

static int node_sync_from_l1(HppliteNode *node, int *pHead) {
    uint64_t lastBatch = 0, totalBatches = 0;
    unsigned char latestHash[32];
    int synced = 0;
    HistoryProgress prog;

    if (node->config.listOnly) return 0;                /* role=list (#397): the history is listed, none of it applied */
    if (node_check_rollup(node) < 0) { *pHead = 0; return -1; }
    if (hpplite_l1_get_da_state(node->l1, &lastBatch, &totalBatches, latestHash) != 0) return 0;
    *pHead = 0;
    node->anchoredHeight = lastBatch;
    if (node->config.verifyOnly && lastBatch != node->rootsKeptAt) {
        /* the heights a verifier checks against the chain - the anchored one and the last checkpoint - keep their roots
        ** however many of the store's batches follow them (#362); read again only when the chain moved */
        HppliteL1State *st = hpplite_l1_get_state(node->l1);
        node->rootsKeptAt = lastBatch;
        hpplite_root_keep(node->ctx, 0, lastBatch);
        if (st) { hpplite_root_keep(node->ctx, 1, st->lastCheckpointHeight); hpplite_l1_state_free(st); }
    }
    if (node_soft_follows(node)) {
        /* the soft tier (#166): a state from before this process counted again, then what the anchor settled */
        if (!node->softFirst && node->ctx->blockHeight > lastBatch + 1 && node_soft_recount(node, lastBatch) != 0) {
            node->softStopped = 1;
            node->state = HPPLITE_STATE_ERROR;
            hpplite_error(node->ctx, "this replica is past the anchored height %llu and the store no longer serves the batches it applied there: rebuilding it",
                          (unsigned long long)lastBatch);
            node->softDisagreements++;
            if (node_soft_rebuild(node) != 0) return -1;
            *pHead = 1;
            return 1;
        }
        {
            int settled = node_soft_settle(node, lastBatch);
            if (settled < 0) return -1;
            if (settled > 0) { *pHead = 1; return 1; }  /* rebuilt: the copy is up to date */
        }
    }

    if (node->config.fromSnapshot && node->pm && node->store && node->ctx->blockHeight == 1 && lastBatch >= 2 && hpplite_l1_has_ranges(node->l1)
        && ((node->lockFd >= 0 && node_adopting(node)) || (hpplite_pagemode_captured(node->pm) == 0 && hpplite_pagemode_pending(node->pm) == 0))) {
        /* a new replica: from the latest snapshot rather than batch 1 (#222). A file that is adopted is not written
        ** over (#380): its bookkeeping begins at that snapshot's height, whatever its application has committed
        ** meanwhile, and the batches after it are read as from batch 1 (#395) */
        int started = node->adopting ? node_start_from_snapshot_at(node, lastBatch, 0, 1) : node_start_from_snapshot(node, lastBatch, 0);
        if (started < 0) { node->state = HPPLITE_STATE_ERROR; return -1; }
        if (started > 0) synced++;
    }
    if ((node->syncTo || node->syncAtMs) && node->config.verifyOnly && node->pm && node->store && node->ctx->blockHeight == 1 && lastBatch >= 2
        && hpplite_l1_has_ranges(node->l1) && hpplite_pagemode_captured(node->pm) == 0 && hpplite_pagemode_pending(node->pm) == 0) {
        /* a verifier with a stop (#391): what is asked for is the state at a point, and the rebuild begins at the newest
        ** snapshot at or before it - its root the one the chain anchored at its height - not at batch 1 with the whole
        ** history before the point to replay. None at or before the stop: from batch 1, as without one */
        int started = node_start_from_snapshot_at(node, lastBatch, 2, 0);
        if (started < 0) { node->state = HPPLITE_STATE_ERROR; return -1; }
        if (started > 0) synced++;
    }
    prog.startMs = prog.saidMs = node_current_time_ms();
    prog.from = node->ctx->blockHeight - 1;
    prog.said = 0;
    while (node->ctx->blockHeight <= lastBatch && !(node->syncTo && node->ctx->blockHeight > node->syncTo) && !node->syncAtReached) {
        /* a verifier reads batch 1 first - every step since genesis is the stronger check - and a history pruned at
        ** the store (keep=, #223) has none to read: then the oldest snapshot the anchors still name (#224), its root
        ** checked against the one the chain anchored there, and the batches after it. Was hpplite-verify's retry with
        ** from=earliest (#255); now any verifier's. The read of batch 1 is quiet (#228): a prune is not this open's failure */
        int mayFallBack = node->ctx->blockHeight == 1 && node->config.verifyOnly && !node->triedOldestSnapshot && node->pm && node->store && lastBatch >= 2
                          && hpplite_l1_has_ranges(node->l1) && hpplite_pagemode_captured(node->pm) == 0 && hpplite_pagemode_pending(node->pm) == 0;
        HppliteBatch *batch;
        int rc;
        if (mayFallBack) { node->ctx->quiet = 1; node->ctx->zQuietError[0] = 0; }
        /* where this reading ends, for what is asked ahead of it (#421): not known with a stop by time, and not said
        ** for the one read that may find its history pruned */
        if (!mayFallBack && !node->syncAtMs) node->readTo = node->syncTo && node->syncTo < lastBatch ? node->syncTo : lastBatch;
        batch = node_fetch_batch(node, node->ctx->blockHeight);
        node->readTo = 0;
        node->ctx->quiet = 0;
        if (batch && node->syncAtMs) {
            /* a stop by time (#205): no batch written after it begins; one that continues a transaction in flight
            ** at that time is applied, so the database is never left halfway through one */
            uint64_t ms = 0;
            int more = 0;
            hpplite_pagebatch_meta(batch->pPagesRaw, batch->nPagesRaw, &ms, &more);
            if (ms > node->syncAtMs && !node->syncAtInFlight) { hpplite_batch_free(batch); node->syncAtReached = 1; break; }
            node->syncAtInFlight = more;
            node->lastAppliedMs = ms;
        }
        if (!batch) {
            if (node->lastFetchForeign && node_skip_foreign_height(node, node->ctx->blockHeight) == 0) {
                synced++;
                continue;
            }
            if (mayFallBack) {
                char why[256];
                int started;
                snprintf(why, sizeof why, "%s", node->ctx->zQuietError[0] ? node->ctx->zQuietError : "not readable");
                node->triedOldestSnapshot = 1;
                fprintf(stderr, "hpplite: batch 1 cannot be read: trying the oldest snapshot the anchors name (a history pruned at the store, keep=)\n");
                started = node_start_from_snapshot(node, lastBatch, 1);
                if (started < 0) { node->state = HPPLITE_STATE_ERROR; return -1; }
                if (started > 0) { synced++; prog.from = node->ctx->blockHeight - 1; continue; }
                if (node->snapshotPastStop)
                    hpplite_error(node->ctx, "batch 1 cannot be read (%s) and the oldest snapshot the store keeps is at %llu, past the stop: the batches before "
                                  "it are pruned (keep=), so the database as of an earlier height or time cannot be rebuilt", why, (unsigned long long)node->snapshotPastStop);
                else hpplite_error(node->ctx, "%s", why);        /* the quiet read's reason, said now */
            }
            if (node->ctx->zLastError[0]) {   /* the fetch said what is wrong with the batch; keep that */
                fprintf(stderr, "hpplite: sync stopped at height %llu of %llu on L1\n",
                        (unsigned long long)node->ctx->blockHeight, (unsigned long long)lastBatch);
            } else {
                hpplite_error(node->ctx, "sync stopped at height %llu of %llu on L1",
                        (unsigned long long)node->ctx->blockHeight, (unsigned long long)lastBatch);
            }
            node->state = HPPLITE_STATE_ERROR;
            return synced ? synced : -1;
        }
        /* a page batch: a sequencer (its file is where the pages come from) adopts its own; a replica or a
        ** verifier applies it to the file */
        rc = (node->pm && !node->config.verifyOnly && !node->follower && node->lockFd >= 0) ? node_adopt_pages(node, batch) : node_apply_pages(node, batch);
        if (rc != SQLITE_OK) { hpplite_batch_free(batch); node->state = HPPLITE_STATE_ERROR; return -1; }
        node->lastCheckpointHeight = node->ctx->lastCheckpointHeight;
        hpplite_batch_free(batch);
        synced++;
        node_history_progress(node, &prog, node->syncTo && node->syncTo < lastBatch ? node->syncTo : lastBatch, 0);
    }
    node_history_progress(node, &prog, node->syncTo && node->syncTo < lastBatch ? node->syncTo : lastBatch, 1);
    /* Caught up: what we rebuilt must be what the contract committed to.
    ** The DA contract keeps a rolling hash over every batch (#33); ours
    ** advanced with every batch finalized, replayed or skipped. A file from
    ** before the hash was kept has none (zero) and is not compared. */
    if (lastBatch > 0 && node->ctx->blockHeight == lastBatch + 1) {
        static const unsigned char zero[32];
        unsigned char chain[32];
        uint64_t covered = 0;
        if (memcmp(node->ctx->chainHash, zero, 32) != 0
            && hpplite_l1_get_chain_hash(node->l1, &covered, chain) == 0 && covered == lastBatch
            && memcmp(chain, node->ctx->chainHash, 32) != 0) {
            hpplite_error(node->ctx, "chain hash mismatch after batch %llu: the batches read are not the ones the contract committed to",
                          (unsigned long long)lastBatch);
            node->state = HPPLITE_STATE_ERROR;
            return -1;
        }
    }
    if (synced) hpplite_error_clear(node->ctx);   /* up to date with L1 (#32) */
    if (!node->config.verifyOnly && (node->ctx->blockHeight == lastBatch + 1 || node->walkOwed == 1 || node_inflight_here(node))
        && (hpplite_node_pending_count(node) == 0 || node->walkOwed == 1 || node_inflight_here(node) || (node->pm && node->lockFd >= 0 && node_adopting(node))))
        synced += node_soft_walk(node);             /* what the store holds past the chain (#167), before anything of ours;
                                                    ** an adopted file's commits made meanwhile wait behind it (#380), and
                                                    ** the application's behind a batch of this node's the store may have (#388) */
    if (node->ctx->blockHeight >= lastBatch + 1) synced += node_soft_follow(node);   /* a verifier's soft tier (#166) */
    if (!node->walkOwed) {
        node_adopt_done(node);                      /* adopt=on: the history is read (#380) */
        node_pages_decide_snapshot(node);           /* the chain seen: is the file ahead of it? */
    }
    if (node->pagesWalSuspended && !node->pieceDb) {
        /* the pages applied: back to WAL for this node's own writes, the file as
        ** it is now the base the page mode diffs against (a commit's pieces still
        ** to come keep the lock, and the mode, until the last) */
        node_journal_mode(node, "PRAGMA journal_mode=WAL");
        hpplite_pagemode_resume(node->pm);
        node->pagesWalSuspended = 0;
    }
    *pHead = !node->walkOwed;                       /* the store's batches past the chain are the history too (#382) */
    return synced;
}

/* The chain's batches past this node's height, then the store's (below). What it leaves in node->atHead is
** hpplite_status.synced (#381): the open returns after a sync that stopped (pages that cannot be applied, a batch that
** cannot be read) and after one that could not read the chain at all, and a program that waits for the file to be the
** rollup's state - hpplite-sequencer's "synced" line - asks this, not whether the open returned */
int hpplite_node_sync_from_l1(HppliteNode *node, int useTxn) {
    int head = -1, rc, was;
    (void)useTxn;
    if (!node || !node->l1 || !node->ctx) return 0;
    was = node->state;
    rc = node_sync_from_l1(node, &head);
    if (head >= 0) node->atHead = head;
    /* a sync that stopped leaves the state at "error" (here, or its caller does), and the sync made later - the store
    ** answering again, the application's connection closed - took back the error and not the state: "error" for the
    ** life of the process, the timer's idle rule (#292) and the file check (#327) never met (#386). The stops that
    ** are not a sync's (the file replaced, a fork met at the flush) forget this, and stay */
    if (head == 0 && was != HPPLITE_STATE_ERROR && (rc < 0 || node->state == HPPLITE_STATE_ERROR)) {
        node->syncStopped = 1;
        node->stateBeforeStop = was;
    } else if (head == 1 && rc >= 0 && node->syncStopped) {
        node->syncStopped = 0;
        if (node->state == HPPLITE_STATE_ERROR) {
            node->state = (HppliteNodeState)node->stateBeforeStop;
            hpplite_node_start(node);               /* one that had not started: the lease, as the start would have */
        }
    }
    return rc;
}


/* The connection the timer checkpoints the file's WAL on: the bookkeeping
** one, a second connection to the same file; in page mode that one is the
** sidecar, so a plain connection of its own is opened (#151). None while the
** file is being applied to in rollback-journal mode: the switch out of WAL
** needs the file to itself. */
static void node_ck_open(HppliteNode *node) {
    const char *zFile;
    if (node->ckDb || !node->pm || node->config.verifyOnly) return;
    zFile = sqlite3_db_filename(node->db, "main");
    if (!zFile || !zFile[0]) return;
    hpplite_internal_open_begin();
    if (sqlite3_open_v2(zFile, &node->ckDb, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) { if (node->ckDb) sqlite3_close(node->ckDb); node->ckDb = NULL; }
    hpplite_internal_open_end();
    if (node->ckDb) {
        sqlite3_busy_timeout(node->ckDb, 5000);
        /* a connection learns the file is in WAL mode on its first read; until
        ** then a checkpoint on it does nothing (and says -1 frames) */
        sqlite3_exec(node->ckDb, "PRAGMA journal_mode", NULL, NULL, NULL);
    }
}
static void node_ck_close(HppliteNode *node) {
    if (!node->ckDb) return;
    sqlite3_wal_hook(node->ckDb, NULL, NULL);
    sqlite3_close(node->ckDb);
    node->ckDb = NULL;
}
static sqlite3 *node_ck_conn(HppliteNode *node) { return node->ckDb; }

/* The pins (#155): a read transaction held on one of two plain connections,
** moved forward right after each poll: SQLite backfills only up to the
** oldest reader's mark and restarts the WAL only when all of it is
** backfilled, so a frame the reader has not read is never restarted over.
** The new pin is taken before the poll and the old one let go after it. */
static sqlite3 *node_pin_open(HppliteNode *node, int i) {
    const char *zFile;
    if (node->pinDb[i]) return node->pinDb[i];
    zFile = sqlite3_db_filename(node->db, "main");
    if (!zFile || !zFile[0]) return NULL;
    hpplite_internal_open_begin();
    if (sqlite3_open_v2(zFile, &node->pinDb[i], SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) { if (node->pinDb[i]) sqlite3_close(node->pinDb[i]); node->pinDb[i] = NULL; }
    hpplite_internal_open_end();
    if (node->pinDb[i]) sqlite3_busy_timeout(node->pinDb[i], 5000);
    return node->pinDb[i];
}
static void node_pins_close(HppliteNode *node) {
    int i;
    for (i = 0; i < 2; i++) if (node->pinDb[i]) { sqlite3_exec(node->pinDb[i], "COMMIT", NULL, NULL, NULL); sqlite3_close(node->pinDb[i]); node->pinDb[i] = NULL; }
}
/* the WAL's upkeep for a page-mode sequencer: the new pin, the poll (frames
** another connection or process committed, #153), the old pin let go, the
** checkpoint when due. From the timer each tick, and from a commit hook at
** 1000 frames when no timer runs. None while the file is out of WAL for a
** sync's pages (#403): there is no WAL to keep, and a pin there is a read
** lock on the file - a sync that stopped midway leaves the file so until
** its next try ends, and with a pin held no try could write its batch */
static void node_wal_maintenance(void *pArg) {
    HppliteNode *node = pArg;
    sqlite3 *fresh;
    if (!node || !node->pm || node->config.verifyOnly || !node->ctx || !node->ctx->zWalKey || !node->walMaintMutex) return;
    if (node->pagesWalSuspended) return;
    if (pthread_mutex_trylock((pthread_mutex_t *)node->walMaintMutex) != 0) return;   /* one at a time; the other's poll covers this */
    fresh = node_pin_open(node, !node->pinActive);
    if (fresh) sqlite3_exec(fresh, "BEGIN; SELECT count(*) FROM sqlite_schema", NULL, NULL, NULL);   /* its snapshot: the WAL as it is now */
    hpplite_walread_poll(node->ctx->zWalKey, 0);
    if (node->pinDb[node->pinActive]) sqlite3_exec(node->pinDb[node->pinActive], "COMMIT", NULL, NULL, NULL);
    if (fresh) node->pinActive = !node->pinActive;
    node_ck_open(node);
    node_checkpoint_wal(node, node_current_time_ms());
    pthread_mutex_unlock((pthread_mutex_t *)node->walMaintMutex);
}

/* The file's WAL into the database (#144, #155): a passive checkpoint on a plain connection of the node's own, once a
** second from the WAL upkeep; the application connection's own checkpoint is off (its wal hook is the capture's),
** so the application never pays for one, and the pins (#155) keep the frames a batch still needs */
static void node_checkpoint_wal(HppliteNode *node, int64_t now) {
    int nLog = 0, nCkpt = 0;
    sqlite3 *ck = node_ck_conn(node);
    if (!ck) return;
    if (node->walPages < 1000 && now < node->walCheckAt) return;
    node->walCheckAt = now + 1000;
    if (sqlite3_wal_checkpoint_v2(ck, "main", SQLITE_CHECKPOINT_PASSIVE, &nLog, &nCkpt) == SQLITE_OK) {
        node->walPages = nCkpt >= nLog ? 0 : nLog;       /* all of it in the database: the next writer restarts the WAL */
    }
}


/* The first anchor of a run (#308): anchor= after the last anchor on chain (its lastCheckpointTime), not after this
** run's start - a sequencer restarted more often than anchor= (a deploy, a reboot, a new build) must still anchor.
** Past it already: soon, after a jitter of up to a hundredth of anchor= (at most 30 s) drawn from the instance, so a
** host's sequencers restarted together do not anchor in the same second. One read of the chain */
static int64_t node_anchor_deadline(HppliteNode *node, int64_t now) {
    int64_t interval = node->config.anchorIntervalMs, due, jitter;
    HppliteL1State *st = hpplite_l1_get_state(node->l1);
    if (!st) return now + interval;
    if (!st->lastCheckpointTime) { hpplite_l1_state_free(st); return now + interval; }
    due = ((int64_t)st->lastCheckpointTime - (int64_t)st->currentTimestamp) * 1000 + interval;   /* in the chain's clock */
    hpplite_l1_state_free(st);
    if (due > interval) due = interval;
    if (due > 0) return now + due;
    jitter = interval / 100 < 28000 ? interval / 100 : 28000;
    return now + 2000 + (jitter > 0 ? (int64_t)(((uint64_t)node->instanceId[0] << 8 | node->instanceId[1]) % (uint64_t)jitter) : 0);
}

/*
** Timer thread function - auto-flush batches on interval.
*/
static void *node_timer_thread_func(void *arg) {
    HppliteNode *node = (HppliteNode *)arg;

    if (!node) return NULL;

    int intervalMs = node->config.batchIntervalMs;
    if (intervalMs <= 0) return NULL;

    /* Wake every 100 ms at most; a stop wakes it at once (a close must not
    ** wait out the sleep: with one connection per request - PHP - that was
    ** most of what HPPLite added to a request) */
    int sleepMs = (intervalMs < 100) ? intervalMs : 100;
    pthread_cond_t *wake = (pthread_cond_t *)node->timerWake;
    pthread_mutex_t *wakeMutex = (pthread_mutex_t *)node->timerWakeMutex;

    while (node->timerRunning) {
        /* the wait on the monotonic clock: a wall clock stepped back (a VM's guest agent, NTP) must not hold the
        ** timer for the step, nor a step forward cut its waits short (somaro's v0.1 soak) */
        pthread_mutex_lock(wakeMutex);
#ifdef __APPLE__
        if (node->timerRunning) {
            struct timespec rel = { sleepMs / 1000, (long)(sleepMs % 1000) * 1000000L };
            pthread_cond_timedwait_relative_np(wake, wakeMutex, &rel);
        }
#else
        if (node->timerRunning) {
            struct timespec until;
            clock_gettime(CLOCK_MONOTONIC, &until);
            until.tv_nsec += (long)sleepMs * 1000000L;
            until.tv_sec += until.tv_nsec / 1000000000L;
            until.tv_nsec %= 1000000000L;
            pthread_cond_timedwait(wake, wakeMutex, &until);
        }
#endif
        pthread_mutex_unlock(wakeMutex);

        if (!node->timerRunning) break;

        /* A node the open hook made starts here, on the first tick, not in
        ** the hook: opening a connection must not wait on the chain (the
        ** lease claim). hpplite_open() starts its node itself. Until then the
        ** state said "init" for the connection's whole life (#118) */
        if (node->state == HPPLITE_STATE_INIT) {
            pthread_mutex_t *mutex = (pthread_mutex_t *)node->flushMutex;
            if (mutex) {
                pthread_mutex_lock(mutex);
                if (node->timerRunning) hpplite_node_start(node);
                pthread_mutex_unlock(mutex);
            }
        }

        /* Flush on the interval, or early once pending SQL nears the DA limit */
        int64_t now = node_current_time_ms();
        int64_t elapsed = now - node->lastFlushTime;
        int sizeTrigger = node->config.maxBatchBytes > 0 && node->pm
            && hpplite_pagemode_pending_bytes(node->pm) >= node->config.maxBatchBytes * HPPLITE_PAGE_DEFLATE_GUESS / 2;
        if (node->pm) node_wal_maintenance(node);

        if (node->follower) {
            /* capture only; every second, see whether the sequencer is gone */
            if (now < node->promoteAt) continue;
            node->promoteAt = now + 1000;
            pthread_mutex_t *mutex = (pthread_mutex_t *)node->flushMutex;
            pthread_mutex_lock(mutex);
            if (node->timerRunning) node_try_promote(node);
            pthread_mutex_unlock(mutex);
            continue;
        }
        if (now < node->retryAt) continue;           /* backing off after L1 failures */
        /* the anchor's first deadline, decided before this tick's flush (#270): what a previous run left at the
        ** store is anchored soon - unless anchorclose=off, where every run leaves rows by design and they wait
        ** for the cadence like the rest; a batch this tick posts is this run's and waits for the cadence too */
        if (node->config.anchorIntervalMs > 0 && node->store && node->l1 && node->anchorAt == 0) {
            node->anchorAt = !node->config.noAnchorAtClose && node_unanchored_above(node, node->anchoredHeight) ? now + 2000 : node_anchor_deadline(node, now);
        }
        /* An idle writer holding the lease asks the chain nothing at its tick (#292): nobody else posts while the
        ** lease holds, and a lease lost meanwhile (expired, the owner's forceExpire) is met at the next post, which
        ** reads the lease and adopts or refuses. It still looks every HPPLITE_IDLE_SYNC_MS; a waiting writer, a
        ** follower and a verifier keep looking at every tick, and hpplite_flush() always does */
        if ((elapsed >= intervalMs || sizeTrigger) && !sizeTrigger && node->state == HPPLITE_STATE_RUNNING && node->hasLease
            && !node->leaseHeldElsewhere && !node->config.verifyOnly && now < node->idleSyncAt && node->atHead && hpplite_node_pending_count(node) == 0) {
            node->lastFlushTime = now;
        } else if (elapsed >= intervalMs || sizeTrigger) {
            pthread_mutex_t *mutex = (pthread_mutex_t *)node->flushMutex;
            if (mutex) {
                pthread_mutex_lock(mutex);
                if (node->timerRunning) {
                    node_flush_unlocked(node);
                    node->idleSyncAt = now + HPPLITE_IDLE_SYNC_MS;
                }
                pthread_mutex_unlock(mutex);
            }
        }
        /* the file against what was last sent (after #327) */
        if (node->pm && now >= node->fileCheckAt) {
            const char *zEvery = getenv("HPPLITE_FILE_CHECK_SECONDS");
            pthread_mutex_t *mutex = (pthread_mutex_t *)node->flushMutex;
            if (mutex) {
                pthread_mutex_lock(mutex);
                if (node->timerRunning) node_check_file(node);
                pthread_mutex_unlock(mutex);
            }
            node->fileCheckAt = now + (zEvery && atol(zEvery) > 0 ? atol(zEvery) : 60) * 1000;
        }
        /* the anchor, on the chain's cadence (#164); a refused one is tried again within a minute. Nothing at the store
        ** above the anchored height: no attempt and no chain read, and the deadline stays armed - the next batch is
        ** anchored at the next tick, not a whole anchor= later (#308) */
        if (node->config.anchorIntervalMs > 0 && node->store && node->l1 && now >= node->anchorAt
            && node_unanchored_above(node, node->anchoredHeight) > 0) {
            pthread_mutex_t *mutex = (pthread_mutex_t *)node->flushMutex;
            if (mutex) {
                int rc = 0;
                pthread_mutex_lock(mutex);
                if (node->timerRunning && node_ranges(node)) rc = node_anchor(node);
                pthread_mutex_unlock(mutex);
                node->anchorAt = now + (rc < 0 && node->config.anchorIntervalMs > 60000 ? 60000 : node->config.anchorIntervalMs);
            }
        }
    }

    return NULL;
}

/*
** Start auto-flush timer thread.
*/
void hpplite_node_start_timer(HppliteNode *node) {
    if (!node) return;
    if (node->config.batchIntervalMs <= 0) return;
    if (node->timerRunning) return;
    if (!node->bkDb) {
        /* In-memory databases have no bookkeeping connection: a timer would
        ** run BEGIN/COMMIT on the application's connection from another
        ** thread, inside its transactions. Flush on close or hpplite_flush(). */
        return;
    }
    if (!node->flushMutex) return;

    /* Start thread */
    pthread_t *thread = sqlite3_malloc(sizeof(pthread_t));
    if (!thread) return;
    if (!node->timerWake) {
        pthread_cond_t *c = sqlite3_malloc(sizeof(pthread_cond_t));
        pthread_mutex_t *m = sqlite3_malloc(sizeof(pthread_mutex_t));
        if (!c || !m) { sqlite3_free(c); sqlite3_free(m); sqlite3_free(thread); return; }
#ifdef __APPLE__
        pthread_cond_init(c, NULL);                   /* the timer waits with the relative wait, on no wall clock */
#else
        {   pthread_condattr_t at;                    /* the timer's waits on the monotonic clock */
            pthread_condattr_init(&at);
            pthread_condattr_setclock(&at, CLOCK_MONOTONIC);
            pthread_cond_init(c, &at);
            pthread_condattr_destroy(&at); }
#endif
        pthread_mutex_init(m, NULL);
        node->timerWake = c;
        node->timerWakeMutex = m;
    }

    hpplite_store_no_wait(node->store, 0);
    node->timerRunning = 1;
    pthread_create(thread, NULL, node_timer_thread_func, node);
    node->timerThread = thread;
    /* the WAL's checkpoint is this thread's now (#144); the application's
    ** commits stop doing it. interval=0 (no timer) leaves SQLite's own. */
    /* page mode: the connection's wal hook is the capture's (#155) and already
    ** stands in for SQLite's checkpoint; the pragma would replace it */
    if (node->ctx && !node->pm) hppliteInternalExec(node->ctx, node->db, "PRAGMA wal_autocheckpoint=0");
}

/*
** Stop auto-flush timer thread.
*/
void hpplite_node_stop_timer(HppliteNode *node) {
    if (!node || !node->timerRunning) return;

    /* Signal thread to stop, and wake it; a read of its that waits a store's Retry-After out ends (#402) */
    hpplite_store_no_wait(node->store, 1);
    pthread_mutex_lock((pthread_mutex_t *)node->timerWakeMutex);
    node->timerRunning = 0;
    if (node->ctx && node->db && !node->pm) hppliteInternalExec(node->ctx, node->db, "PRAGMA wal_autocheckpoint=1000");   /* SQLite's own again */
    pthread_cond_signal((pthread_cond_t *)node->timerWake);
    pthread_mutex_unlock((pthread_mutex_t *)node->timerWakeMutex);

    /* Wait for thread to finish */
    pthread_t *thread = (pthread_t *)node->timerThread;
    if (thread) {
        pthread_join(*thread, NULL);
        sqlite3_free(thread);
        node->timerThread = NULL;
    }

}

/*
** ============================================================================
** Lease
** ============================================================================
*/

/*
** Claim sequencer lease on L1.
** Returns 0 on success, -1 if lease unavailable.
*/
/* Does the chain say the lease is held by this instance right now? */
static int node_lease_is_ours(HppliteNode *node) {
    HppliteL1State *st = hpplite_l1_get_state(node->l1);
    int ours;
    if (!st) return -1;
    {
        uint64_t now = st->currentTimestamp ? st->currentTimestamp : (uint64_t)time(NULL);
        ours = st->leaseExpiry > now && memcmp(st->sequencerInstance, node->instanceId, 32) == 0;
    }
    hpplite_l1_state_free(st);
    return ours;
}

int hpplite_node_claim_lease(HppliteNode *node) {
    if (!node || !node->l1) return -1;

    /* A claim is a transaction: it can be mined and still have reverted
    ** (another instance holds the lease). Believing the hash alone made a
    ** second instance of the same wallet think it held the lease and then
    ** expire the live sequencer's on close (issue #40). Wait for it and
    ** ask the chain who holds the lease. */
    char *txHash = hpplite_l1_claim_sequencer(node->l1, node->instanceId);
    char zWhy[200];
    node_tx_landed(node->l1, txHash, 30, zWhy, sizeof zWhy);
    if (!txHash || node_lease_is_ours(node) != 1) {
        /* said once while it stays the same: the claim is tried again every five seconds (#370) */
        if (zWhy[0] && strcmp(zWhy, node->claimWhy) != 0) {
            hpplite_error(node->ctx, "the lease claim did not take: %s; batches are kept pending", zWhy);
            memcpy(node->claimWhy, zWhy, sizeof zWhy);
        }
        sqlite3_free(txHash);
        node->hasLease = 0;
        return -1;
    }
    sqlite3_free(txHash);
    node->claimWhy[0] = 0;
    node->hasLease = 1;
    node->leaseRecheckAt = 0;
    return 0;
}

/*
** Release our sequencer lease on L1.
*/
int hpplite_node_release_lease(HppliteNode *node) {
    if (!node || !node->l1 || !node->hasLease) return -1;

    /* Never expire a lease that is not ours: forceExpireLease is owner-only
    ** and the owner wallet may be running the real sequencer elsewhere */
    {
        int ours = node_lease_is_ours(node);
        if (ours != 1) {
            fprintf(stderr, "hpplite: not releasing the lease: %s\n",
                    ours < 0 ? "cannot read the lease from L1" : "it is held by another instance");
            node->hasLease = 0;
            return -1;
        }
    }
    char *txHash = hpplite_l1_release_lease(node->l1, node->instanceId);
    if (!txHash) {
        fprintf(stderr, "hpplite: lease release transaction could not be sent%s%s\n", hpplite_l1_tx_error() ? ": " : "", hpplite_l1_tx_error() ? hpplite_l1_tx_error() : "");
        return -1;
    }
    /* Wait so the next instance (possibly this process restarting) can claim */
    if (hpplite_l1_wait_for_tx(node->l1, txHash, 30) != 1) {
        fprintf(stderr, "hpplite: lease release %s not confirmed\n", txHash);
    }
    sqlite3_free(txHash);
    node->hasLease = 0;
    node->leaseRecheckAt = 0;
    return 0;
}

/*
** Renew sequencer lease on L1.
*/
int hpplite_node_renew_lease(HppliteNode *node) {
    if (!node || !node->l1) return -1;

    /* Renew lease with our instance ID */
    char *txHash = hpplite_l1_renew_lease(node->l1, node->instanceId);
    if (!txHash) {
        return -1;  /* Renewal failed */
    }
    sqlite3_free(txHash);
    return 0;
}

/*
** Check if our lease is still active.
*/
int hpplite_node_has_lease(HppliteNode *node) {
    if (!node || !node->l1) return 0;

    /* Check if any lease is active on L1 */
    return hpplite_l1_is_lease_active(node->l1);
}

/*
** Start the node.
*/
int hpplite_node_start(HppliteNode *node) {
    if (!node) return -1;
    if (node->state == HPPLITE_STATE_RUNNING) return 0;
    if (node->state == HPPLITE_STATE_ERROR) return -1;    /* sync refused the L1 history: stay in error */

    /* Take the lease if it is free or ours; a foreign holder (another
    ** instance of this wallet, or a stranger) is left alone - we capture
    ** and keep pending until it expires. Starting is not a failure then. */
    if (node->l1 && !node->follower && !node->config.verifyOnly) {
        node->leaseRecheckAt = 0;
        node_ensure_lease(node);
    }

    node->state = HPPLITE_STATE_RUNNING;
    return 0;
}

/*
** Stop the node.
*/
void hpplite_node_stop(HppliteNode *node) {
    if (!node) return;
    if (node->state != HPPLITE_STATE_RUNNING) return;

    node->state = HPPLITE_STATE_STOPPED;
}

/*
** Execute SQL (queued for next batch).
*/
int hpplite_node_exec(HppliteNode *node, const char *sql, char **errMsg) {
    if (!node || !sql || !node->ctx) return -1;
    return sqlite3_exec(node->ctx->db, sql, NULL, NULL, errMsg);     /* the VFS sees the commits: nothing else to do */
}

/*
** Get number of pending SQL statements.
*/
int hpplite_node_pending_count(HppliteNode *node) {
    if (!node || !node->ctx) return 0;
    if (!node->pm) return 0;       /* a follower or a verifier runs no page machinery of its own: nothing of theirs waits */
    /* what another connection or process committed since the last look
    ** is pending too (#153): a look at the WAL first, cheap when nothing
    ** was added */
    if (node->ctx->zWalKey && !node->config.verifyOnly) hpplite_walread_poll(node->ctx->zWalKey, 0);
    return (int)hpplite_pagemode_pending(node->pm);
}

/*
** ============================================================================
** Checkpoints
** ============================================================================
*/

/*
** Check if node should create a checkpoint.
*/
int hpplite_node_should_checkpoint(HppliteNode *node) {
    if (!node) return 0;
    if (node->pm && hpplite_pagemode_piece_open(node->pm)) return 0;   /* a commit's pieces still to post: its intermediate roots are no checkpoint (#152) */
    return (node->batchesSinceCheckpoint >= node->config.checkpointInterval);
}

/*
** Set the L1 connection for this node.
*/
void hpplite_node_set_l1(HppliteNode *node, HppliteL1 *l1) {
    if (!node) return;
    node->l1 = l1;
    node->ownsL1 = 0;  /* Externally provided - we don't own it */

    /* Pass our private key, or our signer, to L1 for signing transactions */
    if (node->config.hasPrivkey) {
        hpplite_l1_set_privkey(l1, node->config.privkey);
    } else if (node->hasSigner) {
        hpplite_l1_set_signer(l1, node->signer.sign, node->signer.arg, node->signer.address);
    }
    node_learn_batch_limit(node);
}

int hpplite_node_set_view_key(HppliteNode *node, const unsigned char privkey[32]) {
    uint8_t pub[33];
    if (!node || !privkey || hpplite_pk_pubkey(privkey, pub) != 0) return -1;
    memcpy(node->viewKey, privkey, 32);
    node->hasViewKey = 1;
    return 0;
}

void hpplite_node_readers_changed(HppliteNode *node) {
    if (node) node->readersLoaded = 0;
}

/* The readers granted, from _hpplite_readers (#15); the wallet itself comes first */
static void node_load_readers(HppliteNode *node) {
    sqlite3 *db = node->ctx ? (node->ctx->bkDb ? node->ctx->bkDb : node->db) : NULL;
    sqlite3_stmt *q = NULL;
    int saved;
    if (!db) return;
    free(node->aReaders);
    node->aReaders = NULL;
    node->nReaders = 0;
    saved = hppliteBkEnter(node->ctx);
    if (sqlite3_prepare_v2(db, "SELECT pubkey FROM _hpplite_readers ORDER BY pubkey", -1, &q, NULL) == SQLITE_OK) {
        while (sqlite3_step(q) == SQLITE_ROW) {
            if (sqlite3_column_bytes(q, 0) != 33 || node->nReaders >= HPPLITE_PK_MAX_RECIPIENTS - 1) continue;
            uint8_t *grown = realloc(node->aReaders, (size_t)(node->nReaders + 1) * 33);
            if (!grown) break;
            node->aReaders = grown;
            memcpy(node->aReaders + 33 * node->nReaders, sqlite3_column_blob(q, 0), 33);
            node->nReaders++;
        }
    }
    sqlite3_finalize(q);
    hppliteBkLeave(node->ctx, saved);
    node->readersLoaded = 1;
}

int hpplite_node_set_batch_key(HppliteNode *node, const unsigned char key[32]) {
    if (!node || !key) return -1;
    if (node->flushMutex) pthread_mutex_lock((pthread_mutex_t *)node->flushMutex);
    memcpy(node->encKey, key, HPPLITE_CIPHER_KEY_SIZE);
    node->hasEncKey = 1;
    if (!node->config.noEncrypt) node->cipher = hpplite_cipher_default();
    node->warnedNoKey = 0;
    if (node->l1 && !node->follower) {
        /* the history could not be read without the key: it is read now, before anything of this node's own is
        ** captured - a fresh sequencer's file must be the chain's before it posts (#253; a signer's node, anvil 23) */
        int wasError = node->state == HPPLITE_STATE_ERROR;
        if (hpplite_node_sync_from_l1(node, 1) >= 0 && wasError && node->state == HPPLITE_STATE_ERROR) {
            node->state = HPPLITE_STATE_RUNNING;             /* the error was the sealed history: read now */
            hpplite_error_clear(node->ctx);
        }
    }
    if (node->l1 && node->hasSigner && !node->follower && !node->config.verifyOnly) { node->leaseRecheckAt = 0; node_ensure_lease(node); }
    if (node->flushMutex) pthread_mutex_unlock((pthread_mutex_t *)node->flushMutex);
    return 0;
}

int hpplite_node_set_signer(HppliteNode *node, const HppliteSigner *signer) {
    int rc = 0;
    if (!node || !signer || !signer->sign) return -1;
    if (node->config.hasPrivkey || node->hasSigner) return -2;
    if (node->flushMutex) pthread_mutex_lock((pthread_mutex_t *)node->flushMutex);
    node->signer = *signer;
    node->hasSigner = 1;
    memcpy(node->keypair.address, signer->address, 20);
    if (node->ctx) hpplite_error_clear(node->ctx);
    if (node->l1) {
        hpplite_l1_set_signer(node->l1, node->signer.sign, node->signer.arg, node->signer.address);
        if (!node->follower && !node->config.verifyOnly && (node->cipher || node->config.noEncrypt)) { node->leaseRecheckAt = 0; node_ensure_lease(node); }
    } else if (!node->follower) {
        node_auto_connect_l1(node, &node->config);
        if (node->wantsL1 && !node->l1) rc = -1;
    }
    if (node->flushMutex) pthread_mutex_unlock((pthread_mutex_t *)node->flushMutex);
    return rc;
}

int hpplite_node_set_key(HppliteNode *node, const unsigned char privkey[32]) {
    HppliteKeypair kp;
    int rc = 0;
    if (!node || !privkey || !node->crypto) return -1;
    if (node->hasSigner) return -2;
    if (node->config.hasPrivkey) return memcmp(node->config.privkey, privkey, 32) == 0 ? 0 : -2;
    if (hpplite_crypto_keypair_from_privkey(node->crypto, &kp, privkey) != 0) return -1;
    if (node->flushMutex) pthread_mutex_lock((pthread_mutex_t *)node->flushMutex);   /* not under a timer flush */
    node->keypair = kp;
    memcpy(node->config.privkey, privkey, 32);
    node->config.hasPrivkey = 1;
    hpplite_cipher_derive_key(privkey, node->encKey);          /* the batch key: whoever can write the rollup can read it */
    node->hasEncKey = 1;
    if (!node->config.noEncrypt) node->cipher = hpplite_cipher_default();
    if (node->store) hpplite_store_set_key(node->store, privkey);
    node->warnedNoKey = 0;
    if (node->ctx) hpplite_error_clear(node->ctx);
    if (node->l1) {
        hpplite_l1_set_privkey(node->l1, privkey);
        if (!node->follower && !node->config.verifyOnly) { node->leaseRecheckAt = 0; node_ensure_lease(node); }
    } else if (!node->follower) {
        node_auto_connect_l1(node, &node->config);              /* named at open, unreachable without a key: now */
        if (node->wantsL1 && !node->l1) rc = -1;
    }
    if (node->flushMutex) pthread_mutex_unlock((pthread_mutex_t *)node->flushMutex);
    return rc;
}

/*
** Create and submit checkpoint to L1.
*/
char *hpplite_node_submit_checkpoint(HppliteNode *node) {
    if (!node || !node->l1) return NULL;
    if (node->batchesSinceCheckpoint == 0) return NULL;

    if (!node_ensure_lease(node)) return NULL;

    /* Current state: root after the last confirmed batch */
    uint64_t currentHeight = hpplite_get_block_height(node->ctx) - 1;

    /* Create checkpoint */
    HppliteCheckpoint *cp = hpplite_checkpoint_new(
        node->lastCheckpointHeight + 1,
        currentHeight
    );
    if (!cp) return NULL;

    memcpy(cp->preStateRoot, node->lastCheckpointRoot, HPPLITE_HASH_SIZE);
    memcpy(cp->postStateRoot, node->ctx->stateRoot, HPPLITE_HASH_SIZE);
    cp->timestamp = (uint64_t)time(NULL);

    /* Submit to L1 with our instance ID */
    char *txHash = hpplite_l1_submit_checkpoint(node->l1, cp, node->instanceId);

    if (txHash) {
        /* Update checkpoint tracking (persisted in _hpplite_meta) */
        hpplite_set_checkpoint(node->ctx, cp->toHeight, cp->postStateRoot);
        node->lastCheckpointHeight = cp->toHeight;
        memcpy(node->lastCheckpointRoot, cp->postStateRoot, HPPLITE_HASH_SIZE);
        node->batchesSinceCheckpoint = 0;

        /* Notify callback */
        if (node->onCheckpointSubmitted) {
            node->onCheckpointSubmitted(node->callbackArg, cp->fromHeight, cp->toHeight, txHash);
        }
    }

    hpplite_checkpoint_free(cp);
    return txHash;
}

/*
** ============================================================================
** Accessors
** ============================================================================
*/

/*
** Get current block height.
*/
uint64_t hpplite_node_get_height(HppliteNode *node) {
    if (!node || !node->ctx) return 0;
    if (node->follower) hpplite_refresh_meta(node->ctx);   /* the sequencer moved the file (#100) */
    return hpplite_get_block_height(node->ctx);
}

/*
** Get current state root.
*/
void hpplite_node_get_state_root(HppliteNode *node, unsigned char *out) {
    if (!node || !node->ctx || !out) return;
    if (node->pm) { hpplite_pagemode_root(node->pm, out); return; }
    hpplite_get_state_root(node->ctx, out);
}

/*
** Get node's public key.
*/
void hpplite_node_get_pubkey(HppliteNode *node, unsigned char *out) {
    if (!node || !out) return;
    memcpy(out, node->keypair.pubkey, HPPLITE_PUBKEY_SIZE);
}

/*
** Get node's Ethereum address.
*/
void hpplite_node_get_address(HppliteNode *node, unsigned char *out) {
    if (!node || !out) return;
    memcpy(out, node->keypair.address, HPPLITE_ADDRESS_SIZE);
}

/*
** Get node's instance ID.
*/
void hpplite_node_get_instance_id(HppliteNode *node, unsigned char *out) {
    if (!node || !out) return;
    memcpy(out, node->instanceId, 32);
}

/*
** Get node statistics as JSON string.
*/
char *hpplite_node_get_stats(HppliteNode *node) {
    char pubkeyHex[HPPLITE_PUBKEY_SIZE * 2 + 1];
    char addressHex[HPPLITE_ADDRESS_SIZE * 2 + 1];
    char stateRootHex[HPPLITE_HASH_SIZE * 2 + 1];
    char instanceIdHex[32 * 2 + 1];
    unsigned char stateRoot[HPPLITE_HASH_SIZE];
    const char *stateStr;

    if (!node) return NULL;

    hpplite_bytes_to_hex(node->keypair.pubkey, HPPLITE_PUBKEY_SIZE, pubkeyHex);
    hpplite_bytes_to_hex(node->keypair.address, HPPLITE_ADDRESS_SIZE, addressHex);
    hpplite_bytes_to_hex(node->instanceId, 32, instanceIdHex);

    hpplite_node_get_state_root(node, stateRoot);
    hpplite_bytes_to_hex(stateRoot, HPPLITE_HASH_SIZE, stateRootHex);

    switch (node->state) {
        case HPPLITE_STATE_INIT: stateStr = "init"; break;
        case HPPLITE_STATE_RUNNING: stateStr = "running"; break;
        case HPPLITE_STATE_SYNCING: stateStr = "syncing"; break;
        case HPPLITE_STATE_STOPPED: stateStr = "stopped"; break;
        case HPPLITE_STATE_ERROR: stateStr = "error"; break;
        default: stateStr = "unknown"; break;
    }

    return sqlite3_mprintf(
        "{"
        "\"nodeId\":\"%s\","
        "\"state\":\"%s\","
        "\"instanceId\":\"0x%s\","
        "\"pubkey\":\"0x%s\","
        "\"address\":\"0x%s\","
        "\"height\":%llu,"
        "\"stateRoot\":\"0x%s\","
        "\"pending\":%d,"
        "\"logErrors\":%llu,"
        "\"batchesProduced\":%llu,"
        "\"batchesSinceCheckpoint\":%d,"
        "\"lastCheckpointHeight\":%llu,"
        "\"encryption\":\"%s\""
        "}",
        node->config.nodeId ? node->config.nodeId : "",
        stateStr,
        instanceIdHex,
        pubkeyHex,
        addressHex,
        (unsigned long long)hpplite_node_get_height(node),
        stateRootHex,
        hpplite_node_pending_count(node),
        (unsigned long long)(node->ctx ? node->ctx->nLogErrors : 0),
        (unsigned long long)node->batchesProduced,
        node->batchesSinceCheckpoint,
        (unsigned long long)node->lastCheckpointHeight,
        node->cipher ? node->cipher->name : "none"
    );
}
