/*
** The store client (#11): put bytes into the rollup's bucket and get them back
** by the reference, the bucket statement, names, and the errors. Against the
** reference store, hpplite-store/2 (operators/store/hpplite_store.py, #214),
** free and without a chain, started here; argv[1] is that directory. The paid
** path (permit pulls, x402 top-ups) is anvil scenario 19.
*/
#include "test_lib.h"
#include "store.h"
#include "pages.h"
#include "cJSON.h"
#include "crypto.h"
#include "eth_client.h"
#include <time.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <fcntl.h>
#include <math.h>

static pid_t g_pid;

static int start_service(const char *dir, int port) {
    char portStr[16], storeDir[600], keyPath[600], script[600];
    FILE *f;
    snprintf(portStr, sizeof portStr, "%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/pins", test_dir());
    snprintf(keyPath, sizeof keyPath, "%s/signer.key", test_dir());
    snprintf(script, sizeof script, "%s/hpplite_store.py", dir);
    f = fopen(keyPath, "w");
    if (!f) return -1;
    fputs("0x2020202020202020202020202020202020202020202020202020202020202020\n", f);
    fclose(f);
    g_pid = fork();
    if (g_pid == 0) {
        int fd = open("/dev/null", O_WRONLY);
        if (fd >= 0) { dup2(fd, 1); dup2(fd, 2); }
        execlp("python3", "python3", "-I", script, "--port", portStr, "--dir", storeDir, "--signer-key", keyPath,
               "--pay-to", "0x1111111111111111111111111111111111111111", "--price-per-write", "0", "--price-per-mib-month", "0",
               (char *)NULL);
        _exit(127);
    }
    for (int i = 0; i < 50; i++) {
        char cmd[200];
        if (!test_child_alive(g_pid)) { g_pid = 0; return -1; }        /* the port was taken: never probe another's server (#177) */
        snprintf(cmd, sizeof cmd, "curl -s -m 2 http://127.0.0.1:%d/status 2>/dev/null | grep -q signer", port);
        if (system(cmd) == 0) return 0;
        usleep(200 * 1000);
    }
    return -1;
}

static void stop_service(void) {
    if (g_pid > 0) { kill(g_pid, SIGTERM); waitpid(g_pid, NULL, 0); g_pid = 0; }
}

/* #250: kubo:// and s3:// were store kinds with no payment, no names (Kubo) and no bucket statement; since v0.8 a store
** speaks hpplite-store/2 and nothing else opens */
static void test_no_kubo_s3(void) {
    TEST("kubo:// and s3:// are no stores (#250): neither opens");
    if (hpplite_store_open("kubo://127.0.0.1:5001", NULL, 0) != NULL) FAIL("kubo:// opened");
    setenv("AWS_ACCESS_KEY_ID", "k", 1); setenv("AWS_SECRET_ACCESS_KEY", "s", 1);
    HppliteStore *s3 = hpplite_store_open("s3://batches/hpplite", NULL, 0);
    unsetenv("AWS_ACCESS_KEY_ID"); unsetenv("AWS_SECRET_ACCESS_KEY");
    if (s3) { hpplite_store_close(s3); FAIL("s3:// opened"); }
    PASS();
}

static void test_roundtrip(HppliteStore *s) {
    TEST("put bytes into the rollup's bucket (bound at the first put), get them back by the reference");
    const uint8_t data[] = "a sealed batch, as the node would post it";
    char *zRef = hpplite_store_put_at(s, 1, data, sizeof(data) - 1);
    if (!zRef) FAILF("put: %s", hpplite_store_error(s));
    if (strncmp(zRef, "bafkrei", 7) != 0) { sqlite3_free(zRef); FAIL("the reference is not a CIDv1 raw sha-256"); }
    if (!hpplite_store_is_bucket(s) || !hpplite_store_bucket_state(s) || strcmp(hpplite_store_bucket_state(s), "covered") != 0) {
        sqlite3_free(zRef); FAIL("the bucket is bound and covered");
    }
    size_t n = 0;
    uint8_t *back = hpplite_store_get(s, zRef, &n);
    if (!back || n != sizeof(data) - 1 || memcmp(back, data, n) != 0 || back[n] != 0) { free(back); sqlite3_free(zRef); FAIL("get: bytes or terminator"); }
    free(back);
    /* the same bytes again: the same reference, held already */
    char *zRef2 = hpplite_store_put_at(s, 1, data, sizeof(data) - 1);
    if (!zRef2 || strcmp(zRef, zRef2) != 0) { sqlite3_free(zRef); sqlite3_free(zRef2); FAIL("a second put of the same bytes should give the same reference"); }
    sqlite3_free(zRef);
    sqlite3_free(zRef2);
    if (hpplite_store_spent(s, NULL) != 0) FAIL("nothing should have been paid in free mode");
    PASS();
}

static void test_statement(HppliteStore *s, const char *url) {
    TEST("the bucket statement: version 2, the store's published signer, checked; it verifies from its bytes alone, not for another DA, chain or a changed byte (#215); another key cannot bind or write the bucket");
    static const unsigned char k2[32] = { [31] = 0x02 };
    unsigned char signer[20], payTo[20], da[20];
    uint64_t chainId = 0;
    uint8_t st[HPPLITE_STATEMENT_SIZE];
    if (hpplite_store_signer(s, signer) != 0 || hpplite_store_domain(s, payTo, &chainId) != 0) FAIL("the store's /status should name its signer and domain");
    if (hpplite_store_statement(s, st) != HPPLITE_STATEMENT_SIZE) FAILF("statement: %s", hpplite_store_error(s));
    if (st[0] != 2 || memcmp(st + 1, signer, 20) != 0 || memcmp(st + 21, payTo, 20) != 0) FAIL("version 2, the signer, the domain's payTo");
    if (hpplite_store_covered_until(s) <= 0) FAIL("a free store covers the bucket");
    {
        /* as hpplite-verify checks it from the chain alone (#215): the right DA verifies; a changed byte, or another DA, does not */
        HppliteStatement fields;
        unsigned char daA[20], daB[20];
        uint8_t bad[HPPLITE_STATEMENT_SIZE];
        memset(daA, 0xa1, 20); memset(daB, 0xb2, 20);
        if (hpplite_store_statement_verify(st, sizeof st, chainId, daA, &fields) != 0 || memcmp(fields.signer, signer, 20) != 0
            || memcmp(fields.payTo, payTo, 20) != 0 || fields.coveredUntil == 0) FAIL("the statement verifies, its fields read back");
        /* a free store's 'covered forever' is 2^53-1: exact through any JSON parser - a double, an int64, JavaScript (#216) */
        if (fields.coveredUntil != 9007199254740991ULL || hpplite_store_covered_until(s) != 9007199254740991LL) {
            printf("(coveredUntil %llu, covered_until %lld) ", (unsigned long long)fields.coveredUntil, (long long)hpplite_store_covered_until(s));
            FAIL("a free store's statement says covered until 2^53-1, read back exactly");
        }
        if (hpplite_store_statement_verify(st, sizeof st, chainId, daB, NULL) == 0) FAIL("verified for another rollup's DA");
        memcpy(bad, st, sizeof bad); bad[48] ^= 1;               /* the height */
        if (hpplite_store_statement_verify(bad, sizeof bad, chainId, daA, NULL) == 0) FAIL("verified with a changed height");
        memcpy(bad, st, sizeof bad); bad[100] ^= 1;              /* a signature byte */
        if (hpplite_store_statement_verify(bad, sizeof bad, chainId, daA, NULL) == 0) FAIL("verified with a changed signature");
        if (hpplite_store_statement_verify(st, sizeof st, chainId + 1, daA, NULL) == 0) FAIL("verified on another chain");
    }
    HppliteStore *other = hpplite_store_open(url, k2, 0);
    memset(da, 0xa1, 20);
    hpplite_store_set_bucket(other, da, 0);
    char *zRef = other ? hpplite_store_put_at(other, 2, (const uint8_t *)"not yours", 9) : NULL;
    const char *why = other ? hpplite_store_error(other) : "open";
    printf("(another key: %s) ", zRef ? "taken" : why);
    sqlite3_free(zRef);
    int refused = !zRef && strstr(why, "bind");
    if (other) hpplite_store_close(other);
    if (!refused) FAIL("another key must not bind a bucket the first binder holds");
    PASS();
}

static void test_errors(HppliteStore *s) {
    TEST("an unknown reference is NULL with a reason; an empty put is refused; an unknown scheme does not open");
    size_t n = 1;
    uint8_t *back = hpplite_store_get(s, "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", &n);
    if (back || n != 0) { free(back); FAIL("get of an unknown reference"); }
    if (!hpplite_store_error(s)[0]) FAIL("no reason given");
    if (hpplite_store_put(s, (const uint8_t *)"", 0) != NULL) FAIL("an empty put");
    if (hpplite_store_open("ftp://nowhere", NULL, 0) != NULL) FAIL("ftp:// opened");
    HppliteStore *dead = hpplite_store_open("http://127.0.0.1:9", NULL, 0);
    if (!dead) FAIL("open of an unreachable store should succeed (it is reached at the first call)");
    if (hpplite_store_put(dead, (const uint8_t *)"x", 1) != NULL) { hpplite_store_close(dead); FAIL("a put to a dead store"); }
    if (!strstr(hpplite_store_error(dead), "unreachable")) { hpplite_store_close(dead); FAILF("reason: %s", hpplite_store_error(dead)); }
    hpplite_store_close(dead);
    PASS();
}

/* 4. The status row (#11): a node on a store says where its bytes go, what
** it paid, what a put costs, and why a batch waits. Free store here (price
** and balance NULL); the paid figures are anvil scenario 20. */
static void test_node_status(const char *url) {
    TEST("hpplite_status on a store: store, store_state, store_calls, store_spent, store_price, store_balance; a replica reads the commitment; 'unreachable' when the store is down");
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url };
    HppliteNode *w = test_open_node(tpath("st_w.db"), l1, &o);
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(x); INSERT INTO t VALUES('in the store')", NULL);
    if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("flush through the store"); }
    {
        char store[200];
        text_of(w->db, "SELECT store FROM hpplite_status", store, sizeof store);
        if (strcmp(store, url) != 0) { printf("(store '%s') ", store); hpplite_node_destroy(w); FAIL("store should be the store's URL"); }
    }
    if (strcmp(status_text(w->db, "store_state"), "ok") != 0) { printf("('%s') ", status_text(w->db, "store_state")); hpplite_node_destroy(w); FAIL("store_state should be ok after a put"); }
    if (status_int(w->db, "store_calls") != 1) { printf("(%lld) ", (long long)status_int(w->db, "store_calls")); hpplite_node_destroy(w); FAIL("store_calls should count the one put"); }
    if (status_int(w->db, "store_spent") != 0) { hpplite_node_destroy(w); FAIL("nothing is paid on a free store"); }
    if (scalar(w->db, "SELECT store_price IS NULL FROM hpplite_status") != 1) { hpplite_node_destroy(w); FAIL("a free store quotes no price"); }
    if (scalar(w->db, "SELECT store_balance IS NULL FROM hpplite_status") != 1) { hpplite_node_destroy(w); FAIL("no balance without a paid asset on a chain"); }
    /* a store node does not commit the batch itself: the anchor does (#164), one commitment for the range */
    if (status_int(w->db, "anchored") != 0) { printf("(anchored %lld) ", (long long)status_int(w->db, "anchored")); hpplite_node_destroy(w); FAIL("nothing is on the chain before the anchor"); }
    if (hpplite_node_anchor(w) != 1 || status_int(w->db, "anchored") != 1) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("the anchor should commit the one batch"); }
    {
        /* a replica with the same store rebuilds from the chain's commitment */
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "store_r" };
        HppliteNode *r = test_open_node(tpath("st_r.db"), l1, &ro);
        int rows = r ? count_rows(r->db, "t") : -1;
        if (r) { r->l1 = NULL; hpplite_node_destroy(r); }
        if (rows != 1) { printf("(replica rows %d) ", rows); hpplite_node_destroy(w); FAIL("a replica on the store should rebuild the committed batch"); }
    }
    hpplite_node_destroy(w);                                   /* disconnects l1 */

    /* the store down: the chain carries the bytes (storefallback on) and the row says why */
    HppliteL1 *l2 = hpplite_l1_create_mock();
    TestNodeOpts d = { .storeUrl = "http://127.0.0.1:9", .nodeId = "store_down" };
    HppliteNode *w2 = test_open_node(tpath("st_down.db"), l2, &d);
    if (!w2) FAIL("open with the store down");
    hpplite_node_exec(w2, "CREATE TABLE t(x); INSERT INTO t VALUES('on the chain')", NULL);
    if (hpplite_node_flush_batch(w2) < 1) { printf("(%s) ", status_text(w2->db, "last_error")); hpplite_node_destroy(w2); FAIL("the chain should carry the batch"); }
    if (strcmp(status_text(w2->db, "store_state"), "unreachable") != 0 || status_int(w2->db, "store_calls") != 0) {
        printf("('%s', calls %lld) ", status_text(w2->db, "store_state"), (long long)status_int(w2->db, "store_calls"));
        hpplite_node_destroy(w2);
        FAIL("store_state should say the store is unreachable, with no call counted");
    }
    hpplite_node_destroy(w2);
    PASS();
}

/* #172: the node's quote of a put (store_price) is the price the store's 402
** asks: per put, per MiB-month for the retention bought, rounded up to a
** whole unit. A paid service (its 402s need no facilitator: none answers there) */
static void test_quote(const char *dir) {
    TEST("the node quotes a write as a /2 store prices it (#172, #214): the write fee and a month of the bytes' storage, rounded up to a whole unit");
    int port = test_free_port();
    char portStr[16], script[600], url[64], keyPath[600];
    static const size_t sizes[] = { 183, 40000, 3 * 1048576 + 17 };
    snprintf(portStr, sizeof portStr, "%d", port);
    snprintf(script, sizeof script, "%s/hpplite_store.py", dir);
    snprintf(keyPath, sizeof keyPath, "%s/signer.key", test_dir());
    pid_t pid = fork();
    if (pid == 0) {
        int fd = open("/dev/null", O_WRONLY);
        if (fd >= 0) { dup2(fd, 1); dup2(fd, 2); }
        execlp("python3", "python3", "-I", script, "--port", portStr, "--dir", tpath("quote_pins"), "--signer-key", keyPath,
               "--pay-to", "0x1111111111111111111111111111111111111111", "--facilitator", "http://127.0.0.1:1",
               "--price-per-mib-month", "30.5", "--price-per-write", "10", (char *)NULL);
        _exit(127);
    }
    int up = 0;
    for (int i = 0; i < 50 && !up; i++) {
        char cmd[200];
        if (!test_child_alive(pid)) break;
        snprintf(cmd, sizeof cmd, "curl -s -m 2 http://127.0.0.1:%d/status 2>/dev/null | grep -q pricePerWrite", port);
        up = system(cmd) == 0;
        if (!up) usleep(200 * 1000);
    }
    if (!up) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); FAIL("the paid store did not start"); }
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    HppliteStore *st = hpplite_store_open(url, (const uint8_t *)"0123456789abcdef0123456789abcdef", 0);
    const char *why = st ? NULL : "open";
    for (size_t k = 0; !why && k < sizeof sizes / sizeof sizes[0]; k++) {
        long long want = 10 + (long long)ceil(30.5 * (double)sizes[k] / 1048576.0 - 1e-9);
        long long quoted = (long long)hpplite_store_quote(st, sizes[k]);
        printf("(%zu bytes: %lld) ", sizes[k], quoted);
        if (quoted != want) why = "the node's quote is not the store's price";
    }
    if (st) hpplite_store_close(st);
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    if (why) FAIL(why);
    PASS();
}

/* 7. Ranges (#164): a store node's batches go to the store at the flush interval and to the
** chain as one commitment per anchor; a replica follows the manifest; the chain hash, the
** checkpoint and the lease come with the anchor; what a run leaves at the store, the next
** run anchors; the close anchors. */
static void test_ranges(const char *url) {
    TEST("ranges: five flushes put five batches and nothing on the chain until the anchor, then one range with the root; a replica rebuilds from it; the close anchors the rest");
    static const unsigned char kseq[32] = { [31] = 0x77 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "ranges_w", .privkey = kseq };
    HppliteNode *w = test_open_node(tpath("rg_w.db"), l1, &o);
    uint64_t last = 0, total = 0;
    unsigned char latest[32];
    HppliteRange r;
    int i;
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 5; i++) {
        char sql[80];
        snprintf(sql, sizeof sql, "INSERT INTO t(v) VALUES('batch %d')", i + 1);
        hpplite_node_exec(w, sql, NULL);
        if (hpplite_node_flush_batch(w) < 1) { printf("(flush %d: %s) ", i + 1, status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("a flush through the store"); }
    }
    hpplite_l1_get_da_state(l1, &last, &total, latest);
    if (last != 0 || status_int(w->db, "height") != 6 || status_int(w->db, "anchored") != 0 || status_int(w->db, "pending") != 0) {
        printf("(chain %llu, height %lld, anchored %lld, pending %lld) ", (unsigned long long)last, (long long)status_int(w->db, "height"), (long long)status_int(w->db, "anchored"), (long long)status_int(w->db, "pending"));
        hpplite_node_destroy(w); FAIL("five batches at the store, none on the chain, nothing pending");
    }
    if (status_int(w->db, "store_calls") != 5) { printf("(%lld) ", (long long)status_int(w->db, "store_calls")); hpplite_node_destroy(w); FAIL("five puts"); }
    {
        /* each batch is also under its rollup's name at the store, signed by the sequencer (#165) */
        char c[43], d[43], name[80], *p;
        unsigned char da[20], me[20], who[20], hash[32], want[32];
        uint8_t sig[65], *bytes;
        size_t n = 0;
        sqlite3_stmt *q = NULL;
        HppliteStore *rs = hpplite_store_open(url, NULL, 0);
        hpplite_l1_get_addresses(l1, c, d);
        snprintf(name, sizeof name, "%.40s-3", (d[0] ? d : c) + 2);
        for (p = name; *p && *p != '-'; p++) if (*p >= 'A' && *p <= 'F') *p = (char)(*p - 'A' + 'a');
        { char hex40[41]; memcpy(hex40, name, 40); hex40[40] = 0; hpplite_hex_to_bytes(hex40, da, 20); }
        bytes = rs ? hpplite_store_get_named(rs, name, &n, sig, NULL) : NULL;
        if (!bytes) { printf("(%s: %s) ", name, rs ? hpplite_store_error(rs) : "no store"); if (rs) hpplite_store_close(rs); hpplite_node_destroy(w); FAIL("batch 3 under its name"); }
        hpplite_keccak256(bytes, n, hash);
        sqlite3_prepare_v2(w->ctx->bkDb, "SELECT hash FROM _hpplite_unanchored WHERE height = 3", -1, &q, NULL);
        if (sqlite3_step(q) == SQLITE_ROW && sqlite3_column_bytes(q, 0) == 32) memcpy(want, sqlite3_column_blob(q, 0), 32); else memset(want, 0, 32);
        sqlite3_finalize(q);
        if (memcmp(hash, want, 32) != 0) { free(bytes); hpplite_store_close(rs); hpplite_node_destroy(w); FAIL("the named bytes are the batch the row names"); }
        {
            int rr = hpplite_store_batch_signer(da, hpplite_l1_chain_id(l1) ? hpplite_l1_chain_id(l1) : hpplite_l1_default_chain_id(), w->instanceId, 3, bytes, n, sig, who);
            int ra = eth_address_from_privkey(kseq, me);           /* the wallet as the chain knows it (the mock derives its own) */
            if (rr != 0 || ra != 0 || memcmp(who, me, 20) != 0) {
                char h1[41], h2[41];
                hpplite_bytes_to_hex(who, 20, h1); hpplite_bytes_to_hex(me, 20, h2);
                printf("(recover %d -> %s, wallet %d -> %s, name %s, %zu bytes) ", rr, h1, ra, h2, name, n);
                free(bytes); hpplite_store_close(rs); hpplite_node_destroy(w); FAIL("the name's signature recovers to the sequencer's wallet");
            }
        }
        free(bytes); hpplite_store_close(rs);
    }
    if (hpplite_node_anchor(w) != 5) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("the anchor"); }
    hpplite_l1_get_da_state(l1, &last, &total, latest);
    if (last != 5 || status_int(w->db, "anchored") != 5 || status_int(w->db, "last_checkpoint_height") != 5) {
        printf("(chain %llu, anchored %lld, checkpoint %lld) ", (unsigned long long)last, (long long)status_int(w->db, "anchored"), (long long)status_int(w->db, "last_checkpoint_height"));
        hpplite_node_destroy(w); FAIL("one range 1-5 on the chain, the anchor the checkpoint");
    }
    if (hpplite_l1_get_range(l1, 3, &r) != 0 || r.fromHeight != 1 || r.toHeight != 5 || !r.nReceipt) { hpplite_node_destroy(w); FAIL("height 3 is inside range 1-5, anchored with the store's receipt for the manifest"); }
    {
        unsigned char root[32], chain[32];
        uint64_t h = 0;
        hpplite_get_state_root(w->ctx, root);
        if (memcmp(r.stateRoot, root, 32) != 0) { hpplite_l1_range_clear(&r); hpplite_node_destroy(w); FAIL("the anchor carries the state root after batch 5"); }
        /* the chain hash the anchor carries is the fold the node kept */
        if (hpplite_l1_get_chain_hash(l1, &h, chain) == 0 && (h != 5 || memcmp(chain, r.chainHashAfter, 32) != 0)) { hpplite_l1_range_clear(&r); hpplite_node_destroy(w); FAIL("the chain hash after the range"); }
        if (memcmp(w->ctx->chainHash, r.chainHashAfter, 32) != 0) { hpplite_l1_range_clear(&r); hpplite_node_destroy(w); FAIL("the node's chain hash is the anchored one"); }
    }
    hpplite_l1_range_clear(&r);
    if (hpplite_node_anchor(w) != 0) { hpplite_node_destroy(w); FAIL("nothing to anchor twice"); }
    {
        /* a replica rebuilds from the range: the manifest by its digest, each batch by its reference */
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "ranges_r", .privkey = kseq };
        HppliteNode *rp = test_open_node(tpath("rg_r.db"), l1, &ro);
        int rows = rp ? count_rows(rp->db, "t") : -1;
        int same = rp ? same_root(w, rp) : 0;
        sqlite3_int64 anch = rp ? status_int(rp->db, "anchored") : -1;
        if (rp) { rp->l1 = NULL; hpplite_node_destroy(rp); }
        if (rows != 5 || !same || anch != 5) { printf("(replica rows %d, same root %d, anchored %lld) ", rows, same, (long long)anch); hpplite_node_destroy(w); FAIL("a replica should rebuild the five batches from the range"); }
    }
    /* two more at the store, a range of two at the close */
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('six')", NULL);
    if (hpplite_node_flush_batch(w) < 1) { hpplite_node_destroy(w); FAIL("flush 6"); }
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('seven')", NULL);
    if (hpplite_node_flush_batch(w) < 1) { hpplite_node_destroy(w); FAIL("flush 7"); }
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_l1_get_da_state(l1, &last, &total, latest);
    if (last != 7 || hpplite_l1_get_range(l1, 7, &r) != 0 || r.fromHeight != 6 || r.toHeight != 7) { printf("(chain %llu) ", (unsigned long long)last); hpplite_l1_disconnect(l1); FAIL("the close anchors batches 6-7 as one range"); }
    hpplite_l1_range_clear(&r);
    {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "ranges_r2", .privkey = kseq };
        HppliteNode *rp = test_open_node(tpath("rg_r2.db"), l1, &ro);
        int rows = rp ? count_rows(rp->db, "t") : -1;
        if (rp) { rp->l1 = NULL; hpplite_node_destroy(rp); }
        if (rows != 7) { printf("(replica rows %d) ", rows); hpplite_l1_disconnect(l1); FAIL("a replica follows both ranges"); }
    }
    hpplite_l1_disconnect(l1);
    PASS();
}

/* the snapshot the manifest of the range ending at `to` names: its height and index CID; -1 none */
static int range_snapshot(HppliteL1 *l1, HppliteStore *rs, uint64_t to, uint64_t *pH, char zIndex[64]) {
    HppliteRange r;
    char cid[64];
    size_t n = 0;
    uint8_t *text;
    cJSON *m, *sn, *h, *ix;
    int rc = -1;
    memset(&r, 0, sizeof r);
    if (hpplite_l1_get_range(l1, to, &r) != 0) return -1;
    hpplite_store_cid_from_sha256(r.manifestDigest, cid);
    hpplite_l1_range_clear(&r);
    text = hpplite_store_get(rs, cid, &n);
    m = text ? cJSON_ParseWithLength((const char *)text, n) : NULL;
    free(text);
    sn = m ? cJSON_GetObjectItemCaseSensitive(m, "snapshot") : NULL;
    h = sn ? cJSON_GetObjectItemCaseSensitive(sn, "height") : NULL;
    ix = sn ? cJSON_GetObjectItemCaseSensitive(sn, "index") : NULL;
    if (cJSON_IsNumber(h) && cJSON_IsString(ix)) { *pH = (uint64_t)h->valuedouble; snprintf(zIndex, 64, "%s", ix->valuestring); rc = 0; }
    cJSON_Delete(m);
    return rc;
}

/* an anchor, and what it said on stderr */
static uint64_t anchor_said(HppliteNode *w, char *z, size_t n) {
    const char *path = tpath("said.txt");
    uint64_t h;
    int saved, fd;
    size_t got = 0;
    FILE *f;
    fflush(stderr);
    saved = dup(2);
    fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (fd >= 0) { dup2(fd, 2); close(fd); }
    h = hpplite_node_anchor(w);
    fflush(stderr);
    dup2(saved, 2); close(saved);
    f = fopen(tpath("said.txt"), "r");
    if (f) { got = fread(z, 1, n - 1, f); fclose(f); }
    z[got] = 0;
    fputs(z, stderr);
    return h;
}

/* 6b. Snapshots (#221): a page-mode sequencer with snapshot= makes one at an anchor - the database as of the
** anchored height, sealed as a batch, in chunks at the store under an index - and every later anchor names it */
static void test_snapshot_made(const char *url) {
    TEST("snapshots: snapshot= makes one at the anchor (the file at the anchored height, its root the range's), named by that manifest and every later one, a restart too; said once on stderr, with its bytes (#448)");
    static const unsigned char kseq[32] = { [31] = 0x79 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "snap_w", .privkey = kseq, .snapshotMs = 3600 * 1000 };
    HppliteNode *w = test_open_node(tpath("sn_w.db"), l1, &o);
    HppliteStore *rs;
    HppliteRange r;
    uint64_t h = 0;
    char zIndex[64], cid[64], said[2048], want[128];
    int i;
    double bytes = 0;
    if (!w) FAIL("open");
    rs = hpplite_store_open(url, NULL, 0);
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 3; i++) {
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES(randomblob(3000))", NULL);
        if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("flush"); }
    }
    if (anchor_said(w, said, sizeof said) != 3) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the anchor 1-3"); }
    if (status_int(w->db, "snapshot_height") != 3 || range_snapshot(l1, rs, 3, &h, zIndex) != 0 || h != 3) {
        printf("(status %lld, manifest %llu) ", (long long)status_int(w->db, "snapshot_height"), (unsigned long long)h);
        hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the anchor's manifest names a snapshot at 3");
    }
    {
        /* the index: the height, the range's root and chain hash; the chunks joined open to the file at 3 */
        size_t n = 0, total = 0;
        uint8_t *text = hpplite_store_get(rs, zIndex, &n), *all = NULL;
        cJSON *ix = text ? cJSON_ParseWithLength((const char *)text, n) : NULL, *c;
        unsigned char root[32], chain[32];
        const char *why = NULL;
        HppliteBatch *b = NULL;
        HpplitePageBatch *pb = NULL;
        free(text);
        memset(&r, 0, sizeof r);
        hpplite_l1_get_range(l1, 3, &r);
        if (!ix || cJSON_GetObjectItemCaseSensitive(ix, "height")->valuedouble != 3) why = "the index names height 3";
        else if (hpplite_hex_to_bytes(cJSON_GetObjectItemCaseSensitive(ix, "root")->valuestring + 2, root, 32) != 32 || memcmp(root, r.stateRoot, 32) != 0) why = "the index's root is the range's";
        else if (hpplite_hex_to_bytes(cJSON_GetObjectItemCaseSensitive(ix, "chain")->valuestring + 2, chain, 32) != 32 || memcmp(chain, r.chainHashAfter, 32) != 0) why = "the index's chain hash is the range's";
        cJSON *chunks = why ? NULL : cJSON_GetObjectItemCaseSensitive(ix, "chunks");
        cJSON_ArrayForEach(c, chunks) {
            uint8_t *part = hpplite_store_get(rs, cJSON_GetObjectItemCaseSensitive(c, "ref")->valuestring, &n);
            unsigned char d[32], want[32];
            if (!part) { why = "every chunk at the store"; break; }
            hpplite_store_sha256(part, n, d);
            if (hpplite_hex_to_bytes(cJSON_GetObjectItemCaseSensitive(c, "sha256")->valuestring + 2, want, 32) != 32 || memcmp(d, want, 32) != 0) { free(part); why = "each chunk is the sha-256 the index names"; break; }
            all = realloc(all, total + n); memcpy(all + total, part, n); total += n; free(part);
        }
        if (!why) bytes = (double)total;
        if (!why && total != (size_t)cJSON_GetObjectItemCaseSensitive(ix, "bytes")->valuedouble) why = "the chunks join to the index's size";
        if (!why && !(b = hpplite_node_decode(w, 3, all, total))) why = "the snapshot opens with the sequencer's key at its height";
        if (!why && (!b->bPages || !(pb = hpplite_pagebatch_decode(b->pPagesRaw, b->nPagesRaw)))) why = "the snapshot is a page batch";
        if (!why && (pb->nPages != pb->commitSize || memcmp(pb->root, r.stateRoot, 32) != 0)) why = "every page of the file, its root the anchored one";
        if (!why) for (i = 0; i < (int)pb->nPages; i++) if (pb->aPage[i].flags != HPPLITE_PAGE_FULL || pb->aPage[i].pgno != (unsigned)i + 1) { why = "every page whole, in order"; break; }
        if (pb) hpplite_pagebatch_free(pb);
        if (b) hpplite_batch_free(b);
        free(all); cJSON_Delete(ix); hpplite_l1_range_clear(&r);
        if (why) { hpplite_node_destroy(w); hpplite_store_close(rs); FAIL(why); }
    }
    snprintf(want, sizeof want, "hpplite: snapshot at height 3: %.0f bytes, in the anchor of batches 1-3\n", bytes);
    if (!strstr(said, want)) { printf("(said \"%s\", want \"%s\") ", said, want); hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the snapshot made is said, once the chain has its anchor"); }
    /* two more batches: the next anchor names the same snapshot (snapshot= 1h: not yet another) */
    for (i = 0; i < 2; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('later')", NULL); hpplite_node_flush_batch(w); }
    if (anchor_said(w, said, sizeof said) != 5 || strstr(said, "snapshot at") || range_snapshot(l1, rs, 5, &h, cid) != 0 || h != 3 || strcmp(cid, zIndex) != 0) {
        hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the next anchor carries the snapshot at 3 forward");
    }
    /* a new process: it finds the snapshot in the last anchor's manifest and carries it on */
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    w = test_open_node(tpath("sn_w.db"), l1, &o);
    if (!w) { hpplite_store_close(rs); hpplite_l1_disconnect(l1); FAIL("reopen"); }
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('after the restart')", NULL);
    hpplite_node_flush_batch(w);
    if (anchor_said(w, said, sizeof said) != 6 || strstr(said, "snapshot at") || range_snapshot(l1, rs, 6, &h, cid) != 0 || h != 3 || strcmp(cid, zIndex) != 0 || status_int(w->db, "snapshot_height") != 3) {
        printf("(%s) ", status_text(w->db, "last_error"));
        hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("after a restart the anchor still names the snapshot at 3");
    }
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_store_close(rs);
    hpplite_l1_disconnect(l1);
    PASS();
}

/* 6b2. A long log with no snapshot= (#447): one line on stderr at an anchor, with the setting that ends it */
static void test_long_log_said(const char *url) {
    TEST("snapshots: without snapshot=, an anchor a long log past the last snapshot says once that a rebuild replays it all, and names the setting; a short log and a node with snapshot= say nothing (#447)");
    static const unsigned char kseq[32] = { [31] = 0x44 }, kseq2[32] = { [31] = 0x45 };
    HppliteL1 *l1 = hpplite_l1_create_mock(), *l2;
    TestNodeOpts o = { .storeUrl = url, .nodeId = "ll_w", .privkey = kseq };
    HppliteNode *w = test_open_node(tpath("ll_w.db"), l1, &o);
    char said[2048];
    uint64_t dflt, h;
    if (!w) FAIL("open");
    dflt = w->longLog;
    w->longLog = 3;
    hpplite_node_exec(w, "CREATE TABLE t(v)", NULL); hpplite_node_flush_batch(w);
    hpplite_node_exec(w, "INSERT INTO t VALUES(1)", NULL); hpplite_node_flush_batch(w);
    h = anchor_said(w, said, sizeof said);
    if (dflt != 10000 || h != 2 || strstr(said, "snapshot=")) { printf("(default %llu, anchored %llu, said \"%s\") ", (unsigned long long)dflt, (unsigned long long)h, said); hpplite_node_destroy(w); FAIL("two batches of three: nothing said"); }
    hpplite_node_exec(w, "INSERT INTO t VALUES(2)", NULL); hpplite_node_flush_batch(w);
    h = anchor_said(w, said, sizeof said);
    if (h != 3 || !strstr(said, "hpplite: no snapshot, and 3 batches anchored: a rebuild replays them all; snapshot=<duration> makes one at an anchor\n")) {
        printf("(anchored %llu, said \"%s\") ", (unsigned long long)h, said); hpplite_node_destroy(w); FAIL("a long log with no snapshot should be said");
    }
    hpplite_node_exec(w, "INSERT INTO t VALUES(3)", NULL); hpplite_node_flush_batch(w);
    h = anchor_said(w, said, sizeof said);
    hpplite_node_destroy(w);
    if (h != 4 || strstr(said, "snapshot=")) { printf("(anchored %llu, said \"%s\") ", (unsigned long long)h, said); FAIL("said once"); }
    l2 = hpplite_l1_create_mock();
    o.nodeId = "ll_s"; o.privkey = kseq2; o.snapshotMs = 3600 * 1000;
    w = test_open_node(tpath("ll_s.db"), l2, &o);
    if (!w) FAIL("open with snapshot=");
    w->longLog = 1;
    hpplite_node_exec(w, "CREATE TABLE t(v)", NULL); hpplite_node_flush_batch(w); anchor_said(w, said, sizeof said);
    hpplite_node_exec(w, "INSERT INTO t VALUES(1)", NULL); hpplite_node_flush_batch(w);
    h = anchor_said(w, said, sizeof said);
    hpplite_node_destroy(w);
    if (h != 2 || strstr(said, "snapshot=")) { printf("(anchored %llu, said \"%s\") ", (unsigned long long)h, said); FAIL("a node with snapshot= says nothing"); }
    PASS();
}

/* 6b4. An anchor that comes a moment before snapshot= is full makes the snapshot (#449), not the one after it */
static void test_snapshot_due(const char *url) {
    TEST("snapshots: an anchor some seconds before snapshot= is full makes the snapshot all the same, one minutes before it does not (#449)");
    static const unsigned char kseq[32] = { [31] = 0x47 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "du_w", .privkey = kseq, .snapshotMs = 3600 * 1000 };
    HppliteNode *w = test_open_node(tpath("du_w.db"), l1, &o);
    long long a, b, c;
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(v)", NULL); hpplite_node_flush_batch(w); hpplite_node_anchor(w);
    a = status_int(w->db, "snapshot_height");
    w->snapAt = (int64_t)time(NULL) - 3300;                        /* five minutes to go */
    hpplite_node_exec(w, "INSERT INTO t VALUES(1)", NULL); hpplite_node_flush_batch(w); hpplite_node_anchor(w);
    b = status_int(w->db, "snapshot_height");
    w->snapAt = (int64_t)time(NULL) - 3590;                        /* ten seconds to go */
    hpplite_node_exec(w, "INSERT INTO t VALUES(2)", NULL); hpplite_node_flush_batch(w); hpplite_node_anchor(w);
    c = status_int(w->db, "snapshot_height");
    hpplite_node_destroy(w);
    if (a != 1 || b != 1 || c != 3) { printf("(snapshots at %lld, %lld, %lld) ", a, b, c); FAIL("one at 1, still that one at 2, a new one at 3"); }
    PASS();
}

/* a sync, and what it said on stderr */
static int sync_said(HppliteNode *r, char *z, size_t n) {
    int saved, fd, rc;
    size_t got = 0;
    FILE *f;
    fflush(stderr);
    saved = dup(2);
    fd = open(tpath("said.txt"), O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (fd >= 0) { dup2(fd, 2); close(fd); }
    rc = hpplite_node_sync_from_l1(r, 1);
    fflush(stderr);
    dup2(saved, 2); close(saved);
    f = fopen(tpath("said.txt"), "r");
    if (f) { got = fread(z, 1, n - 1, f); fclose(f); }
    z[got] = 0;
    return rc;
}

/* 6b3. A history being read says how far it is (#445): the height, where it ends, what it began from */
static void test_history_progress(const char *url) {
    TEST("a history being read says how far it is (#445): the height, the one it goes to, batch 1 or the snapshot it began from, and the end; a short read says nothing");
    static const unsigned char kseq[32] = { [31] = 0x46 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "pg_w", .privkey = kseq, .snapshotMs = 3600 * 1000 };
    TestNodeOpts v = { .storeUrl = url, .verifyOnly = 1, .noSync = 1, .nodeId = "pg_v", .privkey = kseq };
    HppliteNode *w = test_open_node(tpath("pg_w.db"), l1, &o), *r;
    char said[8192];
    int i, k;
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(v)", NULL); hpplite_node_flush_batch(w);
    hpplite_node_exec(w, "INSERT INTO t VALUES(1)", NULL); hpplite_node_flush_batch(w);
    if (hpplite_node_anchor(w) != 2) { hpplite_node_destroy(w); FAIL("the anchor 1-2, with a snapshot at 2"); }
    for (i = 0; i < 3; i++) { hpplite_node_exec(w, "INSERT INTO t VALUES(2)", NULL); hpplite_node_flush_batch(w); }
    if (hpplite_node_anchor(w) != 5) { hpplite_node_destroy(w); FAIL("the anchor 3-5"); }
    for (k = 0; k < 3; k++) {      /* a verifier from batch 1; a replica from the snapshot; a verifier, too quick to say anything */
        const char *why = NULL;
        v.fromSnapshot = k == 1;
        r = test_open_node(tpath(k == 0 ? "pg_v.db" : k == 1 ? "pg_r.db" : "pg_q.db"), l1, &v);
        if (!r) { why = "open a reader"; }
        else {
            if (k < 2) r->progressMs = 0;
            sync_said(r, said, sizeof said);
            if (hpplite_get_block_height(r->ctx) != 6) why = "the history is read";
            else if (k == 0 && !strstr(said, "hpplite: reading the history: height 1 of 5, from batch 1, ")) why = "the height, the end, from batch 1";
            else if (k == 1 && !strstr(said, "hpplite: reading the history: height 3 of 5, from the snapshot at height 2, ")) why = "from the snapshot at 2";
            else if (k < 2 && !strstr(said, "hpplite: the history is read: height 5 of 5, ")) why = "the end is said";
            else if (k == 2 && strstr(said, "the history")) why = "a short read says nothing";
            r->l1 = NULL;
            hpplite_node_destroy(r);
        }
        if (why) { printf("(%d: said \"%.900s\") ", k, said); hpplite_node_destroy(w); FAIL(why); }
    }
    hpplite_node_destroy(w);
    PASS();
}

/* 6c. A replica from a snapshot (#222): it writes the snapshot the last anchor names, checked against the
** chain, and replays only the batches after it; the state is the one a replay from batch 1 reaches */
static void test_snapshot_replica(const char *url) {
    TEST("snapshots: a replica starting from the snapshot the last anchor names and replays only what follows; the same rows and root as one from batch 1");
    static const unsigned char kseq[32] = { [31] = 0x7a };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "snaprep_w", .privkey = kseq, .snapshotMs = 3600 * 1000 };
    HppliteNode *w = test_open_node(tpath("snr_w.db"), l1, &o);
    int i;
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 5; i++) {
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES(randomblob(2000))", NULL);
        if (hpplite_node_flush_batch(w) < 1) { hpplite_node_destroy(w); FAIL("flush"); }
        if (i == 2 && hpplite_node_anchor(w) != 3) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("the anchor 1-3, the snapshot at 3"); }
    }
    hpplite_node_exec(w, "UPDATE t SET v = 'changed after the snapshot' WHERE id = 2", NULL);
    if (hpplite_node_flush_batch(w) < 1 || hpplite_node_anchor(w) != 6 || status_int(w->db, "snapshot_height") != 3) { hpplite_node_destroy(w); FAIL("the anchor 4-6 names the snapshot at 3"); }
    {
        TestNodeOpts so = { .storeUrl = url, .verifyOnly = 1, .fromSnapshot = 1, .nodeId = "snaprep_s", .privkey = kseq };
        TestNodeOpts go = { .storeUrl = url, .verifyOnly = 1, .nodeId = "snaprep_g", .privkey = kseq };
        HppliteNode *sp = test_open_node(tpath("snr_s.db"), l1, &so);
        HppliteNode *gp = test_open_node(tpath("snr_g.db"), l1, &go);
        int sRows = sp ? count_rows(sp->db, "t") : -1, gRows = gp ? count_rows(gp->db, "t") : -1;
        int sSame = sp ? same_root(w, sp) : 0, gSame = gp ? same_root(w, gp) : 0;
        sqlite3_int64 sSnap = sp ? status_int(sp->db, "snapshot_height") : -1, gSnap = gp ? status_int(gp->db, "snapshot_height") : -1;
        sqlite3_int64 sCmp = sp ? status_int(sp->db, "roots_compared") : -1, gCmp = gp ? status_int(gp->db, "roots_compared") : -1;
        sqlite3_int64 sH = sp ? status_int(sp->db, "height") : -1;
        char changed[64] = "";
        if (sp) { sqlite3_stmt *q; if (sqlite3_prepare_v2(sp->db, "SELECT v FROM t WHERE id = 2", -1, &q, NULL) == SQLITE_OK && sqlite3_step(q) == SQLITE_ROW) snprintf(changed, sizeof changed, "%s", (const char *)sqlite3_column_text(q, 0)); sqlite3_finalize(q); }
        if (sp) { sp->l1 = NULL; hpplite_node_destroy(sp); }
        if (gp) { gp->l1 = NULL; hpplite_node_destroy(gp); }
        printf("(from the snapshot: rows %d, root same %d, snapshot %lld, roots compared %lld, height %lld; from batch 1: rows %d, same %d, snapshot %lld, compared %lld) ",
               sRows, sSame, (long long)sSnap, (long long)sCmp, (long long)sH, gRows, gSame, (long long)gSnap, (long long)gCmp);
        if (sRows != 5 || !sSame || sSnap != 3 || sH != 7 || strcmp(changed, "changed after the snapshot") != 0) { hpplite_node_destroy(w); FAIL("the replica from the snapshot reaches the sequencer's state"); }
        if (gRows != 5 || !gSame || gSnap != 0) { hpplite_node_destroy(w); FAIL("a verifier, by default, replays from batch 1"); }
        if (sCmp >= gCmp) { hpplite_node_destroy(w); FAIL("the replica from the snapshot applied fewer batches"); }
    }
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_l1_disconnect(l1);
    PASS();
}

/* 6c'. A snapshot over one chunk (#221, #222): a 9 MB database is two chunks at the store; a replica joins
** them, each checked by the index's sha-256, and reaches the sequencer's state */
static void test_snapshot_chunks(const char *url) {
    TEST("snapshots: a database over 8 MiB is a snapshot in two chunks; a replica joins them and reaches the sequencer's state");
    static const unsigned char kseq[32] = { [31] = 0x7c };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "snapch_w", .privkey = kseq, .snapshotMs = 3600 * 1000 };
    HppliteNode *w = test_open_node(tpath("snc_w.db"), l1, &o);
    HppliteStore *rs;
    uint64_t h = 0, a = 0;
    char zIndex[64];
    int nChunks = -1;
    if (!w) FAIL("open");
    rs = hpplite_store_open(url, NULL, 0);
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES(randomblob(9000000))", NULL);     /* does not compress: two chunks */
    if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the 9 MB batch"); }
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('small')", NULL);
    hpplite_node_flush_batch(w);
    {
        /* the 9 MB commit is cut over batches (#152): the anchor is at the last of them */
        int rsn;
        a = hpplite_node_anchor(w);
        rsn = range_snapshot(l1, rs, a, &h, zIndex);
        if (a < 2 || rsn != 0 || h != a) { printf("(anchor %llu, manifest %d, snapshot %llu, height %lld: %s) ", (unsigned long long)a, rsn, (unsigned long long)h, (long long)status_int(w->db, "height"), status_text(w->db, "last_error")); hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the anchor with a snapshot at its height"); }
    }
    {
        size_t n = 0;
        uint8_t *text = hpplite_store_get(rs, zIndex, &n);
        cJSON *ix = text ? cJSON_ParseWithLength((const char *)text, n) : NULL;
        nChunks = ix ? cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(ix, "chunks")) : -1;
        free(text); cJSON_Delete(ix);
    }
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('after')", NULL);
    hpplite_node_flush_batch(w);
    if (hpplite_node_anchor(w) != a + 1) { hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the next anchor"); }
    {
        TestNodeOpts so = { .storeUrl = url, .verifyOnly = 1, .fromSnapshot = 1, .nodeId = "snapch_s", .privkey = kseq };
        HppliteNode *sp = test_open_node(tpath("snc_s.db"), l1, &so);
        int rows = sp ? count_rows(sp->db, "t") : -1, same = sp ? same_root(w, sp) : 0;
        sqlite3_int64 snap = sp ? status_int(sp->db, "snapshot_height") : -1;
        if (sp) { sp->l1 = NULL; hpplite_node_destroy(sp); }
        printf("(snapshot at %llu in %d chunks; replica rows %d, same root %d, from %lld) ", (unsigned long long)a, nChunks, rows, same, (long long)snap);
        if (nChunks != 2 || rows != 3 || !same || snap != (sqlite3_int64)a) { hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("two chunks, joined by a replica from the snapshot"); }
    }
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_store_close(rs);
    hpplite_l1_disconnect(l1);
    PASS();
}

/* the reference of batch `h` in the manifest of the range ending at `to` */
static int range_batch_ref(HppliteL1 *l1, HppliteStore *rs, uint64_t to, uint64_t h, char zRef[128]) {
    HppliteRange r;
    char cid[64];
    size_t n = 0;
    uint8_t *text;
    cJSON *m, *b;
    int rc = -1;
    memset(&r, 0, sizeof r);
    if (hpplite_l1_get_range(l1, to, &r) != 0) return -1;
    hpplite_store_cid_from_sha256(r.manifestDigest, cid);
    text = hpplite_store_get(rs, cid, &n);
    m = text ? cJSON_ParseWithLength((const char *)text, n) : NULL;
    free(text);
    b = m ? cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(m, "batches"), (int)(h - r.fromHeight)) : NULL;
    if (b && cJSON_IsString(cJSON_GetObjectItemCaseSensitive(b, "ref"))) { snprintf(zRef, 128, "%s", cJSON_GetObjectItemCaseSensitive(b, "ref")->valuestring); rc = 0; }
    hpplite_l1_range_clear(&r);
    cJSON_Delete(m);
    return rc;
}

static int store_has(HppliteStore *rs, const char *zRef) {
    size_t n = 0;
    uint8_t *d = hpplite_store_get(rs, zRef, &n);
    free(d);
    return d != NULL;
}

static long long range_earliest(HppliteL1 *l1, HppliteStore *rs, uint64_t to);

/* 1 when the manifest ending at `to` names a snapshot at `height` anywhere (the latest, or an older one kept); 0 not; -1 unreadable */
static int manifest_names_snapshot(HppliteL1 *l1, HppliteStore *rs, uint64_t to, uint64_t height) {
    HppliteRange r;
    char cid[64];
    size_t n = 0;
    uint8_t *text;
    cJSON *m;
    const cJSON *e, *h;
    int found = 0;
    memset(&r, 0, sizeof r);
    if (hpplite_l1_get_range(l1, to, &r) != 0) return -1;
    hpplite_store_cid_from_sha256(r.manifestDigest, cid);
    hpplite_l1_range_clear(&r);
    text = hpplite_store_get(rs, cid, &n);
    m = text ? cJSON_ParseWithLength((const char *)text, n) : NULL;
    free(text);
    if (!m) return -1;
    cJSON_ArrayForEach(e, m) {
        if (cJSON_IsObject(e) && (h = cJSON_GetObjectItemCaseSensitive(e, "height")) && cJSON_IsNumber(h) && (uint64_t)h->valuedouble == height) found = 1;
        if (cJSON_IsArray(e)) { const cJSON *x; cJSON_ArrayForEach(x, e) { h = cJSON_GetObjectItemCaseSensitive(x, "height"); if (cJSON_IsObject(x) && cJSON_IsNumber(h) && (uint64_t)h->valuedouble == height && cJSON_GetObjectItemCaseSensitive(x, "index")) found = 1; } }
    }
    cJSON_Delete(m);
    return found;
}

/* A snapshot's index read back: its parts (#450; 1 when it is one full copy, its chunks at the top), the first one's
** height and the bytes of the last; -1 unreadable, or not in either form */
static int index_parts(HppliteStore *rs, const char *zIndex, uint64_t *pBase, double *pLastBytes) {
    size_t n = 0;
    uint8_t *text = hpplite_store_get(rs, zIndex, &n);
    cJSON *ix = text ? cJSON_ParseWithLength((const char *)text, n) : NULL;
    cJSON *parts = ix ? cJSON_GetObjectItemCaseSensitive(ix, "parts") : NULL, *chunks = ix ? cJSON_GetObjectItemCaseSensitive(ix, "chunks") : NULL, *p;
    int k = -1;
    free(text);
    if (cJSON_IsArray(parts) && !chunks) {                       /* no chunks at the top: a reader before #450 refuses it */
        k = cJSON_GetArraySize(parts);
        p = cJSON_GetArrayItem(parts, 0);
        *pBase = (uint64_t)cJSON_GetObjectItemCaseSensitive(p, "height")->valuedouble;
        *pLastBytes = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(parts, k - 1), "bytes")->valuedouble;
    } else if (cJSON_IsArray(chunks) && !parts) {
        k = 1;
        *pBase = (uint64_t)cJSON_GetObjectItemCaseSensitive(ix, "height")->valuedouble;
        *pLastBytes = cJSON_GetObjectItemCaseSensitive(ix, "bytes")->valuedouble;
    }
    cJSON_Delete(ix);
    return k;
}

/* the last snapshot a second older: ages are in whole seconds, so with snapshot=1ms one is due at each anchor */
static uint64_t anchor_due(HppliteNode *w) { w->snapAt--; return hpplite_node_anchor(w); }

/* one statement, its batch, its anchor; the snapshot the anchor names: its parts, the first one's height */
static int snap_step(HppliteNode *w, HppliteL1 *l1, HppliteStore *rs, const char *zSql, uint64_t *pAt, uint64_t *pBase, double *pBytes) {
    uint64_t a, h = 0;
    char zIndex[64];
    *pAt = *pBase = 0; *pBytes = 0;
    hpplite_node_exec(w, zSql, NULL);
    if (hpplite_node_flush_batch(w) < 1) { printf("(flush: %s) ", status_text(w->db, "last_error")); return -1; }
    a = anchor_due(w);
    if (a == 0 || range_snapshot(l1, rs, a, &h, zIndex) != 0) { printf("(anchor %llu: %s) ", (unsigned long long)a, status_text(w->db, "last_error")); return -1; }
    *pAt = h;
    return h == a ? index_parts(rs, zIndex, pBase, pBytes) : -1;
}

/* a new replica from the snapshot the last anchor names: at the sequencer's root, and from that height */
static int replica_same(HppliteNode *w, HppliteL1 *l1, const char *url, const unsigned char *key, const char *zFile, uint64_t at) {
    TestNodeOpts so = { .storeUrl = url, .verifyOnly = 1, .fromSnapshot = 1, .nodeId = "parts_r", .privkey = key };
    HppliteNode *r = test_open_node(tpath(zFile), l1, &so);
    int same = r ? same_root(w, r) && count_rows(r->db, "t") == count_rows(w->db, "t") : 0;
    sqlite3_int64 snap = r ? status_int(r->db, "snapshot_height") : -1, cmp = r ? status_int(r->db, "roots_compared") : -1;
    char ck[64] = "";
    int whole;
    if (r) text_of(r->db, "PRAGMA integrity_check", ck, sizeof ck);
    whole = strcmp(ck, "ok") == 0;
    if (r) { r->l1 = NULL; hpplite_node_destroy(r); }
    if (!same || !whole || snap != (sqlite3_int64)at) { printf("(replica: same %d, whole %d, snapshot %lld, roots compared %lld) ", same, whole, (long long)snap, (long long)cmp); return 0; }
    return 1;
}

/* 6c''. A snapshot in parts (#450): after a full copy, one of the pages changed since */
static void test_snapshot_parts(const char *url) {
    TEST("snapshots: after a full copy, the next is that copy and the pages changed since (#450); over a restart, a file that shrank and grew again; a full copy again once half the pages changed, once it is old, for a new reader, and when what changed is not known");
    static const unsigned char kseq[32] = { [31] = 0x48 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "parts_w", .privkey = kseq, .snapshotMs = 1 };
    HppliteNode *w = test_open_node(tpath("pa_w.db"), l1, &o);
    HppliteStore *rs;
    uint64_t at, base, full;
    double fullBytes, bytes;
    int k;
    const char *why = NULL;
    if (!w) FAIL("open");
    rs = hpplite_store_open(url, NULL, 0);
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    k = snap_step(w, l1, rs, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100) INSERT INTO t(v) SELECT randomblob(3000) FROM n", &full, &base, &fullBytes);
    if (k != 1 || base != full) { printf("(%d parts) ", k); why = "the first snapshot is a full copy"; goto done; }
    k = snap_step(w, l1, rs, "UPDATE t SET v = randomblob(3000) WHERE id = 50", &at, &base, &bytes);
    printf("(full copy %.0f bytes, then %d parts, the last %.0f bytes) ", fullBytes, k, bytes);
    if (k != 2 || base != full || bytes > fullBytes / 10) { why = "the second is the full copy and a small part"; goto done; }
    if (!replica_same(w, l1, url, kseq, "pa_r1.db", at)) { why = "a replica from two parts"; goto done; }
    /* a restart: what changed since the full copy is still known */
    w->ownsL1 = 0; hpplite_node_destroy(w);
    w = test_open_node(tpath("pa_w.db"), l1, &o);
    if (!w) { why = "reopen"; goto done; }
    sleep(1);                                   /* the last snapshot's age is read from the chain */
    k = snap_step(w, l1, rs, "UPDATE t SET v = 'short' WHERE id = 51", &at, &base, &bytes);
    if (k != 2 || base != full) { printf("(%d parts from %llu) ", k, (unsigned long long)base); why = "after a restart, still a part on the full copy"; goto done; }
    if (!replica_same(w, l1, url, kseq, "pa_r2.db", at)) { why = "a replica from two parts, the second one's changes both"; goto done; }
    /* shorter than the full copy, then longer again */
    k = snap_step(w, l1, rs, "DELETE FROM t WHERE id > 80; VACUUM", &at, &base, &bytes);
    if (k != 2 || base != full || !replica_same(w, l1, url, kseq, "pa_r3.db", at)) { printf("(%d parts from %llu) ", k, (unsigned long long)base); why = "a file that shrank"; goto done; }
    k = snap_step(w, l1, rs, "INSERT INTO t(id, v) VALUES(200, randomblob(20000))", &at, &base, &bytes);
    if (k != 2 || base != full || !replica_same(w, l1, url, kseq, "pa_r4.db", at)) { printf("(%d parts from %llu) ", k, (unsigned long long)base); why = "a file that grew again"; goto done; }
    /* half of it changed */
    k = snap_step(w, l1, rs, "UPDATE t SET v = randomblob(3000) WHERE id <= 60", &at, &base, &bytes);
    if (k != 1 || base != at) { printf("(%d parts from %llu) ", k, (unsigned long long)base); why = "half of the pages changed: a full copy"; goto done; }
    full = at;
    k = snap_step(w, l1, rs, "UPDATE t SET v = 'a' WHERE id = 1", &at, &base, &bytes);
    if (k != 2 || base != full || !replica_same(w, l1, url, kseq, "pa_r5.db", at)) { printf("(%d parts from %llu) ", k, (unsigned long long)base); why = "and a part on that one"; goto done; }
    /* an old one */
    w->fullCopyAge = 0;
    k = snap_step(w, l1, rs, "UPDATE t SET v = 'b' WHERE id = 1", &at, &base, &bytes);
    w->fullCopyAge = 7 * 86400;
    if (k != 1 || base != at) { printf("(%d parts from %llu) ", k, (unsigned long long)base); why = "an old full copy: a new one"; goto done; }
    full = at;
    /* a reader granted since could not open the full copy */
    k = snap_step(w, l1, rs, "SELECT hpplite_grant('0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'); UPDATE t SET v = 'c' WHERE id = 1", &at, &base, &bytes);
    if (k != 1 || base != at) { printf("(%d parts from %llu) ", k, (unsigned long long)base); why = "a new reader: a full copy it can open"; goto done; }
    full = at;
    k = snap_step(w, l1, rs, "UPDATE t SET v = 'd' WHERE id = 1", &at, &base, &bytes);
    if (k != 2 || base != full || !replica_same(w, l1, url, kseq, "pa_r6.db", at)) { printf("(%d parts from %llu) ", k, (unsigned long long)base); why = "sealed to two, a part on it"; goto done; }
    /* what the full copy was is lost, then spoilt */
    unlink(tpath("pa_w.db-hpplite-base"));
    k = snap_step(w, l1, rs, "UPDATE t SET v = 'e' WHERE id = 1", &at, &base, &bytes);
    if (k != 1 || base != at) { printf("(%d parts from %llu) ", k, (unsigned long long)base); why = "what changed is not known: a full copy"; goto done; }
    {
        FILE *f = fopen(tpath("pa_w.db-hpplite-base"), "r+b");
        int c;
        if (!f) { why = "the full copy's page hashes beside the file"; goto done; }
        fseek(f, -100, SEEK_END); c = fgetc(f); fseek(f, -1, SEEK_CUR); fputc(c ^ 1, f); fclose(f);
    }
    k = snap_step(w, l1, rs, "UPDATE t SET v = 'f' WHERE id = 1", &at, &base, &bytes);
    if (k != 1 || base != at || !replica_same(w, l1, url, kseq, "pa_r7.db", at)) { printf("(%d parts from %llu) ", k, (unsigned long long)base); why = "one page hash wrong: a full copy"; goto done; }
done:
    if (w) { w->ownsL1 = 0; hpplite_node_destroy(w); }
    hpplite_store_close(rs);
    hpplite_l1_disconnect(l1);
    if (why) FAIL(why);
    PASS();
}

/* 6c3. The chain refuses an anchor (#450): a full copy no anchor names is no base, and the one before stays it */
static void test_snapshot_parts_refused(const char *url) {
    TEST("snapshots: an anchor refused with a part made, then with a full copy made (#450): the retry names each, and the next part is on the full copy the chain names");
    static const unsigned char kseq[32] = { [31] = 0x49 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "ref_w", .privkey = kseq, .snapshotMs = 1 };
    HppliteNode *w = test_open_node(tpath("rf_w.db"), l1, &o);
    HppliteStore *rs;
    uint64_t at, base, full, h;
    double bytes;
    char zIndex[64];
    int k;
    const char *why = NULL;
    if (!w) FAIL("open");
    rs = hpplite_store_open(url, NULL, 0);
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    k = snap_step(w, l1, rs, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 60) INSERT INTO t(v) SELECT randomblob(3000) FROM n", &full, &base, &bytes);
    if (k != 1) { why = "the full copy"; goto done; }
    hpplite_node_exec(w, "UPDATE t SET v = 'a' WHERE id = 1", NULL); hpplite_node_flush_batch(w);
    hpplite_l1_mock_set_fail_submit(l1, 1);
    if (anchor_due(w) > full) { why = "the mock should refuse this anchor"; goto done; }
    hpplite_l1_mock_set_fail_submit(l1, 0);
    at = anchor_due(w);
    if (range_snapshot(l1, rs, at, &h, zIndex) != 0 || h != at || index_parts(rs, zIndex, &base, &bytes) != 2 || base != full) { why = "the retry names the part made, on the full copy"; goto done; }
    if (!replica_same(w, l1, url, kseq, "rf_r1.db", at)) { why = "a replica from it"; goto done; }
    /* a full copy refused, and another batch before the retry: nothing names the refused one */
    w->fullCopyAge = 0;
    hpplite_node_exec(w, "UPDATE t SET v = 'b' WHERE id = 2", NULL); hpplite_node_flush_batch(w);
    hpplite_l1_mock_set_fail_submit(l1, 1);
    if (anchor_due(w) > at) { why = "the mock should refuse this anchor too"; goto done; }
    hpplite_l1_mock_set_fail_submit(l1, 0);
    w->fullCopyAge = 7 * 86400;
    k = snap_step(w, l1, rs, "UPDATE t SET v = 'c' WHERE id = 3", &at, &base, &bytes);
    if (k != 2 || base != full || !replica_same(w, l1, url, kseq, "rf_r2.db", at)) { printf("(%d parts from %llu) ", k, (unsigned long long)base); why = "a part on the full copy the chain names, not on the refused one"; goto done; }
    /* a full copy refused, and the retry at the same height: it is the base from then on */
    w->fullCopyAge = 0;
    hpplite_node_exec(w, "UPDATE t SET v = 'd' WHERE id = 4", NULL); hpplite_node_flush_batch(w);
    hpplite_l1_mock_set_fail_submit(l1, 1);
    if (anchor_due(w) > at) { why = "the mock should refuse the third"; goto done; }
    hpplite_l1_mock_set_fail_submit(l1, 0);
    full = anchor_due(w);
    w->fullCopyAge = 7 * 86400;
    if (range_snapshot(l1, rs, full, &h, zIndex) != 0 || h != full || index_parts(rs, zIndex, &base, &bytes) != 1) { why = "the retry names the full copy made"; goto done; }
    k = snap_step(w, l1, rs, "UPDATE t SET v = 'e' WHERE id = 5", &at, &base, &bytes);
    if (k != 2 || base != full || !replica_same(w, l1, url, kseq, "rf_r3.db", at)) { printf("(%d parts from %llu, the full copy at %llu) ", k, (unsigned long long)base, (unsigned long long)full); why = "a part on it"; goto done; }
done:
    w->ownsL1 = 0; hpplite_node_destroy(w);
    hpplite_store_close(rs);
    hpplite_l1_disconnect(l1);
    if (why) FAIL(why);
    PASS();
}

/* 6d1. keep= and parts (#450): a prune is at a full copy, never past one a snapshot kept is made of */
static void test_keep_parts(const char *url) {
    TEST("keep=: a snapshot in parts older than keep prunes nothing past its full copy (#450), after a restart too; a newer full copy as old lets both go; earliest is always a full copy");
    static const unsigned char kseq[32] = { [31] = 0x4a };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "kpp_w", .privkey = kseq, .snapshotMs = 1, .keepSeconds = 2 };
    HppliteNode *w = test_open_node(tpath("kpp_w.db"), l1, &o);
    HppliteStore *rs;
    uint64_t at, base, full, full2, part, h;
    double bytes;
    char b1[128], zFull[64], zPart[64];
    int k;
    const char *why = NULL;
    if (!w) FAIL("open");
    rs = hpplite_store_open(url, NULL, 0);
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL); hpplite_node_flush_batch(w);
    k = snap_step(w, l1, rs, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 60) INSERT INTO t(v) SELECT randomblob(3000) FROM n", &full, &base, &bytes);
    if (k != 1 || range_snapshot(l1, rs, full, &h, zFull) != 0 || range_batch_ref(l1, rs, full, 1, b1) != 0) { why = "the full copy"; goto done; }
    k = snap_step(w, l1, rs, "UPDATE t SET v = 'a' WHERE id = 1", &part, &base, &bytes);
    if (k != 2 || range_snapshot(l1, rs, part, &h, zPart) != 0) { printf("(%d parts) ", k); why = "a part on it"; goto done; }
    sleep(3);
    w->ownsL1 = 0; hpplite_node_destroy(w);
    w = test_open_node(tpath("kpp_w.db"), l1, &o);
    if (!w) { why = "reopen"; goto done; }
    k = snap_step(w, l1, rs, "UPDATE t SET v = 'b' WHERE id = 2", &at, &base, &bytes);
    printf("(earliest %lld, the full copy at %llu) ", range_earliest(l1, rs, at), (unsigned long long)full);
    if (k != 2 || base != full || range_earliest(l1, rs, at) != (long long)full || store_has(rs, b1) || !store_has(rs, zFull) || !store_has(rs, zPart)) {
        printf("(%d parts from %llu; batch 1 %d, the full copy %d, the part %d) ", k, (unsigned long long)base, store_has(rs, b1), store_has(rs, zFull), store_has(rs, zPart));
        why = "both older than keep: pruned below the full copy, which stays"; goto done;
    }
    if (!replica_same(w, l1, url, kseq, "kpp_r1.db", at)) { why = "a replica after that prune"; goto done; }
    w->fullCopyAge = 0;
    k = snap_step(w, l1, rs, "UPDATE t SET v = 'c' WHERE id = 3", &full2, &base, &bytes);
    w->fullCopyAge = 7 * 86400;
    if (k != 1 || range_earliest(l1, rs, full2) != (long long)full || !store_has(rs, zFull)) { why = "a new full copy: the old one stays while keep covers it"; goto done; }
    sleep(3);
    k = snap_step(w, l1, rs, "UPDATE t SET v = 'd' WHERE id = 4", &at, &base, &bytes);
    if (k != 2 || base != full2 || range_earliest(l1, rs, at) != (long long)full2 || store_has(rs, zFull) || store_has(rs, zPart)) {
        printf("(%d parts from %llu, earliest %lld; the first full copy %d, its part %d) ", k, (unsigned long long)base, range_earliest(l1, rs, at), store_has(rs, zFull), store_has(rs, zPart));
        why = "the newer full copy older than keep: the first and its parts go"; goto done;
    }
    if (!replica_same(w, l1, url, kseq, "kpp_r2.db", at)) { why = "a replica after the second prune"; goto done; }
done:
    if (w) { w->ownsL1 = 0; hpplite_node_destroy(w); }
    hpplite_store_close(rs);
    hpplite_l1_disconnect(l1);
    if (why) FAIL(why);
    PASS();
}

/* what a listing gave (#397) */
typedef struct { HppliteListed e[32]; int n; } Listed;
static int listed_add(void *arg, const HppliteListed *b) { Listed *l = arg; if (l->n < 32) l->e[l->n] = *b; l->n++; return 0; }

/* 6d. keep= (#223): the history behind the newest snapshot made at least `keep` ago is pruned at the store;
** a replica still starts from the snapshot, and the manifest names the oldest snapshot still kept (#257) */
static void test_keep(const char *url) {
    TEST("keep=: after an anchor, the batches and snapshots below the newest snapshot older than keep are pruned at the store; the snapshot and what follows stay; a replica still starts there; an anchor the chain refuses prunes nothing (#238)");
    static const unsigned char kseq[32] = { [31] = 0x7b };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "keep_w", .privkey = kseq, .snapshotMs = 1, .keepSeconds = 3 };
    HppliteNode *w = test_open_node(tpath("kp_w.db"), l1, &o);
    HppliteStore *rs;
    char b1[128], b3[128], b4[128], zIndex3[64], zIndex[64];
    uint64_t h = 0;
    int i;
    if (!w) FAIL("open");
    rs = hpplite_store_open(url, NULL, 0);
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 3; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('one of the first three')", NULL); hpplite_node_flush_batch(w); }
    if (hpplite_node_anchor(w) != 3 || range_snapshot(l1, rs, 3, &h, zIndex3) != 0 || h != 3) { hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the anchor 1-3 with a snapshot at 3"); }
    /* a restart between the snapshots at 3 and 5: the process that did not make the snapshot at 3 learns it from the
    ** manifest at its first anchor - which the chain refuses below (#238) - and must still name it at the retry (#259) */
    hpplite_node_stop_timer(w); w->ownsL1 = 0; w->l1 = NULL; hpplite_node_destroy(w);
    w = test_open_node(tpath("kp_w.db"), l1, &o);
    if (!w) { hpplite_store_close(rs); FAIL("reopen between the snapshots"); }
    if (range_batch_ref(l1, rs, 3, 1, b1) != 0 || range_batch_ref(l1, rs, 3, 3, b3) != 0 || !store_has(rs, b1)) { hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("batch 1 at the store: nothing older than keep yet"); }
    sleep(4);                                   /* keep=3s, by whole seconds: a margin over the boundary */
    for (i = 0; i < 2; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('four and five')", NULL); hpplite_node_flush_batch(w); }
    /* the anchor at which the prune is due, refused by the chain (#238): the store must still hold what the
    ** manifest on chain (the anchor at 3) names - batch 1 and the snapshot at 3; the prune waits for an anchor that lands */
    hpplite_l1_mock_set_fail_submit(l1, 1);
    if (hpplite_node_anchor(w) == 5) { hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the mock should refuse this anchor"); }
    if (!store_has(rs, b1) || !store_has(rs, zIndex3)) { printf("(batch 1 %d, snapshot 3 %d) ", store_has(rs, b1), store_has(rs, zIndex3)); hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("a refused anchor must not prune: batch 1 and the snapshot at 3 still named by the chain's manifest"); }
    hpplite_l1_mock_set_fail_submit(l1, 0);
    if (hpplite_node_anchor(w) != 5 || range_snapshot(l1, rs, 5, &h, zIndex) != 0 || h != 5) { hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the anchor 4-5 with a new snapshot at 5"); }
    if (range_earliest(l1, rs, 5) != 3) { printf("(earliest at 5: %lld) ", range_earliest(l1, rs, 5)); hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the manifest at 5 names the snapshot at 3 as the oldest kept (#257)"); }
    if (manifest_names_snapshot(l1, rs, 5, 3) != 1) { hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the manifest at 5 must still name the snapshot at 3 after a restart and a refused anchor (#259)"); }
    /* the snapshot at 3 is older than keep: below it is pruned; it and what follows stay */
    range_batch_ref(l1, rs, 5, 4, b4);
    if (store_has(rs, b1) || !store_has(rs, b3) || !store_has(rs, b4) || !store_has(rs, zIndex3)) {
        printf("(batch 1 %d, batch 3 %d, batch 4 %d, snapshot 3 %d) ", store_has(rs, b1), store_has(rs, b3), store_has(rs, b4), store_has(rs, zIndex3));
        hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("pruned below the snapshot at 3: batch 1 gone; batch 3, batch 4 and the snapshot at 3 kept");
    }
    sleep(4);                                   /* keep=3s, by whole seconds: a margin over the boundary */
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('six')", NULL); hpplite_node_flush_batch(w);
    if (hpplite_node_anchor(w) != 6) { hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the anchor 6"); }
    if (range_earliest(l1, rs, 6) != 5) { printf("(earliest at 6: %lld) ", range_earliest(l1, rs, 6)); hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the manifest at 6 names the snapshot at 5 as the oldest kept: the one at 3 is pruned (#257)"); }
    /* now the snapshot at 5 is older than keep: the one at 3 and batches 3-4 go */
    if (store_has(rs, zIndex3) || store_has(rs, b3) || store_has(rs, b4)) {
        printf("(snapshot 3 %d, batch 3 %d, batch 4 %d) ", store_has(rs, zIndex3), store_has(rs, b3), store_has(rs, b4));
        hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("pruned below the snapshot at 5: the snapshot at 3 and batches 3-4 gone");
    }
    {
        /* a replica starts from the latest snapshot and reaches the sequencer's state; one from batch 1 cannot */
        TestNodeOpts so = { .storeUrl = url, .verifyOnly = 1, .fromSnapshot = 1, .nodeId = "keep_s", .privkey = kseq };
        HppliteNode *sp = test_open_node(tpath("kp_s.db"), l1, &so);
        int rows = sp ? count_rows(sp->db, "t") : -1, same = sp ? same_root(w, sp) : 0;
        sqlite3_int64 snap = sp ? status_int(sp->db, "snapshot_height") : -1;
        if (sp) { sp->l1 = NULL; hpplite_node_destroy(sp); }
        if (rows != 6 || !same || snap < 5) { printf("(rows %d, same %d, snapshot %lld) ", rows, same, (long long)snap); hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("a replica from the snapshot after the prune"); }
    }
    {
        /* a listing (#397) says which ranges the store let go of: the chain still names them */
        TestNodeOpts lo = { .storeUrl = url, .verifyOnly = 1, .listOnly = 1, .nodeId = "keep_l", .privkey = kseq };
        HppliteNode *ln = test_open_node(tpath("kp_l.db"), l1, &lo);
        Listed got;
        int lrc;
        memset(&got, 0, sizeof got);
        lrc = ln ? hpplite_node_list(ln, listed_add, &got) : -1;
        if (ln) { ln->l1 = NULL; hpplite_node_destroy(ln); }
        printf("(listed %d, the first %llu-%llu held %d, the last %llu) ", got.n, got.n ? (unsigned long long)got.e[0].from : 0, got.n ? (unsigned long long)got.e[0].to : 0, got.n ? got.e[0].held : -1, got.n && got.n <= 32 ? (unsigned long long)got.e[got.n - 1].to : 0);
        if (lrc != 0 || got.n < 2 || got.n > 32 || got.e[0].from != 1 || got.e[0].to != 3 || !got.e[0].anchored || got.e[0].held || got.e[got.n - 1].to != 6 || !got.e[got.n - 1].held) {
            hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("a listing after the prune: the range 1-3 named as not held, the listing going on to batch 6");
        }
    }
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_store_close(rs);
    hpplite_l1_disconnect(l1);
    PASS();
}

/* 6d2. A listing without a rebuild (#397): what there is to choose a --to or an --at from. The anchored ranges'
** manifests are read and no batch; a manifest names each batch's time and bytes since v0.12.0, and one whose rows
** were written before (a file of v0.11: no such columns in its bookkeeping) is listed as its range */
static uint64_t now_ms(void);
/* the bytes the store holds under a batch's name */
static size_t named_bytes(HppliteL1 *l1, HppliteStore *rs, uint64_t h) {
    char c[43], d[43], name[80], *p;
    uint8_t sig[65], *bytes;
    size_t n = 0;
    hpplite_l1_get_addresses(l1, c, d);
    snprintf(name, sizeof name, "%.40s-%llu", (d[0] ? d : c) + 2, (unsigned long long)h);
    for (p = name; *p && *p != '-'; p++) if (*p >= 'A' && *p <= 'F') *p = (char)(*p - 'A' + 'a');
    if (!(bytes = hpplite_store_get_named(rs, name, &n, sig, NULL))) return 0;
    free(bytes);
    return n;
}
static void test_list(const char *url) {
    TEST("a listing without a rebuild (#397): 8 batches, 6 anchored two at a time - a line a batch with its time and its bytes at the store from the manifests, the two past the anchor from their names; a range written before the manifest had times is one line; nothing is applied");
    static const unsigned char kseq[32] = { [31] = 0x3a };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "list_w", .privkey = kseq, .noAnchorAtClose = 1 };
    HppliteNode *w = test_open_node(tpath("list_w.db"), l1, &o), *r = NULL;
    HppliteStore *rs = hpplite_store_open(url, NULL, 0);
    Listed got;
    uint64_t t0 = now_ms(), t1;
    char side[700];
    sqlite3 *bk = NULL;
    int i, rc;
#define LIST_DONE() do { if (r) { r->l1 = NULL; hpplite_node_destroy(r); } if (w) { w->ownsL1 = 0; hpplite_node_destroy(w); } if (rs) hpplite_store_close(rs); hpplite_l1_disconnect(l1); } while (0)
    memset(&got, 0, sizeof got);
    if (!w || !rs) { LIST_DONE(); FAIL("open the writer"); }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 1; i <= 8; i++) {
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('a batch to list')", NULL);
        if (hpplite_node_flush_batch(w) < 1) { printf("(flush %d: %s) ", i, status_text(w->db, "last_error")); LIST_DONE(); FAIL("a flush"); }
        usleep(3000);                           /* each batch its own millisecond */
        if (i == 2) {
            /* batches 1-2 as v0.11 left them: at the store, not anchored, their rows without a time or a size */
            hpplite_node_stop_timer(w); w->ownsL1 = 0; w->l1 = NULL; hpplite_node_destroy(w);
            snprintf(side, sizeof side, "%s-hpplite.db", tpath("list_w.db"));
            rc = -1;
            if (sqlite3_open(side, &bk) == SQLITE_OK) {
                sqlite3_exec(bk, "ALTER TABLE _hpplite_unanchored DROP COLUMN time_ms", NULL, NULL, NULL);
                sqlite3_exec(bk, "ALTER TABLE _hpplite_unanchored DROP COLUMN bytes", NULL, NULL, NULL);
                rc = count_rows(bk, "_hpplite_unanchored") == 2 ? (int)scalar(bk, "SELECT count(*) FROM pragma_table_info('_hpplite_unanchored') WHERE name IN ('time_ms','bytes')") : -1;
            }
            sqlite3_close(bk);
            if (rc != 0) { printf("(%d) ", rc); w = NULL; LIST_DONE(); FAIL("the test's own: the sidecar's two rows without the columns of a time and a size"); }
            if (!(w = test_open_node(tpath("list_w.db"), l1, &o))) { LIST_DONE(); FAIL("reopen the writer on the file of before"); }
        }
        if (i <= 6 && i % 2 == 0 && hpplite_node_anchor(w) != (uint64_t)i) { printf("(anchor at %d: %s) ", i, status_text(w->db, "last_error")); LIST_DONE(); FAIL("an anchor of two batches"); }
    }
    t1 = now_ms();
    {
        TestNodeOpts lo = { .storeUrl = url, .verifyOnly = 1, .listOnly = 1, .nodeId = "list_r", .privkey = kseq };
        if (!(r = test_open_node(tpath("list_r.db"), l1, &lo))) { LIST_DONE(); FAIL("open the listing node"); }
    }
    rc = hpplite_node_list(r, listed_add, &got);
    printf("(%d:", got.n);
    for (i = 0; i < got.n && i < 32; i++) {
        if (got.e[i].from != got.e[i].to) printf(" %llu-%llu", (unsigned long long)got.e[i].from, (unsigned long long)got.e[i].to);
        else printf(" %llu%s", (unsigned long long)got.e[i].from, got.e[i].anchored ? "" : "*");
    }
    printf(") ");
    if (rc != 0) { printf("(%s) ", status_text(r->db, "last_error")); LIST_DONE(); FAIL("the listing reaches the end"); }
    if (status_int(r->db, "height") != 1 || count_rows(r->db, "sqlite_master") != 0) { printf("(height %lld, %d tables) ", (long long)status_int(r->db, "height"), count_rows(r->db, "sqlite_master")); LIST_DONE(); FAIL("a listing applies nothing: the file stays empty, at height 1"); }
    if (got.n < 1 || got.e[0].from != 1 || got.e[0].to != 2 || !got.e[0].anchored || !got.e[0].held || got.e[0].timeMs || got.e[0].bytes) { LIST_DONE(); FAIL("the range 1-2, its rows written before the times: one line, the range"); }
    if (got.n != 7) { LIST_DONE(); FAIL("the ranges 3-4 and 5-6 should be a line a batch, by the time and the bytes their manifests name, and 7 and 8 a line each"); }
    for (i = 1; i < 7; i++) {
        const HppliteListed *e = &got.e[i];
        uint64_t h = (uint64_t)i + 2;
        size_t n = named_bytes(l1, rs, h);
        if (e->from != h || e->to != h || e->anchored != (h <= 6) || !e->held) { printf("(entry %d: %llu-%llu anchored %d held %d) ", i, (unsigned long long)e->from, (unsigned long long)e->to, e->anchored, e->held); LIST_DONE(); FAIL("batches 3-8 in order, 3-6 anchored, 7 and 8 not"); }
        if (e->timeMs < t0 || e->timeMs > t1 || e->timeMs <= got.e[i - 1].timeMs) { printf("(batch %llu: %llu, the test ran %llu-%llu) ", (unsigned long long)h, (unsigned long long)e->timeMs, (unsigned long long)t0, (unsigned long long)t1); LIST_DONE(); FAIL("each batch's time: within the test's run, later than the one before"); }
        if (n == 0 || e->bytes != n) { printf("(batch %llu: listed %llu, at the store %zu) ", (unsigned long long)h, (unsigned long long)e->bytes, n); LIST_DONE(); FAIL("each batch's bytes: what the store holds under its name"); }
    }
    {
        /* the listed time is the one --at goes by: a rebuild as of batch 5's holds the five */
        TestNodeOpts ao = { .storeUrl = url, .verifyOnly = 1, .nodeId = "list_at", .privkey = kseq, .syncAtMs = got.e[3].timeMs };
        HppliteNode *a = test_open_node(tpath("list_at.db"), l1, &ao);
        int rows = a ? count_rows(a->db, "t") : -1;
        if (a) { a->l1 = NULL; hpplite_node_destroy(a); }
        if (rows != 5) { printf("(%d rows) ", rows); LIST_DONE(); FAIL("a rebuild as of the time listed for batch 5 holds five rows"); }
    }
    LIST_DONE();
#undef LIST_DONE
    PASS();
}

/* a store of this test's own, on a port and directory it chooses, so it can be killed and started again */
static int busy_retry_after = 60;           /* the Retry-After of the --busy-put answer, seconds */
static const char *store_more[3];           /* two more arguments for the store, or none */
static pid_t start_store_at(const char *dir, int port, const char *storeDir, int failPut, int busyPut) {
    char portStr[16], keyPath[600], script[600], failStr[16], busyStr[16], retryStr[16];
    pid_t pid;
    snprintf(portStr, sizeof portStr, "%d", port);
    snprintf(failStr, sizeof failStr, "%d", failPut);
    snprintf(busyStr, sizeof busyStr, "%d", busyPut);
    snprintf(retryStr, sizeof retryStr, "%d", busy_retry_after);
    snprintf(keyPath, sizeof keyPath, "%s/signer.key", test_dir());
    snprintf(script, sizeof script, "%s/hpplite_store.py", dir);
    pid = fork();
    if (pid == 0) {
        int fd = open("/dev/null", O_WRONLY);
        if (fd >= 0) { dup2(fd, 1); dup2(fd, 2); }
        execlp("python3", "python3", "-I", script, "--port", portStr, "--dir", storeDir, "--signer-key", keyPath,
               "--pay-to", "0x1111111111111111111111111111111111111111", "--price-per-write", "0", "--price-per-mib-month", "0",
               "--fail-put", failStr,                      /* a test hook: the k-th content put answers 503; 0 none */
               "--busy-put", busyStr,                      /* and: the k-th answers 429 as an operator's rate limit does */
               "--busy-retry-after", retryStr,
               store_more[0], store_more[0] ? store_more[1] : NULL,     /* e.g. --names-bytes 2048; --no-names alone */
               (char *)NULL);
        _exit(127);
    }
    for (int i = 0; i < 50; i++) {
        char cmd[200];
        if (!test_child_alive(pid)) return -1;
        snprintf(cmd, sizeof cmd, "curl -s -m 2 http://127.0.0.1:%d/status 2>/dev/null | grep -q signer", port);
        if (system(cmd) == 0) return pid;
        usleep(200 * 1000);
    }
    kill(pid, SIGKILL); waitpid(pid, NULL, 0);
    return -1;
}

/* 6e2. Reads ahead (#195): a far store costs a round trip per batch read, and a replica reading an anchored range
** read them one at a time - 1000 batches over 15 minutes from Korea. A store that delays every read by 0.15 s and 24
** anchored batches: read eight at a time, the verifier is through in a few delays, not 24 */
static double now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static void test_reads_ahead(const char *dir) {
    TEST("a replica reads an anchored range's batches eight at a time: 24 batches from a store slow to answer in a few delays, not 24 (#195)");
    int port = test_free_port();
    char url[64], storeDir[600];
    pid_t pid;
    static const unsigned char kseq[32] = { [31] = 0x7d };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    HppliteNode *w = NULL, *r = NULL;
    TestNodeOpts o;
    int i;
    double t0, took;
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/ahead_pins", test_dir());
    setenv("HPPLITE_STORE_GET_DELAY", "0.15", 1);
    pid = start_store_at(dir, port, storeDir, 0, 0);
    unsetenv("HPPLITE_STORE_GET_DELAY");
    if (pid < 0) { hpplite_l1_disconnect(l1); FAIL("the test's store did not start"); }
#define AHEAD_DONE() do { if (r) { r->l1 = NULL; hpplite_node_destroy(r); } if (w) { w->ownsL1 = 0; hpplite_node_destroy(w); } hpplite_l1_disconnect(l1); kill(pid, SIGTERM); waitpid(pid, NULL, 0); } while (0)
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "ahead_w"; o.privkey = kseq;
    if (!(w = test_open_node(tpath("ahead_w.db"), l1, &o))) { AHEAD_DONE(); FAIL("open the writer"); }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 24; i++) {
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('read ahead')", NULL);
        if (hpplite_node_flush_batch(w) < 1) { AHEAD_DONE(); FAIL("a flush"); }
    }
    if (hpplite_node_anchor(w) != 24) { AHEAD_DONE(); FAIL("the anchor 1-24"); }
    {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "ahead_r", .privkey = kseq };
        t0 = now_s();
        r = test_open_node(tpath("ahead_r.db"), l1, &ro);
        took = now_s() - t0;
    }
    if (!r) { AHEAD_DONE(); FAIL("open the verifier"); }
    printf("(24 batches in %.2f s; one at a time is 3.6 s or more) ", took);
    if (status_int(r->db, "height") != 25 || count_rows(r->db, "t") != 24 || !same_root(w, r)) { AHEAD_DONE(); FAIL("the verifier holds the 24 batches, the writer's root"); }
    if (took > 1.8) { AHEAD_DONE(); FAIL("the batches were read one at a time"); }
    AHEAD_DONE();
#undef AHEAD_DONE
    PASS();
}

/* 6e2b. Reads ahead across the ranges (#413): the reads ahead were groups inside one range, each waited for whole,
** and a history of short ranges - a batch or two an anchor, what a quiet database writes - was read a round trip
** after another: a range's manifest, its batches, the next range's manifest. 40 batches anchored two at a time and
** a store that delays every read by 0.15 s and counts the reads it has in flight: the verifier keeps a window of
** reads in flight across the ranges (eight by default), where a range at a time never had more than a range's two */
static int store_reads_most(int port) {
    char cmd[200], buf[4096] = "";
    const char *p;
    FILE *f;
    size_t n;
    snprintf(cmd, sizeof cmd, "curl -s -m 5 http://127.0.0.1:%d/status 2>/dev/null", port);
    if (!(f = popen(cmd, "r"))) return -1;
    n = fread(buf, 1, sizeof buf - 1, f);
    buf[n] = 0;
    pclose(f);
    p = strstr(buf, "\"readsInFlightMost\":");
    return p ? atoi(p + 20) : -1;
}

static void test_reads_ahead_across_ranges(const char *dir) {
    TEST("a replica's reads run ahead across the ranges: 40 batches anchored two at a time, a store slow to answer has a window of them in flight, not a range's two (#413)");
    int port = test_free_port();
    char url[64], storeDir[600];
    pid_t pid;
    static const unsigned char kseq[32] = { [31] = 0x39 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    HppliteNode *w = NULL, *r = NULL;
    TestNodeOpts o;
    int i, most;
    double t0, took;
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/across_pins", test_dir());
    pid = start_store_at(dir, port, storeDir, 0, 0);
    if (pid < 0) { hpplite_l1_disconnect(l1); FAIL("the test's store did not start"); }
#define ACROSS_DONE() do { if (r) { r->l1 = NULL; hpplite_node_destroy(r); } if (w) { w->ownsL1 = 0; hpplite_node_destroy(w); } hpplite_l1_disconnect(l1); if (pid > 0) { kill(pid, SIGTERM); waitpid(pid, NULL, 0); } } while (0)
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "across_w"; o.privkey = kseq;
    if (!(w = test_open_node(tpath("across_w.db"), l1, &o))) { ACROSS_DONE(); FAIL("open the writer"); }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 1; i <= 40; i++) {
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('read ahead across ranges')", NULL);
        if (hpplite_node_flush_batch(w) < 1) { ACROSS_DONE(); FAIL("a flush"); }
        if (i % 2 == 0 && hpplite_node_anchor(w) != (uint64_t)i) { ACROSS_DONE(); FAIL("an anchor of two batches"); }
    }
    /* the same bytes at a store that is far: every read 0.15 s */
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    setenv("HPPLITE_STORE_GET_DELAY", "0.15", 1);
    pid = start_store_at(dir, port, storeDir, 0, 0);
    unsetenv("HPPLITE_STORE_GET_DELAY");
    if (pid < 0) { ACROSS_DONE(); FAIL("the test's store did not start again"); }
    {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "across_r", .privkey = kseq };
        t0 = now_s();
        r = test_open_node(tpath("across_r.db"), l1, &ro);
        took = now_s() - t0;
    }
    if (!r) { ACROSS_DONE(); FAIL("open the verifier"); }
    most = store_reads_most(port);
    printf("(40 batches in 20 ranges in %.2f s, %d reads in flight at most; a range at a time is 40 round trips, 6 s) ", took, most);
    if (status_int(r->db, "height") != 41 || count_rows(r->db, "t") != 40 || !same_root(w, r)) { ACROSS_DONE(); FAIL("the verifier holds the 40 batches, the writer's root"); }
    if (most < 6) { ACROSS_DONE(); FAIL("the reads did not run ahead across the ranges: the store never had six in flight"); }
    ACROSS_DONE();
#undef ACROSS_DONE
    PASS();
}

/* 6e2c. Runs of names (#404, #419): a rebuild read its history one batch a request - 15,000 requests for 15,000
** batches, eight in flight, and at a store that limits an address's reads no faster than its limit. A store that
** names the call in /status answers up to 64 batches of a rollup in one request (GET /names/<da>?from=&limit=), and
** the node asks for the batches in runs: an anchored batch is the one a run gave under its name where it is the bytes
** the range's manifest names. 150 batches anchored 50 at a time at a store that counts the batch reads it answers:
** a verifier rebuilds them in a tenth of the reads a store without the call is asked for, to the same root; from
** runs that end short (a store whose body stops at 2048 bytes) the same; and at a store that names the call and
** answers no run, the batches are read by their references, a window of them in flight, as before. Then 20 more
** past the anchor and a lost host's successor: the anchored history and the names after it, in runs */
static int store_reads(int port, const char *what) {
    char cmd[200], buf[4096] = "";
    const char *p;
    FILE *f;
    size_t n;
    snprintf(cmd, sizeof cmd, "curl -s -m 5 http://127.0.0.1:%d/status 2>/dev/null", port);
    if (!(f = popen(cmd, "r"))) return -1;
    n = fread(buf, 1, sizeof buf - 1, f);
    buf[n] = 0;
    pclose(f);
    if (!(p = strstr(buf, "\"test\":")) || !(p = strstr(p, what))) return -1;
    return atoi(p + strlen(what));
}

static void test_runs_of_names(const char *dir) {
    TEST("6e2c. a rebuild reads its history in runs of names where the store answers them: 150 anchored batches in a tenth of the reads, the same root; one read a batch at a store without the call; runs that end short; a store whose runs give nothing; a successor reads 20 past the anchor in runs too (#404)");
    int port = test_free_port();
    char url[64], storeDir[600], file[40];
    pid_t pid;
    static const unsigned char kseq[32] = { [31] = 0x3d };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    HppliteNode *w = NULL, *r = NULL;
    TestNodeOpts o;
    /* the stores the one history is read from: what each is started with */
    static const struct { const char *what, *arg, *val, *env; } aStore[4] = {
        { "runs", NULL, NULL, NULL },
        { "no call", "--no-names", NULL, NULL },
        { "short runs", "--names-bytes", "2048", NULL },
        { "runs of nothing", NULL, NULL, "HPPLITE_STORE_NAMES_NONE" },
    };
    int i, v, reads[4] = {0}, most[4] = {0}, ok[4] = {0}, readsW = -1, rowsW = -1;
    long long hW = 0, un = -1;
    double took[4] = {0};
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/runs_pins", test_dir());
    pid = start_store_at(dir, port, storeDir, 0, 0);
    if (pid < 0) { hpplite_l1_disconnect(l1); FAIL("the test's store did not start"); }
#define RUNS_DONE() do { store_more[0] = store_more[1] = NULL; unsetenv("HPPLITE_STORE_COUNT_READS"); unsetenv("HPPLITE_STORE_GET_DELAY"); unsetenv("HPPLITE_STORE_NAMES_NONE"); \
        if (r) { r->l1 = NULL; hpplite_node_destroy(r); } if (w) { w->ownsL1 = 0; hpplite_node_destroy(w); } hpplite_l1_disconnect(l1); if (pid > 0) { kill(pid, SIGTERM); waitpid(pid, NULL, 0); } } while (0)
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "runs_w"; o.privkey = kseq;
    if (!(w = test_open_node(tpath("runs_w.db"), l1, &o))) { RUNS_DONE(); FAIL("open the writer"); }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 1; i <= 150; i++) {
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('a run of names')", NULL);
        if (hpplite_node_flush_batch(w) < 1) { RUNS_DONE(); FAIL("a flush"); }
        if (i % 50 == 0 && hpplite_node_anchor(w) != (uint64_t)i) { RUNS_DONE(); FAIL("an anchor of fifty batches"); }
    }
    for (v = 0; v < 4; v++) {
        double t0;
        kill(pid, SIGTERM); waitpid(pid, NULL, 0);
        setenv("HPPLITE_STORE_COUNT_READS", "1", 1);
        setenv("HPPLITE_STORE_GET_DELAY", "0.02", 1);           /* a round trip, so that reads in flight together are seen */
        if (aStore[v].env) setenv(aStore[v].env, "1", 1);
        store_more[0] = aStore[v].arg; store_more[1] = aStore[v].val;
        pid = start_store_at(dir, port, storeDir, 0, 0);
        if (aStore[v].env) unsetenv(aStore[v].env);
        if (pid < 0) { RUNS_DONE(); FAIL("the test's store did not start again"); }
        {
            TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "runs_r", .privkey = kseq };
            snprintf(file, sizeof file, "runs_r%d.db", v);
            t0 = now_s();
            r = test_open_node(tpath(file), l1, &ro);
            took[v] = now_s() - t0;
        }
        if (!r) { RUNS_DONE(); FAIL("open a verifier"); }
        ok[v] = status_int(r->db, "height") == 151 && count_rows(r->db, "t") == 150 && same_root(w, r);
        reads[v] = store_reads(port, "\"reads\":");
        most[v] = store_reads(port, "\"readsInFlightMost\":");
        r->l1 = NULL; hpplite_node_destroy(r); r = NULL;
        printf("(%s: %d reads, %d in flight at most, %.2f s%s) ", aStore[v].what, reads[v], most[v], took[v], ok[v] ? "" : ", NOT the writer's 150 batches");
    }
    /* the lost host: 20 more batches at the store, none anchored; its successor reads the history and them, in runs */
    for (i = 0; i < 20; i++) {
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('past the anchor')", NULL);
        if (hpplite_node_flush_batch(w) < 1) { RUNS_DONE(); FAIL("a flush of the lost host"); }
    }
    hpplite_node_stop_timer(w);
    w->ownsL1 = 0; w->l1 = NULL;
    hpplite_node_destroy(w); w = NULL;
    hpplite_l1_mock_advance_time(l1, 400);
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    store_more[0] = store_more[1] = NULL;
    unsetenv("HPPLITE_STORE_GET_DELAY");
    pid = start_store_at(dir, port, storeDir, 0, 0);
    if (pid < 0) { RUNS_DONE(); FAIL("the test's store did not start for the successor"); }
    o.nodeId = "runs_w2";
    if (!(w = test_open_node(tpath("runs_w2.db"), l1, &o))) { RUNS_DONE(); FAIL("open the successor"); }
    hW = status_int(w->db, "height"); rowsW = count_rows(w->db, "t");
    un = scalar(w->ctx->bkDb, "SELECT count(*) FROM _hpplite_unanchored");
    readsW = store_reads(port, "\"reads\":");
    printf("(the successor: height %lld, %d rows, %lld past the anchor, %d reads) ", hW, rowsW, un, readsW);
    RUNS_DONE();
#undef RUNS_DONE
    for (v = 0; v < 4; v++) if (!ok[v]) FAIL("each verifier holds the 150 batches, the writer's root");
    if (reads[1] < 150) FAIL("the test's premise: a store without the call is asked for a read a batch");
    if (reads[0] < 1 || reads[0] * 10 > reads[1]) FAIL("the history was not read in runs: a tenth of the reads of one a batch, or fewer");
    if (reads[2] <= reads[0] || reads[2] * 2 > reads[1]) FAIL("runs that end short are asked on from where they ended: more reads than whole runs, and fewer than half of one a batch");
    if (reads[3] < 150 || most[3] < 6) FAIL("a store whose runs give nothing: the batches by their references, a window of them in flight");
    if (hW != 171 || rowsW != 170 || un != 20) FAIL("the successor holds the 170 batches, 20 of them past the anchor");
    if (readsW < 1 || readsW * 5 > 173) FAIL("the successor did not read the history and the names past the anchor in runs");
    PASS();
}

/* 6e2d. The runs in flight (#420): at a far store a run of 64 takes some seconds and a manifest a tenth of that, and
** at ranges of ten a run covers six manifests - the eight reads in flight are a run and seven manifests. The manifests
** are back long before the run, and the reads asked for after them, the next runs among them, were begun only when
** the node read on: it was waiting for the run, so one run was in flight where eight are allowed (HPP Sepolia: 2.3 on
** average, 36 batches a second where the store gave more). What is asked ahead and finds no slot is kept and begun
** as slots come free. 320 batches anchored ten at a time, at a store whose reads take 0.2 s and whose runs 1.5 s:
** the client alone first, two in flight - a run and two reads asked for, the count of what it came to at a second
** asking while both slots are taken, the third read begun while the run is waited for, and not again when it is
** asked for after that - then a verifier's rebuild, eight in flight, and the most runs the store had in flight */
static void test_runs_in_flight(const char *dir) {
    TEST("6e2d. a read ahead that found no free slot is begun when one comes free, while the node waits for a run: a rebuild at a store whose runs take 1.5 s and whose manifests 0.2 s keeps three runs or more in flight; an entry in flight is counted as come to with every slot taken (#420)");
    int port = test_free_port();
    char url[64], storeDir[600], c[43], d[43], da40[41], name[80], *p;
    pid_t pid;
    static const unsigned char kseq[32] = { [31] = 0x3e };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    HppliteNode *w = NULL, *r = NULL;
    HppliteStore *rs = NULL;
    HppliteStoreAhead a[3];
    TestNodeOpts o;
    int i, n1 = -1, n2 = -1, n3 = -1, reads3 = -1, reads4 = -1, most = -1, ok = 0;
    uint8_t *bytes = NULL;
    size_t n = 0;
    double t0, took = 0;
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/flight_pins", test_dir());
    pid = start_store_at(dir, port, storeDir, 0, 0);
    if (pid < 0) { hpplite_l1_disconnect(l1); FAIL("the test's store did not start"); }
#define FLIGHT_DONE() do { unsetenv("HPPLITE_STORE_COUNT_READS"); unsetenv("HPPLITE_STORE_GET_DELAY"); unsetenv("HPPLITE_STORE_NAMES_DELAY"); unsetenv("HPPLITE_STORE_PARALLEL"); \
        free(bytes); if (rs) hpplite_store_close(rs); if (r) { r->l1 = NULL; hpplite_node_destroy(r); } if (w) { w->ownsL1 = 0; hpplite_node_destroy(w); } \
        hpplite_l1_disconnect(l1); if (pid > 0) { kill(pid, SIGTERM); waitpid(pid, NULL, 0); } } while (0)
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "flight_w"; o.privkey = kseq;
    if (!(w = test_open_node(tpath("flight_w.db"), l1, &o))) { FLIGHT_DONE(); FAIL("open the writer"); }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 1; i <= 320; i++) {
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('in flight')", NULL);
        if (hpplite_node_flush_batch(w) < 1) { FLIGHT_DONE(); FAIL("a flush"); }
        if (i % 10 == 0 && hpplite_node_anchor(w) != (uint64_t)i) { FLIGHT_DONE(); FAIL("an anchor of ten batches"); }
    }
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    setenv("HPPLITE_STORE_COUNT_READS", "1", 1);
    setenv("HPPLITE_STORE_GET_DELAY", "0.2", 1);
    setenv("HPPLITE_STORE_NAMES_DELAY", "1.3", 1);              /* on top of a read's 0.2 s */
    pid = start_store_at(dir, port, storeDir, 0, 0);
    if (pid < 0) { FLIGHT_DONE(); FAIL("the test's store did not start again"); }
    /* the client alone, two in flight: a run and a read take the slots, a third entry waits */
    hpplite_l1_get_addresses(l1, c, d);
    snprintf(da40, sizeof da40, "%.40s", (d[0] ? d : c) + 2);
    for (p = da40; *p; p++) if (*p >= 'A' && *p <= 'F') *p = (char)(*p - 'A' + 'a');
    snprintf(name, sizeof name, "%s-1", da40);
    memset(a, 0, sizeof a);
    a[0].zDa = da40; a[0].from = 1; a[0].limit = HPPLITE_STORE_RUN_MAX;
    a[1].zRef = "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";      /* at no store: a 404 after the read's 0.2 s */
    a[2].zRef = "bafkreibbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    setenv("HPPLITE_STORE_PARALLEL", "2", 1);
    if (!(rs = hpplite_store_open(url, NULL, 0))) { FLIGHT_DONE(); FAIL("open the store"); }
    n1 = hpplite_store_ahead(rs, a, 3);
    n2 = hpplite_store_ahead(rs, a, 3);
    bytes = hpplite_store_take_named(rs, name, &n);             /* waits for the run, its second in flight */
    reads3 = store_reads(port, "\"reads\":");
    n3 = hpplite_store_ahead(rs, a + 2, 1);                     /* the third again: begun meanwhile, and a 404 since */
    usleep(300 * 1000);
    reads4 = store_reads(port, "\"reads\":");
    unsetenv("HPPLITE_STORE_PARALLEL");
    printf("(two in flight: %d then %d of three come to, batch 1 %s, %d reads when the run is in, %d after the third is asked for again: %d come to) ",
           n1, n2, bytes ? "taken" : "NOT given", reads3, reads4, n3);
    /* a verifier's rebuild, eight in flight */
    {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "flight_r", .privkey = kseq };
        t0 = now_s();
        r = test_open_node(tpath("flight_r.db"), l1, &ro);
        took = now_s() - t0;
    }
    if (!r) { FLIGHT_DONE(); FAIL("open a verifier"); }
    ok = status_int(r->db, "height") == 321 && count_rows(r->db, "t") == 320 && same_root(w, r);
    most = store_reads(port, "\"runsInFlightMost\":");
    printf("(a rebuild of 320: %d runs in flight at most, %.2f s%s) ", most, took, ok ? "" : ", NOT the writer's 320 batches");
    FLIGHT_DONE();
#undef FLIGHT_DONE
    if (!ok) FAIL("the verifier holds the 320 batches, the writer's root");
    if (n1 != 2) FAIL("the test's premise: with two in flight a run and a read are begun, the third entry is not come to");
    if (!bytes) FAIL("the run gave batch 1");
    if (n2 != 2) FAIL("with both slots taken the two entries in flight are not counted as come to: a caller that asks for a run once would name its runs anew, a height off");
    if (reads3 != 3) FAIL("the third read was not begun when a slot came free: it waits for the caller's next asking, and the caller is waiting for the run");
    if (n3 != 1 || reads4 != 3) FAIL("an entry begun when a slot came free is asked for again at the next asking: it counts as come to, whatever became of it");
    if (most < 3) FAIL("a rebuild kept fewer than three runs in flight where eight reads are allowed");
    PASS();
}

/* 6e2e. The first runs together (#421): the window of what is asked ahead began at one height and grew two a read, so
** the first run of a reading was asked for alone - the node waited its whole time with the other slots idle - and the
** runs after it only once its batches were being applied. At a far store a run takes seconds whatever its length, and
** a history of two or three runs (HPP Sepolia: 100 batches, a run of 64 alone for 4.1 s and then one of 34 for 1.9 s)
** read them one after the other. A rebuild, a replica's sync and a recovery know where they read to: the window is
** what is left of it. 150 batches anchored ten at a time, at a store whose reads take 0.2 s and whose runs 1.5 s: a
** verifier that stops at 100 has its two runs in flight together, one that reads all 150 its three */
static void test_runs_from_the_first(const char *dir) {
    TEST("6e2e. a reading whose end is known asks for its runs together from the first: a verifier's 100 batches at a store whose runs take 1.5 s have both runs in flight at once, its 150 all three (#421)");
    int port = test_free_port();
    char url[64], storeDir[600];
    pid_t pid;
    static const unsigned char kseq[32] = { [31] = 0x3f };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    HppliteNode *w = NULL, *r = NULL;
    TestNodeOpts o;
    int i, most[2] = { -1, -1 }, ok[2] = { 0, 0 };
    double t0, took[2] = { 0, 0 };
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/first_pins", test_dir());
    pid = start_store_at(dir, port, storeDir, 0, 0);
    if (pid < 0) { hpplite_l1_disconnect(l1); FAIL("the test's store did not start"); }
#define FIRST_DONE() do { unsetenv("HPPLITE_STORE_COUNT_READS"); unsetenv("HPPLITE_STORE_GET_DELAY"); unsetenv("HPPLITE_STORE_NAMES_DELAY"); \
        if (r) { r->l1 = NULL; hpplite_node_destroy(r); r = NULL; } if (w) { w->ownsL1 = 0; hpplite_node_destroy(w); } \
        hpplite_l1_disconnect(l1); if (pid > 0) { kill(pid, SIGTERM); waitpid(pid, NULL, 0); } } while (0)
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "first_w"; o.privkey = kseq;
    if (!(w = test_open_node(tpath("first_w.db"), l1, &o))) { FIRST_DONE(); FAIL("open the writer"); }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 1; i <= 150; i++) {
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('from the first')", NULL);
        if (hpplite_node_flush_batch(w) < 1) { FIRST_DONE(); FAIL("a flush"); }
        if (i % 10 == 0 && hpplite_node_anchor(w) != (uint64_t)i) { FIRST_DONE(); FAIL("an anchor of ten batches"); }
    }
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    setenv("HPPLITE_STORE_COUNT_READS", "1", 1);
    setenv("HPPLITE_STORE_GET_DELAY", "0.2", 1);
    setenv("HPPLITE_STORE_NAMES_DELAY", "1.3", 1);              /* on top of a read's 0.2 s */
    pid = start_store_at(dir, port, storeDir, 0, 0);
    if (pid < 0) { FIRST_DONE(); FAIL("the test's store did not start again"); }
    /* a verifier that stops at 100 (two runs: 64 and 34 after the two batches read alone), then one that reads all 150
    ** (three); the store's count is the most it has had in flight since it started, so the smaller reading is first */
    for (i = 0; i < 2; i++) {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = i ? "first_r2" : "first_r1", .privkey = kseq, .syncTo = i ? 0 : 100 };
        int rows = i ? 150 : 100;
        t0 = now_s();
        r = test_open_node(tpath(i ? "first_r2.db" : "first_r1.db"), l1, &ro);
        took[i] = now_s() - t0;
        if (!r) { FIRST_DONE(); FAIL("open a verifier"); }
        ok[i] = status_int(r->db, "height") == rows + 1 && count_rows(r->db, "t") == rows && (!i || same_root(w, r));
        most[i] = store_reads(port, "\"runsInFlightMost\":");
        printf("(%s: %d runs in flight at most, %.2f s%s) ", i ? "all 150" : "to 100", most[i], took[i], ok[i] ? "" : ", NOT the writer's batches");
        r->l1 = NULL; hpplite_node_destroy(r); r = NULL;
    }
    FIRST_DONE();
#undef FIRST_DONE
    if (!ok[0]) FAIL("the verifier that stops at 100 holds the first 100 batches");
    if (!ok[1]) FAIL("the verifier holds the 150 batches, the writer's root");
    if (most[0] < 2) FAIL("a reading of 100 batches had its two runs in flight one after the other: the first was asked for alone");
    if (most[1] < 3) FAIL("a reading of 150 batches did not have its three runs in flight together");
    PASS();
}

/* 6e3. A sync that stops midway (#403): a sequencer on a file behind the chain applies the history's pages in
** rollback-journal mode and switches back to WAL when the sync ends; one that stops at a read that failed returns
** before the switch. The WAL upkeep ran at the next tick all the same: its pin is a read transaction, in that mode a
** SHARED lock on the file, the next pin taken before the last is let go - and every later try read its batch and
** could not write it ("its pages could not be written (rc=5)") until the process was started again. A new host with
** a timer, 40 anchored batches, the store failing one read in the middle: the host arrives by its own tries */
static void test_sync_stopped_midway(const char *dir) {
    TEST("a new host's sync stops at a read that failed, midway through the history (#403): its timer's next tries go on and arrive; no restart");
    int port = test_free_port();
    char url[64], storeDir[600], e0[200] = "", e1[200] = "";
    pid_t pid;
    static const unsigned char kseq[32] = { [31] = 0x37 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    HppliteNode *w = NULL;
    TestNodeOpts o;
    int i, rows = -1;
    long long h0 = 0, h1 = 0;
    uint64_t own = 0;
    double t0;
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/midway_pins", test_dir());
    setenv("HPPLITE_STORE_FAIL_GET", "12", 1);                    /* the 12th object read: a manifest and ten batches before it */
    pid = start_store_at(dir, port, storeDir, 0, 0);
    unsetenv("HPPLITE_STORE_FAIL_GET");
    if (pid < 0) { hpplite_l1_disconnect(l1); FAIL("the test's store did not start"); }
#define MIDWAY_DONE() do { unsetenv("HPPLITE_STORE_PARALLEL"); if (w) { w->ownsL1 = 0; hpplite_node_destroy(w); } hpplite_l1_disconnect(l1); kill(pid, SIGTERM); waitpid(pid, NULL, 0); } while (0)
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "midway_a"; o.privkey = kseq;
    if (!(w = test_open_node(tpath("midway_a.db"), l1, &o))) { MIDWAY_DONE(); FAIL("open the writer"); }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 40; i++) {
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('the history')", NULL);
        if (hpplite_node_flush_batch(w) < 1) { MIDWAY_DONE(); FAIL("a flush"); }
        if (i % 20 == 19 && hpplite_node_anchor(w) != (uint64_t)i + 1) { MIDWAY_DONE(); FAIL("an anchor"); }
    }
    hpplite_node_stop_timer(w);                                   /* the machine is gone, the file with it */
    w->ownsL1 = 0; w->l1 = NULL;
    hpplite_node_destroy(w); w = NULL;
    hpplite_l1_mock_advance_time(l1, 400);
    setenv("HPPLITE_STORE_PARALLEL", "1", 1);                     /* one read at a time: the one that fails is the one asked for, not one read ahead */
    o.nodeId = "midway_b"; o.intervalMs = 100;
    if (!(w = test_open_node(tpath("midway_b.db"), l1, &o))) { MIDWAY_DONE(); FAIL("open the new host"); }
    h0 = status_int(w->db, "height");
    snprintf(e0, sizeof e0, "%s", status_text(w->db, "last_error"));
    hpplite_node_start_timer(w);                                  /* as hpplite_open does: the tries from here are its ticks */
    for (t0 = now_s(); now_s() - t0 < 12 && (h1 = status_int(w->db, "height")) != 41; ) usleep(200 * 1000);
    snprintf(e1, sizeof e1, "%s", status_text(w->db, "last_error"));
    if (h1 == 41) {
        rows = count_rows(w->db, "t");
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('the new host')", NULL);
        own = hpplite_node_flush_batch(w);
    }
    printf("(after the open: height %lld, '%.110s'; %.1f s of its timer later: height %lld, rows %d, '%.110s'; its own batch at %llu) ",
           h0, e0, now_s() - t0, h1, rows, e1, (unsigned long long)own);
    MIDWAY_DONE();
#undef MIDWAY_DONE
    if (h0 < 2 || h0 >= 41) FAIL("the test's premise: the open's sync stops inside the history");
    if (h1 != 41 || rows != 40) FAIL("the new host should arrive at the chain's height by its own tries");
    if (own != 41) FAIL("its own batch does not go after the history");
    PASS();
}

/* 6e4. A store's read limit (#402): the canonical stores answer 600 reads a minute an address and 429 with
** Retry-After past them. A history longer than the limit, read eight at a time, passes it inside the first seconds:
** the read was answered 429 and the rebuild stopped there, "sync stopped", for hpplite-verify exit 1 - a history of
** more than some hundreds of batches could not be rebuilt in one run. A store that gives 20 batch reads in two
** seconds, 60 anchored batches and 30 past the anchor: a verifier waits the store's Retry-After and arrives, and so
** does a lost host's successor in its open. A node that is closed while it waits does not wait the store's time out */
static void test_connections_kept(const char *dir) {
    TEST("6e5. a node keeps its connections to the store: 40 batches put and 40 read open a few, not one a request (#405)");
    int port = test_free_port();
    char url[64], storeDir[600];
    pid_t pid;
    static const unsigned char kseq[32] = { [31] = 0x38 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    HppliteNode *w = NULL, *r = NULL;
    TestNodeOpts o;
    long wReq = 0, wConn = 0, rReq = 0, rConn = 0;
    int i;
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/kept_pins", test_dir());
    store_more[0] = "--no-names";                                 /* a read a batch: what the connections are counted against */
    pid = start_store_at(dir, port, storeDir, 0, 0);
    store_more[0] = NULL;
    if (pid < 0) { hpplite_l1_disconnect(l1); FAIL("the test's store did not start"); }
#define KEPT_DONE() do { if (r) { r->l1 = NULL; hpplite_node_destroy(r); } if (w) { w->ownsL1 = 0; hpplite_node_destroy(w); } hpplite_l1_disconnect(l1); kill(pid, SIGTERM); waitpid(pid, NULL, 0); } while (0)
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "kept_w"; o.privkey = kseq;
    if (!(w = test_open_node(tpath("kept_w.db"), l1, &o))) { KEPT_DONE(); FAIL("open the writer"); }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 40; i++) {
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('one connection')", NULL);
        if (hpplite_node_flush_batch(w) < 1) { KEPT_DONE(); FAIL("a flush"); }
        if (i % 20 == 19 && hpplite_node_anchor(w) != (uint64_t)i + 1) { KEPT_DONE(); FAIL("an anchor"); }
    }
    hpplite_store_traffic(w->store, &wReq, &wConn);
    {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "kept_r", .privkey = kseq };
        r = test_open_node(tpath("kept_r.db"), l1, &ro);
    }
    if (!r) { KEPT_DONE(); FAIL("open the verifier"); }
    hpplite_store_traffic(r->store, &rReq, &rConn);
    printf("(the writer: %ld requests on %ld connections; the verifier: %ld requests on %ld connections) ", wReq, wConn, rReq, rConn);
    if (status_int(r->db, "height") != 41 || count_rows(r->db, "t") != 40 || !same_root(w, r)) { KEPT_DONE(); FAIL("the verifier holds the 40 batches, the writer's root"); }
    if (wReq < 40 || rReq < 40) { KEPT_DONE(); FAIL("the test's premise: a request or more a batch"); }
    if (wConn > 4) { KEPT_DONE(); FAIL("the writer should put its batches on the connection it has"); }
    if (rConn > 12) { KEPT_DONE(); FAIL("the verifier should read its batches on the connections it has: the eight of its reads ahead and its own"); }
    KEPT_DONE();
#undef KEPT_DONE
    PASS();
}

static void test_read_limit(const char *dir) {
    TEST("a store's read limit (#402): 60 anchored batches at a store that gives 20 reads in two seconds - a verifier waits out the 429s and arrives, a new host too with 30 more by name; a close ends a wait");
    int port = test_free_port(), port2;
    char url[64], url2[64], storeDir[600], e0[300] = "", st0[40] = "";
    pid_t pid;
    static const unsigned char kseq[32] = { [31] = 0x36 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    HppliteNode *w = NULL, *r = NULL;
    TestNodeOpts o;
    int i, rows = -1, same = 0;
    long long h0 = 0, hw = 0, un = 0, h3 = 0;
    double t0, took, tookW, tookStop;
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/limit_pins", test_dir());
    setenv("HPPLITE_STORE_READ_LIMIT", "20/2", 1);
    store_more[0] = "--no-names";                                 /* a read a batch: in runs (#404) this history is under the limit */
    pid = start_store_at(dir, port, storeDir, 0, 0);
    unsetenv("HPPLITE_STORE_READ_LIMIT");
    if (pid < 0) { hpplite_l1_disconnect(l1); FAIL("the test's store did not start"); }
#define LIMIT_DONE() do { store_more[0] = NULL; if (r) { r->l1 = NULL; hpplite_node_destroy(r); } if (w) { w->ownsL1 = 0; hpplite_node_destroy(w); } hpplite_l1_disconnect(l1); if (pid > 0) { kill(pid, SIGTERM); waitpid(pid, NULL, 0); } } while (0)
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "limit_w"; o.privkey = kseq;
    if (!(w = test_open_node(tpath("limit_w.db"), l1, &o))) { LIMIT_DONE(); FAIL("open the writer"); }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 60; i++) {
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('past the limit')", NULL);
        if (hpplite_node_flush_batch(w) < 1) { LIMIT_DONE(); FAIL("a flush"); }
        if (i % 20 == 19 && hpplite_node_anchor(w) != (uint64_t)i + 1) { LIMIT_DONE(); FAIL("an anchor"); }
    }
    usleep(2100 * 1000);                                          /* a window of its own for the verifier */
    {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "limit_r", .privkey = kseq };
        t0 = now_s();
        r = test_open_node(tpath("limit_r.db"), l1, &ro);
        took = now_s() - t0;
    }
    if (r) {
        h0 = status_int(r->db, "height"); rows = count_rows(r->db, "t"); same = same_root(w, r);
        snprintf(e0, sizeof e0, "%s", status_text(r->db, "last_error"));
        snprintf(st0, sizeof st0, "%s", status_text(r->db, "state"));
        r->l1 = NULL; hpplite_node_destroy(r); r = NULL;
    }
    /* the lost host: 30 more batches at the store, none anchored; its successor reads the history and them by name */
    for (i = 0; i < 30; i++) {
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('the lost host')", NULL);
        if (hpplite_node_flush_batch(w) < 1) { LIMIT_DONE(); FAIL("a flush of the lost host"); }
    }
    hpplite_node_stop_timer(w);
    w->ownsL1 = 0; w->l1 = NULL;
    hpplite_node_destroy(w); w = NULL;
    hpplite_l1_mock_advance_time(l1, 400);
    usleep(2100 * 1000);
    o.nodeId = "limit_w2";
    t0 = now_s();
    if (!(w = test_open_node(tpath("limit_w2.db"), l1, &o))) { LIMIT_DONE(); FAIL("open the successor"); }
    tookW = now_s() - t0;
    hw = status_int(w->db, "height"); un = scalar(w->ctx->bkDb, "SELECT count(*) FROM _hpplite_unanchored");
    hpplite_node_stop_timer(w);
    w->ownsL1 = 0; w->l1 = NULL;
    hpplite_node_destroy(w); w = NULL;                            /* gone too, nothing anchored */
    hpplite_l1_mock_advance_time(l1, 400);
    /* a close while a read waits: the same directory behind a store that gives 5 reads in 30 seconds, a new host whose
    ** timer reads the history - stopped a second and a half in, it does not wait the store's half minute out */
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    port2 = test_free_port();
    snprintf(url2, sizeof url2, "http://127.0.0.1:%d", port2);
    setenv("HPPLITE_STORE_READ_LIMIT", "5/30", 1);
    pid = start_store_at(dir, port2, storeDir, 0, 0);
    unsetenv("HPPLITE_STORE_READ_LIMIT");
    store_more[0] = NULL;
    if (pid < 0) { LIMIT_DONE(); FAIL("the test's second store did not start"); }
    o.storeUrl = url2; o.nodeId = "limit_w3"; o.noSync = 1; o.intervalMs = 100;
    if (!(w = test_open_node(tpath("limit_w3.db"), l1, &o))) { LIMIT_DONE(); FAIL("open the host that is closed"); }
    hpplite_node_start_timer(w);
    usleep(1500 * 1000);
    t0 = now_s();
    hpplite_node_stop_timer(w);
    tookStop = now_s() - t0;
    h3 = w->ctx->blockHeight;
    printf("(the verifier: height %lld, rows %d, state %s, '%.150s', %.1f s; the successor's open: height %lld, %lld kept for the anchor, %.1f s; the host closed while it waits: at height %lld, its timer stopped in %.1f s) ",
           h0, rows, st0, e0, took, hw, un, tookW, h3, tookStop);
    LIMIT_DONE();
#undef LIMIT_DONE
    if (h0 != 61 || rows != 60 || !same) FAIL("the verifier should wait out the store's 429s and hold the 60 batches, the writer's root");
    if (took < 2.0) FAIL("the test's premise: 60 batches and their manifests are more than one window's reads");
    if (hw != 91 || un != 30) FAIL("the successor's open should read the history and the lost host's 30 batches across the limit");
    if (h3 < 2 || h3 >= 91) FAIL("the test's premise: the host is closed while a read of its history waits");
    if (tookStop > 5.0) FAIL("a node that is closed should not wait the store's Retry-After out");
    PASS();
}

/* 6f. A store that was down at open (#244): the first put after it answers must go through - the client's
** "keeps buckets" flag comes from /status, and the node told it the rollup's address only once it knew that */
static void test_store_down_at_open(const char *dir) {
    TEST("a store down at open, up later (#244): the first flush after it answers goes to the store");
    int port = test_free_port();
    char url[64], storeDir[600];
    pid_t pid;
    static const unsigned char kseq[32] = { [31] = 0x7e };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o;
    HppliteNode *w;
    uint64_t h1, h2;
    char err[300] = "";
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/do_pins", test_dir());
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "do_w"; o.privkey = kseq; o.storeFallbackOff = 1;
    w = test_open_node(tpath("do_w.db"), l1, &o);         /* nothing listens on the port yet */
    if (!w) FAIL("open with the store down");
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('written while the store was down')", NULL);
    h1 = hpplite_node_flush_batch(w);                      /* waits: HPPLITE_STORE_FALLBACK=off */
    pid = start_store_at(dir, port, storeDir, 0, 0);
    if (pid < 0) { hpplite_node_destroy(w); FAIL("the test's store did not start"); }
    h2 = hpplite_node_flush_batch(w);                      /* the first put after the store answers */
    snprintf(err, sizeof err, "%s", w->ctx->zLastError);
    printf("(down: %llu; up: %llu) ", (unsigned long long)h1, (unsigned long long)h2);
    hpplite_node_destroy(w);
    hpplite_l1_disconnect(l1);
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    if (h1 != 0) FAIL("with the store down and HPPLITE_STORE_FALLBACK=off the batch waits");
    if (h2 != 1) FAILF("the first flush after the store answers should put batch 1: '%s'", err);
    PASS();
}

/* the oldest snapshot still kept that the manifest ending at `to` names ("earliest", #257): its height; 0 when the
** manifest names none; -1 when the manifest cannot be read or still carries the "earlier" list of before */
static long long range_earliest(HppliteL1 *l1, HppliteStore *rs, uint64_t to) {
    HppliteRange r;
    char cid[64];
    size_t n = 0;
    uint8_t *text;
    cJSON *m;
    const cJSON *e, *h;
    long long out;
    memset(&r, 0, sizeof r);
    if (hpplite_l1_get_range(l1, to, &r) != 0) return -1;
    hpplite_store_cid_from_sha256(r.manifestDigest, cid);
    hpplite_l1_range_clear(&r);
    text = hpplite_store_get(rs, cid, &n);
    m = text ? cJSON_ParseWithLength((const char *)text, n) : NULL;
    free(text);
    if (!m) return -1;
    if (cJSON_GetObjectItemCaseSensitive(m, "earlier")) { cJSON_Delete(m); return -1; }
    e = cJSON_GetObjectItemCaseSensitive(m, "earliest");
    h = e ? cJSON_GetObjectItemCaseSensitive(e, "height") : NULL;
    out = !e ? 0 : cJSON_IsNumber(h) ? (long long)h->valuedouble : -1;
    cJSON_Delete(m);
    return out;
}

/* 6e. A restart whose first anchor cannot read the previous manifest decides nothing (#236): with the store not
** answering it would have taken "no snapshot known", made a fresh one at the next anchor that landed and dropped
** the earlier list - the snapshots earlier anchors named referenced by nothing, never pruned, never found */
static void test_restart_store_down(const char *dir) {
    TEST("a restart with the store not answering at its first anchor (#236): no snapshot made, nothing decided; the next anchor reads the previous manifest and names the latest snapshot and the earlier ones");
    int port = test_free_port();
    char url[64], storeDir[600];
    uint64_t h = 0;
    long long n;
    pid_t pid;
    static const unsigned char kseq[32] = { [31] = 0x7c };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o;
    HppliteNode *w;
    HppliteStore *rs;
    char zIndex[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/sd_pins", test_dir());
    pid = start_store_at(dir, port, storeDir, 0, 0);
    if (pid < 0) FAIL("the test's store did not start");
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "sd_w"; o.privkey = kseq; o.snapshotMs = 1; o.keepSeconds = 3600; o.storeFallbackOff = 1;
    w = test_open_node(tpath("sd_w.db"), l1, &o);
    rs = hpplite_store_open(url, NULL, 0);
    if (!w || !rs) { kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("open"); }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (int i = 0; i < 3; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('first three')", NULL); hpplite_node_flush_batch(w); }
    if (hpplite_node_anchor(w) != 3 || range_snapshot(l1, rs, 3, &h, zIndex) != 0 || h != 3) { hpplite_node_destroy(w); hpplite_store_close(rs); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("the anchor 1-3 with a snapshot at 3"); }
    sleep(2);                                   /* snapshot=1ms, by whole seconds: the next anchor makes a new one */
    for (int i = 0; i < 2; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('four and five')", NULL); hpplite_node_flush_batch(w); }
    if (hpplite_node_anchor(w) != 5 || range_snapshot(l1, rs, 5, &h, zIndex) != 0 || h != 5) { hpplite_node_destroy(w); hpplite_store_close(rs); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("the anchor 4-5 with a snapshot at 5"); }
    n = range_earliest(l1, rs, 5);
    if (n != 3) { printf("(earliest: %lld) ", n); hpplite_node_destroy(w); hpplite_store_close(rs); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("the manifest at 5 names the snapshot at 3 as the earliest kept"); }
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('six, at the store, unanchored')", NULL);
    if (hpplite_node_flush_batch(w) != 6) { hpplite_node_destroy(w); hpplite_store_close(rs); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("batch 6 at the store"); }
    /* the process dies (no anchor at close); the store goes down; the next run's first anchor cannot read the manifest at 5 */
    hpplite_node_stop_timer(w);
    w->ownsL1 = 0;
    w->l1 = NULL;
    hpplite_node_destroy(w);
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    w = test_open_node(tpath("sd_w.db"), l1, &o);
    if (!w) { hpplite_store_close(rs); FAIL("reopen"); }
    if (hpplite_node_anchor(w) == 6) { hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the anchor with the store down should not land"); }
    pid = start_store_at(dir, port, storeDir, 0, 0);                 /* the same bytes, back */
    if (pid < 0) { hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the test's store did not come back"); }
    sleep(2);
    {
        uint64_t a = hpplite_node_anchor(w);
        int got = range_snapshot(l1, rs, 6, &h, zIndex);
        if (a != 6 || got != 0 || h != 6) { printf("(anchor %llu, snapshot %d at %llu, error '%s') ", (unsigned long long)a, got, (unsigned long long)h, w->ctx->zLastError); hpplite_node_destroy(w); hpplite_store_close(rs); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("the anchor 6 with a snapshot at 6"); }
    }
    n = range_earliest(l1, rs, 6);
    printf("(earliest at 6: %lld) ", n);
    hpplite_node_destroy(w);
    hpplite_store_close(rs);
    hpplite_l1_disconnect(l1);
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    if (n != 3) FAIL("the manifest at 6 names the snapshot at 3 as the earliest kept: the restart kept its sidecar's list (the one at 5 is between)");
    PASS();
}


/* the index at the store names a "name" object (#226) */
static int index_has_name(HppliteStore *rs, const char *zIndex) {
    size_t n = 0;
    uint8_t *text = hpplite_store_get(rs, zIndex, &n);
    cJSON *ix = text ? cJSON_ParseWithLength((const char *)text, n) : NULL;
    int has = ix && cJSON_IsObject(cJSON_GetObjectItemCaseSensitive(ix, "name"));
    free(text); cJSON_Delete(ix);
    return has;
}

/* 6h. A snapshot whose name object the store did not take is not made (#235): an index without the name would
** leave the rollup unfindable by dbname= once a prune takes batch 1 (#226), with nothing said */
static void test_snapshot_name_refused(const char *dir) {
    TEST("a snapshot whose name object the store refuses is not made (#235): the anchor names none and says why; the next anchor makes one that carries the name");
    int port = test_free_port();
    char url[64], storeDir[600], zIndex[64];
    uint64_t h = 0;
    pid_t pid;
    static const unsigned char kseq[32] = { [31] = 0x7f };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o;
    HppliteNode *w;
    HppliteStore *rs;
    int got;
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/nr_pins", test_dir());
    pid = start_store_at(dir, port, storeDir, 5, 0);              /* puts (a batch's name counts as one, #296): batches 1-3, then the chunk (4), the name (5), the index */
    if (pid < 0) FAIL("the test's store did not start");
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "nr_w"; o.privkey = kseq; o.snapshotMs = 1; o.keepSeconds = 3600; o.dbName = "named";
    w = test_open_node(tpath("nr_w.db"), l1, &o);
    rs = hpplite_store_open(url, NULL, 0);
    if (!w || !rs) { kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("open"); }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (int i = 0; i < 3; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('first three')", NULL); if (hpplite_node_flush_batch(w) == 0) { hpplite_node_destroy(w); hpplite_store_close(rs); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("a batch at the store"); } }
    if (hpplite_node_anchor(w) != 3) { printf("(%s) ", w->ctx->zLastError); hpplite_node_destroy(w); hpplite_store_close(rs); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("the anchor 1-3"); }
    got = range_snapshot(l1, rs, 3, &h, zIndex);
    if (got == 0) { printf("(snapshot at %llu, name %s) ", (unsigned long long)h, index_has_name(rs, zIndex) ? "present" : "missing"); hpplite_node_destroy(w); hpplite_store_close(rs); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("the anchor must name no snapshot: the store refused the name object"); }
    sleep(2);
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('four')", NULL); hpplite_node_flush_batch(w);
    if (hpplite_node_anchor(w) != 4 || range_snapshot(l1, rs, 4, &h, zIndex) != 0 || h != 4) { printf("(%s) ", w->ctx->zLastError); hpplite_node_destroy(w); hpplite_store_close(rs); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("the next anchor makes a snapshot at 4"); }
    got = index_has_name(rs, zIndex);
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_store_close(rs);
    hpplite_l1_disconnect(l1);
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    if (!got) FAIL("the snapshot at 4 carries the name");
    PASS();
}

/* 6h2. An anchor's own puts - a snapshot's chunks, its name, its index, the manifest - at a store that limits a
** bucket's writes (#407): a 429 with Retry-After is waited out and the put made again, where the snapshot ended at
** the refused chunk and the next anchor began another from its first */
static void test_anchor_put_waits(const char *dir, int snapshot) {
    if (snapshot) { TEST("a snapshot's chunk the store answers 429 with Retry-After waits and is put again (#407): the anchor names the snapshot, where it named none and the next anchor began another"); }
    else { TEST("an anchor's manifest the store answers 429 with Retry-After waits and is put again (#407): the anchor is made, where it failed and waited for the next"); }
    int port = test_free_port();
    char url[64], storeDir[600], zIndex[64];
    uint64_t h = 0, t0, took, got;
    pid_t pid;
    unsigned char kseq[32] = {0};
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o;
    HppliteNode *w;
    HppliteStore *rs;
    const char *why = NULL;
    kseq[31] = snapshot ? 0x3b : 0x3c;
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/aw_pins%d", test_dir(), snapshot);
    busy_retry_after = 1;
    pid = start_store_at(dir, port, storeDir, 0, 4);              /* puts: batches 1-3 by name, then the fourth - the snapshot's chunk, or with no snapshot the manifest */
    busy_retry_after = 60;
    if (pid < 0) FAIL("the test's store did not start");
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = snapshot ? "aw_s" : "aw_m"; o.privkey = kseq;
    if (snapshot) { o.snapshotMs = 1; o.keepSeconds = 3600; o.dbName = "waits"; }
    w = test_open_node(tpath(snapshot ? "aw_s.db" : "aw_m.db"), l1, &o);
    rs = hpplite_store_open(url, NULL, 0);
    if (!w || !rs) { kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("open"); }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (int i = 0; i < 3 && !why; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('first three')", NULL); if (hpplite_node_flush_batch(w) == 0) why = "a batch at the store"; }
    t0 = now_ms();
    got = why ? 0 : hpplite_node_anchor(w);
    took = now_ms() - t0;
    if (!why) {
        printf("(anchor %llu in %.2f s", (unsigned long long)got, (double)took / 1000);
        if (snapshot) printf(", snapshot_height %lld", (long long)status_int(w->db, "snapshot_height"));
        printf(") ");
        if (got != 3) { printf("(%s) ", status_text(w->db, "last_error")); why = "the anchor 1-3 is made: the refused put waited its Retry-After and was made again"; }
        else if (snapshot && (status_int(w->db, "snapshot_height") != 3 || range_snapshot(l1, rs, 3, &h, zIndex) != 0 || h != 3)) why = "the anchor names the snapshot at 3: its chunk waited the store's Retry-After and was put again";
        else if (took < 900) why = "the test's own: the store should have answered the fourth put 429";
    }
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_store_close(rs);
    hpplite_l1_disconnect(l1);
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    if (why) FAIL(why);
    PASS();
}


/* 9b. A manifest whose hex field is too short (#240): refused as malformed, never read past its end */
static void test_manifest_short_hex(const char *url) {
    TEST("ranges: a manifest with a hex field shorter than its prefix (chain_before: \"\") is refused as malformed, not read past its end (#240)");
    static const unsigned char kseq[32] = { [31] = 0x6a };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "short_w", .privkey = kseq };
    HppliteNode *w = test_open_node(tpath("short_w.db"), l1, &o);
    HppliteRange bad;
    char *tx, *zRef, *text;
    unsigned char digest[32];
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(v); INSERT INTO t VALUES(1)", NULL);
    if (hpplite_node_flush_batch(w) < 1 || hpplite_node_anchor(w) != 1) { hpplite_node_destroy(w); FAIL("batch 1 anchored"); }
    hpplite_node_exec(w, "INSERT INTO t VALUES(2)", NULL);
    if (hpplite_node_flush_batch(w) < 1) { hpplite_node_destroy(w); FAIL("batch 2 at the store"); }
    /* the manifest of 2-2 as a sequencer bug might write it: chain_before an empty string; the chain names its digest */
    text = sqlite3_mprintf("{\"v\":1,\"batches\":[{\"h\":2,\"hash\":\"0x%064d\",\"ref\":\"nothing\"}],\"from\":2,\"to\":2,\"chain_before\":\"\",\"chain_after\":\"0x%064d\",\"root\":\"0x%064d\"}", 0, 0, 0);
    hpplite_store_sha256((const uint8_t *)text, strlen(text), digest);
    zRef = hpplite_store_put_at(w->store, 2, (const uint8_t *)text, strlen(text));
    if (!zRef) { printf("(%s) ", hpplite_store_error(w->store)); sqlite3_free(text); hpplite_node_destroy(w); FAIL("the crafted manifest at the store"); }
    sqlite3_free(zRef); sqlite3_free(text);
    memset(&bad, 0, sizeof bad);
    bad.fromHeight = 2; bad.toHeight = 2;
    memcpy(bad.manifestDigest, digest, 32);
    tx = hpplite_l1_commit_range(l1, w->instanceId, &bad);
    if (!tx) { hpplite_node_destroy(w); FAIL("the mock should take the range"); }
    sqlite3_free(tx);
    {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .noSync = 1, .nodeId = "short_r", .privkey = kseq };
        HppliteNode *rp = test_open_node(tpath("short_r.db"), l1, &ro);
        int synced = rp ? hpplite_node_sync_from_l1(rp, 1) : -2;
        char err[300];
        snprintf(err, sizeof err, "%s", rp ? status_text(rp->db, "last_error") : "");
        if (rp) { rp->l1 = NULL; hpplite_node_destroy(rp); }
        printf("(synced %d, '%.80s') ", synced, err);
        if (!strstr(err, "malformed")) { hpplite_node_destroy(w); FAIL("the manifest is refused as malformed"); }
    }
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_l1_disconnect(l1);
    PASS();
}


/* a shell command's stdout (curl), its exit status */
static int sh_out(const char *cmd, char *out, size_t n) {
    FILE *f = popen(cmd, "r");
    size_t k;
    if (!f) return -1;
    k = fread(out, 1, n - 1, f);
    out[k] = 0;
    return pclose(f);
}
static void hex0x(const unsigned char *b, size_t n, char *out) {
    out[0] = '0'; out[1] = 'x';
    for (size_t i = 0; i < n; i++) snprintf(out + 2 + 2 * i, 3, "%02x", b[i]);
}
/* the platform's control plane: Bind(da, treasury, now) with the app's half (the node's key, as hpplite_bind_signature gives it)
** and the treasury's half, posted to the store. 0 when the store took it */
static int console_bind(const char *url, HppliteCrypto *cr, const HppliteKeypair *treasury, const unsigned char seqKey[32],
                        const unsigned char da[20], char *out, size_t n) {
    HppliteStore *con = hpplite_store_open(url, seqKey, 0);
    HppliteSignature hs;
    unsigned char seqSig[65], funSig[65], digest[32], v;
    char tre[43], seqHex[133], funHex[133], cmd[1200], json[600];
    uint64_t issued = (uint64_t)time(NULL);
    FILE *f;
    if (!con) return -1;
    hpplite_store_set_bucket(con, da, 0);
    if (hpplite_store_sign_bind(con, treasury->address, issued, seqSig) != 0 || hpplite_store_bind_digest(con, treasury->address, issued, digest) != 0) { hpplite_store_close(con); return -1; }
    hpplite_store_close(con);
    if (hpplite_crypto_sign(cr, treasury, digest, &hs) != 0) return -1;
    hpplite_sig_to_eth_format(&hs, &v, funSig, funSig + 32);
    funSig[64] = v;
    hex0x(treasury->address, 20, tre); hex0x(seqSig, 65, seqHex); hex0x(funSig, 65, funHex);
    snprintf(json, sizeof json, "{\"funder\":\"%s\",\"issuedAt\":%llu,\"sequencerSignature\":\"%s\",\"funderSignature\":\"%s\"}", tre, (unsigned long long)issued, seqHex, funHex);
    f = fopen(tpath("console_bind.json"), "w");
    if (!f) return -1;
    fputs(json, f); fclose(f);
    {
        char daHex[43];
        hex0x(da, 20, daHex);
        snprintf(cmd, sizeof cmd, "curl -s -m 5 -X POST -H 'Content-Type: application/json' --data-binary @%s %s/bucket/%s", tpath("console_bind.json"), url, daHex);
    }
    return sh_out(cmd, out, n) == 0 && strstr(out, "\"covered\"") ? 0 : -1;
}
static int da_of(HppliteL1 *l1, unsigned char da[20], char daHex[43]) {
    char c[43], d[43];
    if (hpplite_l1_get_addresses(l1, c, d) != 0) return -1;
    snprintf(daHex, 43, "%s", d[0] ? d : c);
    return hpplite_hex_to_bytes(daHex + 2, da, 20) == 20 ? 0 : -1;
}

/* the platform's console bounds the bucket's day (#274): Cap(da, writes, bytes, now) signed by the treasury, posted to the store */
static int console_cap(const char *url, HppliteCrypto *cr, const HppliteKeypair *treasury, const unsigned char da[20],
                       uint64_t writes, uint64_t nbytes, int later, char *out, size_t n) {
    HppliteStore *con = hpplite_store_open(url, NULL, 0);
    HppliteSignature hs;
    unsigned char digest[32], sig[65], v;
    char tre[43], sigHex[133], daHex[43], cmd[800], json[400];
    uint64_t issued = (uint64_t)time(NULL) + (uint64_t)later;        /* a newer cap than the last, within the same second */
    FILE *f;
    if (!con) return -1;
    hpplite_store_set_bucket(con, da, 0);
    if (hpplite_store_cap_digest(con, writes, nbytes, issued, digest) != 0) { hpplite_store_close(con); return -1; }
    hpplite_store_close(con);
    if (hpplite_crypto_sign(cr, treasury, digest, &hs) != 0) return -1;
    hpplite_sig_to_eth_format(&hs, &v, sig, sig + 32);
    sig[64] = v;
    hex0x(treasury->address, 20, tre); hex0x(sig, 65, sigHex); hex0x(da, 20, daHex);
    snprintf(json, sizeof json, "{\"funder\":\"%s\",\"writesPerDay\":%llu,\"bytesPerDay\":%llu,\"issuedAt\":%llu,\"signature\":\"%s\"}",
             tre, (unsigned long long)writes, (unsigned long long)nbytes, (unsigned long long)issued, sigHex);
    f = fopen(tpath("console_cap.json"), "w");
    if (!f) return -1;
    fputs(json, f); fclose(f);
    snprintf(cmd, sizeof cmd, "curl -s -m 5 -X POST -H 'Content-Type: application/json' --data-binary @%s %s/bucket/%s/cap", tpath("console_cap.json"), url, daHex);
    return sh_out(cmd, out, n) == 0 && strstr(out, "\"cap\"") ? 0 : -1;
}
/* the bucket's writes today (GET /bucket/<da> today.writes), -1 unknown */
static long long bucket_writes_today(const char *url, const char *daHex) {
    char cmd[300], out[3000];
    const char *p;
    snprintf(cmd, sizeof cmd, "curl -s -m 5 %s/bucket/%s", url, daHex);
    if (sh_out(cmd, out, sizeof out) != 0 || !(p = strstr(out, "\"writes\":"))) return -1;
    return atoll(p + 9);
}

/* 6k. The funder's daily cap (#274): a write past it is 429 at the store; the node keeps the batch pending and says so;
** lifted, the next flush goes through. Red before: the node said 'store answered 429 to the name ...'. */
static void test_bucket_cap(const char *url) {
    TEST("the funder's daily cap (#274): past it the store answers 429, the node keeps the batch pending and says why; lifted, the flush goes through");
    static const unsigned char kseq[32] = { [31] = 0x74 }, ktre[32] = { [31] = 0x75 };
    HppliteCrypto *cr = hpplite_crypto_init();
    HppliteKeypair treasury;
    unsigned char da[20];
    char daHex[43], out[4000];
    const char *why = NULL;
    long long writes;
    HppliteL1 *l1 = hpplite_l1_create_mock();
    if (!cr || hpplite_crypto_keypair_from_privkey(cr, &treasury, ktre) != 0) FAIL("the treasury's key");
    TestNodeOpts o = { .storeUrl = url, .nodeId = "cap_w", .privkey = kseq, .funder = treasury.address };
    HppliteNode *w = test_open_node(tpath("cap_w.db"), l1, &o);
    if (!w) FAIL("open with funder=");
    if (da_of(l1, da, daHex) != 0 || console_bind(url, cr, &treasury, kseq, da, out, sizeof out) != 0) { printf("(%s) ", out); hpplite_node_destroy(w); FAIL("the platform binds the bucket"); }
    hpplite_node_exec(w, "CREATE TABLE t(x); INSERT INTO t VALUES(1)", NULL);
    if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); why = "the first flush"; }
    if (!why && (writes = bucket_writes_today(url, daHex)) < 1) why = "the store should count the day's writes";
    /* a batch is one write at the store, its name (#296): room for one more batch */
    if (!why && console_cap(url, cr, &treasury, da, (uint64_t)writes + 1, 0, 0, out, sizeof out) != 0) { printf("(%s) ", out); why = "the funder's cap"; }
    if (!why) {
        hpplite_node_exec(w, "INSERT INTO t VALUES(2)", NULL);
        if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); why = "the flush within the cap"; }
    }
    if (!why) {
        hpplite_node_exec(w, "INSERT INTO t VALUES(3)", NULL);
        if (hpplite_node_flush_batch(w) >= 1) why = "a flush past the cap should keep the batch pending";
        else if (!strstr(status_text(w->db, "last_error"), "daily cap")) { printf("(%s) ", status_text(w->db, "last_error")); why = "the node should say the bucket's daily cap is reached"; }
    }
    if (!why) {
        /* said once per episode, as the wait on a funder is (#272): not again at every flush while the cap holds (#288) */
        hpplite_error_clear(w->ctx);
        if (hpplite_node_flush_batch(w) >= 1) why = "the batch should still be pending at the cap";
        else if (status_text(w->db, "last_error")[0]) { printf("(said again: %.120s) ", status_text(w->db, "last_error")); why = "the cap's refusal should be said once, not at every flush (#288)"; }
        else if (status_int(w->db, "pending") < 1) why = "the batch is pending while nothing is said";
    }
    if (!why && console_cap(url, cr, &treasury, da, 0, 0, 1, out, sizeof out) != 0) { printf("(%s) ", out); why = "lifting the cap"; }
    if (!why && hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); why = "the flush once the cap is lifted"; }
    hpplite_node_destroy(w);
    hpplite_l1_disconnect(l1);
    hpplite_crypto_free(cr);
    if (why) FAIL(why);
    PASS();
}

/* 6k2. One write per batch (#296): with a bucket store and names, a batch goes to the store once - its name, which
** carries the bytes - not as a content put and then a name. Red before: two writes a batch at the store. */
static void test_one_write_per_batch(const char *url) {
    TEST("one store write per batch (#296): a batch is its name write, which carries the bytes; the anchor's ref is their CID, read back by it");
    static const unsigned char kseq[32] = { [31] = 0x96 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "once_w", .privkey = kseq };
    HppliteNode *w = test_open_node(tpath("once_w.db"), l1, &o);
    unsigned char da[20];
    char daHex[43];
    const char *why = NULL;
    long long w1 = -1, w2 = -1;
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(x); INSERT INTO t VALUES(1)", NULL);
    if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); why = "the first flush"; }
    if (!why && (da_of(l1, da, daHex) != 0 || (w1 = bucket_writes_today(url, daHex)) < 1)) why = "the store counts the bucket's writes";
    if (!why) {
        hpplite_node_exec(w, "INSERT INTO t VALUES(2)", NULL);
        if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); why = "the second flush"; }
    }
    if (!why) {
        w2 = bucket_writes_today(url, daHex);
        printf("(writes at the store for one batch: %lld) ", w2 - w1);
        if (w2 - w1 != 1) why = "a batch should be one write at the store, its name (#296)";
    }
    if (!why && hpplite_node_anchor(w) != 2) { printf("(%s) ", status_text(w->db, "last_error")); why = "the anchor of the two batches, by their CIDs"; }
    if (!why) {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "once_r", .privkey = kseq };
        HppliteNode *r = test_open_node(tpath("once_r.db"), l1, &ro);
        int rows = r ? count_rows(r->db, "t") : -1, same = r ? same_root(w, r) : 0;
        printf("(a verifier: rows %d, same root %d) ", rows, same);
        if (r) { r->l1 = NULL; hpplite_node_destroy(r); }
        if (rows != 2 || !same) why = "a verifier rebuilds both batches from the store";
    }
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_l1_disconnect(l1);
    if (why) FAIL(why);
    PASS();
}

/* 6l. A store's own rate limit (#280): a 429 that is not bucket_capped. The node keeps the batch pending and names
** the rate limit in the store's words, not a daily cap nobody set; the next flush goes through. Red before: 'the
** bucket's daily cap is reached, set by its funder; the write waits for the next window (429 bucket_capped)'. */
static void test_store_rate_limited(const char *dir) {
    TEST("a store's rate limit (#280): a 429 that is not bucket_capped keeps the batch pending and is named as the store's rate limit, not a daily cap; the next flush goes through");
    int port = test_free_port();
    char url[64], storeDir[600];
    const char *why = NULL, *err;
    pid_t pid;
    static const unsigned char kseq[32] = { [31] = 0x76 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o;
    HppliteNode *w;
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/rl_pins", test_dir());
    pid = start_store_at(dir, port, storeDir, 0, 2);             /* the second content put: batch 2's bytes */
    if (pid < 0) FAIL("the test's store did not start");
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "rl_w"; o.privkey = kseq;
    w = test_open_node(tpath("rl_w.db"), l1, &o);
    if (!w) { kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("open"); }
    hpplite_node_exec(w, "CREATE TABLE t(x); INSERT INTO t VALUES(1)", NULL);
    if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); why = "the first flush"; }
    if (!why) {
        hpplite_node_exec(w, "INSERT INTO t VALUES(2)", NULL);
        if (hpplite_node_flush_batch(w) >= 1) why = "a flush the store answers 429 should keep the batch pending";
        else {
            err = status_text(w->db, "last_error");
            if (strstr(err, "daily cap") || !strstr(err, "rate limit") || !strstr(err, "too many requests")) { printf("(%s) ", err); why = "the node should name the store's rate limit, not a daily cap"; }
        }
    }
    if (!why && hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); why = "the next flush"; }
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_l1_disconnect(l1);
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    if (why) FAIL(why);
    PASS();
}

/* 6j. funder= (#272): the bucket's account is a platform's treasury, bound and permitted from its control plane; the node
** derives no funding key, binds nothing, gives no permit, takes the bucket as the platform left it, and a 402 is
** "waiting for the funder", not a cap refusal. Red before: the node bound the bucket to its own derived wallet. */
static void test_external_funder(const char *url, const char *dir) {
    TEST("funder= (#272): the node binds nothing and gives no permit; the platform's binding to its treasury is taken as found; a 402 waits on the funder, pays nothing");
    static const unsigned char kseq[32] = { [31] = 0x72 }, ktre[32] = { [31] = 0x73 };
    HppliteCrypto *cr = hpplite_crypto_init();
    HppliteKeypair treasury;
    unsigned char da[20], got[20], derived[20];
    char daHex[43], tre[43], derivedHex[43], cmd[600], out[4000];
    const char *why = NULL;
    HppliteL1 *l1 = hpplite_l1_create_mock();
    if (!cr || hpplite_crypto_keypair_from_privkey(cr, &treasury, ktre) != 0) FAIL("the treasury's key");
    hex0x(treasury.address, 20, tre);
    TestNodeOpts o = { .storeUrl = url, .nodeId = "ext_w", .privkey = kseq, .funder = treasury.address };
    HppliteNode *w = test_open_node(tpath("ext_w.db"), l1, &o);
    if (!w) FAIL("open with funder=");
    if (da_of(l1, da, daHex) != 0) { hpplite_node_destroy(w); FAIL("the rollup's address"); }
    {   /* the node's own derived wallet: it must never appear at the store */
        HppliteStore *own = hpplite_store_open(url, kseq, 0);
        if (!own || hpplite_store_funder(own, derived) != 0) { if (own) hpplite_store_close(own); hpplite_node_destroy(w); FAIL("the derived wallet"); }
        hpplite_store_close(own);
        hex0x(derived, 20, derivedHex);
    }
    /* 1. unbound: the node writes nothing and binds nothing; it waits for the funder */
    hpplite_node_exec(w, "CREATE TABLE t(x); INSERT INTO t VALUES(1)", NULL);
    if (hpplite_node_flush_batch(w) >= 1) why = "the node should bind nothing and keep the batch pending";
    if (!why) {
        snprintf(cmd, sizeof cmd, "curl -s -m 5 -o /dev/null -w '%%{http_code}' %s/bucket/%s", url, daHex);
        sh_out(cmd, out, sizeof out);
        if (strcmp(out, "404") != 0) { printf("(bucket %s) ", out); why = "no bucket should exist before the platform binds it"; }
    }
    if (!why && !strstr(status_text(w->db, "last_error"), "waiting for the funder")) { printf("(%s) ", status_text(w->db, "last_error")); why = "the node should say it waits for the funder"; }
    if (!why && hpplite_store_funder(w->store, got) == 0 && memcmp(got, treasury.address, 20) != 0) why = "store_funder should be the external funder";
    /* 2. the platform binds the bucket to its treasury; the node's next flush goes through, the binding untouched */
    if (!why && console_bind(url, cr, &treasury, kseq, da, out, sizeof out) != 0) { printf("(%s) ", out); why = "the console's binding"; }
    if (!why && hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); why = "the flush after the platform's binding"; }
    if (!why) {
        snprintf(cmd, sizeof cmd, "curl -s -m 5 %s/bucket/%s", url, daHex);
        sh_out(cmd, out, sizeof out);
        if (!strstr(out, tre)) { printf("(%s) ", out); why = "the bucket should stay bound to the treasury (red: rebound to the node's derived wallet)"; }
    }
    if (!why) {
        snprintf(cmd, sizeof cmd, "curl -s -m 5 -o /dev/null -w '%%{http_code}' %s/account/%s", url, derivedHex);
        sh_out(cmd, out, sizeof out);
        if (strcmp(out, "200") == 0) why = "the node's derived wallet should have no account at the store (no binding, no permit from it)";
    }
    hpplite_node_destroy(w);
    hpplite_l1_disconnect(l1);
    if (why) FAIL(why);

    /* 3. a priced store (no chain, nothing can pull): the 402 is the funder's to lift; the node pays nothing and says so */
    {
        int port = test_free_port(), up = 0;
        char portStr[16], script[600], url2[64], keyPath[600];
        snprintf(portStr, sizeof portStr, "%d", port);
        snprintf(script, sizeof script, "%s/hpplite_store.py", dir);
        snprintf(keyPath, sizeof keyPath, "%s/signer.key", test_dir());
        pid_t pid = fork();
        if (pid == 0) {
            int fd = open("/dev/null", O_WRONLY);
            if (fd >= 0) { dup2(fd, 1); dup2(fd, 2); }
            execlp("python3", "python3", "-I", script, "--port", portStr, "--dir", tpath("ext_paid_pins"), "--signer-key", keyPath,
                   "--pay-to", "0x1111111111111111111111111111111111111111", "--facilitator", "http://127.0.0.1:1",
                   "--price-per-mib-month", "30", "--price-per-write", "10", (char *)NULL);
            _exit(127);
        }
        for (int i = 0; i < 50 && !up; i++) {
            if (!test_child_alive(pid)) break;
            snprintf(cmd, sizeof cmd, "curl -s -m 2 http://127.0.0.1:%d/status 2>/dev/null | grep -q pricePerWrite", port);
            up = system(cmd) == 0;
            if (!up) usleep(200 * 1000);
        }
        if (!up) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); FAIL("the paid store did not start"); }
        snprintf(url2, sizeof url2, "http://127.0.0.1:%d", port);
        HppliteL1 *l1b = hpplite_l1_create_mock();
        TestNodeOpts o2 = { .storeUrl = url2, .nodeId = "ext_w2", .privkey = kseq, .funder = treasury.address };
        HppliteNode *w2 = test_open_node(tpath("ext_w2.db"), l1b, &o2);
        if (!w2) { kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("open on the paid store"); }
        if (da_of(l1b, da, daHex) != 0 || console_bind(url2, cr, &treasury, kseq, da, out, sizeof out) != 0) { printf("(%s) ", out); why = "the console's binding at the paid store"; }
        if (!why) {
            hpplite_node_exec(w2, "CREATE TABLE t(x); INSERT INTO t VALUES(1)", NULL);
            if (hpplite_node_flush_batch(w2) >= 1) why = "an uncovered account should keep the batch pending";
        }
        if (!why) {
            const char *e = status_text(w2->db, "last_error");
            if (!strstr(e, "waiting for the funder") || strstr(e, "HPPLITE_STORE_CAP")) { printf("(%s) ", e); why = "the 402 should read as waiting for the funder, not a cap refusal"; }
        }
        if (!why && hpplite_store_spent(w2->store, NULL) != 0) why = "the node should pay nothing";
        hpplite_node_destroy(w2);
        hpplite_l1_disconnect(l1b);
        kill(pid, SIGTERM); waitpid(pid, NULL, 0);
        if (why) FAIL(why);
    }
    hpplite_crypto_free(cr);
    PASS();
}

/* the objects the store holds in the rollup's bucket (GET /bucket/<da>), -1 unknown */
static long long bucket_objects(const char *url, HppliteL1 *l1) {
    char c[43], d[43], cmd[300], out[2000] = "";
    const char *p;
    FILE *f;
    if (hpplite_l1_get_addresses(l1, c, d) != 0) return -1;
    snprintf(cmd, sizeof cmd, "curl -s -m 5 %s/bucket/%s", url, d[0] ? d : c);
    f = popen(cmd, "r");
    if (!f) return -1;
    (void)!fread(out, 1, sizeof out - 1, f);
    pclose(f);
    p = strstr(out, "\"objects\":");
    return p ? atoll(p + 10) : -1;
}

/* 6i. A snapshot the chain refused is reused at the retry (#237): the same height and root, so the same bytes; a
** refused attempt uploaded the whole image once, not again at every retry */
static void test_snapshot_reused_after_refusal(const char *url) {
    TEST("a snapshot made for an anchor the chain refused is reused when the retry anchors the same height and root (#237): no second upload");
    static const unsigned char kseq[32] = { [31] = 0x6b };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "reuse_w", .privkey = kseq, .snapshotMs = 1 };
    HppliteNode *w = test_open_node(tpath("reuse_w.db"), l1, &o);
    HppliteStore *rs = hpplite_store_open(url, NULL, 0);
    long long before, refused, after;
    uint64_t h = 0;
    char zIndex[64];
    if (!w || !rs) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (int i = 0; i < 3; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('three')", NULL); hpplite_node_flush_batch(w); }
    before = bucket_objects(url, l1);
    hpplite_l1_mock_set_fail_submit(l1, 1);
    if (hpplite_node_anchor(w) != 0) { hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the mock should refuse the anchor"); }
    refused = bucket_objects(url, l1);                    /* the image's chunk, its index and the manifest went up */
    hpplite_l1_mock_set_fail_submit(l1, 0);
    if (hpplite_node_anchor(w) != 3 || range_snapshot(l1, rs, 3, &h, zIndex) != 0 || h != 3) { printf("(%s) ", w->ctx->zLastError); hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the retry anchors 1-3 with a snapshot at 3"); }
    after = bucket_objects(url, l1);
    printf("(objects: %lld, after the refused anchor %lld, after the retry %lld) ", before, refused, after);
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_store_close(rs);
    hpplite_l1_disconnect(l1);
    if (before < 0 || refused <= before) FAIL("the refused anchor uploaded the snapshot and the manifest");
    if (after - refused > 1) FAIL("the retry should put at most its manifest: the snapshot at 3 is the one already there");   /* the same manifest bytes: the store holds them once */
    PASS();
}

/* anchorclose=off (#266): the close flushes what is pending to the store and anchors nothing;
** the anchor is the timer's (anchor=) or hpplite_anchor()'s. The next run finds the rows waiting */
static void test_no_anchor_at_close(const char *url) {
    TEST("anchorclose=off: the close puts the pending batch at the store and anchors nothing; the next run finds both waiting and anchors them on request; its close has nothing left (#266)");
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "noanchor_w", .noAnchorAtClose = 1 };
    HppliteNode *w = test_open_node(tpath("na_w.db"), l1, &o);
    uint64_t last = 0, total = 0;
    unsigned char latest[32];
    HppliteRange r;
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(v)", NULL);
    hpplite_node_exec(w, "INSERT INTO t VALUES(1)", NULL);
    if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("flush 1"); }
    hpplite_node_exec(w, "INSERT INTO t VALUES(2)", NULL);     /* pending at the close: the close puts it at the store */
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_l1_get_da_state(l1, &last, &total, latest);
    if (last != 0) { printf("(chain %llu) ", (unsigned long long)last); hpplite_l1_disconnect(l1); FAIL("the close should anchor nothing"); }
    w = test_open_node(tpath("na_w.db"), l1, &o);
    if (!w) { hpplite_l1_disconnect(l1); FAIL("reopen"); }
    {
        long long rows = scalar(w->ctx->bkDb, "SELECT count(*) FROM _hpplite_unanchored");
        if (rows != 2 || status_int(w->db, "height") != 3 || status_int(w->db, "anchored") != 0) {   /* height: the next to post */
            printf("(rows %lld, height %lld, anchored %lld) ", rows, (long long)status_int(w->db, "height"), (long long)status_int(w->db, "anchored"));
            hpplite_node_destroy(w); FAIL("both batches at the store and waiting for the chain after the restart");
        }
    }
    if (hpplite_node_anchor(w) != 2 || hpplite_l1_get_range(l1, 1, &r) != 0 || r.fromHeight != 1 || r.toHeight != 2) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("hpplite_anchor() anchors them as one range 1-2"); }
    hpplite_l1_range_clear(&r);
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_l1_get_da_state(l1, &last, &total, latest);
    hpplite_l1_disconnect(l1);
    if (last != 2) FAIL("the second close has nothing to anchor and sends nothing");
    PASS();
}

static void test_ranges_restart(const char *url) {
    TEST("ranges: a run that dies with batches at the store leaves rows for the chain; the next run anchors them before its own; a manifest with a swapped hash is refused");
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "ranges_rs" };
    HppliteNode *w = test_open_node(tpath("rs_w.db"), l1, &o);
    uint64_t last = 0, total = 0;
    unsigned char latest[32];
    HppliteRange r;
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(v)", NULL);
    hpplite_node_exec(w, "INSERT INTO t VALUES(1)", NULL);
    if (hpplite_node_flush_batch(w) < 1) { hpplite_node_destroy(w); FAIL("flush 1"); }
    hpplite_node_exec(w, "INSERT INTO t VALUES(2)", NULL);
    if (hpplite_node_flush_batch(w) < 1) { hpplite_node_destroy(w); FAIL("flush 2"); }
    if (scalar(w->ctx->bkDb, "SELECT count(*) FROM _hpplite_unanchored") != 2) { hpplite_node_destroy(w); FAIL("two rows wait for the chain"); }
    /* the process dies: no close, no anchor */
    hpplite_node_stop_timer(w);
    w->ownsL1 = 0;
    w->l1 = NULL;                                   /* the mock survives; the node is torn down without reaching the chain */
    hpplite_node_destroy(w);
    hpplite_l1_get_da_state(l1, &last, &total, latest);
    if (last != 0) { hpplite_l1_disconnect(l1); FAIL("nothing reached the chain"); }
    /* the next run: the rows are there, the anchor takes them with the new batch */
    w = test_open_node(tpath("rs_w.db"), l1, &o);
    if (!w) { hpplite_l1_disconnect(l1); FAIL("reopen"); }
    if (scalar(w->ctx->bkDb, "SELECT count(*) FROM _hpplite_unanchored") != 2 || status_int(w->db, "height") != 3) { printf("(rows %lld, height %lld) ", (long long)scalar(w->ctx->bkDb, "SELECT count(*) FROM _hpplite_unanchored"), (long long)status_int(w->db, "height")); hpplite_node_destroy(w); FAIL("the rows survived the restart, the height too"); }
    hpplite_node_exec(w, "INSERT INTO t VALUES(3)", NULL);
    if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("flush 3 after the restart"); }
    if (hpplite_node_anchor(w) != 3 || hpplite_l1_get_range(l1, 1, &r) != 0 || r.fromHeight != 1 || r.toHeight != 3) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("one range 1-3"); }
    hpplite_l1_range_clear(&r);
    if (scalar(w->ctx->bkDb, "SELECT count(*) FROM _hpplite_unanchored") != 0) { hpplite_node_destroy(w); FAIL("the rows are cleared once anchored"); }
    {
        /* a manifest that does not fold to the anchored chain hash: a range whose digest names other bytes */
        HppliteRange bad;
        char *tx;
        hpplite_node_exec(w, "INSERT INTO t VALUES(4)", NULL);
        if (hpplite_node_flush_batch(w) < 1) { hpplite_node_destroy(w); FAIL("flush 4"); }
        memset(&bad, 0, sizeof bad);
        bad.fromHeight = 4; bad.toHeight = 4;
        memset(bad.chainHashAfter, 0x11, 32); memset(bad.stateRoot, 0x22, 32); memset(bad.manifestDigest, 0x33, 32);
        tx = hpplite_l1_commit_range(l1, w->instanceId, &bad);     /* the mock takes what the sequencer signs, as the contract would */
        if (!tx) { hpplite_node_destroy(w); FAIL("the mock should take the range"); }
        sqlite3_free(tx);
        {
            TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .noSync = 1, .nodeId = "ranges_rs_r" };
            HppliteNode *rp = test_open_node(tpath("rs_r.db"), l1, &ro);
            int synced = rp ? hpplite_node_sync_from_l1(rp, 1) : -2;
            int rows = rp ? count_rows(rp->db, "t") : -1;
            char err[300];
            snprintf(err, sizeof err, "%s", rp ? status_text(rp->db, "last_error") : "");
            if (rp) { rp->l1 = NULL; hpplite_node_destroy(rp); }
            if (rows != 3 || synced != 3 || !strstr(err, "manifest")) { printf("(synced %d, rows %d, error '%s') ", synced, rows, err); hpplite_node_destroy(w); FAIL("the replica rebuilds 1-3 and refuses the range whose manifest the store does not hold"); }
        }
    }
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_l1_disconnect(l1);
    PASS();
}


/* 8. The timer anchors (#164): a node opened by URI (the way an application opens one) with a
** store and anchor= anchors on its own; nothing calls hpplite_anchor(). */
static void test_anchor_timer(const char *url) {
    TEST("ranges: a node opened by URI with store= and anchor=1s anchors from its timer, without hpplite_anchor()");
    char uri[700];
    sqlite3 *db;
    sqlite3_int64 anchored = -1;
    int i;
    snprintf(uri, sizeof uri, "file:%s?hpplite=on&rpc=mock&contract=0x0000000000000000000000000000000000000001"
             "&privkey=0x1111111111111111111111111111111111111111111111111111111111111111&store=%s&interval=500ms&anchor=1s&datadir=%s",
             tpath("tm_w.db"), url, test_dir());
    db = hpplite_open(uri);
    if (!db) FAIL("open by URI on the mock chain");
    sqlite3_exec(db, "CREATE TABLE t(v); INSERT INTO t VALUES(1)", NULL, NULL, NULL);
    if (scalar(db, "SELECT hpplite_flush()") < 1) { printf("(%s) ", status_text(db, "last_error")); sqlite3_close(db); FAIL("flush through the store"); }
    for (i = 0; i < 80 && anchored < 1; i++) { usleep(100000); anchored = status_int(db, "anchored"); }
    if (anchored != 1) { printf("(anchored %lld after 8 s, last_error '%s') ", (long long)anchored, status_text(db, "last_error")); sqlite3_close(db); FAIL("the timer should have anchored the batch within a few seconds"); }
    sqlite3_close(db);
    PASS();
}


/* #270: the timer's first-tick decision ('a previous run left rows: anchor them soon, else the cadence') must
** not count a batch this run posted in the same tick, and with anchorclose=off the rows the last run left wait
** for the cadence like everything else; with anchorclose on, a run that died before its close-anchor is still
** anchored soon */
static sqlite3_int64 wait_anchored(HppliteNode *w, int tenths) {
    sqlite3_int64 anchored = 0;
    for (int i = 0; i < tenths; i++) { usleep(100000); anchored = status_int(w->db, "anchored"); if (anchored > 0) break; }
    return anchored;
}
static void test_first_tick_anchor(const char *url) {
    TEST("the timer's first tick: a batch written before it is not anchored 'soon' (#270); with anchorclose=off a wake leaves the last run's rows to the cadence; with anchorclose on it anchors them soon");
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "firsttick_w", .intervalMs = 1000, .anchorMs = 60000, .noAnchorAtClose = 1 };
    HppliteNode *w = test_open_node(tpath("ft_w.db"), l1, &o);
    sqlite3_int64 anchored, height;
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(v); INSERT INTO t VALUES(1)", NULL);         /* before the first tick (1 s) */
    hpplite_node_start_timer(w);
    anchored = wait_anchored(w, 40);
    height = status_int(w->db, "height");
    if (height != 2) { printf("(height %lld, last_error '%s') ", (long long)height, status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("the first tick posts the batch to the store"); }
    if (anchored != 0) { hpplite_node_destroy(w); FAILF("a batch posted by the first tick was anchored at once (anchored %lld); the cadence is a minute", (long long)anchored); }
    w->ownsL1 = 0;
    hpplite_node_destroy(w);                                                             /* anchorclose=off: the row stays at the store */
    w = test_open_node(tpath("ft_w.db"), l1, &o);
    if (!w) { hpplite_l1_disconnect(l1); FAIL("reopen"); }
    if (status_int(w->db, "anchored") != 0) { hpplite_node_destroy(w); FAIL("nothing anchored across the close"); }
    hpplite_node_start_timer(w);
    anchored = wait_anchored(w, 40);
    if (anchored != 0) { hpplite_node_destroy(w); FAILF("with anchorclose=off the wake anchored what the last run left (anchored %lld); it should wait for the cadence", (long long)anchored); }
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    o.noAnchorAtClose = 0;                                                               /* anchorclose on: a run that never anchored left rows; they are anchored soon */
    w = test_open_node(tpath("ft_w.db"), l1, &o);
    if (!w) { hpplite_l1_disconnect(l1); FAIL("reopen with anchorclose on"); }
    hpplite_node_start_timer(w);
    anchored = wait_anchored(w, 60);
    if (anchored != 1) { printf("(anchored %lld after 6 s, last_error '%s') ", (long long)anchored, status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("with anchorclose on, the rows a previous run left should be anchored soon"); }
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_l1_disconnect(l1);
    PASS();
}

/* 8b. The anchor's deadline counts from the last anchor on chain, across runs (somaro#31, #84): a sequencer
** restarted more often than its anchor= (a deploy, a reboot, a new build) must not reset the clock and never
** anchor. Red before: every run started a fresh anchor= from its own start, so the second run below waited
** another 200 s although the last anchor was 210 s ago. */
static void test_anchor_deadline_across_runs(const char *url) {
    TEST("the anchor's deadline counts from the last anchor on chain, not from the run's start: a run restarted past it anchors soon after open");
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "deadline_w", .intervalMs = 1000, .anchorMs = 200000, .noAnchorAtClose = 1 };
    HppliteNode *w = test_open_node(tpath("dl_w.db"), l1, &o);
    sqlite3_int64 anchored;
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(v); INSERT INTO t VALUES(1)", NULL);
    if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("the batch to the store"); }
    w->ownsL1 = 0;
    hpplite_node_destroy(w);                                    /* anchorclose=off: the row waits for the cadence */
    hpplite_l1_mock_advance_time(l1, 210);                      /* the chain's last anchor (the rollup's start) is 210 s back */
    w = test_open_node(tpath("dl_w.db"), l1, &o);
    if (!w) { hpplite_l1_disconnect(l1); FAIL("reopen"); }
    hpplite_node_start_timer(w);
    anchored = wait_anchored(w, 80);
    printf("(a run opened 210 s after the last anchor, anchor=200s: anchored %lld within 8 s) ", (long long)anchored);
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_l1_disconnect(l1);
    if (anchored != 1) FAIL("the deadline was past at open: the run should anchor soon, not 200 s after its own start");
    PASS();
}

/* 8c. ... and idle: at a deadline with nothing new nothing is sent, however long (an idle app costs no relay call a
** day), and the deadline stays armed, so the next batch is anchored at once, not a whole anchor= after the idle
** deadline (somaro on #308). Red before: an empty deadline set the next one anchor= later */
static double mono_s(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static void test_anchor_idle_deadline(const char *url) {
    TEST("an idle deadline sends nothing and stays armed: the next batch is anchored at the next tick, not anchor= later");
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "idle_anchor_w", .intervalMs = 300, .anchorMs = 6000, .noAnchorAtClose = 1 };
    HppliteNode *w = test_open_node(tpath("ia_w.db"), l1, &o);
    char tx1[80], tx2[80];
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(v); INSERT INTO t VALUES(1)", NULL);
    hpplite_node_start_timer(w);
    sqlite3_int64 anchored = wait_anchored(w, 120);              /* the first deadline: anchor= from the rollup's start */
    snprintf(tx1, sizeof tx1, "%s", status_text(w->db, "last_anchor_tx"));
    if (anchored < 1) { hpplite_node_destroy(w); FAIL("the first anchor"); }
    usleep(13 * 1000 * 1000);                                      /* two idle deadlines, nothing written */
    snprintf(tx2, sizeof tx2, "%s", status_text(w->db, "last_anchor_tx"));
    int idleSent = strcmp(tx1, tx2) != 0;
    hpplite_node_exec(w, "INSERT INTO t VALUES(2)", NULL);
    sqlite3_int64 h0 = status_int(w->db, "anchored");
    double t0 = mono_s();
    sqlite3_int64 a = h0;
    for (int i = 0; i < 50 && a <= h0; i++) { usleep(100000); a = status_int(w->db, "anchored"); }
    double took = mono_s() - t0;
    printf("(idle deadlines sent %s; the next batch anchored in %.1f s, anchored %lld -> %lld) ", idleSent ? "an anchor" : "nothing", took, (long long)h0, (long long)a);
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_l1_disconnect(l1);
    if (idleSent) FAIL("an idle deadline should send nothing");
    if (a <= h0 || took > 3.0) FAIL("the next batch after an idle deadline should be anchored at once (within 3 s), not anchor= later");
    PASS();
}

/* 9. Named entries (#165): a batch under <da>-<height> with the sequencer's signature; the first
** signer holds a rollup's names at the pin service; a reader recovers the signer. */
static void test_named(const char *url) {
    TEST("named entries: a signed batch under <da>-<height> is the write (no content put first), read back with its signature and by its CID; another key is refused for that rollup, a bad signature too");
    static const unsigned char k1[32] = { [31] = 0x11 }, k2[32] = { [31] = 0x22 };
    unsigned char da[20], da2[20], inst[32], me1[20], me2[20], who[20];
    uint8_t sig[65], sig2[65], got[65], bad[65];
    const uint8_t data[] = "a batch under its name";
    size_t n = 0;
    uint8_t *back;
    HppliteStore *s1 = hpplite_store_open(url, k1, 0), *s2 = hpplite_store_open(url, k2, 0);
    memset(da, 0xda, 20); memset(da2, 0xdb, 20); memset(inst, 0x1e, 32);
    if (!s1 || !s2) FAIL("open with keys");
    if (hpplite_store_sign_batch(s1, da, 181228, inst, 7, data, sizeof data, sig) != 0) FAIL("sign");
    hpplite_store_set_bucket(s1, da, 0);
    hpplite_store_set_bucket(s2, da, 0);
    if (hpplite_store_put_named(s1, "dadadadadadadadadadadadadadadadadadadada-7", inst, data, sizeof data, sig) != 0) { printf("(%s) ", hpplite_store_error(s1)); FAIL("put named"); }
    back = hpplite_store_get_named(s1, "dadadadadadadadadadadadadadadadadadadada-7", &n, got, NULL);
    if (!back || n != sizeof data || memcmp(back, data, n) != 0 || memcmp(got, sig, 65) != 0) { printf("(%s) ", hpplite_store_error(s1)); free(back); FAIL("get named: the bytes and the signature"); }
    free(back);
    {
        /* the name's bytes are content too: read by their CID */
        unsigned char sh[32];
        char cid[64];
        hpplite_store_sha256(data, sizeof data, sh);
        hpplite_store_cid_from_sha256(sh, cid);
        back = hpplite_store_get(s1, cid, &n);
        if (!back || n != sizeof data || memcmp(back, data, n) != 0) { free(back); FAIL("a name's bytes by their CID"); }
        free(back);
    }
    if (hpplite_store_batch_signer(da, 181228, inst, 7, data, sizeof data, sig, me1) != 0) FAIL("the signer recovers");
    {
        /* and the service refuses a signature made for another chain: its domain is the chain it serves */
        uint8_t other[65];
        if (hpplite_store_sign_batch(s1, da, 31337, inst, 7, data, sizeof data, other) != 0 || hpplite_store_put_named(s1, "dadadadadadadadadadadadadadadadadadadada-70", inst, data, sizeof data, other) == 0) FAIL("a signature for another chain must be refused");
    }
    if (hpplite_store_sign_batch(s2, da, 181228, inst, 8, data, sizeof data, sig2) != 0 || hpplite_store_batch_signer(da, 181228, inst, 8, data, sizeof data, sig2, me2) != 0) FAIL("sign with the second key");
    if (memcmp(me1, me2, 20) == 0) FAIL("two keys, two signers");
    /* the second key on the first rollup's names: refused; on its own rollup: taken */
    if (hpplite_store_put_named(s2, "dadadadadadadadadadadadadadadadadadadada-8", inst, data, sizeof data, sig2) == 0) { FAIL("another signer must be refused for a rollup whose bucket is held"); }
    printf("(another key: %s) ", hpplite_store_error(s2));
    hpplite_store_set_bucket(s2, da2, 0);
    if (hpplite_store_sign_batch(s2, da2, 181228, inst, 1, data, sizeof data, sig2) != 0 || hpplite_store_put_named(s2, "dbdbdbdbdbdbdbdbdbdbdbdbdbdbdbdbdbdbdbdb-1", inst, data, sizeof data, sig2) != 0) { printf("(%s) ", hpplite_store_error(s2)); FAIL("the second key on its own rollup"); }
    memcpy(bad, sig, 65); bad[10] ^= 1;
    if (hpplite_store_put_named(s1, "dadadadadadadadadadadadadadadadadadadada-9", inst, data, sizeof data, bad) == 0) FAIL("a signature that does not recover to the holder must be refused");
    if (hpplite_store_batch_signer(da, 181228, inst, 7, data, sizeof data, bad, who) == 0 && memcmp(who, me1, 20) == 0) FAIL("a changed signature must not recover to the signer");
    if (hpplite_store_get_named(s1, "dadadadadadadadadadadadadadadadadadadada-9", &n, got, NULL) != NULL) FAIL("nothing under a refused name");
    if (hpplite_store_get_named(s1, "not a name", &n, got, NULL) != NULL) FAIL("a malformed name is refused by the client");
    hpplite_store_close(s1); hpplite_store_close(s2);
    PASS();
}


/* 10. Recovery (#167): a sequencer that dies with batches at the store and none anchored; another
** with the same key on a fresh file reads them by name, applies them, anchors them; nothing lost. */
static void test_recovery(const char *url) {
    TEST("recovery: the sequencer dies with three batches at the store, none anchored; a new one on a fresh file with the same key recovers them by name, anchors them, a replica sees all of it");
    static const unsigned char kseq[32] = { [31] = 0x79 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "rec_a", .privkey = kseq };
    HppliteNode *w = test_open_node(tpath("rec_a.db"), l1, &o), *w2;
    uint64_t last = 0, total = 0;
    unsigned char latest[32];
    int i;
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 3; i++) {
        char sql[80];
        snprintf(sql, sizeof sql, "INSERT INTO t(v) VALUES('before the crash %d')", i);
        hpplite_node_exec(w, sql, NULL);
        if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("a flush"); }
    }
    /* the machine is gone: no close, no anchor, the file with it */
    hpplite_node_stop_timer(w);
    w->ownsL1 = 0;
    w->l1 = NULL;
    hpplite_node_destroy(w);
    hpplite_l1_get_da_state(l1, &last, &total, latest);
    if (last != 0) { hpplite_l1_disconnect(l1); FAIL("nothing reached the chain"); }
    hpplite_l1_mock_advance_time(l1, 400);                        /* the dead one's lease runs out */
    {
        TestNodeOpts o2 = { .storeUrl = url, .nodeId = "rec_b", .privkey = kseq };
        w2 = test_open_node(tpath("rec_b.db"), l1, &o2);
    }
    if (!w2) { hpplite_l1_disconnect(l1); FAIL("open the successor"); }
    if (status_int(w2->db, "height") != 4 || count_rows(w2->db, "t") != 3 || scalar(w2->ctx->bkDb, "SELECT count(*) FROM _hpplite_unanchored") != 3) {
        printf("(height %lld, rows %d, unanchored %lld, last_error '%s') ", (long long)status_int(w2->db, "height"), count_rows(w2->db, "t"),
               (long long)scalar(w2->ctx->bkDb, "SELECT count(*) FROM _hpplite_unanchored"), status_text(w2->db, "last_error"));
        w2->ownsL1 = 0; hpplite_node_destroy(w2); hpplite_l1_disconnect(l1); FAIL("the successor should hold the three batches the store had");
    }
    hpplite_node_exec(w2, "INSERT INTO t(v) VALUES('after')", NULL);
    if (hpplite_node_flush_batch(w2) < 1 || hpplite_node_anchor(w2) != 4) {
        printf("(%s) ", status_text(w2->db, "last_error")); w2->ownsL1 = 0; hpplite_node_destroy(w2); hpplite_l1_disconnect(l1); FAIL("its own batch, then one anchor 1-4");
    }
    {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "rec_r", .privkey = kseq };
        HppliteNode *r = test_open_node(tpath("rec_r.db"), l1, &ro);
        int rows = r ? count_rows(r->db, "t") : -1, same = r ? same_root(w2, r) : 0;
        if (r) { r->l1 = NULL; hpplite_node_destroy(r); }
        if (rows != 4 || !same) { printf("(replica rows %d, same root %d) ", rows, same); w2->ownsL1 = 0; hpplite_node_destroy(w2); hpplite_l1_disconnect(l1); FAIL("a replica sees the recovered batches and the new one"); }
    }
    w2->ownsL1 = 0;
    hpplite_node_destroy(w2);
    hpplite_l1_disconnect(l1);
    PASS();
}

/* 10b. adopt=on at a store (#380): the lost sequencer's batches are at the store, none anchored; the successor's file
** is a restored copy with the app on it, and the app commits before the history is read. The store's batches are
** walked and kept for the anchor, none written to the file; the file goes whole as the next height, the app's
** commit after it; a verifier from height 1 arrives at the file */
static void test_recovery_adopt(const char *url) {
    TEST("adopt=on at a store: three batches at the store, none anchored; a restored file with a commit of the app's waiting: the batches are walked and kept for the anchor, the file goes whole as height 4, a verifier from height 1 equals it");
    static const unsigned char kseq[32] = { [31] = 0x7a };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "ad_a", .privkey = kseq };
    HppliteNode *w = test_open_node(tpath("ad_a.db"), l1, &o), *w2;
    sqlite3 *app = NULL;
    int i, seen, mine, old;
    long long height, unanchored;
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 3; i++) {
        char sql[80];
        snprintf(sql, sizeof sql, "INSERT INTO t(v) VALUES('the lost host %d')", i);
        hpplite_node_exec(w, sql, NULL);
        if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("a flush"); }
    }
    hpplite_node_stop_timer(w);                                   /* the machine is gone: no close, no anchor */
    w->ownsL1 = 0;
    w->l1 = NULL;
    hpplite_node_destroy(w);
    hpplite_l1_mock_advance_time(l1, 400);                        /* the dead one's lease runs out */
    if (sqlite3_open(tpath("ad_b.db"), &app) != SQLITE_OK) { hpplite_l1_disconnect(l1); FAIL("the app's open"); }
    sqlite3_busy_timeout(app, 5000);
    exec_sql(app, "PRAGMA journal_mode=WAL; CREATE TABLE mine(v TEXT); INSERT INTO mine VALUES('restored')");
    {
        TestNodeOpts o2 = { .storeUrl = url, .nodeId = "ad_b", .privkey = kseq, .adopt = 1, .noSync = 1 };
        w2 = test_open_node(tpath("ad_b.db"), l1, &o2);
    }
    if (!w2) { sqlite3_close(app); hpplite_l1_disconnect(l1); FAIL("open the successor"); }
    exec_sql(app, "INSERT INTO mine VALUES('while the history is read')");
    seen = hpplite_node_pending_count(w2);                        /* the app's commit is captured, and waits */
    hpplite_node_sync_from_l1(w2, 1);
    height = status_int(w2->db, "height");
    unanchored = scalar(w2->ctx->bkDb, "SELECT count(*) FROM _hpplite_unanchored");
    mine = count_rows(w2->db, "mine"); old = count_rows(w2->db, "t");
    printf("(the app's commit captured %d; after the sync: height %lld, unanchored %lld, mine %d, the history's table %d) ", seen, height, unanchored, mine, old);
    if (seen < 1 || height != 4 || unanchored != 3 || mine != 2 || old != -1) {
        printf("(last_error '%s') ", status_text(w2->db, "last_error"));
        sqlite3_close(app); w2->ownsL1 = 0; hpplite_node_destroy(w2); hpplite_l1_disconnect(l1); FAIL("the successor should walk the store's three batches and leave its file");
    }
    if (hpplite_node_flush_batch(w2) < 4 || hpplite_node_anchor(w2) < 4) {
        printf("(%s) ", status_text(w2->db, "last_error")); sqlite3_close(app); w2->ownsL1 = 0; hpplite_node_destroy(w2); hpplite_l1_disconnect(l1); FAIL("the file as the next height, then one anchor over all of it");
    }
    {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "ad_r", .privkey = kseq };
        HppliteNode *r = test_open_node(tpath("ad_r.db"), l1, &ro);
        int rows = r ? count_rows(r->db, "mine") : -1, rold = r ? count_rows(r->db, "t") : 0, same = r ? same_root(w2, r) : 0;
        long long mism = r ? status_int(r->db, "root_mismatches") : -1;
        if (r) { r->l1 = NULL; hpplite_node_destroy(r); }
        printf("(verifier: mine %d, the history's table %d, same root %d, mismatches %lld) ", rows, rold, same, mism);
        if (rows != 2 || rold != -1 || !same || mism != 0) { sqlite3_close(app); w2->ownsL1 = 0; hpplite_node_destroy(w2); hpplite_l1_disconnect(l1); FAIL("a verifier from height 1 arrives at the adopted file"); }
    }
    sqlite3_close(app);
    w2->ownsL1 = 0;
    hpplite_node_destroy(w2);
    hpplite_l1_disconnect(l1);
    PASS();
}

/* 10c. Recovery with the store down at the successor's open (#382): the batches at the store, none anchored, are not
** there to read, and a store that does not answer was taken for a store with no names - the successor went on at the
** anchored height and its first batch took the name of the lost host's first. The walk is owed: the successor is not
** synced, posts nothing (not to the chain as a fallback either), and recovers them once the store answers. Where the
** application committed to its file meanwhile, neither is written over: nothing is posted, and it says so */
static HppliteL1 *lost_host(const char *url, const unsigned char *key, const char *id, const char *file) {
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = id, .privkey = key };
    HppliteNode *w = test_open_node(tpath(file), l1, &o);
    int i;
    if (!w) { hpplite_l1_disconnect(l1); return NULL; }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 3; i++) {
        char sql[80];
        snprintf(sql, sizeof sql, "INSERT INTO t(v) VALUES('the lost host %d')", i);
        hpplite_node_exec(w, sql, NULL);
        if (hpplite_node_flush_batch(w) < 1) { hpplite_node_destroy(w); return NULL; }
    }
    hpplite_node_stop_timer(w);                                   /* the machine is gone: no close, no anchor */
    w->ownsL1 = 0; w->l1 = NULL;
    hpplite_node_destroy(w);
    hpplite_l1_mock_advance_time(l1, 400);
    return l1;
}
static int replica_rows(HppliteL1 *l1, const char *url, const unsigned char *key, const char *id, const char *file, const char *table) {
    TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = id, .privkey = key };
    HppliteNode *r = test_open_node(tpath(file), l1, &ro);
    int rows = r ? count_rows(r->db, table) : -2;
    if (r) { r->l1 = NULL; hpplite_node_destroy(r); }
    return rows;
}
static void test_recovery_store_down(const char *dir) {
    TEST("recovery with the store down at the successor's open (#382): three batches at the store, none anchored; the successor is not synced and posts nothing; the store back, it recovers them, then posts its own; with a commit of the app's made meanwhile nothing is posted and the lost host's batches stay");
    int port = test_free_port();
    char url[64], storeDir[600];
    pid_t pid;
    static const unsigned char k1[32] = { [31] = 0x7b }, k2[32] = { [31] = 0x7c };
    HppliteL1 *l1, *l2;
    TestNodeOpts o;
    HppliteNode *w2, *w3;
    int rows1, rows2, rowsU, rows3, rowsA, s0, s1, s3;
    long long h0, h1, h3;
    uint64_t f0, f1, f2, f3, f4, f5, last = 0, total = 0;
    unsigned char latest[32];
    char e0[400], e3[400];
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/rd_pins", test_dir());
    pid = start_store_at(dir, port, storeDir, 0, 0);
    if (pid < 0) FAIL("the test's store did not start");
    l1 = lost_host(url, k1, "rd_a", "rd_a.db");
    l2 = lost_host(url, k2, "rd_c", "rd_c.db");
    if (!l1 || !l2) { kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("the lost hosts' batches"); }
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);                    /* the store does not answer */
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "rd_b"; o.privkey = k1;          /* the chain can carry a batch the store does not take: not these */
    w2 = test_open_node(tpath("rd_b.db"), l1, &o);
    o.nodeId = "rd_d"; o.privkey = k2;
    w3 = test_open_node(tpath("rd_d.db"), l2, &o);
    if (!w2 || !w3) FAIL("open the successors");
    h0 = status_int(w2->db, "height"); s0 = (int)status_int(w2->db, "synced");
    snprintf(e0, sizeof e0, "%s", status_text(w2->db, "last_error"));
    f0 = hpplite_node_flush_batch(w2);
    hpplite_node_exec(w3, "CREATE TABLE u(v)", NULL);             /* the second successor's app writes while the store is away */
    f3 = hpplite_node_flush_batch(w3);
    hpplite_l1_get_da_state(l2, &last, &total, latest);
    pid = start_store_at(dir, port, storeDir, 0, 0);
    if (pid < 0) FAIL("the test's store did not start again");
    /* the first successor: nothing of its own meanwhile; the batches are recovered, then its own goes after them */
    f1 = hpplite_node_flush_batch(w2);
    h1 = status_int(w2->db, "height"); s1 = (int)status_int(w2->db, "synced"); rows1 = count_rows(w2->db, "t");
    hpplite_node_exec(w2, "CREATE TABLE u(v)", NULL);
    f2 = hpplite_node_flush_batch(w2);
    hpplite_node_anchor(w2);
    rows2 = replica_rows(l1, url, k1, "rd_r", "rd_r.db", "t");
    rowsU = replica_rows(l1, url, k1, "rd_r2", "rd_r2.db", "u");
    printf("(store down: height %lld, synced %d, '%s', flush %llu; store back: flush %llu, height %lld, synced %d, rows %d, its own at %llu; a replica: rows %d, u %d) ",
           h0, s0, e0, (unsigned long long)f0, (unsigned long long)f1, h1, s1, rows1, (unsigned long long)f2, rows2, rowsU);
    /* the second: its file has a commit of its own and not the store's batches */
    f4 = hpplite_node_flush_batch(w3);
    h3 = status_int(w3->db, "height"); s3 = (int)status_int(w3->db, "synced");
    snprintf(e3, sizeof e3, "%s", status_text(w3->db, "last_error"));
    rows3 = replica_rows(l2, url, k2, "rd_r3", "rd_r3.db", "t");
    /* ...and what it says to do works: the same file with adopt=on goes whole after the lost host's three */
    w3->ownsL1 = 0; hpplite_node_destroy(w3);
    o.adopt = 1;
    w3 = test_open_node(tpath("rd_d.db"), l2, &o);
    f5 = w3 ? hpplite_node_flush_batch(w3) : 0;
    if (w3) hpplite_node_anchor(w3);
    rowsA = replica_rows(l2, url, k2, "rd_r4", "rd_r4.db", "u");
    printf("(with a commit meanwhile: flush %llu with the store down, the chain's batches %llu; store back: flush %llu, height %lld, synced %d, '%s'; a replica: the lost host's rows %d; with adopt=on the file at %llu, a replica's u %d) ",
           (unsigned long long)f3, (unsigned long long)total, (unsigned long long)f4, h3, s3, e3, rows3, (unsigned long long)f5, rowsA);
    w2->ownsL1 = 0; hpplite_node_destroy(w2);
    if (w3) { w3->ownsL1 = 0; hpplite_node_destroy(w3); }
    hpplite_l1_disconnect(l1);
    hpplite_l1_disconnect(l2);
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    if (s0 != 0 || !strstr(e0, "past the anchor are not read")) FAIL("the successor says it is synced with the store's batches not read");
    if (f0 != 0 || h1 != 4 || rows1 != 3 || s1 != 1) FAIL("the store back, the lost host's three batches are not recovered");
    if (f2 != 4) FAIL("the successor's own batch does not go after the recovered ones");
    if (rows2 != 3 || rowsU != 0) FAIL("a replica does not arrive at the lost host's rows and the successor's table");
    if (f3 != 0 || total != 0) FAIL("a batch was posted while the store's batches were not read");
    if (f4 != 0 || h3 != 1 || s3 != 0 || !strstr(e3, "commits of its own")) FAIL("with a commit of its own the successor posted, or did not say why it does not");
    if (rows3 != 3) FAIL("the lost host's batches at the store were written over");
    if (f5 != 4 || rowsA != 0) FAIL("the file is not adopted after the lost host's batches, as the line says it can be");
    PASS();
}

/* 10d. Recovery onto a file the application holds (#387): the store gives the batch past this file's height and its
** pages cannot be written while another connection has the file in WAL. Taken for the end of the names, the node said
** "synced" and its next batch took the name. It is owed, as a store that did not answer is: not synced, nothing posted,
** asked again, recovered once the file is free */
static void test_recovery_file_held(const char *url) {
    TEST("recovery onto a file the application holds (#387): a host with its bookkeeping at height 4, two batches past it at the store; held in WAL it is not synced and posts nothing; the file free, it recovers them, then posts its own");
    static const unsigned char k[32] = { [31] = 0x7d };
    HppliteL1 *l1 = lost_host(url, k, "rh_a", "rh_a.db");
    TestNodeOpts o = { .storeUrl = url, .nodeId = "rh_b", .privkey = k }, oa = { .storeUrl = url, .nodeId = "rh_a", .privkey = k };
    HppliteNode *b, *a;
    sqlite3 *app = NULL;
    long long hb, h0, h1;
    int s0, s1, rows1, rowsR, i;
    uint64_t f0, f1, f2;
    char e0[400], e1[400];
    if (!l1) FAIL("the first host's batches");
    /* the second host: the first's three batches recovered, a clean stop; its file and bookkeeping are at height 4 */
    b = test_open_node(tpath("rh_b.db"), l1, &o);
    if (!b) { hpplite_l1_disconnect(l1); FAIL("open the second host"); }
    hb = status_int(b->db, "height");
    b->ownsL1 = 0; hpplite_node_destroy(b);
    hpplite_l1_mock_advance_time(l1, 400);
    /* the first host again: two more batches to the store, and gone */
    a = test_open_node(tpath("rh_a.db"), l1, &oa);
    if (!a) { hpplite_l1_disconnect(l1); FAIL("open the first host again"); }
    for (i = 0; i < 2; i++) {
        hpplite_node_exec(a, "INSERT INTO t(v) VALUES('the lost host, later')", NULL);
        if (hpplite_node_flush_batch(a) < 1) { printf("(%s) ", status_text(a->db, "last_error")); hpplite_node_destroy(a); FAIL("the first host's later batches"); }
    }
    hpplite_node_stop_timer(a);
    a->ownsL1 = 0; a->l1 = NULL;
    hpplite_node_destroy(a);
    hpplite_l1_mock_advance_time(l1, 400);
    /* the second host's application is up before its sequencer */
    sqlite3_open(tpath("rh_b.db"), &app);
    sqlite3_exec(app, "PRAGMA journal_mode=WAL; SELECT count(*) FROM t", NULL, NULL, NULL);
    b = test_open_node(tpath("rh_b.db"), l1, &o);
    if (!b) { sqlite3_close(app); hpplite_l1_disconnect(l1); FAIL("open the second host on the held file"); }
    h0 = status_int(b->db, "height"); s0 = (int)status_int(b->db, "synced");
    snprintf(e0, sizeof e0, "%s", status_text(b->db, "last_error"));
    f0 = hpplite_node_flush_batch(b);
    sqlite3_close(app);
    f1 = hpplite_node_flush_batch(b);
    h1 = status_int(b->db, "height"); s1 = (int)status_int(b->db, "synced"); rows1 = count_rows(b->db, "t");
    snprintf(e1, sizeof e1, "%s", status_text(b->db, "last_error"));
    hpplite_node_exec(b, "INSERT INTO t(v) VALUES('the second host')", NULL);
    f2 = hpplite_node_flush_batch(b);
    hpplite_node_anchor(b);
    rowsR = replica_rows(l1, url, k, "rh_r", "rh_r.db", "t");
    printf("(the second host at %lld; held: height %lld, synced %d, '%s', flush %llu; free: flush %llu, height %lld, synced %d, '%s', rows %d, its own at %llu; a replica: rows %d) ",
           hb, h0, s0, e0, (unsigned long long)f0, (unsigned long long)f1, h1, s1, e1, rows1, (unsigned long long)f2, rowsR);
    b->ownsL1 = 0; hpplite_node_destroy(b);
    hpplite_l1_disconnect(l1);
    if (hb != 4) FAIL("the second host did not recover the first three batches");
    if (s0 != 0 || !strstr(e0, "past the anchor are not read")) FAIL("the host says it is synced with the store's batch not applied");
    if (f0 != 0 || h1 != 6 || s1 != 1 || rows1 != 5) FAIL("the file free, the two batches are not recovered");
    if (e1[0]) FAIL("recovered, the node still says why it was not");
    if (f2 != 6) FAIL("the host's own batch does not go after the recovered ones");
    if (rowsR != 6) FAIL("a replica does not arrive at the lost host's rows and the second host's");
    PASS();
}

/* 10e. The sequencer dies after its batch reached the store and before its bookkeeping has it; the application, whose
** connection never closes, commits meanwhile; the sequencer starts again (#388). With commits pending the store's
** names were not read, and the batch was made again - from the last posted image, with the application's commits - and
** put under the same name: the sequencer's file and a new replica agree, and a replica that had read the first one
** under that name is on bytes the history no longer has. The sidecar knows the batch (the in-flight mark, written
** before the post): it is taken as posted, as one found on the chain is, and what the file holds past it follows */
/* A sequencer on the file commits a row and dies with its batch at the store, before its bookkeeping has it */
static int dies_after_post(HppliteL1 *l1, const char *url, const unsigned char *k, const char *id, const char *file, const char *sql) {
    pid_t pid;
    int st = 0;
    fflush(stdout);
    pid = fork();
    if (pid == 0) {
        TestNodeOpts oc = { .storeUrl = url, .nodeId = id, .privkey = k };
        HppliteNode *c = test_open_node(tpath(file), l1, &oc);
        if (!c) _exit(2);
        hpplite_node_exec(c, sql, NULL);
        setenv("HPPLITE_TEST_CRASH_AT", "after_submit", 1);
        hpplite_node_flush_batch(c);
        _exit(3);
    }
    waitpid(pid, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 137) return 1;
    printf("(the child on %s: %d) ", file, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    return 0;
}
/* The file and what is beside it - the WAL, the seed, the sidecar - under another name */
static void copy_beside(const char *from, const char *to) {
    static const char *sfx[] = { "", "-wal", "-hpplite", "-hpplite.db", "-hpplite.db-wal" };
    size_t i, n;
    for (i = 0; i < sizeof sfx / sizeof sfx[0]; i++) {
        char a[700], b[700], buf[8192];
        FILE *in, *out;
        snprintf(a, sizeof a, "%s%s", tpath(from), sfx[i]);
        snprintf(b, sizeof b, "%s%s", tpath(to), sfx[i]);
        if (!(in = fopen(a, "rb"))) continue;
        out = fopen(b, "wb");
        while (out && (n = fread(buf, 1, sizeof buf, in)) > 0) fwrite(buf, 1, n, out);
        if (out) fclose(out);
        fclose(in);
    }
}
/* ...and where the name is another batch by then - a second host with the first's bookkeeping posted its own - it
** is not taken and not written over (#382's line): the file has the commit it left in flight, the history another */
static int restart_other_batch(const char *url) {
    unsigned char k[32] = {0};
    HppliteL1 *l1;
    TestNodeOpts o = { .storeUrl = url, .nodeId = "rs_d", .privkey = k }, ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "rs_d_r", .privkey = k };
    HppliteNode *a, *r;
    int s0, rows = -2, other = -2;
    uint64_t f0;
    char e0[500];
    k[31] = 0x94;
    l1 = lost_host(url, k, "rs_d", "rs_d.db");
    if (!l1) return 0;
    copy_beside("rs_d.db", "rs_d2.db");
    if (!dies_after_post(l1, url, k, "rs_d", "rs_d.db", "INSERT INTO t(v) VALUES('in flight')")
        || !dies_after_post(l1, url, k, "rs_d", "rs_d2.db", "INSERT INTO t(v) VALUES('the other host')")) { hpplite_l1_disconnect(l1); return 0; }
    hpplite_l1_mock_advance_time(l1, 400);
    a = test_open_node(tpath("rs_d.db"), l1, &o);
    if (!a) { hpplite_l1_disconnect(l1); return 0; }
    f0 = hpplite_node_flush_batch(a);
    s0 = (int)status_int(a->db, "synced");
    snprintf(e0, sizeof e0, "%s", status_text(a->db, "last_error"));
    hpplite_node_stop_timer(a);
    a->ownsL1 = 0; a->l1 = NULL; hpplite_node_destroy(a);
    r = test_open_node(tpath("rs_d_r.db"), l1, &ro);
    if (r) {
        rows = count_rows(r->db, "t");
        other = (int)scalar(r->db, "SELECT count(*) FROM t WHERE v = 'the other host'");
        r->l1 = NULL; hpplite_node_destroy(r);
    }
    printf("(another batch under the name: flush %llu, synced %d, '%s'; a replica: rows %d, the other host's %d) ", (unsigned long long)f0, s0, e0, rows, other);
    hpplite_l1_disconnect(l1);
    return f0 == 0 && s0 == 0 && strstr(e0, "the store holds batch 4 past the anchor") && strstr(e0, "adopt=on") && rows == 4 && other == 1;
}
/* A stop and the snapshots (#391): a verifier with a stop (hpplite-verify --to/--at) read from batch 1 - or, pruned,
** from the oldest snapshot kept - however far back the stop: a rebuild to a point one day back replayed the whole
** history. With a stop it begins at the newest snapshot at or before it: its root is the one the chain anchored at
** its height, as for the oldest. Found by the anchors' manifests, each naming the latest snapshot of its time. */
static int stop_case(const char *url, HppliteL1 *l1, const unsigned char *key, const char *id, uint64_t to, uint64_t atMs, int *pRows, long long *pSnap) {
    TestNodeOpts vo = { .storeUrl = url, .verifyOnly = 1, .nodeId = id, .privkey = key, .syncTo = to, .syncAtMs = atMs };
    char file[64];
    HppliteNode *v;
    long long height;
    snprintf(file, sizeof file, "%s.db", id);
    v = test_open_node(tpath(file), l1, &vo);
    if (!v) { *pRows = -2; *pSnap = -2; return -1; }
    *pRows = count_rows(v->db, "t");
    *pSnap = status_int(v->db, "snapshot_height");
    height = status_int(v->db, "height");
    v->l1 = NULL;
    hpplite_node_destroy(v);
    return (int)height;
}
static void test_stop_nearest_snapshot(const char *url) {
    TEST("a stop begins at the newest snapshot at or before it (#391): snapshots at 3, 5, 7 and 8; a verifier to 6 from the one at 5, to 5 from the one at 5, to 4 from the one at 3, to 2 from batch 1, to a time between the anchors at 5 and 7 from the one at 5; without a stop from batch 1");
    static const unsigned char kseq[32] = { [31] = 0x7d };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "ns_w", .privkey = kseq, .snapshotMs = 1 };
    HppliteNode *w = test_open_node(tpath("ns_w.db"), l1, &o);
    struct timeval tv;
    uint64_t tMid;
    int i, rows[6], h[6], bad = 0;
    long long snap[6];
    static const int wantRows[6] = { 6, 5, 4, 2, 5, 8 }, wantSnap[6] = { 5, 5, 3, 0, 5, 0 };
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 3; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('one of the first three')", NULL); hpplite_node_flush_batch(w); }
    if (hpplite_node_anchor(w) != 3) { hpplite_node_destroy(w); FAIL("the anchor 1-3"); }
    sleep(2);                                     /* a snapshot's age is counted in whole seconds: each anchor here is to make one */
    for (i = 0; i < 2; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('four and five')", NULL); hpplite_node_flush_batch(w); }
    if (hpplite_node_anchor(w) != 5) { hpplite_node_destroy(w); FAIL("the anchor 4-5"); }
    sleep(2); gettimeofday(&tv, NULL); tMid = (uint64_t)tv.tv_sec * 1000 + (uint64_t)tv.tv_usec / 1000; sleep(2);
    for (i = 0; i < 2; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('six and seven')", NULL); hpplite_node_flush_batch(w); }
    if (hpplite_node_anchor(w) != 7) { hpplite_node_destroy(w); FAIL("the anchor 6-7"); }
    sleep(2);
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('eight')", NULL); hpplite_node_flush_batch(w);
    if (hpplite_node_anchor(w) != 8) { hpplite_node_destroy(w); FAIL("the anchor 8"); }
    h[0] = stop_case(url, l1, kseq, "ns_to6", 6, 0, &rows[0], &snap[0]);
    h[1] = stop_case(url, l1, kseq, "ns_to5", 5, 0, &rows[1], &snap[1]);
    h[2] = stop_case(url, l1, kseq, "ns_to4", 4, 0, &rows[2], &snap[2]);
    h[3] = stop_case(url, l1, kseq, "ns_to2", 2, 0, &rows[3], &snap[3]);
    h[4] = stop_case(url, l1, kseq, "ns_at", 0, tMid, &rows[4], &snap[4]);
    h[5] = stop_case(url, l1, kseq, "ns_all", 0, 0, &rows[5], &snap[5]);
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_l1_disconnect(l1);
    printf("(rows/from the snapshot at: to 6: %d/%lld, to 5: %d/%lld, to 4: %d/%lld, to 2: %d/%lld, at a time between 5 and 7: %d/%lld, no stop: %d/%lld) ",
           rows[0], snap[0], rows[1], snap[1], rows[2], snap[2], rows[3], snap[3], rows[4], snap[4], rows[5], snap[5]);
    for (i = 0; i < 6; i++) if (rows[i] != wantRows[i] || snap[i] != wantSnap[i] || h[i] != wantRows[i] + 1) bad = 1;
    if (bad) FAIL("each stop should begin at the newest snapshot at or before it and end at the stop: 6/5, 5/5, 4/3, 2/0, 5/5; no stop 8/0");
    PASS();
}

/* A stop past the last anchor (#390): with a stop (hpplite-verify --to/--at) a verifier stayed at the hard tier - the
** newest point a rebuild reached was the last anchor, and the moment a platform's user wants to go back to is nearly
** always in the unanchored part. The store's batches past the anchor are read up to the stop, checked as without one:
** each signed by the rollup's sequencer and applying on the anchored history. */
static uint64_t soft_stop_case(const char *url, HppliteL1 *l1, const unsigned char *key, const char *id, uint64_t to, uint64_t atMs, int *pRows, long long *pHard, long long *pSoft) {
    TestNodeOpts vo = { .storeUrl = url, .verifyOnly = 1, .nodeId = id, .privkey = key, .syncTo = to, .syncAtMs = atMs };
    char file[64];
    HppliteNode *v;
    snprintf(file, sizeof file, "%s.db", id);
    v = test_open_node(tpath(file), l1, &vo);
    uint64_t refused;
    if (!v) { *pRows = -2; *pHard = *pSoft = -2; return 0; }
    *pRows = count_rows(v->db, "t");
    *pHard = status_int(v->db, "height");
    *pSoft = status_int(v->db, "soft_height");
    refused = v->softRefused;
    v->l1 = NULL;
    hpplite_node_destroy(v);
    return refused;
}
static uint64_t now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000 + (uint64_t)tv.tv_usec / 1000;
}
static void test_stop_past_anchor(const char *url) {
    TEST("a stop past the last anchor (#390): anchored to 3, batches 4, 5 and 6 at the store alone; a verifier to 5 and to 4 reads the store's batches up to the stop, to 3 and to 2 none of them, to a time between 4 and 5 through 4, to a time after 6 through 6, to 9 what the store holds; then batch 4's bytes under the name of 6: to 6 stops before it and says which");
    static const unsigned char kseq[32] = { [31] = 0x97 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "sp_w", .privkey = kseq, .noAnchorAtClose = 1 };
    HppliteNode *w = test_open_node(tpath("sp_w.db"), l1, &o);
    uint64_t tMid, tEnd, refused[3];
    char c[43], d[43], cmd[1400];
    int i, rows[10], bad = 0;
    long long hard[10], soft[10];
    static const int wantRows[8] = { 5, 4, 3, 2, 4, 6, 6, 6 };
    static const long long wantHard[8] = { 4, 4, 4, 3, 4, 4, 4, 4 }, wantSoft[8] = { 6, 5, 4, 3, 5, 7, 7, 7 };
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 3; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('one of the first three')", NULL); hpplite_node_flush_batch(w); }
    if (hpplite_node_anchor(w) != 3) { hpplite_node_destroy(w); FAIL("the anchor 1-3"); }
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('four, at the store alone')", NULL);
    if (hpplite_node_flush_batch(w) != 4) { hpplite_node_destroy(w); FAIL("batch 4"); }
    usleep(300 * 1000); tMid = now_ms(); usleep(300 * 1000);
    for (i = 0; i < 2; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('five and six, at the store alone')", NULL); hpplite_node_flush_batch(w); }
    usleep(300 * 1000); tEnd = now_ms();
    soft_stop_case(url, l1, kseq, "sp_to5", 5, 0, &rows[0], &hard[0], &soft[0]);
    soft_stop_case(url, l1, kseq, "sp_to4", 4, 0, &rows[1], &hard[1], &soft[1]);
    soft_stop_case(url, l1, kseq, "sp_to3", 3, 0, &rows[2], &hard[2], &soft[2]);
    soft_stop_case(url, l1, kseq, "sp_to2", 2, 0, &rows[3], &hard[3], &soft[3]);
    soft_stop_case(url, l1, kseq, "sp_mid", 0, tMid, &rows[4], &hard[4], &soft[4]);
    soft_stop_case(url, l1, kseq, "sp_end", 0, tEnd, &rows[5], &hard[5], &soft[5]);
    soft_stop_case(url, l1, kseq, "sp_to9", 9, 0, &rows[6], &hard[6], &soft[6]);
    refused[0] = soft_stop_case(url, l1, kseq, "sp_all", 0, 0, &rows[7], &hard[7], &soft[7]);
    /* the store serves, under the name of batch 6, bytes its sequencer did not sign for that height (batch 4's):
    ** the rebuild stops before it, and the node says which batch it was */
    hpplite_l1_get_addresses(l1, c, d);
    for (char *p = d[0] ? d : c; *p; p++) if (*p >= 'A' && *p <= 'F') *p = (char)(*p - 'A' + 'a');
    snprintf(cmd, sizeof cmd, "cp '%s/pins/b/0x%.40s/n/4' '%s/pins/b/0x%.40s/n/6'", test_dir(), (d[0] ? d : c) + 2, test_dir(), (d[0] ? d : c) + 2);
    if (system(cmd) != 0) { w->ownsL1 = 0; hpplite_node_destroy(w); hpplite_l1_disconnect(l1); FAIL("batch 4's name file over batch 6's"); }
    refused[1] = soft_stop_case(url, l1, kseq, "sp_bad6", 6, 0, &rows[8], &hard[8], &soft[8]);
    refused[2] = soft_stop_case(url, l1, kseq, "sp_bad5", 5, 0, &rows[9], &hard[9], &soft[9]);
    w->ownsL1 = 0;
    hpplite_node_destroy(w);
    hpplite_l1_disconnect(l1);
    printf("(rows/height/soft_height: to 5: %d/%lld/%lld, to 4: %d/%lld/%lld, to 3: %d/%lld/%lld, to 2: %d/%lld/%lld, at a time between 4 and 5: %d/%lld/%lld, at a time after 6: %d/%lld/%lld, to 9: %d/%lld/%lld, no stop: %d/%lld/%lld) ",
           rows[0], hard[0], soft[0], rows[1], hard[1], soft[1], rows[2], hard[2], soft[2], rows[3], hard[3], soft[3],
           rows[4], hard[4], soft[4], rows[5], hard[5], soft[5], rows[6], hard[6], soft[6], rows[7], hard[7], soft[7]);
    for (i = 0; i < 8; i++) if (rows[i] != wantRows[i] || hard[i] != wantHard[i] || soft[i] != wantSoft[i]) bad = 1;
    if (bad) FAIL("the store's batches past the anchor should be read up to the stop: 5/4/6, 4/4/5, 3/4/4, 2/3/3, 4/4/5, 6/4/7, 6/4/7; no stop 6/4/7");
    printf("(batch 4's bytes under the name of 6: to 6: rows %d, soft_height %lld, refused %llu; to 5: rows %d, refused %llu; before it, no stop: refused %llu) ",
           rows[8], soft[8], (unsigned long long)refused[1], rows[9], (unsigned long long)refused[2], (unsigned long long)refused[0]);
    if (rows[8] != 5 || soft[8] != 6 || refused[1] != 6 || rows[9] != 5 || refused[2] != 0 || refused[0] != 0)
        FAIL("a batch past the anchor that is not the sequencer's: the rebuild to 6 stops before it at 5 and names it; a stop at 5 does not reach it");
    PASS();
}

/* adopt=on onto a history pruned at the store (#395): the adopt read the history from height 1, and a rollup that
** prunes (keep=) has no batch 1 - a platform's tier with a bounded history could not go back in place, nor restore
** its copy onto a new host. The adopt writes none of the history to the file; it needs where the history ends. It
** begins where a new replica does: at the latest snapshot the anchors name, its root and chain hash the ones the
** chain anchored at its height - the index alone, no chunk read - then the batches after it and the store's past
** the anchor */
static void test_adopt_pruned(const char *url) {
    TEST("adopt=on onto a pruned history (#395): batch 1 gone at the store, snapshots at 3 and 5, a batch at the store past the anchor; a restored file with adopt=on: the bookkeeping from the snapshot at 5, batch 6 kept for the anchor, the file whole as height 7; a verifier from the oldest snapshot kept equals it");
    static const unsigned char kseq[32] = { [31] = 0x7c };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "ap_a", .privkey = kseq, .snapshotMs = 1, .keepSeconds = 3 };
    HppliteNode *w = test_open_node(tpath("ap_a.db"), l1, &o), *w2;
    HppliteStore *rs;
    sqlite3 *app = NULL;
    char b1[128] = "", said[1200] = "", e[300];
    long long height, unanchored;
    int i, mine, old, saved, fd, gone;
    uint64_t f7, a7;
    if (!w) FAIL("open");
    rs = hpplite_store_open(url, NULL, 0);
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 3; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('one of the first three')", NULL); hpplite_node_flush_batch(w); }
    if (hpplite_node_anchor(w) != 3 || range_batch_ref(l1, rs, 3, 1, b1) != 0) { hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the anchor 1-3 with a snapshot at 3"); }
    sleep(4);                                   /* keep=3s, by whole seconds: a margin over the boundary */
    for (i = 0; i < 2; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('four and five')", NULL); hpplite_node_flush_batch(w); }
    if (hpplite_node_anchor(w) != 5) { hpplite_node_destroy(w); hpplite_store_close(rs); FAIL("the anchor 4-5 with a snapshot at 5"); }
    gone = !store_has(rs, b1);
    hpplite_store_close(rs);
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('six, at the store alone')", NULL);
    if (!gone || hpplite_node_flush_batch(w) != 6) { hpplite_node_destroy(w); FAIL("batch 1 pruned, and a sixth batch at the store"); }
    hpplite_node_stop_timer(w);                                   /* the machine is gone: no close, no anchor */
    w->ownsL1 = 0; w->l1 = NULL;
    hpplite_node_destroy(w);
    hpplite_l1_mock_advance_time(l1, 400);
    if (sqlite3_open(tpath("ap_b.db"), &app) != SQLITE_OK) { hpplite_l1_disconnect(l1); FAIL("the app's open"); }
    sqlite3_busy_timeout(app, 5000);
    exec_sql(app, "PRAGMA journal_mode=WAL; CREATE TABLE mine(v TEXT); INSERT INTO mine VALUES('restored')");
    fflush(stderr);
    saved = dup(2);
    fd = open(tpath("ap_said.txt"), O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (saved < 0 || fd < 0 || dup2(fd, 2) < 0) { sqlite3_close(app); hpplite_l1_disconnect(l1); FAIL("stderr to a file"); }
    close(fd);
    {
        TestNodeOpts o2 = { .storeUrl = url, .nodeId = "ap_a", .privkey = kseq, .adopt = 1, .fromSnapshot = 1, .snapshotMs = 1, .keepSeconds = 3, .noSync = 1 };
        w2 = test_open_node(tpath("ap_b.db"), l1, &o2);
    }
    if (w2) hpplite_node_sync_from_l1(w2, 1);
    fflush(stderr);
    dup2(saved, 2); close(saved);
    if (!w2) { sqlite3_close(app); hpplite_l1_disconnect(l1); FAIL("open the new host"); }
    {
        FILE *f = fopen(tpath("ap_said.txt"), "r");
        if (f) { size_t got = fread(said, 1, sizeof said - 1, f); said[got] = 0; fclose(f); }
    }
    height = status_int(w2->db, "height");
    unanchored = scalar(w2->ctx->bkDb, "SELECT count(*) FROM _hpplite_unanchored");
    mine = count_rows(w2->db, "mine"); old = count_rows(w2->db, "t");
    snprintf(e, sizeof e, "%s", status_text(w2->db, "last_error"));
    printf("(after the sync: height %lld, unanchored %lld, mine %d, the history's table %d, synced %lld, '%.200s'; said: '%.500s') ", height, unanchored, mine, old, (long long)status_int(w2->db, "synced"), e, said);
    if (height != 7 || unanchored != 1 || mine != 1 || old != -1 || !strstr(said, "adopted as the state after height 6") || !strstr(said, "from the snapshot at height 5")) {
        sqlite3_close(app); w2->ownsL1 = 0; hpplite_node_destroy(w2); hpplite_l1_disconnect(l1);
        FAIL("the new host should take the bookkeeping from the snapshot at 5, keep batch 6 for the anchor and leave its file");
    }
    f7 = hpplite_node_flush_batch(w2); a7 = hpplite_node_anchor(w2);
    if (f7 != 7 || a7 != 7) {
        printf("(flush %llu, anchor %llu, %s) ", (unsigned long long)f7, (unsigned long long)a7, status_text(w2->db, "last_error")); sqlite3_close(app); w2->ownsL1 = 0; hpplite_node_destroy(w2); hpplite_l1_disconnect(l1); FAIL("the file as height 7, then one anchor over 6 and 7");
    }
    {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "ap_r", .privkey = kseq }, so = { .storeUrl = url, .verifyOnly = 1, .fromSnapshot = 1, .nodeId = "ap_s", .privkey = kseq };
        HppliteNode *r = test_open_node(tpath("ap_r.db"), l1, &ro), *sp;
        int rows = r ? count_rows(r->db, "mine") : -1, rold = r ? count_rows(r->db, "t") : 0, same = r ? same_root(w2, r) : 0, rows2, same2;
        long long mism = r ? status_int(r->db, "root_mismatches") : -1;
        if (r) { r->l1 = NULL; hpplite_node_destroy(r); }
        sp = test_open_node(tpath("ap_s.db"), l1, &so);
        rows2 = sp ? count_rows(sp->db, "mine") : -1; same2 = sp ? same_root(w2, sp) : 0;
        if (sp) { sp->l1 = NULL; hpplite_node_destroy(sp); }
        printf("(verifier: mine %d, the history's table %d, same root %d, mismatches %lld; a replica from the latest snapshot: mine %d, same root %d) ", rows, rold, same, mism, rows2, same2);
        if (rows != 1 || rold != -1 || !same || mism != 0 || rows2 != 1 || !same2) { sqlite3_close(app); w2->ownsL1 = 0; hpplite_node_destroy(w2); hpplite_l1_disconnect(l1); FAIL("a verifier from the oldest snapshot kept, and a replica from the latest, arrive at the adopted file"); }
    }
    sqlite3_close(app);
    w2->ownsL1 = 0;
    hpplite_node_destroy(w2);
    hpplite_l1_disconnect(l1);
    PASS();
}

/* adopt=on beside a file's bookkeeping (#398): a file carried with its sidecar - the directory hpplite-verify --keep
** leaves moved whole, a copy of a sequencer's file and sidecar from an earlier day - is not adopted (#380 is for a file
** with no bookkeeping), and the history past the bookkeeping's height is applied to it as at any start behind the
** chain. The operator asked for the file to be the state and nothing said it was not: one line does */
static void test_adopt_with_bookkeeping(const char *url) {
    TEST("adopt=on on a file with its bookkeeping beside it (#398): the history past its height is applied, as the README says, and one line on stderr says the file was not adopted and what to do");
    unsigned char k[32] = {0};
    HppliteL1 *l1;
    HppliteNode *a, *b;
    char said[900] = "";
    int rows = -2, saved, fd, lines = 0;
    const char *q;
    k[31] = 0x95;
    l1 = lost_host(url, k, "ab_a", "ab_a.db");
    if (!l1) FAIL("the first host's three batches");
    copy_beside("ab_a.db", "ab_b.db");                            /* the file as of height 3, with its bookkeeping */
    {
        TestNodeOpts o = { .storeUrl = url, .nodeId = "ab_a", .privkey = k };
        a = test_open_node(tpath("ab_a.db"), l1, &o);
        if (!a) { hpplite_l1_disconnect(l1); FAIL("the first host again"); }
        hpplite_node_exec(a, "INSERT INTO t(v) VALUES('after the copy')", NULL);
        if (hpplite_node_flush_batch(a) < 4 || hpplite_node_anchor(a) < 4) { printf("(%s) ", status_text(a->db, "last_error")); hpplite_node_destroy(a); FAIL("its fourth batch, and the anchor over the four"); }
        hpplite_node_stop_timer(a);
        a->ownsL1 = 0; a->l1 = NULL; hpplite_node_destroy(a);
        hpplite_l1_mock_advance_time(l1, 400);
    }
    fflush(stderr);
    saved = dup(2);
    fd = open(tpath("ab_said.txt"), O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (saved < 0 || fd < 0 || dup2(fd, 2) < 0) { hpplite_l1_disconnect(l1); FAIL("stderr to a file"); }
    close(fd);
    {
        TestNodeOpts o = { .storeUrl = url, .nodeId = "ab_a", .privkey = k, .adopt = 1 };
        b = test_open_node(tpath("ab_b.db"), l1, &o);
        if (b) { hpplite_node_sync_from_l1(b, 1); hpplite_node_flush_batch(b); hpplite_node_sync_from_l1(b, 1); rows = count_rows(b->db, "t"); }
    }
    fflush(stderr);
    dup2(saved, 2); close(saved);
    {
        FILE *f = fopen(tpath("ab_said.txt"), "r");
        if (f) { size_t got = fread(said, 1, sizeof said - 1, f); said[got] = 0; fclose(f); }
    }
    for (q = said; (q = strstr(q, "is not adopted")) != NULL; q += 8) lines++;
    printf("(rows %d; said: '%.400s') ", rows, said);
    if (b) { hpplite_node_stop_timer(b); b->ownsL1 = 0; b->l1 = NULL; hpplite_node_destroy(b); }
    hpplite_l1_disconnect(l1);
    if (rows != 4) FAIL("the history past the bookkeeping's height should be applied to the file (four rows)");
    if (!strstr(said, "is not adopted (adopt=on)") || !strstr(said, "ab_b.db-hpplite.db") || !strstr(said, "height 3")) FAIL("one line should say the file was not adopted, name its bookkeeping and the height it is at");
    if (lines != 1) FAILF("the line should be said once (%d)", lines);
    PASS();
}
static int restart_case(const char *url, unsigned char keyByte, const char *id, const char *file, int when) {
    unsigned char k[32] = {0};
    HppliteL1 *l1;
    TestNodeOpts o = { .storeUrl = url, .nodeId = id, .privkey = k, .noSync = when == 1 };
    int want = when == 2 ? 5 : 6;
    HppliteNode *a;
    sqlite3 *app = NULL;
    int pend, s0, s1, rows, rowsR, rowsV0, rowsV1, sameV = 0;
    char eV[400] = "";
    long long h0, h1;
    uint64_t f0, f1, f2;
    char e0[400], e1[400], rfile[80], rid[40], vfile[80], vid[40];
    k[31] = keyByte;
    l1 = lost_host(url, k, id, file);
    if (!l1) return 0;
    if (!dies_after_post(l1, url, k, id, file, "INSERT INTO t(v) VALUES('in flight')")) { hpplite_l1_disconnect(l1); return 0; }
    hpplite_l1_mock_advance_time(l1, 400);
    /* a replica that keeps its file reads the store meanwhile: the batch the sequencer's bookkeeping does not have */
    snprintf(vfile, sizeof vfile, "%s_v.db", id); snprintf(vid, sizeof vid, "%s_v", id);
    rowsV0 = replica_rows(l1, url, k, vid, vfile, "t");
    sqlite3_open(tpath(file), &app);
    sqlite3_exec(app, "PRAGMA journal_mode=WAL", NULL, NULL, NULL);
    if (when == 0) sqlite3_exec(app, "INSERT INTO t(v) VALUES('the application, the sequencer down')", NULL, NULL, NULL);
    a = test_open_node(tpath(file), l1, &o);
    if (!a) { sqlite3_close(app); hpplite_l1_disconnect(l1); return 0; }
    if (when == 1) sqlite3_exec(app, "INSERT INTO t(v) VALUES('the application, the sequencer opening')", NULL, NULL, NULL);
    pend = hpplite_node_pending_count(a);
    h0 = status_int(a->db, "height"); s0 = (int)status_int(a->db, "synced");
    snprintf(e0, sizeof e0, "%s", status_text(a->db, "last_error"));
    f0 = hpplite_node_flush_batch(a);
    f1 = hpplite_node_flush_batch(a);
    sqlite3_exec(app, "INSERT INTO t(v) VALUES('the application, later')", NULL, NULL, NULL);
    f2 = hpplite_node_flush_batch(a);
    h1 = status_int(a->db, "height"); s1 = (int)status_int(a->db, "synced"); rows = count_rows(a->db, "t");
    snprintf(e1, sizeof e1, "%s", status_text(a->db, "last_error"));
    hpplite_node_anchor(a);
    snprintf(rfile, sizeof rfile, "%s_r.db", id); snprintf(rid, sizeof rid, "%s_r", id);
    rowsR = replica_rows(l1, url, k, rid, rfile, "t");
    {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = vid, .privkey = k };
        HppliteNode *r = test_open_node(tpath(vfile), l1, &ro);
        rowsV1 = r ? count_rows(r->db, "t") : -2;
        if (r) {
            sameV = same_root(a, r);
            snprintf(eV, sizeof eV, "%s", status_text(r->db, "last_error"));
            r->l1 = NULL; hpplite_node_destroy(r);
        }
    }
    printf("(%s: at the open pending %d, height %lld, synced %d, '%s'; flushes %llu %llu %llu; height %lld, synced %d, '%s', rows %d; a new replica: rows %d; the replica that read the store meanwhile: rows %d, then %d, the sequencer's root %d, '%s') ",
           when == 2 ? "no commit until it is up" : when == 1 ? "a commit as it opens" : "a commit while down", pend, h0, s0, e0, (unsigned long long)f0, (unsigned long long)f1, (unsigned long long)f2, h1, s1, e1, rows, rowsR, rowsV0, rowsV1, sameV, eV);
    sqlite3_close(app);
    a->ownsL1 = 0; hpplite_node_destroy(a);
    hpplite_l1_disconnect(l1);
    return rows == want && rowsR == want && s1 == 1 && !e1[0] && rowsV0 == 4 && rowsV1 == want && sameV && !eV[0];
}
static void test_restart_with_commits(const char *url) {
    TEST("a sequencer that died with its batch at the store and not in its bookkeeping, the application committing meanwhile (#388): started again, the batch at the store is taken as posted and the application's commits follow it; a replica that had read it goes on; another batch under that name is neither taken nor written over");
#ifndef HPPLITE_TEST_HOOKS
    (void)url; (void)restart_case; (void)restart_other_batch;
    printf("SKIP (no test hooks) "); PASS(); return;
#else
    int a = restart_case(url, 0x91, "rs_a", "rs_a.db", 0);
    int b = restart_case(url, 0x92, "rs_b", "rs_b.db", 1);
    int c = restart_case(url, 0x93, "rs_c", "rs_c.db", 2);
    int d = restart_other_batch(url);
    if (!a) FAIL("a commit made while the sequencer was down: the batch at the store was made again under its name");
    if (!b) FAIL("a commit made as the sequencer opens, before its sync: the batch at the store was made again under its name");
    if (!c) FAIL("no commit while the sequencer was down: the replica that read the batch at the store is not on the sequencer's history");
    if (!d) FAIL("another batch under the name of the one left in flight: it should be neither taken nor written over");
    PASS();
#endif
}

/* 11. The soft tier (#166): a verifier with the store follows the sequencer's batches as they reach the
** store, before any anchor, and they turn hard when the anchor names what it applied. */
static void test_soft_replica(const char *url) {
    TEST("soft replica: a verifier applies the store's batches past the anchored height (soft_height), then the anchor makes them hard (height)");
    static const unsigned char kseq[32] = { [31] = 0x66 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "soft_w", .privkey = kseq };
    HppliteNode *w = test_open_node(tpath("soft_w.db"), l1, &o), *r;
    int i;
    if (!w) FAIL("open");
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 2; i++) {
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('soft')", NULL);
        if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); hpplite_node_destroy(w); FAIL("a flush"); }
    }
    {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "soft_r", .privkey = kseq };
        r = test_open_node(tpath("soft_r.db"), l1, &ro);
    }
    if (!r) { w->ownsL1 = 0; hpplite_node_destroy(w); hpplite_l1_disconnect(l1); FAIL("open the verifier"); }
#define SOFT_DONE() do { r->l1 = NULL; hpplite_node_destroy(r); w->ownsL1 = 0; hpplite_node_destroy(w); hpplite_l1_disconnect(l1); } while (0)
    long long hard = status_int(r->db, "height"), soft = status_int(r->db, "soft_height");
    int rows = count_rows(r->db, "t");
    printf("(before any anchor: height %lld, soft_height %lld, rows %d) ", hard, soft, rows);
    if (hard != 1 || soft != 3 || rows != 2) { SOFT_DONE(); FAIL("two batches at the store, none anchored: soft to 3, hard at 1"); }
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('a third')", NULL);
    if (hpplite_node_flush_batch(w) < 1) { SOFT_DONE(); FAIL("the third flush"); }
    hpplite_node_sync_from_l1(r, 1);
    if (status_int(r->db, "soft_height") != 4 || count_rows(r->db, "t") != 3) { SOFT_DONE(); FAIL("the next batch follows within a sync"); }
    if (hpplite_node_anchor(w) != 3) { printf("(%s) ", status_text(w->db, "last_error")); SOFT_DONE(); FAIL("the anchor 1-3"); }
    hpplite_node_sync_from_l1(r, 1);
    hard = status_int(r->db, "height"); soft = status_int(r->db, "soft_height");
    printf("(after the anchor: height %lld, soft_height %lld, state %s) ", hard, soft, status_text(r->db, "state"));
    int same = same_root(w, r);
    if (hard != 4 || soft != 4 || !same || r->state == HPPLITE_STATE_ERROR) { SOFT_DONE(); FAIL("the anchor names what was applied: all hard, the same root"); }
    /* a batch past the anchor: chain_hash stays the hash at the anchored height, as height does - the one the
    ** contract holds and hpplite-verify compares it with (#286) */
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('past the anchor')", NULL);
    if (hpplite_node_flush_batch(w) < 1) { SOFT_DONE(); FAIL("the fourth flush"); }
    hpplite_node_sync_from_l1(r, 1);
    {
        HppliteRange r3;
        char want[67] = "0x";
        memset(&r3, 0, sizeof r3);
        if (hpplite_l1_get_range(l1, 3, &r3) != 0 || r3.toHeight != 3) { SOFT_DONE(); FAIL("the range the anchor wrote, 1-3"); }
        hpplite_to_hex(r3.chainHashAfter, 32, want + 2);
        hpplite_l1_range_clear(&r3);
        hard = status_int(r->db, "height"); soft = status_int(r->db, "soft_height");
        if (hard != 4 || soft != 5 || strcasecmp(status_text(r->db, "chain_hash"), want) != 0) {
            printf("(height %lld, soft_height %lld, chain_hash %s, the anchor's %s) ", hard, soft, status_text(r->db, "chain_hash"), want);
            SOFT_DONE();
            FAIL("with a batch past the anchor, chain_hash is the hash at the anchored height, the contract's (#286)");
        }
    }
    SOFT_DONE();
#undef SOFT_DONE
    PASS();
}

/* 11b. ... and when the store holds more batches past the anchor than the node's root ring (64, #362): the verifier
** still holds the root at the anchored height, which hpplite-verify checks against the anchor's */
static void test_soft_past_ring(const char *url) {
    TEST("soft replica: 70 batches at the store past the anchor, more than the root ring holds: the verifier still has the anchored height's root, the anchor's (#362)");
    static const unsigned char kseq[32] = { [31] = 0x67 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "ring_w", .privkey = kseq };
    HppliteNode *w = test_open_node(tpath("ring_w.db"), l1, &o), *r = NULL;
    HppliteRange rg;
    unsigned char at[32];
    int i, kept;
    if (!w) FAIL("open");
#define RING_DONE() do { if (r) { r->l1 = NULL; hpplite_node_destroy(r); } w->ownsL1 = 0; hpplite_node_destroy(w); hpplite_l1_disconnect(l1); } while (0)
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    for (i = 0; i < 3 + 70; i++) {
        if (i == 3 && hpplite_node_anchor(w) != 3) { printf("(%s) ", status_text(w->db, "last_error")); RING_DONE(); FAIL("the anchor 1-3"); }
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('ring')", NULL);
        if (hpplite_node_flush_batch(w) < 1) { printf("(%s) ", status_text(w->db, "last_error")); RING_DONE(); FAIL("a flush"); }
    }
    memset(&rg, 0, sizeof rg);
    if (hpplite_l1_get_range(l1, 3, &rg) != 0 || rg.toHeight != 3) { RING_DONE(); FAIL("the range the anchor wrote, 1-3"); }
    {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "ring_r", .privkey = kseq };
        r = test_open_node(tpath("ring_r.db"), l1, &ro);
    }
    if (!r) { hpplite_l1_range_clear(&rg); RING_DONE(); FAIL("open the verifier"); }
    printf("(height %lld, soft_height %lld) ", (long long)status_int(r->db, "height"), (long long)status_int(r->db, "soft_height"));
    kept = hpplite_root_at(r->ctx, 3, at) == 0 && memcmp(at, rg.stateRoot, 32) == 0;
    hpplite_l1_range_clear(&rg);
    if (status_int(r->db, "soft_height") != 74 || !kept) { RING_DONE(); FAIL("the verifier applied 73 batches and still holds the anchored root at 3"); }
    RING_DONE();
#undef RING_DONE
    PASS();
}

/* 12. ... and when the chain commits another batch than the one the store served (the store lost it, a
** successor wrote its own at that height), the verifier says its soft state is not the rollup's */
static void test_soft_disagreement(const char *url) {
    TEST("soft replica: the store served a batch the chain then did not commit (a successor wrote its own at that height): the verifier says so and rebuilds itself to what the chain committed");
    static const unsigned char kseq[32] = { [31] = 0x67 };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    TestNodeOpts o = { .storeUrl = url, .nodeId = "dis_a", .privkey = kseq };
    HppliteNode *a = test_open_node(tpath("dis_a.db"), l1, &o), *b, *r;
    char name[80], path[600], c[43], d[43];
    if (!a) FAIL("open");
    hpplite_node_exec(a, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    if (hpplite_node_flush_batch(a) < 1 || hpplite_node_anchor(a) != 1) { hpplite_node_destroy(a); FAIL("batch 1, anchored"); }
    hpplite_node_exec(a, "INSERT INTO t(v) VALUES('the one the store served')", NULL);
    if (hpplite_node_flush_batch(a) < 1) { hpplite_node_destroy(a); FAIL("batch 2 at the store"); }
    {
        TestNodeOpts ro = { .storeUrl = url, .verifyOnly = 1, .nodeId = "dis_r", .privkey = kseq };
        r = test_open_node(tpath("dis_r.db"), l1, &ro);
    }
    if (!r || status_int(r->db, "soft_height") != 3) { printf("(soft_height %lld) ", r ? status_int(r->db, "soft_height") : -1); FAIL("the verifier follows batch 2"); }
    /* the sequencer dies; its batch 2 is lost to the store (its name gone); a successor writes another at 2 and anchors it */
    hpplite_l1_get_addresses(l1, c, d);
    snprintf(name, sizeof name, "%.40s-2", (d[0] ? d : c) + 2);
    for (char *p = name; *p && *p != '-'; p++) if (*p >= 'A' && *p <= 'F') *p = (char)(*p - 'A' + 'a');
    snprintf(path, sizeof path, "%s/pins/b/0x%.40s/n/2", test_dir(), name);
    hpplite_node_stop_timer(a); a->ownsL1 = 0; a->l1 = NULL; hpplite_node_destroy(a);
    if (unlink(path) != 0) { printf("(%s) ", path); FAIL("the name file of batch 2"); }
    hpplite_l1_mock_advance_time(l1, 400);
    {
        TestNodeOpts ob = { .storeUrl = url, .nodeId = "dis_b", .privkey = kseq };
        b = test_open_node(tpath("dis_b.db"), l1, &ob);
    }
    if (!b) FAIL("open the successor");
    hpplite_node_exec(b, "INSERT INTO t(v) VALUES('the one the chain committed')", NULL);
    if (hpplite_node_flush_batch(b) < 1 || hpplite_node_anchor(b) != 2) { printf("(%s) ", status_text(b->db, "last_error")); FAIL("the successor's batch 2, anchored"); }
    /* a reader of the replica's file, open across the rebuild (another connection, as an application's) */
    sqlite3 *reader = NULL;
    char seen[80] = "", seenAfter[80] = "";
    sqlite3_open_v2(tpath("dis_r.db"), &reader, SQLITE_OPEN_READONLY, NULL);
    text_of(reader, "SELECT v FROM t WHERE id = 1", seen, sizeof seen);
    hpplite_node_sync_from_l1(r, 1);
    text_of(reader, "SELECT v FROM t WHERE id = 1", seenAfter, sizeof seenAfter);
    sqlite3_close(reader);
    printf("(a reader open across it: '%s', then '%s') ", seen, seenAfter);
    long long dis = status_int(r->db, "soft_disagreements"), hard = status_int(r->db, "height");
    char v[80] = "";
    text_of(r->db, "SELECT v FROM t WHERE id = 1", v, sizeof v);
    int same = same_root(b, r);
    printf("(the verifier: state %s, disagreements %lld, height %lld, row '%s', same root %d) ", status_text(r->db, "state"), dis, hard, v, same);
    int ok = r->state != HPPLITE_STATE_ERROR && dis == 1 && hard == 3 && strcmp(v, "the one the chain committed") == 0 && same
             && strcmp(seen, "the one the store served") == 0 && strcmp(seenAfter, "the one the chain committed") == 0;
    /* rebuilt, it follows on: the successor's next batch is soft at once */
    hpplite_node_exec(b, "INSERT INTO t(v) VALUES('after the rebuild')", NULL);
    if (ok && hpplite_node_flush_batch(b) >= 1) {
        hpplite_node_sync_from_l1(r, 1);
        printf("(then: soft_height %lld, rows %d) ", status_int(r->db, "soft_height"), count_rows(r->db, "t"));
        ok = status_int(r->db, "soft_height") == 4 && count_rows(r->db, "t") == 2;
    }
    r->l1 = NULL; hpplite_node_destroy(r);
    b->ownsL1 = 0; hpplite_node_destroy(b);
    hpplite_l1_disconnect(l1);
    if (!ok) FAIL("the verifier should count the disagreement and hold, rebuilt, what the chain committed");
    PASS();
}

/* #188: the services say which protocol they speak (/status "protocol": "hpplite-store/1"); the node puts
** nothing to a store speaking a version it does not know, or to a relay given as store= */
static void test_protocol(const char *dir) {
    static const char *claims[] = { "hpplite-store/1", "hpplite-relay/1" };
    TEST("the node refuses a store speaking another protocol (#188): hpplite-store/1 (per-item, gone with #214), or a relay given as store=");
    for (int k = 0; k < 2; k++) {
        int port = test_free_port();
        char portStr[16], script[600], url[64], keyPath[600], tag[32];
        snprintf(portStr, sizeof portStr, "%d", port);
        snprintf(script, sizeof script, "%s/hpplite_store.py", dir);
        snprintf(keyPath, sizeof keyPath, "%s/signer.key", test_dir());
        snprintf(tag, sizeof tag, "proto_pins%d", k);
        pid_t pid = fork();
        if (pid == 0) {
            int fd = open("/dev/null", O_WRONLY);
            if (fd >= 0) { dup2(fd, 1); dup2(fd, 2); }
            execlp("python3", "python3", "-I", script, "--port", portStr, "--dir", tpath(tag), "--signer-key", keyPath,
                   "--pay-to", "0x1111111111111111111111111111111111111111", "--advertise-protocol", claims[k], (char *)NULL);
            _exit(127);
        }
        int up = 0;
        for (int i = 0; i < 50 && !up; i++) {
            char cmd[200];
            if (!test_child_alive(pid)) break;
            snprintf(cmd, sizeof cmd, "curl -s -m 2 http://127.0.0.1:%d/status 2>/dev/null | grep -q signer", port);
            up = system(cmd) == 0;
            if (!up) usleep(200 * 1000);
        }
        if (!up) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); FAIL("the store did not start"); }
        snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
        HppliteStore *st = hpplite_store_open(url, NULL, 0);
        char *ref = st ? hpplite_store_put(st, (const uint8_t *)"protocol", 8) : NULL;
        const char *err = st ? hpplite_store_error(st) : "open";
        printf("(%s: %s) ", claims[k], ref ? "taken" : err);
        int refused = !ref && err && strstr(err, claims[k]);
        sqlite3_free(ref);
        if (st) hpplite_store_close(st);
        kill(pid, SIGTERM); waitpid(pid, NULL, 0);
        if (!refused) FAIL("the node put to a store that speaks another protocol");
    }
    PASS();
}

/* A batch that does not apply leaves the file as it was (#424): the store holds, under a name past the anchor, a batch
** this wallet signed for that height on another history (#408's case: the names 4 and 5 taken out of the store by
** hand, a second host's own batch 4, the first host's 5 put back). A sequencer reads it at its start, applies its
** pages to find the root they give, and says "does not apply on this history; recovery stops before it" - with the
** pages left in the file, which then went whole as the next height: a row of the batch it stopped before was in the
** state, and every verifier agreed */
static void test_stale_name_leaves_file(const char *dir) {
    TEST("a batch at the store that does not apply on this history leaves the file as it was: a sequencer's on a restart, a verifier's that follows the store, a successor's empty one, and what is posted after it has none of its rows (#424)");
    int port = test_free_port();
    char url[64], storeDir[600], cmd[2000], e2[400], e3[400], r2[200], rr[200], r3[200], r4[200], rv[200], i2[200], i3[200];
    struct stat st0, st1;
    static const unsigned char kseq[32] = { [31] = 0x40 };
    const char *rows = "SELECT group_concat(v, ' ') FROM (SELECT v FROM t ORDER BY id)", *want = "x x x new4", *want4 = "x x x new4 b5";
    const char *whole = "SELECT (SELECT * FROM pragma_integrity_check) || ', ' || (SELECT length(z) FROM big)", *wantWhole = "ok, 40000";
    HppliteL1 *l1 = hpplite_l1_create_mock();
    HppliteNode *w, *v;
    TestNodeOpts o, vo;
    pid_t pid;
    int i, ok, sameV;
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/stale_pins", test_dir());
    pid = start_store_at(dir, port, storeDir, 0, 0);
    if (pid < 0) { hpplite_l1_disconnect(l1); FAIL("the test's store did not start"); }
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "sn_a"; o.privkey = kseq; o.noAnchorAtClose = 1;
    w = test_open_node(tpath("sn_a.db"), l1, &o);
    if (!w) { hpplite_l1_disconnect(l1); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("open"); }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    hpplite_node_exec(w, "CREATE TABLE big(z)", NULL);
    hpplite_node_exec(w, "INSERT INTO big VALUES(zeroblob(40000))", NULL);
    for (i = 0; i < 3; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('x')", NULL); hpplite_node_flush_batch(w); }
    hpplite_node_anchor(w);
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('old4')", NULL); hpplite_node_flush_batch(w);
    /* the batch that will be the stale one: a row, and the file cut short (its pages written over, its end cut off) */
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('old5')", NULL);
    hpplite_node_exec(w, "DELETE FROM big", NULL);
    hpplite_node_exec(w, "VACUUM", NULL);
    hpplite_node_flush_batch(w);
    hpplite_node_stop_timer(w); w->ownsL1 = 0; w->l1 = NULL; hpplite_node_destroy(w);
    hpplite_l1_mock_advance_time(l1, 400);
    snprintf(cmd, sizeof cmd, "cp %s/b/*/n/5 %s/stale5 && rm %s/b/*/n/4 %s/b/*/n/5", storeDir, storeDir, storeDir, storeDir);
    ok = system(cmd) == 0;
    /* a second host on an empty file: the history ends at 3, and its own batch is 4 */
    o.nodeId = "sn_b";
    w = ok ? test_open_node(tpath("sn_b.db"), l1, &o) : NULL;
    if (!w) { hpplite_l1_disconnect(l1); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("the second host did not open"); }
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('new4')", NULL); hpplite_node_flush_batch(w);
    hpplite_node_anchor(w);                                          /* at its next start it is where the anchors end, and reads the store's names from there */
    hpplite_node_stop_timer(w); w->ownsL1 = 0; w->l1 = NULL; hpplite_node_destroy(w);
    hpplite_l1_mock_advance_time(l1, 400);
    snprintf(cmd, sizeof cmd, "for d in %s/b/*/n; do cp %s/stale5 $d/5; done", storeDir, storeDir);
    ok = system(cmd) == 0;
    memset(&st0, 0, sizeof st0); memset(&st1, 0, sizeof st1);
    stat(tpath("sn_b.db"), &st0);
    /* the second host again, on its own file: the store's 5 is not its history's */
    w = ok ? test_open_node(tpath("sn_b.db"), l1, &o) : NULL;
    if (!w) { hpplite_l1_disconnect(l1); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("the second host did not open again"); }
    snprintf(e2, sizeof e2, "%s", status_text(w->db, "last_error"));
    text_of(w->db, rows, r2, sizeof r2);
    text_of(w->db, whole, i2, sizeof i2);
    hpplite_node_stop_timer(w); w->ownsL1 = 0; w->l1 = NULL; hpplite_node_destroy(w);
    stat(tpath("sn_b.db"), &st1);
    hpplite_l1_mock_advance_time(l1, 400);
    /* a verifier: the anchored four, then the store's names */
    memset(&vo, 0, sizeof vo);
    vo.storeUrl = url; vo.nodeId = "sn_r"; vo.verifyOnly = 1; vo.privkey = kseq;
    v = test_open_node(tpath("sn_r.db"), l1, &vo);
    rr[0] = 0;
    if (v) { text_of(v->db, rows, rr, sizeof rr); v->l1 = NULL; hpplite_node_destroy(v); }
    /* a successor on an empty file: the anchored four and the same 5 */
    o.nodeId = "sn_c";
    w = test_open_node(tpath("sn_c.db"), l1, &o);
    if (!w) { hpplite_l1_disconnect(l1); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("the successor did not open"); }
    snprintf(e3, sizeof e3, "%s", status_text(w->db, "last_error"));
    text_of(w->db, rows, r3, sizeof r3);
    text_of(w->db, whole, i3, sizeof i3);
    hpplite_node_exec(w, "INSERT INTO t(v) VALUES('b5')", NULL); hpplite_node_flush_batch(w);
    hpplite_node_anchor(w);
    text_of(w->db, rows, r4, sizeof r4);
    memset(&vo, 0, sizeof vo);
    vo.storeUrl = url; vo.nodeId = "sn_v"; vo.verifyOnly = 1; vo.privkey = kseq;
    v = test_open_node(tpath("sn_v.db"), l1, &vo);
    rv[0] = 0;
    if (v) text_of(v->db, rows, rv, sizeof rv);
    sameV = v ? same_root(w, v) : 0;
    printf("(its own file: '%s', rows '%s', %lld bytes then %lld, '%s') (a verifier: rows '%s') (an empty file: '%s', rows '%s', '%s'; after its batch '%s'; a verifier '%s', %s) ",
           e2, r2, (long long)st0.st_size, (long long)st1.st_size, i2, rr, e3, r3, i3, r4, rv, sameV ? "the writer's root" : "another root");
    ok = st0.st_size > 0 && st0.st_size == st1.st_size && strcmp(i2, wantWhole) == 0 && strcmp(i3, wantWhole) == 0
         && strcmp(r2, want) == 0 && strcmp(rr, want) == 0 && strcmp(r3, want) == 0 && strcmp(r4, want4) == 0 && strcmp(rv, want4) == 0 && sameV
         && strstr(e2, "does not apply on this history") && strstr(e3, "does not apply on this history");
    if (v) { v->l1 = NULL; hpplite_node_destroy(v); }
    hpplite_node_stop_timer(w); w->ownsL1 = 0; w->l1 = NULL; hpplite_node_destroy(w);
    hpplite_l1_disconnect(l1);
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    if (!ok) FAIL("a batch the node said it stopped before left its pages in the file: its rows are in the state");
    PASS();
}

/* A node on the file dies with half the pages of batch `height` written into it (#425) */
static int dies_mid_apply(HppliteL1 *l1, const char *file, const TestNodeOpts *o, int height) {
    pid_t pid;
    int st = 0;
    char h[16];
    fflush(stdout);
    pid = fork();
    if (pid == 0) {
        snprintf(h, sizeof h, "%d", height);
        setenv("HPPLITE_TEST_CRASH_AT", "mid_apply", 1);
        setenv("HPPLITE_TEST_CRASH_HEIGHT", h, 1);
        test_open_node(tpath(file), l1, o);
        _exit(3);
    }
    waitpid(pid, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 137) return 1;
    printf("(the child on %s: %d) ", file, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    return 0;
}
/* The names a store holds, each with the sum of its bytes */
static void store_names(const char *storeDir, char *out, size_t n) {
    char cmd[1500];
    FILE *p;
    size_t k;
    snprintf(cmd, sizeof cmd, "cd %s/b && for f in */n/*; do printf '%%s:' \"${f##*/}\"; cksum < \"$f\" | cut -d' ' -f1; done | tr '\\n' ' '", storeDir);
    out[0] = 0;
    if (!(p = popen(cmd, "r"))) return;
    k = fread(out, 1, n - 1, p);
    out[k] = 0;
    pclose(p);
}
/* A node killed while it writes a batch's pages (#425): the pages go into the file in place, and the bookkeeping moves
** when all of them are in, so the file a kill leaves is no height's state - part of batch N on the state at N-1, the
** sidecar at N-1. What its next start does with it: a sequencer's whose recovery was in a batch read by name past the
** anchor, a verifier's in one, a verifier's and a sequencer's in an anchored batch. Two batches: one that makes the
** file longer (page 1 among its pages: the file then says it has pages it does not have), and one that writes rows
** over in place (the file reads, with rows of both heights). A start on such a file either does not open or is in
** the state "error", and puts nothing to the store */
static void test_killed_mid_apply(const char *dir, int grow) {
    if (grow) TEST("a node killed with half of a batch's pages in the file, a batch that makes the file longer: its next start does not run on that file and posts nothing from it - a sequencer's and a verifier's in a batch read by name, a verifier's and a sequencer's in an anchored one (#425)");
    else TEST("...and a batch that writes rows over in place: the file reads, with rows of both heights (#425)");
#ifndef HPPLITE_TEST_HOOKS
    /* the kill is a crash point of the node's, compiled only where the test hooks are (the mock-chain builds) */
    (void)dir; (void)dies_mid_apply; (void)store_names;
    printf("SKIP (no test hooks) "); PASS(); return;
#else
    int port = test_free_port();
    char url[64], storeDir[600], n0[300], n1[300], n3[300], e1[500], s1[40], r1[200], e1b[500], e2[500], s2[40], r2[200], e3[500], s3[40], r3[200], e3b[500], rf[200], e4[500], s4[40], r4[200];
    static const unsigned char kg[32] = { [31] = 0x41 }, ku[32] = { [31] = 0x42 };
    const unsigned char *kseq = grow ? kg : ku;
    const char *rows = "SELECT (SELECT group_concat(v, ' ') FROM (SELECT v FROM t ORDER BY id)) || ' / ' || (SELECT group_concat(substr(z, length(z) - 2), ' ') FROM (SELECT z FROM u ORDER BY k))";
    const char *want = grow ? "x x x / 001 002 003 004 005 006 007 008 009" : "x x x / 101 102 103 104 105 106 107 108";
    const char *f[6] = { grow ? "klg_a.db" : "klu_a.db", grow ? "klg_c.db" : "klu_c.db", grow ? "klg_v.db" : "klu_v.db", grow ? "klg_d.db" : "klu_d.db", grow ? "klg_f.db" : "klu_f.db", grow ? "klg_w.db" : "klu_w.db" };
    HppliteL1 *l1 = hpplite_l1_create_mock();
    HppliteNode *w, *v;
    TestNodeOpts o, vo;
    pid_t pid;
    int i, d1, d2, d3, d4, ok, runs;
    unsigned long long f1 = 0, a1 = 0, f3 = 0, a3 = 0;
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    snprintf(storeDir, sizeof storeDir, "%s/%s", test_dir(), grow ? "killg_pins" : "killu_pins");
    pid = start_store_at(dir, port, storeDir, 0, 0);
    if (pid < 0) { hpplite_l1_disconnect(l1); FAIL("the test's store did not start"); }
    memset(&o, 0, sizeof o);
    o.storeUrl = url; o.nodeId = "kl_a"; o.privkey = kseq; o.noAnchorAtClose = 1;
    w = test_open_node(tpath(f[0]), l1, &o);
    if (!w) { hpplite_l1_disconnect(l1); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("open"); }
    hpplite_node_exec(w, "CREATE TABLE t(id INTEGER PRIMARY KEY, v)", NULL);
    hpplite_node_exec(w, "CREATE TABLE u(k INTEGER PRIMARY KEY, z)", NULL);
    /* eight rows of a page each */
    hpplite_node_exec(w, "WITH RECURSIVE c(k) AS (SELECT 1 UNION ALL SELECT k + 1 FROM c WHERE k < 8) INSERT INTO u SELECT k, printf('%03000d', k) FROM c", NULL);
    for (i = 0; i < 3; i++) { hpplite_node_exec(w, "INSERT INTO t(v) VALUES('x')", NULL); hpplite_node_flush_batch(w); }
    hpplite_node_anchor(w);
    /* batch 4, at the store and not anchored */
    hpplite_node_exec(w, grow ? "INSERT INTO u VALUES(9, printf('%030000d', 9))" : "UPDATE u SET z = printf('%03000d', k + 100)", NULL);
    hpplite_node_flush_batch(w);
    hpplite_node_stop_timer(w); w->ownsL1 = 0; w->l1 = NULL; hpplite_node_destroy(w);
    hpplite_l1_mock_advance_time(l1, 400);
    store_names(storeDir, n0, sizeof n0);
    /* 1: a successor on an empty file takes the anchored three and dies in batch 4, read by name; then starts again */
    o.nodeId = "kl_c";
    d1 = dies_mid_apply(l1, f[1], &o, 4);
    e1[0] = s1[0] = r1[0] = e1b[0] = 0;
    w = test_open_node(tpath(f[1]), l1, &o);
    if (w) {
        snprintf(e1, sizeof e1, "%s", status_text(w->db, "last_error"));
        snprintf(s1, sizeof s1, "%s", status_text(w->db, "state"));
        text_of(w->db, rows, r1, sizeof r1);
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('mine')", NULL);
        f1 = hpplite_node_flush_batch(w);
        a1 = hpplite_node_anchor(w);
        snprintf(e1b, sizeof e1b, "%s", status_text(w->db, "last_error"));
        hpplite_node_stop_timer(w); w->ownsL1 = 0; w->l1 = NULL; hpplite_node_destroy(w);
    } else snprintf(e1, sizeof e1, "did not open: %s", hpplite_init_error() ? hpplite_init_error() : "no reason given");
    hpplite_l1_mock_advance_time(l1, 400);
    store_names(storeDir, n1, sizeof n1);
    /* 4: a verifier on an empty file dies in batch 4, read by name; then starts again */
    memset(&vo, 0, sizeof vo);
    vo.storeUrl = url; vo.nodeId = "kl_w"; vo.verifyOnly = 1; vo.privkey = kseq;
    d4 = dies_mid_apply(l1, f[5], &vo, 4);
    e4[0] = s4[0] = r4[0] = 0;
    v = test_open_node(tpath(f[5]), l1, &vo);
    if (v) {
        snprintf(e4, sizeof e4, "%s", status_text(v->db, "last_error"));
        snprintf(s4, sizeof s4, "%s", status_text(v->db, "state"));
        text_of(v->db, rows, r4, sizeof r4);
        v->l1 = NULL; hpplite_node_destroy(v);
    } else snprintf(e4, sizeof e4, "did not open: %s", hpplite_init_error() ? hpplite_init_error() : "no reason given");
    printf("(names '%s') (1, a sequencer by name: %s; '%s', state %s, rows '%s'; a row of its own: flush %llu, anchor %llu, '%s'; names '%s') (4, a verifier by name: %s; '%s', state %s, rows '%s') ",
           n0, d1 ? "killed" : "not killed", e1, s1, r1, f1, a1, e1b, n1, d4 ? "killed" : "not killed", e4, s4, r4);
    /* the first host anchors its 4 */
    o.nodeId = "kl_a";
    w = test_open_node(tpath(f[0]), l1, &o);
    if (!w) { hpplite_l1_disconnect(l1); kill(pid, SIGTERM); waitpid(pid, NULL, 0); FAIL("the first host did not open again"); }
    hpplite_node_anchor(w);
    hpplite_node_stop_timer(w); w->ownsL1 = 0; w->l1 = NULL; hpplite_node_destroy(w);
    hpplite_l1_mock_advance_time(l1, 400);
    /* 2: a verifier on an empty file dies in batch 4, anchored now; then starts again */
    memset(&vo, 0, sizeof vo);
    vo.storeUrl = url; vo.nodeId = "kl_v"; vo.verifyOnly = 1; vo.privkey = kseq;
    d2 = dies_mid_apply(l1, f[2], &vo, 4);
    e2[0] = s2[0] = r2[0] = 0;
    v = test_open_node(tpath(f[2]), l1, &vo);
    if (v) {
        snprintf(e2, sizeof e2, "%s", status_text(v->db, "last_error"));
        snprintf(s2, sizeof s2, "%s", status_text(v->db, "state"));
        text_of(v->db, rows, r2, sizeof r2);
        v->l1 = NULL; hpplite_node_destroy(v);
    } else snprintf(e2, sizeof e2, "did not open: %s", hpplite_init_error() ? hpplite_init_error() : "no reason given");
    /* 3: a sequencer on an empty file dies in the anchored batch 4; then starts again */
    o.nodeId = "kl_d";
    d3 = dies_mid_apply(l1, f[3], &o, 4);
    e3[0] = s3[0] = r3[0] = e3b[0] = 0;
    w = test_open_node(tpath(f[3]), l1, &o);
    if (w) {
        snprintf(e3, sizeof e3, "%s", status_text(w->db, "last_error"));
        snprintf(s3, sizeof s3, "%s", status_text(w->db, "state"));
        text_of(w->db, rows, r3, sizeof r3);
        hpplite_node_exec(w, "INSERT INTO t(v) VALUES('mine')", NULL);
        f3 = hpplite_node_flush_batch(w);
        a3 = hpplite_node_anchor(w);
        snprintf(e3b, sizeof e3b, "%s", status_text(w->db, "last_error"));
        hpplite_node_stop_timer(w); w->ownsL1 = 0; w->l1 = NULL; hpplite_node_destroy(w);
    } else snprintf(e3, sizeof e3, "did not open: %s", hpplite_init_error() ? hpplite_init_error() : "no reason given");
    hpplite_l1_mock_advance_time(l1, 400);
    store_names(storeDir, n3, sizeof n3);
    /* what the history is after all three: a verifier on an empty file */
    memset(&vo, 0, sizeof vo);
    vo.storeUrl = url; vo.nodeId = "kl_f"; vo.verifyOnly = 1; vo.privkey = kseq;
    v = test_open_node(tpath(f[4]), l1, &vo);
    rf[0] = 0;
    if (v) { text_of(v->db, rows, rf, sizeof rf); v->l1 = NULL; hpplite_node_destroy(v); }
    printf("(2, a verifier in an anchored batch: %s; '%s', state %s, rows '%s') (3, a sequencer in an anchored batch: %s; '%s', state %s, rows '%s'; a row of its own: flush %llu, anchor %llu, '%s'; names '%s') (a verifier on an empty file: rows '%s') ",
           d2 ? "killed" : "not killed", e2, s2, r2, d3 ? "killed" : "not killed", e3, s3, r3, f3, a3, e3b, n3, rf);
    ok = d1 && d2 && d3 && d4 && strcmp(n0, n1) == 0 && strcmp(n0, n3) == 0 && strcmp(rf, want) == 0;
    /* one that opened is in the state "error" */
    runs = (strncmp(e1, "did not open", 12) != 0 && strcmp(s1, "error") != 0) || (strncmp(e2, "did not open", 12) != 0 && strcmp(s2, "error") != 0)
        || (strncmp(e3, "did not open", 12) != 0 && strcmp(s3, "error") != 0) || (strncmp(e4, "did not open", 12) != 0 && strcmp(s4, "error") != 0);
    hpplite_l1_disconnect(l1);
    kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    if (!ok) FAIL("a node on the file a kill left with half a batch put a batch to the store, or the history is not what it was");
    if (runs) FAIL("a node opened on the file a kill left with half a batch and is not in the state error");
    PASS();
#endif
}


/* The suites' kill() (#426): a store that did not start leaves -1 for its pid, and kill(-1, sig) by an ordinary user
** is the signal for every process of that user. Signal 0 sends nothing, whatever answers */
static void test_kill_refuses_no_child(void) {
    TEST("the suites' kill() refuses a pid that is no child's: -1, every process of the user, and 0, the group (#426)");
    int a = kill(-1, 0), b = kill(0, 0), c = kill(getpid(), 0);
    printf("(kill(-1, 0) = %d, kill(0, 0) = %d, kill(this process, 0) = %d) ", a, b, c);
    if (a != -1 || b != -1) FAIL("a signal for pid -1 or 0 would have gone out");
    if (c != 0) FAIL("a signal for a real pid is refused too");
    PASS();
}

int main(int argc, char **argv) {
    const char *dir = argc > 1 ? argv[1] : getenv("HPPLITE_PIN_SERVICE");
    int port = test_free_port();
    test_suite_init("store", NULL, NULL);
    reset_dir();
    printf("Store client (#11)\n");
    if (!dir) { printf("SKIP: the pin service directory is not given\n"); return 77; }
    test_kill_refuses_no_child();
    if (start_service(dir, port) != 0) { stop_service(); printf("FAIL: the pin service did not start\n"); return 1; }
    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    static const unsigned char k0[32] = { [31] = 0x01 };
    unsigned char da0[20];
    HppliteStore *s = hpplite_store_open(url, k0, 0);
    if (!s) { stop_service(); printf("FAIL: open\n"); return 1; }
    memset(da0, 0xa1, 20);
    hpplite_store_set_bucket(s, da0, 0);
    test_roundtrip(s);
    test_statement(s, url);
    test_errors(s);
    hpplite_store_close(s);
    test_no_kubo_s3();
    test_named(url);
    test_node_status(url);
    test_quote(dir);
    test_protocol(dir);
    test_ranges(url);
    test_ranges_restart(url);
    test_no_anchor_at_close(url);
    test_external_funder(url, dir);
    test_bucket_cap(url);
    test_one_write_per_batch(url);
    test_store_rate_limited(dir);
    test_snapshot_made(url);
    test_long_log_said(url);
    test_history_progress(url);
    test_snapshot_due(url);
    test_snapshot_replica(url);
    test_snapshot_chunks(url);
    test_snapshot_parts(url);
    test_snapshot_parts_refused(url);
    test_keep_parts(url);
    test_keep(url);
    test_list(url);
    test_store_down_at_open(dir);
    test_recovery_store_down(dir);
    test_reads_ahead(dir);
    test_reads_ahead_across_ranges(dir);
    test_runs_of_names(dir);
    test_runs_in_flight(dir);
    test_runs_from_the_first(dir);
    test_sync_stopped_midway(dir);
    test_read_limit(dir);
    test_connections_kept(dir);
    test_restart_store_down(dir);
    test_snapshot_name_refused(dir);
    test_anchor_put_waits(dir, 1);
    test_anchor_put_waits(dir, 0);
    test_manifest_short_hex(url);
    test_snapshot_reused_after_refusal(url);
    test_anchor_timer(url);
    test_first_tick_anchor(url);
    test_anchor_deadline_across_runs(url);
    test_anchor_idle_deadline(url);
    test_recovery(url);
    test_recovery_adopt(url);
    test_adopt_with_bookkeeping(url);
    test_adopt_pruned(url);
    test_stop_nearest_snapshot(url);
    test_stop_past_anchor(url);
    test_recovery_file_held(url);
    test_restart_with_commits(url);
    test_soft_replica(url);
    test_soft_past_ring(url);
    test_soft_disagreement(url);
    test_stale_name_leaves_file(dir);
    test_killed_mid_apply(dir, 1);
    test_killed_mid_apply(dir, 0);
    stop_service();
    remove_dir();
    return test_report();
}
