/*
** HPPLite stores (#11): a hpplite-store/2 store over HTTP (#214, doc/store-protocol.md).
**
** The rollup's bucket: bound at the first write with the node's key (the rollup's sequencer) and a
** funding key derived from it, given an EIP-2612 permit (HPPLITE_STORE_PERMIT) the store pulls what it is owed
** with. put: POST <url>/put?bucket=<da>&height=<n> with the bytes and the sequencer's Content
** signature; names: POST /name/<da>-<height>. A 402 (a write the account cannot cover) is paid once
** from the funding wallet in x402's exact scheme, an EIP-3009 TransferWithAuthorization for the quoted
** top-up, sent back in PAYMENT-SIGNATURE; above HPPLITE_STORE_CAP the call is refused before anything is
** signed. The relay is paid the same way from the node's own key, per call (x402's batch-settlement
** channels were removed in v0.8, #251).
** get: GET <url>/get/<ref>: the bytes.
*/
#include "store.h"
#include "hpplite_sqlite.h"
#include "crypto.h"
#include "cJSON.h"
#include "eth_client.h"
#include "sha256.h"
#include "spend.h"
#include "tls.h"
#include <curl/curl.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <stdio.h>
#include <time.h>
#include <math.h>
#include <unistd.h>


/* a response's bytes, kept; or handed to xSink as they come (#364: a snapshot's chunk is never held whole) */
typedef struct Buf { char *p; size_t n; int (*xSink)(void *, const uint8_t *, size_t); void *pSinkArg; CURL *curl; } Buf;

/* answers held: a window of reads and the manifests among them, and the names of the runs a window may hold (#404) */
#define STORE_HELD_MAX (HPPLITE_STORE_AHEAD_MAX * (HPPLITE_STORE_RUN_MAX + 3))
#define STORE_RUN_BYTES ((size_t)4 << 20)               /* where a run's body stops (doc/store-protocol.md) */

struct HppliteStore {
    char *url;                      /* as given, no trailing slash: what the status row shows */
    char *base;                     /* http(s)://host:port the requests go to */
    int hasKey;
    HppliteKeypair kp;
    unsigned char address[20];
    uint64_t cap;
    uint64_t validFor;              /* seconds an authorization stays valid (a test chain whose clock ran ahead needs more) */
    uint64_t spent;
    int calls;                      /* ...paid calls */
    int nOk;                        /* puts and gets that succeeded */
    size_t lastBytes;               /* the last put's size: what a quote is for */
    int hasPayment;                 /* the provider's /status named its asset and prices (#11) */
    unsigned char asset[20];
    uint64_t payChainId;
    uint64_t pricePerByte, pricePerPin;
    double pricePerMiBMonth;        /* per MiB per 30 days, fractions allowed (#172) */
    uint64_t retentionSeconds;      /* what a put buys */
    int lastFailure;                /* HPPLITE_STORE_FAIL_* */
    long lastStatus;                /* the HTTP status of the last request, -1 none since taken (#229) */
    int hasSigner;                  /* the provider's /status named its signer and domain */
    unsigned char signer[20];
    unsigned char payTo[20];        /* the receipt domain's verifyingContract */
    uint64_t chainId;
    int isRelay;                    /* opened for relay= (#126): its messages name the relay and relaycap */
    char protocol[48];              /* what /status says it speaks ("hpplite-store/1"; empty: a service from before #188) */
    HppliteSpend *spend;            /* the node's ledger (#173): HPPLITE_SPEND_CAP checked before signing, charges recorded; not owned */
    /* hpplite-store/2 (#214, doc/store-protocol.md): the rollup's bucket, paid from a funding wallet */
    int v2;                         /* /status says hpplite-store/2 */
    int runs;                       /* ...and lists "names" among its reads: GET /names answers a run of them (#404) */
    int hasBucket;                  /* bucketDa below is set (hpplite_store_set_bucket) */
    unsigned char bucketDa[20];
    int bound;                      /* the store has the bucket bound to this node's funding wallet */
    time_t boundChecked;            /* when that was last asked */
    int hasFund;                    /* the funding key: derived from the node's key */
    int external;                   /* funder= (#272): fundAddr is another's wallet; no key, no binding, no permit from here */
    int retryAfter;                 /* the last answer's Retry-After on a 429 or 503, seconds (somaro#48); 0: none */
    volatile int noWait;            /* a read answered 429 is not waited for: the node is closing (#402) */
    int saidLimited;                /* the store's read limit, said once */
    int saidWriteLimited;           /* and its limit of a bucket's writes, at an anchor's put (#407) */
    long nRequests, nConnects;      /* the requests sent, and the connections opened for them (#405) */
    CURL *curl;                     /* the client's handle and, in it, the connection of its last request (#405) */
    CURLM *multi;                   /* ...and the connections of its reads ahead */
    volatile int curlBusy, multiBusy;   /* one request at a time on the handle (a request that finds it taken makes its own), one caller on the reads ahead */
    uint64_t (*xChainTime)(void *); /* the chain's time for a payment's validity window (somaro: a host clock stepped back); 0: not read */
    void *pChainTimeArg;
    int clockSaid;                  /* the host's clock off the chain's (or the chain's unread), said once */
    int funderWait;                 /* the last refusal is the funder's to lift: not bound, not covered (#272), its daily cap (#288) */
    HppliteKeypair fundKp;
    unsigned char fundAddr[20];
    uint64_t permitCap;             /* HPPLITE_STORE_PERMIT: what the permit lets the store pull (0: none, the 402s are paid) */
    /* the token this node pays in (HPPLITE_PAY_ASSET, #358): usdc, chip, hpp or an address, one of the store's
    ** buckets.assets (and of a relay's offers); unset, the store's first asset as before */
    char payWant[48];
    int payHave;                    /* resolved against buckets.assets: the fields below are the token's */
    unsigned char payAsset[20];
    char payName[64], payVersion[16];
    int payDecimals;
    uint64_t payUnitsPerToken;      /* the credit (micro-USD) one whole token buys */
    char *rpc;                      /* the node's RPC: a permit in a token the account has not used needs the chain's nonce */
    time_t permitChecked;
    unsigned char spender[20];      /* who the permit names (/status buckets.spender) */
    char assetName[64], assetVersion[16];   /* the asset's EIP-712 domain, for the permit */
    uint64_t pricePerWrite;
    int64_t coveredUntil;           /* from the last statement or bucket read; -1: not known */
    char bucketState[16];
    char error[640];
    char paidBy[128];               /* who signed the last payment and in what: said when the service refuses it (#372) */
    int payOwn;                     /* a relay's payments are signed by the node key's own wallet: it paid where the funding wallet was refused (#371) */
    int noFund;                     /* funder= (#272): this node has no funding wallet, and its relay is paid by the key's own */
    HppliteCrypto *crypto;
    /* reads asked ahead (#195, #413): a GET's 200 answer by its path, held in the order it came and taken once;
    ** and the reads in flight, each in a slot that stays where it is while its answer is written into it */
    struct { char *path; char *p; size_t n; time_t at; } aAhead[STORE_HELD_MAX];
    char *aWant[3 * HPPLITE_STORE_AHEAD_MAX];   /* asked ahead at the last asking and not begun: no slot was free (#420) */
    char *aBegun[3 * HPPLITE_STORE_AHEAD_MAX];  /* ...and those of them begun since, for the next asking to count */
    int nWant, nBegun;
    int nAhead;
    struct { CURL *h; char *path; Buf out; char runDa[41]; uint64_t runFrom; int runLimit; } aFly[HPPLITE_STORE_AHEAD_MAX];  /* runLimit: a run of names (#404) */
    int nFly;
};

static void deriveFund(HppliteStore *s, const uint8_t privkey[32]);
static int ensureBucket(HppliteStore *s);
static void storeDigest(HppliteStore *s, const char *zType, const unsigned char *words, size_t nWords, unsigned char out[32]);
static int signWith(HppliteStore *s, HppliteKeypair *kp, const unsigned char digest[32], unsigned char sig[65]);
static void lowerHex(const unsigned char *b, size_t n, char *out);
/* A 429 at a write, nothing charged either way. bucket_capped (#274): the funder bounded the bucket's day and the write
** waits for the window. Any other (#280): the store's own rate limit, in its words; the write waits for the next flush */
static void storeBusy(HppliteStore *s, const char *zBody) {
    cJSON *r = zBody ? cJSON_Parse(zBody) : NULL;
    cJSON *e = r ? cJSON_GetObjectItem(r, "error") : NULL;
    cJSON *d = r ? cJSON_GetObjectItem(r, "detail") : NULL;
    if (e && cJSON_IsString(e) && strcmp(e->valuestring, "bucket_capped") == 0) {
        snprintf(s->error, sizeof s->error, "the bucket's daily cap is reached, set by its funder; the write waits for the next window (%.160s)",
                 d && cJSON_IsString(d) ? d->valuestring : "429 bucket_capped");
        s->funderWait = 1;              /* the funder's to lift, or the window's: said once per episode (#288) */
    } else
        snprintf(s->error, sizeof s->error, "the store's rate limit is reached; the write waits for the next flush (%.160s)",
                 e && cJSON_IsString(e) ? e->valuestring : "429");
    cJSON_Delete(r);
}

static size_t bufWrite(void *data, size_t size, size_t nmemb, void *arg) {
    Buf *b = (Buf *)arg;
    size_t n = size * nmemb;
    char *q;
    if (b->xSink) {
        long status = 200;
        if (b->curl) curl_easy_getinfo(b->curl, CURLINFO_RESPONSE_CODE, &status);
        if (status != 200) return n;            /* an error's body is not the object's bytes: the read may be asked again (#402) */
        if (b->xSink(b->pSinkArg, (const uint8_t *)data, n) != 0) return 0;
        b->n += n;
        return n;
    }
    q = realloc(b->p, b->n + n + 1);
    if (!q) return 0;
    memcpy(q + b->n, data, n);
    b->n += n;
    q[b->n] = 0;
    b->p = q;
    return n;
}

/* One request; the body, the status and the one response header we care about */
static int nameOk(const char *zName);

/* one request done on this handle: counted, with the connections curl opened for it (0: one it had was used) */
static void storeCount(HppliteStore *s, CURL *c) {
    long n = 0;
    s->nRequests++;
    if (curl_easy_getinfo(c, CURLINFO_NUM_CONNECTS, &n) == CURLE_OK) s->nConnects += n;
}

void hpplite_store_traffic(HppliteStore *s, long *pnRequests, long *pnConnects) {
    if (pnRequests) *pnRequests = s ? s->nRequests : 0;
    if (pnConnects) *pnConnects = s ? s->nConnects : 0;
}

/* how many reads a prefetch keeps in flight: HPPLITE_STORE_PARALLEL (1: none ahead), default 8 */
int hpplite_store_parallel(void) {
    const char *z = getenv("HPPLITE_STORE_PARALLEL");
    int n = z && z[0] ? atoi(z) : 8;
    return n < 1 ? 1 : n > HPPLITE_STORE_AHEAD_MAX ? HPPLITE_STORE_AHEAD_MAX : n;
}

/* === reads asked ahead (#195, #413) ===
** A far store's round trip is paid by every read, and a rebuild reads its batches in order: the ones it will ask
** for next are asked for before it comes to them, on the client's multi handle and the connections it keeps
** (#405), and what a read finds held it takes. The reads ahead were made in groups that the caller waited for whole
** (#195): a group waits for its slowest, and nothing is in flight while the caller applies what it read. Now a read
** ahead is started and left in flight; the caller's next call starts the next, and a read waits only for its own
** answer. One caller at a time has the reads ahead (multiBusy): another finds nothing held and asks plainly */
static int aheadLock(HppliteStore *s) { return !__sync_lock_test_and_set(&s->multiBusy, 1); }
static void aheadUnlock(HppliteStore *s) { __sync_lock_release(&s->multiBusy); }

static void aheadDrop(HppliteStore *s, int i) {
    sqlite3_free(s->aAhead[i].path);
    free(s->aAhead[i].p);
    memmove(&s->aAhead[i], &s->aAhead[i + 1], (size_t)(s->nAhead - i - 1) * sizeof s->aAhead[0]);
    s->nAhead--;
}

/* the answer held for this path, or -1. One older than 30 s is not held any more: what is read ahead is read at
** once, and a name's bytes may change (a store that served a batch the chain then did not commit) */
static int aheadHeld(HppliteStore *s, const char *path) {
    for (int i = 0; i < s->nAhead; i++) {
        if (strcmp(s->aAhead[i].path, path) != 0) continue;
        if (time(NULL) - s->aAhead[i].at <= 30) return i;
        aheadDrop(s, i);
        return -1;
    }
    return -1;
}

/* the slot this path is in flight in, or -1. A name is in flight too while a run that covers its height is (#404) */
static int aheadFlying(HppliteStore *s, const char *path) {
    int named = strncmp(path, "/name/", 6) == 0 && strlen(path) > 47 && path[46] == '-';
    uint64_t h = named ? strtoull(path + 47, NULL, 10) : 0;
    for (int i = 0; i < HPPLITE_STORE_AHEAD_MAX; i++) {
        if (!s->aFly[i].h) continue;
        if (strcmp(s->aFly[i].path, path) == 0) return i;
        if (named && s->aFly[i].runLimit && h >= s->aFly[i].runFrom && h - s->aFly[i].runFrom < (uint64_t)s->aFly[i].runLimit
            && strncmp(s->aFly[i].runDa, path + 6, 40) == 0) return i;
    }
    return -1;
}

/* A GET of this path begun in a free slot: 1, or 0. "/names/<da>?from=<h>&limit=<n>" is a run of names (#404) */
static int aheadStart(HppliteStore *s, const char *path) {
    char url[1200];
    int k;
    unsigned long long from = 0;
    int limit = 0;
    CURL *h;
    for (k = 0; k < HPPLITE_STORE_AHEAD_MAX && s->aFly[k].h; k++);
    if (k == HPPLITE_STORE_AHEAD_MAX || !(h = curl_easy_init())) return 0;
    memset(&s->aFly[k], 0, sizeof s->aFly[k]);
    if (!(s->aFly[k].path = sqlite3_mprintf("%s", path))) { curl_easy_cleanup(h); return 0; }
    if (strncmp(path, "/names/", 7) == 0 && strlen(path) > 48 && sscanf(path + 47, "?from=%llu&limit=%d", &from, &limit) == 2 && limit > 0) {
        memcpy(s->aFly[k].runDa, path + 7, 40);
        s->aFly[k].runFrom = from;
        s->aFly[k].runLimit = limit;
    }
    snprintf(url, sizeof url, "%s%s", s->base, path);
    curl_easy_setopt(h, CURLOPT_URL, url);
    hpplite_tls_trust(h);
    curl_easy_setopt(h, CURLOPT_TIMEOUT, 60L);
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, bufWrite);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, &s->aFly[k].out);
    if (curl_multi_add_handle(s->multi, h) != CURLM_OK) {
        curl_easy_cleanup(h);
        sqlite3_free(s->aFly[k].path);
        memset(&s->aFly[k], 0, sizeof s->aFly[k]);
        return 0;
    }
    s->aFly[k].h = h;
    s->nFly++;
    return 1;
}

/* A run's answer (#404): each name's record behind its 4-byte length, in the order of the heights from `from`.
** Each is held as the answer of its read by name; one held already stays. How many heights the answer gave */
static int runHold(HppliteStore *s, const char *da, uint64_t from, int limit, const char *p, size_t n) {
    int k = 0;
    size_t at = 0;
    while (k < limit && n - at >= 4) {
        size_t len = ((size_t)(uint8_t)p[at] << 24) | ((size_t)(uint8_t)p[at + 1] << 16) | ((size_t)(uint8_t)p[at + 2] << 8) | (size_t)(uint8_t)p[at + 3];
        char *path, *q;
        at += 4;
        if (len < 97 || len > n - at) break;            /* not a record: what came before it is kept */
        if (!(path = sqlite3_mprintf("/name/%s-%llu", da, (unsigned long long)(from + (uint64_t)k)))) break;
        if (aheadHeld(s, path) >= 0) {
            sqlite3_free(path);
        } else {
            if (!(q = malloc(len + 1))) { sqlite3_free(path); break; }
            memcpy(q, p + at, len);
            q[len] = 0;
            if (s->nAhead == STORE_HELD_MAX) aheadDrop(s, 0);
            s->aAhead[s->nAhead].path = path;
            s->aAhead[s->nAhead].p = q; s->aAhead[s->nAhead].n = len;
            s->aAhead[s->nAhead].at = time(NULL);
            s->nAhead++;
        }
        at += len;
        k++;
    }
    return k;
}

/* this read ahead is not to be begun: it is held or in flight - a run, where its first name is (its own path is
** never held: its answer is held name by name) */
static int aheadHas(HppliteStore *s, const char *path) {
    unsigned long long from = 0;
    char name[120];
    if (aheadHeld(s, path) >= 0 || aheadFlying(s, path) >= 0) return 1;
    if (strncmp(path, "/names/", 7) != 0 || strlen(path) < 48 || sscanf(path + 47, "?from=%llu", &from) != 1) return 0;
    snprintf(name, sizeof name, "/name/%.40s-%llu", path + 7, from);
    return aheadHeld(s, name) >= 0 || aheadFlying(s, name) >= 0;
}

static int runsFull(HppliteStore *s, int par);

static void wantClear(HppliteStore *s) {
    while (s->nWant) sqlite3_free(s->aWant[--s->nWant]);
}
static void begunClear(HppliteStore *s) {
    while (s->nBegun) sqlite3_free(s->aBegun[--s->nBegun]);
}
static int begunHas(HppliteStore *s, const char *path) {
    for (int i = 0; i < s->nBegun; i++) if (strcmp(s->aBegun[i], path) == 0) return 1;
    return 0;
}

/* What was asked ahead and found no slot is begun, in its order, as slots come free (#420): the caller may be
** waiting for one read - a run of some seconds - while the short ones around it come back, and it asks for nothing
** while it waits. One begun here is remembered until the next asking, which counts it as come to whatever became
** of it: a caller that asks for a run once does not ask for it again. How many were begun */
static int wantStart(HppliteStore *s) {
    int par = hpplite_store_parallel(), k = 0, started = 0;
    for (; k < s->nWant; k++) {
        if (aheadHas(s, s->aWant[k])) continue;
        if (s->nFly >= par) break;
        if (strncmp(s->aWant[k], "/names/", 7) == 0 && runsFull(s, par)) break;
        if (!aheadStart(s, s->aWant[k])) break;
        started++;
        if (s->nBegun < 3 * HPPLITE_STORE_AHEAD_MAX) { s->aBegun[s->nBegun++] = s->aWant[k]; s->aWant[k] = NULL; }
    }
    for (int i = 0; i < k; i++) sqlite3_free(s->aWant[i]);
    memmove(&s->aWant[0], &s->aWant[k], (size_t)(s->nWant - k) * sizeof s->aWant[0]);
    s->nWant -= k;
    return started;
}

/* the reads in flight that are done: a 200's bytes are held for the read that asks for them (the oldest held gives
** way when there is no room); any other answer is dropped, and the read itself asks again and says why. A run's
** 200 is held name by name, and one that ended before its limit - at the bytes a body stops at, or where a store
** chose to - is asked again from where it ended, in the slot it had: where the names end, that one is a 404 (#404) */
static void aheadHarvest(HppliteStore *s) {
    CURLMsg *msg;
    int left, again = 0;
    while ((msg = curl_multi_info_read(s->multi, &left))) {
        CURL *h = msg->easy_handle;
        long status = 0;
        int i;
        if (msg->msg != CURLMSG_DONE) continue;
        if (msg->data.result == CURLE_OK) curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &status);
        for (i = 0; i < HPPLITE_STORE_AHEAD_MAX && s->aFly[i].h != h; i++);
        storeCount(s, h);
        curl_multi_remove_handle(s->multi, h);
        curl_easy_cleanup(h);
        if (i == HPPLITE_STORE_AHEAD_MAX) continue;
        if (s->aFly[i].runLimit) {
            int got = status == 200 && s->aFly[i].out.p ? runHold(s, s->aFly[i].runDa, s->aFly[i].runFrom, s->aFly[i].runLimit, s->aFly[i].out.p, s->aFly[i].out.n) : 0;
            char *more = got > 0 && got < s->aFly[i].runLimit
                ? sqlite3_mprintf("/names/%s?from=%llu&limit=%d", s->aFly[i].runDa, (unsigned long long)(s->aFly[i].runFrom + (uint64_t)got), s->aFly[i].runLimit - got) : NULL;
            sqlite3_free(s->aFly[i].path);
            free(s->aFly[i].out.p);
            memset(&s->aFly[i], 0, sizeof s->aFly[i]);
            s->nFly--;
            if (more) { again += aheadStart(s, more); sqlite3_free(more); }
            continue;
        }
        if (status == 200 && !s->aFly[i].out.p && (s->aFly[i].out.p = malloc(1))) s->aFly[i].out.p[0] = 0;
        if (status == 200 && s->aFly[i].out.p) {
            if (s->nAhead == STORE_HELD_MAX) aheadDrop(s, 0);
            s->aAhead[s->nAhead].path = s->aFly[i].path;
            s->aAhead[s->nAhead].p = s->aFly[i].out.p; s->aAhead[s->nAhead].n = s->aFly[i].out.n;
            s->aAhead[s->nAhead].at = time(NULL);
            s->nAhead++;
        } else {
            sqlite3_free(s->aFly[i].path);
            free(s->aFly[i].out.p);
        }
        memset(&s->aFly[i], 0, sizeof s->aFly[i]);
        s->nFly--;
    }
    again += wantStart(s);
    if (again) curl_multi_perform(s->multi, &left);     /* the rest of a run, and what waited for a slot, go out now */
}

/* what has come for the reads in flight is taken in; nothing is waited for */
static void aheadPump(HppliteStore *s) {
    int running = 0;
    if (!s->multi || !s->nFly) return;
    curl_multi_perform(s->multi, &running);
    aheadHarvest(s);
}

/* a plain GET asked ahead: its answer, taken (1), or not there (0). One still in flight is waited for, and it
** alone: the others go on while the caller works on this one */
static int aheadTake(HppliteStore *s, const char *path, Buf *out) {
    int i, got = 0;
    if (!aheadLock(s)) return 0;
    aheadPump(s);
    while (aheadFlying(s, path) >= 0 && !s->noWait) {
        int running = 0, ready = 0;
        if (curl_multi_perform(s->multi, &running) != CURLM_OK) break;
        aheadHarvest(s);
        if (aheadFlying(s, path) < 0) break;
        curl_multi_poll(s->multi, NULL, 0, 1000, &ready);
    }
    if ((i = aheadHeld(s, path)) >= 0) {
        out->p = s->aAhead[i].p; out->n = s->aAhead[i].n;
        s->aAhead[i].p = NULL;
        aheadDrop(s, i);
        got = 1;
    }
    aheadUnlock(s);
    return got;
}

/* at close: what is held, and what is still in flight */
static void aheadClear(HppliteStore *s) {
    wantClear(s);
    begunClear(s);
    while (s->nAhead) aheadDrop(s, s->nAhead - 1);
    for (int i = 0; i < HPPLITE_STORE_AHEAD_MAX; i++) {
        if (!s->aFly[i].h) continue;
        if (s->multi) curl_multi_remove_handle(s->multi, s->aFly[i].h);
        curl_easy_cleanup(s->aFly[i].h);
        sqlite3_free(s->aFly[i].path);
        free(s->aFly[i].out.p);
        memset(&s->aFly[i], 0, sizeof s->aFly[i]);
    }
    s->nFly = 0;
}

/* a run begun now would pass what the runs may hold: the bytes held of names and a body for each run in flight,
** against a body for each read that may be in flight (#404) */
static int runsFull(HppliteStore *s, int par) {
    size_t held = 0;
    int flying = 0;
    for (int i = 0; i < s->nAhead; i++) if (strncmp(s->aAhead[i].path, "/name/", 6) == 0) held += s->aAhead[i].n;
    for (int i = 0; i < HPPLITE_STORE_AHEAD_MAX; i++) if (s->aFly[i].h && s->aFly[i].runLimit) flying++;
    return held + (size_t)(flying + 1) * STORE_RUN_BYTES > (size_t)par * STORE_RUN_BYTES;
}

/* GET these paths ahead, in their order, as many as fit in flight; one held or in flight already, or begun from
** what the last asking left, is passed over, whether or not a slot is free. How many of the first were passed over
** or begun: the ones after them were not come to, and are kept in place of what was kept before - begun as slots
** come free, until the next asking (#420) */
static int storeAhead(HppliteStore *s, char **paths, int n) {
    int par = hpplite_store_parallel(), added = 0, running = 0, i = 0;
    if (!s || n <= 0 || par <= 1 || !aheadLock(s)) return 0;
    if (!s->multi) s->multi = curl_multi_init();
    if (s->multi) {
        aheadPump(s);
        for (i = 0; i < n; i++) {
            if (!paths[i] || aheadHas(s, paths[i]) || begunHas(s, paths[i])) continue;
            if (s->nFly >= par) break;
            if (strncmp(paths[i], "/names/", 7) == 0 && runsFull(s, par)) break;
            if (!aheadStart(s, paths[i])) break;
            added++;
        }
        begunClear(s);
        wantClear(s);
        for (int j = i; j < n && s->nWant < 3 * HPPLITE_STORE_AHEAD_MAX; j++)
            if (paths[j] && (s->aWant[s->nWant] = sqlite3_mprintf("%s", paths[j]))) s->nWant++;
        if (added) {                            /* the requests go out now, not at the caller's next call */
            curl_multi_perform(s->multi, &running);
            aheadHarvest(s);
        }
    }
    aheadUnlock(s);
    return i;
}

void hpplite_store_ahead_refs(HppliteStore *s, const char *const *zRefs, int n) {
    char *paths[2 * HPPLITE_STORE_AHEAD_MAX];
    int k = 0;
    for (int i = 0; i < n && k < 2 * HPPLITE_STORE_AHEAD_MAX; i++)
        if (zRefs[i] && zRefs[i][0] && strlen(zRefs[i]) <= 500 && !strchr(zRefs[i], '/')) paths[k++] = sqlite3_mprintf("/get/%s", zRefs[i]);
    storeAhead(s, paths, k);
    for (int i = 0; i < k; i++) sqlite3_free(paths[i]);
}

void hpplite_store_ahead_names(HppliteStore *s, const char *const *zNames, int n) {
    char *paths[HPPLITE_STORE_AHEAD_MAX];
    int k = 0;
    for (int i = 0; i < n && k < HPPLITE_STORE_AHEAD_MAX; i++)
        if (zNames[i] && nameOk(zNames[i])) paths[k++] = sqlite3_mprintf("/name/%s", zNames[i]);
    storeAhead(s, paths, k);
    for (int i = 0; i < k; i++) sqlite3_free(paths[i]);
}

int hpplite_store_runs(HppliteStore *s) { return s && s->runs && hpplite_store_parallel() > 1; }

int hpplite_store_ahead(HppliteStore *s, const HppliteStoreAhead *a, int n) {
    char *paths[3 * HPPLITE_STORE_AHEAD_MAX];
    int k = 0, done;
    for (; k < n && k < 3 * HPPLITE_STORE_AHEAD_MAX; k++) {         /* an entry that is neither is passed over */
        paths[k] = NULL;
        if (a[k].zRef) {
            if (a[k].zRef[0] && strlen(a[k].zRef) <= 500 && !strchr(a[k].zRef, '/')) paths[k] = sqlite3_mprintf("/get/%s", a[k].zRef);
        } else if (a[k].zDa && strlen(a[k].zDa) == 40 && a[k].limit >= 1 && a[k].limit <= HPPLITE_STORE_RUN_MAX) {
            paths[k] = sqlite3_mprintf("/names/%s?from=%llu&limit=%d", a[k].zDa, (unsigned long long)a[k].from, a[k].limit);
        }
    }
    done = storeAhead(s, paths, k);
    for (int i = 0; i < k; i++) sqlite3_free(paths[i]);
    return done;
}

uint8_t *hpplite_store_take_named(HppliteStore *s, const char *zName, size_t *pLen) {
    Buf out = {0};
    char path[120];
    if (pLen) *pLen = 0;
    if (!s || !nameOk(zName) || !(s->nAhead || s->nFly)) return NULL;
    snprintf(path, sizeof path, "/name/%s", zName);
    if (!aheadTake(s, path, &out) || !out.p || out.n < 98) { free(out.p); return NULL; }
    out.n -= 97;
    out.p[out.n] = 0;
    if (pLen) *pLen = out.n;
    return (uint8_t *)out.p;
}

uint8_t *hpplite_store_ahead_copy(HppliteStore *s, const char *zRef, size_t *pLen) {
    char path[600];
    uint8_t *p = NULL;
    int i;
    if (pLen) *pLen = 0;
    if (!s || !zRef || !zRef[0] || strlen(zRef) > 500 || strchr(zRef, '/') || !(s->nAhead || s->nFly) || !aheadLock(s)) return NULL;
    snprintf(path, sizeof path, "/get/%s", zRef);
    aheadPump(s);
    if ((i = aheadHeld(s, path)) >= 0 && (p = malloc(s->aAhead[i].n + 1))) {
        memcpy(p, s->aAhead[i].p, s->aAhead[i].n + 1);
        if (pLen) *pLen = s->aAhead[i].n;
    }
    aheadUnlock(s);
    return p;
}

static long storeRequest(HppliteStore *s, const char *method, const char *path, const uint8_t *body, size_t bodyLen,
                         const char *extraHeader, Buf *out, char **pzPaymentRequired, char **pzPaymentResponse) {
    if (!body && !extraHeader && !pzPaymentRequired && strcmp(method, "GET") == 0 && (s->nAhead || s->nFly) && out && !out->xSink && aheadTake(s, path, out)) {
        s->lastStatus = 200;                    /* asked ahead (#195) */
        s->retryAfter = 0;
        return 200;
    }
    CURL *c = NULL;
    struct curl_slist *hdrs = NULL;
    Buf headers = {0};
    char url[1200];
    long status = 0;
    int kept = 0;
    /* The client's own handle (#405): a request made a handle and with it a connection - a TCP and a TLS handshake
    ** for every put and every read, and a rebuild from a near store opened them faster than the machine gives its
    ** local ports back. The handle is kept for the client's life and reset for each request: its connection stays */
    if (!__sync_lock_test_and_set(&s->curlBusy, 1)) {
        if (!s->curl) s->curl = curl_easy_init();
        if (s->curl) { c = s->curl; curl_easy_reset(c); kept = 1; } else __sync_lock_release(&s->curlBusy);
    }
    if (!c && !(c = curl_easy_init())) return 0;
    if (out) out->curl = c;
    snprintf(url, sizeof url, "%s%s", s->base, path);
    curl_easy_setopt(c, CURLOPT_URL, url);
    hpplite_tls_trust(c);                               /* the certificates to trust (#269, #377) */
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 60L);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, bufWrite);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, out);
    curl_easy_setopt(c, CURLOPT_HEADERFUNCTION, bufWrite);
    curl_easy_setopt(c, CURLOPT_HEADERDATA, &headers);
    if (body) {
        curl_easy_setopt(c, CURLOPT_POST, 1L);
        curl_easy_setopt(c, CURLOPT_POSTFIELDS, body);
        curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, (long)bodyLen);
        hdrs = curl_slist_append(hdrs, "Content-Type: application/octet-stream");
    } else if (strcmp(method, "POST") == 0) {
        curl_easy_setopt(c, CURLOPT_POST, 1L);
        curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, 0L);
    }
    if (extraHeader) {
        /* one header per line */
        const char *h = extraHeader, *nl;
        for (; *h; h = nl ? nl + 1 : h + strlen(h)) {
            char *line;
            nl = strchr(h, '\n');
            line = sqlite3_mprintf("%.*s", (int)(nl ? (size_t)(nl - h) : strlen(h)), h);   /* a payment header runs to kilobytes */
            if (line && line[0]) hdrs = curl_slist_append(hdrs, line);
            sqlite3_free(line);
            if (!nl) break;
        }
    }
    if (hdrs) curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);
    CURLcode rc = curl_easy_perform(c);
    if (rc != CURLE_OK) {
        /* a certificate that could not be checked says so, and the remedy (#377) */
        if (!hpplite_tls_failed(rc, url, s->error, sizeof s->error)) snprintf(s->error, sizeof s->error, "store unreachable: %s", url);
    } else {
        curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
    }
    storeCount(s, c);
    s->lastStatus = status;
    s->retryAfter = 0;
    /* the x402 headers, case-insensitively */
    if (headers.p) {
        char *line = headers.p, *next;
        for (; line && *line; line = next) {
            size_t len;
            next = strchr(line, '\n');
            if (next) next++;
            len = next ? (size_t)(next - line) : strlen(line);
            while (len && (line[len - 1] == '\n' || line[len - 1] == '\r')) len--;
            if (pzPaymentRequired && len > 17 && strncasecmp(line, "PAYMENT-REQUIRED:", 17) == 0) {
                const char *v = line + 17;
                while (*v == ' ') v++;
                *pzPaymentRequired = sqlite3_mprintf("%.*s", (int)(len - (v - line)), v);
            } else if ((status == 429 || status == 503) && len > 12 && strncasecmp(line, "Retry-After:", 12) == 0) {   /* 503: a relay's send queue (operators#45) */
                long ra = strtol(line + 12, NULL, 10);         /* seconds; an HTTP date is taken as none */
                s->retryAfter = ra > 0 ? (int)(ra < 3600 ? ra : 3600) : 0;
            } else if (pzPaymentResponse && len > 17 && strncasecmp(line, "PAYMENT-RESPONSE:", 17) == 0) {
                const char *v = line + 17;
                while (*v == ' ') v++;
                *pzPaymentResponse = sqlite3_mprintf("%.*s", (int)(len - (v - line)), v);
            }
        }
        free(headers.p);
    }
    curl_slist_free_all(hdrs);
    if (kept) __sync_lock_release(&s->curlBusy); else curl_easy_cleanup(c);
    return status;
}

/* === base64 (the x402 headers) === */

static const char b64chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *b64encode(const unsigned char *in, size_t n) {
    char *out = sqlite3_malloc((int)((n + 2) / 3 * 4 + 1)), *p = out;
    size_t i;
    if (!out) return NULL;
    for (i = 0; i + 2 < n; i += 3) {
        *p++ = b64chars[in[i] >> 2];
        *p++ = b64chars[((in[i] & 3) << 4) | (in[i + 1] >> 4)];
        *p++ = b64chars[((in[i + 1] & 15) << 2) | (in[i + 2] >> 6)];
        *p++ = b64chars[in[i + 2] & 63];
    }
    if (i < n) {
        *p++ = b64chars[in[i] >> 2];
        if (i + 1 < n) {
            *p++ = b64chars[((in[i] & 3) << 4) | (in[i + 1] >> 4)];
            *p++ = b64chars[(in[i + 1] & 15) << 2];
        } else {
            *p++ = b64chars[(in[i] & 3) << 4];
            *p++ = '=';
        }
        *p++ = '=';
    }
    *p = 0;
    return out;
}

static unsigned char *b64decode(const char *in, size_t *pLen) {
    size_t n = strlen(in), i, o = 0;
    unsigned char *out = malloc(n / 4 * 3 + 4);
    unsigned v = 0;
    int bits = 0;
    if (!out) return NULL;
    for (i = 0; i < n; i++) {
        const char *q = strchr(b64chars, in[i]);
        if (in[i] == '=' ) break;
        if (!q || !in[i]) continue;
        v = (v << 6) | (unsigned)(q - b64chars);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (unsigned char)((v >> bits) & 0xff);
        }
    }
    out[o] = 0;
    *pLen = o;
    return out;
}

/* === x402: the exact scheme, EIP-3009 === */

static void wordInt(uint64_t v, unsigned char out[32]) {
    int i;
    memset(out, 0, 32);
    for (i = 0; i < 8; i++) out[31 - i] = (unsigned char)(v >> (8 * i));
}

/* token amounts past 64 bits (#358: HPP has 18 decimals, $20 of it is 2e21 units) */
typedef unsigned __int128 u128;
static void wordU128(u128 v, unsigned char out[32]) {
    int i;
    memset(out, 0, 32);
    for (i = 0; i < 16; i++) out[31 - i] = (unsigned char)(v >> (8 * i));
}
static u128 parseU128(const char *z) {
    u128 v = 0;
    if (!z) return 0;
    while (*z >= '0' && *z <= '9') v = v * 10 + (u128)(*z++ - '0');
    return v;
}
static void fmtU128(u128 v, char out[48]) {
    char tmp[48];
    int n = 0, i;
    do { tmp[n++] = (char)('0' + (int)(v % 10)); v /= 10; } while (v && n < 47);
    for (i = 0; i < n; i++) out[i] = tmp[n - 1 - i];
    out[n] = 0;
}
/* does a token offered (its name, its address) answer HPPLITE_PAY_ASSET? an address must be the token's; a word
** is matched against the name: usdc / usdc.e, chip, hpp (HousePartyProtocol), else a part of the name */
static int payMatches(const char *want, const char *name, const char *addr) {
    char w[48], n[96];
    size_t i, k;
    if (!want || !want[0]) return 0;
    if (strncmp(want, "0x", 2) == 0 || strncmp(want, "0X", 2) == 0) return addr && strcasecmp(want, addr) == 0;
    for (i = 0, k = 0; want[i] && k + 1 < sizeof w; i++) if (isalnum((unsigned char)want[i])) w[k++] = (char)tolower((unsigned char)want[i]);
    w[k] = 0;
    for (i = 0, k = 0; name && name[i] && k + 1 < sizeof n; i++) if (isalnum((unsigned char)name[i])) n[k++] = (char)tolower((unsigned char)name[i]);
    n[k] = 0;
    if (!w[0] || !n[0]) return 0;
    if (strcmp(w, "usdc") == 0 || strcmp(w, "usdce") == 0) return strstr(n, "usdc") != NULL;
    if (strcmp(w, "hpp") == 0) return strstr(n, "housepartyprotocol") != NULL || strcmp(n, "hpp") == 0;
    return strstr(n, w) != NULL;
}

static int wordAddress(const char *hex, unsigned char out[32]) {
    memset(out, 0, 32);
    return (hex && strlen(hex) == 42 && hpplite_hex_to_bytes(hex + 2, out + 12, 20) >= 0) ? 0 : -1;
}

/* EIP-712 (#11): what a payment signs */
static void typedHash(const unsigned char domain[32], const unsigned char structHash[32], unsigned char out[32]) {
    unsigned char pre[66];
    pre[0] = 0x19; pre[1] = 0x01;
    memcpy(pre + 2, domain, 32);
    memcpy(pre + 34, structHash, 32);
    hpplite_keccak256(pre, 66, out);
}

static void domainOf(const char *zName, const char *zVersion, uint64_t chainId, const unsigned char contract[32], unsigned char out[32]) {
    static const char zDomainType[] = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
    unsigned char w[160];
    hpplite_keccak256((const unsigned char *)zDomainType, sizeof(zDomainType) - 1, w);
    hpplite_keccak256((const unsigned char *)zName, strlen(zName), w + 32);
    hpplite_keccak256((const unsigned char *)zVersion, strlen(zVersion), w + 64);
    wordInt(chainId, w + 96);
    memcpy(w + 128, contract, 32);
    hpplite_keccak256(w, 160, out);
}

/* The EIP-712 digests the node signs, pure so a test checks them against operators/conformance/vectors.json (#342) */
void hpplite_eip712_store_digest(uint64_t chainId, const unsigned char payTo[20], const char *zType, const unsigned char *words,
                                 size_t nWords, unsigned char out[32]) {
    unsigned char domain[32], c[32], buf[32 * 8], h[32];
    memset(c, 0, 32); memcpy(c + 12, payTo, 20);
    domainOf("HPPLiteStore", "2", chainId, c, domain);
    hpplite_keccak256((const unsigned char *)zType, strlen(zType), buf);
    memcpy(buf + 32, words, 32 * nWords);
    hpplite_keccak256(buf, 32 * (nWords + 1), h);
    typedHash(domain, h, out);
}

static void permitDigestW(const char *zName, const char *zVersion, uint64_t chainId, const unsigned char asset[20],
                          const unsigned char owner[20], const unsigned char spender[20], const unsigned char valueW[32], uint64_t nonce,
                          uint64_t deadline, unsigned char out[32]);
void hpplite_eip712_permit_digest(const char *zName, const char *zVersion, uint64_t chainId, const unsigned char asset[20],
                                  const unsigned char owner[20], const unsigned char spender[20], uint64_t value, uint64_t nonce,
                                  uint64_t deadline, unsigned char out[32]) {
    unsigned char v[32];
    wordInt(value, v);
    permitDigestW(zName, zVersion, chainId, asset, owner, spender, v, nonce, deadline, out);
}
static void permitDigestW(const char *zName, const char *zVersion, uint64_t chainId, const unsigned char asset[20],
                          const unsigned char owner[20], const unsigned char spender[20], const unsigned char valueW[32], uint64_t nonce,
                          uint64_t deadline, unsigned char out[32]) {
    static const char zPermit[] = "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)";
    unsigned char w[32 * 6], domain[32], c[32], h[32];
    memset(c, 0, 32); memcpy(c + 12, asset, 20);
    domainOf(zName, zVersion, chainId, c, domain);
    hpplite_keccak256((const unsigned char *)zPermit, sizeof zPermit - 1, w);
    memset(w + 32, 0, 32); memcpy(w + 44, owner, 20);
    memset(w + 64, 0, 32); memcpy(w + 76, spender, 20);
    memcpy(w + 96, valueW, 32);
    wordInt(nonce, w + 128);
    wordInt(deadline, w + 160);
    hpplite_keccak256(w, sizeof w, h);
    typedHash(domain, h, out);
}

static void transferDigestW(const char *zName, const char *zVersion, uint64_t chainId, const unsigned char asset[20],
                            const unsigned char from[20], const unsigned char to[20], const unsigned char valueW[32], uint64_t validAfter,
                            uint64_t validBefore, const unsigned char nonce[32], unsigned char out[32]) {
    static const char zTransferType[] = "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)";
    unsigned char w[32 * 7], domain[32], c[32], h[32];
    memset(c, 0, 32); memcpy(c + 12, asset, 20);
    domainOf(zName, zVersion, chainId, c, domain);
    hpplite_keccak256((const unsigned char *)zTransferType, sizeof(zTransferType) - 1, w);
    memset(w + 32, 0, 32); memcpy(w + 44, from, 20);
    memset(w + 64, 0, 32); memcpy(w + 76, to, 20);
    memcpy(w + 96, valueW, 32);
    wordInt(validAfter, w + 128);
    wordInt(validBefore, w + 160);
    memcpy(w + 192, nonce, 32);
    hpplite_keccak256(w, sizeof w, h);
    typedHash(domain, h, out);
}
void hpplite_eip712_transfer_digest(const char *zName, const char *zVersion, uint64_t chainId, const unsigned char asset[20],
                                    const unsigned char from[20], const unsigned char to[20], uint64_t value, uint64_t validAfter,
                                    uint64_t validBefore, const unsigned char nonce[32], unsigned char out[32]) {
    unsigned char v[32];
    wordInt(value, v);
    transferDigestW(zName, zVersion, chainId, asset, from, to, v, validAfter, validBefore, nonce, out);
}

/* x402 upto (#358): the canonical Permit2 and x402's upto proxy, at these addresses on every chain */
static const char zPermit2[] = "0x000000000022D473030F116dDEE9F6B43aC78BA3";
static const char zUptoProxy[] = "0x4020A4f3b7b90ccA423B9fabCc0CE57C6C240002";

/* What an upto payment signs: Permit2's PermitWitnessTransferFrom of the token to x402's upto proxy, the witness
** naming who is paid and the facilitator that may settle it. Permit2's domain has a name and no version */
void hpplite_eip712_permit2_upto_digest(uint64_t chainId, const unsigned char token[20], const unsigned char amountW[32],
                                        const unsigned char nonceW[32], uint64_t deadline, const unsigned char to[20],
                                        const unsigned char facilitator[20], uint64_t validAfter, unsigned char out[32]) {
    static const char zDomainType[] = "EIP712Domain(string name,uint256 chainId,address verifyingContract)";
    static const char zTokenType[] = "TokenPermissions(address token,uint256 amount)";
    static const char zWitnessType[] = "Witness(address to,address facilitator,uint256 validAfter)";
    static const char zType[] = "PermitWitnessTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,Witness witness)"
                                "TokenPermissions(address token,uint256 amount)Witness(address to,address facilitator,uint256 validAfter)";
    unsigned char w[32 * 6], domain[32], tp[32], wh[32], h[32];
    hpplite_keccak256((const unsigned char *)zDomainType, sizeof zDomainType - 1, w);
    hpplite_keccak256((const unsigned char *)"Permit2", 7, w + 32);
    wordInt(chainId, w + 64);
    wordAddress(zPermit2, w + 96);
    hpplite_keccak256(w, 32 * 4, domain);
    hpplite_keccak256((const unsigned char *)zTokenType, sizeof zTokenType - 1, w);
    memset(w + 32, 0, 32); memcpy(w + 44, token, 20);
    memcpy(w + 64, amountW, 32);
    hpplite_keccak256(w, 32 * 3, tp);
    hpplite_keccak256((const unsigned char *)zWitnessType, sizeof zWitnessType - 1, w);
    memset(w + 32, 0, 32); memcpy(w + 44, to, 20);
    memset(w + 64, 0, 32); memcpy(w + 76, facilitator, 20);
    wordInt(validAfter, w + 96);
    hpplite_keccak256(w, 32 * 4, wh);
    hpplite_keccak256((const unsigned char *)zType, sizeof zType - 1, w);
    memcpy(w + 32, tp, 32);
    wordAddress(zUptoProxy, w + 64);
    memcpy(w + 96, nonceW, 32);
    wordInt(deadline, w + 128);
    memcpy(w + 160, wh, 32);
    hpplite_keccak256(w, 32 * 6, h);
    typedHash(domain, h, out);
}

static const char *jstr(cJSON *o, const char *k) {
    cJSON *v = o ? cJSON_GetObjectItem(o, k) : NULL;
    return v && cJSON_IsString(v) ? v->valuestring : NULL;
}

static uint64_t jnum(cJSON *o, const char *k) {
    cJSON *v = o ? cJSON_GetObjectItem(o, k) : NULL;
    if (v && cJSON_IsString(v)) return strtoull(v->valuestring, NULL, 10);
    if (v && cJSON_IsNumber(v)) return (uint64_t)v->valuedouble;
    return 0;
}

/* One word read from the chain (#358): a token's view of one or two addresses - nonces(owner),
** allowance(owner, spender). 0 and the word, or -1 */
static int chainWord(HppliteStore *s, uint64_t chainId, const unsigned char token[20], uint32_t selector, const unsigned char *a,
                     const unsigned char *b, unsigned char out[32]) {
    unsigned char call[68], *res;
    size_t n = 0, len = 4;
    EthClient *e;
    if (!s->rpc || !(e = eth_client_create(s->rpc, chainId))) return -1;
    call[0] = (unsigned char)(selector >> 24); call[1] = (unsigned char)(selector >> 16); call[2] = (unsigned char)(selector >> 8); call[3] = (unsigned char)selector;
    if (a) { memset(call + len, 0, 12); memcpy(call + len + 12, a, 20); len += 32; }
    if (b) { memset(call + len, 0, 12); memcpy(call + len + 12, b, 20); len += 32; }
    res = eth_client_call(e, token, call, len, &n);
    eth_client_destroy(e);
    if (!res || n < 32) { free(res); return -1; }
    memcpy(out, res, 32);
    free(res);
    return 0;
}
/* A token's permit nonce read from the chain (#358): nonces(owner). 0 and the nonce, or -1 */
static int chainNonce(HppliteStore *s, uint64_t chainId, const unsigned char token[20], const unsigned char owner[20], uint64_t *pNonce) {
    unsigned char w[32];
    int i;
    if (chainWord(s, chainId, token, 0x7ecebe00, owner, NULL, w) != 0) return -1;
    *pNonce = 0;
    for (i = 24; i < 32; i++) *pNonce = (*pNonce << 8) | w[i];
    return 0;
}

/* A 402's offer as a payment takes it */
typedef struct PayOffer {
    const char *zAsset, *zAmount, *zPayTo, *zName, *zVersion, *zFacilitator;
    unsigned char assetW[32], payToW[32], amtW[32], nonce[32];
    uint64_t chainId, now, maxTimeout;
    int takesPermit;                /* the 402 declares eip2612GasSponsoring: the facilitator sends the wallet's approval of Permit2 */
    HppliteKeypair *kp;             /* who pays */
    const unsigned char *from;
    char fromHex[43];
} PayOffer;

/* exact: an EIP-3009 TransferWithAuthorization of the amount, in the token's own domain. 0, or -1 and s->error */
static int payExact(HppliteStore *s, const PayOffer *p, cJSON *inner) {
    uint64_t validAfter = p->now - 60, validBefore = p->now + s->validFor;
    unsigned char digest[32], sig[65];
    char nonceHex[67], sigHex[133], num[32];
    cJSON *auth;
    transferDigestW(p->zName, p->zVersion, p->chainId, p->assetW + 12, p->from, p->payToW + 12, p->amtW, validAfter, validBefore, p->nonce, digest);
    if (signWith(s, p->kp, digest, sig) != 0) { snprintf(s->error, sizeof s->error, "could not sign the payment"); return -1; }
    lowerHex(p->nonce, 32, nonceHex);
    lowerHex(sig, 65, sigHex);                              /* r, s, then v: the 65-byte form ecrecover expects */
    auth = cJSON_CreateObject();
    cJSON_AddStringToObject(auth, "from", p->fromHex);
    cJSON_AddStringToObject(auth, "to", p->zPayTo);
    cJSON_AddStringToObject(auth, "value", p->zAmount);
    snprintf(num, sizeof num, "%llu", (unsigned long long)validAfter);
    cJSON_AddStringToObject(auth, "validAfter", num);
    snprintf(num, sizeof num, "%llu", (unsigned long long)validBefore);
    cJSON_AddStringToObject(auth, "validBefore", num);
    cJSON_AddStringToObject(auth, "nonce", nonceHex);
    cJSON_AddStringToObject(inner, "signature", sigHex);
    cJSON_AddItemToObject(inner, "authorization", auth);
    return 0;
}

/* upto (#358), as @x402/evm makes it: a Permit2 PermitWitnessTransferFrom of the amount to x402's upto proxy, the
** witness naming payTo and the facilitator. Permit2 moves the token on the wallet's allowance to it: where that is
** short, the wallet's EIP-2612 permit to Permit2 goes with the payment and the facilitator sends it, when the 402
** says it takes one - a wallet with the token and no ETH pays. 0, or -1 and s->error */
static int payUpto(HppliteStore *s, const PayOffer *p, cJSON *inner, cJSON *exts) {
    const char *who = s->isRelay ? "relay" : "store";
    uint64_t deadline = p->now + (p->maxTimeout > s->validFor ? p->maxTimeout : s->validFor), validAfter = p->now - 600;
    unsigned char facW[32], p2W[32], nonceW[32], allowW[32], digest[32], sig[65];
    char sigHex[133], num[48], deadlineNum[32];
    cJSON *auth, *o;
    u128 nv = 0;
    int i;
    if (wordAddress(p->zFacilitator, facW) != 0) { snprintf(s->error, sizeof s->error, "the %s's upto offer names no facilitator", who); return -1; }
    wordAddress(zPermit2, p2W);
    if (chainWord(s, p->chainId, p->assetW + 12, 0xdd62ed3e, p->from, p2W + 12, allowW) != 0) {      /* allowance(owner, spender) */
        snprintf(s->error, sizeof s->error, "paying the %s in %s (upto) reads the wallet's allowance to Permit2 from the chain, and it could not be read", who, p->zName);
        return -1;
    }
    snprintf(deadlineNum, sizeof deadlineNum, "%llu", (unsigned long long)deadline);
    if (memcmp(allowW, p->amtW, 32) < 0) {
        uint64_t permitNonce = 0;
        cJSON *info;
        if (!p->takesPermit) {
            snprintf(s->error, sizeof s->error, "the wallet %s has not approved Permit2 (%s) for %s, and the %s takes no approval with the payment: approve it from the wallet once",
                     p->fromHex, zPermit2, p->zName, who);
            return -1;
        }
        if (chainNonce(s, p->chainId, p->assetW + 12, p->from, &permitNonce) != 0) {
            snprintf(s->error, sizeof s->error, "paying the %s in %s (upto) reads the token's permit nonce from the chain, and it could not be read", who, p->zName);
            return -1;
        }
        permitDigestW(p->zName, p->zVersion, p->chainId, p->assetW + 12, p->from, p2W + 12, p->amtW, permitNonce, deadline, digest);
        if (signWith(s, p->kp, digest, sig) != 0) { snprintf(s->error, sizeof s->error, "could not sign the payment"); return -1; }
        lowerHex(sig, 65, sigHex);
        info = cJSON_CreateObject();
        cJSON_AddStringToObject(info, "from", p->fromHex);
        cJSON_AddStringToObject(info, "asset", p->zAsset);
        cJSON_AddStringToObject(info, "spender", zPermit2);
        cJSON_AddStringToObject(info, "amount", p->zAmount);
        snprintf(num, sizeof num, "%llu", (unsigned long long)permitNonce);
        cJSON_AddStringToObject(info, "nonce", num);
        cJSON_AddStringToObject(info, "deadline", deadlineNum);
        cJSON_AddStringToObject(info, "signature", sigHex);
        cJSON_AddStringToObject(info, "version", "1");
        o = cJSON_CreateObject();
        cJSON_AddItemToObject(o, "info", info);
        cJSON_AddItemToObject(exts, "eip2612GasSponsoring", o);
    }
    /* Permit2's nonces are unordered, any unused uint256: 128 bits of the hash, a decimal in the payload */
    memset(nonceW, 0, 16); memcpy(nonceW + 16, p->nonce, 16);
    for (i = 16; i < 32; i++) nv = (nv << 8) | nonceW[i];
    hpplite_eip712_permit2_upto_digest(p->chainId, p->assetW + 12, p->amtW, nonceW, deadline, p->payToW + 12, facW + 12, validAfter, digest);
    if (signWith(s, p->kp, digest, sig) != 0) { snprintf(s->error, sizeof s->error, "could not sign the payment"); return -1; }
    lowerHex(sig, 65, sigHex);
    auth = cJSON_CreateObject();
    cJSON_AddStringToObject(auth, "from", p->fromHex);
    o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "token", p->zAsset);
    cJSON_AddStringToObject(o, "amount", p->zAmount);
    cJSON_AddItemToObject(auth, "permitted", o);
    cJSON_AddStringToObject(auth, "spender", zUptoProxy);
    fmtU128(nv, num);
    cJSON_AddStringToObject(auth, "nonce", num);
    cJSON_AddStringToObject(auth, "deadline", deadlineNum);
    o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "to", p->zPayTo);
    cJSON_AddStringToObject(o, "facilitator", p->zFacilitator);
    snprintf(num, sizeof num, "%llu", (unsigned long long)validAfter);
    cJSON_AddStringToObject(o, "validAfter", num);
    cJSON_AddItemToObject(auth, "witness", o);
    cJSON_AddStringToObject(inner, "signature", sigHex);
    cJSON_AddItemToObject(inner, "permit2Authorization", auth);
    return 0;
}

/* What a token amount is in credit, micro-USD: the unit of the caps and of the ledger. The first asset's units are
** credit; HPPLITE_PAY_ASSET's token is at the service's rate for it, rounded up (#358: 1 HPP is 1e18 units) */
static uint64_t creditOf(HppliteStore *s, const char *zAsset, u128 amount) {
    char payHex[43];
    u128 scale = 1, c;
    int i;
    if (s->payHave) lowerHex(s->payAsset, 20, payHex);
    if (!s->payHave || !zAsset || strcasecmp(zAsset, payHex) != 0) return amount > UINT64_MAX ? UINT64_MAX : (uint64_t)amount;
    for (i = 0; i < s->payDecimals; i++) scale *= 10;
    if (amount > (~(u128)0 - scale) / s->payUnitsPerToken) return UINT64_MAX;
    c = (amount * s->payUnitsPerToken + scale - 1) / scale;
    return c > UINT64_MAX ? UINT64_MAX : (uint64_t)c;
}

static long statusRead(HppliteStore *s);
/* The funding wallet signs this handle's payments: a store's (/2, #214), and a relay's as well (#371) - one wallet holds
** what the node spends - until the relay refused it and the node key's own wallet paid */
static int fundPays(HppliteStore *s) { return s->hasFund && (s->v2 || (s->isRelay && !s->noFund && !s->payOwn)); }
/* A payment for one 402: the PAYMENT-SIGNATURE value (sqlite3_mprintf), or NULL with the reason in s->error.
** *pAmount is what it pays, in credit (micro-USD) */
static char *storePay(HppliteStore *s, const char *zRequired, uint64_t *pAmount) {
    size_t n = 0;
    unsigned char *json = b64decode(zRequired, &n);
    cJSON *req = json ? cJSON_Parse((const char *)json) : NULL;
    cJSON *accepts = req ? cJSON_GetObjectItem(req, "accepts") : NULL, *acc = NULL, *accUpto = NULL, *it;
    const char *who = s->isRelay ? "relay" : "store";
    char *result = NULL, payHex[43] = "";
    u128 amtTok = 0;
    uint64_t amt = 0;
    int upto = 0;
    free(json);
    if (!req) { snprintf(s->error, sizeof s->error, "402 without a readable PAYMENT-REQUIRED"); return NULL; }
    if (s->payHave) lowerHex(s->payAsset, 20, payHex);
    cJSON_ArrayForEach(it, accepts) {
        const char *sc = jstr(it, "scheme"), *za = jstr(it, "asset");
        int isExact = sc && strcmp(sc, "exact") == 0, isUpto = sc && strcmp(sc, "upto") == 0;
        if (!isExact && !isUpto) continue;
        /* the token this node pays in (HPPLITE_PAY_ASSET, #358): that one's offers, else the first exact one */
        if (s->payWant[0] && !(s->payHave ? (za && strcasecmp(za, payHex) == 0) : payMatches(s->payWant, jstr(cJSON_GetObjectItem(it, "extra"), "name"), za))) continue;
        if (isExact && !acc) acc = it;
        if (isUpto && !accUpto) accUpto = it;
    }
    /* exact where the token has it (EIP-3009: one signature, no chain read); upto (Permit2) where that is all the
    ** token has: HPP */
    if (!acc && s->payWant[0] && accUpto) { acc = accUpto; upto = 1; }
    if (acc && upto && !s->payHave) statusRead(s);         /* the service did not answer at open: its tokens' rates now */
    if (!acc && s->payWant[0]) {
        snprintf(s->error, sizeof s->error, "the %s offers no x402 payment in %s (HPPLITE_PAY_ASSET)", who, s->payWant);
        cJSON_Delete(req);
        return NULL;
    }
    if (acc) {
        amtTok = parseU128(jstr(acc, "amount"));
        amt = creditOf(s, jstr(acc, "asset"), amtTok);
    }
    if (acc && s->external) {
        /* funder= (#272): the account is the platform's; a 402 means it is not covered, and this node pays nothing */
        char fund[43];
        const char *za = jstr(acc, "amount");
        lowerHex(s->fundAddr, 20, fund);
        snprintf(s->error, sizeof s->error, "waiting for the funder %s to cover the bucket: the %s asks %s (the node pays nothing with funder=)", fund,
                 who, za ? za : "a top-up");
        s->funderWait = 1;
        cJSON_Delete(req);
        return NULL;
    }
    if (acc && upto && !s->payHave) {
        /* the caps are credit: without the token's rate from /status an upto amount cannot be held against them */
        snprintf(s->error, sizeof s->error, "the %s's /status does not give %s's rate: its upto offer is not paid", who, s->payWant);
        cJSON_Delete(req);
        return NULL;
    }
    if (acc && s->spend) {
        /* HPPLITE_SPEND_CAP (#173): over the window's cap, nothing is signed; the batch waits as over HPPLITE_STORE_CAP */
        char why[200];
        if (hpplite_spend_allow(s->spend, amt, why, sizeof why) != 0) {
            snprintf(s->error, sizeof s->error, "the %s asks %llu: %s; refused", who, (unsigned long long)amt, why);
            cJSON_Delete(req);
            return NULL;
        }
    }
    if (!acc) { snprintf(s->error, sizeof s->error, "the store offers no exact-scheme payment"); cJSON_Delete(req); return NULL; }
    {
        cJSON *amount = cJSON_GetObjectItem(acc, "amount"), *asset = cJSON_GetObjectItem(acc, "asset"),
              *payTo = cJSON_GetObjectItem(acc, "payTo"), *network = cJSON_GetObjectItem(acc, "network"),
              *extra = cJSON_GetObjectItem(acc, "extra");
        cJSON *name = extra ? cJSON_GetObjectItem(extra, "name") : NULL, *version = extra ? cJSON_GetObjectItem(extra, "version") : NULL;
        if (!amount || !cJSON_IsString(amount) || !asset || !cJSON_IsString(asset) || !payTo || !cJSON_IsString(payTo)
            || !network || !cJSON_IsString(network) || !name || !cJSON_IsString(name) || !version || !cJSON_IsString(version)) {
            snprintf(s->error, sizeof s->error, "the 402's offer is incomplete");
            cJSON_Delete(req);
            return NULL;
        }
        if (!s->hasKey) { snprintf(s->error, sizeof s->error, "the store asks %llu and this node has no key to pay with", (unsigned long long)amt); cJSON_Delete(req); return NULL; }
        PayOffer p;
        memset(&p, 0, sizeof p);
        int fund = fundPays(s);
        p.kp = fund ? &s->fundKp : &s->kp;
        p.from = fund ? s->fundAddr : s->address;
        if (amt > s->cap) { snprintf(s->error, sizeof s->error, "the %s asks %llu, %s is %llu: refused", who,
                                     (unsigned long long)amt, s->isRelay ? "HPPLITE_RELAY_CAP" : "HPPLITE_STORE_CAP", (unsigned long long)s->cap); cJSON_Delete(req); return NULL; }
        if (strncmp(network->valuestring, "eip155:", 7) == 0) p.chainId = strtoull(network->valuestring + 7, NULL, 10);
        if (wordAddress(asset->valuestring, p.assetW) != 0) { snprintf(s->error, sizeof s->error, "bad asset address in the 402"); cJSON_Delete(req); return NULL; }
        if (wordAddress(payTo->valuestring, p.payToW) != 0) { snprintf(s->error, sizeof s->error, "bad payTo in the 402"); cJSON_Delete(req); return NULL; }
        wordU128(amtTok, p.amtW);
        p.zAsset = asset->valuestring; p.zAmount = amount->valuestring; p.zPayTo = payTo->valuestring;
        p.zName = name->valuestring; p.zVersion = version->valuestring; p.zFacilitator = jstr(extra, "facilitatorAddress");
        p.maxTimeout = jnum(acc, "maxTimeoutSeconds");
        p.takesPermit = cJSON_GetObjectItem(cJSON_GetObjectItem(req, "extensions"), "eip2612GasSponsoring") != NULL;
        lowerHex(p.from, 20, p.fromHex);
        snprintf(s->paidBy, sizeof s->paidBy, "asked of %s, %s, in %.40s", p.fromHex,
                 fund ? "the node's funding wallet" : "the node key's own wallet", p.zName);

        /* the window the chain checks the authorization against is the chain's time, not this host's: a host clock off
        ** by minutes (stepped back, never synced) would have every payment refused with nothing pointing at the clock */
        uint64_t host = (uint64_t)time(NULL), chainNow = s->xChainTime ? s->xChainTime(s->pChainTimeArg) : 0;
        p.now = chainNow ? chainNow : host;
        if (!s->clockSaid && s->xChainTime && !chainNow) {
            fprintf(stderr, "hpplite: the chain's time could not be read for a payment to %s: its validity window is from this host's clock\n", s->url);
            s->clockSaid = 1;
        } else if (!s->clockSaid && chainNow && (host > chainNow + 30 || chainNow > host + 30)) {
            fprintf(stderr, "hpplite: this host's clock is %lld s off the chain's: payments to %s take the chain's time\n", (long long)host - (long long)chainNow, s->url);
            s->clockSaid = 1;
        }
        {
            /* a nonce used once: time, the address, a counter and this store's identity, hashed (uniqueness, not secrecy) */
            unsigned char seed[84];
            static unsigned counter;
            wordInt(p.now, seed);
            memcpy(seed + 32, p.from, 20);
            wordInt(++counter + (uint64_t)(uintptr_t)s, seed + 52);
            hpplite_keccak256(seed, sizeof seed, p.nonce);
        }
        /* the payload, as the spec lays it out */
        {
            cJSON *inner = cJSON_CreateObject(), *exts = cJSON_CreateObject();
            if ((upto ? payUpto(s, &p, inner, exts) : payExact(s, &p, inner)) != 0) {
                cJSON_Delete(inner);
                cJSON_Delete(exts);
            } else {
                char *payloadJson, *b64;
                cJSON *payload = cJSON_CreateObject();
                cJSON_AddNumberToObject(payload, "x402Version", 2);
                if (cJSON_GetObjectItem(req, "resource")) cJSON_AddItemToObject(payload, "resource", cJSON_Duplicate(cJSON_GetObjectItem(req, "resource"), 1));
                cJSON_AddItemToObject(payload, "accepted", cJSON_Duplicate(acc, 1));
                cJSON_AddItemToObject(payload, "payload", inner);
                cJSON_AddItemToObject(payload, "extensions", exts);
                payloadJson = cJSON_PrintUnformatted(payload);
                cJSON_Delete(payload);
                b64 = payloadJson ? b64encode((const unsigned char *)payloadJson, strlen(payloadJson)) : NULL;
                free(payloadJson);
                if (b64) { result = sqlite3_mprintf("PAYMENT-SIGNATURE: %s", b64); sqlite3_free(b64); }
            }
        }
        if (pAmount) *pAmount = amt;
    }
    cJSON_Delete(req);
    return result;
}

/* CIDv1, raw (0x55), sha2-256 multihash, base32 lower with the 'b' prefix:
** what a store names bytes (and what Kubo with raw leaves named the same bytes) */
void hpplite_store_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    SHA256_CTX c;
    hpplite_sha256_init(&c);
    hpplite_sha256_update(&c, data, len);
    hpplite_sha256_final(&c, out);
}

void hpplite_store_cid_from_sha256(const uint8_t digest[32], char out[64]) {
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz234567";
    uint8_t raw[36] = { 0x01, 0x55, 0x12, 0x20 };
    unsigned bits = 0, acc = 0;
    size_t i, n = 0;
    memcpy(raw + 4, digest, 32);
    out[n++] = 'b';
    for (i = 0; i < sizeof raw; i++) {
        acc = (acc << 8) | raw[i];
        bits += 8;
        while (bits >= 5) { out[n++] = alphabet[(acc >> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits) out[n++] = alphabet[(acc << (5 - bits)) & 31];
    out[n] = 0;
}

static void cidOf(const uint8_t *data, size_t len, char out[64]) {
    uint8_t digest[32];
    hpplite_store_sha256(data, len, digest);
    hpplite_store_cid_from_sha256(digest, out);
}

/* === The API === */

/* HPPLITE_PAY_ASSET (#358) against a service's list of tokens (/status buckets.assets, a relay's accounts.assets):
** the token of that name or address, with its EIP-712 domain and its rate */
static void payResolve(HppliteStore *s, cJSON *assets) {
    cJSON *it;
    s->payHave = 0;
    cJSON_ArrayForEach(it, assets) {
        const char *za = jstr(it, "asset"), *zn = jstr(it, "name"), *zv = jstr(it, "version");
        if (s->payHave || !za || strlen(za) != 42 || !zn || !zv || !payMatches(s->payWant, zn, za)) continue;
        if (hpplite_hex_to_bytes(za + 2, s->payAsset, 20) < 0) continue;
        snprintf(s->payName, sizeof s->payName, "%s", zn);
        snprintf(s->payVersion, sizeof s->payVersion, "%s", zv);
        s->payDecimals = (int)jnum(it, "decimals");
        s->payUnitsPerToken = jnum(it, "unitsPerToken");
        s->payHave = s->payUnitsPerToken > 0 && s->payDecimals >= 0 && s->payDecimals <= 30;
    }
}

/* The provider's /status: its protocol, which key signs, in which domain, what it charges. The HTTP status */
static long statusRead(HppliteStore *s) {
    long code;
    /* the provider's /status: which key signs for it, in which domain */
    Buf out = {0};
    if ((code = storeRequest(s, "GET", "/status", NULL, 0, NULL, &out, NULL, NULL)) == 200 && out.p) {
        cJSON *st = cJSON_Parse(out.p);
        cJSON *signer = st ? cJSON_GetObjectItem(st, "signer") : NULL;
        cJSON *pay = st ? cJSON_GetObjectItem(st, "payment") : NULL;
        if (pay && cJSON_IsObject(pay)) {
            /* what it charges, for the status row: asset, chain, the price of a put */
            cJSON *asset = cJSON_GetObjectItem(pay, "asset"), *network = cJSON_GetObjectItem(pay, "network"),
                  *perByte = cJSON_GetObjectItem(pay, "pricePerByte"), *perPin = cJSON_GetObjectItem(pay, "pricePerPin"),
                  *perMiB = cJSON_GetObjectItem(pay, "pricePerMiBMonth"), *retention = cJSON_GetObjectItem(pay, "retentionSeconds");
            if (asset && cJSON_IsString(asset) && strlen(asset->valuestring) == 42
                && hpplite_hex_to_bytes(asset->valuestring + 2, s->asset, 20) >= 0
                && network && cJSON_IsString(network) && strncmp(network->valuestring, "eip155:", 7) == 0) {
                s->payChainId = strtoull(network->valuestring + 7, NULL, 10);
                s->pricePerByte = (perByte && cJSON_IsNumber(perByte)) ? (uint64_t)perByte->valuedouble : 0;
                s->pricePerPin = (perPin && cJSON_IsNumber(perPin)) ? (uint64_t)perPin->valuedouble : 0;
                s->pricePerMiBMonth = (perMiB && cJSON_IsNumber(perMiB) && perMiB->valuedouble > 0) ? perMiB->valuedouble : 0;
                s->retentionSeconds = (retention && cJSON_IsNumber(retention) && retention->valuedouble > 0) ? (uint64_t)retention->valuedouble : 0;
                s->hasPayment = 1;
            }
        }
        cJSON *proto = st ? cJSON_GetObjectItem(st, "protocol") : NULL;
        if (proto && cJSON_IsString(proto)) snprintf(s->protocol, sizeof s->protocol, "%s", proto->valuestring);
        cJSON *receipt = st ? cJSON_GetObjectItem(st, "receipt") : NULL;
        cJSON *domain = receipt ? cJSON_GetObjectItem(receipt, "domain") : NULL;
        if (strcmp(s->protocol, "hpplite-store/2") == 0) {
            /* /2: the store's domain, the bucket terms; prices for the status row */
            cJSON *bk = cJSON_GetObjectItem(st, "buckets"), *ad = bk ? cJSON_GetObjectItem(bk, "assetDomain") : NULL;
            const char *zAsset = jstr(bk, "asset"), *zSpender = jstr(bk, "spender");
            s->v2 = 1;
            s->runs = 0;
            {
                /* the read calls it has beyond the single ones (#404) */
                cJSON *reads = cJSON_GetObjectItem(st, "reads"), *rd;
                cJSON_ArrayForEach(rd, reads) if (cJSON_IsString(rd) && strcmp(rd->valuestring, "names") == 0) s->runs = 1;
            }
            domain = cJSON_GetObjectItem(st, "domain");
            if (zAsset && strlen(zAsset) == 42 && hpplite_hex_to_bytes(zAsset + 2, s->asset, 20) >= 0) s->hasPayment = 1;
            if (zSpender && strlen(zSpender) == 42) hpplite_hex_to_bytes(zSpender + 2, s->spender, 20);
            snprintf(s->assetName, sizeof s->assetName, "%s", jstr(ad, "name") ? jstr(ad, "name") : "Bridged USDC");
            snprintf(s->assetVersion, sizeof s->assetVersion, "%s", jstr(ad, "version") ? jstr(ad, "version") : "2");
            if (s->payWant[0]) {
                payResolve(s, bk ? cJSON_GetObjectItem(bk, "assets") : NULL);
                if (!s->payHave) fprintf(stderr, "hpplite: HPPLITE_PAY_ASSET=%s: the store %s takes no such token; its first asset is used\n", s->payWant, s->url);
            }
            s->pricePerWrite = jnum(bk, "pricePerWrite");
            {
                cJSON *pm = bk ? cJSON_GetObjectItem(bk, "pricePerMiBMonth") : NULL;
                s->pricePerMiBMonth = (pm && cJSON_IsNumber(pm) && pm->valuedouble > 0) ? pm->valuedouble : 0;
            }
            s->pricePerPin = s->pricePerWrite;
            s->retentionSeconds = 30 * 24 * 3600;      /* a write's month of storage, for the status row's quote */
            {
                cJSON *cid = domain ? cJSON_GetObjectItem(domain, "chainId") : NULL;
                if (cid && cJSON_IsNumber(cid)) s->payChainId = (uint64_t)cid->valuedouble;
            }
        }
        if (strncmp(s->protocol, "hpplite-relay", 13) == 0 && s->payWant[0]) {
            /* a relay's tokens (#358): accounts.assets, each with its rate */
            payResolve(s, cJSON_GetObjectItem(cJSON_GetObjectItem(st, "accounts"), "assets"));
            if (!s->payHave) fprintf(stderr, "hpplite: HPPLITE_PAY_ASSET=%s: the relay %s lists no such token\n", s->payWant, s->url);
        }
        cJSON *chainId = domain ? cJSON_GetObjectItem(domain, "chainId") : NULL;
        cJSON *contract = domain ? cJSON_GetObjectItem(domain, "verifyingContract") : NULL;
        if (signer && cJSON_IsString(signer) && strlen(signer->valuestring) == 42
            && contract && cJSON_IsString(contract) && strlen(contract->valuestring) == 42 && chainId
            && hpplite_hex_to_bytes(signer->valuestring + 2, s->signer, 20) >= 0
            && hpplite_hex_to_bytes(contract->valuestring + 2, s->payTo, 20) >= 0) {
            s->chainId = cJSON_IsNumber(chainId) ? (uint64_t)chainId->valuedouble : strtoull(chainId->valuestring ? chainId->valuestring : "0", NULL, 10);
            s->hasSigner = 1;
        }
        cJSON_Delete(st);
    }
    free(out.p);
    return code;
}

HppliteStore *hpplite_store_open(const char *url, const uint8_t *privkey, uint64_t cap) {
    HppliteStore *s;
    size_t n;
    if (!url) return NULL;
    /* http(s)://host[:port] of an hpplite-store/2 store (or a relay, #126); kubo:// and s3:// were removed in v0.8 (#250) */
    if (strncmp(url, "http://", 7) != 0 && strncmp(url, "https://", 8) != 0) return NULL;
    s = calloc(1, sizeof *s);
    if (s) s->lastStatus = -1;
    if (!s) return NULL;
    s->url = strdup(url);
    n = strlen(s->url);
    while (n > 0 && s->url[n - 1] == '/') s->url[--n] = 0;
    s->base = sqlite3_mprintf("%s", s->url);
    if (!s->base) { free(s->url); free(s); return NULL; }
    s->cap = cap;
    s->validFor = 120;
    {
        const char *z = getenv("HPPLITE_PAY_ASSET");                /* #358: what this node pays in */
        if (z && z[0]) snprintf(s->payWant, sizeof s->payWant, "%s", z);
    }
    {
        /* tests on a chain whose clock ran ahead (anvil after evm_increaseTime) widen the window */
        const char *z = getenv("HPPLITE_STORE_VALID_FOR");
        if (z && atoll(z) > 0) s->validFor = (uint64_t)atoll(z);
    }
    s->crypto = hpplite_crypto_init();
    if (privkey && s->crypto) {
        if (hpplite_crypto_keypair_from_privkey(s->crypto, &s->kp, privkey) == 0) {
            memcpy(s->address, s->kp.address, 20);
            s->hasKey = 1;
            deriveFund(s, privkey);
        }
    }
    s->coveredUntil = -1;
    curl_global_init(CURL_GLOBAL_DEFAULT);
    {
        statusRead(s);
        s->error[0] = 0;
    }
    return s;
}

int hpplite_store_signer(HppliteStore *s, unsigned char out[20]) {
    if (!s || !s->hasSigner) return -1;
    memcpy(out, s->signer, 20);
    return 0;
}

int hpplite_store_domain(HppliteStore *s, unsigned char payTo[20], uint64_t *pChainId) {
    if (!s || !s->hasSigner) return -1;
    if (payTo) memcpy(payTo, s->payTo, 20);
    if (pChainId) *pChainId = s->chainId;
    return 0;
}

int hpplite_store_last_failure(HppliteStore *s) { return s ? s->lastFailure : HPPLITE_STORE_FAIL_OTHER; }

/* The HTTP status of the last request since the last call: -1 none, 0 no answer, else the status. The lookup by
** name (#229) tells a store that did not answer (a reason not to create a rollup) from one that has no such
** bytes (404: gone, no reason to wait). Only a pin store (hpplite-store/2) speaks HTTP this way; others say -1. */
long hpplite_store_take_status(HppliteStore *s) {
    long st = s ? s->lastStatus : -1;
    if (s) s->lastStatus = -1;
    return st;
}

void hpplite_store_close(HppliteStore *s) {
    if (!s) return;
    aheadClear(s);
    if (s->curl) curl_easy_cleanup(s->curl);
    if (s->multi) curl_multi_cleanup(s->multi);
    if (s->crypto) hpplite_crypto_free(s->crypto);
    memset(&s->kp, 0, sizeof s->kp);
    free(s->url);
    free(s->rpc);
    sqlite3_free(s->base);
    free(s);
}
void hpplite_store_set_rpc(HppliteStore *s, const char *rpc) {
    if (!s) return;
    free(s->rpc);
    s->rpc = rpc && rpc[0] ? strdup(rpc) : NULL;
}

void hpplite_store_set_valid_for(HppliteStore *s, uint64_t seconds) { if (s && seconds) s->validFor = seconds; }
void hpplite_store_set_chain_time(HppliteStore *s, uint64_t (*xChainTime)(void *), void *pArg) { if (s) { s->xChainTime = xChainTime; s->pChainTimeArg = pArg; } }

/* === hpplite-store/2 (#214, doc/store-protocol.md): the rollup's bucket and its funding wallet ===
** The funding key is derived from the node's (keccak256("hpplite funding key" || key)): backing up
** the node's key backs up the wallet too. The node binds the bucket with both keys, gives the store
** a permit to pull from the funding wallet (HPPLITE_STORE_PERMIT) and pays any 402 from it. */

static void lowerHex(const unsigned char *b, size_t n, char *out) {
    size_t i;
    out[0] = '0'; out[1] = 'x';
    hpplite_bytes_to_hex(b, n, out + 2);
    for (i = 2; i < 2 + 2 * n; i++) if (out[i] >= 'A' && out[i] <= 'F') out[i] += 32;
}

static void deriveFund(HppliteStore *s, const uint8_t privkey[32]) {
    static const char zTag[] = "hpplite funding key";
    unsigned char in[sizeof zTag - 1 + 32], k[32];
    int i;
    memcpy(in, zTag, sizeof zTag - 1);
    memcpy(in + sizeof zTag - 1, privkey, 32);
    hpplite_keccak256(in, sizeof in, k);
    for (i = 0; i < 4 && hpplite_crypto_keypair_from_privkey(s->crypto, &s->fundKp, k) != 0; i++) hpplite_keccak256(k, 32, k);
    if (i < 4) { memcpy(s->fundAddr, s->fundKp.address, 20); s->hasFund = 1; }
    memset(in, 0, sizeof in);
    memset(k, 0, sizeof k);
}

static int signWith(HppliteStore *s, HppliteKeypair *kp, const unsigned char digest[32], unsigned char sig[65]) {
    HppliteSignature hs;
    unsigned char v;
    if (hpplite_crypto_sign(s->crypto, kp, digest, &hs) != 0) return -1;
    hpplite_sig_to_eth_format(&hs, &v, sig, sig + 32);
    sig[64] = v;
    return 0;
}

/* ("HPPLiteStore", "2", chainId, payTo) and a struct of words: the digest the store recovers */
static void storeDigest(HppliteStore *s, const char *zType, const unsigned char *words, size_t nWords, unsigned char out[32]) {
    hpplite_eip712_store_digest(s->chainId, s->payTo, zType, words, nWords, out);
}

static long getJson(HppliteStore *s, const char *path, cJSON **pOut) {
    Buf out = {0};
    long status = storeRequest(s, "GET", path, NULL, 0, NULL, &out, NULL, NULL);
    *pOut = (status == 200 && out.p) ? cJSON_Parse(out.p) : NULL;
    free(out.p);
    return status;
}

static long postJson(HppliteStore *s, const char *path, cJSON *body, Buf *out) {
    char *z = cJSON_PrintUnformatted(body);
    long status;
    if (!z) return 0;
    status = storeRequest(s, "POST", path, (const uint8_t *)z, strlen(z), "Content-Type: application/json", out, NULL, NULL);
    free(z);
    return status;
}

/* The permit: given when there is none, it nears its deadline (30 days) or its allowance runs low (a quarter). In the
** token HPPLITE_PAY_ASSET names (#358): HPPLITE_STORE_PERMIT is credit (micro-USD), in the token's units at its rate */
static void ensurePermit(HppliteStore *s) {
    char fund[43], path[80], sigHex[133], num[48], assetHex[43];
    cJSON *a = NULL, *p, *body;
    uint64_t now = (uint64_t)time(NULL), deadline = now + 365ull * 86400, nonce;
    unsigned char digest[32], sig[65], valueW[32];
    const unsigned char *tok = s->payHave ? s->payAsset : s->asset;
    const char *zName = s->payHave ? s->payName : s->assetName, *zVersion = s->payHave ? s->payVersion : s->assetVersion;
    u128 cap = s->permitCap;
    Buf out = {0};
    if (s->payHave) {
        u128 scale = 1;
        int i;
        for (i = 0; i < s->payDecimals; i++) scale *= 10;
        cap = (u128)s->permitCap * scale / s->payUnitsPerToken;          /* $20 of HPP at $0.01: 2000 tokens, 2e21 units */
    }
    lowerHex(tok, 20, assetHex);
    if (s->external || !s->permitCap || !s->hasFund || (s->pricePerWrite == 0 && s->pricePerMiBMonth == 0)) return;
    if (s->permitChecked && now - (uint64_t)s->permitChecked < 3600) return;
    s->permitChecked = (time_t)now;
    lowerHex(s->fundAddr, 20, fund);
    snprintf(path, sizeof path, "/account/%s", fund);
    if (getJson(s, path, &a) != 200 && a == NULL) {
        /* no account yet: nothing given; the nonce is the chain's first */
    }
    p = a ? cJSON_GetObjectItem(a, "permit") : NULL;
    if (p && cJSON_IsObject(p)) {
        cJSON *sent = cJSON_GetObjectItem(p, "sent");
        const char *pa = jstr(p, "asset");
        u128 value = parseU128(jstr(p, "value")), allow = parseU128(jstr(a, "allowance"));
        uint64_t dl = jnum(p, "deadline");
        int ok = dl > now + 30ull * 86400 && value >= cap && (!pa || strcasecmp(pa, assetHex) == 0);   /* in another token: given again */
        if (ok && sent && cJSON_IsTrue(sent) && allow < cap / 4) ok = 0;
        if (ok) { cJSON_Delete(a); return; }
    }
    {
        /* the nonce the store says is its permit token's: the chosen token's when that is the one, else the chain's */
        const char *aa = a ? jstr(a, "asset") : NULL;
        nonce = a ? jnum(a, "permitNonce") : 0;
        if (s->payHave && (!aa || strcasecmp(aa, assetHex) != 0) && chainNonce(s, s->chainId, tok, s->fundAddr, &nonce) != 0) {
            fprintf(stderr, "hpplite: a permit in %s needs the token's nonce from the chain, and it could not be read (rpc=?): not given\n", zName);
            cJSON_Delete(a);
            s->permitChecked = 0;
            return;
        }
    }
    cJSON_Delete(a);
    wordU128(cap, valueW);
    permitDigestW(zName, zVersion, s->chainId, tok, s->fundAddr, s->spender, valueW, nonce, deadline, digest);
    if (signWith(s, &s->fundKp, digest, sig) != 0) return;
    lowerHex(sig, 65, sigHex);
    body = cJSON_CreateObject();
    fmtU128(cap, num);
    cJSON_AddStringToObject(body, "value", num);
    snprintf(num, sizeof num, "%llu", (unsigned long long)deadline);
    cJSON_AddStringToObject(body, "deadline", num);
    cJSON_AddStringToObject(body, "signature", sigHex);
    if (s->payHave) cJSON_AddStringToObject(body, "asset", assetHex);           /* one of buckets.assets (#357) */
    snprintf(path, sizeof path, "/account/%s/permit", fund);
    if (postJson(s, path, body, &out) != 200) {
        fprintf(stderr, "hpplite: the store did not take the funding wallet's permit: %.200s\n", out.p ? out.p : "no answer");
        s->permitChecked = 0;
    }
    cJSON_Delete(body);
    free(out.p);
}

/* The bucket bound to this node's funding wallet: asked, and bound with both keys when it is not. 0 when bound */
static int ensureBucket(HppliteStore *s) {
    char da[43], fund[43], path[80], sigHex[133];
    cJSON *b = NULL, *body;
    time_t now = time(NULL);
    Buf out = {0};
    long status;
    if (!s->v2) return 0;
    if (!s->hasBucket || !s->hasKey || !(s->hasFund || s->external)) {
        snprintf(s->error, sizeof s->error, "the store keeps buckets (hpplite-store/2): %s",
                 !s->hasKey ? "this node has no key to sign for its bucket" : "the rollup's address is not known yet");
        return -1;
    }
    if (s->bound && now - s->boundChecked < 600) { ensurePermit(s); return 0; }
    lowerHex(s->bucketDa, 20, da);
    lowerHex(s->fundAddr, 20, fund);
    snprintf(path, sizeof path, "/bucket/%s", da);
    status = getJson(s, path, &b);
    if (status == 200 && b) {
        const char *f = jstr(b, "funder"), *st = jstr(b, "state");
        if (st) snprintf(s->bucketState, sizeof s->bucketState, "%s", st);
        if (cJSON_GetObjectItem(b, "coveredUntil")) {
            uint64_t cu = jnum(b, "coveredUntil");
            s->coveredUntil = (int64_t)(cu > (uint64_t)INT64_MAX ? (uint64_t)INT64_MAX : cu);
        }
        s->bound = f && strcasecmp(f, fund) == 0 && st && strcmp(st, "deleted") != 0;
        if (!s->bound && s->external) {
            /* funder= (#272): the platform binds; this node never does. Said as the funder's to lift */
            snprintf(s->error, sizeof s->error, "waiting for the funder %s: the bucket is %s%s (the node binds nothing with funder=)", fund,
                     st && strcmp(st, "deleted") == 0 ? "deleted" : f ? "bound to " : "not bound to it", st && strcmp(st, "deleted") != 0 && f ? f : "");
        }
    } else {
        s->bound = 0;
        if (s->external) snprintf(s->error, sizeof s->error, "waiting for the funder %s: the bucket is not bound%s (the node binds nothing with funder=)", fund, status == 0 ? "; the store does not answer" : "");
    }
    cJSON_Delete(b);
    if (!s->bound && s->external) {
        s->funderWait = 1;
        s->lastFailure = status == 0 ? HPPLITE_STORE_FAIL_UNREACHABLE : HPPLITE_STORE_FAIL_OTHER;
        return -1;
    }
    s->funderWait = 0;
    if (!s->bound) {
        unsigned char words[96], digest[32], sig[65];
        uint64_t issued = (uint64_t)now;
        memset(words, 0, 96);
        memcpy(words + 12, s->bucketDa, 20);
        memcpy(words + 44, s->fundAddr, 20);
        wordInt(issued, words + 64);
        storeDigest(s, "Bind(address da,address funder,uint256 issuedAt)", words, 3, digest);
        body = cJSON_CreateObject();
        cJSON_AddStringToObject(body, "funder", fund);
        cJSON_AddNumberToObject(body, "issuedAt", (double)issued);
        if (signWith(s, &s->kp, digest, sig) == 0) { lowerHex(sig, 65, sigHex); cJSON_AddStringToObject(body, "sequencerSignature", sigHex); }
        if (signWith(s, &s->fundKp, digest, sig) == 0) { lowerHex(sig, 65, sigHex); cJSON_AddStringToObject(body, "funderSignature", sigHex); }
        status = postJson(s, path, body, &out);
        cJSON_Delete(body);
        if (status != 200) {
            snprintf(s->error, sizeof s->error, "the store did not bind the rollup's bucket: %ld %.160s", status, out.p ? out.p : "");
            s->lastFailure = status == 0 ? HPPLITE_STORE_FAIL_UNREACHABLE : HPPLITE_STORE_FAIL_OTHER;
            free(out.p);
            return -1;
        }
        {
            cJSON *r = out.p ? cJSON_Parse(out.p) : NULL;
            const char *st = jstr(r, "state");
            if (st) snprintf(s->bucketState, sizeof s->bucketState, "%s", st);
            cJSON_Delete(r);
        }
        free(out.p);
        s->bound = 1;
    }
    s->boundChecked = now;
    ensurePermit(s);
    return 0;
}

int hpplite_store_prune(HppliteStore *s, uint64_t height) {
    unsigned char words[96], digest[32], sig[65];
    char da[43], path[128], sigHex[133];
    cJSON *body;
    Buf out = {0};
    long status;
    uint64_t issued = (uint64_t)time(NULL);
    if (!s || !s->v2 || !s->hasBucket || !s->hasKey || height == 0) return -1;
    if (ensureBucket(s) != 0) return -1;
    lowerHex(s->bucketDa, 20, da);
    snprintf(path, sizeof path, "/bucket/%s/prune", da);
    memset(words, 0, 96);
    memcpy(words + 12, s->bucketDa, 20);
    wordInt(height, words + 32);
    wordInt(issued, words + 64);
    storeDigest(s, "Prune(address da,uint256 height,uint256 issuedAt)", words, 3, digest);
    if (signWith(s, &s->kp, digest, sig) != 0) { snprintf(s->error, sizeof s->error, "the prune could not be signed"); return -1; }
    lowerHex(sig, 65, sigHex);
    body = cJSON_CreateObject();
    cJSON_AddNumberToObject(body, "height", (double)height);
    cJSON_AddNumberToObject(body, "issuedAt", (double)issued);
    cJSON_AddStringToObject(body, "signature", sigHex);
    status = postJson(s, path, body, &out);
    cJSON_Delete(body);
    if (status != 200) {
        snprintf(s->error, sizeof s->error, "the store did not take the prune at %llu: %ld %.160s", (unsigned long long)height, status, out.p ? out.p : "");
        free(out.p);
        return -1;
    }
    free(out.p);
    return 0;
}

void hpplite_store_set_bucket(HppliteStore *s, const unsigned char da[20], uint64_t permitCap) {
    if (!s || !da) return;
    if (!s->hasBucket || memcmp(s->bucketDa, da, 20) != 0) s->bound = 0;
    memcpy(s->bucketDa, da, 20);
    s->hasBucket = 1;
    s->permitCap = permitCap;
}

int hpplite_store_is_bucket(HppliteStore *s) { return s && s->v2; }

int hpplite_store_funder(HppliteStore *s, unsigned char out[20]) {
    if (!s || !s->v2 || !(s->hasFund || s->external)) return -1;
    memcpy(out, s->fundAddr, 20);
    return 0;
}

int hpplite_store_payer(HppliteStore *s, unsigned char out[20]) {
    if (!s || !out || !s->hasKey) return -1;
    memcpy(out, fundPays(s) ? s->fundAddr : s->address, 20);
    return 0;
}
int64_t hpplite_store_covered_until(HppliteStore *s) { return s && s->v2 ? s->coveredUntil : -1; }
void hpplite_store_set_funder(HppliteStore *s, const unsigned char funder[20]) {
    if (!s || !funder) return;
    memcpy(s->fundAddr, funder, 20);
    memset(&s->fundKp, 0, sizeof s->fundKp);
    s->hasFund = 0;                     /* no funding key here: the platform's signer binds and permits */
    s->external = 1;
    s->bound = 0;
}
int hpplite_store_waiting_on_funder(HppliteStore *s) { return s && s->funderWait; }
int hpplite_store_bind_digest(HppliteStore *s, const unsigned char funder[20], uint64_t issuedAt, unsigned char digest[32]) {
    unsigned char words[96];
    if (!s || !funder || !digest || !s->hasBucket) return -1;
    if (!s->hasSigner && hpplite_store_take_status(s) != 200) return -1;
    memset(words, 0, 96);
    memcpy(words + 12, s->bucketDa, 20);
    memcpy(words + 44, funder, 20);
    wordInt(issuedAt, words + 64);
    storeDigest(s, "Bind(address da,address funder,uint256 issuedAt)", words, 3, digest);
    return 0;
}
int hpplite_store_cap_digest(HppliteStore *s, uint64_t writesPerDay, uint64_t bytesPerDay, uint64_t issuedAt, unsigned char digest[32]) {
    unsigned char words[128];
    if (!s || !digest || !s->hasBucket) return -1;
    if (!s->hasSigner && hpplite_store_take_status(s) != 200) return -1;
    memset(words, 0, 128);
    memcpy(words + 12, s->bucketDa, 20);
    wordInt(writesPerDay, words + 32);
    wordInt(bytesPerDay, words + 64);
    wordInt(issuedAt, words + 96);
    storeDigest(s, "Cap(address da,uint256 writesPerDay,uint256 bytesPerDay,uint256 issuedAt)", words, 4, digest);
    return 0;
}
int hpplite_store_sign_bind(HppliteStore *s, const unsigned char funder[20], uint64_t issuedAt, unsigned char sig[65]) {
    unsigned char digest[32];
    if (!s || !s->hasKey || hpplite_store_bind_digest(s, funder, issuedAt, digest) != 0) return -1;
    return signWith(s, &s->kp, digest, sig);
}
const char *hpplite_store_bucket_state(HppliteStore *s) { return s && s->v2 && s->bucketState[0] ? s->bucketState : NULL; }

/* The bucket statement in its compact form (HPPLITE_STATEMENT_SIZE), checked against the store's signer */
/* A bucket statement as an anchor carries it: its fields, and whether its signature recovers to the signer it names
** over BucketStatement(da, height, pruneHeight, coveredUntil, issuedAt) in ("HPPLiteStore", "2", chainId, payTo).
** 0 verified, -1 not (or not a version 2 statement) */
int hpplite_store_statement_verify(const uint8_t *st, size_t n, uint64_t chainId, const unsigned char da[20],
                                   HppliteStatement *out) {
    static const char zType[] = "BucketStatement(address da,uint256 height,uint256 pruneHeight,uint256 coveredUntil,uint256 issuedAt)";
    unsigned char domain[32], c[32], buf[32 * 6], h[32], digest[32], pub[33], who[20];
    uint64_t f[4] = {0, 0, 0, 0};
    HppliteSignature hs;
    HppliteCrypto *crypto;
    int i, k, rc;
    if (out) memset(out, 0, sizeof *out);
    if (!st || n != HPPLITE_STATEMENT_SIZE || st[0] != 2 || !da) return -1;
    for (k = 0; k < 4; k++) for (i = 0; i < 8; i++) f[k] = (f[k] << 8) | st[41 + 8 * k + i];
    if (out) {
        memcpy(out->signer, st + 1, 20); memcpy(out->payTo, st + 21, 20);
        out->height = f[0]; out->pruneHeight = f[1]; out->coveredUntil = f[2]; out->issuedAt = f[3];
    }
    memset(c, 0, 32); memcpy(c + 12, st + 21, 20);
    domainOf("HPPLiteStore", "2", chainId, c, domain);
    hpplite_keccak256((const unsigned char *)zType, sizeof zType - 1, buf);
    memset(buf + 32, 0, 32); memcpy(buf + 44, da, 20);
    for (k = 0; k < 4; k++) wordInt(f[k], buf + 64 + 32 * k);
    hpplite_keccak256(buf, sizeof buf, h);
    typedHash(domain, h, digest);
    memcpy(hs.sig, st + 73, 64);
    hs.recid = st[137] >= 27 ? st[137] - 27 : st[137];
    if (hs.recid > 1 || !(crypto = hpplite_crypto_init())) return -1;
    rc = hpplite_crypto_recover_pubkey(crypto, digest, &hs, pub);
    hpplite_crypto_free(crypto);
    if (rc != 0 || eth_address_from_compressed_pubkey(pub, who) != 0) return -1;
    return memcmp(who, st + 1, 20) == 0 ? 0 : -1;
}

int hpplite_store_statement(HppliteStore *s, uint8_t out[HPPLITE_STATEMENT_SIZE]) {
    char da[43], path[80];
    cJSON *b = NULL, *st;
    unsigned char words[160], digest[32], sig[65], who[20], pub[33];
    uint64_t height, prune, covered, issued;
    const char *zSig, *zState;
    HppliteSignature hs;
    int i;
    if (!s || !s->v2 || !s->hasBucket || !s->hasSigner) return -1;
    lowerHex(s->bucketDa, 20, da);
    snprintf(path, sizeof path, "/bucket/%s", da);
    if (getJson(s, path, &b) != 200 || !b) { snprintf(s->error, sizeof s->error, "the store gave no bucket statement"); cJSON_Delete(b); return -1; }
    zState = jstr(b, "state");
    if (zState) snprintf(s->bucketState, sizeof s->bucketState, "%s", zState);
    st = cJSON_GetObjectItem(b, "statement");
    zSig = jstr(st, "signature");
    height = jnum(st, "height"); prune = jnum(st, "pruneHeight"); covered = jnum(st, "coveredUntil"); issued = jnum(st, "issuedAt");
    s->coveredUntil = (int64_t)(covered > (uint64_t)INT64_MAX ? (uint64_t)INT64_MAX : covered);
    if (!zSig || strlen(zSig) != 132 || hpplite_hex_to_bytes(zSig + 2, sig, 65) < 0) { cJSON_Delete(b); snprintf(s->error, sizeof s->error, "the bucket statement is unsigned"); return -1; }
    cJSON_Delete(b);
    memset(words, 0, 32); memcpy(words + 12, s->bucketDa, 20);
    wordInt(height, words + 32); wordInt(prune, words + 64); wordInt(covered, words + 96); wordInt(issued, words + 128);
    storeDigest(s, "BucketStatement(address da,uint256 height,uint256 pruneHeight,uint256 coveredUntil,uint256 issuedAt)", words, 5, digest);
    memcpy(hs.sig, sig, 64);
    hs.recid = sig[64] >= 27 ? sig[64] - 27 : sig[64];
    if (hs.recid > 1 || hpplite_crypto_recover_pubkey(s->crypto, digest, &hs, pub) != 0
        || eth_address_from_compressed_pubkey(pub, who) != 0 || memcmp(who, s->signer, 20) != 0) {
        snprintf(s->error, sizeof s->error, "the bucket statement does not verify against the store's published signer");
        return -1;
    }
    /* version 2 | signer | payTo | height | pruneHeight | coveredUntil | issuedAt (8 each, big-endian) | signature */
    out[0] = 2;
    memcpy(out + 1, s->signer, 20);
    memcpy(out + 21, s->payTo, 20);
    for (i = 0; i < 8; i++) {
        out[41 + i] = (uint8_t)(height >> (56 - 8 * i));
        out[49 + i] = (uint8_t)(prune >> (56 - 8 * i));
        out[57 + i] = (uint8_t)(covered >> (56 - 8 * i));
        out[65 + i] = (uint8_t)(issued >> (56 - 8 * i));
    }
    memcpy(out + 73, sig, 65);
    return HPPLITE_STATEMENT_SIZE;
}

int hpplite_store_set_key(HppliteStore *s, const uint8_t privkey[32]) {
    if (!s || !privkey || !s->crypto) return -1;
    if (hpplite_crypto_keypair_from_privkey(s->crypto, &s->kp, privkey) != 0) return -1;
    memcpy(s->address, s->kp.address, 20);
    s->hasKey = 1;
    if (!s->external) deriveFund(s, privkey);
    s->bound = 0;
    return 0;
}
const char *hpplite_store_error(HppliteStore *s) { return s ? s->error : "no store"; }
const char *hpplite_store_url(HppliteStore *s) { return s ? s->url : NULL; }
uint64_t hpplite_store_spent(HppliteStore *s, int *pCalls) { if (pCalls) *pCalls = s ? s->calls : 0; return s ? s->spent : 0; }
int hpplite_store_calls(HppliteStore *s) { return s ? s->nOk : 0; }
size_t hpplite_store_last_bytes(HppliteStore *s) { return s ? s->lastBytes : 0; }

uint64_t hpplite_store_quote(HppliteStore *s, size_t nbytes) {
    double storage;
    if (!s || !s->hasPayment) return 0;
    /* as the reference service computes it (operators/store price_put), in the same order:
    ** the storage for the retention bought, rounded up to a whole unit */
    storage = s->pricePerMiBMonth * (double)nbytes / (1024.0 * 1024.0) * ((double)s->retentionSeconds / (30.0 * 24 * 3600));
    return s->pricePerPin + s->pricePerByte * (uint64_t)nbytes + (uint64_t)ceil(storage - 1e-9);
}

int hpplite_store_payment(HppliteStore *s, unsigned char asset[20], uint64_t *pChainId, uint64_t *pPerByte, uint64_t *pPerPin) {
    if (!s || !s->hasPayment) return -1;
    if (asset) memcpy(asset, s->asset, 20);
    if (pChainId) *pChainId = s->payChainId;
    if (pPerByte) *pPerByte = s->pricePerByte;
    if (pPerPin) *pPerPin = s->pricePerPin;
    return 0;
}

void hpplite_store_set_relay(HppliteStore *s, int hasFunder) { if (s) { s->isRelay = 1; s->noFund = hasFunder; } }
void hpplite_store_set_spend(HppliteStore *s, struct HppliteSpend *sp) { if (s) s->spend = sp; }

/* The protocols this build speaks (doc/store-protocol.md, doc/relay-protocol.md, #188): a service that names
** another - a later version, or the other kind (a relay given as store=) - is written nothing. One that names
** none predates #188 and is taken as version 1. 0 when it may be written to, else -1 with the reason in s->error */
#define HPPLITE_STORE_PROTOCOL 2
#define HPPLITE_RELAY_PROTOCOL 1
static int protocolOk(HppliteStore *s) {
    const char *want = s->isRelay ? "hpplite-relay" : "hpplite-store";
    int max = s->isRelay ? HPPLITE_RELAY_PROTOCOL : HPPLITE_STORE_PROTOCOL;
    size_t n = strlen(want);
    const char *v;
    if (!s->protocol[0] && !s->isRelay && statusRead(s) == 0) {
        /* not answering at open, nor now: the chain may carry the bytes meanwhile (storefallback) */
        s->lastFailure = HPPLITE_STORE_FAIL_UNREACHABLE;
        return -1;
    }
    if (!s->protocol[0]) {
        if (s->isRelay) return 0;                       /* a relay from before #188 speaks version 1 */
        snprintf(s->error, sizeof s->error, "the store at %s names no protocol: this build speaks hpplite-store/2", s->url);
        s->lastFailure = HPPLITE_STORE_FAIL_OTHER;
        return -1;
    }
    v = strncmp(s->protocol, want, n) == 0 && s->protocol[n] == '/' ? s->protocol + n + 1 : NULL;
    if (v && atoi(v) >= (s->isRelay ? 1 : 2) && atoi(v) <= max) return 0;   /* hpplite-store/1 is gone (#214) */
    if (v && atoi(v) < max && !s->isRelay)
        snprintf(s->error, sizeof s->error, "the store at %s speaks %s; this build speaks %s/%d only (buckets)", s->url, s->protocol, want, max);
    else if (v) snprintf(s->error, sizeof s->error, "the %s at %s speaks %s; this build speaks up to %s/%d: upgrade HPPLite",
                    s->isRelay ? "relay" : "store", s->url, s->protocol, want, max);
    else snprintf(s->error, sizeof s->error, "%s speaks %s, not %s: is it a %s?", s->url, s->protocol, want,
                  s->isRelay ? "store given as relay=" : "relay given as store=");
    s->lastFailure = HPPLITE_STORE_FAIL_OTHER;
    return -1;
}

/* A POST the provider may charge for: a 402 paid over x402 (exact, or upto: storePay), once. A relay that refuses
** the payment is asked once more with the node's other wallet signing (#371): the funding wallet pays a relay as it
** pays the store, and a node whose token is on its key's own wallet - what paid a relay before - still pays. A relay
** verifies a payment before it sends anything, so a refused one has moved nothing. The wallet that paid is asked
** first from then on, and the change is said. A 402 that names a sponsor (#276) is one its account did not cover:
** when no payment goes through, the error names that sponsor and why before the node's own wallets (#439) */
static long paidPost(HppliteStore *s, const char *path, const uint8_t *body, size_t len, const char *zHeader, Buf *out) {
    char *zRequired = NULL, *zResponse = NULL, first[sizeof s->error] = "", why[104] = "", why2[64] = "", sponsor[240] = "";
    long status = storeRequest(s, "POST", path, body, len, zHeader, out, &zRequired, NULL);
    int other = 0;                                      /* the second wallet is being asked */
    if (status == 402 && zRequired && s->isRelay) {
        size_t n = 0;
        unsigned char *j = b64decode(zRequired, &n);
        cJSON *r = j ? cJSON_Parse((const char *)j) : NULL, *sp = r ? cJSON_GetObjectItem(r, "sponsor") : NULL;
        const char *funder = jstr(sp, "funder"), *reason = jstr(sp, "why");
        if (funder) snprintf(sponsor, sizeof sponsor, "the rollup's sponsor %.42s does not cover it: %.150s", funder, reason ? reason : "no reason given");
        cJSON_Delete(r);
        free(j);
    }
    while (status == 402 && zRequired) {
        uint64_t amount = 0;
        char *zPay = storePay(s, zRequired, &amount), *zAgain = NULL;
        const char *e = NULL;
        if (!zPay) break;
        free(out->p); out->p = NULL; out->n = 0;
        if (zHeader) { char *z = sqlite3_mprintf("%s\n%s", zHeader, zPay); sqlite3_free(zPay); zPay = z; }
        status = storeRequest(s, "POST", path, body, len, zPay, out, &zAgain, &zResponse);
        sqlite3_free(zPay);
        sqlite3_free(zRequired);
        zRequired = zAgain;
        if (status == 200) {
            s->funderWait = 0;
            s->spent += amount;
            s->calls++;
            hpplite_spend_add(s->spend, amount);
            if (other) {
                char a[43], f[43];
                lowerHex(s->address, 20, a);
                lowerHex(s->fundAddr, 20, f);
                if (s->payOwn) fprintf(stderr, "hpplite: relay %s: the node key's own wallet %s paid instead of the funding wallet %s, which the relay refused (%s);"
                                               " it is asked first from here on. The store is paid by the funding wallet alone: with the token there, one wallet pays both\n", s->url, a, f, why);
                else fprintf(stderr, "hpplite: relay %s: the funding wallet %s paid instead of the node key's own wallet %s, which the relay refused (%s);"
                                     " it is asked first from here on\n", s->url, f, a, why);
            }
            other = 0;
            break;
        }
        if (status == 402 && zRequired) {
            size_t n = 0;
            unsigned char *j = b64decode(zRequired, &n);
            cJSON *r = j ? cJSON_Parse((const char *)j) : NULL;
            e = jstr(r, "error");
            if (e) {
                snprintf(s->error, sizeof s->error, "the %s refused the payment: %.100s (%s)", s->isRelay ? "relay" : "store", e, s->paidBy);
                snprintf(other ? why2 : why, other ? sizeof why2 : sizeof why, "%s", e);
            }
            cJSON_Delete(r);
            free(j);
        }
        if (other || status != 402 || !e || !s->isRelay || !s->hasFund || s->noFund) break;
        snprintf(first, sizeof first, "%s", s->error);
        s->payOwn = !s->payOwn;
        other = 1;
    }
    if (other) {
        /* neither paid: the wallet asked first stays the one asked first, and its refusal is the one said */
        char a[43];
        lowerHex(s->payOwn ? s->address : s->fundAddr, 20, a);
        s->payOwn = !s->payOwn;
        if (why2[0]) snprintf(s->error, sizeof s->error, "%s; %s %s was asked too (%s)", first, s->payOwn ? "the funding wallet" : "the node key's own wallet", a, why2);
        else snprintf(s->error, sizeof s->error, "%s", first);
    }
    if (status == 402 && sponsor[0]) {
        snprintf(first, sizeof first, "%s", s->error);
        snprintf(s->error, sizeof s->error, "%s; %.390s", sponsor, first);
    }
    sqlite3_free(zRequired);
    sqlite3_free(zResponse);
    return status;
}

long hpplite_store_paid_post(HppliteStore *s, const char *path, const uint8_t *body, size_t len, char **pzOut) {
    Buf out = {0};
    char *zRequired = NULL, *zResponse = NULL;
    long status;
    if (pzOut) *pzOut = NULL;
    if (!s || !path || !body) return 0;
    s->error[0] = 0;
    if (protocolOk(s) != 0) return 0;
    (void)zRequired; (void)zResponse;
    status = paidPost(s, path, body, len, NULL, &out);
    if (status == 200) s->nOk++;
    if (pzOut && out.p) *pzOut = sqlite3_mprintf("%.*s", (int)out.n, out.p);
    free(out.p);
    return status;
}

char *hpplite_store_put(HppliteStore *s, const uint8_t *data, size_t len) {
    return hpplite_store_put_at(s, 0, data, len);
}

char *hpplite_store_put_at(HppliteStore *s, uint64_t height, const uint8_t *data, size_t len) {
    Buf out = {0};
    char *zRequired = NULL, *zResponse = NULL, *zRef = NULL, *zHeader = NULL, path[160];
    long status;
    if (!s || !data || !len) return NULL;
    s->error[0] = 0;
    s->funderWait = 0;                  /* this write's own refusal sets it again */
    s->lastFailure = HPPLITE_STORE_FAIL_NONE;
    if (protocolOk(s) != 0) return NULL;
    s->lastBytes = len;
    (void)zRequired; (void)zResponse;
    snprintf(path, sizeof path, "/put");
    if (s->v2) {
        /* /2: Content(da, height, keccak256(bytes)) signed by the sequencer, into the rollup's bucket */
        unsigned char words[96], digest[32], sig[65];
        char da[43], sigHex[133];
        if (ensureBucket(s) != 0) return NULL;
        memset(words, 0, 32); memcpy(words + 12, s->bucketDa, 20);
        wordInt(height, words + 32);
        hpplite_keccak256(data, len, words + 64);
        storeDigest(s, "Content(address da,uint256 height,bytes32 hash)", words, 3, digest);
        if (signWith(s, &s->kp, digest, sig) != 0) { snprintf(s->error, sizeof s->error, "could not sign the put"); return NULL; }
        lowerHex(s->bucketDa, 20, da);
        lowerHex(sig, 65, sigHex);
        snprintf(path, sizeof path, "/put?bucket=%s&height=%llu", da, (unsigned long long)height);
        zHeader = sqlite3_mprintf("X-HPPLite-Signature: %s", sigHex);
    }
    status = paidPost(s, path, data, len, zHeader, &out);
    sqlite3_free(zHeader);
    if (status == 402 && (strstr(s->error, "HPPLITE_STORE_CAP") || strstr(s->error, "HPPLITE_SPEND_CAP"))) {
        s->lastFailure = HPPLITE_STORE_FAIL_CAP;            /* nothing signed past the caps: the batch waits */
        free(out.p);
        return NULL;
    }
    if (status == 429) storeBusy(s, out.p);                                    /* the funder's daily cap (#274), or the store's rate limit */
    if (status != 200) {
        if (!s->error[0]) snprintf(s->error, sizeof s->error, "store answered %ld to put: %.120s", status, out.p ? out.p : "");
        s->lastFailure = status == 0 ? HPPLITE_STORE_FAIL_UNREACHABLE : HPPLITE_STORE_FAIL_OTHER;
        free(out.p);
        return NULL;
    }
    {
        cJSON *r = out.p ? cJSON_Parse(out.p) : NULL;
        cJSON *cid = r ? cJSON_GetObjectItem(r, "cid") : NULL;
        if (cid && cJSON_IsString(cid) && cid->valuestring[0]) {
            zRef = sqlite3_mprintf("%s", cid->valuestring);
        } else {
            snprintf(s->error, sizeof s->error, "store's answer to put names no cid");
            s->lastFailure = HPPLITE_STORE_FAIL_OTHER;
        }
        cJSON_Delete(r);
    }
    free(out.p);
    if (zRef) s->nOk++;
    return zRef;
}

/* What HPPLiteDA.batchDigest() computes (DA version 3): the sequencer's claim about one height */
static void batchDigest(const unsigned char da[20], uint64_t chainId, const unsigned char instance[32], uint64_t height,
                        const uint8_t *data, size_t len, unsigned char digest[32]) {
    static const char zDomainType[] = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
    static const char zBatchType[] = "Batch(bytes32 instanceId,uint256 height,bytes32 batchHash)";
    unsigned char w[32 * 5], domain[32], h[32], pre[66];
    hpplite_keccak256((const unsigned char *)zDomainType, sizeof(zDomainType) - 1, w);
    hpplite_keccak256((const unsigned char *)"HPPLiteDA", 9, w + 32);
    hpplite_keccak256((const unsigned char *)"3", 1, w + 64);
    wordInt(chainId, w + 96);
    memset(w + 128, 0, 32); memcpy(w + 128 + 12, da, 20);
    hpplite_keccak256(w, 160, domain);
    hpplite_keccak256((const unsigned char *)zBatchType, sizeof(zBatchType) - 1, w);
    memcpy(w + 32, instance, 32);
    wordInt(height, w + 64);
    hpplite_keccak256(data, len, w + 96);
    hpplite_keccak256(w, 128, h);
    pre[0] = 0x19; pre[1] = 0x01; memcpy(pre + 2, domain, 32); memcpy(pre + 34, h, 32);
    hpplite_keccak256(pre, 66, digest);
}

int hpplite_store_recover(const unsigned char digest[32], const unsigned char sig[65], unsigned char out[20]) {
    unsigned char pub[33];
    HppliteSignature hs;
    HppliteCrypto *crypto;
    int rc;
    memcpy(hs.sig, sig, 64);
    hs.recid = sig[64] >= 27 ? sig[64] - 27 : sig[64];
    if (hs.recid > 1) return -1;
    crypto = hpplite_crypto_init();
    if (!crypto) return -1;
    rc = hpplite_crypto_recover_pubkey(crypto, digest, &hs, pub);
    hpplite_crypto_free(crypto);
    return rc != 0 || eth_address_from_compressed_pubkey(pub, out) != 0 ? -1 : 0;
}

int hpplite_store_batch_signer(const unsigned char da[20], uint64_t chainId, const unsigned char instance[32], uint64_t height,
                               const uint8_t *data, size_t len, const uint8_t sig[65], unsigned char out[20]) {
    unsigned char digest[32], pub[33];
    HppliteSignature hs;
    HppliteCrypto *crypto;
    int rc;
    if (!da || !instance || !data || !sig || !out) return -1;
    batchDigest(da, chainId, instance, height, data, len, digest);
    memcpy(hs.sig, sig, 64);
    hs.recid = sig[64] >= 27 ? sig[64] - 27 : sig[64];
    if (hs.recid > 1) return -1;
    crypto = hpplite_crypto_init();
    if (!crypto) return -1;
    rc = hpplite_crypto_recover_pubkey(crypto, digest, &hs, pub);
    hpplite_crypto_free(crypto);
    if (rc != 0 || eth_address_from_compressed_pubkey(pub, out) != 0) return -1;
    return 0;
}

int hpplite_store_sign_batch(HppliteStore *s, const unsigned char da[20], uint64_t chainId, const unsigned char instance[32],
                             uint64_t height, const uint8_t *data, size_t len, uint8_t sig[65]) {
    unsigned char digest[32];
    HppliteSignature hs;
    unsigned char v;
    if (!s || !s->hasKey || !da || !instance || !data || !sig) return -1;
    batchDigest(da, chainId, instance, height, data, len, digest);
    if (hpplite_crypto_sign(s->crypto, &s->kp, digest, &hs) != 0) return -1;
    hpplite_sig_to_eth_format(&hs, &v, sig, sig + 32);
    sig[64] = v;
    return 0;
}

static int nameOk(const char *zName) {
    const char *p = zName;
    int n = 0;
    if (!zName) return 0;
    while (*p && *p != '-') { if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) return 0; p++; n++; }
    if (n != 40 || *p != '-') return 0;
    for (p++, n = 0; *p; p++, n++) if (*p < '0' || *p > '9') return 0;
    return n >= 1 && n <= 18;
}

int hpplite_store_put_named(HppliteStore *s, const char *zName, const unsigned char instance[32], const uint8_t *data, size_t len, const uint8_t sig[65]) {
    uint8_t *body;
    Buf out = {0};
    long status;
    int rc = -1;
    if (!s || !nameOk(zName) || !instance || !data || !len || !sig) return -1;
    s->error[0] = 0;
    s->funderWait = 0;
    s->lastFailure = HPPLITE_STORE_FAIL_NONE;           /* a batch's one write (#296): what failed decides fallback and waiting */
    s->lastBytes = len;
    if (protocolOk(s) != 0) return -1;
    body = malloc(len + 97);
    if (!body) return -1;
    memcpy(body, data, len);
    memcpy(body + len, instance, 32);
    memcpy(body + len + 32, sig, 65);
    {
        char path[120];
        snprintf(path, sizeof path, "/name/%s", zName);
        if (s->v2 && ensureBucket(s) != 0) status = -1;                 /* /2: a write into the bucket, paid as a put (#214) */
        else status = s->v2 ? paidPost(s, path, body, len + 97, NULL, &out) : storeRequest(s, "POST", path, body, len + 97, NULL, &out, NULL, NULL);
        if (status == 200) { rc = 0; s->nOk++; }                          /* a batch's write, counted as its put was (#296) */
        else if (status == -1) { /* the reason is in s->error */ }
        else if (status == 429) storeBusy(s, out.p);
        else if (!s->error[0]) snprintf(s->error, sizeof s->error, "store answered %ld to the name %s: %.120s", status, zName, out.p ? out.p : "");
        if (rc != 0 && s->lastFailure == HPPLITE_STORE_FAIL_NONE)
            s->lastFailure = status == 402 && (strstr(s->error, "HPPLITE_STORE_CAP") || strstr(s->error, "HPPLITE_SPEND_CAP")) ? HPPLITE_STORE_FAIL_CAP
                           : status == 0 ? HPPLITE_STORE_FAIL_UNREACHABLE : HPPLITE_STORE_FAIL_OTHER;
    }
    free(body);
    free(out.p);
    return rc;
}

/* A read of a batch, a name or a snapshot's chunk at a store that limits the reads of one address (#402; the
** canonical stores: 600 a minute, then 429 with Retry-After): the answer is waited out and the read asked again, so
** a history longer than the limit is read at the store's rate and not stopped at it. STORE_READ_WAITS such answers
** in a row for one read are the read's failure, as any other answer is; a wait is at most STORE_READ_WAIT_MAX
** seconds and ends when the node is closing (hpplite_store_no_wait). A 429 without Retry-After is not waited for */
#define STORE_READ_WAITS 5
#define STORE_READ_WAIT_MAX 120
static long storeRead(HppliteStore *s, const char *path, Buf *out) {
    int waits = 0;
    for (;;) {
        long status = storeRequest(s, "GET", path, NULL, 0, NULL, out, NULL, NULL);
        int ms;
        if (status != 429 || s->retryAfter <= 0 || waits >= STORE_READ_WAITS || s->noWait) return status;
        if (!s->saidLimited) {
            s->saidLimited = 1;
            fprintf(stderr, "hpplite: the store %s limits the reads of one address (429, Retry-After %d s): a read past the limit waits and is asked again; the history is read at the store's rate\n", s->url, s->retryAfter);
        }
        waits++;
        ms = (s->retryAfter < STORE_READ_WAIT_MAX ? s->retryAfter : STORE_READ_WAIT_MAX) * 1000;
        if (!out->xSink) { free(out->p); out->p = NULL; }
        out->n = 0;
        for (; ms > 0 && !s->noWait; ms -= 100) usleep(100 * 1000);
        if (s->noWait) return status;
    }
}
void hpplite_store_no_wait(HppliteStore *s, int on) { if (s) s->noWait = on; }

/* An anchor's own put - a snapshot's chunk, its name, its index, the manifest - at a store that limits a bucket's
** writes (#407; the canonical stores: 60 a minute a bucket, then 429 with Retry-After): the answer is waited out and
** the put made again, as a read is (#402). A batch's put waits for the next flush and loses nothing by it; a
** snapshot ended at the refused chunk, and the next anchor began another from its first - one of more chunks than
** the limit was never made. The funder's daily cap (bucket_capped, #274) is not waited for: its window is a day.
** The same bounds as a read's: STORE_READ_WAITS answers in a row, STORE_READ_WAIT_MAX seconds each, none while the
** node is closing */
char *hpplite_store_put_at_waiting(HppliteStore *s, uint64_t height, const uint8_t *data, size_t len) {
    int waits = 0;
    for (;;) {
        char *zRef = hpplite_store_put_at(s, height, data, len);
        int ms;
        if (zRef || !s || s->lastStatus != 429 || s->funderWait || s->retryAfter <= 0 || s->noWait) return zRef;
        if (waits >= STORE_READ_WAITS) {
            snprintf(s->error, sizeof s->error, "the store's rate limit is reached, and was at each of %d tries a Retry-After apart", waits + 1);
            return NULL;
        }
        if (!s->saidWriteLimited) {
            s->saidWriteLimited = 1;
            fprintf(stderr, "hpplite: the store %s limits the writes of one bucket (429, Retry-After %d s): an anchor's put past the limit - a snapshot's chunk, the manifest - waits and is made again; the flushes wait behind the anchor\n", s->url, s->retryAfter);
        }
        waits++;
        ms = (s->retryAfter < STORE_READ_WAIT_MAX ? s->retryAfter : STORE_READ_WAIT_MAX) * 1000;
        for (; ms > 0 && !s->noWait; ms -= 100) usleep(100 * 1000);
        if (s->noWait) return NULL;
    }
}

uint8_t *hpplite_store_get_named(HppliteStore *s, const char *zName, size_t *pLen, uint8_t sig[65], unsigned char instance[32]) {
    Buf out = {0};
    long status;
    if (pLen) *pLen = 0;
    if (!s || !nameOk(zName)) return NULL;
    s->error[0] = 0;
    {
        char path[120];
        snprintf(path, sizeof path, "/name/%s", zName);
        status = storeRead(s, path, &out);
    }
    if (status != 200 || !out.p || out.n < 98) {
        if (!s->error[0]) snprintf(s->error, sizeof s->error, "store answered %ld to the name %s", status, zName);
        free(out.p);
        return NULL;
    }
    out.n -= 97;
    if (instance) memcpy(instance, out.p + out.n, 32);
    if (sig) memcpy(sig, out.p + out.n + 32, 65);
    out.p[out.n] = 0;
    if (pLen) *pLen = out.n;
    return (uint8_t *)out.p;
}

uint8_t *hpplite_store_get(HppliteStore *s, const char *zRef, size_t *pLen) {
    Buf out = {0};
    char path[600];
    long status;
    if (pLen) *pLen = 0;
    if (!s || !zRef || !zRef[0] || strlen(zRef) > 500 || strchr(zRef, '/')) return NULL;
    s->error[0] = 0;
    snprintf(path, sizeof path, "/get/%s", zRef);
    status = storeRead(s, path, &out);
    if (status != 200) {
        if (!s->error[0]) snprintf(s->error, sizeof s->error, "store answered %ld to get %s", status, zRef);
        free(out.p);
        return NULL;
    }
    if (!out.p) { out.p = malloc(1); if (out.p) out.p[0] = 0; }
    if (pLen) *pLen = out.n;
    if (out.p) s->nOk++;
    return (uint8_t *)out.p;                      /* malloc'd, terminated */
}

int hpplite_store_get_to(HppliteStore *s, const char *zRef, int (*xSink)(void *, const uint8_t *, size_t), void *pArg, size_t *pLen) {
    Buf out = {0};
    char path[600];
    long status;
    if (pLen) *pLen = 0;
    if (!s || !zRef || !zRef[0] || strlen(zRef) > 500 || strchr(zRef, '/') || !xSink) return -1;
    s->error[0] = 0;
    out.xSink = xSink; out.pSinkArg = pArg;
    snprintf(path, sizeof path, "/get/%s", zRef);
    status = storeRead(s, path, &out);
    if (status != 200) {
        if (!s->error[0]) snprintf(s->error, sizeof s->error, "store answered %ld to get %s", status, zRef);
        return -1;
    }
    if (pLen) *pLen = out.n;
    s->nOk++;
    return 0;
}

/* the last answer's Retry-After when it was a 429, in seconds (somaro#48: wait that long, not the next flush); 0 none */
int hpplite_store_retry_after(HppliteStore *s) { return s ? s->retryAfter : 0; }
