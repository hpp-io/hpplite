/*
** HPPLite DA URI Test
**
** Tests DA URI parsing, building, and network alias resolution.
*/

#include "da_uri.h"
#include "l1_interface.h"
#include "config.h"
#include "sqlite3.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) printf("Test: %s\n", name); tests_run++
#define PASS() printf("  PASS\n"); tests_passed++
#define FAIL(msg) printf("  FAIL: %s\n", msg); return

static void print_hex(const unsigned char *data, int len) {
    for (int i = 0; i < len; i++) printf("%02x", data[i]);
}

static void test_scheme_parse(void) {
    TEST("Scheme parsing");

    if (hpplite_da_scheme_parse("hppda") != HPPLITE_DA_HPPDA) {
        FAIL("hppda not recognized");
    }
    if (hpplite_da_scheme_parse("ipfs") != HPPLITE_DA_IPFS) {
        FAIL("ipfs not recognized");
    }
    if (hpplite_da_scheme_parse("file") != HPPLITE_DA_FILE) {
        FAIL("file not recognized");
    }
    if (hpplite_da_scheme_parse("http") != HPPLITE_DA_HTTP) {
        FAIL("http not recognized");
    }
    if (hpplite_da_scheme_parse("invalid") != HPPLITE_DA_UNKNOWN) {
        FAIL("invalid should return unknown");
    }

    PASS();
}

static void test_network_alias(void) {
    TEST("Network alias resolution");

    /* Test numeric chain ID */
    if (hpplite_da_resolve_alias("181228") != 181228) {
        FAIL("numeric chain ID not parsed");
    }

    /* Test hpp-sepolia alias */
    if (hpplite_da_resolve_alias("hpp-sepolia") != 181228) {
        FAIL("hpp-sepolia alias not resolved");
    }

    /* hpp-mainnet: HPP Mainnet's chain id, 190415 (docs.hpp.io/x402/networks-and-token) */
    if (hpplite_da_resolve_alias("hpp-mainnet") != 190415) {
        FAIL("hpp-mainnet alias should be chain 190415");
    }
    if (!hpplite_da_get_rpc_url(190415) || strcmp(hpplite_da_get_rpc_url(190415), "https://mainnet.hpp.io") != 0) {
        FAIL("chain 190415's RPC should be https://mainnet.hpp.io");
    }

    /* Test unknown alias */
    if (hpplite_da_resolve_alias("unknown-network") != 0) {
        FAIL("unknown alias should return 0");
    }

    /* Test RPC URL lookup */
    const char *rpc = hpplite_da_get_rpc_url(181228);
    if (!rpc || strcmp(rpc, "https://sepolia.hpp.io") != 0) {
        FAIL("RPC URL lookup failed");
    }

    /* Test factory address lookup */
    const char *factory = hpplite_da_get_factory(181228);
    if (!factory) {
        FAIL("Factory lookup returned NULL for hpp-sepolia");
    }
    if (strncmp(factory, "0x", 2) != 0) {
        FAIL("Factory address should start with 0x");
    }
    printf("  hpp-sepolia factory: %s\n", factory);

    /* Test network lookup */
    const HppliteNetworkAlias *network = hpplite_da_lookup_network("hpp-sepolia");
    if (!network) {
        FAIL("Network lookup returned NULL");
    }
    if (network->chainId != 181228) {
        FAIL("Network lookup wrong chainId");
    }
    if (!network->factory) {
        FAIL("Network should have factory");
    }

    PASS();
}

static void test_uri_parse_hppda(void) {
    TEST("Parse hppda:// URI with chain ID");

    const char *uri = "hppda://181228/0x2Cd27d02C3b36c8926B849Bc53745Fab661572Dc/42";
    HppliteDAUri *parsed = hpplite_da_uri_parse(uri);

    if (!parsed) {
        FAIL("Parse returned NULL");
    }
    if (parsed->scheme != HPPLITE_DA_HPPDA) {
        hpplite_da_uri_free(parsed);
        FAIL("Wrong scheme");
    }
    if (parsed->chainId != 181228) {
        hpplite_da_uri_free(parsed);
        FAIL("Wrong chain ID");
    }
    if (parsed->heightFrom != 42 || parsed->heightTo != 42) {
        hpplite_da_uri_free(parsed);
        FAIL("Wrong height");
    }

    printf("  Parsed: scheme=%s chainId=%llu height=%llu contract=0x",
           hpplite_da_scheme_str(parsed->scheme),
           (unsigned long long)parsed->chainId,
           (unsigned long long)parsed->heightFrom);
    print_hex(parsed->contract, 20);
    printf("\n");

    hpplite_da_uri_free(parsed);
    PASS();
}

static void test_uri_parse_alias(void) {
    TEST("Parse hppda:// URI with network alias");

    const char *uri = "hppda://hpp-sepolia/0x2Cd27d02C3b36c8926B849Bc53745Fab661572Dc/100";
    HppliteDAUri *parsed = hpplite_da_uri_parse(uri);

    if (!parsed) {
        FAIL("Parse returned NULL");
    }
    if (parsed->chainId != 181228) {
        hpplite_da_uri_free(parsed);
        FAIL("Alias not resolved to chain ID");
    }
    if (parsed->heightFrom != 100) {
        hpplite_da_uri_free(parsed);
        FAIL("Wrong height");
    }

    hpplite_da_uri_free(parsed);
    PASS();
}

static void test_uri_parse_range(void) {
    TEST("Parse hppda:// URI with height range");

    const char *uri = "hppda://181228/0x2Cd27d02C3b36c8926B849Bc53745Fab661572Dc/1-10";
    HppliteDAUri *parsed = hpplite_da_uri_parse(uri);

    if (!parsed) {
        FAIL("Parse returned NULL");
    }
    if (parsed->heightFrom != 1 || parsed->heightTo != 10) {
        printf("  Got: from=%llu to=%llu\n",
               (unsigned long long)parsed->heightFrom,
               (unsigned long long)parsed->heightTo);
        hpplite_da_uri_free(parsed);
        FAIL("Wrong height range");
    }

    hpplite_da_uri_free(parsed);
    PASS();
}

static void test_uri_build(void) {
    TEST("Build hppda:// URI");

    unsigned char contract[20] = {
        0x2c, 0xd2, 0x7d, 0x02, 0xc3, 0xb3, 0x6c, 0x89, 0x26, 0xb8,
        0x49, 0xbc, 0x53, 0x74, 0x5f, 0xab, 0x66, 0x15, 0x72, 0xdc
    };

    char *uri = hpplite_da_uri_build(HPPLITE_DA_HPPDA, 181228, contract, 42, 42);
    if (!uri) {
        FAIL("Build returned NULL");
    }

    printf("  Built: %s\n", uri);

    /* Verify it can be parsed back */
    HppliteDAUri *parsed = hpplite_da_uri_parse(uri);
    if (!parsed) {
        free(uri);
        FAIL("Could not parse built URI");
    }
    if (parsed->chainId != 181228 || parsed->heightFrom != 42) {
        hpplite_da_uri_free(parsed);
        free(uri);
        FAIL("Round-trip failed");
    }

    hpplite_da_uri_free(parsed);
    free(uri);
    PASS();
}

static void test_uri_from_config(void) {
    TEST("Build URI from system config");

    HppliteSystemConfig config = {
        .daScheme = "hppda",
        .daContract = {
            0x2c, 0xd2, 0x7d, 0x02, 0xc3, 0xb3, 0x6c, 0x89, 0x26, 0xb8,
            0x49, 0xbc, 0x53, 0x74, 0x5f, 0xab, 0x66, 0x15, 0x72, 0xdc
        },
        .batchSizeLimit = 131072,
        .version = 2,
        .chainId = 181228
    };

    char *uri = hpplite_da_uri_from_config(&config, 1, 100);
    if (!uri) {
        FAIL("Build from config returned NULL");
    }

    printf("  Built: %s\n", uri);

    /* Should contain range */
    if (strstr(uri, "1-100") == NULL) {
        free(uri);
        FAIL("Range not in URI");
    }

    free(uri);
    PASS();
}

static void test_uri_parse_file(void) {
    TEST("Parse file:// URI");

    const char *uri = "file:///path/to/batch.json";
    HppliteDAUri *parsed = hpplite_da_uri_parse(uri);

    if (!parsed) {
        FAIL("Parse returned NULL");
    }
    if (parsed->scheme != HPPLITE_DA_FILE) {
        hpplite_da_uri_free(parsed);
        FAIL("Wrong scheme");
    }
    if (!parsed->path || strcmp(parsed->path, "/path/to/batch.json") != 0) {
        hpplite_da_uri_free(parsed);
        FAIL("Wrong path");
    }

    printf("  Parsed: scheme=%s path=%s\n",
           hpplite_da_scheme_str(parsed->scheme),
           parsed->path);

    hpplite_da_uri_free(parsed);
    PASS();
}


/* The chain's own cadence: HPP anchors every 30 minutes, so l1=hpp-sepolia
** sets the batch interval to 30 minutes unless the URI says interval= (#162);
** a local chain keeps the default */
static void test_alias_interval(void) {
    TEST("Chain alias sets the batch interval");
    struct { const char *uri; int ms; } cases[] = {
        {"hpplite://x?hpplite=1&l1=hpp-sepolia&privkey=0x" "0000000000000000000000000000000000000000000000000000000000000001", 30 * 60 * 1000},
        {"hpplite://x?hpplite=1&l1=hpp-sepolia&interval=5s&privkey=0x" "0000000000000000000000000000000000000000000000000000000000000001", 5000},
        {"hpplite://x?hpplite=1&l1=hpp-mainnet", 30 * 60 * 1000},
        {"hpplite://x?hpplite=1&l1=local", 5000},
        {"hpplite://x?hpplite=1", 5000},
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        HppliteConfig *cfg = hpplite_config_load(cases[i].uri);
        int ms = cfg ? cfg->batchIntervalMs : -1;
        if (cfg) hpplite_config_free(cfg);
        if (ms != cases[i].ms) {
            printf("  %s: interval %d ms, expected %d\n", cases[i].uri, ms, cases[i].ms);
            FAIL("interval");
        }
    }
    PASS();
}

/* Base Sepolia (#434, part of #431): the chain, its RPC, the factory deployed for #431 and the limits measured there
** on 2026-12-17; store=on and relay=on are the operators live there since 2026-12-23 (#437) */
static void test_base_sepolia(void) {
    TEST("base-sepolia: Base Sepolia's chain, RPC, factory, limits, store and relay");
    uint64_t id = hpplite_da_resolve_alias("base-sepolia");
    const char *rpc = hpplite_da_get_rpc_url(84532), *factory = hpplite_da_get_factory(84532);
    size_t bytes = hpplite_network_max_tx_bytes(84532);
    uint64_t gas = hpplite_network_max_tx_gas(84532);
    HppliteConfig *cfg = hpplite_config_load("hpplite://x?hpplite=1&l1=base-sepolia");
    int ms = cfg ? cfg->batchIntervalMs : -1;
    int chain = cfg ? (int)cfg->chainId : -1;
    if (cfg) hpplite_config_free(cfg);
    cfg = hpplite_config_load("hpplite://x?hpplite=1&l1=base-sepolia&store=on&relay=on");
    int operators = cfg && hpplite_config_resolve_operators(cfg) == 0 && cfg->storeUrl && cfg->relayUrl
        && strcmp(cfg->storeUrl, "https://store.base-sepolia.hpplite.hpp.io") == 0
        && strcmp(cfg->relayUrl, "https://relay.base-sepolia.hpplite.hpp.io") == 0;
    if (cfg) hpplite_config_free(cfg);
    printf("  base-sepolia: chain %llu (config %d), rpc %s, factory %s, %zu bytes, %llu gas, interval %d ms, store=on and relay=on taken %d\n",
           (unsigned long long)id, chain, rpc ? rpc : "-", factory ? factory : "-", bytes, (unsigned long long)gas, ms, operators);
    if (id != 84532 || chain != 84532) { FAIL("base-sepolia should be chain 84532"); }
    if (!rpc || strcmp(rpc, "https://sepolia.base.org") != 0) { FAIL("chain 84532's RPC should be https://sepolia.base.org"); }
    if (!factory || strcasecmp(factory, "0x439E1dafcA33BD60839bFB955fB22144Ba005bDF") != 0) { FAIL("Base Sepolia's factory"); }
    if (bytes != 120000 || gas != 16777216) { FAIL("Base Sepolia's limits: 120000 bytes a batch, 2^24 gas"); }
    if (ms != 30 * 60 * 1000) { FAIL("Base Sepolia's batch interval: 30 minutes"); }
    if (!operators) { FAIL("store=on and relay=on on Base Sepolia are its canonical store and relay"); }
    PASS();
}

/* An l1= this build does not know refuses the open (#435): it was ignored, and the node ran on the default chain,
** HPP Sepolia; the known names, local and a file:// directory are taken as before */
static void test_unknown_l1(void) {
    TEST("an l1= this build does not know refuses the open, naming the ones it knows (#435)");
    static const char *bad[] = {"base-sepoila", "hpp_mainnet", "base"};
    static const char *good[] = {"hpp-sepolia", "hpp-mainnet", "base-sepolia", "ethereum", "sepolia", "local", "file:///tmp/l1_known"};
    char uri[256];
    size_t i;
    int failed = 0;
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        snprintf(uri, sizeof uri, "hpplite://x?hpplite=1&l1=%s", bad[i]);
        HppliteConfig *c = hpplite_config_load(uri);
        const char *why = hpplite_config_error();
        char want[64];
        snprintf(want, sizeof want, "l1=%s is not a network", bad[i]);
        printf("  l1=%s: %s\n", bad[i], why ? why : "taken");
        if (!why || !strstr(why, want) || !strstr(why, "base-sepolia") || !strstr(why, "file://")) failed++;
        if (c) hpplite_config_free(c);
    }
    for (i = 0; i < sizeof good / sizeof good[0]; i++) {
        snprintf(uri, sizeof uri, "hpplite://x?hpplite=1&l1=%s", good[i]);
        HppliteConfig *c = hpplite_config_load(uri);
        const char *why = hpplite_config_error();
        if (why) { printf("  l1=%s: %s\n", good[i], why); failed++; }
        if (c) hpplite_config_free(c);
    }
    {   /* a file: URI, as an application opens it */
        sqlite3 *db = NULL;
        int rc = sqlite3_open_v2("file:l1_unknown.db?l1=base-sepoila", &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL);
        HppliteConfig *c = rc == SQLITE_OK ? hpplite_config_create() : NULL;
        const char *why;
        if (c) hpplite_config_load_sqlite_uri(c, sqlite3_db_filename(db, "main"));
        why = hpplite_config_error();
        printf("  file: URI l1=base-sepoila: %s\n", why ? why : "taken");
        if (!why || !strstr(why, "l1=base-sepoila is not a network")) failed++;
        if (c) hpplite_config_free(c);
        sqlite3_close(db);
        unlink("l1_unknown.db");
    }
    if (failed) { FAIL("an unknown l1= was taken, or a known one refused"); }
    PASS();
}

/* store=on and relay=on take the network's canonical operators (#192): HPP Sepolia's; a URL given stays; a network
** with none is an error, not a node that quietly posts on chain */
static void test_operators_on(void) {
    TEST("store=on and relay=on: the network's canonical operators");
    HppliteConfig *cfg = hpplite_config_load("hpplite://x?hpplite=1&l1=hpp-sepolia&store=on&relay=on");
    int ok = cfg && hpplite_config_resolve_operators(cfg) == 0 && cfg->storeUrl && cfg->relayUrl
             && strcmp(cfg->storeUrl, "https://store.sepolia.hpplite.hpp.io") == 0 && strcmp(cfg->relayUrl, "https://relay.sepolia.hpplite.hpp.io") == 0;
    if (cfg) { printf("  hpp-sepolia: store %s, relay %s\n", cfg->storeUrl ? cfg->storeUrl : "-", cfg->relayUrl ? cfg->relayUrl : "-"); hpplite_config_free(cfg); }
    if (!ok) { FAIL("hpp-sepolia's store and relay"); }
    cfg = hpplite_config_load("hpplite://x?hpplite=1&l1=hpp-sepolia&store=http://127.0.0.1:9");
    ok = cfg && hpplite_config_resolve_operators(cfg) == 0 && strcmp(cfg->storeUrl, "http://127.0.0.1:9") == 0;
    if (cfg) hpplite_config_free(cfg);
    if (!ok) { FAIL("a URL given stays"); }
    /* HPP Mainnet's since hpplite-operators#48 stage 2 (2026-11-19, #337): the store, the relay and the factory */
    cfg = hpplite_config_load("hpplite://x?hpplite=1&l1=hpp-mainnet&store=on&relay=on");
    ok = cfg && hpplite_config_resolve_operators(cfg) == 0 && cfg->storeUrl && cfg->relayUrl
         && strcmp(cfg->storeUrl, "https://store.hpplite.hpp.io") == 0 && strcmp(cfg->relayUrl, "https://relay.hpplite.hpp.io") == 0
         && hpplite_da_get_factory(190415) && strcasecmp(hpplite_da_get_factory(190415), "0x76A2922e179c0F21B7e4eC1D0c43Fe1db753AFc4") == 0;
    printf("  hpp-mainnet: store %s, relay %s, factory %s\n", cfg && cfg->storeUrl ? cfg->storeUrl : "-", cfg && cfg->relayUrl ? cfg->relayUrl : "-",
           hpplite_da_get_factory(190415) ? hpplite_da_get_factory(190415) : "-");
    if (cfg) hpplite_config_free(cfg);
    if (!ok) { FAIL("hpp-mainnet's store, relay and factory"); }
    cfg = hpplite_config_load("hpplite://x?hpplite=1&l1=ethereum&store=on");
    ok = cfg && hpplite_config_resolve_operators(cfg) != 0 && hpplite_config_error() && strstr(hpplite_config_error(), "no canonical store");
    printf("  ethereum: %s\n", hpplite_config_error() ? hpplite_config_error() : "(no error)");
    if (cfg) hpplite_config_free(cfg);
    if (!ok) { FAIL("a network without a canonical store: an error"); }
    PASS();
}


/* keep= with snapshot= is not capped (#257): the manifest names the latest snapshot and the oldest kept, and the
** sequencer keeps the ones between in its sidecar - there is no list to overflow (#231 refused 'keep=30d with
** snapshot=1h: 720 snapshots') */
static void test_keep_not_capped(void) {
    TEST("keep= with snapshot=: any pair opens (#257); the #231 cap of 64 named snapshots is gone");
    static const char *uris[] = { "anchor=30m&snapshot=1h&keep=30d", "anchor=30m&snapshot=1h&keep=365d", "anchor=1h&snapshot=1ms&keep=48h",
                                  "anchor=0&snapshot=1ms&keep=3s", "snapshot=1h" };
    for (int i = 0; i < 5; i++) {
        char uri[200];
        snprintf(uri, sizeof uri, "hpplite://x?hpplite=1&l1=hpp-sepolia&store=on&%s", uris[i]);
        HppliteConfig *cfg = hpplite_config_load(uri);
        int ok = cfg && hpplite_config_resolve_operators(cfg) == 0 && hpplite_config_error() == NULL;
        if (!ok) printf("\n  %s: %s", uris[i], hpplite_config_error() ? hpplite_config_error() : "(no error)");
        if (cfg) hpplite_config_free(cfg);
        if (!ok) { printf("\n"); FAIL("keep= with snapshot= must open whatever the ratio"); }
    }
    PASS();
}

/* #251: the relay's x402 batch-settlement channels are gone - the relay is paid per call (exact); relaydeposit= refuses
** the open. relay=on with no relaycap= pays up to a default cap: relay=on alone could never pay before (cap 0) */
#ifndef HPPLITE_DEFAULT_RELAY_CAP
#define HPPLITE_DEFAULT_RELAY_CAP 1000000
#endif
static void test_relay_exact_only(void) {
    TEST("relaydeposit= refuses the open (channels removed, #251); relay=on gets a default relaycap");
    HppliteConfig *cfg = hpplite_config_load("hpplite://x?hpplite=1&l1=hpp-sepolia&relay=on&relaydeposit=500000");
    int refused = !cfg || hpplite_config_error() != NULL;
    const char *why = hpplite_config_error();
    if (cfg) hpplite_config_free(cfg);
    if (!refused || !why || !strstr(why, "relaydeposit")) { printf("  relaydeposit=500000: %s\n", why ? why : "(no error)"); FAIL("relaydeposit= should refuse the open"); }
    cfg = hpplite_config_load("hpplite://x?hpplite=1&l1=hpp-sepolia&relay=on");
    int ok = cfg && hpplite_config_resolve_operators(cfg) == 0 && cfg->relayCap == HPPLITE_DEFAULT_RELAY_CAP;
    if (cfg) printf("  relay=on: relaycap %llu\n", (unsigned long long)cfg->relayCap);
    if (cfg) hpplite_config_free(cfg);
    if (!ok) { FAIL("relay=on without relaycap= should take the default cap"); }
    setenv("HPPLITE_RELAY_CAP", "7", 1);
    cfg = hpplite_config_load("hpplite://x?hpplite=1&l1=hpp-sepolia&relay=on");
    unsetenv("HPPLITE_RELAY_CAP");
    ok = cfg && hpplite_config_resolve_operators(cfg) == 0 && cfg->relayCap == 7;
    if (cfg) hpplite_config_free(cfg);
    if (!ok) { FAIL("HPPLITE_RELAY_CAP given keeps its value"); }
    PASS();
}

/* #352: fleet mode is gone (decision 0003) - fleet= refuses the open saying so, from the URI as from the SQLite URI,
** rather than opening the file as a rollup of its own */
static void test_fleet_gone(void) {
    TEST("fleet= is gone (#352, decision 0003): it refuses the open saying so, in either form of the URI");
    static const char *uri = "hpplite://x?hpplite=1&rpc=http://127.0.0.1:9&chainid=31337&fleet=0xf1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1"
                             "&owner=0x1a642f0e3c3af545e7acbd38b07251b3990914f1&dbname=notes&store=http://127.0.0.1:1&relay=http://127.0.0.1:2";
    HppliteConfig *c = hpplite_config_load(uri);
    const char *why = hpplite_config_error();
    int refused = why && strstr(why, "fleet= is gone") && strstr(why, "decision 0003");
    printf("  hpplite://: %s\n", why ? why : "taken");
    if (c) hpplite_config_free(c);
    if (!refused) { FAIL("fleet= should refuse the open, saying fleet mode is gone"); }
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2("file:fleet_gone.db?fleet=0xf1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1", &db,
                             SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL);
    c = rc == SQLITE_OK ? hpplite_config_create() : NULL;
    if (c) hpplite_config_load_sqlite_uri(c, sqlite3_db_filename(db, "main"));
    why = hpplite_config_error();
    refused = why && strstr(why, "fleet= is gone") != NULL;
    printf("  file: URI: %s\n", why ? why : "taken");
    if (c) hpplite_config_free(c);
    sqlite3_close(db);
    unlink("fleet_gone.db");
    if (!refused) { FAIL("fleet= in a SQLite URI should refuse the open too"); }
    PASS();
}

/* #254: the money knobs are the deployment's, not the connection string's. Each in a URI refuses the open naming
** its environment variable; the variable is honoured; storefallback gets the twin it never had */
static void test_money_knobs_env_only(void) {
    TEST("storecap=, storepermit=, spendcap=, lowbalance=, relaycap=, storefallback= refuse the open naming their variable; the environment is read (#254)");
    static const char *knobs[][2] = {
        { "storecap=5", "HPPLITE_STORE_CAP" }, { "storepermit=5", "HPPLITE_STORE_PERMIT" }, { "spendcap=5/hour", "HPPLITE_SPEND_CAP" },
        { "lowbalance=5", "HPPLITE_LOW_BALANCE" }, { "relaycap=5", "HPPLITE_RELAY_CAP" }, { "storefallback=off", "HPPLITE_STORE_FALLBACK" },
    };
    for (int i = 0; i < 6; i++) {
        char uri[200];
        snprintf(uri, sizeof uri, "hpplite://x?hpplite=1&l1=hpp-sepolia&store=on&%s", knobs[i][0]);
        HppliteConfig *cfg = hpplite_config_load(uri);
        const char *why = hpplite_config_error();
        int refused = why && strstr(why, knobs[i][1]);
        printf("\n  %s: %s", knobs[i][0], why ? why : "(no error)");
        if (cfg) hpplite_config_free(cfg);
        if (!refused) { printf("\n"); FAIL("a money knob in a URI should refuse the open naming its environment variable"); }
    }
    setenv("HPPLITE_STORE_PERMIT", "5", 1);
    setenv("HPPLITE_SPEND_CAP", "4500/hour", 1);
    setenv("HPPLITE_STORE_FALLBACK", "off", 1);
    HppliteConfig *cfg = hpplite_config_load("hpplite://x?hpplite=1&l1=hpp-sepolia&store=on");
    unsetenv("HPPLITE_STORE_PERMIT"); unsetenv("HPPLITE_SPEND_CAP"); unsetenv("HPPLITE_STORE_FALLBACK");
    int ok = cfg && hpplite_config_error() == NULL && cfg->storePermit == 5 && cfg->storePermitSet
             && cfg->spendCap == 4500 && cfg->spendWindow == 3600 && cfg->storeFallback == 0;
    if (cfg) printf("\n  environment: permit %llu (set %d), spendcap %llu/%llu, fallback %d\n  ", (unsigned long long)cfg->storePermit, cfg->storePermitSet,
                    (unsigned long long)cfg->spendCap, (unsigned long long)cfg->spendWindow, cfg->storeFallback);
    if (cfg) hpplite_config_free(cfg);
    if (!ok) { FAIL("HPPLITE_STORE_PERMIT, HPPLITE_SPEND_CAP and HPPLITE_STORE_FALLBACK should be read from the environment"); }
    PASS();
}

/* #255: from= and soft= are gone. hpplite-verify decided both for the user: a replica starts from the latest snapshot,
** a verifier from batch 1 (else the oldest kept), and the soft tier follows unless a stop is given. A URI or an
** environment that still names one refuses the open, naming the two defaults */
static void test_from_soft_gone(void) {
    TEST("from= and soft= refuse the open naming what the node does instead (gone in v0.8, #255); HPPLITE_FROM and HPPLITE_SOFT too");
    static const char *uris[] = { "from=genesis", "from=snapshot", "from=earliest", "soft=off", "soft=on" };
    for (int i = 0; i < 5; i++) {
        char uri[200];
        snprintf(uri, sizeof uri, "hpplite://x?hpplite=1&l1=hpp-sepolia&store=on&role=verify&%s", uris[i]);
        HppliteConfig *cfg = hpplite_config_load(uri);
        const char *why = hpplite_config_error();
        int refused = why && strstr(why, uris[i][0] == 'f' ? "from= is gone" : "soft= is gone") && strstr(why, uris[i][0] == 'f' ? "batch 1" : "soft tier");
        printf("\n  %s: %s", uris[i], why ? why : "(no error)");
        if (cfg) hpplite_config_free(cfg);
        if (!refused) { printf("\n"); FAIL("from= / soft= in a URI should refuse the open and say what the node does instead"); }
    }
    setenv("HPPLITE_FROM", "genesis", 1);
    HppliteConfig *cfg = hpplite_config_load("hpplite://x?hpplite=1&l1=hpp-sepolia&store=on");
    int refused = hpplite_config_error() && strstr(hpplite_config_error(), "from= is gone");
    unsetenv("HPPLITE_FROM");
    if (cfg) hpplite_config_free(cfg);
    if (!refused) { printf("\n"); FAIL("HPPLITE_FROM should refuse the open"); }
    setenv("HPPLITE_SOFT", "off", 1);
    cfg = hpplite_config_load("hpplite://x?hpplite=1&l1=hpp-sepolia&store=on");
    refused = hpplite_config_error() && strstr(hpplite_config_error(), "soft= is gone");
    unsetenv("HPPLITE_SOFT");
    if (cfg) hpplite_config_free(cfg);
    if (!refused) { printf("\n"); FAIL("HPPLITE_SOFT should refuse the open"); }
    printf("\n  ");
    PASS();
}

/* #393: a duration that does not parse was dropped without a word and the default stayed - anchor=1d anchored every
** 30 minutes. It refuses the open now, naming the setting and its value, from the URI, the SQLite URI and the
** environment; and d is a unit of all four */
static void test_durations_refused(void) {
    TEST("a duration that does not parse refuses the open; anchor=1d is a day (#393)");
#define U "hpplite://x?hpplite=1&rpc=http://127.0.0.1:9&chainid=31337&"
    struct { const char *uri; int interval, anchor, snapshot; long long keep; } ok[] = {
        {U "anchor=1d", 5000, 86400000, 0, 0},
        {U "interval=500ms&anchor=24h&snapshot=7d&keep=30d", 500, 86400000, 7 * 86400000, 30 * 86400},
        {U "interval=0&anchor=0&snapshot=0&keep=all", 0, 0, 0, 0},
        {U "interval=90&anchor=5M&snapshot=1H&keep=7", 90000, 300000, 3600000, 7 * 86400},
    };
    static const char *bad[][2] = {
        {U "anchor=soon", "anchor=soon"}, {U "anchor=1.5h", "anchor=1.5h"}, {U "anchor=24h30m", "anchor=24h30m"},
        {U "anchor=-5m", "anchor=-5m"}, {U "interval=0.5s", "interval=0.5s"}, {U "interval=5sec", "interval=5sec"},
        {U "snapshot=daily", "snapshot=daily"}, {U "snapshot=30d", "snapshot=30d"},   /* past what the node's timers hold: said, not wrapped */
        {U "keep=1w", "keep=1w"}, {U "keep=0", "keep=0"}, {U "keep=7days", "keep=7days"},
    };
    static const char *env[][3] = {
        {"HPPLITE_ANCHOR", "1w", "HPPLITE_ANCHOR=1w"}, {"HPPLITE_BATCH_INTERVAL", "fast", "HPPLITE_BATCH_INTERVAL=fast"},
        {"HPPLITE_SNAPSHOT", "1.5d", "HPPLITE_SNAPSHOT=1.5d"}, {"HPPLITE_KEEP", "forever", "HPPLITE_KEEP=forever"},
    };
    size_t i;
    int failed = 0;
    for (i = 0; i < sizeof ok / sizeof ok[0]; i++) {
        HppliteConfig *c = hpplite_config_load(ok[i].uri);
        const char *why = hpplite_config_error();
        if (!c || why || c->batchIntervalMs != ok[i].interval || c->anchorIntervalMs != ok[i].anchor
            || c->snapshotIntervalMs != ok[i].snapshot || (long long)c->keepSeconds != ok[i].keep) {
            printf("  %s: interval %d, anchor %d, snapshot %d, keep %lld, '%s'\n", ok[i].uri + sizeof(U) - 1, c ? c->batchIntervalMs : -1,
                   c ? c->anchorIntervalMs : -1, c ? c->snapshotIntervalMs : -1, c ? (long long)c->keepSeconds : -1, why ? why : "");
            failed++;
        }
        if (c) hpplite_config_free(c);
    }
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        HppliteConfig *c = hpplite_config_load(bad[i][0]);
        const char *why = hpplite_config_error();
        if (!why || !strstr(why, bad[i][1]) || !strstr(why, strcmp(bad[i][1], "snapshot=30d") ? "not a duration" : "24 days")) {
            printf("  %s: %s\n", bad[i][1], why ? why : "taken");
            failed++;
        }
        if (c) hpplite_config_free(c);
    }
    for (i = 0; i < sizeof env / sizeof env[0]; i++) {
        HppliteConfig *c;
        const char *why;
        setenv(env[i][0], env[i][1], 1);
        c = hpplite_config_load(U "interval=1s");
        why = hpplite_config_error();
        if (!why || !strstr(why, env[i][2]) || !strstr(why, "not a duration")) { printf("  %s: %s\n", env[i][2], why ? why : "taken"); failed++; }
        if (c) hpplite_config_free(c);
        unsetenv(env[i][0]);
    }
    {   /* the environment's day, and an empty value is no setting */
        HppliteConfig *c;
        setenv("HPPLITE_ANCHOR", "1d", 1); setenv("HPPLITE_SNAPSHOT", "", 1);
        c = hpplite_config_load(U "interval=1s");
        if (!c || hpplite_config_error() || c->anchorIntervalMs != 86400000 || c->snapshotIntervalMs != 0) {
            printf("  HPPLITE_ANCHOR=1d, HPPLITE_SNAPSHOT=: anchor %d, '%s'\n", c ? c->anchorIntervalMs : -1, hpplite_config_error() ? hpplite_config_error() : "");
            failed++;
        }
        if (c) hpplite_config_free(c);
        unsetenv("HPPLITE_ANCHOR"); unsetenv("HPPLITE_SNAPSHOT");
    }
    {   /* a file: URI, as an application opens it */
        static const char *f[][2] = { {"file:dur_refused.db?anchor=1.5h", "anchor=1.5h"}, {"file:dur_refused.db?keep=1w", "keep=1w"},
                                      {"file:dur_refused.db?interval=5sec", "interval=5sec"}, {"file:dur_refused.db?snapshot=daily", "snapshot=daily"} };
        for (i = 0; i < sizeof f / sizeof f[0]; i++) {
            sqlite3 *db = NULL;
            int rc = sqlite3_open_v2(f[i][0], &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL);
            HppliteConfig *c = rc == SQLITE_OK ? hpplite_config_create() : NULL;
            const char *why;
            if (c) hpplite_config_load_sqlite_uri(c, sqlite3_db_filename(db, "main"));
            why = hpplite_config_error();
            if (!why || !strstr(why, f[i][1]) || !strstr(why, "not a duration")) { printf("  %s: %s\n", f[i][0], why ? why : "taken"); failed++; }
            if (c) hpplite_config_free(c);
            sqlite3_close(db);
        }
        unlink("dur_refused.db");
    }
#undef U
    if (failed) { printf("  %d of the settings\n", failed); FAIL("a duration that does not parse must refuse the open, and d be a day"); }
    PASS();
}

int main(void) {
    printf("test_da_uri: DA URI Scheme Tests\n");
    printf("================================\n\n");

    test_scheme_parse();
    test_network_alias();
    test_uri_parse_hppda();
    test_uri_parse_alias();
    test_uri_parse_range();
    test_uri_build();
    test_uri_from_config();
    test_uri_parse_file();
    test_alias_interval();
    test_operators_on();
    test_base_sepolia();
    test_unknown_l1();
    test_keep_not_capped();
    test_relay_exact_only();
    test_fleet_gone();
    test_money_knobs_env_only();
    test_from_soft_gone();
    test_durations_refused();

    printf("\n================================\n");
    printf("%d/%d tests passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
