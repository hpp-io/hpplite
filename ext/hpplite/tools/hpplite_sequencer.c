/*
** hpplite-sequencer: hold a database open as its sequencer.
**
**   HPPLITE_PARAMS="rpc=...&factory=...&chainid=...&privkey=0x...&interval=1s" \
**     hpplite-sequencer /path/to/app.db
**
** For apps whose connections are short-lived - PHP (php-fpm, one connection
** per request), CGI, cron jobs: every HPPLite connection to a file captures
** into its shared log, and one of them, the holder of <file>-hpplite, posts.
** A connection that closes while it sequences posts what is pending first,
** so without this process some request pays for the chain. With it, every
** application connection is a follower: it captures and closes at once, and
** this process posts, on the interval, for all of them. It takes the same
** HPPLITE_PARAMS as the application. Stop it with SIGTERM or SIGINT: it posts
** what is left, and an application connection takes over if any is open.
**
** The first line on stdout, "hpplite-sequencer: <file> synced height N", comes
** when the node is synced (#264, #381): the chain's head read and the file there
** (hpplite_status.synced). A supervisor restoring an empty volume waits for it
** before the application opens the file - pages cannot be applied while
** another connection holds the file in WAL mode. After an open whose sync
** stopped, or could not read the chain, the line is held: "hpplite-sequencer:
** <file> not synced: <the node's error>" goes to stderr, the process stays up,
** and the line comes when the node is synced. Everything else goes to stderr.
** SIGUSR1 prints one line of the node's status there; SIGUSR2 flushes what is pending and anchors what the store
** holds now, with one line: "anchored to height N", "nothing to anchor past height N", or "not anchored: " and why
** (#396; --dir: every database, on stdout); commits pending for HPPLITE_STUCK_SECONDS (30) with nothing
** posted are said once, with the node's last error (#368). A database file replaced or removed under the sequencer
** (#320: the node says so and posts nothing more) ends the process, exit 4 (#379): to a supervisor it is a failure,
** and its restart is on the file there now. A database file that is not at the root its bookkeeping holds (#425: a
** node killed while it wrote a batch's pages, a file restored beside its sidecar) ends it too, exit 5, after the
** node's line and "... stopping (exit 5): ..." with what to do (#427): a restart meets the same file, so a
** supervisor that restarts on 4 does not on 5. An open that fails says the node's reason with it (exit 1).
**
** Many databases in one process:
**
**   hpplite-sequencer --dir /etc/hpplite/databases
**
** holds every database named by a file <name>.conf in the directory, each its
** own connection, key and rollup. A file is key=value lines - db=<path>,
** params=<HPPLITE_PARAMS, with contract=: each opens by address, never by
** name>, privkey=0x... - and must be readable by its owner alone (mode 0600):
** the keys are never on the command line nor in one shared environment.
** SIGHUP reads the directory again: a new file is opened, a removed one is
** closed (what is pending posted), a changed one is closed and opened again,
** one that failed to open is tried again; the others are not disturbed. One
** line per database on stdout, prefixed with its name: "<name>: synced height
** N" ("<name>: not synced: ..." until it is, #381), "<name>: closed", "<name>:
** error: ...", and the sequencer role as it changes. One database failing does not stop the rest. A database whose file
** was replaced or removed under it (#320) says "<name>: error: ...", is closed
** and opened again on the file there now (#379); one whose file is not at the root its bookkeeping holds is closed
** and not opened again until the directory is read again (SIGHUP), the others undisturbed (#427). SIGTERM or SIGINT
** closes them all, each posting what is pending, within
** HPPLITE_STOP_SECONDS (default 30); a database not closed by then is named
** and keeps its pending pages in its file for the next start (exit 1).
**
** One run over a copy (#345, somaro#144):
**
**   HPPLITE_PARAMS="contract=...&store=...&..." hpplite-sequencer --once [--from /path/to/app.db] /path/to/copy.db
**
** opens the copy as above (bookkeeping, the store's view, the lease), sends what
** is pending as one height, closes and exits; nothing of HPPLite touches the
** app's file. With --from, the app's file is first written into the copy by
** SQLite's backup API, on a read-only connection to it: the copy kept between
** runs, only the pages that changed go (a page rewritten as last sent carries no
** record). The stat of the app's file and its -wal is kept in <copy>-once; both
** unchanged since the last run, there is no backup, no read and no height. An
** app's file of fewer than two pages while the history has heights (an app
** started on an empty volume) is refused, never sent as the newest state. One line on
** stdout, "<copy>: sent height N" or "<copy>: unchanged at height N", exit 0;
** exit 1 with the reason on stderr (the open refused, the send kept pending:
** it goes at the next run); exit 3 when another process holds the copy; exit 5
** when the copy is not at the root its bookkeeping holds (#427). A close
** refused after the run says why on stderr, with the statements left open, and
** closes again: the exit stays the run's.
*/

#include "hpplite.h"
#include "config.h"
#include <dirent.h>
#include <limits.h>
#include <stdarg.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stop, reread, asked;
#define EXIT_REPLACED 4             /* the database file was replaced or removed under the sequencer (#379) */
#define EXIT_OFF_ROOT 5             /* the database file is not at the root its bookkeeping holds (#425): a restart meets the same file (#427) */
/* what the open's failure is said with: the parameters' reason, or the node's (a file it cannot read) */
static const char *open_why(void) { return hpplite_config_error() ? hpplite_config_error() : hpplite_init_error(); }
static const char OFF_ROOT_REMEDY[] = "set the file aside with its sidecar (<file>-hpplite.db) and start on an empty file, which is rebuilt from the history, or restore the file its bookkeeping belongs to";
static void on_signal(int sig) { (void)sig; stop = 1; }
static volatile sig_atomic_t askedGen;     /* --dir: each database's thread answers each SIGUSR1 once */
static void on_usr1(int sig) { (void)sig; asked = 1; askedGen++; }
static void on_hup(int sig) { (void)sig; reread = 1; }
static volatile sig_atomic_t anchorAsked, anchorGen;   /* SIGUSR2 (#396): anchor now; --dir: each database's thread once */
static void on_usr2(int sig) { (void)sig; anchorAsked = 1; anchorGen++; }

static int status_int(sqlite3 *db, const char *col) {
    char sql[96];
    sqlite3_stmt *st;
    int v = -1;
    snprintf(sql, sizeof(sql), "SELECT %s FROM hpplite_status", col);
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    return v;
}

static char *status_text(sqlite3 *db, const char *col, char *out, size_t n) {
    char sql[96];
    sqlite3_stmt *st;
    out[0] = 0;
    snprintf(sql, sizeof(sql), "SELECT %s FROM hpplite_status", col);
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return out;
    if (sqlite3_step(st) == SQLITE_ROW && sqlite3_column_text(st, 0)) snprintf(out, n, "%s", (const char *)sqlite3_column_text(st, 0));
    sqlite3_finalize(st);
    return out;
}

/* why the node is not synced (#381): its last error, or what its state says */
static char *not_synced_why(sqlite3 *db, char *out, size_t n) {
    char state[32];
    status_text(db, "last_error", out, n);
    if (!out[0]) snprintf(out, n, "the chain was not read yet (state %s)", status_text(db, "state", state, sizeof state));
    return out;
}

/* SIGUSR2 (#396): the commits pending are flushed to the store and the batches there are anchored now, whatever
** anchor= says - asked from outside, by a supervisor that wants the chain's height at the present (before a rebuild
** to a moment: hpplite-verify --at reaches the last anchor). The line it reads: "anchored to height N", "nothing to
** anchor past height N", or "not anchored: " and why. The timer counts on from here */
static char *anchor_now(sqlite3 *db, char *out, size_t n) {
    char why[400];
    uint64_t h = 0;
    int rc;
    if (status_int(db, "sequencer") != 1) { snprintf(out, n, "not anchored: another process sequences it"); return out; }
    if (status_int(db, "synced") != 1) { snprintf(out, n, "not anchored: not synced: %s", not_synced_why(db, why, sizeof why)); return out; }
    hpplite_flush(db);
    rc = hpplite_anchor_now(db, &h);
    if (rc == 1) {
        int pending = status_int(db, "pending");
        if (pending > 0) snprintf(out, n, "anchored to height %llu; %d commit(s) pending are not in it: %s", (unsigned long long)h, pending, status_text(db, "last_error", why, sizeof why));
        else snprintf(out, n, "anchored to height %llu", (unsigned long long)h);
    } else if (rc == 0) snprintf(out, n, "nothing to anchor past height %llu", (unsigned long long)h);
    else if (rc == -2) snprintf(out, n, "not anchored: this node keeps no batches at a store to anchor (store=, on a chain that takes ranges)");
    else snprintf(out, n, "not anchored: %s", status_text(db, "last_error", why, sizeof why)[0] ? why : "the node gave no reason");
    return out;
}

/* ---- --dir: one connection per <name>.conf, each in its own thread ---- */

typedef struct Db Db;
struct Db {
    char name[128];
    uint64_t hash;                  /* of the file's bytes: a changed file is closed and opened again */
    char *uri;                      /* with the key: freed, wiped, once opened */
    pthread_t th;
    volatile int started, quit, done, failed;
    unsigned gen;                   /* the last scan that found its file */
    Db *after;                      /* the entry this one replaces: it opens once that one is closed */
    Db *next;
};
static Db *dbs;
static pthread_mutex_t outMutex = PTHREAD_MUTEX_INITIALIZER;

static void say(const char *name, const char *fmt, ...) {
    va_list ap;
    pthread_mutex_lock(&outMutex);
    printf("%s: ", name);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);                 /* a supervisor waits on the lines */
    pthread_mutex_unlock(&outMutex);
}

static void wipe_free(char *z) {
    if (!z) return;
    volatile char *p = z;
    while (*p) *p++ = 0;
    sqlite3_free(z);
}

static void *db_thread(void *arg) {
    Db *d = (Db *)arg;
    sqlite3 *db = hpplite_open(d->uri);
    char err[512] = "", seen[512] = "", state[32];
    int role = -1, gen = askedGen, agen = anchorGen, replaced = 0, offRoot = 0, synced;
    wipe_free(d->uri);
    d->uri = NULL;
    if (!db) {
        const char *why = open_why();
        say(d->name, "error: cannot open with HPPLite%s%s", why ? ": " : "", why ? why : " (its params?)");
        d->failed = 1;
        d->done = 1;
        return NULL;
    }
    /* the line says the file is the rollup's state: held after a sync that stopped or could not read the chain (#381) */
    synced = status_int(db, "synced") == 1;
    if (synced) say(d->name, "synced height %d", status_int(db, "height"));
    else {
        say(d->name, "not synced: %s", not_synced_why(db, err, sizeof err));
        if (strcmp(status_text(db, "state", state, sizeof state), "error") == 0) status_text(db, "last_error", seen, sizeof seen);   /* said */
    }
    while (!d->quit) {
        int seq = status_int(db, "sequencer");
        if (!synced && status_int(db, "synced") == 1) {
            synced = 1;
            say(d->name, "synced height %d", status_int(db, "height"));
        }
        if (seq != role) {
            role = seq;
            say(d->name, "%s", seq == 1 ? "sequencing" : "waiting: another process sequences it");
        }
        status_text(db, "state", state, sizeof state);
        status_text(db, "last_error", err, sizeof err);
        if (strcmp(state, "error") == 0 && strcmp(err, seen) != 0) say(d->name, "error: %s", err);
        if (gen != askedGen) {
            gen = askedGen;
            say(d->name, "status: height %d pending %d sequencer %d lease %d state %s last_error %s", status_int(db, "height"),
                status_int(db, "pending"), status_int(db, "sequencer"), status_int(db, "lease"), state, err[0] ? err : "-");
        }
        if (agen != anchorGen) {
            char line[700];
            agen = anchorGen;
            say(d->name, "%s", anchor_now(db, line, sizeof line));
            status_text(db, "state", state, sizeof state);       /* an anchor the chain did not take is said here, once */
            status_text(db, "last_error", err, sizeof err);
        }
        snprintf(seen, sizeof seen, "%s", strcmp(state, "error") == 0 ? err : "");
        if (status_int(db, "file_replaced") == 1) { replaced = 1; break; }   /* said above, as the node's error (#379) */
        if (status_int(db, "file_off_root") == 1) { offRoot = 1; break; }    /* likewise (#427) */
        for (int i = 0; i < 10 && !d->quit; i++) usleep(100000);
    }
    sqlite3_close(db);              /* what is pending is posted */
    say(d->name, "closed");
    if (offRoot && !d->quit) {
        /* not opened again by itself: the same file is refused at every open (#427). An entry that failed is one
        ** the next reading of the directory (SIGHUP) opens anew, on what is there then */
        say(d->name, "error: its file is not at the root its bookkeeping holds: not opened again; %s, then SIGHUP", OFF_ROOT_REMEDY);
        d->failed = 1;
    }
    if (replaced && !d->quit) {
        /* opened again on the file there now: the directory is read again, as at SIGHUP, and an entry that
        ** failed is one it opens anew - its key is read from its file, this thread kept none */
        d->failed = 1;
        reread = 1;
    }
    d->done = 1;
    return NULL;
}

static uint64_t fnv(const char *z, size_t n) {
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < n; i++) { h ^= (unsigned char)z[i]; h *= 1099511628211ULL; }
    return h;
}

/* <dir>/<file>: its URI and the hash of its bytes, or NULL with the reason said */
static char *read_conf(const char *dir, const char *file, const char *name, uint64_t *hash) {
    char path[1024], buf[8192], *db = NULL, *params = NULL, *key = NULL, *uri = NULL;
    struct stat st;
    size_t n;
    FILE *f;
    snprintf(path, sizeof path, "%s/%s", dir, file);
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) return NULL;
    if (st.st_mode & 077) { say(name, "error: %s is readable by others than its owner (chmod 600): not opened", path); return NULL; }
    if (!(f = fopen(path, "r"))) { say(name, "error: cannot read %s", path); return NULL; }
    n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    *hash = fnv(buf, n);
    for (char *line = strtok(buf, "\n"); line; line = strtok(NULL, "\n")) {
        size_t m = strlen(line);
        while (m && (line[m - 1] == '\r' || line[m - 1] == ' ')) line[--m] = 0;
        if (!strncmp(line, "db=", 3)) db = line + 3;
        else if (!strncmp(line, "params=", 7)) params = line + 7;
        else if (!strncmp(line, "privkey=", 8)) key = line + 8;
    }
    if (!db || !db[0]) say(name, "error: %s names no db=", path);
    else if (!params || !(strncmp(params, "contract=", 9) == 0 || strstr(params, "&contract=")))
        say(name, "error: %s: params= must name the rollup by contract= (each database opens by address)", path);
    else uri = sqlite3_mprintf("file:%s?hpplite=on&%s%s%s", db, params, key && key[0] ? "&privkey=" : "", key ? key : "");
    memset(buf, 0, sizeof buf);
    return uri;
}

static void start_db(Db *d) {
    d->started = 1;
    if (pthread_create(&d->th, NULL, db_thread, d) != 0) { say(d->name, "error: no thread"); d->failed = 1; d->done = 1; d->started = 0; }
}

/* the directory read again: added, removed, changed and failed entries */
static void dir_scan(const char *dir) {
    static unsigned gen;
    DIR *dh = opendir(dir);
    struct dirent *e;
    Db *d;
    if (!dh) { fprintf(stderr, "hpplite-sequencer: cannot read %s\n", dir); return; }   /* nothing closed for a directory that did not read */
    gen++;
    while ((e = readdir(dh))) {
        size_t m = strlen(e->d_name);
        char name[128];
        uint64_t hash = 0;
        if (e->d_name[0] == '.' || m <= 5 || strcmp(e->d_name + m - 5, ".conf") != 0 || m - 5 >= sizeof name) continue;
        snprintf(name, sizeof name, "%.*s", (int)(m - 5), e->d_name);
        Db *cur = NULL;
        for (d = dbs; d; d = d->next) if (!d->quit && strcmp(d->name, name) == 0) cur = d;
        if (cur) cur->gen = gen;                    /* its file is there: kept, whatever it reads */
        char *uri = read_conf(dir, e->d_name, name, &hash);
        if (!uri) continue;
        if (cur && cur->hash == hash && !cur->failed) { wipe_free(uri); continue; }   /* unchanged, open */
        Db *nd = calloc(1, sizeof *nd);
        if (!nd) { wipe_free(uri); continue; }
        snprintf(nd->name, sizeof nd->name, "%s", name);
        nd->hash = hash;
        nd->gen = gen;
        nd->uri = uri;
        if (cur) { cur->quit = 1; if (!cur->done) nd->after = cur; }   /* changed or failed: the old one goes first */
        nd->next = dbs;
        dbs = nd;
        if (!nd->after) start_db(nd);
    }
    closedir(dh);
    for (d = dbs; d; d = d->next) if (!d->quit && d->gen != gen) d->quit = 1;   /* a file gone: its database closes */
}

/* closed entries joined and freed; replacements started once what they replace is closed */
static void dir_reap(void) {
    for (Db *d = dbs; d; d = d->next) if (d->after && d->after->done) { d->after = NULL; start_db(d); }
    Db **pp = &dbs;
    while (*pp) {
        Db *d = *pp;
        int referenced = 0;
        for (Db *o = dbs; o; o = o->next) if (o->after == d) referenced = 1;
        if (d->done && (d->quit || d->failed) && !referenced) {
            if (d->started) pthread_join(d->th, NULL);
            d->started = 0;
            if (d->quit) { *pp = d->next; wipe_free(d->uri); free(d); continue; }
        }
        pp = &d->next;
    }
}

static int dir_main(const char *dir) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sa.sa_handler = on_hup;
    sigaction(SIGHUP, &sa, NULL);
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);                       /* a status line per database (#368) */
    sa.sa_handler = on_usr2;
    sigaction(SIGUSR2, &sa, NULL);                       /* an anchor now, per database (#396) */
    dir_scan(dir);
    while (!stop) {
        if (reread) { reread = 0; dir_scan(dir); }
        dir_reap();
        usleep(200000);
    }
    const char *z = getenv("HPPLITE_STOP_SECONDS");
    int secs = z && atoi(z) > 0 ? atoi(z) : 30, open = 0;
    time_t until = time(NULL) + secs;
    fprintf(stderr, "hpplite-sequencer: stopping; every database posts what is pending (at most %d s)\n", secs);
    for (Db *d = dbs; d; d = d->next) { d->quit = 1; if (d->after) d->after = NULL; }   /* a replacement not started stays unstarted */
    for (;;) {
        open = 0;
        for (Db *d = dbs; d; d = d->next) if (d->started && !d->done) open++;
        if (!open || time(NULL) >= until) break;
        usleep(100000);
    }
    for (Db *d = dbs; d; d = d->next) if (d->started && !d->done) say(d->name, "error: not closed within %d s: its pending pages stay in its file for the next start", secs);
    return open ? 1 : 0;
}

/* ---- one run over a copy (#345) ---- */

/* the app's file and its -wal as stat sees them: a write changes one of them */
static void once_stat_key(const char *app, char *out, size_t n) {
    char wal[PATH_MAX + 8];
    struct stat a, w;
    int ha = stat(app, &a) == 0, hw;
    snprintf(wal, sizeof wal, "%s-wal", app);
    hw = stat(wal, &w) == 0;
#ifdef __APPLE__
    long long am = ha ? (long long)a.st_mtimespec.tv_sec * 1000000000LL + a.st_mtimespec.tv_nsec : 0;
    long long wm = hw ? (long long)w.st_mtimespec.tv_sec * 1000000000LL + w.st_mtimespec.tv_nsec : 0;
#else
    long long am = ha ? (long long)a.st_mtim.tv_sec * 1000000000LL + a.st_mtim.tv_nsec : 0;
    long long wm = hw ? (long long)w.st_mtim.tv_sec * 1000000000LL + w.st_mtim.tv_nsec : 0;
#endif
    snprintf(out, n, "%llu %llu %lld %lld %llu %llu %lld %lld",
             ha ? (unsigned long long)a.st_dev : 0ull, ha ? (unsigned long long)a.st_ino : 0ull, ha ? (long long)a.st_size : -1LL, am,
             hw ? (unsigned long long)w.st_dev : 0ull, hw ? (unsigned long long)w.st_ino : 0ull, hw ? (long long)w.st_size : -1LL, wm);
}

/* The run's close (somaro#144: a third of the runs on dev exited 1 here, silently, after "sent height N"). This tool
** keeps no statement open, so a close refused for one names HPPLite's own: said with its SQL, finalized, and the close
** tried again. What was sent stays sent: the exit is the run's, 0, unless the second close fails too */
static int once_close(sqlite3 *db, const char *copy) {
    int rc = sqlite3_close(db);
    if (rc == SQLITE_OK) return 0;
    fprintf(stderr, "hpplite-sequencer: %s: the close failed after the run (%s: %s)", copy, sqlite3_errstr(rc), sqlite3_errmsg(db));
    sqlite3_stmt *st;
    while ((st = sqlite3_next_stmt(db, NULL)) != NULL) {
        const char *sql = sqlite3_sql(st);
        fprintf(stderr, "; open: %.200s", sql ? sql : "?");
        sqlite3_finalize(st);
    }
    rc = sqlite3_close(db);
    fprintf(stderr, "; closed again: %s\n", rc == SQLITE_OK ? "ok" : sqlite3_errstr(rc));
    return rc == SQLITE_OK ? 0 : 1;
}

static int once_main(const char *copy, const char *app) {
    const char *params = getenv("HPPLITE_PARAMS");
    char keyPath[PATH_MAX + 8], key[256] = "", was[256] = "", why[512];
    char *uri = sqlite3_mprintf("file:%s?hpplite=on%s%s", copy, params && params[0] ? "&" : "", params ? params : "");
    sqlite3 *db = uri ? hpplite_open(uri) : NULL;
    sqlite3_free(uri);
    if (!db) { fprintf(stderr, "hpplite-sequencer: cannot open %s with HPPLite%s%s\n", copy, open_why() ? ": " : " (HPPLITE_PARAMS?)", open_why() ? open_why() : ""); return 1; }
    if (status_int(db, "sequencer") != 1) {
        fprintf(stderr, "hpplite-sequencer: %s: another process sequences it; nothing done\n", copy);
        sqlite3_close(db);
        return 3;
    }
    if (status_int(db, "file_off_root") == 1) {
        /* the node said why; the next run meets the same copy (#427) */
        fprintf(stderr, "hpplite-sequencer: %s is not at the root its bookkeeping holds: nothing done, stopping (exit %d): %s\n", copy, EXIT_OFF_ROOT, OFF_ROOT_REMEDY);
        sqlite3_close(db);
        return EXIT_OFF_ROOT;
    }
    int before = status_int(db, "height");
    snprintf(keyPath, sizeof keyPath, "%s-once", copy);
    if (app) {
        FILE *f = fopen(keyPath, "r");
        if (f) { if (!fgets(was, sizeof was, f)) was[0] = 0; fclose(f); was[strcspn(was, "\n")] = 0; }
        once_stat_key(app, key, sizeof key);
    }
    if (app && strcmp(key, was) != 0) {
        /* read-only: HPPLite never enables on it, HPPLITE_PARAMS or not, and the app's file is never written */
        sqlite3 *src = NULL;
        int rc = sqlite3_open_v2(app, &src, SQLITE_OPEN_READONLY, NULL);
        long long pages = -1;
        if (rc == SQLITE_OK) {
            sqlite3_stmt *st;
            if (sqlite3_prepare_v2(src, "PRAGMA page_count", -1, &st, NULL) == SQLITE_OK) {
                if (sqlite3_step(st) == SQLITE_ROW) pages = sqlite3_column_int64(st, 0);
                sqlite3_finalize(st);
            }
        }
        if (rc != SQLITE_OK || pages < 0) {
            fprintf(stderr, "hpplite-sequencer: %s: the app's file cannot be read: %s\n", app, sqlite3_errmsg(src));
            sqlite3_close(src); sqlite3_close(db);
            return 1;
        }
        if (pages < 2 && before > 1) {
            /* no table needs fewer than two pages (#330): an app started on an empty volume, not the newest state */
            fprintf(stderr, "hpplite-sequencer: %s is empty and the history has %d heights: not sent; restore it first\n", app, before - 1);
            sqlite3_close(src); sqlite3_close(db);
            return 1;
        }
        sqlite3_backup *bk = sqlite3_backup_init(db, "main", src, "main");
        rc = bk ? sqlite3_backup_step(bk, -1) : SQLITE_ERROR;
        int frc = bk ? sqlite3_backup_finish(bk) : sqlite3_errcode(db);
        if (rc != SQLITE_DONE || frc != SQLITE_OK) {
            fprintf(stderr, "hpplite-sequencer: %s: the backup into %s failed: %s\n", app, copy, sqlite3_errmsg(db));
            sqlite3_close(src); sqlite3_close(db);
            return 1;
        }
        sqlite3_close(src);
    }
    sqlite3_exec(db, "SELECT hpplite_flush()", NULL, NULL, NULL);
    /* a flush the chain did not take is tried again before the run says so (#432): the close flushes what is pending
    ** in any case, so a run that said "kept pending" and exited 1 could post it on its way out. Tried as the close
    ** would, once, and again while a try gets further; what the run says is then what it did */
    for (int tries = 0; tries < 4 && status_int(db, "pending") != 0; tries++) {
        int h = status_int(db, "height"), p = status_int(db, "pending");
        sqlite3_exec(db, "SELECT hpplite_flush()", NULL, NULL, NULL);
        if (tries > 0 && status_int(db, "height") == h && status_int(db, "pending") == p) break;
    }
    int after = status_int(db, "height"), pending = status_int(db, "pending");
    status_text(db, "last_error", why, sizeof why);
    if (pending != 0) {
        fprintf(stderr, "hpplite-sequencer: %s: kept pending for the next run%s%s\n", copy, why[0] ? ": " : "", why);
        sqlite3_close(db);
        return 1;
    }
    if (app && strcmp(key, was) != 0) {
        /* the copy holds the app's file now, sent: the next run with the same stat has nothing to do */
        char tmp[PATH_MAX + 16];
        snprintf(tmp, sizeof tmp, "%s.tmp", keyPath);
        FILE *f = fopen(tmp, "w");
        if (f) { fprintf(f, "%s\n", key); if (fclose(f) != 0 || rename(tmp, keyPath) != 0) unlink(tmp); }
    }
    if (after > before) printf("%s: sent height %d\n", copy, after - 1);
    else printf("%s: unchanged at height %d\n", copy, after - 1);
    fflush(stdout);
    return once_close(db, copy);
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--once") == 0) {
        if (argc == 3) return once_main(argv[2], NULL);
        if (argc == 5 && strcmp(argv[2], "--from") == 0) return once_main(argv[4], argv[3]);
    }
    if (argc == 3 && strcmp(argv[1], "--dir") == 0) return dir_main(argv[2]);
    if (argc != 2) {
        fprintf(stderr, "usage: HPPLITE_PARAMS=... %s <database file>\n       %s --dir <directory of <name>.conf files>\n       %s --once [--from <app's database file>] <copy>\n", argv[0], argv[0], argv[0]);
        return 2;
    }
    const char *params = getenv("HPPLITE_PARAMS");
    char *uri = sqlite3_mprintf("file:%s?hpplite=on%s%s", argv[1],
                                params && params[0] ? "&" : "", params ? params : "");
    /* before the open, which can take long (a history to read, a store or a chain slow to answer): a SIGUSR1 sent
    ** meanwhile ended the process by the signal's default (#383). It is kept and answered once the open returned.
    ** SIGTERM and SIGINT stay at their default until then: a supervisor's stop ends a sequencer still opening */
    signal(SIGUSR1, on_usr1);
    signal(SIGUSR2, on_usr2);                            /* an anchor now (#396): kept likewise, made once the open returned */
    sqlite3 *db = uri ? hpplite_open(uri) : NULL;
    sqlite3_free(uri);
    if (!db) {
        fprintf(stderr, "hpplite-sequencer: cannot open %s with HPPLite%s%s\n", argv[1], open_why() ? ": " : " (HPPLITE_PARAMS?)", open_why() ? open_why() : "");
        return 1;
    }
    /* the line is the signal: out before anything else happens - and only when the node is synced (#381): after a
    ** sync that stopped, or could not read the chain, the open returns all the same, and the line then said the file
    ** was the rollup's state when it was not. Held, with the reason on stderr, until the node is synced */
    int synced = status_int(db, "synced") == 1;
    if (synced) {
        printf("hpplite-sequencer: %s synced height %d\n", argv[1], status_int(db, "height"));
        fflush(stdout);
    } else {
        char why[512];
        fprintf(stderr, "hpplite-sequencer: %s not synced: %s\n", argv[1], not_synced_why(db, why, sizeof why));
    }
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    int role = -1;
    /* what a supervisor cannot see otherwise (#368): SIGUSR1 prints the node's status; commits pending for
    ** HPPLITE_STUCK_SECONDS (default 30) with no height posted are said once, with the node's last error, and once more when that is over (#442) */
    const char *zStuck = getenv("HPPLITE_STUCK_SECONDS");
    int stuckAfter = zStuck && atoi(zStuck) > 0 ? atoi(zStuck) : 30, stuckFor = 0, stuckSaid = 0;
    int lastHeight = status_int(db, "height");
    while (!stop) {
        int seq = status_int(db, "sequencer"), height = status_int(db, "height"), pending = status_int(db, "pending");
        char state[32], err[512];
        if (status_int(db, "file_off_root") == 1) {
            /* the node said why, and tries no batch on the file (#425); a process that stayed up was a healthy one to
            ** its supervisor, and one restarted meets the same file: an exit of its own, for a supervisor not to (#427) */
            fprintf(stderr, "hpplite-sequencer: %s is not at the root its bookkeeping holds: stopping (exit %d): %s\n", argv[1], EXIT_OFF_ROOT, OFF_ROOT_REMEDY);
            sqlite3_close(db);
            return EXIT_OFF_ROOT;
        }
        if (!synced && status_int(db, "synced") == 1) {
            synced = 1;
            printf("hpplite-sequencer: %s synced height %d\n", argv[1], height);
            fflush(stdout);
        }
        if (seq != role) {
            role = seq;
            fprintf(stderr, "hpplite-sequencer: %s %s\n", argv[1],
                    seq == 1 ? "sequencing" : "waiting: another process sequences it");
        }
        status_text(db, "state", state, sizeof state);
        status_text(db, "last_error", err, sizeof err);
        if (asked) {
            asked = 0;
            fprintf(stderr, "hpplite-sequencer: %s status: height %d pending %d sequencer %d lease %d state %s last_error %s\n",
                    argv[1], height, pending, seq, status_int(db, "lease"), state, err[0] ? err : "-");
        }
        if (anchorAsked) {
            char line[700];
            anchorAsked = 0;
            fprintf(stderr, "hpplite-sequencer: %s %s\n", argv[1], anchor_now(db, line, sizeof line));
            height = status_int(db, "height"); pending = status_int(db, "pending");
        }
        if (pending > 0 && height == lastHeight) stuckFor++;
        else {
            if (stuckSaid) fprintf(stderr, "hpplite-sequencer: %s no longer stuck: height %d pending %d\n", argv[1], height, pending);
            stuckFor = 0; stuckSaid = 0; lastHeight = height;
        }
        if (stuckFor >= stuckAfter && !stuckSaid) {
            char none[80];
            snprintf(none, sizeof none, "the node gave no reason (state %s)", state);
            fprintf(stderr, "hpplite-sequencer: %s pending %d for %d s, nothing posted: %s\n", argv[1], pending, stuckFor, err[0] ? err : none);
            stuckSaid = 1;
        }
        fflush(stderr);
        if (status_int(db, "file_replaced") == 1) {
            /* the node said why and posts nothing more (#320); a process that stayed up was a healthy one to its
            ** supervisor (#379, somaro#352) */
            fprintf(stderr, "hpplite-sequencer: %s was replaced or removed under this sequencer: stopping (exit %d) for a restart on the file there now\n", argv[1], EXIT_REPLACED);
            sqlite3_close(db);
            return EXIT_REPLACED;
        }
        sleep(1);
    }
    fprintf(stderr, "hpplite-sequencer: stopping; posting what is pending\n");
    sqlite3_close(db);
    return 0;
}
