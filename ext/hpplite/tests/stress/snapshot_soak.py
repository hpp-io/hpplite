#!/usr/bin/env python3
"""Soak for snapshots in parts (#450): hpplite-sequencer beside an ordinary SQLite writer, on a local anvil and the
reference store, for hours. The writer updates, inserts, deletes, grows and shrinks the file and VACUUMs; the
sequencer is stopped, killed (-9), its base file lost or damaged, the store stopped for a while. Every round the
writer pauses, the sequencer closes, and

  - hpplite-verify --to the last snapshot must start from that snapshot, verify, and give a file whose rows are the
    writer's;
  - an earlier snapshot, picked at random of those not pruned, must be started from and verify;
  - every third round the whole history (or from the oldest kept) must verify and give the same rows, and so must an
    older hpplite-verify (--old), which does not know parts.

Stops at the first round that is not right and leaves everything in its directory. Needs anvil, forge and cast.

  python3 -I tests/stress/snapshot_soak.py --build build_real --dir <new directory> [--minutes 60] [--mb 8]

--live "l1=hpp-sepolia&store=on&relay=on&dbname=<a new one>&keyfile=<0600 file>" runs it on a network and store that are
there, with no outages of the store; it pays for what it puts, and wants --rate 0.15, --round 240 and interval=5s.
"""
import argparse, collections, hashlib, os, random, re, shutil, signal, socket, sqlite3, subprocess, sys, time

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
K0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"      # anvil's first account
FACTORY = "0x5FbDB2315678afecb367f032d93F642f64180aa3"                          # its first contract
SNAP = re.compile(r"hpplite: snapshot at height (\d+): (\d+) bytes(?:, the changes since the full copy at height (\d+))?,")
WORDS = [w.strip(".,()`*") for w in open(os.path.join(HERE, "README.md"), encoding="utf-8").read().split()]

ap = argparse.ArgumentParser()
ap.add_argument("--build", required=True); ap.add_argument("--old", help="a build from before #450, whose hpplite-verify reads too")
ap.add_argument("--dir", required=True); ap.add_argument("--minutes", type=float, default=60)
ap.add_argument("--mb", type=float, default=8); ap.add_argument("--round", type=float, default=90, help="seconds of writing a round")
ap.add_argument("--hot", type=float, default=0.05, help="the share of the rows most updates go to")
ap.add_argument("--rate", type=float, default=5, help="commits a second")
ap.add_argument("--params", default="interval=1s&anchor=10s&snapshot=10s"); ap.add_argument("--calm", action="store_true", help="no kills, damage or outages")
ap.add_argument("--live", help="parameters of a network and store that are there (l1=hpp-sepolia&store=on&relay=on&dbname=...&keyfile=...): no anvil, no store of its own")
ap.add_argument("--seed", type=int, default=1)
a = ap.parse_args()
build, old = os.path.abspath(a.build), a.old and os.path.abspath(a.old)
os.makedirs(a.dir); os.chdir(a.dir); D = os.getcwd()
rnd = random.Random(a.seed)
t0 = time.time()
procs = {}
seen = collections.Counter()
snaps = {}                      # height -> (bytes, base or None), in the order made
when = {}                       # height -> when its line was read
logpos = 0
OUT = "out/rebuilt.db"             # where hpplite-verify --keep leaves the database


def say(s): print("%7.1f min  %s" % ((time.time() - t0) / 60, s), flush=True)


def port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def start(name, cmd, env=None):
    log = open(name + ".log", "ab")
    procs[name] = subprocess.Popen(cmd, stdout=log, stderr=log, stdin=subprocess.DEVNULL, env={**os.environ, **(env or {})})
    log.close()


def stop(name, sig=signal.SIGTERM, wait=900):
    p = procs.pop(name, None)
    if p is None: return None
    if p.poll() is None: p.send_signal(sig)
    return p.wait(wait)


def fail(why):
    say("FAIL: " + why)
    raise SystemExit(1)


def read_log():
    """the sequencer's new lines: snapshots taken down, the rest counted by their shape"""
    global logpos
    with open("seq.log", "rb") as f:
        f.seek(logpos); data = f.read()
    end = data.rfind(b"\n") + 1
    logpos += end
    for line in data[:end].decode("utf-8", "replace").splitlines():
        m = SNAP.match(line)
        if m: snaps[int(m[1])] = (int(m[2]), int(m[3]) if m[3] else None); when[int(m[1])] = time.time()
        else: seen[re.sub(r"0x[0-9a-f]+|\d+", "#", line)[:170]] += 1


def store_start():
    start("store", [sys.executable, "-I", os.path.join(HERE, "operators/store/hpplite_store.py"), "--port", str(SP), "--dir", "pins", "--signer-key", "signer.key",
                    "--pay-to", "0x" + "11" * 20, "--network", "eip155:31337", "--price-per-write", "0", "--price-per-mib-month", "0", "--rpc", RPC])
    for _ in range(100):
        try: socket.create_connection(("127.0.0.1", SP), 1).close(); return
        except OSError: time.sleep(0.1)
    fail("the store does not answer")


def seq_start(): start("seq", [os.path.join(build, "hpplite-sequencer"), "app.db"], {"HPPLITE_PARAMS": BASE + "&" + a.params})


def text(n): return " ".join(rnd.choice(WORDS) for _ in range(max(1, n // 6)))


def connect(path="app.db"):
    c = sqlite3.connect(path, timeout=60, isolation_level=None); c.execute("PRAGMA busy_timeout=60000"); return c


def rows(path):
    """a digest of every table's schema and rows"""
    c = sqlite3.connect("file:%s?mode=ro" % path, uri=True); h = hashlib.sha256(); n = 0
    if c.execute("PRAGMA integrity_check").fetchone()[0] != "ok": return "not a sound file", 0
    for name, sql in c.execute("SELECT name, sql FROM sqlite_schema WHERE type='table' AND name NOT LIKE '%hpplite%' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall():
        h.update(repr((name, sql)).encode())
        for r in c.execute('SELECT * FROM "%s" ORDER BY 1' % name): h.update(repr(r).encode()); n += 1
    c.close()
    return h.hexdigest(), n


def write_for(seconds, db):
    """the workload; returns the commits made"""
    n, end = 0, time.time() + seconds
    while time.time() < end:
        top = db.execute("SELECT max(id) FROM t").fetchone()[0]
        db.execute("BEGIN IMMEDIATE")
        for _ in range(rnd.choice((1, 1, 1, 3, 10))):
            i = rnd.randint(1, max(1, int(top * a.hot))) if rnd.random() < 0.9 else rnd.randint(1, top)
            k = rnd.random()
            if k < 0.75: db.execute("UPDATE t SET v=?, n=n+1 WHERE id=?", (text(rnd.randint(20, 900)), i))
            elif k < 0.88: db.execute("INSERT INTO t(v, n) VALUES(?, 0)", (text(rnd.randint(20, 900)),))
            elif k < 0.98: db.execute("DELETE FROM t WHERE id=? AND id<>?", (i, top))
            else: db.execute("INSERT OR REPLACE INTO b(id, v) VALUES(?, ?)", (rnd.randint(1, 20), rnd.randbytes(rnd.randint(1, 30000))))
        db.execute("ROLLBACK" if rnd.random() < 0.02 else "COMMIT")
        n += 1
        time.sleep(rnd.expovariate(a.rate))
    return n


def big_change(db):
    """now and then something that moves many pages"""
    k = rnd.choice(("vacuum", "half", "drop", "grow", "shrink", "index", "checkpoint"))
    top = db.execute("SELECT max(id) FROM t").fetchone()[0]
    if k == "vacuum": db.execute("VACUUM")
    elif k == "half": db.execute("UPDATE t SET n=n+1 WHERE id % 2 = 0")
    elif k == "drop": db.execute("DROP TABLE IF EXISTS side"); db.execute("CREATE TABLE side(id INTEGER PRIMARY KEY, v)"); db.execute("INSERT INTO side SELECT id, v FROM t WHERE id % 9 = 0")
    elif k == "grow":
        db.execute("BEGIN"); db.executemany("INSERT INTO t(v, n) VALUES(?, 0)", ((text(600),) for _ in range(int(a.mb * 200)))); db.execute("COMMIT")
    elif k == "shrink" and os.path.getsize("app.db") > a.mb * 1e6: db.execute("DELETE FROM t WHERE id % 3 = 0 AND id < ?", (top,)); db.execute("VACUUM")
    elif k == "index": db.execute("DROP INDEX IF EXISTS tn") if rnd.random() < 0.5 else db.execute("CREATE INDEX IF NOT EXISTS tn ON t(n, substr(v, 1, 20))")
    elif k == "checkpoint": db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
    return k


def trouble():
    """something that goes wrong around the sequencer; what it was"""
    k = rnd.choice(("kill", "kill", "stop", "base lost", "base damaged", "base cut", *([] if a.live else ["store out"] * 2)))
    if k == "kill": stop("seq", signal.SIGKILL); seq_start()
    elif k == "stop": stop("seq"); seq_start()
    elif k.startswith("base"):
        stop("seq", rnd.choice((signal.SIGKILL, signal.SIGTERM)))
        p = "app.db-hpplite-base"
        if not os.path.exists(p): k += " (none)"
        elif k == "base lost": os.unlink(p)
        elif k == "base cut": os.truncate(p, rnd.randrange(os.path.getsize(p)))
        else:
            with open(p, "r+b") as f:
                at = rnd.randrange(os.path.getsize(p)); f.seek(at); c = f.read(1); f.seek(at); f.write(bytes([c[0] ^ 1]))
        seq_start()
    else:
        stop("store", rnd.choice((signal.SIGKILL, signal.SIGTERM))); time.sleep(rnd.uniform(1, 15)); store_start()
    return k


def verify(b, args, keep=None):
    shutil.rmtree("out", ignore_errors=True)
    t = time.time()
    r = subprocess.run([os.path.join(b, "hpplite-verify"), *args, *(["--keep", "out"] if keep else [])], env={**os.environ, "HPPLITE_PARAMS": BASE}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", timeout=3600)
    with open("verify.log", "a") as f: f.write("== %s %s: %d\n%s\n" % (b, args, r.returncode, r.stdout))
    ok = r.returncode == 0 and re.search(r"^verified$", r.stdout, re.M)
    if not ok: fail("%s/hpplite-verify %s: exit %d\n%s" % (os.path.basename(b), " ".join(args), r.returncode, r.stdout[-3000:]))
    m = re.search(r"started from the snapshot at height (\d+)", r.stdout)
    return int(m[1]) if m else 0, time.time() - t


def du(p): return sum(os.path.getsize(os.path.join(r, f)) for r, _, fs in os.walk(p) for f in fs)


def check(n):
    """the writer is still, the sequencer closed: what the store and the chain hold is the writer's database"""
    rc = stop("seq")
    read_log()
    if rc != 0: fail("the sequencer ended with %s" % rc)
    want, nrows = rows("app.db")
    if not nrows: fail("the writer's own file: %s" % want)
    if not snaps: return say("no snapshot yet")
    last = max(snaps)
    at, secs = verify(build, ["--to", str(last)], keep=True)
    if at != last: fail("--to %d started from %d, not from that snapshot" % (last, at))
    out = ["%d from its snapshot %.1f s" % (last, secs)]
    # the last snapshot is of the last batch when the anchor at the close was due one: the rows are then the writer's
    m = re.search(r"(\d+) batches on chain", open("verify.log").read().rsplit("== ", 1)[1])
    whole = m and int(m[1]) == last
    if whole and rows(OUT)[0] != want: fail("the rows from snapshot %d are not the writer's (%s, %s)" % (last, rows(OUT), want))
    out.append("rows the writer's" if whole else "%s batches after it" % (int(m[1]) - last if m else "?"))
    # with keep= the store must have those made less than that ago; half a minute for the line being read after the snapshot
    k = re.search(r"keep=(\d+)([smh])", a.params)
    since = time.time() - int(k[1]) * {"s": 1, "m": 60, "h": 3600}[k[2]] + 30 if k else 0
    young = [h for h in snaps if h != last and when[h] > since]
    if young:
        h = rnd.choice(young); at, secs = verify(build, ["--to", str(h)])
        if at != h: fail("--to %d started from %d" % (h, at))
        out.append("%d from %d %.1f s" % (h, at, secs))
    if n % 3 == 0:
        for b in (build, old):
            if not b: continue
            at, secs = verify(b, [], keep=True)
            if rows(OUT)[0] != want: fail("the rows of the whole history (%s) are not the writer's" % b)
            out.append("whole%s from %d %.1f s, rows the writer's" % (" (old)" if b == old else "", at, secs))
    say("round %d ok: %d rows; %s" % (n, nrows, "; ".join(out)))


def local():
    """anvil, the factory, the reference store"""
    global SP, RPC, BASE
    p = port(); RPC = "http://127.0.0.1:%d" % p; SP = port()
    start("anvil", ["anvil", "--port", str(p), "--chain-id", "31337", "--silent", "--block-time", "1", "--gas-limit", "1125899906842624", "--prune-history", "200"])
    for _ in range(100):
        if subprocess.run(["cast", "chain-id", "--rpc-url", RPC], capture_output=True).returncode == 0: break
        time.sleep(0.2)
    subprocess.run(["forge", "script", "script/DeployFactory.s.sol", "--rpc-url", RPC, "--broadcast"], cwd=os.path.join(HERE, "contracts"), env={**os.environ, "HPPLITE_PRIVATE_KEY": K0}, capture_output=True)
    if len(subprocess.run(["cast", "code", FACTORY, "--rpc-url", RPC], capture_output=True, text=True).stdout) < 100: fail("the factory is not on the chain")
    open("signer.key", "w").write("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
    open("seq.key", "w").write("0x" + "%064x" % 0xA11CE450)
    who = subprocess.run(["cast", "wallet", "address", open("seq.key").read()], capture_output=True, text=True).stdout.strip()
    subprocess.run(["cast", "send", "--rpc-url", RPC, "--private-key", K0, "--value", "1000ether", who], capture_output=True, check=True)
    BASE = "chainid=31337&rpc=%s&factory=%s&keyfile=%s/seq.key&store=http://127.0.0.1:%d" % (RPC, FACTORY, D, SP)
    store_start()


def main():
    global BASE
    os.umask(0o077)
    if a.live: BASE = a.live
    else: local()
    db = connect(); db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT, n INTEGER)"); db.execute("CREATE TABLE b(id INTEGER PRIMARY KEY, v BLOB)")
    db.execute("BEGIN"); db.executemany("INSERT INTO t(v, n) VALUES(?, 0)", ((text(600),) for _ in range(int(a.mb * 1500)))); db.execute("COMMIT")
    seq_start()
    n, commits, did = 0, 0, collections.Counter()
    while time.time() - t0 < a.minutes * 60:
        n += 1
        left = a.round
        while left > 0:
            s = rnd.uniform(3, 30); left -= s
            commits += write_for(s, db)
            if procs["seq"].poll() is not None: read_log(); fail("the sequencer ended by itself, %s" % procs["seq"].returncode)
            if rnd.random() < 0.12: did[big_change(db)] += 1
            if not a.calm and rnd.random() < 0.35: did[trouble()] += 1
        time.sleep(3)
        rss = subprocess.run(["ps", "-o", "rss=", "-p", str(procs["seq"].pid)], capture_output=True, text=True).stdout.strip()
        check(n)
        full = [v[0] for v in snaps.values() if v[1] is None]; part = [v[0] for v in snaps.values() if v[1] is not None]
        say("  %d commits, file %.1f MB, store %.1f MB, sequencer %.1f MB; snapshots: %d full copies (%.1f MB), %d of changes (%.1f MB); did %s"
            % (commits, os.path.getsize("app.db") / 1e6, du("pins") / 1e6, int(rss or 0) / 1024, len(full), sum(full) / 1e6, len(part), sum(part) / 1e6, dict(did)))
        if shutil.disk_usage(D).free < 12e9: fail("less than 12 GB left on the disk")
        seq_start()
    say("what the sequencer said besides:")
    for line, k in seen.most_common(40): print("%8d  %s" % (k, line))
    say("PASSED: %d rounds, %d commits" % (n, commits))


try: main()
finally:
    for name in list(procs):
        try: stop(name, wait=60)
        except Exception: procs.pop(name, None)
