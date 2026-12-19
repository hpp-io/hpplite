#!/usr/bin/env python3 -I
"""A faulty JSON-RPC endpoint for test_anvil (#49): an HTTP proxy in front of
anvil that misbehaves as a public RPC under load does, by phase.

    rpc_proxy.py <listen_port> <upstream_host:port> <mode_file>

The mode file is read for every request (the test rewrites it per phase);
each line is key=value, missing keys are 0:

    latency_ms=400   every response waits this long first
    drop=0.3         this fraction of requests is forwarded, then the
                     connection is closed with no response (the answer lost)
    timeout=0.2      this fraction is forwarded, then the response is held
                     for hold_ms (the client gives up first)
    error=0.4        this fraction gets HTTP 503 with an empty body, and is
                     not forwarded (a gateway that refused it)
    hold_ms=4000     how long a timed-out response is held
    logs_span=8      an eth_getLogs over more blocks than this is answered
                     with a JSON-RPC error and not forwarded (#411: an RPC
                     that limits the blocks of one request); counted as
                     "refused"
    logs_cut=3       an eth_getLogs over more than one block is answered
                     with its first logs_cut logs and no error (#411: an RPC
                     that cuts a long answer short); counted as "cut"
    tx_max=6000      an eth_sendRawTransaction whose signed transaction is longer
                     than this many bytes is answered as geth's txpool answers it
                     ("oversized data: transaction size N, limit M") and not
                     forwarded (#432: Base Sepolia's RPC, limit 131072); counted
                     as "oversized"
    send_fail=1      the first this many eth_sendRawTransaction after the mode
                     changes are answered with a JSON-RPC error and not
                     forwarded (#432: a send refused once, the next one taken);
                     counted as "send_refused"; with send_fail_min=2000 only
                     transactions of at least that many bytes count (a batch,
                     not a lease call)
    seed=1           the random stream (one per proxy start)

When the mode changes, the first requests take each fault kind the mode
lists once, in order (error, drop, timeout); the rolls decide after that.
A phase of a few requests then always shows its kind (#127: on CI the 503
phase saw no 503 and the test failed on its own coverage check).

What happened is counted in <mode_file>.stats (requests, forwarded,
delayed, dropped, timed_out, errored, and one count for each JSON-RPC method
asked: eth_call, eth_getLogs, ...), rewritten after every request, so
the test can tell the faults were exercised and what a client asked (#410). Only the standard library.
The proxy exits on its own when its parent is gone.
"""
import http.client
import http.server
import json
import os
import random
import socketserver
import sys
import threading
import time

listen_port = int(sys.argv[1])
upstream = sys.argv[2]
mode_file = sys.argv[3]
up_host, up_port = upstream.rsplit(":", 1)
up_port = int(up_port)

stats_lock = threading.Lock()
stats = {"requests": 0, "forwarded": 0, "delayed": 0, "dropped": 0, "timed_out": 0, "errored": 0}
rng = None
rng_seed = None
mode_seen = None       # the mode the last request saw
forced = []            # fault kinds still owed at the start of this mode
sends_refused = [0]    # send_fail: the sends refused since the mode changed (#432)


def read_mode():
    mode = {}
    try:
        with open(mode_file) as f:
            for line in f:
                line = line.strip()
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    mode[k.strip()] = float(v.strip())
    except OSError:
        pass
    return mode


def count(*keys):
    with stats_lock:
        for key in keys:
            stats[key] = stats.get(key, 0) + 1
        tmp = mode_file + ".stats.tmp"
        with open(tmp, "w") as f:
            for k, v in stats.items():
                f.write("%s=%d\n" % (k, v))
        os.replace(tmp, mode_file + ".stats")


def forward(body):
    conn = http.client.HTTPConnection(up_host, up_port, timeout=60)
    try:
        conn.request("POST", "/", body, {"Content-Type": "application/json"})
        r = conn.getresponse()
        return r.status, r.read()
    finally:
        conn.close()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def reply(self, status, data):
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if data:
                self.wfile.write(data)
            self.wfile.flush()
        except OSError:
            self.close_connection = True

    def do_POST(self):
        global rng, rng_seed, mode_seen, forced
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        mode = read_mode()
        with stats_lock:
            seed = int(mode.get("seed", 1))
            if rng is None or seed != rng_seed:
                rng = random.Random(seed)
                rng_seed = seed
            sig = tuple(sorted(mode.items()))
            if sig != mode_seen:
                mode_seen = sig
                forced = [k for k in ("error", "drop", "timeout") if mode.get(k, 0) > 0]
                sends_refused[0] = 0
            roll = rng.random()
            if forced:
                # the roll that lands in this kind's band, below
                kind = forced.pop(0)
                roll = {"error": 0.0, "drop": mode.get("error", 0),
                        "timeout": mode.get("error", 0) + mode.get("drop", 0)}[kind]
        try:
            req = json.loads(body)
            method = req.get("method")
        except (ValueError, AttributeError):
            req, method = None, None
        if isinstance(method, str) and method.replace("_", "").isalnum():
            count("requests", method)
        else:
            count("requests")
        blocks = 0
        if method == "eth_getLogs":
            try:
                f = req["params"][0]
                blocks = int(f["toBlock"], 16) - int(f["fromBlock"], 16) + 1
            except (KeyError, IndexError, TypeError, ValueError):
                blocks = 0
        if mode.get("logs_span", 0) > 0:
            if blocks > mode["logs_span"]:
                count("refused")
                self.reply(200, json.dumps({"jsonrpc": "2.0", "id": req.get("id"),
                                            "error": {"code": -32602, "message": "block range too large"}}).encode())
                return
        try:
            raw_size = (len(req["params"][0]) - 2) // 2 if method == "eth_sendRawTransaction" else 0
        except (KeyError, IndexError, TypeError):
            raw_size = 0
        if method == "eth_sendRawTransaction" and sends_refused[0] < mode.get("send_fail", 0) and raw_size >= mode.get("send_fail_min", 0):
            sends_refused[0] += 1
            count("send_refused")
            self.reply(200, json.dumps({"jsonrpc": "2.0", "id": req.get("id"),
                                        "error": {"code": -32000, "message": "send refused (rpc_proxy send_fail)"}}).encode())
            return
        if method == "eth_sendRawTransaction" and mode.get("tx_max", 0) > 0:
            try:
                size = (len(req["params"][0]) - 2) // 2
            except (KeyError, IndexError, TypeError):
                size = 0
            if size > mode["tx_max"]:
                count("oversized")
                self.reply(200, json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32000,
                    "message": "oversized data: transaction size %d, limit %d" % (size, int(mode["tx_max"]))}}).encode())
                return
        if roll < mode.get("error", 0):
            count("errored")
            self.reply(503, b"")
            return
        roll -= mode.get("error", 0)
        if mode.get("latency_ms", 0) > 0:
            count("delayed")
            time.sleep(mode["latency_ms"] / 1000.0)
        try:
            status, data = forward(body)
        except OSError as e:
            self.reply(502, b"")
            return
        count("forwarded")
        if blocks > 1 and mode.get("logs_cut", 0) > 0:
            try:
                answer = json.loads(data)
                if len(answer["result"]) > mode["logs_cut"]:
                    answer["result"] = answer["result"][:int(mode["logs_cut"])]
                    data = json.dumps(answer).encode()
                    count("cut")
            except (ValueError, KeyError, TypeError):
                pass
        if roll < mode.get("drop", 0):
            count("dropped")
            self.close_connection = True       # the answer never arrives
            return
        roll -= mode.get("drop", 0)
        if roll < mode.get("timeout", 0):
            count("timed_out")
            time.sleep(mode.get("hold_ms", 4000) / 1000.0)
        self.reply(status, data)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def watch_parent(parent):
    while True:
        time.sleep(0.5)
        if os.getppid() != parent:
            os._exit(0)


threading.Thread(target=watch_parent, args=(os.getppid(),), daemon=True).start()
Server(("127.0.0.1", listen_port), Handler).serve_forever()
