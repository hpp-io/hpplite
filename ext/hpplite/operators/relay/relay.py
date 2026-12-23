#!/usr/bin/env python3
"""A reference relay for HPPLite nodes (#170): submits a node's signed
contract calls and pays their gas, charged over x402 in USDC.e, so a node
whose wallet holds no ETH can anchor, take its lease and create its rollup.
The pin service's companion (operators/store): its own process because
it holds a funded hot key and an RPC, which the pin service does not.
Standard library only; ../x402seller has eth.py (keccak, secp256k1,
EIP-712) and Payments (the seller's side of x402).

    relay.py --port 8430 --rpc https://sepolia.hpp.io --key-file /path/to/hexkey \\
        --factory 0x... --facilitator https://facilitator-sepolia.hpp.io --pay-to 0x...

    relay.py ... --rpc http://127.0.0.1:8545 --facilitator http://127.0.0.1:8440 --asset <MockUSDC>   # anvil (#183)

Endpoints
  POST /commit   {"to": "0x...", "data": "0x..."}: one of the signed calls below, to the factory or
                 to a rollup it created. Simulated first (eth_estimateGas): a call that would revert
                 is answered 422 with the reason and costs nothing. Then 402 with the price (the estimated
                 gas at the current fee, a margin, converted at --eth-usd, at least --min-fee; the quote
                 MACed in the offer's extra, honoured for two minutes by any process with the key,
                 #184); paid, it is
                 submitted and the answer waits for its receipt: 200 {tx, block, gasUsed}. The payment
                 is settled only once the transaction succeeded: a call that reverts on chain after
                 all (another one got in first) is answered 409 and not charged.
  GET  /status   the relay's address and balance, the chain, the factory, the prices.

The relay is trusted for liveness only: the contracts check every signature,
so it cannot forge or alter a call, only delay or drop one. A node that sees
its anchor not land falls back to another relay, or to its own ETH.

Calls it takes: the factory's createRollupFor; a rollup's claimSequencerFor,
renewLeaseFor, releaseLeaseFor, submitCheckpointFor, setCheckpointIntervalFor;
its DA's commitRangeFor, submitBatchFor, commitBatchFor. Anything else is
refused (400) before any simulation: the relay's ETH pays for HPPLite, not
for whatever a caller sends.
"""
import argparse
import base64
import hashlib
import hmac
import http.server
import json
import math
import os
import re
import socketserver
import sys
import threading
import time
import urllib.parse

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, ".."))
from x402seller import eth  # noqa: E402
from x402seller.chain import Chain, RpcError, revert_reason, selector, signed_by, signed_tx  # noqa: E402
from x402seller.payments import EIP2612_DECLARATION, Payments  # noqa: E402
from x402seller.token import ChainUnreadable, Token, funder_sig_bytes, sig_bytes  # noqa: E402
from x402seller.assets import amt, asset_info, first_asset, listed, other_offers, parse_asset, to_amount, to_units  # noqa: E402


FACTORY_CALLS = {selector("createRollupFor(address,uint256,uint256,uint256,bytes)"): "createRollupFor"}
ROLLUP_CALLS = {selector(s): s.split("(")[0] for s in (
    "claimSequencerFor(bytes32,uint256,uint256,bytes)",
    "renewLeaseFor(bytes32,uint256,uint256,bytes)",
    "releaseLeaseFor(bytes32,uint256,uint256,bytes)",
    "submitCheckpointFor(bytes32,uint256,uint256,bytes32,bytes)",
    "setCheckpointIntervalFor(uint256,uint256,uint256,bytes)")}
DA_CALLS = {selector(s): s.split("(")[0] for s in (
    "commitRangeFor(bytes32,uint256,uint256,bytes32,bytes32,bytes32,bytes,bytes)",
    "submitBatchFor(bytes32,uint256,bytes,bytes)",
    "commitBatchFor(bytes32,uint256,bytes32,bytes,bytes,bytes)")}


PROTOCOL = "hpplite-relay/1"        # the version of doc/relay-protocol.md this relay speaks (#188)
# accounts and sponsorship (#276): a funder pays the relay for the rollups it names, in the relay's EIP-712 domain
SPONSOR_TYPE = "Sponsor(address rollup,address funder,uint256 issuedAt)"
UNSPONSOR_TYPE = "Unsponsor(address rollup,address funder,uint256 issuedAt)"
CAP_TYPE = "Cap(address rollup,uint256 callsPerDay,uint256 issuedAt)"
# a creation paid by a funder (#376): the owner's createRollupFor at this createNonce, once
SPONSOR_CREATE_TYPE = "SponsorCreate(address owner,address funder,uint256 nonce,uint256 issuedAt)"
ROLLUP_CREATED = "0x" + eth.keccak256(b"RollupCreated(address,address,address,uint256)").hex()
PERMIT_TYPE = "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"
ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
DAY = 86400


def same(a, b):
    return bool(a) and bool(b) and a.lower() == b.lower()


class Accounts:
    """Funders' accounts and the rollups they sponsor (#276), as JSON files under --dir. An account is credited by
    x402 top-ups or by pulls from the funder's EIP-2612 permit; a sponsored rollup's calls are charged to it."""

    def __init__(self, directory, tokens, assets, pay_to, min_pull):
        # the tokens it takes (#361): credit is in the first's units, a permit in any of them
        self.dir, self.tokens, self.assets, self.pay_to, self.min_pull = directory, tokens, assets, pay_to, min_pull
        self.lock = threading.Lock()
        for sub in ("a", "s", "c"):
            os.makedirs(os.path.join(directory, sub), exist_ok=True)

    def _path(self, sub, key):
        return os.path.join(self.dir, sub, key.lower() + ".json")

    def _load(self, sub, key):
        try:
            with open(self._path(sub, key)) as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def _save(self, sub, key, obj):
        tmp = self._path(sub, key) + ".tmp"
        with open(tmp, "w") as f:
            json.dump(obj, f)
        os.replace(tmp, self._path(sub, key))

    def account(self, funder, create=False):
        a = self._load("a", funder)
        if a is None and create:
            a = {"funder": funder.lower(), "credit": 0, "permit": None, "permitSent": False, "uncovered": False, "why": "", "lastPull": 0}
        return a

    def rollups_of(self, funder):
        out = []
        for name in sorted(os.listdir(os.path.join(self.dir, "s"))):
            if name.endswith(".json"):
                s = self._load("s", name[:-5])
                if s and same(s.get("funder"), funder):
                    out.append(s["rollup"])
        return out

    @staticmethod
    def fresh(issued, last):
        return isinstance(issued, int) and issued > int(last or 0) and issued <= int(time.time()) + 3600

    def today(self, s, now=None):
        now = now or int(time.time())
        t = s.get("today") or {"calls": 0, "since": now}
        if now - int(t.get("since", now)) >= DAY:
            t = {"calls": 0, "since": now}
        return t

    def sponsor(self, rollup, da, funder, issued, extra=None):
        with self.lock:
            s = self._load("s", rollup) or dict({"rollup": rollup.lower(), "da": da, "funder": None, "sponsoredAt": 0, "cap": None, "capAt": 0},
                                                **(extra or {}))
            if not self.fresh(issued, s.get("sponsoredAt")):
                return 409, {"error": "a sponsorship no newer than the last taken", "last": s.get("sponsoredAt")}
            if s.get("funder") and not same(s["funder"], funder):
                s["cap"], s["capAt"] = None, 0                 # the cap goes with the funder
            s.update({"funder": funder.lower(), "da": da, "sponsoredAt": issued})
            self._save("s", rollup, s)
            self._save("a", funder, self.account(funder, create=True))
            return 200, self.view_sponsor(rollup)

    def release(self, rollup, funder, issued):
        with self.lock:
            s = self._load("s", rollup)
            if not s or not s.get("funder"):
                return 404, {"error": "no sponsored rollup", "rollup": rollup}
            if not same(s["funder"], funder):
                return 401, {"error": "not signed by the rollup's sponsor"}
            if not self.fresh(issued, s.get("sponsoredAt")):
                return 409, {"error": "a release no newer than the sponsorship"}
            s.update({"funder": None, "sponsoredAt": issued, "cap": None, "capAt": 0})     # the cap goes with the funder (#359)
            self._save("s", rollup, s)
            return 200, self.view_sponsor(rollup)

    def cap(self, rollup, funder, calls, issued):
        with self.lock:
            s = self._load("s", rollup)
            if not s or not s.get("funder"):
                return 404, {"error": "no sponsored rollup", "rollup": rollup}
            if not same(s["funder"], funder):
                return 401, {"error": "not signed by the rollup's sponsor"}
            if not self.fresh(issued, s.get("capAt")):
                return 409, {"error": "a cap no newer than the last taken", "last": s.get("capAt")}
            s["cap"], s["capAt"] = ({"callsPerDay": calls} if calls else None), issued
            self._save("s", rollup, s)
            return 200, self.view_sponsor(rollup)

    def asset_of(self, a):
        """the asset an account's permit is in: the first asset's when it names none (before #361)"""
        return asset_info(self.assets, (a.get("permit") or {}).get("asset")) or self.assets[0]

    def token_of(self, a):
        return self.tokens[self.asset_of(a)["asset"]]

    def give_permit(self, funder, value, deadline, sig, asset):
        with self.lock:
            a = self.account(funder, create=True)
            # one permit an account: a newer one, in any token, replaces it (#361)
            a["permit"] = {"value": value, "deadline": deadline, "spender": self.tokens[asset].spender, "signature": "0x" + sig.hex(),
                           "asset": asset}
            a["permitSent"], a["uncovered"], a["why"] = False, False, ""
            self._save("a", funder, a)
            return a

    def credit(self, funder, amount):
        with self.lock:
            a = self.account(funder, create=True)
            a["credit"] += amount
            if a["credit"] >= 0:
                a["uncovered"], a["why"] = False, ""
            self._save("a", funder, a)
            return a

    def cover(self, rollup, amount, counted=True):
        """What the book says to a call on a rollup: (None, None) when nobody sponsors it; (funder, None) when its
        sponsor's account paid `amount` for one more call today - from its credit, or pulling at least min_pull from
        the funder's permit first; (funder, why) when it cannot. The price is taken here, before the call is sent:
        refund() when the call does not land"""
        now = int(time.time())
        with self.lock:
            s = self._load("s", rollup) if rollup else None
            if not s or not s.get("funder"):
                return None, None
            funder = s["funder"]
            t = self.today(s, now)
            cap = (s.get("cap") or {}).get("callsPerDay", 0) if counted else 0
            if cap and t["calls"] + 1 > cap:
                left = int(t["since"]) + DAY - now
                return funder, "capped: %d of %d calls today; the window opens again in %d s" % (t["calls"], cap, max(left, 1))
            why = self._charge(funder, amount, now)
            if why:
                return funder, why
            if counted:
                t["calls"] += 1
            s["today"] = t
            self._save("s", rollup, s)
            return funder, None

    def _charge(self, funder, amount, now):
        """Under the lock: take `amount` from the funder's account, pulling from its permit first when the credit is
        short. None when taken; else why not"""
        a = self.account(funder, create=True)
        if a.get("uncovered"):
            return "the sponsor's account is uncovered: %s" % a.get("why")
        if a["credit"] < amount:
            why = self._pull(a, amount, now)
            self._save("a", funder, a)
            if why:
                return why
        a["credit"] -= amount
        a["why"] = ""
        self._save("a", funder, a)
        return None

    def sponsor_create(self, owner, funder, nonce, issued):
        """A funder pays for the owner's creation at this createNonce (#376): one message an owner, a newer one
        replacing it"""
        with self.lock:
            last = (self._load("c", owner) or {}).get("issuedAt")
            if not self.fresh(issued, last):
                return 409, {"error": "a SponsorCreate no newer than the last taken", "last": last}
            c = {"owner": owner.lower(), "funder": funder.lower(), "nonce": nonce, "issuedAt": issued}
            self._save("c", owner, c)
            self._save("a", funder, self.account(funder, create=True))
            return 200, dict(c, state="waiting")

    def cover_create(self, owner, nonce, amount):
        """cover() for a createRollupFor: (None, None) unless a funder signed for this owner's creation at this nonce"""
        with self.lock:
            c = self._load("c", owner)
            if not c or c.get("nonce") != nonce:
                return None, None
            return c["funder"], self._charge(c["funder"], amount, int(time.time()))

    def created(self, owner, funder, rollup, da):
        """The creation landed: its message is spent, and the rollup it made is the funder's from its first call"""
        with self.lock:
            c = self._load("c", owner)
            mine = bool(c) and same(c.get("funder"), funder)      # not a newer message of another funder's
            if mine:
                try:
                    os.remove(self._path("c", owner))
                except OSError:
                    pass
            if rollup:
                self._save("s", rollup, {"rollup": rollup.lower(), "da": da, "funder": funder.lower(),
                                         "sponsoredAt": c["issuedAt"] if mine else int(time.time()), "cap": None, "capAt": 0})

    def refund(self, rollup, funder, amount, uncount=True):
        """the call did not land: nothing is charged for it, and it does not count in the day. uncount=False: the part
        of the price a call that landed did not use (#294), the day still counting it"""
        with self.lock:
            a = self.account(funder, create=True)
            a["credit"] += amount
            self._save("a", funder, a)
            s = self._load("s", rollup) if rollup else None      # a creation has no rollup yet (#376)
            if uncount and s and same(s.get("funder"), funder) and (s.get("today") or {}).get("calls", 0) > 0:
                s["today"]["calls"] -= 1
                self._save("s", rollup, s)

    def _pull(self, a, amount, now):
        """Pull what the call needs past the credit, at least min_pull: the permit first, when the asset does not yet
        allow the pull. None when the credit now covers the call; else why not. A refusal by the chain leaves the
        account uncovered until a new permit or a top-up; the relay's own trouble (the RPC, a transaction that did not
        land) does not"""
        p = a.get("permit")
        if not p or int(p["deadline"]) <= now:
            # said in the account (#440), but not marked uncovered: the next call asks again, since the credit may be
            # short only while another call's quote is out
            a["why"] = "the sponsor's account holds %d and has no permit to pull from" % a["credit"]
            return a["why"]
        pull = max(self.min_pull, amount - a["credit"])
        asset, token = self.asset_of(a), self.token_of(a)
        tokens = to_amount(asset, pull)         # the pull in the permit's token, rounded up (#361)

        def refused(why):
            a["uncovered"], a["why"] = True, why
            return why
        try:
            if not a.get("permitSent"):
                if token.allowance(a["funder"]) < tokens:
                    outcome, why = token.send(token.permit_data(a["funder"], p))
                    if outcome == "refused":
                        return refused("the permit was refused: " + why)
                    if outcome != "ok":
                        return "the permit could not be sent: " + why
                a["permitSent"] = True
            outcome, why = token.send(token.transfer_data(a["funder"], self.pay_to, tokens))
        except ChainUnreadable as e:
            return "the chain cannot be read: %s" % e
        if outcome == "refused":
            return refused("the pull was refused: " + why)
        if outcome != "ok":
            return "the pull could not be sent: " + why
        a["credit"] += to_units(asset, tokens)
        a["lastPull"] = now
        return None

    def view_account(self, funder):
        a = self.account(funder)
        if not a:
            return None
        token, asset = self.token_of(a), self.asset_of(a)["asset"]      # the permit's token: balance, allowance, nonce (#361)
        try:
            bal, allow, nonce = token.balance(funder), token.allowance(funder), token.nonce(funder)
        except ChainUnreadable:
            bal = allow = nonce = None
        p = a.get("permit")
        return {"funder": a["funder"], "credit": a["credit"], "asset": asset, "balance": amt(bal), "allowance": amt(allow), "permitNonce": nonce,
                "permit": {"value": amt(p["value"]), "deadline": p["deadline"], "sent": a.get("permitSent", False), "asset": asset} if p else None,
                "rollups": self.rollups_of(funder), "state": "uncovered" if a.get("why") else "covered", "why": a.get("why", "")}

    def view_sponsor(self, rollup):
        s = self._load("s", rollup)
        if not s:
            return None
        return {"rollup": s["rollup"], "da": s.get("da"), "funder": s.get("funder"), "cap": s.get("cap"), "today": self.today(s),
                "state": "sponsored" if s.get("funder") else "released"}


def create_args(data: str):
    """(owner, nonce) of a createRollupFor's calldata, or None"""
    words = data[10:]
    if len(words) < 4 * 64:
        return None
    return "0x" + words[24:64].lower(), int(words[128:192], 16)


def created_rollup(rcpt, factory):
    """(rollup, da) from the factory's RollupCreated in a receipt, lowercase; (None, None) without one"""
    for log in rcpt.get("logs") or []:
        t = log.get("topics") or []
        if same(log.get("address"), factory) and len(t) == 4 and t[0].lower() == ROLLUP_CREATED:
            return "0x" + t[1][-40:].lower(), "0x" + t[2][-40:].lower()
    return None, None


def quote_key(relay_key: bytes) -> bytes:
    """The MAC key of the relay's quotes, derived from its own: any process holding the relay's key honours them (#184)"""
    return eth.keccak256(b"hpplite-relay-quote" + relay_key)


def quote_mac(key: bytes, chain_id, to, data, amount, gas, until) -> str:
    msg = "%d|%s|%s|%d|%d|%d" % (int(chain_id), to.lower(), eth.keccak256(bytes.fromhex(data[2:])).hex(), int(amount), int(gas), int(until))
    return hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()


def call_price(gas, fee, margin, eth_usd, min_fee, l1=0) -> int:
    """Atomic units (USDC.e: 6 decimals) for gas at fee wei and an L1 data fee of l1 wei (an OP Stack chain's, #433; 0
    elsewhere), the margin on top, converted at eth_usd; at least min_fee. The arithmetic in this order, in IEEE
    doubles, is the protocol's (doc/relay-protocol.md; the vectors, #189); with l1 0 it is the same as before #433"""
    wei = (gas * fee + l1) * (1 + margin)
    units = math.ceil(wei * eth_usd * 1e6 / 1e18)
    return max(units, min_fee)

GAS_PRICE_ORACLE = "0x420000000000000000000000000000000000000F"   # OP Stack's predeploy (Base, Base Sepolia), #433


def receipt_price(r, rcpt):
    """What a call that landed cost, as the protocol prices it: the receipt's gasUsed at its effectiveGasPrice and its
    l1Fee where the chain charges one (#433)"""
    return r.price(int(rcpt["gasUsed"], 16), int(rcpt.get("effectiveGasPrice") or "0x0", 16), int(rcpt.get("l1Fee") or "0x0", 16))

# ============ The relay ============

class LockHeld:
    """a lock already acquired, released at the block's end"""
    def __init__(self, lock):
        self.lock = lock

    def __enter__(self):
        return self.lock

    def __exit__(self, *exc):
        self.lock.release()


class Relay:
    def __init__(self, args):
        self.args = args
        self.chain = Chain(args.rpc, "hpplite-relay/1")
        with open(args.key_file) as f:
            self.key = bytes.fromhex(f.read().strip().replace("0x", ""))
        self.address = eth.address(self.key)
        self.chain_id = int(self.chain.call("eth_chainId"), 16)
        self.factory = args.factory.lower()
        self.per_minute = getattr(args, "per_minute", 0)                 # POSTs a minute from one address (0: no limit)
        self.posts = {}                                                   # address -> the times of its POSTs in the last minute
        self.posts_lock = threading.Lock()
        pay_to = args.pay_to or self.address
        self.payments = Payments(args.facilitator, "eip155:%d" % self.chain_id, args.asset, pay_to,
                                 args.asset_name, args.asset_version, args.rpc)
        self.lock = threading.Lock()          # one transaction at a time on the relay's key: its nonce
        # the 402's price holds for the paid retry with nothing remembered between them (#184): the quote travels in
        # the offer's extra, MACed under a key derived from the relay's own, so any process holding that key honours it
        self.quote_key = quote_key(self.key)
        # accounts and sponsorship (#276): the funder's messages in the relay's domain; pulls by the relay's own key
        self.pay_to = pay_to.lower()
        self.domain = eth.domain_separator("HPPLiteRelay", "1", self.chain_id, self.pay_to)
        # the first asset, then any others (#361); one lock: one nonce, whatever the token
        self.assets = [first_asset(args.asset, args.asset_name, args.asset_version, args.asset_decimals)] + list(args.extra_asset or [])
        self.tokens = {x["asset"]: Token(self.chain, x["asset"], self.key, self.chain_id, args.receipt_timeout, self.lock) for x in self.assets}
        self.token = self.tokens[self.assets[0]["asset"]]
        self.accounts = Accounts(args.dir, self.tokens, self.assets, self.pay_to, args.min_pull)
        self.submitted = 0
        self.started = int(time.time())

    # --- what it takes ---
    def classify(self, to: str, data: str):
        """(name, None, rollup) for a call the relay takes - rollup the rollup it is for, None on the factory - or
        (None, why, None) when it does not."""
        sel = data[2:10]
        to = to.lower()
        try:
            if to == self.factory:
                return FACTORY_CALLS.get(sel), "not a call the relay takes on the factory", None
            if sel in ROLLUP_CALLS:
                da = self.chain.view(self.factory, "daOf(address)", to)
                if int(da, 16) == 0:
                    return None, "not a rollup of factory %s" % self.factory, None
                return ROLLUP_CALLS[sel], None, to
            if sel in DA_CALLS:
                coord = "0x" + self.chain.view(to, "coordinator()")[-40:]
                da = self.chain.view(self.factory, "daOf(address)", coord)
                if da[-40:].lower() != to[2:]:
                    return None, "not the DA of a rollup of factory %s" % self.factory, None
                return DA_CALLS[sel], None, coord
        except (RpcError, OSError, ValueError) as e:
            return None, "could not check the target: %s" % e, None
        return None, "not a call the relay takes", None

    def da_of(self, rollup):
        """the DA of a rollup of this factory, lowercase, or None"""
        try:
            da = self.chain.view(self.factory, "daOf(address)", rollup)
        except (RpcError, OSError, ValueError):
            return None
        return ("0x" + da[-40:]).lower() if int(da, 16) else None

    def roles_of(self, rollup):
        """the rollup's (owner, sequencer) on chain, lowercase; raises when the chain cannot be read"""
        owner, seq = self.chain.view(rollup, "owner()"), self.chain.view(rollup, "sequencer()")
        return ("0x" + owner[-40:]).lower(), ("0x" + seq[-40:]).lower()

    # --- what it costs ---
    def _quote_mac(self, to, data, amount, gas, until):
        return quote_mac(self.quote_key, self.chain_id, to, data, amount, gas, until)

    def quote_extra(self, to, data, amount, gas, until):
        return {"quote": {"gas": gas, "until": until, "mac": self._quote_mac(to, data, amount, gas, until)}}

    def honoured(self, accepted, to, data, now):
        """(amount, gas, until) of the quote the payment names, when this relay made it for this call and it holds; else None"""
        try:
            q = (accepted.get("extra") or {}).get("quote") or {}
            amount, gas, until = int(accepted["amount"]), int(q["gas"]), int(q["until"])
            ok = until >= now and hmac.compare_digest(str(q["mac"]), self._quote_mac(to, data, amount, gas, until))
        except (AttributeError, KeyError, TypeError, ValueError):
            return None
        if not ok:
            return None
        # an offer in another token (#361, #358) names its amount in that token: the price is the credit units it was
        # converted from, the one whose conversion gives that amount exactly
        asset = asset_info(self.assets, accepted.get("asset"))
        if asset and asset is not self.assets[0]:
            units = to_units(asset, amount)
            units = next((u for u in (units, units - 1) if u > 0 and to_amount(asset, u) == amount), None)
            if units is None:
                return None
            amount = units
        return (amount, gas, until)

    def fees(self):
        base = int(self.chain.call("eth_getBlockByNumber", "latest", False).get("baseFeePerGas", "0x0"), 16)
        try:
            tip = int(self.chain.call("eth_maxPriorityFeePerGas"), 16)
        except RpcError:
            tip = 0
        return tip, 2 * base + tip, base + tip      # the tip, the cap the transaction carries, what it is expected to pay

    def price(self, gas, fee, l1=0):
        return call_price(gas, fee, self.args.margin, self.args.eth_usd, self.args.min_fee, l1)

    def l1_fee(self, data):
        """The quote's L1 data fee in wei (#433): an OP Stack chain's GasPriceOracle predeploy, its upper bound for an
        unsigned transaction of the calldata's size and 100 bytes more (the rest of an EIP-1559 transaction is less).
        An answer of nothing (no code there: HPP, Ethereum, anvil) is 0; a revert or a failure raises, as the RPC
        failing does for the estimate"""
        size = (len(data) - 2) // 2 + 100
        out = self.chain.call("eth_call", {"to": GAS_PRICE_ORACLE, "data": "0x" + selector("getL1FeeUpperBound(uint256)")
                                           + "%064x" % size}, "latest")
        return int(out, 16) if out not in (None, "", "0x") else 0

    # --- doing it ---
    def submit(self, to, data, gas):
        """Under the lock: send, wait for the receipt. (receipt or None, error)."""
        if getattr(self.args, "slow_submit", 0):
            time.sleep(self.args.slow_submit)            # a test hook: a slow chain's turn (operators#45)
        tip, max_fee, _ = self.fees()
        nonce = int(self.chain.call("eth_getTransactionCount", self.address, "pending"), 16)
        raw = signed_tx(self.key, self.chain_id, nonce, tip, max_fee, gas, to, bytes.fromhex(data[2:]))
        try:
            tx = self.chain.call("eth_sendRawTransaction", "0x" + raw.hex())
        except RpcError as e:
            return None, "submission refused: %s" % revert_reason(e)
        deadline = time.time() + self.args.receipt_timeout
        while time.time() < deadline:
            rcpt = self.chain.call("eth_getTransactionReceipt", tx)
            if rcpt:
                self.submitted += 1
                return rcpt, None
            time.sleep(0.5)
        return {"transactionHash": tx, "status": None}, "no receipt after %d s" % self.args.receipt_timeout

    def status(self):
        try:
            bal = int(self.chain.call("eth_getBalance", self.address, "latest"), 16)
        except (RpcError, OSError):
            bal = None
        return {
            "service": "hpplite-relay", "version": 1, "protocol": PROTOCOL,     # doc/relay-protocol.md (#188)
            "address": self.address, "chainId": self.chain_id,
            "factory": self.factory, "balanceWei": bal, "submitted": self.submitted, "settled": self.payments.settled,
            "calls": sorted(set(FACTORY_CALLS.values()) | set(ROLLUP_CALLS.values()) | set(DA_CALLS.values())),
            "payment": {"scheme": "exact", "network": self.payments.network, "asset": self.args.asset,
                        "payTo": self.payments.pay_to, "ethUsd": self.args.eth_usd, "margin": self.args.margin,
                        "minFee": self.args.min_fee, "facilitator": self.args.facilitator}
                       if self.payments.enabled else None,
            "accounts": {"spender": self.address, "payTo": self.pay_to, "minPull": self.args.min_pull,
                         "domain": {"name": "HPPLiteRelay", "version": "1", "chainId": self.chain_id, "verifyingContract": self.pay_to},
                         "asset": self.args.asset, "assetDomain": {"name": self.args.asset_name, "version": self.args.asset_version},
                         "assets": listed(self.assets)}
                        if self.payments.enabled else None,
            "uptime": int(time.time()) - self.started,
        }


class Handler(http.server.BaseHTTPRequestHandler):
    relay = None  # type: Relay

    def log_message(self, fmt, *args):
        if self.relay.args.verbose:
            sys.stderr.write("relay: " + fmt % args + "\n")

    def queue_full(self):
        """operators#45: a call that waited --queue-wait for its turn on the relay's key is not sent late (its caller has
        likely given up and tries again); 503 with a Retry-After, nothing sent or charged"""
        return self.reply(503, {"error": "the relay's send queue is long: try again in %d s" % self.relay.args.queue_retry},
                          {"Retry-After": str(self.relay.args.queue_retry)})

    def reply(self, status, obj, headers=None):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/status":
            return self.reply(200, self.relay.status())
        if re.match(r"^/(account|sponsor)/", self.path) and not self.relay.payments.enabled:
            return self.reply(404, {"error": "a free relay keeps no accounts"})
        m = re.match(r"^/account/(0x[0-9a-fA-F]{40})$", self.path)
        if m:
            a = self.relay.accounts.view_account(m.group(1).lower())
            return self.reply(200, a) if a else self.reply(404, {"error": "no such account", "funder": m.group(1).lower()})
        m = re.match(r"^/sponsor/(0x[0-9a-fA-F]{40})$", self.path)
        if m:
            s = self.relay.accounts.view_sponsor(m.group(1).lower())
            return self.reply(200, s) if s else self.reply(404, {"error": "not a sponsored rollup", "rollup": m.group(1).lower()})
        return self.reply(404, {"error": "not found"})

    def body_json(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(n) if n > 0 else b"{}")
        except (ValueError, TypeError):
            return None

    # --- accounts and sponsorship (#276) ---
    def post_permit(self, funder):
        req = self.body_json() or {}
        r = self.relay
        try:
            value, deadline = int(req["value"]), int(req["deadline"])
            sig = funder_sig_bytes(req["signature"]) if "signature" in req else \
                bytes.fromhex(req["r"][2:]) + bytes.fromhex(req["s"][2:]) + bytes([int(req["v"])])
        except (KeyError, TypeError, ValueError):
            return self.reply(400, {"error": "a permit is {value, deadline, signature} (or v, r, s)"})
        if not sig or deadline <= int(time.time()):
            return self.reply(400, {"error": "a permit with a signature and a deadline ahead"})
        asset = asset_info(r.assets, req.get("asset")) if req.get("asset") else r.assets[0]     # its token (#361)
        if not asset:
            return self.reply(400, {"error": "this relay takes no such asset", "assets": [x["asset"] for x in r.assets]})
        token = r.tokens[asset["asset"]]
        try:
            nonce = token.nonce(funder)
        except ChainUnreadable as e:
            return self.reply(503, {"error": "the chain cannot be read: %s" % e})
        domain = eth.domain_separator(asset["name"], asset["version"], r.chain_id, asset["asset"])
        digest = eth.typed_digest(domain, PERMIT_TYPE, funder, token.spender, value, nonce, deadline)
        try:
            funded = signed_by(r.chain, funder, digest, sig)     # or a smart wallet's (#356)
        except ChainUnreadable as e:
            return self.reply(503, {"error": "the chain cannot be read: %s" % e})
        if not funded:
            return self.reply(401, {"error": "the permit does not recover to the funder (spender, nonce, domain?)", "spender": token.spender, "nonce": nonce})
        r.accounts.give_permit(funder, value, deadline, sig, asset["asset"])
        return self.reply(200, r.accounts.view_account(funder))

    def post_pay(self, funder, query):
        r, p = self.relay, self.relay.payments
        try:
            amount = int((query.get("amount") or ["0"])[0])
        except ValueError:
            amount = 0
        if not p.enabled:
            return self.reply(404, {"error": "this relay takes no x402 payments: give a permit"})
        if amount < r.args.min_pull:
            return self.reply(400, {"error": "amount below minPull", "minPull": r.args.min_pull})
        requirements = p.requirements(amount, "http://%s%s" % (self.headers.get("Host", "localhost"), self.path), "top up %s's account at the relay" % funder,
                                      offers=other_offers(r.assets, amount, p.upto_facilitator()))      # an offer per token with exact (#361), or upto (#358)
        header = self.headers.get("PAYMENT-SIGNATURE")
        if not header:
            return self.reply(402, requirements, {"PAYMENT-REQUIRED": base64.b64encode(json.dumps(requirements).encode()).decode()})
        payload = p.decode(header)
        if not payload or "payload" not in payload:
            return self.reply(400, {"error": "PAYMENT-SIGNATURE is not a payment payload"})
        offer = p.offer_paid(payload, requirements)
        v = p.verify(payload, offer)
        if not v.get("isValid"):
            requirements["error"] = v.get("invalidReason", "invalid payment")
            return self.reply(402, requirements, {"PAYMENT-REQUIRED": base64.b64encode(json.dumps(requirements).encode()).decode()})
        st = p.settle(payload, offer)
        if not st.get("success"):
            return self.reply(402, {"error": "settlement failed: " + st.get("errorReason", "?"), "settlement": st})
        r.accounts.credit(funder, to_units(asset_info(r.assets, offer["asset"]) or r.assets[0], int(offer["amount"])))
        return self.reply(200, r.accounts.view_account(funder), {"PAYMENT-RESPONSE": base64.b64encode(json.dumps(st).encode()).decode()})

    def post_sponsor(self, rollup, action):
        req = self.body_json() or {}
        r = self.relay
        funder, issued = str(req.get("funder", "")).lower(), req.get("issuedAt")
        sig = funder_sig_bytes(req.get("signature"))
        if not ADDR_RE.match(funder) or not isinstance(issued, int) or not sig:
            return self.reply(400, {"error": "a sponsorship is {funder, issuedAt, signature}" + (" with callsPerDay" if action == "/cap" else "")})
        if action == "/cap":
            calls = req.get("callsPerDay")
            if not isinstance(calls, int) or calls < 0:
                return self.reply(400, {"error": "a cap is {funder, callsPerDay, issuedAt, signature}"})
            digest = eth.typed_digest(r.domain, CAP_TYPE, rollup, calls, issued)
        else:
            digest = eth.typed_digest(r.domain, UNSPONSOR_TYPE if action == "/release" else SPONSOR_TYPE, rollup, funder, issued)
        try:
            funded = signed_by(r.chain, funder, digest, sig)     # or a smart wallet's (#356)
        except ChainUnreadable as e:
            return self.reply(503, {"error": "the chain cannot be read: %s" % e})
        if not funded:
            return self.reply(401, {"error": "the signature does not recover to the funder", "domain": r.status()["accounts"]["domain"]})
        if action == "/cap":
            return self.reply(*r.accounts.cap(rollup, funder, calls, issued))
        if action == "/release":
            return self.reply(*r.accounts.release(rollup, funder, issued))
        da = r.da_of(rollup)
        if not da:
            return self.reply(404, {"error": "not a rollup of factory %s" % r.factory, "rollup": rollup})
        # who pays for a rollup is named from the rollup's side: its owner or its sequencer signs the same Sponsor
        # beside the funder, unless the funder is one of them. A funder alone could take any rollup's sponsorship
        # over with a newer issuedAt and an empty account, and the rollup's calls would stop being paid.
        try:
            owner, seq = r.roles_of(rollup)
        except (RpcError, OSError, ValueError) as e:
            return self.reply(503, {"error": "the chain cannot be read for the rollup's owner and sequencer: %s" % e})
        agreed = funder
        if req.get("rollupSignature") is not None:
            rsig = sig_bytes(req.get("rollupSignature"))
            if not rsig:
                return self.reply(400, {"error": "rollupSignature is a 65-byte signature, hex"})
            agreed = eth.recover(digest, rsig)
        if not (same(agreed, owner) or same(agreed, seq)):
            return self.reply(401, {"error": "the rollup's side has not agreed: a Sponsor is signed by the funder and, in rollupSignature, by the "
                                             "rollup's owner or sequencer, unless the funder is one of them",
                                    "owner": owner, "sequencer": seq})
        return self.reply(*r.accounts.sponsor(rollup, da, funder, issued))

    def post_sponsor_create(self):
        """POST /sponsor/create (#376): the funder's account pays the owner's createRollupFor at this createNonce, and
        the rollup it makes is sponsored by that funder. Both sign: nobody's creation is charged to a funder, and
        nobody's new rollup put under a sponsor, without the two"""
        req = self.body_json() or {}
        r = self.relay
        owner, funder = str(req.get("owner", "")).lower(), str(req.get("funder", "")).lower()
        nonce, issued = req.get("nonce"), req.get("issuedAt")
        if isinstance(nonce, str) and nonce.isdigit():
            nonce = int(nonce)
        sig = funder_sig_bytes(req.get("signature"))
        if not ADDR_RE.match(owner) or not ADDR_RE.match(funder) or not isinstance(nonce, int) or isinstance(nonce, bool) or nonce < 0 \
                or not isinstance(issued, int) or not sig:
            return self.reply(400, {"error": "a SponsorCreate is {owner, funder, nonce, issuedAt, signature, ownerSignature}"})
        digest = eth.typed_digest(r.domain, SPONSOR_CREATE_TYPE, owner, funder, nonce, issued)
        try:
            funded = signed_by(r.chain, funder, digest, sig)
        except ChainUnreadable as e:
            return self.reply(503, {"error": "the chain cannot be read: %s" % e})
        if not funded:
            return self.reply(401, {"error": "the signature does not recover to the funder", "domain": r.status()["accounts"]["domain"]})
        agreed = funder
        if req.get("ownerSignature") is not None:
            osig = sig_bytes(req.get("ownerSignature"))
            if not osig:
                return self.reply(400, {"error": "ownerSignature is a 65-byte signature, hex"})
            agreed = eth.recover(digest, osig)
        if not same(agreed, owner):
            return self.reply(401, {"error": "the owner has not agreed: a SponsorCreate is signed by the funder and, in ownerSignature, by "
                                             "the owner, unless the funder is the owner", "owner": owner})
        try:
            spent = int(r.chain.view(r.factory, "createNonce(address)", owner), 16)
        except (RpcError, OSError, ValueError) as e:
            return self.reply(503, {"error": "the chain cannot be read for the factory's createNonce: %s" % e})
        if nonce < spent:
            return self.reply(409, {"error": "the nonce is spent: the factory's createNonce of the owner is %d" % spent, "createNonce": spent})
        return self.reply(*r.accounts.sponsor_create(owner, funder, nonce, issued))

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        if self.relay.per_minute > 0:
            # the canonical relay's limit per address (somaro#48): every POST counts, a refused one too; over it, a 429
            # with Retry-After: 60
            now, who = time.time(), self.client_address[0]
            with self.relay.posts_lock:
                seen = [t for t in self.relay.posts.get(who, []) if t > now - 60] + [now]
                self.relay.posts[who] = seen
            if len(seen) > self.relay.per_minute:
                return self.reply(429, {"error": "too many requests from this address: try again in a minute"}, {"Retry-After": "60"})
        if re.match(r"^/(account|sponsor)/", u.path) and not self.relay.payments.enabled:
            return self.reply(404, {"error": "a free relay keeps no accounts"})
        m = re.match(r"^/account/(0x[0-9a-fA-F]{40})/(permit|pay)$", u.path)
        if m:
            return self.post_permit(m.group(1).lower()) if m.group(2) == "permit" else self.post_pay(m.group(1).lower(), urllib.parse.parse_qs(u.query))
        if u.path == "/sponsor/create":
            return self.post_sponsor_create()
        m = re.match(r"^/sponsor/(0x[0-9a-fA-F]{40})(/release|/cap)?$", u.path)
        if m:
            return self.post_sponsor(m.group(1).lower(), m.group(2) or "")
        if u.path != "/commit":
            return self.reply(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(n) if n > 0 else b"{}")
            to, data = req["to"], req["data"]
            if not (isinstance(to, str) and to.startswith("0x") and len(to) == 42 and isinstance(data, str)
                    and data.startswith("0x") and len(data) >= 10 and len(data) % 2 == 0):
                raise ValueError("to/data")
            bytes.fromhex(to[2:] + data[2:])
        except (ValueError, KeyError, TypeError):
            return self.reply(400, {"error": "the body is {\"to\": address, \"data\": calldata}"})
        r = self.relay
        name, why, rollup = r.classify(to, data)
        if not name:
            return self.reply(400, {"error": why})
        now = int(time.time())
        p = r.payments
        header = self.headers.get("PAYMENT-SIGNATURE") if p.enabled else None
        payload = p.decode(header) if header else None
        if header and (not payload or "payload" not in payload):
            return self.reply(400, {"error": "PAYMENT-SIGNATURE is not a payment payload"})
        # a payment for a quote this relay made, still good: its price and gas, as offered. Otherwise a fresh quote
        # (and a payment for something else is checked against it, as any)
        quote = r.honoured(payload.get("accepted"), to, data, now) if payload else None
        if not quote:
            try:
                gas = int(r.chain.call("eth_estimateGas", {"from": r.address, "to": to, "data": data}), 16)
            except RpcError as e:
                return self.reply(422, {"error": "the call would revert: %s" % revert_reason(e), "call": name})
            est, gas = gas, int(gas * 1.25) + 10000              # headroom: the state moves between estimate and inclusion
            try:
                l1 = r.l1_fee(data)                              # an OP Stack chain's L1 data fee (#433)
            except Exception as e:
                return self.reply(503, {"error": "the chain's L1 data fee cannot be read: %s" % e})
            quote = (r.price(est, r.fees()[2], l1), gas, now + 120)  # priced at the estimate; the headroom is the limit only (#293)
        amount, gas, until = quote
        # a sponsored rollup (#276): its sponsor's account pays, taken before the call is sent and given back when it
        # does not land, and the caller is asked nothing; when the account cannot pay, the 402 says why and the caller
        # may still pay itself. A caller that sends a payment pays
        # a creation a funder signed for (#376) is charged the same way: there is no rollup yet, the message names the
        # owner and the createNonce the call spends
        create = create_args(data) if name == "createRollupFor" else None
        sponsor, sponsor_why = None, None
        if p.enabled and not header:
            sponsor, sponsor_why = r.accounts.cover(rollup, amount) if rollup else r.accounts.cover_create(create[0], create[1], amount) if create else (None, None)
        if sponsor and not sponsor_why:
            if not r.lock.acquire(timeout=r.args.queue_wait if r.args.queue_wait > 0 else -1):
                r.accounts.refund(rollup, sponsor, amount)
                return self.queue_full()
            try:
                rcpt, err = r.submit(to, data, gas)
            except Exception:
                r.accounts.refund(rollup, sponsor, amount)
                raise
            finally:
                r.lock.release()
            if err or int(rcpt.get("status") or "0x0", 16) != 1:
                r.accounts.refund(rollup, sponsor, amount)
                tx = rcpt.get("transactionHash") if rcpt else None
                return self.reply(409 if rcpt else 502, {"error": err or "the transaction reverted", "tx": tx, "call": name, "charged": False})
            # the account pays what the call used (#294): the quote was taken before, the rest is given back
            used = min(amount, receipt_price(r, rcpt))
            if used < amount:
                r.accounts.refund(rollup, sponsor, amount - used, uncount=False)
            if create:
                r.accounts.created(create[0], sponsor, *created_rollup(rcpt, r.factory))
            return self.reply(200, {"tx": rcpt["transactionHash"], "block": int(rcpt["blockNumber"], 16), "gasUsed": int(rcpt["gasUsed"], 16),
                                    "call": name, "sponsor": sponsor, "charged": used})
        requirements = None
        if p.enabled:
            requirements = p.requirements(amount, "http://%s/commit" % self.headers.get("Host", "localhost"),
                                          "%s, %d gas, submitted and paid for by the relay" % (name, gas),
                                          r.quote_extra(to, data, amount, gas, until))
            # an offer per other token with exact (#361), each quote MACed over its own amount
            for o in other_offers(r.assets, amount, p.upto_facilitator()):
                requirements["accepts"].append(dict(requirements["accepts"][0], scheme=o["scheme"], asset=o["asset"], amount=str(o["amount"]),
                                                    extra=dict(o["extra"], **r.quote_extra(to, data, o["amount"], gas, until))))
            if any(a["scheme"] == "upto" for a in requirements["accepts"]):
                requirements["extensions"] = dict(EIP2612_DECLARATION)
            if sponsor_why:
                requirements["sponsor"] = {"funder": sponsor, "why": sponsor_why}
            if not header:
                return self.reply(402, requirements, {"PAYMENT-REQUIRED": base64.b64encode(json.dumps(requirements).encode()).decode()})
        offer = p.offer_paid(payload, requirements) if p.enabled else None
        if p.enabled:
            v = p.verify(payload, offer)
            if not v.get("isValid"):
                requirements["error"] = v.get("invalidReason", "invalid payment") + (
                    ": " + str(v["invalidMessage"])[:200] if v.get("invalidMessage") else "")
                return self.reply(402, requirements, {"PAYMENT-REQUIRED": base64.b64encode(json.dumps(requirements).encode()).decode()})
        if not r.lock.acquire(timeout=r.args.queue_wait if r.args.queue_wait > 0 else -1):
            return self.queue_full()                       # nothing charged: the payment is settled only after a send
        with LockHeld(r.lock):
            rcpt, err = r.submit(to, data, gas)
            if err or int(rcpt.get("status") or "0x0", 16) != 1:
                tx = rcpt.get("transactionHash") if rcpt else None
                return self.reply(409 if rcpt else 502, {"error": err or "the transaction reverted", "tx": tx, "call": name,
                                                         "charged": False})
            settlement = None
            if p.enabled:
                settlement = p.settle(payload, offer)
        out = {"tx": rcpt["transactionHash"], "block": int(rcpt["blockNumber"], 16), "gasUsed": int(rcpt["gasUsed"], 16),
               "call": name}
        headers = {}
        if settlement is not None:
            if not settlement.get("success"):
                sys.stderr.write("relay: %s landed (%s) but the payment did not settle: %s\n"
                                 % (name, out["tx"], settlement.get("errorReason")))
                out["settlement"] = settlement
            headers["PAYMENT-RESPONSE"] = base64.b64encode(json.dumps(settlement).encode()).decode()
        return self.reply(200, out, headers)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    # the listen backlog (Python's default is 5): a client opening eight connections at once - a node reading batches
    # ahead (#195) - had the rest of its SYNs dropped on Linux and retried a second later
    request_queue_size = 128


def main():
    ap = argparse.ArgumentParser(description="HPPLite reference relay (#170)")
    ap.add_argument("--port", type=int, default=8430)
    ap.add_argument("--host", default="127.0.0.1", help="the address to listen on (default 127.0.0.1; 0.0.0.0 for every interface)")
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--key-file", required=True, help="file with the hex key that pays the gas")
    ap.add_argument("--factory", required=True, help="the HPPLite factory whose rollups the relay serves (VERSION 10)")
    ap.add_argument("--queue-wait", type=float, default=45, help="seconds a call waits for its turn on the relay's key before a 503 (operators#45); 0: no bound")
    ap.add_argument("--slow-submit", type=float, default=0, help=argparse.SUPPRESS)   # a test hook: each send this much slower
    ap.add_argument("--queue-retry", type=int, default=30, help="the Retry-After of that 503, seconds")
    ap.add_argument("--per-minute", type=int, default=0, help="POSTs a minute from one address, as the canonical relay limits them (0: no limit)")
    ap.add_argument("--pay-to", default=None, help="where payments land (default: the relay's own address)")
    ap.add_argument("--facilitator", default=None, help="x402 facilitator URL, or none: free")
    ap.add_argument("--asset", default="0x401eCb1D350407f13ba348573E5630B83638E30D", help="the EIP-3009 token (USDC.e on HPP)")
    ap.add_argument("--asset-name", default="Bridged USDC")
    ap.add_argument("--asset-version", default="2")
    ap.add_argument("--asset-decimals", type=int, default=6, help="the asset's decimals: credit is in its atomic units")
    ap.add_argument("--extra-asset", action="append", type=parse_asset, default=[],
                    help="another token taken (#361): ADDRESS,NAME,VERSION,DECIMALS,UNITS_PER_TOKEN[,exact], as the store's")
    ap.add_argument("--eth-usd", type=float, default=3000.0, help="the rate the gas is charged at")
    ap.add_argument("--margin", type=float, default=0.2, help="on top of the gas, for the relay's risk and upkeep")
    ap.add_argument("--min-fee", type=int, default=100, help="atomic units (USDC.e: 1e-6) at least per call")
    ap.add_argument("--receipt-timeout", type=int, default=90)
    ap.add_argument("--dir", default="./hpplite_relay", help="where accounts and sponsorships are kept (#276)")
    ap.add_argument("--min-pull", type=int, default=1000000, help="the least a pull from a sponsor's permit, or an x402 top-up, moves (atomic units)")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    Handler.relay = Relay(args)
    srv = Server((args.host, args.port), Handler)
    print("relay: listening on %s:%d, address %s, chain %d, factory %s, %s" % (
        args.host, args.port, Handler.relay.address, Handler.relay.chain_id, args.factory,
        ("paid via " + args.facilitator) if args.facilitator else "free"), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
