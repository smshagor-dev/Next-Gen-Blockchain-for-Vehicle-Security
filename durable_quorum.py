"""Opt-in local SQLite durability for the existing quorum engine.

Storage and the coordinator remain trusted. No replicated agreement, storage
rollback resistance, or protection against an administrator rewriting state.
"""
import hashlib
import hmac
import json
import os
import sqlite3
import time
import threading
from contextlib import contextmanager, closing
from dataclasses import asdict
from pathlib import Path

from permissioned_consensus import (
    ConsensusError, PermissionedConsensusEngine, ProposalState,
    PROPOSAL_ID_RE, HEX64_RE, _parse_timestamp,
)


class DurableQuorumEngine:
    def __init__(self, path, validator_keys, *, handshake_window=15,
                 handshake_capacity=4096, **options):
        self.path = Path(path).resolve()
        self._options = dict(options)
        self._keys = dict(validator_keys)
        self._handshake_window = max(3, int(handshake_window))
        self._handshake_capacity = max(64, int(handshake_capacity))
        self._lock = threading.RLock()
        with self._transaction() as db:
            if db.execute("PRAGMA quick_check").fetchone() != ("ok",):
                raise ConsensusError("DURABLE_STATE_INVALID")
            self._read_state(db)
            db.execute("SELECT digest, expiry FROM handshake_nonces LIMIT 1").fetchall()
            self._read_clock(db)

    @classmethod
    def provision(cls, path, validator_keys, *, handshake_window=15,
                  handshake_capacity=4096, **options):
        """Create a new state file explicitly; never overwrite existing state."""
        engine = PermissionedConsensusEngine(validator_keys, **options)
        path = Path(path).resolve()
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(path, isolation_level=None)) as db:
            if db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise ConsensusError("DURABLE_STORAGE_UNAVAILABLE")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE quorum_state (id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL)")
            db.execute("CREATE TABLE handshake_nonces (digest TEXT PRIMARY KEY, expiry REAL NOT NULL)")
            db.execute("CREATE TABLE handshake_clock (id INTEGER PRIMARY KEY CHECK(id=1), observed REAL NOT NULL)")
            db.execute("INSERT INTO handshake_clock VALUES(1, ?)", (time.time(),))
            config = cls._config(engine, max(3, int(handshake_window)),
                                 max(64, int(handshake_capacity)))
            db.execute("INSERT INTO quorum_state VALUES(1, ?)",
                       (json.dumps({"version": 1, "config": config, "proposals": {}}),))
            db.execute("COMMIT")
        return cls(path, validator_keys, handshake_window=handshake_window,
                   handshake_capacity=handshake_capacity, **options)

    @staticmethod
    def _config(engine, window, capacity):
        return dict(epoch=engine.epoch, validator_ids=sorted(engine.validator_ids),
                    key_binding={v: hmac.new(engine.validator_keys[v].encode(),
                                             b"OMNIGUARD_LOCAL_QUORUM_CONFIG_V1",
                                             hashlib.sha256).hexdigest()
                                 for v in sorted(engine.validator_ids)},
                    quorum_numerator=engine.quorum_numerator,
                    quorum_denominator=engine.quorum_denominator,
                    proposal_ttl_sec=engine.proposal_ttl_sec,
                    max_proposals=engine.max_proposals,
                    handshake_window=window, handshake_capacity=capacity)

    def _new_engine(self):
        return PermissionedConsensusEngine(self._keys, **self._options)

    @contextmanager
    def _transaction(self):
        # mode=rw is deliberate: a missing database is not fresh enrollment.
        with self._lock:
            try:
                with closing(sqlite3.connect(self.path.as_uri() + "?mode=rw",
                                             uri=True, timeout=5,
                                             isolation_level=None)) as db:
                    db.execute("PRAGMA busy_timeout=5000")
                    if db.execute("PRAGMA journal_mode").fetchone()[0] != "wal":
                        raise ConsensusError("DURABLE_STORAGE_UNAVAILABLE")
                    db.execute("PRAGMA synchronous=FULL")
                    db.execute("BEGIN IMMEDIATE")
                    try:
                        yield db
                        db.execute("COMMIT")
                    except BaseException:
                        if db.in_transaction:
                            db.execute("ROLLBACK")
                        raise
            except (sqlite3.Error, OSError) as exc:
                raise ConsensusError("DURABLE_STORAGE_UNAVAILABLE") from exc

    def _read_state(self, db):
        engine = self._new_engine()
        try:
            row = db.execute("SELECT payload FROM quorum_state WHERE id=1").fetchone()
            if row is None:
                raise ValueError("missing state")
            data = json.loads(row[0])
            if data["version"] != 1 or data["config"] != self._config(
                    engine, self._handshake_window, self._handshake_capacity):
                raise ConsensusError("DURABLE_CONFIG_MISMATCH")
            proposals = data["proposals"]
            if type(proposals) is not dict or len(proposals) > engine.max_proposals:
                raise ValueError("proposal bounds")
            for pid, raw in proposals.items():
                state = ProposalState(**raw)
                if (pid != state.proposal_id or not PROPOSAL_ID_RE.fullmatch(pid)
                        or not HEX64_RE.fullmatch(state.proposal_hash)
                        or type(state.epoch) is not int or state.epoch != engine.epoch
                        or _parse_timestamp(state.proposal_timestamp) is None
                        or type(state.votes) is not dict or not state.votes
                        or not set(state.votes).issubset(engine.validator_ids)):
                    raise ValueError("invalid proposal")
                for vote in state.votes.values():
                    if (type(vote) is not dict or type(vote["vote"]) is not bool
                            or type(vote["epoch"]) is not int or vote["epoch"] != engine.epoch
                            or vote["proposal_hash"] != state.proposal_hash
                            or vote["signature_verified"] is not True
                            or type(vote["reason"]) is not str or len(vote["reason"]) > 512):
                        raise ValueError("invalid vote")
                yes = sum(v["vote"] for v in state.votes.values())
                no = len(state.votes) - yes
                q = engine.quorum_threshold
                blocking = engine.validator_count - q + 1
                status = "ACCEPTED" if yes >= q else "REJECTED" if no >= blocking else "PENDING"
                if state.status != status or yes > q or no > blocking:
                    raise ValueError("inconsistent decision")
                engine.proposals[pid] = state
            return engine
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ConsensusError("DURABLE_STATE_INVALID") from exc

    def _write_state(self, db, engine):
        payload = json.dumps(dict(version=1, config=self._config(
            engine, self._handshake_window, self._handshake_capacity),
            proposals={pid: asdict(state) for pid, state in engine.proposals.items()}),
            sort_keys=True, separators=(",", ":"))
        if db.execute("UPDATE quorum_state SET payload=? WHERE id=1",
                      (payload,)).rowcount != 1:
            raise ConsensusError("DURABLE_STATE_INVALID")

    def submit_vote(self, **kwargs):
        with self._transaction() as db:
            engine = self._read_state(db)
            result = engine.submit_vote(**kwargs)
            self._write_state(db, engine)
        return result

    def tally(self, proposal_id, **kwargs):
        with self._transaction() as db:
            return self._read_state(db).tally(proposal_id, **kwargs)

    def metadata(self):
        with self._transaction() as db:
            result = self._read_state(db).metadata()
        result["durable_quorum_state"] = True
        return result

    def vote_snapshot(self):
        with self._transaction() as db:
            engine = self._read_state(db)
            return {pid: {v: dict(record) for v, record in state.votes.items()}
                    for pid, state in engine.proposals.items()}

    def rotate_epoch(self, new_epoch, validator_keys, validator_ids=None):
        with self._lock:
            with self._transaction() as db:
                engine = self._read_state(db)
                result = engine.rotate_epoch(new_epoch, validator_keys, validator_ids)
                self._write_state(db, engine)
            # External configuration must be updated for the next process start.
            self._keys = dict(validator_keys)
            self._options.update(epoch=engine.epoch, validator_ids=sorted(engine.validator_ids))
            return result

    @staticmethod
    def _read_clock(db):
        import math
        row = db.execute("SELECT observed FROM handshake_clock WHERE id=1").fetchone()
        if row is None or type(row[0]) not in (int, float) or not math.isfinite(row[0]):
            raise ConsensusError("DURABLE_STATE_INVALID")
        return row[0]

    def claim_handshake(self, nonce, timestamp):
        parsed = _parse_timestamp(timestamp)
        if parsed is None:
            return False
        digest = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
        with self._transaction() as db:
            now = time.time()
            previous = self._read_clock(db)
            if now < previous:
                return False
            db.execute("UPDATE handshake_clock SET observed=? WHERE id=1", (now,))
            offset = parsed.timestamp() - now
            window = self._handshake_window
            if abs(offset) > window:
                return False
            db.execute("DELETE FROM handshake_nonces WHERE expiry < ?", (now,))
            if db.execute("SELECT 1 FROM handshake_nonces WHERE digest=?",
                          (digest,)).fetchone():
                return False
            if db.execute("SELECT COUNT(*) FROM handshake_nonces").fetchone()[0] >= self._handshake_capacity:
                return False
            db.execute("INSERT INTO handshake_nonces VALUES(?, ?)",
                       (digest, now + max(window, window + offset) + 1e-6))
        return True
