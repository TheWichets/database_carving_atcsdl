"""
algos.py - Algorithms 1-4 of Wagner et al., "Carving database storage to detect and trace
security breaches", Digital Investigation 22 (2017) S127-S136, plus the index-based recovery
of overwritten records (section "Indexes").

  alg1_unattributed_deletes   Algorithm 1  deleted rows  vs  logged DELETEs
  alg2_unaccounted_inserts    Algorithm 2  active rows   vs  logged INSERTs
  alg3_updates                Algorithm 3  leftovers of 1+2 vs logged UPDATEs
  partial_deleted_from_index  index pointers -> partial deleted records  (3, ?)
  alg4_unattributed_index_pages  Algorithm 4  cached index pages vs logged SELECTs
"""
from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from typing import Dict, List, Optional, Sequence

from oracle_blocks import (UNKNOWN, CarvedRow, IndexEntry, Schema, fmt_num)
from sqllog import EXPR, Statement, eval_cond, where_columns


def rowdict(values: Sequence, names: Sequence[str]) -> Dict[str, object]:
    return {n.upper(): v for n, v in zip(names, values)}


def values_equal(a, b) -> bool:
    """Equality where '?' (carved partial value) and <expr> (non-literal) match anything."""
    if a is UNKNOWN or b is UNKNOWN or a is EXPR or b is EXPR:
        return True
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, Decimal) or isinstance(b, Decimal):
        try:
            return Decimal(str(a)) == Decimal(str(b))
        except Exception:
            return False
    return str(a) == str(b)


def rows_equal(x: Sequence, y: Sequence) -> bool:
    return len(x) == len(y) and all(values_equal(a, b) for a, b in zip(x, y))


def of_kind(stmts: List[Statement], kind: str) -> List[Statement]:
    return [s for s in stmts if s.kind == kind and s.parsed]


# --------------------------------------------------------------------------- Algorithm 1
@dataclass
class Alg1Result:
    unattributed: List[CarvedRow] = field(default_factory=list)   # evidence of a hidden DELETE
    indeterminate: List[CarvedRow] = field(default_factory=list)  # a logged DELETE *might* explain it
    attributed: List[tuple] = field(default_factory=list)         # (row, [statements])


def alg1_unattributed_deletes(deleted_rows: List[CarvedRow], stmts: List[Statement],
                              names: Sequence[str]) -> Alg1Result:
    """Algorithm 1: a deleted row is explained if cond(d) holds for at least one logged DELETE d.
    Overlapping conditions can only cause false negatives, never false alarms (paper, section
    'Deleted records'): one unexplained row is enough to prove a missing log record."""
    res, deletes = Alg1Result(), of_kind(stmts, "DELETE")
    for row in deleted_rows:
        rd = rowdict(row.values, names)
        outcome = [(d, eval_cond(d.where, rd)) for d in deletes]
        hits = [d for d, r in outcome if r == "T"]
        if hits:
            res.attributed.append((row, hits))
        elif any(r == "U" for _, r in outcome):
            res.indeterminate.append(row)
        else:
            res.unattributed.append(row)
    return res


# --------------------------------------------------------------------------- Algorithm 2
@dataclass
class Alg2Result:
    unaccounted: List[CarvedRow] = field(default_factory=list)    # evidence of a hidden INSERT/UPDATE
    accounted: List[tuple] = field(default_factory=list)          # (row, statement | 'baseline')


def insert_values_by_column(st: Statement, names: Sequence[str]) -> List[object]:
    if st.columns:
        m = {c.upper(): v for c, v in zip(st.columns, st.values)}
        return [m.get(n.upper(), None) for n in names]
    vals = list(st.values) + [None] * (len(names) - len(st.values))
    return vals[:len(names)]


def alg2_unaccounted_inserts(active_rows: List[CarvedRow], stmts: List[Statement],
                             names: Sequence[str], baseline: Optional[List[list]] = None,
                             replay: bool = False) -> Alg2Result:
    """Algorithm 2: every active row must be created by a logged INSERT (each INSERT accounts
    for one row - multiset semantics). `baseline` = rows known to be legitimate before the log
    window (e.g. a snapshot taken before the incident).

    replay=True (extension, not in the paper): instead of only looking at INSERTs, replay the
    whole log in order on top of the baseline (INSERT adds, UPDATE changes, DELETE removes) and
    compare the resulting *expected* table with the carved active rows. This stops legitimately
    updated rows from being reported as hidden INSERTs."""
    expected = [(list(v), "baseline") for v in (baseline or [])]
    if replay:
        for s in stmts:
            if not s.parsed:
                continue
            if s.kind == "INSERT":
                expected.append((insert_values_by_column(s, names), s))
            elif s.kind == "UPDATE":
                expected = [((apply_set(v, names, s.set_map) if eval_cond(s.where, rowdict(v, names)) == "T" else v), src)
                            for v, src in expected]
            elif s.kind == "DELETE":
                expected = [(v, src) for v, src in expected if eval_cond(s.where, rowdict(v, names)) != "T"]
    else:
        expected = [(insert_values_by_column(s, names), s) for s in of_kind(stmts, "INSERT")] + expected
    res = Alg2Result()
    for row in active_rows:
        k = next((i for i, (v, _) in enumerate(expected) if rows_equal(row.values, v)), None)
        if k is None:
            res.unaccounted.append(row)
        else:
            res.accounted.append((row, expected.pop(k)[1]))
    return res


# --------------------------------------------------------------------------- Algorithm 3
@dataclass
class UpdateLink:
    deleted: CarvedRow
    inserted: Optional[CarvedRow]
    statement: Optional[Statement]
    changed: List[str]
    basis: str


@dataclass
class Alg3Result:
    logged_updates: List[UpdateLink] = field(default_factory=list)     # explained by log
    hidden_updates: List[UpdateLink] = field(default_factory=list)     # paired, not in log
    unpaired_deleted: List[CarvedRow] = field(default_factory=list)    # still a hidden DELETE
    unpaired_inserted: List[CarvedRow] = field(default_factory=list)   # still a hidden INSERT


def apply_set(values: Sequence, names: Sequence[str], set_map: Dict[str, object]) -> list:
    out = list(values)
    for c, v in set_map.items():
        if c.upper() in [n.upper() for n in names]:
            out[[n.upper() for n in names].index(c.upper())] = v     # EXPR stays a wildcard
    return out


def _changed(d: CarvedRow, i: CarvedRow, names: Sequence[str]) -> List[str]:
    return [n for n, a, b in zip(names, d.values, i.values)
            if a is not UNKNOWN and b is not UNKNOWN and not values_equal(a, b)]


def alg3_updates(unatt_deleted: List[CarvedRow], unacc_inserted: List[CarvedRow],
                 stmts: List[Statement], names: Sequence[str],
                 key_column: Optional[str] = None) -> Alg3Result:
    """Algorithm 3: an UPDATE = DELETE + INSERT.
       (a) deleted row d is explained if cond(u)(d)=T for a logged UPDATE u;
       (b) inserted row i is explained if i == APPLY(d, set(u)) for such a d.
    Leftovers are then paired heuristically (same key / same ROWID pointer) as a *hidden* UPDATE,
    exactly like (2,Desk)->(2,Monkey) in the paper's Fig. 4."""
    res = Alg3Result()
    dels, inss = list(unatt_deleted), list(unacc_inserted)
    dmark, imark = set(), set()
    for u in of_kind(stmts, "UPDATE"):
        for di, d in enumerate(dels):
            if di in dmark or eval_cond(u.where, rowdict(d.values, names)) != "T":
                continue
            applied = apply_set(d.values, names, u.set_map)
            ii = next((k for k, i in enumerate(inss) if k not in imark and rows_equal(i.values, applied)), None)
            dmark.add(di)
            if ii is not None:
                imark.add(ii)
            res.logged_updates.append(UpdateLink(d, inss[ii] if ii is not None else None, u,
                                                 list(u.set_map), "logged UPDATE"))
    left_d = [d for k, d in enumerate(dels) if k not in dmark]
    left_i = [i for k, i in enumerate(inss) if k not in imark]
    kidx = [n.upper() for n in names].index(key_column.upper()) if key_column else None
    used = set()
    for d in left_d:
        match, basis = None, ""
        for k, i in enumerate(left_i):
            if k in used:
                continue
            same_key = (kidx is not None and d.values[kidx] is not UNKNOWN and i.values[kidx] is not UNKNOWN
                        and values_equal(d.values[kidx], i.values[kidx]))
            same_ptr = d.slot is not None and d.pointer == i.pointer
            if same_key or same_ptr:
                match, basis = k, ("same key" if same_key else "") + (" + " if same_key and same_ptr else "") \
                    + ("same ROWID block/slot" if same_ptr else "")
                break
        if match is None:
            res.unpaired_deleted.append(d)
        else:
            used.add(match)
            res.hidden_updates.append(UpdateLink(d, left_i[match], None, _changed(d, left_i[match], names), basis))
    res.unpaired_inserted = [i for k, i in enumerate(left_i) if k not in used]
    return res


# --------------------------------------------------------------------------- index evidence
def partial_deleted_from_index(rows: List[CarvedRow], entries: List[IndexEntry], schema: Schema) -> List[CarvedRow]:
    """Paper, section 'Indexes': deleted index entries live much longer than deleted rows. The
    ROWID stored in an index entry says which table slot the key belonged to. If the key
    differs from what the *current* row at that slot holds (or the slot holds no live row),
    the entry is a trace of an older/overwritten row -> partial deleted record, e.g. (3,?)."""
    names = schema.names
    active = {r.pointer: r for r in rows if r.status == "active"}
    gone = {}
    for r in rows:
        if r.status in ("deleted", "unallocated"):
            gone.setdefault(r.block_no, []).append(r)
    by_ptr: Dict[tuple, Dict[str, List[IndexEntry]]] = {}
    for e in entries:
        by_ptr.setdefault(e.pointer, {}).setdefault(e.index, []).append(e)
    out: List[CarvedRow] = []
    for ptr, per_idx in by_ptr.items():
        cur = active.get(ptr)
        vals, evidence, stale_any = [UNKNOWN] * len(names), [], False
        for idx in schema.indexes:
            ents = per_idx.get(idx.name, [])
            cidx = [schema.col_index(c) for c in idx.columns]
            cur_key = [cur.values[c] for c in cidx] if cur else None
            stale = [e for e in ents if cur_key is None or not all(values_equal(a, b) and a is not None
                                                                   for a, b in zip(e.keys, cur_key))]
            live = [e for e in ents if e not in stale]
            if stale:
                stale_any = True
                for c, v in zip(cidx, stale[0].keys):
                    vals[c] = v
                evidence.append(f"{idx.name}: {len(stale)} stale entr{'y' if len(stale)==1 else 'ies'}")
            elif live and cur is not None:
                for c, v in zip(cidx, live[0].keys):              # key unchanged => old value == current
                    vals[c] = v
        if not stale_any:
            continue
            if known and any(
                (g.slot is None or g.slot == ptr[1])
                and all(values_equal(vals[i], g.values[i]) for i in known)
                for g in gone.get(ptr[0], [])
            ):
                continue                                              # the full deleted row was already carved
        out.append(CarvedRow(ptr_file(entries), ptr[0], ptr[1], 0, "partial", vals, source="index",
                             note="; ".join(evidence) + (" (slot holds a different live row)" if cur else
                                                         " (slot holds no live row)")))
    return sorted(out, key=lambda r: (r.block_no, r.slot))


def ptr_file(entries):
    return entries[0].ptr_file if entries else 0


# --------------------------------------------------------------------------- Algorithm 4
@dataclass
class IndexPage:
    index: str
    block_no: int
    entries: List[IndexEntry]
    mem_offset: Optional[int] = None

    @property
    def min_max(self):
        ks = [e.keys[0] for e in self.entries if e.keys and e.keys[0] is not None]
        if not ks:
            return None, None
        try:
            return min(ks), max(ks)
        except TypeError:
            return min(map(str, ks)), max(map(str, ks))


def alg4_unattributed_index_pages(pages: List[IndexPage], stmts: List[Statement],
                                  schema: Schema):
    """Algorithm 4: a cached index page is explained if some entry r on the page satisfies
    cond(q) of a logged SELECT q. Predicates on columns not stored in the index evaluate to 'U'
    and count as *possible* explanation (we do not know which rows of the table were fetched)."""
    selects = of_kind(stmts, "SELECT")
    unatt, att = [], []
    idx_cols = {i.name: [c.upper() for c in i.columns] for i in schema.indexes}
    for pg in pages:
        cols = idx_cols[pg.index]
        explained = []
        for q in selects:
            for e in pg.entries:
                row = {c: k for c, k in zip(cols, e.keys)}
                if eval_cond(q.where, row) in ("T", "U") and (q.where is None or where_columns(q.where) & set(cols)):
                    explained.append(q)
                    break
        (att if explained else unatt).append((pg, explained))
    return unatt, att


def show(v) -> str:
    if v is UNKNOWN: return "?"
    if v is None: return "NULL"
    if isinstance(v, Decimal): return fmt_num(v)
    return str(v)
