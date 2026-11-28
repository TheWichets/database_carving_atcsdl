"""
sqllog.py - minimal SQL parser + three-valued condition evaluator for audit-log statements.

The algorithms of Wagner et al. (2017) only need cond(q) (the WHERE clause), set(u) and the
INSERT values of logged statements, so only that subset of SQL is parsed. Anything that
cannot be parsed becomes an 'unsupported' node and evaluates to 'U' (unknown), which makes
the algorithms report it as *indeterminate* instead of silently attributing a row to it.

Condition results: 'T' (row satisfies), 'F' (does not), 'U' (cannot be decided, e.g. the
row is a partial record with '?' columns or the predicate uses a bind variable / function).
"""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Dict, List, Optional

from oracle_blocks import UNKNOWN


class _Expr:
    """Non-literal expression (bind variable, function call, arithmetic) - acts as wildcard."""
    def __repr__(self): return "<expr>"
EXPR = _Expr()


class ParseError(Exception):
    pass


TOKEN_RE = re.compile(r"""\s*(?:
    (?P<str>'(?:[^']|'')*')
  | (?P<qid>"[^"]*")
  | (?P<num>\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)
  | (?P<id>[A-Za-z_][A-Za-z0-9_$#]*)
  | (?P<op><=|>=|<>|!=|\^=|=|<|>)
  | (?P<punc>[(),.*;:+\-/|])
)""", re.X)


def tokenize(s: str):
    pos, out = 0, []
    s = s.rstrip()
    while pos < len(s):
        m = TOKEN_RE.match(s, pos)
        if not m or m.end() == pos:
            raise ParseError(f"cannot tokenize near: {s[pos:pos+20]!r}")
        pos = m.end()
        kind = m.lastgroup
        val = m.group(kind)
        out.append((kind, val))
    return out


@dataclass
class Statement:
    kind: str                       # SELECT | INSERT | UPDATE | DELETE | OTHER
    raw: str
    table: Optional[str] = None
    where: object = None            # AST or None
    set_map: Dict[str, object] = field(default_factory=dict)
    columns: List[str] = field(default_factory=list)
    values: List[object] = field(default_factory=list)
    parsed: bool = True
    note: str = ""
    meta: Dict[str, str] = field(default_factory=dict)


class _P:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self, k=0):
        return self.t[self.i + k] if self.i + k < len(self.t) else ("eof", "")

    def next(self):
        tok = self.peek()
        self.i += 1
        return tok

    def is_kw(self, *w, k=0):
        kind, v = self.peek(k)
        return kind == "id" and v.upper() in w

    def accept_kw(self, *w):
        if self.is_kw(*w):
            self.i += 1
            return True
        return False

    def accept_punc(self, p):
        if self.peek() == ("punc", p):
            self.i += 1
            return True
        return False

    def expect_punc(self, p):
        if not self.accept_punc(p):
            raise ParseError(f"expected {p!r}, got {self.peek()[1]!r}")

    def ident(self) -> str:
        kind, v = self.next()
        if kind not in ("id", "qid"):
            raise ParseError(f"identifier expected, got {v!r}")
        name = v.strip('"').upper()
        while self.peek() == ("punc", ".") and self.peek(1)[0] in ("id", "qid"):
            self.i += 1
            name = self.next()[1].strip('"').upper()          # keep last component
        return name

    def skip_parens(self):
        depth = 0
        while True:
            kind, v = self.next()
            if kind == "eof":
                raise ParseError("unbalanced parentheses")
            if (kind, v) == ("punc", "("): depth += 1
            if (kind, v) == ("punc", ")"):
                depth -= 1
                if depth == 0:
                    return

    def literal(self):
        kind, v = self.peek()
        if kind == "str":
            self.i += 1
            val = v[1:-1].replace("''", "'")
            return val
        if kind == "num":
            self.i += 1
            return Decimal(v)
        if (kind, v) == ("punc", "-") and self.peek(1)[0] == "num":
            self.i += 2
            return -Decimal(self.t[self.i - 1][1])
        if kind == "id" and v.upper() == "NULL":
            self.i += 1
            return None
        if (kind, v) == ("punc", ":"):
            self.i += 2                                          # bind variable :1 / :name
            return EXPR
        if kind == "id":
            self.i += 1
            if self.peek() == ("punc", "("):
                self.skip_parens()                               # TO_DATE(...), SYSDATE(...) ...
            elif v.upper() == "DATE" and self.peek()[0] == "str":
                self.i += 1
            return EXPR
        raise ParseError(f"literal expected, got {v!r}")

    # ---- conditions
    def cond(self):
        node = self.and_()
        while self.accept_kw("OR"):
            node = ("or", node, self.and_())
        return node

    def and_(self):
        node = self.not_()
        while self.accept_kw("AND"):
            node = ("and", node, self.not_())
        return node

    def not_(self):
        if self.accept_kw("NOT"):
            return ("not", self.not_())
        return self.primary()

    def primary(self):
        if self.peek() == ("punc", "("):
            self.i += 1
            node = self.cond()
            self.expect_punc(")")
            return node
        return self.predicate()

    def operand(self):
        kind, _ = self.peek()
        if kind in ("id", "qid") and not self.is_kw("NULL") and self.peek(1) != ("punc", "("):
            if kind == "id" and self.peek(1) in (("punc", ":"),):
                pass
            return ("col", self.ident())
        return ("lit", self.literal())

    def predicate(self):
        left = self.operand()
        neg = self.accept_kw("NOT")
        if self.accept_kw("LIKE"):
            pat = self.literal()
            if self.accept_kw("ESCAPE"):
                self.literal()
            return ("like", left, pat, neg)
        if self.accept_kw("IN"):
            self.expect_punc("(")
            vals = [self.literal()]
            while self.accept_punc(","):
                vals.append(self.literal())
            self.expect_punc(")")
            return ("in", left, vals, neg)
        if self.accept_kw("BETWEEN"):
            a = self.literal()
            if not self.accept_kw("AND"):
                raise ParseError("BETWEEN without AND")
            return ("between", left, a, self.literal(), neg)
        if self.accept_kw("IS"):
            n2 = self.accept_kw("NOT")
            if not self.accept_kw("NULL"):
                raise ParseError("IS without NULL")
            return ("isnull", left, n2)
        kind, op = self.peek()
        if kind == "op":
            self.i += 1
            right = self.operand()
            return ("cmp", left, {"!=": "<>", "^=": "<>"}.get(op, op), right)
        raise ParseError(f"predicate expected near {self.peek()[1]!r}")


def _parse_where(p: _P, stop_kw=("ORDER", "GROUP", "HAVING", "FETCH", "UNION", "FOR", "CONNECT")):
    start = p.i
    try:
        node = p.cond()
        if p.peek()[0] != "eof" and not p.is_kw(*stop_kw) and p.peek() != ("punc", ";"):
            raise ParseError("trailing tokens in WHERE")
        return node
    except ParseError as e:
        # swallow to the end of the where clause
        while p.peek()[0] != "eof" and not p.is_kw(*stop_kw):
            p.i += 1
        return ("unsupported", str(e))


def parse_statement(sql: str) -> Statement:
    raw = sql.strip()
    s = raw.rstrip(";").strip()
    st = Statement("OTHER", raw, parsed=False)
    if not s:
        return st
    try:
        p = _P(tokenize(s))
        if p.accept_kw("DELETE"):
            p.accept_kw("FROM")
            st.kind, st.table = "DELETE", p.ident()
            if p.peek()[0] == "id" and not p.is_kw("WHERE"):
                p.i += 1                                         # table alias
            if p.accept_kw("WHERE"):
                st.where = _parse_where(p)
            st.parsed = True
        elif p.accept_kw("UPDATE"):
            st.kind, st.table = "UPDATE", p.ident()
            if p.peek()[0] == "id" and not p.is_kw("SET"):
                p.i += 1
            if not p.accept_kw("SET"):
                raise ParseError("SET expected")
            while True:
                col = p.ident()
                kind, op = p.next()
                if op != "=":
                    raise ParseError("= expected in SET")
                val = p.literal()
                # expression such as  LUONG * 1.1  -> wildcard
                while p.peek()[0] in ("punc", "num") and p.peek() not in (("punc", ","), ("punc", ";")) \
                        and not p.is_kw("WHERE"):
                    p.i += 1
                    val = EXPR
                st.set_map[col] = val
                if not p.accept_punc(","):
                    break
            if p.accept_kw("WHERE"):
                st.where = _parse_where(p)
            st.parsed = True
        elif p.accept_kw("INSERT"):
            if not p.accept_kw("INTO"):
                raise ParseError("INTO expected")
            st.kind, st.table = "INSERT", p.ident()
            if p.accept_punc("("):
                st.columns.append(p.ident())
                while p.accept_punc(","):
                    st.columns.append(p.ident())
                p.expect_punc(")")
            if not p.accept_kw("VALUES"):
                raise ParseError("INSERT ... SELECT not supported")
            p.expect_punc("(")
            st.values.append(p.literal())
            while p.accept_punc(","):
                st.values.append(p.literal())
            p.expect_punc(")")
            st.parsed = True
        elif p.is_kw("SELECT", "WITH"):
            st.kind = "SELECT"
            depth = 0
            while p.peek()[0] != "eof":                          # find top-level FROM
                if p.peek() == ("punc", "("): depth += 1
                elif p.peek() == ("punc", ")"): depth -= 1
                elif depth == 0 and p.is_kw("FROM"):
                    break
                p.i += 1
            if not p.accept_kw("FROM"):
                raise ParseError("no FROM")
            st.table = p.ident()
            if p.peek() == ("punc", ",") or p.is_kw("JOIN", "INNER", "LEFT", "RIGHT"):
                st.note = "multi-table SELECT: only first table considered"
                while p.peek()[0] != "eof" and not p.is_kw("WHERE"):
                    p.i += 1
            elif p.peek()[0] == "id" and not p.is_kw("WHERE", "ORDER", "GROUP", "FETCH", "FOR", "UNION"):
                p.i += 1                                         # alias
            if p.accept_kw("WHERE"):
                st.where = _parse_where(p)
            st.parsed = True
    except ParseError as e:
        st.parsed, st.note = False, str(e)
    return st


# --------------------------------------------------------------------------- evaluation
def _num(x):
    if isinstance(x, Decimal):
        return x
    try:
        return Decimal(str(x).strip())
    except (InvalidOperation, ValueError):
        return None


def _cmp_vals(a, b):
    """Return -1/0/1 or None if not comparable."""
    if isinstance(a, Decimal) or isinstance(b, Decimal):
        x, y = _num(a), _num(b)
        if x is None or y is None:
            return None
        return (x > y) - (x < y)
    return (str(a) > str(b)) - (str(a) < str(b))


def _operand_value(node, row: Dict[str, object]):
    if node[0] == "lit":
        return node[1]
    return row.get(node[1], EXPR)          # column not in row -> cannot decide


def _like(val: str, pat: str) -> bool:
    rx = "".join(".*" if c == "%" else "." if c == "_" else re.escape(c) for c in pat)
    return re.fullmatch(rx, val, re.S) is not None


def eval_cond(node, row: Dict[str, object]) -> str:
    """Three-valued evaluation. `row` maps UPPER column name -> value (UNKNOWN allowed)."""
    if node is None:
        return "T"
    k = node[0]
    if k == "unsupported":
        return "U"
    if k == "and":
        r = [eval_cond(node[1], row), eval_cond(node[2], row)]
        return "F" if "F" in r else ("U" if "U" in r else "T")
    if k == "or":
        r = [eval_cond(node[1], row), eval_cond(node[2], row)]
        return "T" if "T" in r else ("U" if "U" in r else "F")
    if k == "not":
        r = eval_cond(node[1], row)
        return {"T": "F", "F": "T", "U": "U"}[r]
    if k == "cmp":
        a, b = _operand_value(node[1], row), _operand_value(node[3], row)
    elif k in ("like", "in", "between", "isnull"):
        a = _operand_value(node[1], row)
        b = None
    else:
        return "U"
    if a is UNKNOWN or a is EXPR:
        return "U"
    neg = False
    if k == "cmp":
        if b is UNKNOWN or b is EXPR:
            return "U"
        if a is None or b is None:
            return "F"
        c = _cmp_vals(a, b)
        if c is None:
            return "U"
        res = {"=": c == 0, "<>": c != 0, "<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0}[node[2]]
    elif k == "like":
        neg, pat = node[3], node[2]
        if pat is EXPR:
            return "U"
        if a is None:
            return "F"
        res = _like(str(a), str(pat)) ^ neg
    elif k == "in":
        neg = node[3]
        if any(v is EXPR for v in node[2]):
            return "U"
        if a is None:
            return "F"
        res = any(_cmp_vals(a, v) == 0 for v in node[2] if v is not None) ^ neg
    elif k == "between":
        neg = node[4]
        if node[2] is EXPR or node[3] is EXPR:
            return "U"
        if a is None:
            return "F"
        lo, hi = _cmp_vals(a, node[2]), _cmp_vals(a, node[3])
        if lo is None or hi is None:
            return "U"
        res = (lo >= 0 and hi <= 0) ^ neg
    else:  # isnull
        res = (a is None) ^ node[2]
    return "T" if res else "F"


def where_columns(node) -> set:
    """Columns referenced by a condition (used to see which index could serve a query)."""
    if node is None or node[0] == "unsupported":
        return set()
    if node[0] in ("and", "or"):
        return where_columns(node[1]) | where_columns(node[2])
    if node[0] == "not":
        return where_columns(node[1])
    out = set()
    for part in node[1:]:
        if isinstance(part, tuple) and len(part) == 2 and part[0] == "col":
            out.add(part[1])
    return out


# --------------------------------------------------------------------------- loading
def split_statements(text: str) -> List[str]:
    out, cur, inq = [], [], False
    for ch in text:
        if ch == "'":
            inq = not inq
        if ch == ";" and not inq:
            out.append("".join(cur)); cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return [s.strip() for s in out if s.strip()]


def load_audit_log(path: str, table: Optional[str] = None):
    """Load a DBA_AUDIT_TRAIL export (CSV with a SQL_TEXT column) or a plain .sql/.txt file.
    Failed statements (RETURNCODE != 0) changed nothing in storage and are skipped.
    Returns (statements, info_dict)."""
    p = Path(path)
    info = {"total": 0, "skipped_failed": 0, "unparsed": [], "other_tables": 0}
    stmts: List[Statement] = []
    if p.suffix.lower() in (".csv", ".tsv"):
        with open(p, newline="", encoding="utf-8-sig") as f:
            rd = csv.DictReader(f, delimiter="\t" if p.suffix.lower() == ".tsv" else ",")
            fields = {k.strip().lower(): k for k in (rd.fieldnames or [])}
            col = next((fields[k] for k in ("sql_text", "sqltext", "sql") if k in fields), None)
            if not col:
                raise SystemExit("audit log CSV needs a SQL_TEXT column")
            rc = fields.get("returncode")
            for row in rd:
                info["total"] += 1
                if rc and str(row.get(rc, "0")).strip() not in ("", "0"):
                    info["skipped_failed"] += 1
                    continue
                st = parse_statement(row[col] or "")
                st.meta = {k: row[v] for k, v in fields.items() if k != "sql_text" and v in row}
                stmts.append(st)
    else:
        for s in split_statements(p.read_text(encoding="utf-8-sig")):
            info["total"] += 1
            stmts.append(parse_statement(s))
    kept = []
    for st in stmts:
        if st.kind == "OTHER" or not st.parsed:
            if st.raw.strip():
                info["unparsed"].append(st.raw.strip()[:120])
            continue
        if table and st.table and st.table.upper() != table.upper():
            info["other_tables"] += 1
            continue
        kept.append(st)
    return kept, info
