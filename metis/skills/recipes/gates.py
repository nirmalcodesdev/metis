"""Safe, machine-checkable gate expressions (METIS_MASTER_PLAN section 4.6, law 7).

A gate is satisfied by state, never by prose: "No gate may be satisfiable by
prose. If the runtime can't evaluate it, it isn't a gate." This module parses
and evaluates the small expression language recipes use, with no ``eval``:

    sinks.count >= 1 and situation.matched >= 1
    encoding_profile.complete == true
    profile['<'] == 'raw' or waf_status == 403
    proof_artifact != null
    binding != null and second_order.answered == true
    'alias_route' in probes.sent
    not (rate_limit.observed and responses.identical)

Identifiers resolve against a flat state mapping (dotted paths index nested
dicts; ``name['key']`` subscripts too). Unknown identifiers evaluate to
``null`` so a gate can test ``x == null`` without the evaluator lying.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


class GateSyntaxError(ValueError):
    """Raised when a gate expression cannot be parsed - lint fails the recipe."""


_TOKEN_RE = re.compile(
    r"""
    \s*(?:
        (?P<number>\d+(?:\.\d+)?)
      | (?P<string>'[^']*'|"[^"]*")
      | (?P<op>==|!=|>=|<=|>|<|\+|-|\*|/|\(|\)|\[|\]|,|\.)
      | (?P<name>[A-Za-z_][A-Za-z0-9_]*)
    )
    """,
    re.VERBOSE,
)

_KEYWORDS = {"and", "or", "not", "in", "null", "true", "false"}

Evaluator = Callable[[dict[str, Any]], Any]


@dataclass(frozen=True)
class _Tok:
    kind: str  # number | string | op | name | keyword
    value: Any


def _tokenize(text: str) -> list[_Tok]:
    tokens: list[_Tok] = []
    pos = 0
    while pos < len(text):
        match = _TOKEN_RE.match(text, pos)
        if match is None:
            rest = text[pos:].strip()
            if not rest:
                break
            raise GateSyntaxError(f"Unexpected token near: {rest[:24]!r}")
        pos = match.end()
        if match.group("number") is not None:
            raw = match.group("number")
            tokens.append(_Tok("number", float(raw) if "." in raw else int(raw)))
        elif match.group("string") is not None:
            tokens.append(_Tok("string", match.group("string")[1:-1]))
        elif match.group("op") is not None:
            tokens.append(_Tok("op", match.group("op")))
        else:
            name = match.group("name")
            tokens.append(_Tok("keyword" if name in _KEYWORDS else "name", name))
    return tokens


def _const(value: Any) -> Evaluator:
    def evaluate(_state: dict[str, Any]) -> Any:
        return value

    return evaluate


# --------------------------------------------------------------- combinators


def _and_op(left: Evaluator, right: Evaluator) -> Evaluator:
    def evaluate(state: dict[str, Any]) -> bool:
        return bool(left(state)) and bool(right(state))

    return evaluate


def _or_op(left: Evaluator, right: Evaluator) -> Evaluator:
    def evaluate(state: dict[str, Any]) -> bool:
        return bool(left(state)) or bool(right(state))

    return evaluate


def _compare_op(left: Evaluator, op: str, right: Evaluator) -> Evaluator:
    def evaluate(state: dict[str, Any]) -> bool:
        return _compare(left(state), op, right(state))

    return evaluate


def _arith_op(left: Evaluator, op: str, right: Evaluator) -> Evaluator:
    def evaluate(state: dict[str, Any]) -> Any:
        return _arith(left(state), op, right(state))

    return evaluate


def _index_op(value: Evaluator, key: Any) -> Evaluator:
    def evaluate(state: dict[str, Any]) -> Any:
        return _index(value(state), key)

    return evaluate


class _Parser:
    """Recursive-descent parser producing closure-based evaluators."""

    def __init__(self, tokens: list[_Tok]) -> None:
        self._tokens = tokens
        self._pos = 0

    def _peek(self) -> _Tok | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _next(self) -> _Tok:
        tok = self._peek()
        if tok is None:
            raise GateSyntaxError("Unexpected end of gate expression")
        self._pos += 1
        return tok

    def _at_op(self, *ops: str) -> bool:
        tok = self._peek()
        return tok is not None and tok.kind == "op" and tok.value in ops

    def _at_keyword(self, word: str) -> bool:
        tok = self._peek()
        return tok is not None and tok.kind == "keyword" and tok.value == word

    def parse(self) -> Evaluator:
        tree = self._or()
        trailing = self._peek()
        if trailing is not None:
            raise GateSyntaxError(f"Unexpected trailing token {trailing.value!r}")
        return tree

    def _or(self) -> Evaluator:
        left = self._and()
        while self._at_keyword("or"):
            self._next()
            left = _or_op(left, self._and())
        return left

    def _and(self) -> Evaluator:
        left = self._not()
        while self._at_keyword("and"):
            self._next()
            left = _and_op(left, self._not())
        return left

    def _not(self) -> Evaluator:
        if self._at_keyword("not"):
            self._next()
            inner = self._not()

            def evaluate(state: dict[str, Any]) -> bool:
                return not bool(inner(state))

            return evaluate
        return self._comparison()

    def _comparison(self) -> Evaluator:
        left = self._additive()
        if self._at_keyword("in"):
            self._next()
            right = self._additive()

            def evaluate_in(state: dict[str, Any]) -> bool:
                return _in(left(state), right(state))

            return evaluate_in
        next_tok = self._tokens[self._pos + 1] if len(self._tokens) > self._pos + 1 else None
        if (
            self._at_keyword("not")
            and next_tok is not None
            and next_tok.kind == "keyword"
            and next_tok.value == "in"
        ):
            self._next()
            self._next()
            right = self._additive()

            def evaluate_not_in(state: dict[str, Any]) -> bool:
                return not _in(left(state), right(state))

            return evaluate_not_in
        if self._at_op("==", "!=", ">=", "<=", ">", "<"):
            op = self._next().value
            return _compare_op(left, op, self._additive())
        return left

    def _additive(self) -> Evaluator:
        left = self._multiplicative()
        while self._at_op("+", "-"):
            op = self._next().value
            left = _arith_op(left, op, self._multiplicative())
        return left

    def _multiplicative(self) -> Evaluator:
        left = self._unary()
        while self._at_op("*", "/"):
            op = self._next().value
            left = _arith_op(left, op, self._unary())
        return left

    def _unary(self) -> Evaluator:
        if self._at_op("-"):
            self._next()
            inner = self._unary()

            def evaluate_neg(state: dict[str, Any]) -> float:
                return -_num(inner(state))

            return evaluate_neg
        return self._postfix()

    def _postfix(self) -> Evaluator:
        value = self._atom()
        while True:
            if self._at_op("."):
                self._next()
                tok = self._next()
                if tok.kind != "name":
                    raise GateSyntaxError("Expected attribute name after '.'")
                value = _index_op(value, tok.value)
            elif self._at_op("["):
                self._next()
                tok = self._next()
                if tok.kind not in {"string", "number"}:
                    raise GateSyntaxError("Subscript must be a string or number literal")
                self._expect_close("]")
                value = _index_op(value, tok.value)
            else:
                return value

    def _expect_close(self, op: str) -> None:
        tok = self._peek()
        if tok is None or tok.kind != "op" or tok.value != op:
            raise GateSyntaxError(f"Expected {op!r}")
        self._pos += 1

    def _atom(self) -> Evaluator:  # noqa: PLR0911
        tok = self._peek()
        if tok is None:
            raise GateSyntaxError("Unexpected end of gate expression")
        if tok.kind == "number":
            self._next()
            number_value: Any = tok.value
            return lambda _s: number_value
        if tok.kind == "string":
            self._next()
            string_value: Any = tok.value
            return lambda _s: string_value
        if tok.kind == "keyword":
            self._next()
            if tok.value == "null":
                return _const(None)
            if tok.value == "true":
                return _const(value=True)
            if tok.value == "false":
                return _const(value=False)
            raise GateSyntaxError(f"Unexpected keyword {tok.value!r}")
        if tok.kind == "name":
            self._next()
            name = tok.value
            return lambda s: s.get(name)
        if tok.kind == "op" and tok.value == "(":
            self._next()
            inner = self._or()
            self._expect_close(")")
            return inner
        raise GateSyntaxError(f"Unexpected token {tok.value!r}")


def _index(value: Any, key: Any) -> Any:
    if isinstance(value, dict):
        return value.get(key) if isinstance(key, str) else None
    if isinstance(value, (list, tuple)) and isinstance(key, int):
        try:
            return value[key]
        except IndexError:
            return None
    return None


def _in(needle: Any, haystack: Any) -> bool:
    if isinstance(haystack, str):
        return isinstance(needle, str) and needle in haystack
    if isinstance(haystack, (list, tuple, set, frozenset)):
        return needle in haystack
    if isinstance(haystack, dict):
        return isinstance(needle, str) and needle in haystack
    return False


def _num(value: Any) -> float:
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        return float(value)
    raise GateSyntaxError(f"Arithmetic on non-number {value!r}")


def _arith(left: Any, op: str, right: Any) -> Any:
    if op == "+" and (isinstance(left, str) or isinstance(right, str)):
        return f"{left}{right}"
    lhs = _num(left)
    rhs = _num(right)
    if op == "+":
        return lhs + rhs
    if op == "-":
        return lhs - rhs
    if op == "*":
        return lhs * rhs
    if rhs == 0:
        raise GateSyntaxError("Division by zero in gate expression")
    return lhs / rhs


def _compare(left: Any, op: str, right: Any) -> bool:  # noqa: PLR0911
    if op == "==":
        return bool(left == right)
    if op == "!=":
        return bool(left != right)
    if left is None or right is None:
        return False
    if isinstance(left, bool) or isinstance(right, bool):
        return False
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        lhs: Any = float(left)
        rhs: Any = float(right)
    elif isinstance(left, str) and isinstance(right, str):
        lhs = left
        rhs = right
    else:
        return False
    if op == ">":
        return bool(lhs > rhs)
    if op == "<":
        return bool(lhs < rhs)
    if op == ">=":
        return bool(lhs >= rhs)
    if op == "<=":
        return bool(lhs <= rhs)
    return False


def parse_gate(expression: str) -> Evaluator:
    """Parse a gate expression into an evaluator callable."""
    tokens = _tokenize(expression)
    if not tokens:
        raise GateSyntaxError("Empty gate expression")
    return _Parser(tokens).parse()


def evaluate_gate(expression: str, state: dict[str, Any]) -> bool:
    """Parse and evaluate a gate expression against runtime state."""
    return bool(parse_gate(expression)(state))


def describe_variables(expression: str) -> list[str]:
    """Root identifiers referenced by a gate - used by lint and slicing.

    Only roots are described: ``sinks.count`` contributes ``sinks``, not
    ``count`` - nested observation keys are free-form, roots are declared.
    """
    tokens = _tokenize(expression)
    names: list[str] = []
    prev: _Tok | None = None
    for tok in tokens:
        if tok.kind == "name":
            is_root = not (prev is not None and prev.kind == "op" and prev.value in {".", "["})
            if is_root and tok.value not in names:
                names.append(tok.value)
        prev = tok
    return names
