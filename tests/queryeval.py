"""Small evaluators for the subset of Lucene and SPL that the converted queries use, so that tests
can run a query against synthetic events. They follow the documented semantics that matter here:

- Lucene (Elasticsearch `query_string` on keyword fields): terms and regular expressions are
  case-sensitive, and a regular expression must match the whole value.
- SPL `search`: values are case-insensitive with `*` as wildcard, and the order of evaluation is
  NOT, then OR, then the implicit AND.

They are test tools, not proof: only a run in the lab shows what the products do."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping

Event = Mapping[str, str]
Match = Callable[[Event], bool]

_LUCENE = re.compile(
    r"\s*(?:(?P<op>AND\b|OR\b|NOT\b|\(|\))"
    r"|(?P<field>[\w.]+):(?:/(?P<regex>(?:\\.|[^/\\])*)/|(?P<term>(?:\\.|[^\s()\\])+)))"
)
_SPL = re.compile(
    r'\s*(?:(?P<op>OR\b|NOT\b|\(|\))|(?P<field>\w+)(?:=(?P<value>"(?:\\.|[^"\\])*"|[^\s()"]+)'
    r'|\s+IN\s+\((?P<values>(?:"(?:\\.|[^"\\])*"|[^()"])*)\)))'
)


def _tokens(pattern: re.Pattern[str], query: str) -> list[re.Match[str]]:
    found, position = [], 0
    query = query.strip()
    while position < len(query):
        token = pattern.match(query, position)
        if token is None:
            raise ValueError(f"cannot read the query at: {query[position : position + 40]!r}")
        found.append(token)
        position = token.end()
    return found


class _Parser:
    def __init__(self, tokens: list[re.Match[str]], leaf: Callable[[re.Match[str]], Match]) -> None:
        self.tokens, self.leaf, self.at = tokens, leaf, 0

    def op(self) -> str | None:
        return self.tokens[self.at]["op"] if self.at < len(self.tokens) else ")"

    def take(self, op: str) -> bool:
        if self.at < len(self.tokens) and self.op() == op:
            self.at += 1
            return True
        return False

    def unary(self, group: Callable[[], Match]) -> Match:
        if self.take("NOT"):
            inner = self.unary(group)
            return lambda event: not inner(event)
        if self.take("("):
            inner = group()
            if not self.take(")"):
                raise ValueError("missing )")
            return inner
        token = self.tokens[self.at]
        if token["op"]:
            raise ValueError(f"unexpected {token['op']}")
        self.at += 1
        return self.leaf(token)

    def done(self, result: Match) -> Match:
        if self.at != len(self.tokens):
            raise ValueError("trailing text")
        return result


def _all(parts: list[Match]) -> Match:
    return lambda event: all(part(event) for part in parts)


def _any(parts: list[Match]) -> Match:
    return lambda event: any(part(event) for part in parts)


def _lucene_leaf(token: re.Match[str]) -> Match:
    field = token["field"]
    if token["regex"] is not None:
        pattern = re.compile(token["regex"], re.DOTALL)
        return lambda event: field in event and pattern.fullmatch(event[field]) is not None
    if re.search(r"(?<!\\)[*?]", token["term"]):
        raise ValueError(f"unexpected wildcard in {field}")
    term = re.sub(r"\\(.)", r"\1", token["term"])
    return lambda event: event.get(field) == term


def lucene(query: str) -> Match:
    parser = _Parser(_tokens(_LUCENE, query), _lucene_leaf)

    def level(op: str, inner: Callable[[], Match], join: Callable[[list[Match]], Match]) -> Match:
        parts = [inner()]
        while parser.take(op):
            parts.append(inner())
        return join(parts)

    def either() -> Match:
        return level("OR", both, _any)

    def both() -> Match:
        return level("AND", lambda: parser.unary(either), _all)

    return parser.done(either())


def _spl_value(value: str) -> re.Pattern[str]:
    text = re.sub(r"\\(.)", r"\1", value[1:-1]) if value.startswith('"') else value
    return re.compile(
        ".*".join(re.escape(part) for part in text.split("*")), re.DOTALL | re.IGNORECASE
    )


def _spl_leaf(token: re.Match[str]) -> Match:
    field = token["field"]
    if token["value"] is not None:
        values = [token["value"]]
    else:
        values = re.findall(r'"(?:\\.|[^"\\])*"|[^\s,"]+', token["values"])
    patterns = [_spl_value(value) for value in values]
    return lambda event: field in event and any(p.fullmatch(event[field]) for p in patterns)


def spl(query: str) -> Match:
    """The search part of an SPL query (everything before the first pipe)."""
    parser = _Parser(_tokens(_SPL, query.partition("\n|")[0]), _spl_leaf)

    def either() -> Match:
        parts = [parser.unary(both)]
        while parser.take("OR"):
            parts.append(parser.unary(both))
        return _any(parts)

    def both() -> Match:
        parts = [either()]
        while parser.op() != ")":
            parts.append(either())
        return _all(parts)

    return parser.done(both())
