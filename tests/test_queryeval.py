"""The test evaluators themselves: precedence, case and whole-value matching."""

from __future__ import annotations

import pytest

from tests.queryeval import lucene, spl


@pytest.mark.parametrize(
    ("query", "event", "expected"),
    [
        ("a:1 AND b:2", {"a": "1", "b": "2"}, True),
        ("a:1 AND b:2", {"a": "1"}, False),
        ("a:x", {"a": "X"}, False),
        (r"a:x\-y\/z", {"a": "x-y/z"}, True),
        ("a:1 OR b:2 AND c:3", {"a": "1"}, True),
        ("a:1 AND (NOT b:2)", {"a": "1", "b": "3"}, True),
        ("a:1 AND (NOT b:2)", {"a": "1", "b": "2"}, False),
        ("a:/bc/", {"a": "abcd"}, False),
        ("a:/.*bc.*/", {"a": "ab\nbcd"}, True),
        (r"a:/.*\/[xX]/", {"a": "q/X"}, True),
    ],
)
def test_lucene(query: str, event: dict[str, str], expected: bool) -> None:
    assert lucene(query)(event) is expected


@pytest.mark.parametrize(
    ("query", "event", "expected"),
    [
        ("a=1 b=2", {"a": "1", "b": "2"}, True),
        # OR binds tighter than the implicit AND: (a=1 OR b=2) c=3.
        ("a=1 OR b=2 c=3", {"a": "1"}, False),
        ("a=1 OR b=2 c=3", {"b": "2", "c": "3"}, True),
        ('a="*\\\\X.exe"', {"a": "c:\\x.EXE"}, True),
        ('a IN ("x", "y*")', {"a": "yes"}, True),
        ('a IN ("x", "y*")', {"a": "xy"}, False),
        ('a=1 NOT (b="x" OR b="y")', {"a": "1", "b": "y"}, False),
        ('a=1 NOT (b="x" OR b="y")', {"a": "1"}, True),
        ("a=1\n\n| stats count", {"a": "1"}, True),
    ],
)
def test_spl(query: str, event: dict[str, str], expected: bool) -> None:
    assert spl(query)(event) is expected


@pytest.mark.parametrize("query", ["a:1 AND", "(a:1", "a:1 b:2", "a:b*", "a:1 AND OR", "??"])
def test_lucene_refuses_what_it_does_not_know(query: str) -> None:
    with pytest.raises((ValueError, IndexError)):
        lucene(query)


@pytest.mark.parametrize("query", ["a=1 OR", "(a=1", "a", "a=1 )"])
def test_spl_refuses_what_it_does_not_know(query: str) -> None:
    with pytest.raises((ValueError, IndexError)):
        spl(query)
