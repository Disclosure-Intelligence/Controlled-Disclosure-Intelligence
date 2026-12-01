"""Payload audit of a rendered notice (K3; review acceptance test OT06).

A renderer serializes the selected evidence and adds document metadata
(publisher = the sender, tracking, date, recipient reference, release
marking). It must not add evidence the view withholds. The audit is a
mutation test: every string value of every evidence level the view does not
release, and the vulnerability title (case data that is never released), is
replaced by a unique sentinel; the view is rendered from the mutated case,
and any sentinel in the document is a leak. Released levels keep their
values, so format vocabulary and released facts cannot cause false alarms.
"""
from __future__ import annotations

import copy
import json
from dataclasses import replace

from .model import Case, View


def _mutate(value, tag: str, counter: list):
    if isinstance(value, str):
        counter[0] += 1
        return f"§WITHHELD-{tag}-{counter[0]}§"
    if isinstance(value, dict):
        return {k: _mutate(v, tag, counter) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(_mutate(v, tag, counter) for v in value)
    return value


def withheld_case(case: Case, view: View) -> Case:
    """Copy of ``case`` in which every withheld level value is a sentinel."""
    counter = [0]
    units = {}
    for uid, unit in case.units.items():
        k = view.get(uid, 0)
        levels = tuple(level if i <= k else replace(level, value=_mutate(level.value, uid, counter))
                       for i, level in enumerate(unit.levels, start=1))
        units[uid] = replace(unit, levels=levels)
    mutated = copy.copy(case)
    mutated.units = units
    mutated.vulnerability = {**case.vulnerability, "title": "§WITHHELD-title§"}
    return mutated


def leaks(case: Case, view: View, fmt: str, recipient_id: str, marking: str | None = None) -> list:
    """Sentinels of withheld evidence that the renderer put into the document."""
    from .render import render
    text = json.dumps(render(withheld_case(case, view), view, fmt, recipient_id, marking), ensure_ascii=False)
    out, i = [], text.find("§WITHHELD-")
    while i >= 0:
        j = text.find("§", i + 1)
        out.append(text[i + 1:j])
        i = text.find("§WITHHELD-", j + 1)
    return sorted(set(out))
