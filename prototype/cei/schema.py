"""Sender-side validation against the official CSAF 2.0 and CycloneDX 1.6 JSON schemas (step 6).

The evaluation side has its own copy (consumer/schema.py) so that it does not
import from cei.

The CSAF schema references the FIRST CVSS schemas by URL. The demonstrator
never emits scores, so those references are resolved to permissive stubs.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator, Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7, DRAFT202012

SCHEMAS = Path(__file__).resolve().parent.parent / "schemas"


@lru_cache(maxsize=None)
def _csaf():
    schema = json.loads((SCHEMAS / "csaf_json_schema_2.0.json").read_text(encoding="utf-8"))
    stub = Resource.from_contents({"$schema": "https://json-schema.org/draft/2020-12/schema"},
                                  default_specification=DRAFT202012)
    registry = Registry().with_resources([(f"https://www.first.org/cvss/cvss-v{v}.json", stub)
                                          for v in ("2.0", "3.0", "3.1")])
    return Draft202012Validator(schema, registry=registry, format_checker=Draft202012Validator.FORMAT_CHECKER)


@lru_cache(maxsize=None)
def _cdx():
    def load(name):
        return json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
    bom = load("bom-1.6.schema.json")
    registry = Registry().with_resources([
        ("spdx.schema.json", Resource.from_contents(load("spdx.schema.json"), default_specification=DRAFT7)),
        ("jsf-0.82.schema.json", Resource.from_contents(load("jsf-0.82.schema.json"), default_specification=DRAFT7)),
        ("http://cyclonedx.org/schema/spdx.schema.json",
         Resource.from_contents(load("spdx.schema.json"), default_specification=DRAFT7)),
        ("http://cyclonedx.org/schema/jsf-0.82.schema.json",
         Resource.from_contents(load("jsf-0.82.schema.json"), default_specification=DRAFT7)),
    ])
    return Draft7Validator(bom, registry=registry, format_checker=Draft7Validator.FORMAT_CHECKER)


def errors(doc: dict, fmt: str) -> list:
    validator = _csaf() if fmt == "csaf" else _cdx()
    return [f"{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in validator.iter_errors(doc)]
