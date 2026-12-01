"""Regression tests for scope fidelity with overlapping version ranges.

Run from prototype/: python -m unittest tests.test_range_fidelity -v
"""
from types import SimpleNamespace
import unittest

from cei.scope import fidelity
from consumer.documents import Reading, Statement
from consumer.soundness import fidelity as consumer_fidelity


def fixture(specs):
    configs, assessment, units, support = [], {}, [], {}
    for i, (status, interval, anchor) in enumerate(specs):
        cid = str(i)
        configs.append({"id": cid, "family": "P", "version": anchor, "attrs": {}})
        assessment[cid] = status
        box = {"family": "P", "range": interval, "attrs": {}}
        support.setdefault(status, []).extend([box, {"family": "P", "version": anchor, "attrs": {}}])
        for kind, value in (("product_identity", {"family": "P", "range": interval}),
                            ("status", status)):
            units.append({"claim": cid, "type": kind, "levels": [{"value": value}]})
    raw = {"configurations": configs, "assessment": assessment, "units": units}
    return SimpleNamespace(configurations=configs, assessment=assessment), raw, support


class RangeFidelity(unittest.TestCase):
    def assert_verdict(self, specs, label, interval, expected, version=None, flag=None):
        case, raw, support = fixture(specs)
        scope = {"family": "P"}
        if interval is not None:
            scope["range"] = interval
        if version is not None:
            scope["version"] = version
        producer = fidelity(case, label, scope, support)
        reading = Reading(statements=[Statement("P", label, "P", version, interval, {})])
        consumer = consumer_fidelity(reading, raw)
        self.assertEqual(not producer["unsupported"], expected, producer)
        self.assertEqual(not consumer["unfaithful"], expected, consumer)
        if flag:
            self.assertTrue(producer[flag], producer)
            self.assertTrue(consumer[flag], consumer)

    def test_conflict_only_on_unlisted_versions(self):
        specs = [("fixed", "vers:generic/>=1.0|<=3.0", "1.0"),
                 ("affected", "vers:generic/>=2.0|<=4.0", "4.0")]
        self.assert_verdict(specs, "fixed", specs[0][1], False, flag="understated")
        self.assert_verdict(specs, "affected", specs[1][1], False, flag="overstated")
        self.assert_verdict(specs, "fixed", None, True, version="1.0")
        self.assert_verdict(specs, "fixed", None, False, version="2.5", flag="understated")

    def test_disjoint_ranges(self):
        specs = [("affected", "vers:generic/<2.0", "1.0"),
                 ("fixed", "vers:generic/>=2.0", "3.0")]
        self.assert_verdict(specs, "affected", specs[0][1], True)
        self.assert_verdict(specs, "fixed", specs[1][1], True)
        self.assert_verdict(specs, "fixed", None, False, flag="understated")

    def test_same_label_union(self):
        specs = [("affected", "vers:generic/<2.0", "1.0"),
                 ("affected", "vers:generic/>=2.0", "3.0")]
        self.assert_verdict(specs, "affected", None, True)

    def test_uncovered_gap(self):
        specs = [("fixed", "vers:generic/<2.0", "1.0"),
                 ("fixed", "vers:generic/>3.0", "4.0")]
        self.assert_verdict(specs, "fixed", None, False, flag="unassessed")

    def test_exact_boundary_and_exclusion(self):
        specs = [("affected", "vers:generic/<=2.0|!=1.5", "1.0"),
                 ("fixed", "vers:generic/=1.5", "1.5")]
        self.assert_verdict(specs, "affected", specs[0][1], True)
        self.assert_verdict(specs, "fixed", specs[1][1], True)
        self.assert_verdict(specs, "affected", None, False, version="1.5", flag="overstated")


if __name__ == "__main__":
    unittest.main()
