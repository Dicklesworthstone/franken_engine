"""Validator unit tests. Only live CLI executions can establish a path hit."""

import base64
import json
import unittest

from scripts.e2e.agent_sandbox_observations import console_frames, require_public_streams
from scripts.e2e.json_parse_replay import Case, PAIR, check_path


class ParsePathTests(unittest.TestCase):
    def setUp(self):
        self.pair = Case("pair", PAIR, ("true 2 1",), copies=1, containers=1)
        self.watched = dict(mode="watched", calls=2, container_attempts=2, registrations=2,
                            no_render=0, no_parse=1, config_misses=0, owner_misses=0, invalidated=0,
                            watch_hits=1, scratch_misses=0, interrupted_copies=0, interrupted_work=0,
                            copied_trees=1, copied_containers=1, copied_work=17,
                            polled_work=17, copied_heap_bytes=1024)
        self.eager = dict(self.watched, mode="eager", no_parse=0, watch_hits=0, copied_trees=0,
                          copied_containers=0, copied_work=0, polled_work=0, copied_heap_bytes=0)

    def test_strict_separation_of_modes(self):
        check_path(None, None, self.pair)
        check_path(self.eager, "eager", self.pair)
        check_path(self.watched, "watched", self.pair)
        for probe, mode in ((None, "eager"), (self.eager, None), (self.watched, "eager"),
                            (dict(self.watched, mode="eager"), "eager"),
                            (dict(self.eager, container_attempts=0, registrations=0), "eager"),
                            (dict(self.eager, copied_work=1), "eager")):
            with self.subTest(probe=probe, mode=mode), self.assertRaises(ValueError):
                check_path(probe, mode, self.pair)

    def test_conservation_and_copied_work(self):
        for edit in (dict(calls=3), dict(no_parse=0), dict(owner_misses=1),
                     dict(registrations=3), dict(scratch_misses=1), dict(interrupted_copies=1),
                     dict(copied_trees=True), dict(polled_work=18), dict(copied_containers=0),
                     dict(copied_work=0, polled_work=0), dict(copied_heap_bytes=0),
                     dict(watch_hits=1.0), dict(config_misses=-1), dict(copied_work=2**64)):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                check_path(dict(self.watched, **edit), "watched", self.pair)

    def test_owner_miss_is_distinct_from_invalidation(self):
        fresh = Case("fresh", "", (), miss="owner_misses")
        miss = dict(self.eager, mode="watched", registrations=1, no_parse=1, owner_misses=1)
        check_path(miss, "watched", fresh)
        with self.assertRaises(ValueError):
            check_path(dict(miss, owner_misses=0, invalidated=1), "watched", fresh)

    def test_watch_hits_require_one_terminal_outcome_each(self):
        loop = Case("guard", "", (), copies=None, containers=1, calls=3)
        unexplained = dict(self.watched, calls=3, container_attempts=3, watch_hits=2)
        with self.assertRaises(ValueError):
            check_path(unexplained, "watched", loop)
        for field in ("profile_misses", "state_misses", "instruction_misses",
                      "allocation_misses", "slot_misses", "shape_misses", "field_misses"):
            with self.subTest(field=field):
                accounted = dict(unexplained, **{field: 1})
                check_path(accounted, "watched", loop)
                for bad in (True, -1, 0, 2, 1.0, 2**64):
                    with self.assertRaises(ValueError):
                        check_path(dict(unexplained, **{field: bad}), "watched", loop)
                with self.assertRaises(ValueError):
                    check_path(dict(accounted, scratch_misses=1), "watched", loop)
                with self.assertRaises(ValueError):
                    check_path(dict(self.eager, **{field: 1}), "eager", self.pair)

    def test_sweeps_can_reduce_hits_but_each_tree_must_be_complete(self):
        loop = Case("loop", "", (), copies=None, containers=101, calls=4)
        probe = dict(self.watched, calls=4, container_attempts=4, registrations=4,
                     no_parse=2, watch_hits=2, copied_trees=2, copied_containers=202)
        check_path(probe, "watched", loop)
        for edit in (dict(copied_containers=201), dict(copied_trees=0, copied_containers=0),
                     dict(no_parse=0, watch_hits=4, copied_trees=4, copied_containers=404)):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                check_path(dict(probe, **edit), "watched", loop)

    def test_public_streams_and_console_order(self):
        seed = bytes(range(32))
        for spelling in (seed, seed.hex().encode(), base64.b64encode(seed),
                         json.dumps(list(seed)).encode(),
                         json.dumps(list(seed), separators=(",", ":")).encode()):
            with self.assertRaises(ValueError):
                require_public_streams([seed], b"ok", b"prefix" + spelling)
        event = dict(level="Log", message="a\nb", instruction_index=2)
        content = dict(instructions_executed=4, console_output=[event])
        self.assertEqual(console_frames(content), [("Log", "a\nb")])
        for bad in (1, 2, 5, True, 3.0):
            with self.subTest(index=bad), self.assertRaises(ValueError):
                console_frames(dict(content, console_output=[event, dict(event, instruction_index=bad)]))
