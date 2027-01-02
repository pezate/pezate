# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Tests for verdict.py. Run: python3 -I -m unittest discover -s ci/scenarios/lib"""

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

import verdict

EXPECT_ROLLBACK = {
    "schema": "pezate-scenario-expect/1",
    "phases": {
        "after_run": {"state": "awaiting_reboot"},
        "after_reboot": {
            "state": "rolled_back",
            "packages": {"nginx": "@FROM"},
            "units_active": ["nginx.service"],
        },
    },
    "audit_in_order": ["plan_accepted", "state_changed[to=approved]", "snapshot_recorded"],
    "audit_absent": ["state_changed[to=needs_attention]"],
}


def observed(**over):
    base = {
        "schema": "pezate-scenario-observed/1",
        "scenario": "t",
        "versions": {"from": {"nginx": "1.0-1"}, "to": {"nginx": "1.0-2"}},
        "phases": {
            "after_run": {"state": "awaiting_reboot"},
            "after_reboot": {
                "state": "rolled_back",
                "packages": {"nginx": "1.0-1"},
                "units_active": ["nginx.service"],
            },
        },
    }
    base.update(over)
    return base


def ev(kind, **data):
    return (kind, data)


EVENTS = [
    ev("plan_accepted"),
    ev("x"),
    ev("state_changed", **{"from": "pending", "to": "approved"}),
    ev("snapshot_recorded"),
    ev("step_started"),
]


class Judge(unittest.TestCase):
    def test_pass(self):
        s, p = verdict.judge(EXPECT_ROLLBACK, observed(), EVENTS)
        self.assertEqual((s, p), (verdict.PASS, []))

    def test_wrong_version_after_reboot_fails(self):
        o = observed()
        o["phases"]["after_reboot"]["packages"]["nginx"] = "1.0-2"
        s, p = verdict.judge(EXPECT_ROLLBACK, o, EVENTS)
        self.assertEqual(s, verdict.FAIL)
        self.assertTrue(any("nginx" in x for x in p))

    def test_missing_phase_fails(self):
        o = observed()
        del o["phases"]["after_reboot"]
        s, _ = verdict.judge(EXPECT_ROLLBACK, o, EVENTS)
        self.assertEqual(s, verdict.FAIL)

    def test_audit_out_of_order_fails(self):
        s, _ = verdict.judge(
            EXPECT_ROLLBACK,
            observed(),
            [ev("state_changed", to="approved"), ev("plan_accepted"), ev("snapshot_recorded")],
        )
        self.assertEqual(s, verdict.FAIL)

    def test_forbidden_audit_event_fails(self):
        bad = ev("state_changed", to="needs_attention", reason="rollback_failed")
        s, _ = verdict.judge(EXPECT_ROLLBACK, observed(), EVENTS + [bad])
        self.assertEqual(s, verdict.FAIL)

    def test_blocked_is_not_a_failure(self):
        s, _ = verdict.judge(EXPECT_ROLLBACK, observed(blocked="no package"), [])
        self.assertEqual(s, verdict.BLOCKED)

    def test_infra_error_is_not_a_failure(self):
        s, _ = verdict.judge(EXPECT_ROLLBACK, observed(infra_error="boot"), [])
        self.assertEqual(s, verdict.INFRA)

    def test_product_error_seen_by_guest_fails(self):
        s, _ = verdict.judge(EXPECT_ROLLBACK, observed(product_error="collector"), EVENTS)
        self.assertEqual(s, verdict.FAIL)

    def test_unknown_observed_schema_is_infra(self):
        s, _ = verdict.judge(EXPECT_ROLLBACK, {"schema": "other"}, [])
        self.assertEqual(s, verdict.INFRA)

    def test_unrecorded_version_fails(self):
        o = observed(versions={})
        s, _ = verdict.judge(EXPECT_ROLLBACK, o, EVENTS)
        self.assertEqual(s, verdict.FAIL)


class Paths(unittest.TestCase):
    EXP = {
        "schema": "pezate-scenario-expect/1",
        "phases": {"after_remove": {"paths_absent": ["/etc/polkit-1/rules.d/*pezate*"]}},
    }

    def test_clean_remove_passes(self):
        o = observed(phases={"after_remove": {"paths_present": ["/etc/other"]}})
        s, _ = verdict.judge(self.EXP, o, [])
        self.assertEqual(s, verdict.PASS)

    def test_left_behind_fails(self):
        o = observed(
            phases={"after_remove": {"paths_present": ["/etc/polkit-1/rules.d/50-pezate.rules"]}}
        )
        s, p = verdict.judge(self.EXP, o, [])
        self.assertEqual(s, verdict.FAIL)
        self.assertTrue(any("left behind" in x for x in p))


class Reason(unittest.TestCase):
    EXP = {
        "schema": "pezate-scenario-expect/1",
        "phases": {"after_x": {"state": "invalid", "reason": "expired"}},
    }

    def test_reason_matches(self):
        o = observed(phases={"after_x": {"state": "invalid", "reason": "expired"}})
        s, _ = verdict.judge(self.EXP, o, [])
        self.assertEqual(s, verdict.PASS)

    def test_other_reason_fails(self):
        o = observed(phases={"after_x": {"state": "invalid", "reason": "other"}})
        s, p = verdict.judge(self.EXP, o, [])
        self.assertEqual(s, verdict.FAIL)
        self.assertTrue(any("reason" in x for x in p))


class PresentPattern(unittest.TestCase):
    EXP = {
        "schema": "pezate-scenario-expect/1",
        "phases": {"after_x": {"paths_present": ["root:subvolid=*", "exact"]}},
    }

    def test_pattern_matches_any_present(self):
        o = observed(phases={"after_x": {"paths_present": ["root:subvolid=267", "exact"]}})
        s, _ = verdict.judge(self.EXP, o, [])
        self.assertEqual(s, verdict.PASS)

    def test_pattern_without_match_fails(self):
        o = observed(phases={"after_x": {"paths_present": ["exact"]}})
        s, p = verdict.judge(self.EXP, o, [])
        self.assertEqual(s, verdict.FAIL)
        self.assertTrue(any("root:subvolid=* is missing" in x for x in p))

    def test_plain_entry_is_not_a_pattern(self):
        o = observed(phases={"after_x": {"paths_present": ["root:subvolid=1", "exactly"]}})
        s, _ = verdict.judge(self.EXP, o, [])
        self.assertEqual(s, verdict.FAIL)


class Outcomes(unittest.TestCase):
    HONEST = {
        "label": "honest failure",
        "phases": {"after_run": {"state": "needs_attention",
                                 "reason_in": ["snapper_failed", "outcome_unknown"]}},
        "audit_absent": ["state_changed[to=rolled_back]"],
    }
    EXP = {"schema": "pezate-scenario-expect/1",
           "outcomes": [dict(EXPECT_ROLLBACK, label="rolled back"), HONEST]}

    def test_first_outcome(self):
        s, p = verdict.judge(self.EXP, observed(), EVENTS)
        self.assertEqual((s, p), (verdict.PASS, ["outcome: rolled back"]))

    def test_honest_failure_passes(self):
        o = observed(phases={"after_run": {"state": "needs_attention", "reason": "snapper_failed"}})
        s, p = verdict.judge(self.EXP, o, [ev("state_changed", to="needs_attention")])
        self.assertEqual((s, p), (verdict.PASS, ["outcome: honest failure"]))

    def test_claiming_rollback_after_failure_fails(self):
        o = observed(phases={"after_run": {"state": "needs_attention", "reason": "snapper_failed"}})
        s, _ = verdict.judge(self.EXP, o, [ev("state_changed", to="rolled_back")])
        self.assertEqual(s, verdict.FAIL)

    def test_other_reason_fails(self):
        o = observed(phases={"after_run": {"state": "needs_attention", "reason": "other"}})
        s, _ = verdict.judge(self.EXP, o, [])
        self.assertEqual(s, verdict.FAIL)


class StateIn(unittest.TestCase):
    EXP = {"schema": "pezate-scenario-expect/1",
           "phases": {"after_settle": {"state_in": ["approved", "invalid"]}}}

    def test_listed_state_passes(self):
        o = observed(phases={"after_settle": {"state": "invalid"}})
        self.assertEqual(verdict.judge(self.EXP, o, [])[0], verdict.PASS)

    def test_other_state_fails(self):
        o = observed(phases={"after_settle": {"state": "done"}})
        self.assertEqual(verdict.judge(self.EXP, o, [])[0], verdict.FAIL)


class StatusWarnings(unittest.TestCase):
    EXP = {"schema": "pezate-scenario-expect/1",
           "status_warnings_contain": ["state_inside_snapshot"]}

    def test_warning_present_passes(self):
        st = {"warnings": ["state_inside_snapshot"]}
        self.assertEqual(verdict.judge(self.EXP, observed(), [], None, st)[0], verdict.PASS)

    def test_warning_missing_fails(self):
        st = {"warnings": []}
        self.assertEqual(verdict.judge(self.EXP, observed(), [], None, st)[0], verdict.FAIL)

    def test_status_not_captured_fails(self):
        self.assertEqual(verdict.judge(self.EXP, observed(), [], None, None)[0], verdict.FAIL)


class Readable(unittest.TestCase):
    EXP = {"schema": "pezate-scenario-expect/1",
           "phases": {"after_perms": {"readable_by": {"pezate": ["/f"]},
                                      "unreadable_by": {"pezate": ["/i"]}}}}

    def test_expected_access_passes(self):
        o = observed(phases={"after_perms": {"readable_by": {"pezate": ["/f"]}}})
        self.assertEqual(verdict.judge(self.EXP, o, [])[0], verdict.PASS)

    def test_reading_a_private_path_fails(self):
        o = observed(phases={"after_perms": {"readable_by": {"pezate": ["/f", "/i"]}}})
        self.assertEqual(verdict.judge(self.EXP, o, [])[0], verdict.FAIL)

    def test_missing_path_fails(self):
        exp = {"schema": "pezate-scenario-expect/1",
               "phases": {"after_perms": {"paths_present": ["/i"]}}}
        o = observed(phases={"after_perms": {"paths_present": []}})
        self.assertEqual(verdict.judge(exp, o, [])[0], verdict.FAIL)

    def test_not_reading_a_shared_path_fails(self):
        o = observed(phases={"after_perms": {}})
        self.assertEqual(verdict.judge(self.EXP, o, [])[0], verdict.FAIL)


class CollectorAudit(unittest.TestCase):
    EXP = {"schema": "pezate-scenario-expect/1",
           "collect_audit_in_order": ["feed_written[source=ubuntu-usn]"],
           "collect_audit_absent": ["feed_failed"]}

    def test_written_feed_passes(self):
        c = [ev("feed_written", source="ubuntu-usn")]
        self.assertEqual(verdict.judge(self.EXP, observed(), [], None, None, c)[0], verdict.PASS)

    def test_failed_feed_fails(self):
        c = [ev("feed_written", source="ubuntu-usn"), ev("feed_failed")]
        self.assertEqual(verdict.judge(self.EXP, observed(), [], None, None, c)[0], verdict.FAIL)

    def test_executor_log_does_not_count(self):
        e = [ev("feed_written", source="ubuntu-usn")]
        self.assertEqual(verdict.judge(self.EXP, observed(), e, None, None, [])[0], verdict.FAIL)


class Patterns(unittest.TestCase):
    def test_data_must_match(self):
        self.assertTrue(verdict.matches("state_changed[to=done]", ev("state_changed", to="done")))
        self.assertFalse(verdict.matches("state_changed[to=done]", ev("state_changed", to="x")))
        self.assertFalse(verdict.matches("state_changed[to=done]", ev("other", to="done")))

    def test_several_keys(self):
        e = ev("state_changed", to="needs_attention", reason="rollback_failed")
        self.assertTrue(verdict.matches("state_changed[to=needs_attention,reason=rollback_failed]", e))
        self.assertFalse(verdict.matches("state_changed[to=needs_attention,reason=other]", e))

    def test_bad_pattern_is_an_error(self):
        with self.assertRaises(ValueError):
            verdict.parse_pattern("state_changed[to]")


class Screen(unittest.TestCase):
    EXP = dict(EXPECT_ROLLBACK, approve_screen_contains=["nginx", "restart"],
               approve_screen_absent=["\u202e"])

    def test_screen_matches(self):
        s, _ = verdict.judge(self.EXP, observed(), EVENTS, "upgrade nginx ... restart nginx.service")
        self.assertEqual(s, verdict.PASS)

    def test_screen_missing_text_fails(self):
        s, _ = verdict.judge(self.EXP, observed(), EVENTS, "upgrade nginx")
        self.assertEqual(s, verdict.FAIL)

    def test_screen_forbidden_text_fails(self):
        s, _ = verdict.judge(self.EXP, observed(), EVENTS, "nginx restart \u202e")
        self.assertEqual(s, verdict.FAIL)

    def test_screen_not_captured_fails(self):
        s, _ = verdict.judge(self.EXP, observed(), EVENTS, None)
        self.assertEqual(s, verdict.FAIL)

    def test_screen_fixed_text_entries(self):
        # "@fixed_texts.<NAME>" stands for pezate's text NAME.
        exp = dict(EXPECT_ROLLBACK, approve_screen_contains=["@fixed_texts.AI_LINES_NOTE"],
                   approve_screen_absent=["@fixed_texts.KEY_READY_PROMPT"])
        note = verdict.fixed_texts.AI_LINES_NOTE
        s, _ = verdict.judge(exp, observed(), EVENTS, "x\n" + note + "\n")
        self.assertEqual(s, verdict.PASS)
        s, p = verdict.judge(exp, observed(), EVENTS, "@fixed_texts.AI_LINES_NOTE")
        self.assertEqual(s, verdict.FAIL)
        self.assertIn("approve: screen lacks '@fixed_texts.AI_LINES_NOTE'", p)
        s, _ = verdict.judge(exp, observed(), EVENTS,
                             note + verdict.fixed_texts.KEY_READY_PROMPT)
        self.assertEqual(s, verdict.FAIL)
        bad = dict(EXPECT_ROLLBACK, approve_screen_contains=["@fixed_texts.NO_SUCH"])
        s, p = verdict.judge(bad, observed(), EVENTS, "@fixed_texts.NO_SUCH")
        self.assertEqual(s, verdict.FAIL)
        self.assertIn("expect: unknown fixed text '@fixed_texts.NO_SUCH'", p)


class Main(unittest.TestCase):
    def test_missing_results_is_infra(self):
        with tempfile.TemporaryDirectory() as d:
            case = os.path.join(d, "case")
            os.mkdir(case)
            with open(os.path.join(case, "expect.json"), "w") as f:
                json.dump(EXPECT_ROLLBACK, f)
            with contextlib.redirect_stdout(io.StringIO()):
                rc = verdict.main(["v", case, os.path.join(d, "none")])
            self.assertEqual(rc, verdict.INFRA)

    def test_cases_in_tree_are_valid_json(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases")
        for name in sorted(os.listdir(root)):
            for f in ("expect.json", "ubuntu-usn.json", "answer.tmpl.json"):
                with open(os.path.join(root, name, f), "rb") as fh:
                    json.loads(fh.read().decode("ascii"))


if __name__ == "__main__":
    unittest.main()


class Modes(unittest.TestCase):
    def test_mode_must_match(self):
        exp = {"schema": "pezate-scenario-expect/1",
               "phases": {"after_perms": {"modes": {"/var/lib/pezate": "pezate:pezate:751"}}}}
        obs = {"schema": "pezate-scenario-observed/1",
               "phases": {"after_perms": {"modes": {"/var/lib/pezate": "pezate:pezate:711"}}}}
        status, problems = verdict.judge(exp, obs, [])
        self.assertEqual(status, verdict.FAIL)
        obs["phases"]["after_perms"]["modes"]["/var/lib/pezate"] = "pezate:pezate:751"
        self.assertEqual(verdict.judge(exp, obs, [])[0], verdict.PASS)

    def test_missing_path_fails(self):
        exp = {"schema": "pezate-scenario-expect/1",
               "phases": {"after_perms": {"modes": {"/x": "root:root:755"}}}}
        obs = {"schema": "pezate-scenario-observed/1", "phases": {"after_perms": {}}}
        self.assertEqual(verdict.judge(exp, obs, [])[0], verdict.FAIL)


class PlannerAudit(unittest.TestCase):
    def base(self):
        return ({"schema": "pezate-scenario-expect/1", "plan_audit_first": "audit_genesis_created"},
                {"schema": "pezate-scenario-observed/1", "phases": {}})

    def test_first_event(self):
        exp, obs = self.base()
        ok = [("audit_genesis_created", {}), ("plan_submitted", {})]
        self.assertEqual(verdict.judge(exp, obs, [], plan_events=ok)[0], verdict.PASS)
        bad = [("plan_submitted", {}), ("audit_genesis_created", {})]
        self.assertEqual(verdict.judge(exp, obs, [], plan_events=bad)[0], verdict.FAIL)
        self.assertEqual(verdict.judge(exp, obs, [], plan_events=[])[0], verdict.FAIL)


class MissingLog(unittest.TestCase):
    def test_absent_needs_a_log(self):
        exp = {"schema": "pezate-scenario-expect/1", "audit_absent": ["step_started"]}
        obs = {"schema": "pezate-scenario-observed/1", "phases": {}}
        self.assertEqual(verdict.judge(exp, obs, [])[0], verdict.FAIL)
        self.assertEqual(verdict.judge(exp, obs, [("daemon_start", {})])[0], verdict.PASS)


class Chain(unittest.TestCase):
    def write(self, lines):
        import hashlib
        d = tempfile.mkdtemp()
        # Remove the folder whether the test passes or fails.
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        prev = "sha256:" + "0" * 64
        out = []
        for i, ev in enumerate(lines):
            line = {"data": {"op": "start", "note": "\u00e9"}, "event": ev, "prev": prev, "seq": i,
                    "ts": "2026-11-24T00:00:00Z"}
            c = json.dumps(line, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            line["hash"] = "sha256:" + hashlib.sha256(c.encode("utf-8")).hexdigest()
            prev = line["hash"]
            out.append(json.dumps(line, ensure_ascii=False))
        path = os.path.join(d, "audit.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(out) + "\n")
        return d, path

    def test_good_chain(self):
        d, _ = self.write(["daemon_start", "plan_accepted"])
        self.assertEqual(verdict.chain_problems(d), [])

    def test_changed_line_breaks_it(self):
        d, path = self.write(["daemon_start", "plan_accepted", "step_started"])
        with open(path, encoding="utf-8") as f:
            text = f.read().replace("plan_accepted", "plan_rejected")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        self.assertEqual(len(verdict.chain_problems(d)), 1)

    def test_dropped_line_breaks_it(self):
        d, path = self.write(["daemon_start", "plan_accepted", "step_started"])
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        with open(path, "w", encoding="utf-8") as f:
            f.write(lines[0] + "\n" + lines[2] + "\n")
        self.assertEqual(len(verdict.chain_problems(d)), 1)

    def test_expectation_fails_on_broken_chain(self):
        exp = {"schema": "pezate-scenario-expect/1", "audit_chains": True}
        obs = {"schema": "pezate-scenario-observed/1", "phases": {}}
        self.assertEqual(verdict.judge(exp, obs, [], chains=[])[0], verdict.PASS)
        self.assertEqual(verdict.judge(exp, obs, [], chains=[("audit.jsonl", "x")])[0], verdict.FAIL)
        self.assertEqual(verdict.judge(exp, obs, [])[0], verdict.FAIL)

