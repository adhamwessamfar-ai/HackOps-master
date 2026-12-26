"""
Verification tests for the zero-retraining Blue Defense Engine.
Run with: python api/test_blue_defense_engine.py
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from blue_defense_engine import (
    BlueDefenseEngine,
    WeightedFeatureDetector,
    strip_exercise_run_id,
)


class TestBlueDefenseEngine(unittest.TestCase):
    def test_strip_exercise_run_id_case_insensitive_and_raw(self):
        raw_event = {
            "path": "/search.php",
            "payload": "' OR '1'='1 --",
            "X-Exercise-Run-ID": "run-top-level",
            "headers": {
                "User-Agent": "HackOps-Red/1.0",
                "x-ExErCiSe-RuN-iD": "run-header-123",
                "Accept": "*/*",
            },
            "raw_headers": "Host: localhost\r\nX-Exercise-Run-ID: run-raw-999\r\nAccept: */*\r\n",
        }
        sanitized, meta = strip_exercise_run_id(raw_event)

        self.assertTrue(meta["header_was_present"])
        self.assertEqual(meta["exercise_run_id"], "run-header-123")
        self.assertNotIn("X-Exercise-Run-ID", sanitized)
        self.assertNotIn("x-ExErCiSe-RuN-iD", sanitized["headers"])
        self.assertNotIn("x-exercise-run-id", sanitized["raw_headers"].lower())
        # Original dict is not mutated
        self.assertIn("x-ExErCiSe-RuN-iD", raw_event["headers"])

    def test_leakage_guard_raises_if_unsanitized(self):
        detector = WeightedFeatureDetector()
        leaked_event = {
            "path": "/search.php",
            "payload": "hello",
            "headers": {"X-Exercise-Run-ID": "run-leak-test"},
        }
        with self.assertRaises(ValueError):
            detector.extract_features(leaked_event)

    def test_invariance_with_and_without_exercise_run_id(self):
        e1 = BlueDefenseEngine(require_isolation_approval=True)
        e2 = BlueDefenseEngine(require_isolation_approval=True)

        base_event = {
            "path": "/search.php",
            "payload": "' UNION SELECT 1,2,3 --",
            "status_code": 500,
            "headers": {"User-Agent": "Test"},
        }
        tagged_event = {
            **base_event,
            "headers": {"User-Agent": "Test", "X-Exercise-Run-ID": "exercise-42"},
        }

        r1 = e1.process_event(base_event, actual_attack=True, unpatched_locations={"/search.php"})
        r2 = e2.process_event(tagged_event, actual_attack=True, unpatched_locations={"/search.php"})

        self.assertEqual(r1["features"], r2["features"])
        self.assertEqual(r1["score"], r2["score"])
        self.assertEqual(r1["tier"], r2["tier"])
        self.assertFalse(r1["sanitized_header_stripped"])
        self.assertTrue(r2["sanitized_header_stripped"])

    def test_single_confusion_matrix_and_xai_string_per_alert(self):
        engine = BlueDefenseEngine(require_isolation_approval=True)

        # 1. True Positive: clear SQLi + XSS combined attack
        r_tp = engine.process_event(
            {
                "path": "/search.php",
                "payload": "' OR '1'='1 UNION SELECT 1,2,3 -- <script>alert(1)</script>",
                "status_code": 500,
                "headers": {"X-Exercise-Run-ID": "run-1"},
            },
            actual_attack=True,
            unpatched_locations={"/search.php"},
        )
        self.assertTrue(r_tp["is_alert"])
        self.assertEqual(r_tp["cm_outcome"], "TP")
        self.assertIsNotNone(r_tp["alert"])
        self.assertIn("XAI[score=", r_tp["alert"]["xai"])
        self.assertIn("sqli_signature=", r_tp["alert"]["xai"])
        self.assertIn("X-Exercise-Run-ID stripped", r_tp["alert"]["xai"])

        # 2. True Negative: benign browse
        r_tn = engine.process_event(
            {
                "path": "/index.php",
                "payload": "laptop",
                "status_code": 200,
                "headers": {"X-Exercise-Run-ID": "run-1"},
            },
            actual_attack=False,
        )
        self.assertFalse(r_tn["is_alert"])
        self.assertEqual(r_tn["cm_outcome"], "TN")
        self.assertIsNone(r_tn["alert"])

        # 3. False Negative: subtle attack below threshold
        r_fn = engine.process_event(
            {
                "path": "/profile.php",
                "payload": "id=2",
                "status_code": 200,
            },
            actual_attack=True,
        )
        self.assertFalse(r_fn["is_alert"])
        self.assertEqual(r_fn["cm_outcome"], "FN")

        # 4. False Positive: benign user submits script-like text
        r_fp = engine.process_event(
            {
                "path": "/review.php",
                "payload": "<script>alert(1)</script> ' UNION SELECT 1,2 --",
                "status_code": 500,
            },
            actual_attack=False,
            unpatched_locations={"/review.php"},
        )
        self.assertTrue(r_fp["is_alert"])
        self.assertEqual(r_fp["cm_outcome"], "FP")

        # Verify ONE single confusion matrix accurately tracks all 4 outcomes
        status = engine.get_status()
        cm = status["confusion_matrix"]
        self.assertEqual(cm["tp"], 1)
        self.assertEqual(cm["tn"], 1)
        self.assertEqual(cm["fp"], 1)
        self.assertEqual(cm["fn"], 1)
        self.assertEqual(cm["total"], 4)
        self.assertEqual(cm["matrix"], [[1, 1], [1, 1]])
        self.assertAlmostEqual(cm["precision"], 0.5)
        self.assertAlmostEqual(cm["recall"], 0.5)
        self.assertAlmostEqual(cm["f1"], 0.5)

        # Every emitted alert has its own XAI string
        self.assertEqual(len(status["alerts"]), 2)
        for alert in status["alerts"]:
            self.assertTrue(alert["xai"].startswith("XAI["))

    def test_tier1_and_tier2_isolation_gated_behind_approval_flag(self):
        executed_calls = []

        def mock_executor(payload):
            executed_calls.append(payload)
            return {"success": True, "message": f"Executed {payload['tier']}"}

        engine = BlueDefenseEngine(require_isolation_approval=True)

        # Trigger Tier-1 (score in [0.55, 0.80)) -> e.g. SQLi + XSS or SQLi + error + unpatched
        r_t1 = engine.process_event(
            {
                "path": "/search.php",
                "payload": "' OR '1'='1 UNION SELECT 1,2,3 -- <script>alert(1)</script>",
                "status_code": 200,
                "headers": {"X-Exercise-Run-ID": "run-gate"},
            },
            actual_attack=True,
            unpatched_locations={"/search.php"},
            isolation_executor=mock_executor,
        )
        self.assertIn(r_t1["tier"], ("tier-1", "tier-2"))
        self.assertIsNotNone(r_t1["isolation"])
        self.assertEqual(r_t1["isolation"]["status"], "pending_approval")
        # MUST NOT execute while require_isolation_approval=True
        self.assertEqual(len(executed_calls), 0)

        # Trigger Tier-2 (score >= 0.80): SQLi + XSS + Traversal + 500 + unpatched
        r_t2 = engine.process_event(
            {
                "path": "/login.php",
                "payload": "' OR '1'='1 UNION SELECT 1,2 -- <script>alert(1)</script> ../../../../etc/passwd",
                "status_code": 500,
                "headers": {"X-Exercise-Run-ID": "run-gate"},
            },
            actual_attack=True,
            unpatched_locations={"/login.php"},
            isolation_executor=mock_executor,
        )
        self.assertEqual(r_t2["tier"], "tier-2")
        self.assertEqual(r_t2["isolation"]["status"], "pending_approval")
        self.assertEqual(len(executed_calls), 0)

        # Reject first isolation -> still 0 executions
        rej = engine.approve_isolation(
            r_t1["isolation"]["isolation_id"],
            approved=False,
            approver="soc_analyst",
            isolation_executor=mock_executor,
        )
        self.assertTrue(rej["success"])
        self.assertEqual(rej["isolation"]["status"], "rejected")
        self.assertEqual(len(executed_calls), 0)

        # Approve Tier-2 isolation -> executes exactly once
        app = engine.approve_isolation(
            r_t2["isolation"]["isolation_id"],
            approved=True,
            approver="soc_lead",
            isolation_executor=mock_executor,
        )
        self.assertTrue(app["success"])
        self.assertEqual(app["isolation"]["status"], "approved_and_executed")
        self.assertEqual(len(executed_calls), 1)
        self.assertEqual(executed_calls[0]["tier"], "tier-2")

        # Now disable approval flag -> Tier-1/2 auto-executes immediately
        engine.set_approval_flag(False)
        r_auto = engine.process_event(
            {
                "path": "/login.php",
                "payload": "' OR '1'='1 UNION SELECT 1,2 -- <script>alert(1)</script> ../../../../etc/passwd",
                "status_code": 500,
            },
            actual_attack=True,
            unpatched_locations={"/login.php"},
            isolation_executor=mock_executor,
        )
        self.assertEqual(r_auto["isolation"]["status"], "auto_executed")
        self.assertEqual(len(executed_calls), 2)

    def test_ingest_session_logs_incremental(self):
        engine = BlueDefenseEngine(require_isolation_approval=True)
        logs = [
            {
                "type": "scan",
                "location": "/index.php",
                "payload": "",
                "headers": {"X-Exercise-Run-ID": "run-sess-1"},
            },
            {
                "type": "exploit",
                "location": "/search.php",
                "payload": "' OR '1'='1 UNION SELECT 1,2 -- <script>alert(1)</script>",
                "status_code": 500,
                "headers": {"X-Exercise-Run-ID": "run-sess-1"},
            },
            {
                "type": "patch",
                "location": "/search.php",
            },
        ]
        res1 = engine.ingest_session_logs(logs, unpatched_locations={"/search.php"})
        # patch is skipped, scan + exploit processed
        self.assertEqual(len(res1), 2)
        # Re-ingesting same logs processes 0 new entries
        res2 = engine.ingest_session_logs(logs, unpatched_locations={"/search.php"})
        self.assertEqual(len(res2), 0)

        cm = engine.get_status()["confusion_matrix"]
        self.assertEqual(cm["tn"], 1)
        self.assertEqual(cm["tp"], 1)
        self.assertEqual(cm["total"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
