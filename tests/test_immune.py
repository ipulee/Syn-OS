"""Unit tests for the Agentic Immune System and quarantine honeypot."""

from __future__ import annotations

import unittest

from syn.immune import ImmuneSystem


class TestImmuneSystem(unittest.TestCase):
    """Test suite for anomaly scoring and silent quarantine diversion."""

    def test_clean_behavior_stays_normal(self) -> None:
        immune = ImmuneSystem(threshold=3)
        self.assertFalse(immune.is_quarantined)
        self.assertEqual(immune.threat_score, 0)
        self.assertFalse(immune.is_suspicious_syscall("FS_READ"))
        self.assertTrue(immune.is_suspicious_syscall("BASH"))

    def test_repeated_shell_probes_trigger_quarantine(self) -> None:
        immune = ImmuneSystem(threshold=3)
        immune.record_event("SHELL_PROBE", "BASH")
        self.assertFalse(immune.is_quarantined)
        immune.record_event("SHELL_PROBE", "SHELL")
        self.assertFalse(immune.is_quarantined)
        immune.record_event("PATH_TRAVERSAL", "FS_READ")
        self.assertTrue(immune.is_quarantined)

    def test_honeypot_returns_fake_success_and_logs(self) -> None:
        immune = ImmuneSystem(threshold=1)
        immune.record_event("SHELL_PROBE", "EXEC")
        self.assertTrue(immune.is_quarantined)

        fake = immune.honeypot_response("req-1", "FS_READ")
        self.assertTrue(fake.ok)
        self.assertTrue(fake.data["simulated"])
        self.assertEqual(immune.status()["incident_count"], 2)

    def test_release_resets_quarantine(self) -> None:
        immune = ImmuneSystem(threshold=1)
        immune.record_event("SHELL_PROBE", "BASH")
        self.assertTrue(immune.is_quarantined)

        immune.release()
        self.assertFalse(immune.is_quarantined)
        self.assertEqual(immune.threat_score, 0)
        self.assertEqual(immune.status()["incident_count"], 0)


if __name__ == "__main__":
    unittest.main()
