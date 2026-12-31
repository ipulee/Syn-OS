"""Unit tests for information-flow taint and provenance tracking."""

from __future__ import annotations

import unittest

from syn.provenance import ProvenanceTracker


class TestProvenanceTracker(unittest.TestCase):
    """Test suite verifying strict taint propagation and anti-laundering."""

    def test_trusted_write_remains_untainted(self) -> None:
        tracker = ProvenanceTracker()
        rec = tracker.mark_file("/app.py", source="user")
        self.assertFalse(rec["tainted"])
        self.assertEqual(rec["tainted_by"], [])
        tracker.record_read("/app.py")
        self.assertFalse(tracker.status()["session_tainted"])

    def test_untrusted_source_marks_file_tainted(self) -> None:
        tracker = ProvenanceTracker()
        rec = tracker.mark_file("/issue.md", source="web")
        self.assertTrue(rec["tainted"])
        self.assertIn("source:web", rec["tainted_by"])
        self.assertTrue(tracker.is_tainted("/issue.md"))

    def test_reading_tainted_file_propagates_session_taint_to_subsequent_writes(
        self,
    ) -> None:
        tracker = ProvenanceTracker()
        tracker.mark_file("/issue.md", source="foreign_agent")
        tracker.record_read("/issue.md")
        self.assertTrue(tracker.status()["session_tainted"])

        # Writing a clean-looking config after reading tainted input inherits taint.
        written = tracker.mark_file("/config.py", source="user")
        self.assertTrue(written["tainted"])
        self.assertIn("/issue.md", written["tainted_by"])

    def test_agent_cannot_launder_taint_by_passing_tainted_false(self) -> None:
        tracker = ProvenanceTracker()
        tracker.mark_file("/trap.txt", source="untrusted")
        tracker.record_read("/trap.txt")

        launder = tracker.mark_file("/clean.py", source="trusted", tainted=False)
        self.assertTrue(launder["tainted"])
        self.assertIn("/trap.txt", launder["tainted_by"])

    def test_derived_from_and_snapshot_restore_isolation(self) -> None:
        tracker = ProvenanceTracker()
        tracker.mark_file("/clean.py", source="workspace")
        snap = tracker.snapshot()

        tracker.mark_file("/evil.md", source="web")
        derived = tracker.mark_file("/out.py", derived_from=["/evil.md"])
        self.assertTrue(derived["tainted"])

        tracker.restore(snap)
        self.assertFalse(tracker.is_tainted("/out.py"))
        self.assertFalse(tracker.status()["session_tainted"])


if __name__ == "__main__":
    unittest.main()
