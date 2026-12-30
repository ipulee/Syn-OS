"""Integration tests for syn-os v0.4 IPC, Genome, and Replay syscalls."""

from __future__ import annotations

import unittest

from syn.kernel import SynKernel


class TestSynKernelV04(unittest.TestCase):
    """Test suite for v0.4 binary IPC, epigenetic genome, and replay."""

    def test_ipc_encode_decode_syscalls(self) -> None:
        kernel = SynKernel()
        enc = kernel.syscall(
            "IPC_ENCODE",
            {"status": 0, "intent": 12, "pointer": 55, "tag": "sync"},
        )
        self.assertTrue(enc.ok)
        self.assertEqual(enc.data["size"], 32)

        dec = kernel.syscall("IPC_DECODE", {"frame_hex": enc.data["frame_hex"]})
        self.assertTrue(dec.ok)
        self.assertEqual(dec.data["intent"], 12)
        self.assertEqual(dec.data["tag"], "sync")

    def test_genome_feedback_and_profile_syscalls(self) -> None:
        kernel = SynKernel()
        updated = kernel.syscall("GENOME_FEEDBACK", {"event": "undo"})
        self.assertTrue(updated.ok)
        self.assertEqual(updated.data["generation"], 1)

        prof = kernel.syscall("GENOME_PROFILE")
        self.assertTrue(prof.ok)
        self.assertGreater(prof.data["traits"]["caution"], 0.5)

    def test_replay_record_and_run_syscalls(self) -> None:
        kernel = SynKernel()
        kernel.syscall(
            "REPLAY_RECORD", {"event_type": "FS_WRITE", "target": "/a.py"}
        )
        kernel.syscall(
            "REPLAY_RECORD", {"event_type": "FS_WRITE", "target": "/a.py"}
        )
        kernel.syscall(
            "REPLAY_RECORD", {"event_type": "FS_READ", "target": "/noise.txt"}
        )

        res = kernel.syscall("REPLAY_RUN", {"min_count": 2})
        self.assertTrue(res.ok)
        self.assertEqual(res.data["pruned"], 1)
        self.assertEqual(len(res.data["new_lessons"]), 1)


if __name__ == "__main__":
    unittest.main()
