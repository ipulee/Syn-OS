"""Unit tests for the pure-Python ANSI spatial grid parser."""

from __future__ import annotations

import unittest

from syn.ansi import parse_ansi_grid, strip_ansi


class TestANSISpatialParser(unittest.TestCase):
    """Test suite for ANSI stripping and 2D widget extraction."""

    def test_strip_ansi_removes_color_codes(self) -> None:
        raw = "\x1b[32mOK\x1b[0m \x1b[1;34m[Save]\x1b[0m"
        self.assertEqual(strip_ansi(raw), "OK [Save]")

    def test_parse_grid_extracts_buttons_and_fields_with_coords(self) -> None:
        screen = (
            "\x1b[1mLogin Menu\x1b[0m\n"
            "Username: alice\n"
            "  [Submit]   [Cancel]\n"
        )
        grid = parse_ansi_grid(screen)
        self.assertEqual(grid["rows"], 3)
        self.assertGreaterEqual(grid["cols"], 15)

        buttons = [e for e in grid["elements"] if e["kind"] == "button"]
        fields = [e for e in grid["elements"] if e["kind"] == "field"]

        self.assertEqual([b["label"] for b in buttons], ["Submit", "Cancel"])
        self.assertEqual(buttons[0]["row"], 2)
        self.assertEqual(buttons[0]["col"], 2)

        self.assertEqual(len(fields), 1)
        self.assertEqual(fields[0]["label"], "Username")
        self.assertEqual(fields[0]["row"], 1)

    def test_empty_buffer_returns_zero_grid(self) -> None:
        grid = parse_ansi_grid("")
        self.assertEqual(grid, {"rows": 0, "cols": 0, "lines": [], "elements": []})


if __name__ == "__main__":
    unittest.main()
