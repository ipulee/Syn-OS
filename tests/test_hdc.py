"""Unit tests for the 10,000-bit HDC / VSA binary memory."""

from __future__ import annotations

import unittest

from syn.hdc import (
    DEFAULT_DIM,
    HDCMemory,
    bind,
    bundle,
    make_hypervector,
    similarity,
)


class TestHDCMemory(unittest.TestCase):
    """Test suite for bitwise hyperdimensional memory operations."""

    def test_deterministic_vectors_and_orthogonality(self) -> None:
        v1 = make_hypervector("python")
        v2 = make_hypervector("python")
        v3 = make_hypervector("banana")
        self.assertEqual(v1, v2)
        self.assertEqual(similarity(v1, v2), 1.0)
        # Unrelated 10k-bit vectors hover closely around 0.5 similarity.
        sim = similarity(v1, v3)
        self.assertTrue(0.45 <= sim <= 0.55)

    def test_bind_xor_is_self_inverse(self) -> None:
        usa = make_hypervector("usa")
        dollar = make_hypervector("dollar")
        pair = bind(usa, dollar)
        # Unbinding with `usa` recovers `dollar` exactly.
        recovered = bind(pair, usa)
        self.assertEqual(similarity(recovered, dollar), 1.0)

    def test_bundle_preserves_similarity_to_members(self) -> None:
        mem = HDCMemory(dim=DEFAULT_DIM)
        a = mem.get_or_create("cat")
        b = mem.get_or_create("dog")
        c = mem.get_or_create("bird")
        unrelated = mem.get_or_create("tractor")

        pets = bundle([a, b, c], dim=DEFAULT_DIM)
        self.assertGreater(similarity(pets, a), 0.7)
        self.assertGreater(similarity(pets, b), 0.7)
        self.assertLess(similarity(pets, unrelated), 0.55)

    def test_query_similar_and_stats(self) -> None:
        mem = HDCMemory(dim=DEFAULT_DIM)
        mem.bundle_labels(["cat", "dog", "bird"], store_as="pets")
        mem.register("tractor")

        top = mem.query_similar("pets", top_k=2)
        self.assertEqual(len(top), 2)
        self.assertIn(top[0]["label"], {"cat", "dog", "bird"})

        st = mem.stats()
        self.assertEqual(st["dim"], DEFAULT_DIM)
        self.assertEqual(st["count"], 5)
        self.assertEqual(st["approx_bytes"], 5 * 1250)

    def test_invalid_inputs_rejected(self) -> None:
        mem = HDCMemory()
        with self.assertRaises(ValueError):
            mem.register("")
        with self.assertRaises(ValueError):
            mem.bundle_labels([])
        with self.assertRaises(ValueError):
            mem.query_similar("cat", top_k=0)


if __name__ == "__main__":
    unittest.main()
