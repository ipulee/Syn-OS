"""Hyperdimensional Computing (HDC / VSA) binary memory for syn-os.

Represents concepts as 10,000-bit binary hypervectors packed into standard
Python integers (~1.25 KB per concept). Uses fast bitwise XOR binding,
majority-vote bundling, and Hamming similarity via `int.bit_count()`.
"""

from __future__ import annotations

import hashlib
from typing import Any

DEFAULT_DIM = 10_000


def make_hypervector(label: str, dim: int = DEFAULT_DIM) -> int:
    """Deterministically generate a binary hypervector from a concept label."""
    if not isinstance(label, str) or not label.strip():
        raise ValueError("HDC label must be a non-empty string.")
    if not isinstance(dim, int) or dim <= 0:
        raise ValueError("HDC dim must be a positive integer.")

    needed_bytes = (dim + 7) // 8
    chunks = bytearray()
    counter = 0
    clean = label.strip().encode("utf-8")
    while len(chunks) < needed_bytes:
        digest = hashlib.sha256(clean + b":" + str(counter).encode("ascii")).digest()
        chunks.extend(digest)
        counter += 1

    raw_int = int.from_bytes(chunks[:needed_bytes], byteorder="big")
    mask = (1 << dim) - 1
    return raw_int & mask


def bind(a: int, b: int) -> int:
    """Bind two binary hypervectors using bitwise XOR (self-inverse)."""
    return a ^ b


def bundle(vectors: list[int], dim: int = DEFAULT_DIM) -> int:
    """Combine binary hypervectors via bitwise majority voting."""
    if not vectors:
        raise ValueError("HDC bundle requires at least one vector.")
    if len(vectors) == 1:
        return vectors[0] & ((1 << dim) - 1)

    threshold = len(vectors) / 2.0
    result = 0
    for bit_idx in range(dim):
        mask = 1 << bit_idx
        ones = sum(1 for vec in vectors if vec & mask)
        if ones > threshold:
            result |= mask
        elif ones == threshold and (vectors[0] & mask):
            # Deterministic tie-break using the first member vector.
            result |= mask
    return result


def similarity(a: int, b: int, dim: int = DEFAULT_DIM) -> float:
    """Return normalized Hamming similarity in [0.0, 1.0]."""
    if dim <= 0:
        raise ValueError("HDC dim must be a positive integer.")
    mask = (1 << dim) - 1
    diff_bits = ((a & mask) ^ (b & mask)).bit_count()
    return round(1.0 - (diff_bits / dim), 4)


class HDCMemory:
    """Lightweight associative memory storing 10,000-bit binary concepts."""

    def __init__(self, dim: int = DEFAULT_DIM) -> None:
        if not isinstance(dim, int) or dim <= 0:
            raise ValueError("HDC dim must be a positive integer.")
        self.dim = dim
        self._vectors: dict[str, int] = {}

    def get_or_create(self, label: str) -> int:
        """Return the stored vector for `label`, generating it if absent."""
        clean = self._clean_label(label)
        if clean not in self._vectors:
            self._vectors[clean] = make_hypervector(clean, dim=self.dim)
        return self._vectors[clean]

    def register(self, label: str) -> dict[str, Any]:
        """Ensure a base concept exists in memory and return metadata."""
        clean = self._clean_label(label)
        vec = self.get_or_create(clean)
        return {
            "label": clean,
            "dim": self.dim,
            "ones": vec.bit_count(),
        }

    def bind_labels(
        self,
        label_a: str,
        label_b: str,
        store_as: str | None = None,
    ) -> dict[str, Any]:
        """XOR-bind two concept vectors and optionally store the result."""
        vec_a = self.get_or_create(label_a)
        vec_b = self.get_or_create(label_b)
        bound = bind(vec_a, vec_b)

        stored_label: str | None = None
        if store_as is not None:
            stored_label = self._clean_label(store_as)
            self._vectors[stored_label] = bound

        return {
            "label": stored_label,
            "inputs": [self._clean_label(label_a), self._clean_label(label_b)],
            "ones": bound.bit_count(),
            "similarity_to_a": similarity(bound, vec_a, dim=self.dim),
            "similarity_to_b": similarity(bound, vec_b, dim=self.dim),
        }

    def bundle_labels(
        self,
        labels: list[str],
        store_as: str | None = None,
    ) -> dict[str, Any]:
        """Majority-vote bundle multiple concept vectors into one prototype."""
        if not isinstance(labels, list) or not labels:
            raise ValueError("HDC bundle requires a non-empty list of labels.")

        cleaned = [self._clean_label(lbl) for lbl in labels]
        vectors = [self.get_or_create(lbl) for lbl in cleaned]
        merged = bundle(vectors, dim=self.dim)

        stored_label: str | None = None
        if store_as is not None:
            stored_label = self._clean_label(store_as)
            self._vectors[stored_label] = merged

        return {
            "label": stored_label,
            "inputs": cleaned,
            "ones": merged.bit_count(),
            "member_similarities": {
                lbl: similarity(merged, vec, dim=self.dim)
                for lbl, vec in zip(cleaned, vectors)
            },
        }

    def query_similar(
        self,
        label: str,
        top_k: int = 5,
        exclude_self: bool = True,
    ) -> list[dict[str, Any]]:
        """Return the top-k stored concepts most similar to `label`."""
        if not isinstance(top_k, int) or top_k <= 0:
            raise ValueError("HDC 'top_k' must be a positive integer.")

        clean = self._clean_label(label)
        target = self.get_or_create(clean)

        scored: list[dict[str, Any]] = []
        for other_label, other_vec in self._vectors.items():
            if exclude_self and other_label == clean:
                continue
            scored.append(
                {
                    "label": other_label,
                    "similarity": similarity(target, other_vec, dim=self.dim),
                }
            )

        scored.sort(key=lambda item: (-item["similarity"], item["label"]))
        return scored[:top_k]

    def stats(self) -> dict[str, Any]:
        """Return compact memory usage statistics."""
        bytes_per_vec = (self.dim + 7) // 8
        count = len(self._vectors)
        return {
            "dim": self.dim,
            "count": count,
            "approx_bytes": count * bytes_per_vec,
        }

    @staticmethod
    def _clean_label(label: str) -> str:
        if not isinstance(label, str) or not label.strip():
            raise ValueError("HDC label must be a non-empty string.")
        return label.strip()
