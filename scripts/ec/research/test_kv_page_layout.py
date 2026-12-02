"""Regressions for tensor reordering and context-specific page identity."""
import unittest
from hashlib import sha256
from struct import pack

from kv_page_layout import PAGE_BYTES, PAGE_TOKENS, PLANES, ROW_BYTES, TOKENS, layout, unpack


class CachePages(unittest.TestCase):
    def setUp(self):
        self.model = sha256(b"weights").digest()
        ids = list(range(TOKENS))
        # Only the second page's first token changes. Later identical token
        # blocks still belong to different causal prefixes.
        branch = ids.copy()
        branch[PAGE_TOKENS] += 1
        self.ids = pack("<1024H", *ids, *branch)
        self.data = b"".join(
            bytes([plane + position // PAGE_TOKENS + (20 if seq and position >= PAGE_TOKENS else 0)]) * ROW_BYTES
            for seq in range(2) for plane in range(PLANES) for position in range(TOKENS))

    def test_branch_and_reordering(self):
        keys, pages = layout(self.data, self.ids, self.model, "site-a")
        self.assertEqual(len(pages), 7)
        self.assertEqual(keys[0][0], keys[1][0])
        for pos in range(1, 4):
            self.assertNotEqual(keys[0][pos], keys[1][pos])
        self.assertEqual(unpack(keys, pages), self.data)
        self.assertEqual(len(pages[keys[1][1]]), PAGE_BYTES)
        self.assertEqual(pages[keys[1][1]][ROW_BYTES * PAGE_TOKENS], 22)

    def test_namespace_and_model_isolation(self):
        first = layout(self.data, self.ids, self.model, "site-a")[0]
        for digest, domain in [(self.model, "site-b"), (sha256(b"other").digest(), "site-a")]:
            second = layout(self.data, self.ids, digest, domain)[0]
            self.assertTrue(set(first[0]).isdisjoint(second[0]))

    def test_divergent_bytes_under_identical_prefix(self):
        changed = bytearray(self.data)
        changed[PLANES * TOKENS * ROW_BYTES] ^= 1
        with self.assertRaisesRegex(ValueError, "unequal page"):
            layout(changed, self.ids, self.model, "site-a")

    def test_bad_shapes_and_tokens(self):
        for data, ids in [(self.data[1:], self.ids), (self.data, self.ids[1:]),
                          (self.data, b"\xff\xff" + self.ids[2:])]:
            with self.assertRaises(ValueError):
                layout(data, ids, self.model, "site-a")
        keys, pages = layout(self.data, self.ids, self.model, "site-a")
        pages[keys[0][0]] = bytes(PAGE_BYTES - 1)
        with self.assertRaisesRegex(ValueError, "page size"):
            unpack(keys, pages)


if __name__ == "__main__":
    unittest.main()
