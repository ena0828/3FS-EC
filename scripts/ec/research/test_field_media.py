"""Regression checks for evidence media intake. No cluster services are used."""

import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import field_media


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive_bytes(files, lock=None):
    content = io.BytesIO()
    with ZipFile(content, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
        if lock is None:
            lock = "".join(f"{digest(data)}  {name}\n" for name, data in files.items())
        archive.writestr("SHA256SUMS", lock)
    content.seek(0)
    return content


class FieldMediaTest(unittest.TestCase):
    def setUp(self):
        self.files = {"base.zip": b"frozen", "site/说明.md": "现场".encode()}
        override = patch.dict(field_media.BASELINES, {"base.zip": digest(b"frozen")}, clear=True)
        override.start()
        self.addCleanup(override.stop)

    def test_verified_tree_and_existing_target(self):
        with ZipFile(archive_bytes(self.files)) as archive, tempfile.TemporaryDirectory() as root:
            destination = Path(root) / "new release"
            receipt = field_media.verify(archive)
            self.assertEqual(receipt["verified_members"], 2)
            self.assertEqual(receipt["service_starts"], 0)
            field_media.unpack(archive, destination)
            for name, data in self.files.items():
                self.assertEqual((destination / name).read_bytes(), data)
            with self.assertRaises(FileExistsError):
                field_media.unpack(archive, destination)

    def test_wrong_frozen_release(self):
        self.files["base.zip"] = b"other"
        with ZipFile(archive_bytes(self.files)) as archive, self.assertRaises(ValueError):
            field_media.verify(archive)

    def test_changed_material_with_original_digest(self):
        lock = "".join(f"{digest(data)}  {name}\n" for name, data in self.files.items())
        self.files["site/说明.md"] += b"!"
        with ZipFile(archive_bytes(self.files, lock)) as archive, self.assertRaises(ValueError):
            field_media.verify(archive)

    def test_missing_member(self):
        lock = f"{digest(b'frozen')}  base.zip\n"
        with ZipFile(archive_bytes(self.files, lock)) as archive, self.assertRaises(ValueError):
            field_media.verify(archive)

    def test_ambiguous_tree(self):
        for path in ("../outside", "D:/outside", "site", "BASE.ZIP", "/absolute", "site//x"):
            with self.subTest(path=path), ZipFile(archive_bytes({**self.files, path: b"x"})) as archive:
                with self.assertRaises(ValueError):
                    field_media.verify(archive)


if __name__ == "__main__":
    unittest.main()
