from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from field_receipt_patch import repair_choice, stage, verify


class FieldReceiptPatchTest(unittest.TestCase):
    def test_file_size_in_receipt(self):
        expression = b"receipt = dict(readbacks=4,bytes=payload.stat().st_size())"
        with TemporaryDirectory() as tmp:
            payload = Path(tmp) / "payload"
            for content in (b"", bytes(range(227))):
                payload.write_bytes(content)
                namespace = {"payload": payload}
                with self.assertRaises(TypeError):
                    exec(expression, namespace)
                exec(repair_choice(expression), namespace)
                self.assertEqual(namespace["receipt"], {"readbacks": 4, "bytes": len(content)})

    def test_unexpected_source_is_rejected(self):
        marker = b"bytes=payload.stat().st_size()"
        for data in (b"already fixed", marker + marker):
            with self.subTest(data=data), self.assertRaises(ValueError):
                repair_choice(data)

    def test_changed_output_and_repeated_stage(self):
        members = {"site/choice.py": b"# example\n", "runtime/field_dispatch.py": b"# lock\n"}
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            stage(members, out)
            verify(members, out)
            with self.assertRaises(FileExistsError):
                stage(members, out)
            (out / "runtime/field_dispatch.py").write_bytes(b"other lock")
            with self.assertRaisesRegex(ValueError, "wrong R108.1 member"):
                verify(members, out)


if __name__ == "__main__":
    unittest.main()
