import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "broker"))
import message_auth as auth


class MessageAuthTests(unittest.TestCase):
    def test_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            auth.initialize(root)
            keys = auth.load_all(root)
            auth.initialize(root)
            self.assertTrue(auth.load_all(root) == keys)
            key = keys["flight"]
            tag = auth.sign(key, "flight", "demo-m01", b"{}")
            self.assertTrue(auth.verify(key, "flight", "demo-m01", b"{}", tag))
            for args in [
                (keys["hotel"], "flight", "demo-m01", b"{}", tag),
                (key, "hotel", "demo-m01", b"{}", tag),
                (key, "flight", "demo-m02", b"{}", tag),
                (key, "flight", "demo-m01", b"{ }", tag),
                (key, "flight", "demo-m01", b"{}", ""),
                (key, "flight", "demo-m01", b"{}", "x" * 64),
            ]:
                self.assertFalse(auth.verify(*args))

    def test_invalid_keys_stop_startup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(RuntimeError):
                auth.load_all(root)
            auth.initialize(root)
            for bad in [b"", auth.load("flight", root)]:
                (root / "hmac_hotel").write_bytes(bad)
                with self.assertRaises(RuntimeError):
                    auth.load_all(root)


if __name__ == "__main__":
    unittest.main()
