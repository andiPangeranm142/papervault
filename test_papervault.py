"""Tests for PaperVault. Run: python3 -m unittest -v"""
import hashlib
import os
import random
import subprocess
import sys
import tempfile
import unittest

import papervault as pv


def sheet_for(data, name="note.txt", passphrase=None):
    manifest, shards = pv.encode_bytes(name, data, passphrase)
    return pv.render_text(manifest, shards), manifest, shards


class ReedSolomonTests(unittest.TestCase):
    def test_round_trip_with_no_loss(self):
        data = bytes(range(256)) * 3
        manifest, shards = pv.encode_bytes("a.bin", data)
        got, report = pv.decode_sheet(pv.render_text(manifest, shards))
        self.assertEqual(got, data)
        self.assertEqual(report["corrupt"], [])

    def test_recovers_after_losing_all_parity_count_of_shards(self):
        data = random.Random(7).randbytes(5000)
        manifest, shards = pv.encode_bytes("a.bin", data)
        k, m = manifest["k"], manifest["m"]
        kept = shards[m:]  # drop m data shards, keep parity
        text = pv.render_text(manifest, shards)
        lines = [ln for ln in text.splitlines()
                 if not any(ln.startswith(f"SHARD {i}/") for i in range(m))]
        got, report = pv.decode_sheet("\n".join(lines))
        self.assertEqual(got, data)
        self.assertEqual(report["missing"], list(range(m)))
        self.assertEqual(len(kept), k)

    def test_losing_one_too_many_fails_cleanly(self):
        manifest, shards = pv.encode_bytes("a.bin", b"x" * 900)
        m = manifest["m"]
        text = pv.render_text(manifest, shards)
        lines = [ln for ln in text.splitlines()
                 if not any(ln.startswith(f"SHARD {i}/") for i in range(m + 1))]
        with self.assertRaises(pv.VaultError) as ctx:
            pv.decode_sheet("\n".join(lines))
        self.assertIn("need", str(ctx.exception))

    def test_every_subset_of_k_shards_recovers(self):
        import itertools
        data = random.Random(11).randbytes(300)
        manifest, shards = pv.encode_bytes("a.bin", data)
        k, total = manifest["k"], manifest["k"] + manifest["m"]
        full = pv.render_text(manifest, shards).splitlines()
        for keep in itertools.combinations(range(total), k):
            lines = [ln for ln in full
                     if not ln.startswith("SHARD ")
                     or int(ln.split()[1].split("/")[0]) in keep]
            got, _ = pv.decode_sheet("\n".join(lines))
            self.assertEqual(got, data, f"subset {keep}")


class SheetFormatTests(unittest.TestCase):
    def test_corrupt_shard_is_rejected_and_reported(self):
        text, manifest, _ = sheet_for(b"hello paper world" * 40)
        lines = text.splitlines()
        for i, ln in enumerate(lines):
            if ln.startswith("SHARD 0/"):
                head, payload = ln.rsplit(" ", 1)
                flip = "A" if payload[0] != "A" else "B"
                lines[i] = head + " " + flip + payload[1:]
        got, report = pv.decode_sheet("\n".join(lines))
        self.assertEqual(got, b"hello paper world" * 40)
        self.assertEqual(report["corrupt"], [0])

    def test_duplicates_and_foreign_lines_are_ignored(self):
        text, _, _ = sheet_for(b"some data here" * 30)
        shard_line = next(ln for ln in text.splitlines()
                          if ln.startswith("SHARD 1/"))
        messy = "random notes\n" + text + "\n" + shard_line + "\nmore junk\n"
        got, report = pv.decode_sheet(messy)
        self.assertEqual(got, b"some data here" * 30)
        self.assertEqual(report["duplicates"], [1])

    def test_html_sheet_decodes_too(self):
        data = random.Random(3).randbytes(2000)
        manifest, shards = pv.encode_bytes("photo.bin", data)
        got, _ = pv.decode_sheet(pv.render_html(manifest, shards))
        self.assertEqual(got, data)

    def test_foreign_shard_is_excluded_and_file_recovers(self):
        data = b"the real letter contents here" * 40
        text, manifest, _ = sheet_for(data)
        other, _, _ = sheet_for(b"X" * len(data), name="other.txt")
        foreign = next(ln for ln in other.splitlines() if ln.startswith("SHARD 3/"))
        lines = [foreign if ln.startswith("SHARD 3/") else ln
                 for ln in text.splitlines()]
        got, report = pv.decode_sheet("\n".join(lines))
        self.assertEqual(got, data)
        self.assertEqual(report["excluded"], [3])

    def test_garbage_input_fails_cleanly(self):
        with self.assertRaises(pv.VaultError):
            pv.decode_sheet("this is not a sheet at all")
        with self.assertRaises(pv.VaultError):
            pv.decode_sheet("")


class FileTests(unittest.TestCase):
    def test_empty_and_one_byte_files(self):
        for data in (b"", b"\x00", b"a"):
            text, _, _ = sheet_for(data)
            got, _ = pv.decode_sheet(text)
            self.assertEqual(got, data)

    def test_max_size_file_and_over_limit_rejected(self):
        data = random.Random(5).randbytes(pv.MAX_SIZE)
        text, _, _ = sheet_for(data)
        got, _ = pv.decode_sheet(text)
        self.assertEqual(hashlib.sha256(got).hexdigest(),
                         hashlib.sha256(data).hexdigest())
        with self.assertRaises(pv.VaultError):
            pv.encode_bytes("big.bin", b"x" * (pv.MAX_SIZE + 1))

    def test_passphrase_round_trip_and_wrong_passphrase(self):
        text, _, _ = sheet_for(b"secret plans" * 20, passphrase="correct horse")
        got, _ = pv.decode_sheet(text, passphrase="correct horse")
        self.assertEqual(got, b"secret plans" * 20)
        with self.assertRaises(pv.VaultError):
            pv.decode_sheet(text, passphrase="wrong")
        with self.assertRaises(pv.VaultError):
            pv.decode_sheet(text)

    def test_manifest_records_name_size_and_hash(self):
        _, manifest, _ = sheet_for(b"abc", name="keys.txt")
        self.assertEqual(manifest["name"], "keys.txt")
        self.assertEqual(manifest["size"], 3)
        self.assertEqual(manifest["sha256"], hashlib.sha256(b"abc").hexdigest())


class CliTests(unittest.TestCase):
    def run_cli(self, *args, stdin=""):
        return subprocess.run(
            [sys.executable, "papervault.py", *args],
            capture_output=True, text=True, input=stdin,
            cwd=os.path.dirname(os.path.abspath(__file__)))

    def test_bad_input_never_tracebacks(self):
        for args in ([], ["bogus"], ["encode"], ["encode", "/no/such/file"],
                     ["encode", tempfile.gettempdir()], ["decode"],
                     ["decode", "/no/such/sheet"]):
            result = self.run_cli(*args)
            self.assertNotEqual(result.returncode, 0, args)
            self.assertNotIn("Traceback", result.stderr, args)

    def test_encode_decode_via_cli_with_lost_shards(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "will.txt")
            data = b"the spare key is under the blue pot\n" * 30
            with open(src, "wb") as fh:
                fh.write(data)
            result = self.run_cli("encode", src)
            self.assertEqual(result.returncode, 0, result.stderr)
            sheet = src + ".papervault.txt"
            self.assertTrue(os.path.exists(sheet))
            self.assertTrue(os.path.exists(src + ".papervault.html"))
            with open(sheet) as fh:
                lines = fh.read().splitlines()
            damaged = [ln for ln in lines
                       if not ln.startswith(("SHARD 0/", "SHARD 1/"))]
            damaged_path = os.path.join(tmp, "damaged.txt")
            with open(damaged_path, "w") as fh:
                fh.write("\n".join(damaged))
            out = os.path.join(tmp, "recovered.txt")
            result = self.run_cli("decode", damaged_path, "-o", out)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("RECOVERED", result.stdout)
            with open(out, "rb") as fh:
                self.assertEqual(fh.read(), data)

    def test_demo_command_proves_recovery(self):
        result = self.run_cli("demo")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("SHA-256 match", result.stdout)


if __name__ == "__main__":
    unittest.main()
