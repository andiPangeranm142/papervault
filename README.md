# PaperVault

Print a file. Lose pages. Get it back, byte for byte.

PaperVault turns a small file into numbered paper shards. Print the sheet,
file it away, and if some pages are later lost, torn, or mistyped, the rest
still rebuild the original file exactly. Recovery is proven by SHA-256, not
by eyeballing the output.

**Discipline: Sprint** (Code Olympics Winter Championship 2026). One Python
file, standard library only, 286 counted lines by the official
`sprint_count.py` in this repo (limit 300). Tests and this README are free
under the Sprint rules and are not counted.

## Run it

You need Python 3. Nothing to install.

```bash
python3 papervault.py demo
```

The demo encodes a sample note, simulates two lost shards and one mistyped
shard, recovers the note, and prints the matching SHA-256. A 37 second
video walkthrough is in [demo.mp4](demo.mp4).

Encode a real file (up to 256 KiB):

```bash
python3 papervault.py encode will.txt
```

That writes `will.txt.papervault.html`, a printable sheet with one numbered
card per shard, and `will.txt.papervault.txt`, the same shards as plain text.
Print the HTML sheet. Parity shards are printed in red.

Recover from a sheet, a text file of shard lines, or standard input:

```bash
python3 papervault.py decode will.txt.papervault.html
python3 papervault.py decode rescued-lines.txt -o will.txt
cat rescued-lines.txt | python3 papervault.py decode -
```

Decode ignores foreign lines and duplicate shards, rejects any shard whose
checksum does not match, and reports exactly which shards were missing,
corrupt, or duplicated. If too few readable shards remain, it says how many
more you need and writes nothing.

Optional passphrase:

```bash
python3 papervault.py encode will.txt --pass
python3 papervault.py decode will.txt.papervault.txt --pass
```

## How it works

The file is split into k data shards, and m parity shards are computed with
Reed-Solomon error correction over GF(256), written from scratch in
`papervault.py`. The parity coefficients form a Cauchy matrix, which is what
guarantees that any k of the k+m shards are enough. Losing pages is the
normal case here, not an error path.

k adapts to file size, aiming at roughly 256 bytes per shard, with
m = max(2, k/3) parity shards. Each shard line carries its number, a CRC32
checksum, and its payload in grouped base32, which survives being retyped by
hand better than hex or base64. A manifest line records the file name, size,
SHA-256, and shard geometry. The decoder strips HTML markup, so the printed
sheet and the text twin decode through the same path, and wrapped lines from
a printer or a scanner paste are stitched back together.

Two implementation choices keep this fast enough in pure Python: multiplying
a shard by a field constant uses `bytes.translate` with a cached 256-entry
table, and shard XOR runs on big integers. Recovery only solves for the
missing data shards, so the matrix being inverted is at most m by m.

## Honest limits

- Files are capped at 256 KiB. Paper is the medium, and a bigger file would
  mean an unreasonable stack of pages. The cap is enforced with a clear
  error, never a silent truncation.
- There is no OCR. Decode input is text: the saved sheet, a scan converted to
  text, or shard lines typed by hand.
- The passphrase layer is PBKDF2 plus a SHAKE-256 keystream with an HMAC tag,
  so a wrong passphrase fails cleanly instead of producing garbage. It is
  reasonable protection for a printed sheet in a drawer. It is not audited
  cryptography, and I would not store a master key behind it alone.
- Anyone holding k shards and no passphrase can rebuild the file. That is the
  point of the tool. Treat the sheet like the file itself.

## Tests

```bash
python3 -m unittest -v
python3 sprint_count.py
```

16 tests cover the parts that must not break: every k-subset of shards
recovering the file, corrupt, duplicate, and foreign shard handling, HTML sheets
decoding, empty and 256 KiB files, the size cap, passphrase round trips and
wrong passphrases, and CLI bad input never producing a traceback.

## Decisions worth naming

- One file, no dependencies. A recovery tool you might run in ten years
  should not need a package index to still exist.
- Base32 with grouped characters and a checksum per shard, because the
  realistic damage model is a human retyping a faded page.
- The decoder is forgiving about everything except the math. Extra lines,
  duplicates, and markup are ignored or reported; a rebuilt file that fails
  its SHA-256 is never written.

## AI usage

AI tools were used during the build window to help write and review the code,
the tests, and this README, and to produce the demo video narration from my
own voice sample. The design, the Reed-Solomon approach, and the final
decisions are mine, and I can explain every part of the code.
