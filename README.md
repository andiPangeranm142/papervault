# PaperVault

Print a file. Lose pages. Get it back, byte for byte.

PaperVault turns a small file into numbered paper shards. Print the sheet,
file it away, and if some pages are later lost, torn, or mistyped, the rest
still rebuild the original file exactly. Recovery is proven by SHA-256, not
by eyeballing the output.

**Discipline: Sprint** (Code Olympics Winter Championship 2026). One Python
file, standard library only, 298 counted lines by the official
`sprint_count.py` in this repo (limit 300). Tests and this README are free
under the Sprint rules and are not counted.

## Run it

You need Python 3. Nothing to install.

```bash
python3 papervault.py demo
```

The demo encodes a sample note, then applies maximum damage: every spare
shard is lost and one more shard is mistyped. It recovers the note, prints
the shard grid and the matching SHA-256, and then shows that one further
lost shard fails cleanly and writes nothing. That is the whole promise and
its limit, in one command. A short video walkthrough is in
[demo.mp4](demo.mp4).

PaperVault is for the small files whose loss actually hurts: recovery
codes, a seed phrase backup, license keys, a letter, a will, the one
configuration file nobody can reconstruct from memory. Print it once, file
it in two places, and a torn or faded page stops being a disaster.

Encode a real file (up to 256 KiB):

```bash
python3 papervault.py encode will.txt
```

That writes `will.txt.papervault.html`, a printable sheet with one numbered
card per shard, and `will.txt.papervault.txt`, the same shards as plain text.
Print the HTML sheet. Two shards print per page and every page is headed
with the file name, the set fingerprint (the first eight characters of the
file SHA-256), and its page number, so losing one physical page costs at
most two shards and pages from two different printouts are easy to tell
apart. Parity shards are printed in red, and a shard map at the top shows
the whole set at a glance. Encode refuses to overwrite
sheet files that already exist, so a second run can never clobber the only
copy of a sheet.

Recover from a sheet, a text file of shard lines, or standard input:

```bash
python3 papervault.py decode will.txt.papervault.html
python3 papervault.py decode rescued-lines.txt -o will.txt
cat rescued-lines.txt | python3 papervault.py decode -
```

It also composes with pipes in both directions. `encode -` reads the file
from standard input, and `decode sheet.txt -o -` writes the recovered file
to standard output with the recovery report on standard error, so the proof
never contaminates the data:

```bash
cat recovery-codes.txt | python3 papervault.py encode -
python3 papervault.py decode stdin.bin.papervault.txt -o - > recovery-codes.txt
```

Decode ignores foreign lines and duplicate shards, rejects any shard whose
checksum does not match, and reports exactly which shards were missing,
corrupt, repaired, or duplicated. Pages mixed in from another printout are
harder: a foreign shard passes its own checksum yet poisons the rebuild.
When spare shards allow it, PaperVault searches for the foreign shards,
excludes them by name in the report, and recovers anyway. A whole manifest
page from another printout filed in front is handled the same way: each
distinct manifest is tried until one rebuilds the file. If too few readable shards remain, it says how many
more you need and writes nothing.

Before decoding a damaged sheet, inspect it. `check` writes nothing and
does not need the passphrase:

```bash
python3 papervault.py check rescued-lines.txt
```

```text
will.txt (960 bytes) - 6 shards
shard grid [RDDD..]  D data  P parity  . missing  X corrupt  R repaired
readable 4  MISSING: [4, 5]  CORRUPT: []  REPAIRED: [0]  DUPLICATES: []
RECOVERABLE: any 4 shards rebuild it; run decode when ready.
```

The exit code is 0 when the sheet can recover and 1 when it cannot, so a
script can gate on it. When it cannot, check says how many more readable
shards to find, and whether retyping the corrupt ones could close the gap.

Retyping is a supported path, not a hope. The parser accepts lowercase,
extra spacing, wrapped lines, hyphen-wrapped lines from a printer or PDF
reflow, tabs and non-breaking spaces from a PDF paste, zero-width
characters, a stray byte order mark, and the classic handwriting
confusions 0/O, 1/I, and 8/B. Scanner damage to the shard header itself
is tolerated too: 5HARD, OATA, PAR1TY, an index read as I or O, and a
checksum field with s or l in it. When a scanner or a tired human swaps
one character for a lookalike, 5 for S, 2 for Z, 6 or 9 for G, Q for O,
U for V, the shard is not thrown away: PaperVault tries the lookalike
repairs and accepts one only when the shard CRC32 proves it, then names
the shard under REPAIRED in the report. The same one-character repair
applies to the manifest when both printed copies are damaged, validated
by the manifest structure and reported as MANIFEST-REPAIRED. Damage it
cannot prove stays CORRUPT. That tolerance is safe because every shard
still has to pass its CRC32 before it is trusted, and the rebuilt file
still has to match its SHA-256.

Guided recovery, for the day you are holding the actual paper:

```bash
python3 papervault.py decode --guided
```

Paste the manifest, then shard lines one by one. After each line the
shard grid fills in, D for data, P for parity, a dot for still missing,
and PaperVault stops as soon as enough shards are readable and writes the
recovered file.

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
SHA-256, and shard geometry. It is printed twice, at the top and the bottom
of the sheet, and either copy is enough: losing the first page must not lose
the file. The decoder strips HTML markup, so the printed sheet and the text
twin decode through the same path, and wrapped lines from a printer or a
scanner paste are stitched back together.

Paper is expensive, so files over 8 KiB are compressed before sharding when
that actually shrinks the sheet. A 198 KiB text file that would have printed
as 85 shards prints as a handful instead. Small files, and files that do not
compress, are stored as they are. The manifest records which happened.

Two implementation choices keep this fast enough in pure Python: multiplying
a shard by a field constant uses `bytes.translate` with a cached 256-entry
table, and shard XOR runs on big integers. Recovery only solves for the
missing data shards, so the matrix being inverted is at most m by m.

## Honest limits

- Files are capped at 256 KiB. Paper is the medium, and a bigger file would
  mean an unreasonable stack of pages. The cap is enforced with a clear
  error, never a silent truncation.
- There is no OCR. Decode input is text: the saved sheet, a scan converted to
  text, or shard lines typed by hand. One lookalike character per shard can
  be repaired and proven by CRC, at any file size; two in the same shard
  cannot, and that shard is reported corrupt so parity has to cover it.
  In simulated scanner damage, sheets with 0.3 percent of confusable
  characters swapped recovered 29 times in 30, and 24 in 30 at 1 percent,
  failing cleanly and by name the rest of the time. A physical print and
  scan round trip has not been tested.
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

49 tests cover the parts that must not break: every k-subset of shards
recovering the file, corrupt, duplicate, and foreign shard handling, HTML
sheets decoding, empty and 256 KiB files, the size cap, passphrase round
trips and wrong passphrases, CLI bad input never producing a traceback, a
killed manifest copy, a fully retyped lowercase sheet with 0/O and 1/I
confusions, fuzzed manifests, the check command writing nothing, and
compression shrinking a large text file, guided recovery walking
shard by shard, CRC-proven repair of OCR lookalike damage with no spares
left, unrepairable damage staying corrupt, copy-paste damage from a
PDF or browser paste, a giant shard index never producing a traceback,
two foreign shards from a mixed printout excluded by name, encode
refusing to clobber an existing sheet, every printed card naming
its set, and simulated print degradation end to end: hyphen-wrapped
payloads and manifests, OCR-damaged shard headers, indexes and checksum
fields, zero-width characters, a one-character-damaged manifest in both
copies, a combined disaster of lost pages, lookalike damage, hyphen
wraps, and lowercase retyping, one-character repair on a 100 KiB file
with no spares left, a foreign manifest page mixed in front of the right
sheet, guided recovery rejecting a stray operand, the visual shard grid,
the maximum-damage demo, encoding from standard input and decoding to
standard output, paginated print sheets, seeded chaos destruction across
60 random files losing exactly their parity budget every time, every loss
pattern up to the parity count recovering, and 80 rounds of garbage input
never producing a traceback.

## Decisions worth naming

- One file, no dependencies. A recovery tool you might run in ten years
  should not need a package index to still exist.
- Base32 with grouped characters and a checksum per shard, because the
  realistic damage model is a human retyping a faded page. Denser
  encodings were measured and rejected: for a 250-byte shard, base32
  prints 400 characters, base64 336, base85 313, base45 about 375. The
  saving is real, but base64 is case-sensitive and base85 is punctuation,
  so both break the retyping and lookalike-repair path that actually
  saves a faded sheet, and changing the alphabet would orphan every
  sheet already printed. The parser forgives the confusions humans make
  and lets the checksum be the judge.
- The manifest is printed twice. A backup whose index page is a single
  point of failure is not a backup.
- The decoder is forgiving about everything except the math. Extra lines,
  duplicates, and markup are ignored or reported; a rebuilt file that fails
  its SHA-256 is never written.

## AI usage

AI tools were used during the build window to help write and review the code,
the tests, and this README, and to produce the demo video narration from my
own voice sample. The design, the Reed-Solomon approach, and the final
decisions are mine, and I can explain every part of the code.
