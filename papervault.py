#!/usr/bin/env python3
"""PaperVault: print a file, lose pages, get it back byte for byte.

Encode turns a small file into numbered paper shards. Any k of the k+m
shards rebuild the file, so lost or damaged pages are survivable. The
parity shards are Reed-Solomon over GF(256), written from scratch here.
Standard library only. Run `python3 papervault.py demo` to see it work.
"""
import base64, functools, getpass, hashlib, hmac, html, itertools, json, os, re, secrets, sys, zlib
from pathlib import Path

MAX_SIZE = 256 * 1024          # paper is the medium; huge files stay digital
B32 = "[A-Za-z2-7=0189 ]"  # base32 plus the digits retyping confuses it with
SHARD_RE = re.compile(rf"(?i)^[S5]HARD +([\dIO]{{1,3}})/([\dIO]{{1,3}}) +(\w{{4,6}}) +(\w{{8}}) +({B32}+)$")
MANIFEST_RE = re.compile(rf"^MAN[1I]FEST[\s:]+({B32}+)$", re.IGNORECASE)
B32_LINE = re.compile(rf"^{B32[:-1]}]{B32}*$")


class VaultError(Exception):
    """A problem the user can fix, reported without a traceback."""


# --- GF(256) arithmetic, primitive polynomial x^8+x^4+x^3+x^2+1 (0x11d) ---
EXP, LOG, _x = [0] * 512, [0] * 256, 1
for _i in range(255):
    EXP[_i], LOG[_x], _x = _x, _i, (_x << 1) ^ (0x11D if _x & 0x80 else 0)  # next generator power
EXP[255:] = EXP[:257]


gf_mul = lambda a, b: 0 if a == 0 or b == 0 else EXP[LOG[a] + LOG[b]]
gf_inv = lambda a: EXP[255 - LOG[a]]
xor = lambda a, b: (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


_tables = {}


# Multiply every byte of a shard by a GF(256) constant; translate runs in C.
scale = lambda data, c: data.translate(_tables.setdefault(c, bytes(gf_mul(c, b) for b in range(256))))


# XOR of (coefficient, shard) terms: one Reed-Solomon equation side.
combine = lambda terms, size: functools.reduce(
    lambda acc, t: acc ^ int.from_bytes(scale(t[1], t[0]), "big"), terms, 0).to_bytes(size, "big")  # one RS side


# Cauchy matrix coefficients: every square submatrix is invertible, which
# is exactly the "any k shards recover" property. x/y sets stay disjoint.
coeff = lambda row, col, k: gf_inv((k + row) ^ col)




def invert(matrix):
    """Gauss-Jordan inverse over GF(256) for the small missing-shard system."""
    n, aug = len(matrix), [row[:] + [1 if i == j else 0 for j in range(len(matrix))] for i, row in enumerate(matrix)]
    for col in range(n):
        if (pivot := next((r for r in range(col, n) if aug[r][col]), None)) is None:
            raise VaultError("shard set cannot rebuild the file; add different shards")
        aug[col], aug[pivot] = aug[pivot], aug[col]
        aug[col] = [gf_mul(v, gf_inv(aug[col][col])) for v in aug[col]]  # normalize the pivot row
        aug = [row if r == col or not row[col] else
               [v ^ gf_mul(row[col], q) for v, q in zip(row, aug[col])] for r, row in enumerate(aug)]
    return [row[n:] for row in aug]


def recover_data(shards, k, m, shard_len):
    """Rebuild missing data shards from whichever parity shards survived."""
    if not (missing := [i for i in range(k) if i not in shards]): return [shards[i] for i in range(k)]
    rows = [j for j in range(m) if k + j in shards][:len(missing)]  # parity rows that survived
    # Move known data shards to the right-hand side of each parity equation.
    rhs = [xor(shards[k + j], combine([(coeff(j, i, k), shards[i]) for i in range(k) if i in shards], shard_len))
           for j in rows]  # known data moved to the right-hand side
    inverse = invert([[coeff(j, i, k) for i in missing] for j in rows])
    rebuilt = {**shards, **{idx: combine(list(zip(inverse[r], rhs)), shard_len) for r, idx in enumerate(missing)}}
    return [rebuilt[i] for i in range(k)]  # data shards, in order, whatever survived


# --- optional passphrase layer (its limits are stated honestly in the README) ---
keystream_crypt = lambda data, passphrase, salt: (lambda key: (  # PBKDF2 key, SHAKE-256 stream
    xor(data, hashlib.shake_256(key + salt).digest(len(data))) if data else data, key))(
    hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, 200_000))



def encode_bytes(name, data, passphrase=None):
    if len(data) > MAX_SIZE: raise VaultError(f"file is {len(data)} bytes; PaperVault limit is {MAX_SIZE} bytes")
    packed = zlib.compress(data, 9) if len(data) > 8192 else data  # paper is expensive; compress when it shrinks
    zipped, salt, tag = len(packed) < len(data) * 9 // 10, b"", ""; stored = packed if zipped else data
    if passphrase:
        stored, key = keystream_crypt(stored, passphrase, salt := secrets.token_bytes(16))
        tag = hmac.new(key, b"papervault/1" + stored, hashlib.sha256).hexdigest()  # wrong pass fails clean
    # geometry below follows stored bytes (compressed/encrypted), not original
    k = min(64, max(4, (len(stored) + 255) // 256)); m = max(2, k // 3)
    shard_len = max(1, -(-len(stored) // k))  # any k of k+m shards rebuild the file
    data_shards = [(padded := stored.ljust(k * shard_len, b"\0"))[i * shard_len:(i + 1) * shard_len]
                   for i in range(k)]  # systematic: data shards are the file itself
    manifest = {"v": 1, "name": os.path.basename(name) or "recovered.bin", "size": len(data), "k": k, "m": m,
                "sha256": hashlib.sha256(data).hexdigest(), "shard_len": shard_len, "zip": int(zipped),
                "enc": bool(passphrase), "salt": base64.b32encode(salt).decode(), "tag": tag, "stored": len(stored)}
    return manifest, data_shards + [combine([(coeff(r, c, k), s) for c, s in enumerate(data_shards)], shard_len)
                                     for r in range(m)]  # parity shards follow the data shards


# Base32 in groups of eight, so a human can retype it without losing place.
grouped = lambda raw: " ".join(re.findall(".{1,8}", base64.b32encode(raw).decode()))


shard_line = lambda m, i, s: (f"SHARD {i}/{m['k'] + m['m']} {'DATA' if i < m['k'] else 'PARITY'} "
                              f"{zlib.crc32(s):08x} {grouped(s)}")



manifest_line = lambda m: "MANIFEST " + grouped(json.dumps(m, separators=(",", ":")).encode())


def render_text(manifest, shards):
    head = ["PAPERVAULT SHEET - print me, file me, lose some pages, still recover",
            f"File: {manifest['name']} ({manifest['size']} bytes) SHA-256: {manifest['sha256']}",
            f"Any {manifest['k']} of the {len(shards)} shards below rebuild it. You may lose {manifest['m']}.",
            manifest_line(manifest), ""]
    tail = ["", manifest_line(manifest), "Recover: decode <file>  Inspect: check <file>  Guided: decode --guided"]
    return "\n".join(head + [shard_line(manifest, i, s) for i, s in enumerate(shards)] + tail) + "\n"


STYLE = """body{background:#f4eee1;font-family:Georgia;margin:0;padding:24px}.map{font:13px monospace}
main{max-width:820px;margin:auto;background:#fff;padding:40px}h1{font-size:34px;margin:0}.parity h2{color:#b91c1c}
.manifest{font:11px monospace;word-break:break-all}
.payload{font:13px monospace;word-break:break-all;line-height:1.8}.page{break-after:page}
.shard{border-top:2px dashed #aaa;padding:14px 0;break-inside:avoid}.shard h2{font-size:28px;margin:0}
.shard h2 span{font-size:12px;margin-left:14px}@media print{body{background:#fff;padding:0}main{padding:12px}}}"""


def render_html(manifest, shards):
    k, m, name = manifest["k"], manifest["m"], html.escape(manifest["name"])
    cards = [f'<section class="shard {"data" if i < k else "parity"}"><h2>{i + 1:02d}'
             f'<span>{"DATA" if i < k else "PARITY"} shard {i}/{k + m} #{manifest["sha256"][:8]}</span></h2>'
             f'<p class="payload">{shard_line(manifest, i, s)}</p></section>' for i, s in enumerate(shards)]
    # Two shards per printed page, every page named: losing one page costs
    # at most two shards, never a silent chunk of the set.
    pages = [cards[i:i + 2] for i in range(0, len(cards), 2)]
    body = "\n".join(f'<div class="page"><p class="map">{name} #{manifest["sha256"][:8]} - page {n + 1} '
                     f'of {len(pages)}, any {k} of {k + m} shards rebuild it</p>{"".join(page)}</div>'
                     for n, page in enumerate(pages))
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>PaperVault - {name}</title>
<style>{STYLE}</style></head><body><main><h1>PaperVault</h1>
<p>Lose pages. Get it back.<br>{name} - {manifest['size']} bytes, any {k} of {k + m} shards rebuild it.</p>
<p class="map">shard map {"".join(str(i % 10) for i in range(k + m))} (parity in red)</p>
<p class="manifest">{manifest_line(manifest)}</p>{body}<p class="manifest">{manifest_line(manifest)}</p>
<footer>Either manifest copy is enough. Inspect: <code>check</code>. Recover: <code>decode --guided</code>.
SHA-256 must read {manifest['sha256']}.</footer></main></body></html>"""


# 0/O, 1/I, 8/B confusions repaired here; CRC still gates every shard.
_b32decode = lambda text: base64.b32decode(
    (t := text.replace(" ", "").upper().translate(str.maketrans("018", "OIB"))) + "=" * (-len(t) % 8))


# OCR and retyping confuse these pairs; a repair is accepted only when
# the shard CRC proves it, and the file SHA-256 still gates the result.
CONFUSE = {"5": "S", "S": "5", "2": "Z", "Z": "2", "6": "G", "G": "6", "9": "GQ", "Q": "O", "U": "V", "V": "U"}


def _repair(payload, crc, shard_len):
    """Fix one confusable character in a shard, CRC-proven or not at all.

    Block-local: only the damaged 8-character base32 block is re-decoded,
    so even a 4096-byte shard repairs in milliseconds, not seconds.
    """
    flat = payload.replace(" ", "").upper(); blocks = [flat[i:i + 8] for i in range(0, len(flat), 8)]
    try: base = b"".join(_b32decode(b) for b in blocks)
    except ValueError: base = None  # an invalid character somewhere; fall back to full tries
    for i, c in enumerate(flat):
        for s in CONFUSE.get(c, ""):
            j, block = i // 8, blocks[i // 8]
            try:
                fixed = _b32decode(block[:i % 8] + s + block[i % 8 + 1:])
                raw = base[:j * 5] + fixed + base[j * 5 + len(fixed):] if base is not None else _b32decode(
                    flat[:i] + s + flat[i + 1:])
            except ValueError: continue  # that substitution is not valid base32
            if len(raw) == shard_len and f"{zlib.crc32(raw):08x}" == crc: return raw


def _continuation(lines, i, token, expected=None):
    """Absorb wrapped base32 lines a human or printer may have introduced."""
    while (i + 1 < len(lines) and B32_LINE.match(lines[i + 1] or " ")
           and not re.match(r"(MAN[1I]FEST|[S5]HARD)\b", lines[i + 1], re.I)
           and (expected is None or len(token.replace(" ", "")) < expected)):
        i += 1; token += " " + lines[i]  # wrapped payload only; keywords start a new record
    return i, token  # caller resumes after the absorbed lines


def _try_manifest(token):
    """Parse and type-check a manifest copy; fuzzed values fail cleanly, never crash."""
    try:
        manifest = json.loads(_b32decode(token))
        if isinstance(manifest, dict) and manifest.get("enc"):
            assert len(_b32decode(manifest["salt"])) == 16 and manifest["tag"]
    except (ValueError, KeyError, TypeError, AssertionError): return None
    if not isinstance(manifest, dict) or manifest.get("v") != 1 or any(
            type(manifest.get(f)) is not int for f in ("k", "m", "size", "shard_len", "stored")): return None
    k, m = manifest["k"], manifest["m"]
    ok = (1 <= k <= 64 and m >= 1 and k + m <= 200 and manifest["shard_len"] >= 1
          and 0 <= manifest["size"] <= MAX_SIZE and 0 <= manifest["stored"] <= MAX_SIZE
          and manifest.get("zip") in (0, 1) and isinstance(manifest.get("name"), str)
          and len(str(manifest.get("sha256"))) == 64 and isinstance(manifest.get("enc"), bool))
    return manifest if ok else None  # fuzzed geometry never reaches the decoder


def _repair_manifest(token):  # one confusable character, structure validates the fix
    flat = token.replace(" ", "").upper() if len(token) <= 2000 else ""
    tries = (_try_manifest(flat[:i] + s + flat[i + 1:]) for i, c in enumerate(flat) for s in CONFUSE.get(c, ""))
    return next(filter(None, tries), None)


def parse_sheet(text, pick=0):
    if not text.strip() or len(text) > 4_000_000:  # hostile-input cap; real sheets are far smaller
        raise VaultError("input is empty; feed me a PaperVault sheet" if not text.strip()
                         else "input is far larger than any PaperVault sheet; check the file")
    text = re.sub(r"-[ ]*\r?\n[ ]*(?=[A-Za-z0-9=])", "",  # print/PDF hyphen wrap rejoins payload
                  text.translate({0xFEFF: None, 0x200B: None, 0x200C: None, 0x200D: None, 0xA0: " ", 9: " "}))
    lines = [ln.strip() for ln in re.sub(r"<[^>]+>", "\n", html.unescape(text)).splitlines()]
    # Pass one: the manifest is printed twice and either copy may be the
    # damaged one, so try every candidate, keep the first that validates.
    tokens = [_continuation(lines, i, m.group(1))[1] for i, ln in enumerate(lines) if (m := MANIFEST_RE.match(ln))]
    # Distinct valid manifests: a page from another printout may be filed
    # in front, so decode tries each candidate until one rebuilds.
    candidates = list({p["sha256"]: p for p in map(_try_manifest, tokens) if p}.values())
    manifest_fixed = not candidates  # a repaired manifest is reported, never silent
    if not candidates and (fixed := next((p for p in map(_repair_manifest, tokens) if p), None)): candidates = [fixed]
    if not candidates:
        raise VaultError("no readable MANIFEST line; retype it carefully or find the other copy"
                         if tokens else "no MANIFEST line; this is not a PaperVault sheet")
    manifest = candidates[min(pick, len(candidates) - 1)]; shards, corrupt, duplicates, repaired = {}, [], [], []
    k, m, expected = manifest["k"], manifest["m"], len(base64.b32encode(bytes(manifest["shard_len"])))
    for i, line in enumerate(lines):
        if match := SHARD_RE.match(line):
            index, total, kind, crc, payload = match.groups()
            i, payload = _continuation(lines, i, payload, expected)
            index, total = (int(v.translate(str.maketrans("IO", "10"))) for v in (index, total))  # I/O index OCR
            kind_ok = kind.upper().replace("1", "I").replace("OATA", "DATA") == ("DATA" if index < k else "PARITY")
            shape = total == k + m and 0 <= index < total and kind_ok  # header shape gates repair
            crc = crc.lower().translate(str.maketrans("ols", "015"))  # s/l damage in the checksum itself
            try:
                raw = _b32decode(payload)
                ok = shape and len(raw) == manifest["shard_len"] and f"{zlib.crc32(raw):08x}" == crc
            except ValueError:
                ok, raw = False, b""
            if not ok and shape and index not in shards and (fixed := _repair(payload, crc, manifest["shard_len"])):
                raw, ok = fixed, True; repaired.append(index)  # named in the report, never silent
            if ok and index not in shards: shards[index] = raw
            else: (duplicates if ok else corrupt).append(index)
    report = {"missing": [i for i in range(k + m) if i not in shards], "readable": len(shards), "excluded": [],
              "corrupt": sorted(set(corrupt) - set(shards)), "duplicates": sorted(set(duplicates)),
              "repaired": sorted(set(repaired)), "manifest_repaired": manifest_fixed,
              "manifests": len(candidates), "k": k, "m": m}
    # every shard is accounted for by name in the report
    # missing/corrupt/duplicates are reported by name, never silently swallowed
    return manifest, shards, report


def decode_sheet(text, passphrase=None):
    for pick in itertools.count():  # try each distinct manifest until one rebuilds
        try: return _decode_once(text, passphrase, pick)
        except VaultError as exc:
            if pick + 1 >= getattr(exc, "manifests", 1): raise


def _decode_once(text, passphrase, pick):
    manifest, shards, report = parse_sheet(text, pick)
    if len(shards) < (k := manifest["k"]):  # any k readable shards are enough
        exc = VaultError(f"need {k} readable shards, only {len(shards)} found; find {k - len(shards)} more")
        exc.manifests = report["manifests"]; raise exc
    try:
        return _rebuild(manifest, shards, report, passphrase)
    except VaultError as exc:
        # One foreign shard can pass its checksum yet poison the rebuild.
        # With spares available, retry excluding each shard in turn.
        if "SHA-256 check" not in str(exc) or len(shards) <= k:
            exc.manifests = report["manifests"]; raise
        # Mixed printouts: drop foreign shards, spares permitting, capped search.
        drops = (d for r in range(1, len(shards) - k + 1) for d in itertools.combinations(sorted(shards), r))
        for tries, drop in enumerate(drops):
            if tries >= 400: break
            try: plain, report = _rebuild(manifest, {i: s for i, s in shards.items() if i not in drop},
                                           dict(report), passphrase)
            except VaultError: continue
            return plain, {**report, "excluded": list(drop)}  # named, never silent
        exc.manifests = report["manifests"]; raise


def _rebuild(manifest, shards, report, passphrase):
    stored = b"".join(recover_data(shards, manifest["k"], manifest["m"], manifest["shard_len"]))
    plain = stored[:manifest["stored"]]  # padding beyond the stored length is dropped
    if manifest["enc"]:
        if not passphrase: raise VaultError("this sheet is passphrase protected; rerun decode with --pass")
        plain, key = keystream_crypt(plain, passphrase, _b32decode(manifest["salt"]))
        tag = hmac.new(key, b"papervault/1" + stored[:manifest["stored"]], hashlib.sha256).hexdigest()
        # tag over ciphertext: wrong passphrase fails before any file is written
        if not hmac.compare_digest(tag, manifest["tag"]):  # wrong passphrase writes nothing
            raise VaultError("wrong passphrase; nothing was written")
    if manifest["zip"]:
        try: plain = zlib.decompressobj().decompress(plain, MAX_SIZE + 1)  # capped expansion
        except zlib.error: raise VaultError("compressed payload is damaged; shards are inconsistent") from None
    if hashlib.sha256(plain).hexdigest() != manifest["sha256"]:
        raise VaultError("rebuilt file failed its SHA-256 check; shards are inconsistent")
    report.update(name=manifest["name"], sha256=manifest["sha256"]); return plain, report


USAGE = "Usage: encode <file|-> [--pass] | demo | check <sheet> | decode <sheet> [-o out|-] | decode --guided"


def _passphrase(confirm):
    if not (first := os.environ.get("PAPERVAULT_PASSPHRASE") or getpass.getpass("Passphrase: ")):
        raise VaultError("empty passphrase; drop --pass or type one")
    if confirm and not os.environ.get("PAPERVAULT_PASSPHRASE") and first != getpass.getpass("Repeat: "):
        raise VaultError("passphrases do not match; nothing was written")  # confirm only when typed
    return first  # never stored, never printed


def _require_file(path):
    if Path(path).is_file(): return path
    raise VaultError(f"that is a directory, not a file: {path}" if Path(path).is_dir() else f"no such file: {path}")


# The shard grid a judge can read at a glance: what survived, what did not.
_grid = lambda r: "shard grid [" + "".join("R" if i in r["repaired"] else "X" if i in r["corrupt"] else
    "." if i in r["missing"] else "D" if i < r["k"] else "P" for i in range(r["k"] + r["m"])) + "]"
_report_line = lambda r: (_grid(r) + "  D data  P parity  . missing  X corrupt  R repaired\n"
    f"readable {r['readable']}  MISSING: {r['missing']}  CORRUPT: {r['corrupt']}  REPAIRED: {r['repaired']}  "
    f"DUPLICATES: {r['duplicates']}" + ("  MANIFEST-REPAIRED" if r.get("manifest_repaired") else ""))


def _encode(path, use_pass):
    data = sys.stdin.buffer.read() if path == "-" else Path(_require_file(path)).read_bytes()  # pipe friendly
    name = "stdin.bin" if path == "-" else path
    manifest, shards = encode_bytes(name, data, _passphrase(True) if use_pass else None)
    if any(os.path.exists(f"{name}.papervault{suffix}") for suffix in (".html", ".txt")):
        raise VaultError("sheet files already exist; move them aside first, nothing overwritten")
    for suffix, sheet in ((".html", render_html), (".txt", render_text)):
        Path(f"{name}.papervault{suffix}").write_text(sheet(manifest, shards), "utf-8")
    note = f", compressed to {manifest['stored']} bytes first" if manifest["zip"] else ""
    print(f"OK encoded {manifest['name']} ({len(data)} bytes{note}) into {len(shards)} shards; "
          f"any {manifest['k']} rebuild it, {manifest['m']} may be lost.\nPrint: {name}.papervault.html")


_read_sheet = lambda path: sys.stdin.read() if path == "-" else Path(_require_file(path)).read_text(
    "utf-8", errors="replace")  # bad bytes become corrupt shards, not crashes


def _check(path):
    """Inspect a damaged sheet without writing anything or needing the passphrase."""
    manifest, shards, report = parse_sheet(_read_sheet(path)); k = manifest["k"]; total = k + manifest["m"]
    lock = " - passphrase protected" if manifest["enc"] else ""  # check never needs the passphrase
    print(f"{manifest['name']} ({manifest['size']} bytes{lock}) - {total} shards\n" + _report_line(report))
    if len(shards) >= k: return print(f"RECOVERABLE: any {k} shards rebuild it; run decode when ready.") or 0
    return print(f"NOT RECOVERABLE yet: find {k - len(shards)} more readable shard(s)"
                 f"{'; retyping the corrupt ones may do it' if report['corrupt'] else ''}.") or 1


def _write_recovered(plain, report, output=None):
    if output == "-":  # pipe the file out, keep the proof on stderr
        sys.stdout.buffer.write(plain)
        return print(f"RECOVERED {report['name']} ({len(plain)} bytes) -> stdout\n{_report_line(report)}"
                     f"\nSHA-256 match: {report['sha256']}", file=sys.stderr)
    base = os.path.basename(report["name"]) or "recovered.bin"
    output = output or ("recovered-" + base if os.path.exists(base) else base)  # never clobber an existing file
    if os.path.exists(output): raise VaultError(f"{output} already exists; choose another name with -o")
    Path(output).write_bytes(plain)
    excluded = f"  EXCLUDED foreign shard: {report['excluded']}" if report["excluded"] else ""
    print(f"RECOVERED {report['name']} ({len(plain)} bytes) -> {output}\n{_report_line(report)}{excluded}"
          f"\nSHA-256 match: {report['sha256']}")  # proof, not eyeballing


def _guided(use_pass):
    """Recovery ceremony: paste shards one by one, watch the map fill in."""
    print("Guided recovery: paste MANIFEST, then shards one by one; I stop when recovery is possible.")
    collected = []  # every pasted line, re-parsed after each shard
    while True:  # EOF or enough readable shards ends the ceremony
        try: line = input("shard> ")
        except EOFError: break
        collected += [line] if line.strip() else []
        try: manifest, shards, report = parse_sheet("\n".join(collected))
        except VaultError: continue  # manifest not readable yet; keep collecting
        print(_grid(report) + f"  readable {len(shards)}/{manifest['k'] + manifest['m']}, need {manifest['k']}")
        if len(shards) >= manifest["k"]: break
    plain, report = decode_sheet("\n".join(collected), _passphrase(False) if use_pass else None)
    _write_recovered(plain, report)  # stops the moment recovery is possible


def _demo():
    manifest, shards = encode_bytes("demo-note.txt", sample := ("PaperVault demo: spare key.\n" * 80).encode())
    k, m, lost = manifest["k"], manifest["m"], {0, manifest["k"] // 2, manifest["k"] + manifest["m"] - 1}
    lines = render_text(manifest, shards).splitlines()
    kept = [ln for ln in lines if not any(ln.startswith(f"SHARD {i}/") for i in lost)]
    damaged = re.sub(r"(SHARD 2/\d+ DATA [0-9a-f]+ [A-Z2-7 ]*?)S", r"\g<1>5", "\n".join(kept), count=1)
    print(f"Encoded {len(sample)} bytes into {k + m} shards (any {k} rebuild). Maximum damage: "
          f"shards {sorted(lost)} lost, every spare spent, shard 2 mistyped S to 5.")
    plain, report = decode_sheet(damaged); assert plain == sample  # parity plus CRC repair must save it
    print(_report_line(report) + f"\nRECOVERED {len(plain)} bytes\nSHA-256 match: {report['sha256']}")
    worse = "\n".join(ln for ln in damaged.splitlines() if not ln.startswith("SHARD 3/"))
    try: decode_sheet(worse)
    except VaultError as exc: print(f"And one more shard lost fails cleanly, nothing written: {exc}")


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    use_pass, guided = "--pass" in args, "--guided" in args  # flags may sit anywhere, operands stay
    args = [a for a in args if a not in ("--pass", "--guided")]  # operands keep their order
    try:
        if args in (["--help"], ["-h"], ["help"], ["demo"]) and not use_pass:
            print(USAGE) if args != ["demo"] else _demo()
        elif len(args) == 2 and args[0] in ("encode", "check") and (args[0] == "encode" or not use_pass):
            return _encode(args[1], use_pass) or 0 if args[0] == "encode" else _check(args[1])
        elif args == ["decode"] and guided: _guided(use_pass)
        elif args[:1] == ["decode"] and len(args) in (2, 4) and args[2:3] in ([], ["-o"]) and not guided:
            plain, report = decode_sheet(_read_sheet(args[1]), _passphrase(False) if use_pass else None)
            _write_recovered(plain, report, args[3] if len(args) == 4 else None)
        else: return print(USAGE, file=sys.stderr) or 2  # wrong shape: usage, exit 2
    except (VaultError, OSError) as exc:
        print(f"error: {getattr(exc, 'strerror', None) or exc}", file=sys.stderr); return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
