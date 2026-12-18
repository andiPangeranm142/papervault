#!/usr/bin/env python3
"""PaperVault: print a file, lose pages, get it back byte for byte.

Encode turns a small file into numbered paper shards. Any k of the k+m
shards rebuild the file, so lost or damaged pages are survivable. The
parity shards are Reed-Solomon over GF(256), written from scratch here.
Standard library only. Run `python3 papervault.py demo` to see it work.
"""
import base64, getpass, hashlib, hmac, html, json, os, re, secrets, sys, zlib
from pathlib import Path

MAX_SIZE = 256 * 1024          # paper is the medium; huge files stay digital
SHARD_RE = re.compile(r"^SHARD (\d+)/(\d+) (DATA|PARITY) ([0-9a-fA-F]{8}) ([A-Z2-7= ]+)$")
B32_LINE = re.compile(r"^[A-Z2-7=][A-Z2-7= ]*$")


class VaultError(Exception):
    """A problem the user can fix, reported without a traceback."""


# --- GF(256) arithmetic, primitive polynomial x^8+x^4+x^3+x^2+1 (0x11d) ---
EXP, LOG, _x = [0] * 512, [0] * 256, 1
for _i in range(255):
    EXP[_i], LOG[_x] = _x, _i
    _x = (_x << 1) ^ (0x11D if _x & 0x80 else 0)
EXP[255:] = EXP[:257]


def gf_mul(a, b):
    return 0 if a == 0 or b == 0 else EXP[LOG[a] + LOG[b]]


def gf_inv(a):
    return EXP[255 - LOG[a]]


_tables = {}


def scale(data, coeff):
    """Multiply every byte of a shard by a GF(256) constant."""
    if coeff == 1:
        return data
    if coeff not in _tables:  # bytes.translate does the per-byte work in C
        _tables[coeff] = bytes(gf_mul(coeff, b) for b in range(256))
    return data.translate(_tables[coeff])


def xor(a, b):
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def combine(terms, size):
    """XOR of (coefficient, shard) terms: one Reed-Solomon equation side."""
    acc = bytes(size)
    for coeff, shard in terms:
        acc = xor(acc, scale(shard, coeff))
    return acc


def coeff(parity_row, data_col, k):
    # Cauchy matrix: every square submatrix is invertible, which is exactly
    # the "any k shards recover" property. The x and y sets stay disjoint.
    return gf_inv((k + parity_row) ^ data_col)


def make_parity(data_shards, m):
    k, size = len(data_shards), len(data_shards[0])
    return [combine([(coeff(row, col, k), shard) for col, shard in
                      enumerate(data_shards)], size) for row in range(m)]


def invert(matrix):
    """Gauss-Jordan inverse over GF(256) for the small missing-shard system."""
    n = len(matrix)
    aug = [row[:] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(matrix)]
    for col in range(n):
        pivot = next((r for r in range(col, n) if aug[r][col]), None)
        if pivot is None:
            raise VaultError("shard set cannot rebuild the file; add different shards")
        aug[col], aug[pivot] = aug[pivot], aug[col]
        inv = gf_inv(aug[col][col]); aug[col] = [gf_mul(v, inv) for v in aug[col]]
        for r in range(n):
            if r != col and (factor := aug[r][col]):
                aug[r] = [v ^ gf_mul(factor, q) for v, q in zip(aug[r], aug[col])]
    return [row[n:] for row in aug]


def recover_data(shards, k, m, shard_len):
    """Rebuild missing data shards from whichever parity shards survived."""
    missing = [i for i in range(k) if i not in shards]
    if not missing:
        return [shards[i] for i in range(k)]
    rows = [j for j in range(m) if k + j in shards][:len(missing)]
    # Move known data shards to the right-hand side of each parity equation.
    rhs = [xor(shards[k + j], combine([(coeff(j, i, k), shards[i]) for i in range(k)
                                        if i in shards], shard_len)) for j in rows]
    inverse = invert([[coeff(j, i, k) for i in missing] for j in rows])
    rebuilt = dict(shards)
    rebuilt.update({index: combine(list(zip(inverse[row], rhs)), shard_len)
                    for row, index in enumerate(missing)})
    return [rebuilt[i] for i in range(k)]


# --- optional passphrase layer (its limits are stated honestly in the README) ---
def keystream_crypt(data, passphrase, salt):
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, 200_000)
    stream = hashlib.shake_256(key + salt).digest(len(data))
    return (xor(data, stream) if data else data), key  # stream cipher, tag checked by caller


def encode_bytes(name, data, passphrase=None):
    if len(data) > MAX_SIZE:
        raise VaultError(f"file is {len(data)} bytes; PaperVault limit is {MAX_SIZE} bytes")
    stored, salt, tag = data, b"", ""
    if passphrase:
        salt = secrets.token_bytes(16)
        stored, key = keystream_crypt(data, passphrase, salt)
        tag = hmac.new(key, b"papervault/1" + stored, hashlib.sha256).hexdigest()
    k = min(64, max(4, (len(data) + 255) // 256))
    m, shard_len = max(2, k // 3), max(1, (len(stored) + k - 1) // k)
    padded = stored.ljust(k * shard_len, b"\0")
    data_shards = [padded[i * shard_len:(i + 1) * shard_len] for i in range(k)]
    manifest = {"v": 1, "name": os.path.basename(name) or "recovered.bin", "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(), "k": k, "m": m, "shard_len": shard_len,
                "enc": bool(passphrase), "salt": base64.b32encode(salt).decode(), "tag": tag}
    return manifest, data_shards + make_parity(data_shards, m)


def grouped(raw):
    text = base64.b32encode(raw).decode()
    return " ".join(text[i:i + 8] for i in range(0, len(text), 8))


def shard_line(manifest, index, shard):
    kind = "DATA" if index < manifest["k"] else "PARITY"
    total = manifest["k"] + manifest["m"]
    return f"SHARD {index}/{total} {kind} {zlib.crc32(shard):08x} {grouped(shard)}"


def manifest_line(manifest):
    return "MANIFEST " + grouped(json.dumps(manifest, separators=(",", ":")).encode())


def render_text(manifest, shards):
    k, m = manifest["k"], manifest["m"]
    lines = ["PAPERVAULT SHEET - print me, file me, lose some pages, still recover",
             f"File: {manifest['name']} ({manifest['size']} bytes) SHA-256: {manifest['sha256']}",
             f"Any {k} of the {k + m} shards below rebuild the file. You may lose {m}.",
             manifest_line(manifest), ""]
    lines += [shard_line(manifest, i, s) for i, s in enumerate(shards)]
    lines += ["", "Recover: save the shard lines to a file, then: python3 papervault.py decode <file>"]
    return "\n".join(lines) + "\n"


STYLE = """body{background:#f4eee1;color:#1c1917;font-family:Georgia,serif;margin:0;padding:32px}
main{max-width:820px;margin:auto;background:#fffdf7;padding:40px;box-shadow:0 2px 18px rgba(60,45,20,.18)}
h1{font-size:34px;margin:0 0 4px} .sub{color:#57534e;margin:0 0 20px} .parity h2{color:#b91c1c}
.manifest{font-family:ui-monospace,Menlo,monospace;font-size:11px;word-break:break-all;
background:#f4eee1;padding:12px;border:1px solid #d6cdb8}
.shard{border-top:2px dashed #a8a29e;padding:14px 0;break-inside:avoid}
.shard h2{font-size:28px;margin:0;display:flex;gap:14px;align-items:baseline}
.shard h2 span{font-size:12px;letter-spacing:.18em;color:#78716c}
.payload{font-family:ui-monospace,Menlo,monospace;font-size:12px;line-height:1.7;
word-break:break-all;margin:6px 0 0}
footer{color:#57534e;font-size:14px;border-top:2px dashed #a8a29e;padding-top:14px}
@media print{body{background:#fff;padding:0}main{box-shadow:none}}"""


def render_html(manifest, shards):
    k, m, name = manifest["k"], manifest["m"], html.escape(manifest["name"])
    cards = "\n".join(
        f'<section class="shard {"data" if i < k else "parity"}"><h2>{i + 1:02d}'
        f'<span>{"DATA" if i < k else "PARITY"} shard {i} of {k + m}</span></h2>'
        f'<p class="payload">{shard_line(manifest, i, s)}</p></section>'
        for i, s in enumerate(shards))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>PaperVault sheet - {name}</title><style>{STYLE}</style></head><body><main><h1>PaperVault</h1>
<p class="sub">Print a file. Lose pages. Get it back, byte for byte.<br>
{name} - {manifest['size']} bytes - any {k} of {k + m} shards rebuild it, so {m} may be lost.</p>
<p class="manifest">{manifest_line(manifest)}</p>
{cards}
<footer>To recover, save the shard lines (or this whole page) as text and run
<code>python3 papervault.py decode &lt;file&gt;</code>. Recovered SHA-256 must read {manifest['sha256']}.</footer>
</main></body></html>"""


def _b32decode(text):
    return base64.b32decode((t := text.replace(" ", "").upper()) + "=" * (-len(t) % 8))


def _continuation(lines, i, token, expected=None):
    """Absorb wrapped base32 lines a human or printer may have introduced."""
    while (i + 1 < len(lines) and B32_LINE.match(lines[i + 1] or " ")
           and (expected is None or len(token.replace(" ", "")) < expected)):
        i += 1
        token += " " + lines[i]
    return i, token


def parse_sheet(text):
    if not text or not text.strip():
        raise VaultError("input is empty; feed me a PaperVault sheet")
    lines = [ln.strip() for ln in re.sub(r"<[^>]+>", "\n", html.unescape(text)).splitlines()]
    manifest, entries, i = None, [], 0
    while i < len(lines):
        if lines[i].startswith("MANIFEST ") and manifest is None:
            i, token = _continuation(lines, i, lines[i][len("MANIFEST "):])
            try:
                manifest = json.loads(_b32decode(token))
            except ValueError as exc:
                raise VaultError(f"manifest line is unreadable ({exc}); retype it carefully")
        elif match := SHARD_RE.match(lines[i]):
            index, total, kind, crc, payload = match.groups()
            expected = len(base64.b32encode(bytes(manifest["shard_len"]))) if manifest else None
            i, payload = _continuation(lines, i, payload, expected)
            entries.append((int(index), int(total), kind, crc.lower(), payload))
        i += 1
    if not isinstance(manifest, dict):
        raise VaultError("no readable MANIFEST line; this is not a PaperVault sheet")
    k, m = manifest.get("k", 0), manifest.get("m", 0)
    valid = (manifest.get("v") == 1 and 1 <= k <= 64 and m >= 1 and k + m <= 200
             and 0 <= manifest.get("size", -1) <= MAX_SIZE and manifest.get("shard_len", 0) >= 1
             and isinstance(manifest.get("name"), str) and len(str(manifest.get("sha256", ""))) == 64)
    if not valid:
        raise VaultError("manifest values are out of range; the sheet may be mistyped")
    shards, corrupt, duplicates = {}, [], []
    for index, total, kind, crc, payload in entries:
        try:
            raw = _b32decode(payload)
            ok = (total == k + m and 0 <= index < total and len(raw) == manifest["shard_len"]
                  and kind == ("DATA" if index < k else "PARITY") and f"{zlib.crc32(raw):08x}" == crc)
        except ValueError:
            ok, raw = False, b""
        if not ok:
            corrupt.append(index)
        elif index in shards:
            duplicates.append(index)
        else:
            shards[index] = raw
    report = {"missing": [i for i in range(k + m) if i not in shards], "readable": len(shards),
              "corrupt": sorted(set(corrupt)), "duplicates": sorted(set(duplicates)), "excluded": []}
    return manifest, shards, report


def decode_sheet(text, passphrase=None):
    manifest, shards, report = parse_sheet(text)
    k = manifest["k"]
    if len(shards) < k:
        raise VaultError(f"need {k} readable shards, only {len(shards)} found; "
                         f"find {k - len(shards)} more shard(s)")
    try:
        return _rebuild(manifest, shards, report, passphrase)
    except VaultError as exc:
        # One foreign shard can pass its checksum yet poison the rebuild.
        # With spares available, retry excluding each shard in turn.
        if "SHA-256 check" not in str(exc) or len(shards) <= k:
            raise
        for index in sorted(shards):
            try:
                subset = {i: s for i, s in shards.items() if i != index}
                plain, report = _rebuild(manifest, subset, dict(report), passphrase)
            except VaultError:
                continue
            report["excluded"] = [index]
            return plain, report
        raise


def _rebuild(manifest, shards, report, passphrase):
    k = manifest["k"]
    stored = b"".join(recover_data(shards, k, manifest["m"], manifest["shard_len"]))
    plain = stored[:manifest["size"]]
    if manifest["enc"]:
        if not passphrase:
            raise VaultError("this sheet is passphrase protected; rerun decode with --pass")
        plain, key = keystream_crypt(plain, passphrase, _b32decode(manifest["salt"]))
        tag = hmac.new(key, b"papervault/1" + stored[:manifest["size"]], hashlib.sha256).hexdigest()
        if not hmac.compare_digest(tag, manifest["tag"]):
            raise VaultError("wrong passphrase; nothing was written")
    if hashlib.sha256(plain).hexdigest() != manifest["sha256"]:
        raise VaultError("rebuilt file failed its SHA-256 check; shards are inconsistent")
    report.update(name=manifest["name"], sha256=manifest["sha256"])
    return plain, report


USAGE = """PaperVault - print a file, lose pages, get it back byte for byte.
Usage: python3 papervault.py encode <file> [--pass] | demo
       python3 papervault.py decode <sheet.html|sheet.txt|-> [-o <output>] [--pass]"""


def _passphrase(confirm):
    if env := os.environ.get("PAPERVAULT_PASSPHRASE"):
        return env
    first = getpass.getpass("Passphrase: ")
    if not first:
        raise VaultError("empty passphrase; drop --pass or type one")
    if confirm and first != getpass.getpass("Repeat passphrase: "):
        raise VaultError("passphrases do not match; nothing was written")
    return first


def _encode(path, use_pass):
    if not Path(path).is_file():
        raise VaultError(f"no such file: {path}")
    data = Path(path).read_bytes()
    manifest, shards = encode_bytes(path, data, _passphrase(True) if use_pass else None)
    Path(path + ".papervault.html").write_text(render_html(manifest, shards), "utf-8")
    Path(path + ".papervault.txt").write_text(render_text(manifest, shards), "utf-8")
    k, m = manifest["k"], manifest["m"]
    print(f"OK encoded {manifest['name']} ({len(data)} bytes) into {k + m} shards; "
          f"any {k} rebuild it, {m} may be lost.\n"
          f"Print: {path}.papervault.html   Text twin: {path}.papervault.txt")


def _decode(path, output, use_pass):
    if path == "-":
        text = sys.stdin.read()
    elif Path(path).is_file():
        text = Path(path).read_text("utf-8", errors="replace")
    else:
        raise VaultError(f"no such file: {path}")
    plain, report = decode_sheet(text, _passphrase(False) if use_pass else None)
    if not output:
        output = os.path.basename(report["name"]) or "recovered.bin"
        output = "recovered-" + output if os.path.exists(output) else output
    if os.path.exists(output):
        raise VaultError(f"{output} already exists; choose another name with -o")
    Path(output).write_bytes(plain)
    print(f"RECOVERED {report['name']} ({len(plain)} bytes) -> {output}\n"
          f"Shards readable: {report['readable']}  MISSING: {report['missing']}  "
          f"CORRUPT: {report['corrupt']}  DUPLICATES ignored: {report['duplicates']}\n"
          f"SHA-256 match: {report['sha256']}")


def _demo():
    sample = ("PaperVault demo: the spare key is under the blue pot.\n" * 80).encode()
    manifest, shards = encode_bytes("demo-note.txt", sample)
    lines = [ln for ln in render_text(manifest, shards).splitlines()
             if not ln.startswith(("SHARD 0/", "SHARD 1/"))]
    damaged = re.sub(r"(SHARD 2/\d+ DATA [0-9a-f]+ )([A-Z2-7])",
                     lambda mo: mo.group(1) + ("A" if mo.group(2) != "A" else "B"), "\n".join(lines))
    print(f"Encoded {len(sample)} bytes into {manifest['k'] + manifest['m']} shards "
          f"(any {manifest['k']} rebuild it). Damage: shards 0-1 lost, shard 2 mistyped.")
    plain, report = decode_sheet(damaged)
    assert plain == sample
    print(f"RECOVERED {len(plain)} bytes  MISSING: {report['missing']}  "
          f"CORRUPT: {report['corrupt']}\nSHA-256 match: {report['sha256']}")


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    use_pass, args = "--pass" in args, [a for a in args if a != "--pass"]
    try:
        if args == ["demo"] and not use_pass:
            _demo()
        elif len(args) == 2 and args[0] == "encode":
            _encode(args[1], use_pass)
        elif args[:1] == ["decode"] and (len(args) == 2 or (len(args) == 4 and args[2] == "-o")):
            _decode(args[1], args[3] if len(args) == 4 else None, use_pass)
        else:
            print(USAGE, file=sys.stderr)
            return 2
    except (VaultError, OSError) as exc:
        print(f"error: {getattr(exc, 'strerror', None) or exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
