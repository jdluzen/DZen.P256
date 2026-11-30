"""Extract the ten P-256 (k, r) multiplication vectors from RFC 6979 A.2.5.

Usage: python tools\\import_rfc6979.py path\\to\\rfc6979.txt
Source: https://www.rfc-editor.org/rfc/rfc6979.txt
Only group multiplication is tested; this package does not implement ECDSA.
"""
import json
import re
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8")
text = text[text.index("A.2.5.  ECDSA, 256 Bits (Prime Field)\n"):]
text = text[:text.index("A.2.6.  ECDSA, 384 Bits (Prime Field)\n")]
pattern = r'With (SHA-\d+), message = "([^"]+)":\s+k = ([0-9A-F]+)\s+r = ([0-9A-F]+)'
vectors = [dict(Name=f"{hash_name} {message}", K=k, R=r)
           for hash_name, message, k, r in re.findall(pattern, text)]
assert len(vectors) == 10, len(vectors)
assert all(len(bytes.fromhex(v["K"])) == 32 and len(bytes.fromhex(v["R"])) == 32 for v in vectors)
output = Path(__file__).resolve().parents[1] / "tests" / "DZen.P256.Tests" / "Vectors" / "rfc6979.json"
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
print(f"Extracted {len(vectors)} RFC 6979 multiplication vectors.")
