"""Extract factual RFC 9591 vectors, preserving field names and joining hex lines.

Usage: python tools\\import_rfc9591.py rfc9591.txt E.4 output.json
Source: https://www.rfc-editor.org/rfc/rfc9591.txt
"""
import json
import re
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8")
section = sys.argv[2]
text = text[text.index(f"\n{section}.  FROST(") + 1:]
text = re.split(r"\n(?:E\.\d+\.  FROST|Acknowledgments\n)", text, maxsplit=1)[0]
vector = {}
key = None
for line in text.splitlines()[1:]:
    line = line.strip()
    if ": " in line and not line.startswith("//"):
        key, value = line.split(": ", 1)
        vector[key] = value
    elif key and re.fullmatch(r"[a-f0-9]+", line):
        vector[key] += line
assert len(bytes.fromhex(vector["sig"])) in (64, 65, 114)
output = Path(sys.argv[3])
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(json.dumps(vector, indent=2) + "\n", encoding="utf-8")
print(f"Extracted RFC 9591 {section}.")
