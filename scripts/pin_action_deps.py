"""Regenerate action-requirements.txt: PyYAML pinned to the hashes of every file of one release.

    python scripts/pin_action_deps.py [VERSION]

The action installs it with --require-hashes, so a tampered or substituted file is refused.
"""

from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    url = "https://pypi.org/pypi/PyYAML/json"
    with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310 - fixed https URL
        data = json.load(resp)
    version = sys.argv[1] if len(sys.argv) > 1 else data["info"]["version"]
    hashes = sorted({f["digests"]["sha256"] for f in data["releases"][version]})
    lines = [
        "# PyYAML for the GitHub Action, pinned to exact release files. pip refuses any file whose hash differs.",
        "# Regenerate: python scripts/pin_action_deps.py",
        f"pyyaml=={version} \\",
        *[f"    --hash=sha256:{h} \\" for h in hashes],
    ]
    lines[-1] = lines[-1].removesuffix(" \\")
    (ROOT / "action-requirements.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"pinned pyyaml {version} with {len(hashes)} hashes")


if __name__ == "__main__":
    main()
