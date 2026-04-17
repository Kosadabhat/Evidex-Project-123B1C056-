"""Offline verifier for signed custody export bundles."""

import json
import sys
from pathlib import Path

from app.utils.signed_export import verify_signed_custody_export_payload


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python tools/verify_custody_export.py <signed_export.json>")
        return 2

    export_path = Path(sys.argv[1])
    if not export_path.exists():
        print(f"File not found: {export_path}")
        return 2

    with export_path.open("r", encoding="utf-8") as file_handle:
        bundle = json.load(file_handle)

    valid = verify_signed_custody_export_payload(bundle)
    print("VALID" if valid else "INVALID")
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
