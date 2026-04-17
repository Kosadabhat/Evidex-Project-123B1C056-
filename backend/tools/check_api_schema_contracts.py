"""Static schema contract checks between frontend TypeScript interfaces and backend Pydantic schemas."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT_DIR / "backend" / "contracts" / "local_api_schema_contracts.json"


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _extract_ts_interface_fields(path: Path, interface_name: str) -> set[str]:
    text = _read_text(path)
    header_pattern = re.compile(rf"export\s+interface\s+{re.escape(interface_name)}\b")
    match = header_pattern.search(text)
    if not match:
        raise ValueError(f"Interface '{interface_name}' not found in {path}")

    start_index = text.find("{", match.end())
    if start_index == -1:
        raise ValueError(f"Interface '{interface_name}' has no opening '{{' in {path}")

    depth = 0
    end_index = -1

    for index in range(start_index, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                end_index = index
                break

    if end_index == -1:
        raise ValueError(f"Interface block for '{interface_name}' is not closed in {path}")

    body = text[start_index + 1 : end_index]
    field_pattern = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\??\s*:")
    fields: set[str] = set()

    for line in body.splitlines():
        field_match = field_pattern.match(line)
        if field_match:
            fields.add(field_match.group(1))

    return fields


def _extract_python_class_fields(path: Path, class_name: str) -> set[str]:
    lines = _read_text(path).splitlines()
    class_pattern = re.compile(rf"^class\s+{re.escape(class_name)}(?:\([^)]*\))?\s*:")

    class_line_index = -1
    class_indent = 0

    for index, line in enumerate(lines):
        if class_pattern.match(line.strip()):
            class_line_index = index
            class_indent = len(line) - len(line.lstrip())
            break

    if class_line_index == -1:
        raise ValueError(f"Class '{class_name}' not found in {path}")

    block_lines: list[str] = []
    for line in lines[class_line_index + 1 :]:
        stripped = line.strip()
        if stripped:
            indent = len(line) - len(line.lstrip())
            if indent <= class_indent:
                break
        block_lines.append(line)

    field_pattern = re.compile(r"^\s+([A-Za-z_][A-Za-z0-9_]*)\s*:")
    fields: set[str] = set()

    for line in block_lines:
        field_match = field_pattern.match(line)
        if field_match:
            fields.add(field_match.group(1))

    return fields


def _validate_contract(contract: dict) -> list[str]:
    errors: list[str] = []

    frontend_file = ROOT_DIR / str(contract["frontend_file"])
    backend_file = ROOT_DIR / str(contract["backend_file"])
    frontend_interface = str(contract["frontend_interface"])
    backend_class = str(contract["backend_class"])
    required_fields = contract.get("required_fields", [])

    if not frontend_file.exists():
        return [f"[{contract['name']}] Missing frontend file: {frontend_file}"]

    if not backend_file.exists():
        return [f"[{contract['name']}] Missing backend file: {backend_file}"]

    try:
        frontend_fields = _extract_ts_interface_fields(frontend_file, frontend_interface)
    except ValueError as exc:
        return [f"[{contract['name']}] {str(exc)}"]

    try:
        backend_fields = _extract_python_class_fields(backend_file, backend_class)
    except ValueError as exc:
        return [f"[{contract['name']}] {str(exc)}"]

    for field_name in required_fields:
        if field_name not in frontend_fields:
            errors.append(
                f"[{contract['name']}] frontend interface {frontend_interface} missing field '{field_name}'"
            )
        if field_name not in backend_fields:
            errors.append(
                f"[{contract['name']}] backend class {backend_class} missing field '{field_name}'"
            )

    return errors


def validate_schema_contract_manifest(manifest_path: Path | None = None) -> list[str]:
    manifest = manifest_path or MANIFEST_PATH
    raw = json.loads(_read_text(manifest))

    contracts = raw.get("contracts")
    if not isinstance(contracts, list):
        raise ValueError("Schema contract manifest must include a 'contracts' list")

    errors: list[str] = []

    for contract in contracts:
        if not isinstance(contract, dict):
            errors.append("Invalid schema contract entry: expected object")
            continue
        errors.extend(_validate_contract(contract))

    return errors


def main() -> int:
    errors = validate_schema_contract_manifest()
    if errors:
        print("API schema contract check failed:")
        for error in errors:
            print(f"- {error}")
        return 1

    print("API schema contract check passed for local manifest.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
