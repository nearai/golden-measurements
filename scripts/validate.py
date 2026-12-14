"""Validate a golden measurements file.

Usage: validate.py FILE [--previous FILE] [--inputs FILE] [--allow-keys-change]

Checks the schema, the canonical form (sorted keys, two-space indent, one trailing newline), canonical
image names and, with --inputs, that the signing block equals the inputs'. With --previous it also checks the
append-only rules (an OS image entry may gain shapes after the published ones), that published_at does not go
back, that new entries and new shapes have valid_from = published_at + 4 hours, and the keys rules. Exits 1 and prints every problem found.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parent))
from publish import DELAY, TIME_FORMAT, canonical_name, render  # noqa: E402

SCHEMA = Path(__file__).resolve().parents[1] / "schema/golden-measurements.schema.json"


def parse_time(text: str) -> datetime:
    return datetime.strptime(text, TIME_FORMAT).replace(tzinfo=timezone.utc)


def entries(document: dict) -> dict:
    """Every entry of the three maps, keyed by a readable path."""
    flat = {}
    for name, digests in document.get("images", {}).items():
        for digest, entry in digests.items():
            flat[f"images[{name}][{digest}]"] = entry
    for table in ("compose_files", "os_images"):
        for key, entry in document.get(table, {}).items():
            flat[f"{table}[{key}]"] = entry
    return flat


def check_os_entry(path: str, old: dict, current: dict, expected: str) -> list[str]:
    """An OS image entry may change by an added revoked_at and by shapes appended after the published ones."""
    rest = lambda entry: {k: v for k, v in entry.items() if k not in ("revoked_at", "shapes")}
    if rest(current) != rest(old):
        return [f"{path}: altered (only an added revoked_at and appended shapes are allowed)"]
    kept = len(old["shapes"])
    if current["shapes"][:kept] != old["shapes"]:
        return [f"{path}: a published shape was removed, altered or moved (shapes are append-only)"]
    errors, seen = [], [{k: v for k, v in s.items() if k != "valid_from"} for s in old["shapes"]]
    for number, shape in enumerate(current["shapes"][kept:], start=kept):
        label = f"{path}: shapes[{number}]"
        bare = {k: v for k, v in shape.items() if k != "valid_from"}
        if bare in seen:
            errors.append(f"{label} repeats a shape of the entry")
        seen.append(bare)
        if "valid_from" not in shape:
            errors.append(f"{label} is appended without valid_from (expected {expected})")
        elif shape["valid_from"] != expected:
            errors.append(f"{label} valid_from {shape['valid_from']} is not published_at + 4h ({expected})")
    return errors


def check(text: str, previous: dict | None = None, allow_keys_change: bool = False,
          inputs: dict | None = None) -> list[str]:
    """Every problem found in a file's text; empty when it is valid."""
    try:
        document = json.loads(text)
    except ValueError as error:
        return [f"not valid JSON: {error}"]
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    errors = [f"schema: {'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}"
              for e in Draft202012Validator(schema).iter_errors(document)]
    if errors:
        return errors
    if text != render(document):
        errors.append("form: not canonical (sorted keys, two-space indent, one trailing newline)")
    errors += [f"images: name {name!r} is not canonical" for name in document["images"] if canonical_name(name) != name]
    if inputs is not None and document["signing"] != inputs["signing"]:
        errors.append("signing: differs from the signing block of the inputs")
    if previous is None:
        return errors
    published = parse_time(document["published_at"])
    if published < parse_time(previous["published_at"]):
        errors.append("published_at is earlier than the previous file's")
    old, new = entries(previous), entries(document)
    expected = (published + DELAY).strftime(TIME_FORMAT)
    for path, entry in old.items():
        if path not in new:
            errors.append(f"{path}: removed")
            continue
        current = new[path]
        if path.startswith("os_images[") and "revoked_at" not in entry:
            errors += check_os_entry(path, entry, current, expected)
        elif "revoked_at" in entry:
            if current != entry:
                errors.append(f"{path}: revoked_at was changed or removed, or the entry was altered")
        elif {k: v for k, v in current.items() if k != "revoked_at"} != entry:
            errors.append(f"{path}: altered (only an added revoked_at is allowed)")
    errors += [f"{path}: valid_from {entry['valid_from']} is not published_at + 4h ({expected})"
               for path, entry in new.items() if path not in old and entry["valid_from"] != expected]
    if not allow_keys_change:
        old_keys, new_keys = previous["keys"], document["keys"]
        for field in ("kms_root_k256", "app_ids"):
            if old_keys[field] != new_keys[field]:
                errors.append(f"keys.{field}: changed (pass --allow-keys-change to accept)")
        for value in old_keys["accepted_mr_kms"]:
            if value not in new_keys["accepted_mr_kms"]:
                errors.append("keys.accepted_mr_kms: a value was removed")
    return errors


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("file")
    parser.add_argument("--previous")
    parser.add_argument("--inputs", help="inputs file whose signing block the file must carry")
    parser.add_argument("--allow-keys-change", action="store_true")
    args = parser.parse_args(argv)
    previous = json.loads(Path(args.previous).read_text(encoding="utf-8")) if args.previous else None
    inputs = json.loads(Path(args.inputs).read_text(encoding="utf-8")) if args.inputs else None
    errors = check(Path(args.file).read_text(encoding="utf-8"), previous, args.allow_keys_change, inputs)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
