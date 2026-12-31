"""Validate a golden measurements file.

Usage: validate.py FILE [--previous FILE] [--inputs FILE] [--allow-keys-change]

Checks the schema, the canonical form (sorted keys, two-space indent, one trailing newline), canonical
image names, the references between apps, kms_roots and keys and, with --inputs, that the signing block equals the
inputs'. With --previous it also checks the append-only rules (an OS image entry may gain shapes after the published
ones, a KMS root may gain accepted_mr_kms values after the published ones), that published_at does not go back, that
new entries and new shapes have valid_from = published_at + 4 hours, and the keys rules. Exits 1 and prints every
problem found.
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


def load_json(text: str):
    """json.loads that refuses an object with a repeated member name (json.loads keeps the last one silently)."""
    def pairs(items):
        names = [name for name, _ in items]
        repeated = sorted({name for name in names if names.count(name) > 1})
        if repeated:
            raise ValueError(f"repeated member name {repeated[0]!r}")
        return dict(items)
    return json.loads(text, object_pairs_hook=pairs)


def exact_patterns(node):
    """The schema with every pattern that ends in $ ending in \\Z instead. Python's re.search lets $ match before a
    trailing newline, so a key or value with a trailing newline would pass the schema as a second, distinct entry."""
    if isinstance(node, list):
        return [exact_patterns(item) for item in node]
    if not isinstance(node, dict):
        return node
    end = lambda text: text[:-1] + "\\Z" if text.endswith("$") else text
    fixed = {}
    for name, value in node.items():
        if name == "pattern" and isinstance(value, str):
            fixed[name] = end(value)
        elif name == "patternProperties":
            fixed[name] = {end(k): exact_patterns(v) for k, v in value.items()}
        else:
            fixed[name] = exact_patterns(value)
    return fixed


def entries(document: dict) -> dict:
    """Every entry of the maps, keyed by a readable path."""
    flat = {}
    for name, digests in document.get("images", {}).items():
        for digest, entry in digests.items():
            flat[f"images[{name}][{digest}]"] = entry
    for table in ("compose_files", "os_images", "apps", "kms_roots"):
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


def check_root_entry(path: str, old: dict, current: dict) -> list[str]:
    """A KMS root entry may change by an added revoked_at and by accepted_mr_kms values appended after the published
    ones."""
    rest = lambda entry: {k: v for k, v in entry.items() if k not in ("revoked_at", "accepted_mr_kms")}
    if rest(current) != rest(old):
        return [f"{path}: altered (only an added revoked_at and appended accepted_mr_kms values are allowed)"]
    if current["accepted_mr_kms"][:len(old["accepted_mr_kms"])] != old["accepted_mr_kms"]:
        return [f"{path}: a published accepted_mr_kms value was removed, altered or moved (values are append-only)"]
    if "revoked_at" in current and current["accepted_mr_kms"] != old["accepted_mr_kms"]:
        return [f"{path}: a KMS root that gains revoked_at gains no accepted_mr_kms value in the same file"]
    return []


def check_tables(document: dict) -> list[str]:
    """The rules that tie apps, kms_roots and keys of one file together."""
    roots = document.get("kms_roots", {})
    errors = []
    seen: dict[str, str] = {}
    for key, root in roots.items():
        other = seen.setdefault(root["ca_public_key"], key)
        if other != key:
            errors.append(f"kms_roots[{key}]: ca_public_key is the same as that of kms_roots[{other}]")
    if "apps" not in document:
        return errors
    apps, keys = document["apps"], document["keys"]
    errors += [f"apps[{app_id}]: kms_root is not in kms_roots"
               for app_id, app in apps.items() if app["kms_root"] not in roots]
    for kind, app_id in keys["app_ids"].items():
        app = apps.get(app_id)
        if app is None or app["kind"] != kind:
            errors.append(f"keys.app_ids.{kind}: not in apps with that kind")
        elif "revoked_at" in app:
            errors.append(f"keys.app_ids.{kind}: the app is revoked")
        elif app["kms_root"] != keys["kms_root_k256"]:
            errors.append(f"keys.app_ids.{kind}: the app names another KMS root than keys.kms_root_k256")
    root = roots.get(keys["kms_root_k256"])
    if root is None:
        errors.append("keys.kms_root_k256: not in kms_roots")
    elif "revoked_at" in root:
        errors.append("keys.kms_root_k256: the KMS root is revoked")
    if root is not None and any(value not in root["accepted_mr_kms"] for value in keys["accepted_mr_kms"]):
        errors.append("keys.accepted_mr_kms: a value is not in the accepted_mr_kms of its KMS root")
    return errors


def check(text: str, previous: dict | None = None, allow_keys_change: bool = False,
          inputs: dict | None = None) -> list[str]:
    """Every problem found in a file's text; empty when it is valid."""
    try:
        document = load_json(text)
    except ValueError as error:
        return [f"not valid JSON: {error}"]
    schema = exact_patterns(json.loads(SCHEMA.read_text(encoding="utf-8")))
    errors = [f"schema: {'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}"
              for e in Draft202012Validator(schema).iter_errors(document)]
    if errors:
        return errors
    if text != render(document):
        errors.append("form: not canonical (sorted keys, two-space indent, one trailing newline)")
    errors += [f"images: name {name!r} is not canonical" for name in document["images"] if canonical_name(name) != name]
    if inputs is not None and document["signing"] != inputs["signing"]:
        errors.append("signing: differs from the signing block of the inputs")
    errors += check_tables(document)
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
        elif path.startswith("kms_roots["):
            errors += check_root_entry(path, entry, current)
        elif {k: v for k, v in current.items() if k != "revoked_at"} != entry:
            errors.append(f"{path}: altered (only an added revoked_at is allowed)")
    errors += [f"{path}: a new app names the revoked KMS root {entry['kms_root']}"
               for path, entry in new.items() if path.startswith("apps[") and path not in old
               and "revoked_at" in document.get("kms_roots", {}).get(entry["kms_root"], {})]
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
    previous = load_json(Path(args.previous).read_text(encoding="utf-8")) if args.previous else None
    inputs = load_json(Path(args.inputs).read_text(encoding="utf-8")) if args.inputs else None
    errors = check(Path(args.file).read_text(encoding="utf-8"), previous, args.allow_keys_change, inputs)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
