"""Tag names of releases: prefix + YYYY-MM-DD, with .N appended for a further release on one day.

Usage: tags.py previous|next --prefix PREFIX [--date YYYY-MM-DD] < existing tags, one per line

`previous` prints the newest release tag, or nothing when there is none. `next` prints the tag for --date.
Tags that do not match the prefix and the exact pattern are ignored.
"""
from __future__ import annotations

import argparse
import re
import sys


def parse(tags, prefix: str) -> list[tuple[str, int, str]]:
    """The release tags among tags as (date, suffix, tag), oldest first."""
    pattern = re.compile(re.escape(prefix) + r"([0-9]{4}-[0-9]{2}-[0-9]{2})(?:\.([0-9]+))?")
    found = [(m[1], int(m[2] or 0), tag) for tag in tags if (m := pattern.fullmatch(tag.strip()))]
    return sorted(found)


def previous_tag(tags, prefix: str) -> str:
    found = parse(tags, prefix)
    return found[-1][2] if found else ""


def next_tag(tags, prefix: str, day: str) -> str:
    base = f"{prefix}{day}"
    existing = {tag for _, _, tag in parse(tags, prefix)}
    tag, suffix = base, 0
    while tag in existing:
        suffix += 1
        tag = f"{base}.{suffix}"
    return tag


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("previous", "next"))
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--date")
    args = parser.parse_args(argv)
    tags = sys.stdin.read().splitlines()
    if args.command == "previous":
        print(previous_tag(tags, args.prefix))
    else:
        if not args.date:
            parser.error("--date is required with next")
        print(next_tag(tags, args.prefix, args.date))
    return 0


if __name__ == "__main__":
    sys.exit(main())
