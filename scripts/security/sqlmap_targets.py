#!/usr/bin/env python3
"""sqlmap_targets.py — derive the sqlmap target files from the scan-target
endpoint manifest (target/scan-target.endpoints.json, produced by
`cargo xtask scan-target` from the xtest fixture registry).

usage:
    sqlmap_targets.py --manifest target/scan-target.endpoints.json \
        --base http://127.0.0.1:8057 --urls sqlmap-urls.txt --posts sqlmap-posts.tsv

Emits:
* ONE URL per GET endpoint into sqlmap-urls.txt (sqlmap `-m` multi-target
  file): endpoints that carry query params (filters, search, sort, aggregate,
  page/limit grammar) plus the path-only vectors (server slices).
* ONE `<path>\\t<url>\\t<json-body>` line per POST endpoint into
  sqlmap-posts.tsv (sqlmap `-u URL --data BODY` runs, one per line) — POST
  bodies land on the throwaway seeded sqlite, by design and loudly.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--urls", required=True)
    parser.add_argument("--posts", required=True)
    args = parser.parse_args()

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    endpoints = manifest.get("endpoints") or []
    if not endpoints:
        print("sqlmap_targets: manifest has no endpoints — was scan-target booted?", file=sys.stderr)
        return 1

    base = args.base.rstrip("/")
    urls: list[str] = []
    posts: list[tuple[str, str, str]] = []
    for endpoint in endpoints:  # already id-sorted by the manifest builder
        method = endpoint.get("method")
        path = endpoint.get("path") or ""
        query = endpoint.get("query") or ""
        full = f"{base}{path}{'?' + query if query else ''}"
        if method == "GET":
            urls.append(full)
        elif method == "POST":
            body = endpoint.get("body") or ""
            if not body:
                body = json.dumps({"title": "scan-probe", "views": 1, "published": True})
            posts.append((endpoint.get("id", "post"), full, body))

    Path(args.urls).write_text("\n".join(urls) + "\n", encoding="utf-8")
    Path(args.posts).write_text(
        "\n".join(f"{ident}\t{url}\t{body}" for ident, url, body in posts) + "\n",
        encoding="utf-8",
    )

    print(
        f"sqlmap_targets: {len(urls)} GET url(s), {len(posts)} POST target(s) "
        f"from {len(endpoints)} fixture endpoint(s)"
    )
    for url in urls:
        print(f"sqlmap_targets: GET {url}")
    for ident, url, _ in posts:
        print(f"sqlmap_targets: POST {url} ({ident})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
