#!/usr/bin/env python3
"""One-time GeoLite2-Country database download for offline IP lookups.

Usage:
    MAXMIND_LICENSE_KEY=your-key python3 scripts/download-geoip.py [output-dir]

The license key is read from the MAXMIND_LICENSE_KEY environment variable
or from --license-key. It is only needed for this download, never at
runtime. The resulting .mmdb file is gitignored.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

DOWNLOAD_URL = (
    "https://download.maxmind.com/app/geoip_download"
    "?edition_id=GeoLite2-Country&license_key={key}&suffix=tar.gz"
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "output_dir",
        nargs="?",
        default="data/geoip",
        help="directory for the database (default: data/geoip)",
    )
    parser.add_argument(
        "--license-key",
        default=os.environ.get("MAXMIND_LICENSE_KEY", ""),
        help="MaxMind license key (default: MAXMIND_LICENSE_KEY env var)",
    )
    args = parser.parse_args()

    key = args.license_key.strip()
    if not key:
        print(
            "error: no MaxMind license key given (set MAXMIND_LICENSE_KEY or pass --license-key)",
            file=sys.stderr,
        )
        return 1

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / "GeoLite2-Country.mmdb"
    url = DOWNLOAD_URL.format(key=key)

    print("downloading GeoLite2-Country from MaxMind ...")
    request = urllib.request.Request(url, headers={"User-Agent": "dmarc-sentinel/1.0"})
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "geoip.tar.gz"
        try:
            with (
                urllib.request.urlopen(request, timeout=120) as response,
                archive.open("wb") as handle,
            ):
                shutil.copyfileobj(response, handle)
        except urllib.error.HTTPError as exc:
            print(
                f"error: download failed with HTTP {exc.code} (check the license key)",
                file=sys.stderr,
            )
            return 1
        except OSError as exc:
            print(f"error: download failed: {exc}", file=sys.stderr)
            return 1

        try:
            with tarfile.open(archive, "r:gz") as tar:
                members = [m for m in tar.getmembers() if m.name.endswith(".mmdb")]
                if not members:
                    print(
                        "error: no .mmdb inside the archive (the license key may be invalid)",
                        file=sys.stderr,
                    )
                    return 1
                extracted = tar.extractfile(members[0])
                if extracted is None:
                    print("error: could not extract the database", file=sys.stderr)
                    return 1
                with target.open("wb") as handle:
                    shutil.copyfileobj(extracted, handle)
        except tarfile.TarError as exc:
            print(f"error: bad archive: {exc}", file=sys.stderr)
            return 1

    print(f"OK: wrote {target} ({target.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
