#!/usr/bin/env python3
"""Verify actual APK/AAB AAPT-decoded BRM1 assets against canonical gzip packs."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1] / "app/src/main/assets/maps"
REGIONS = ("mauritius", "uk", "world")
MAX_BYTES = 2_000_000


def check(condition, message):
    if not condition:
        raise ValueError(message)


def verify(artifact):
    prefix = "base/assets/maps/" if artifact.suffix == ".aab" else "assets/maps/"
    check(artifact.suffix in (".aab", ".apk"), "Expected APK or AAB")
    with zipfile.ZipFile(artifact) as archive:
        names = archive.namelist()
        for region in REGIONS:
            folder = ROOT / region
            metadata = json.loads((folder / "metadata.json").read_text())
            source = (folder / "roads.brm.gz").read_bytes()
            check(len(source) == metadata["compressed_bytes"] <= MAX_BYTES, f"{region}: source size mismatch")
            check(hashlib.sha256(source).hexdigest() == metadata["compressed_sha256"], f"{region}: source hash mismatch")
            with gzip.GzipFile(fileobj=io.BytesIO(source)) as stream:
                decoded = stream.read(MAX_BYTES + 1)
            check(0 < len(decoded) <= MAX_BYTES and decoded[:4] == b"BRM1", f"{region}: invalid decoded source")
            name = f"{prefix}{region}/roads.brm"
            check(names.count(name) == 1 and name + ".gz" not in names, f"{region}: missing, duplicate or unexpected packaged map asset")
            info = archive.getinfo(name)
            check(info.file_size == len(decoded), f"{region}: packaged decoded length mismatch")
            with archive.open(info) as stream:
                actual = stream.read(MAX_BYTES + 1)
            check(actual == decoded, f"{region}: packaged bytes mismatch")
            print(f"{artifact.name}: {name} {len(actual)} bytes SHA-256 {hashlib.sha256(actual).hexdigest()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("artifacts", nargs="+", type=Path)
    args = parser.parse_args()
    for artifact in args.artifacts:
        verify(artifact)
