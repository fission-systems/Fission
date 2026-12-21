"""Shared scalar input inventory, also read by the trusted release tooling."""

import hashlib
import json


def snapshot(root):
    formal = root / "formal"
    here = formal / "conformance"
    files = [root / "Cargo.toml", root / "Cargo.lock", formal / "lean-toolchain",
             formal / "lakefile.toml", formal / "lake-manifest.json",
             root / "crates/fission-solver/Cargo.toml"]
    files.extend((root / "crates/fission-solver/src").rglob("*.rs"))
    files.extend(formal.glob("*.lean"))
    for directory in (here, formal / "Tests", formal / "FissionFormal"):
        files.extend(directory.rglob("*.lean"))
    files.extend(here.glob("*.py"))
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def fingerprint(files):
    data = json.dumps(files, sort_keys=True, separators=(",", ":")) + "\n"
    return hashlib.sha256(data.encode()).hexdigest()
