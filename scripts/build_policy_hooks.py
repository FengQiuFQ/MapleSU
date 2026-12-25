#!/usr/bin/env python3
"""Build and package policy hook sidecar modules for APK assets."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "kernel/ultra/policy-hook/build_policy_hook.py"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stage(reports: list[Path], assets: Path) -> dict:
    images = []
    seen = set()
    for path in reports:
        report = json.loads(path.read_text(encoding="utf-8"))
        if report.get("passed") is not True or report.get("controlAbi") != 2:
            raise ValueError(f"unqualified policy sidecar: {path}")
        record = report["module"]
        module = Path(record["path"])
        identity = report["buildId"]
        page = report["facts"]["MSU_PH_PAGE_BYTES"]
        if (identity, page) in seen:
            raise ValueError("duplicate sidecar image")
        seen.add((identity, page))
        relative = Path("maplesu/policy-hook") / f"{identity}.ko"
        target = assets / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(module, target)
        images.append(
            {
                "asset": relative.as_posix(),
                "sha256": digest(target),
                "bytes": target.stat().st_size,
                "buildId": identity,
                "kernelRelease": report["kernelRelease"],
                "pageSize": page,
            }
        )
    document = {
        "schemaVersion": 1,
        "controlAbi": 2,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "images": images,
    }
    assets.mkdir(parents=True, exist_ok=True)
    (assets / "maplesu-policy-hook.json").write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")
    return document


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bundles", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--assets", type=Path, required=True)
    p.add_argument("--ndk", type=Path, required=True)
    p.add_argument("--contract", type=Path, action="append", required=True)
    args = p.parse_args()
    reports = []
    for index, contract in enumerate(args.contract):
        directory = args.output / str(index)
        subprocess.run(
            [sys.executable, str(BUILDER), "--contract", str(contract), "--bundles", str(args.bundles), "--ndk", str(args.ndk), "--out", str(directory)],
            check=True,
            cwd=ROOT,
        )
        reports.append(directory / "build.json")
    stage(reports, args.assets)


if __name__ == "__main__":
    main()
