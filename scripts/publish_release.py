#!/usr/bin/env python3
"""Generate release metadata (update.json and release notes) for MapleSU."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess

VERSION_CODE_BASE = 101000


def git_output(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--channel", choices=["beta", "stable"], required=True)
    parser.add_argument("--repo", default="FengQiuFQ/MapleSU")
    parser.add_argument("--version-name", required=True)
    parser.add_argument("--version-code", type=int, required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--built-at-utc", default="")
    parser.add_argument("--branch", default="main")
    parser.add_argument("--notes", default="")
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    apk_name = args.apk.name
    apk_sha = sha256(args.apk)
    apk_size = args.apk.stat().st_size
    download_url = f"https://github.com/{args.repo}/releases/download/{args.tag}/{apk_name}"
    built_at = args.built_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    try:
        commits = git_output("log", "-n", "10", "--pretty=format:- %s (%h)")
        head_sha = git_output("rev-parse", "HEAD")
        head_subject = git_output("log", "-n", "1", "--pretty=format:%s")
        head_body = git_output("log", "-n", "1", "--pretty=format:%b").strip()
        head_author = git_output("log", "-n", "1", "--pretty=format:%an")
        head_authored_at = git_output("log", "-n", "1", "--pretty=format:%cI")
    except Exception:
        commits = f"- Release {args.version_name}"
        head_sha = "0" * 40
        head_subject = f"Release {args.version_name}"
        head_body = ""
        head_author = "MapleAutumn"
        head_authored_at = built_at

    custom_notes = (args.notes or os.environ.get("CUSTOM_RELEASE_NOTES", "")).strip()
    manifest_subject = head_subject
    manifest_body = head_body
    if custom_notes:
        notes_body = custom_notes
        if "\n\n" in custom_notes:
            first_line, rest = custom_notes.split("\n\n", 1)
            cleaned_subject = first_line.lstrip("# ").strip().rstrip("。")
            if cleaned_subject:
                manifest_subject = cleaned_subject
                manifest_body = rest.strip()
        else:
            manifest_body = custom_notes
    elif head_body:
        notes_body = f"MapleSU Manager Beta 更新。\n\n{head_body}" if args.channel == "beta" and not head_body.startswith("MapleSU") else head_body
    else:
        usage = (
            "\n\n可直接覆盖安装上一版本，保留应用数据。\n\n"
            "已有 Ultra 部署需使用本版重新修补所选 `boot` 或 `init_boot`，"
            "刷入对应分区与槽位并重启，才能交付新的驻留组件。本版生成的镜像请使用本版或更新版本执行恢复。"
        )
        header = "MapleSU Manager Beta 更新。" if args.channel == "beta" else f"## MapleSU {args.version_name}"
        notes_body = f"{header}\n\n{commits}{usage}"

    notes = (
        f"{notes_body}\n\n"
        f"### 下载信息\n"
        f"- **安装包**: `{apk_name}`（arm64-v8a，Android 12+）\n"
        f"- **SHA-256**: `{apk_sha}`\n"
    )
    (args.out_dir / "RELEASE_NOTES.md").write_text(notes, encoding="utf-8", newline="\n")

    if args.channel == "beta":
        update_doc = {
            "schemaVersion": 1,
            "channel": "nightly",
            "versionName": args.version_name,
            "versionCode": args.version_code,
            "commit": {
                "sha": head_sha,
                "subject": manifest_subject,
                "body": manifest_body,
                "authorName": head_author,
                "authoredAt": head_authored_at,
            },
            "builtAtUtc": built_at,
            "releaseTag": args.tag,
            "branch": args.branch,
            "apk": {
                "name": apk_name,
                "downloadUrl": download_url,
                "sizeBytes": apk_size,
                "sha256": apk_sha,
            },
        }
        (args.out_dir / "update.json").write_text(
            json.dumps(update_doc, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )


if __name__ == "__main__":
    main()
