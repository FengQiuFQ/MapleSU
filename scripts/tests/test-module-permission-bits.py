"""Execute the production permission checks in a selected shell, or emit a device fixture."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser()
parser.add_argument("--assets", type=Path, default=ROOT / "manager/src/main/assets/maplesu/modules")
parser.add_argument("--shell", default="C:/Program Files/Git/bin/bash.exe" if os.name == "nt" else "/bin/bash")
parser.add_argument("--emit", type=Path)
args = parser.parse_args()
runner = (args.assets / "run.sh").read_text()
boot = (args.assets / "boot.sh").read_text()
parent = runner[runner.index('      owner=$(stat'):runner.index('\n    fi\n  done', runner.index('      owner=$(stat'))]
ledger = runner[runner.index('      mode=$(stat', runner.index('for file in "$ledger"')):runner.index('\n    fi\n  done', runner.index('for file in "$ledger"'))]
recovery = boot[boot.index('protected_recovery_path() {'):]
recovery = recovery[:recovery.index('\n}') + 2]
script = '''#!/bin/sh
stat() {
  case "$2" in
    %a) printf '%s\\n' "$fixture_mode" ;;
    %u) printf '%s\\n' "$fixture_uid" ;;
    %g) printf '%s\\n' "$fixture_gid" ;;
    %u:%g) printf '%s:%s\\n' "$fixture_uid" "$fixture_gid" ;;
    *) return 64 ;;
  esac
}
check_parent() (
  parent=/dev/null
''' + parent + '''
)
check_ledger() (
  file=/dev/null
''' + ledger + '\n)\n' + recovery + '\n'
count = 0
for mode in (0o444, 0o600, 0o602, 0o620, 0o640, 0o644, 0o660, 0o664, 0o666,
             0o700, 0o710, 0o750, 0o755, 0o770, 0o771, 0o775, 0o777, 0o1777, 0o4755):
    for uid in (0, 1000, 10001):
        for gid in (0, 1000, 10001):
            script += f'fixture_mode={mode:o}; fixture_uid={uid}; fixture_gid={gid}\n'
            expected = {
                'check_parent': uid in (0, 1000) and not mode & 0o2 and (not mode & 0o20 or gid in (0, 1000)),
                'check_ledger': not mode & 0o22,
                'protected_recovery_path /dev/null': uid == gid == 0 and not mode & 0o22,
            }
            for command, allowed in expected.items():
                count += 1
                script += f'if {command}; then actual=0; else actual=1; fi\n'
                script += f'[ "$actual" = {0 if allowed else 1} ] || {{ echo "FAIL case={count} mode={mode:o} uid={uid} gid={gid}"; exit 1; }}\n'
script += f'echo "PASS: {count} production permission checks"\n'
if args.emit:
    args.emit.write_text(script, newline="\n")
else:
    with tempfile.TemporaryDirectory(prefix="maplesu-permissions-") as directory:
        fixture = Path(directory) / "test.sh"
        fixture.write_text(script, newline="\n")
        subprocess.run([args.shell, str(fixture)], check=True)
