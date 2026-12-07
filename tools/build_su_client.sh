#!/usr/bin/env bash
#
# Build the L3 su JNI shim (manager/src/main/cpp/maplesu_su.c) for arm64-v8a.
#
# The compile itself lives in tools/build_su_jni_shim.py: this script is the
# human/CLI entry point and Gradle task `buildVerifiedSuShimJni` calls the same
# implementation, so a manual rebuild and the packaged shim cannot drift.
#
# The output name is libmaplesu_l3_su.so on purpose. manager/build.gradle.kts
# publishes the runtime's `maplesu-su` *executable* as lib/arm64-v8a/libmaplesu_su.so
# (build.gradle.kts:241), so a second entry with that exact name would either fail
# the jniLibs merge or shadow the executable. `System.loadLibrary` can only ever load
# a shared object, so the shim carries its own name; NativeSu.LIBRARY must match it.
#
# Usage: tools/build_su_client.sh [output.so]
#   MAPLESU_NDK       NDK root (default: MAPLESU_PROVIDER_NDK, else $ANDROID_HOME/ndk/28.2.13676358)
#   MAPLESU_SU_API    Android API level for the target triple (default 21)
#   MAPLESU_PYTHON    Python 3 interpreter (default: py -3, python3 or python on PATH)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
builder="$here/tools/build_su_jni_shim.py"

python="${MAPLESU_PYTHON:-}"
if [ -z "$python" ]; then
    # Windows has no reliable `python` on PATH (the Store alias exits 9009), so
    # probe the launcher first and only accept an interpreter that actually runs.
    for candidate in "py -3" "python3" "python"; do
        # shellcheck disable=SC2086
        if $candidate -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
            python="$candidate"
            break
        fi
    done
fi
[ -n "$python" ] || { echo "build_su_client: set MAPLESU_PYTHON or put python3 on PATH" >&2; exit 2; }

# shellcheck disable=SC2086
exec $python "$builder" "$@"
