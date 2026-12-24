#!/usr/bin/env bash
# Records what the worker does with real captures into profile/worker.profdata.xz, which
# `build.sh --lto` and `--windows` optimize for. Run it again after a new Wireshark version or
# large changes to the worker: code that has changed since is built without the profile.
#
#   worker/packetide-worker/profile.sh [--work DIR] [--jobs N]
#
# The captures: car network traffic made by `cargo xtask bench`, and Wireshark's own ones.
# Needs what `build.sh --lto` does, and libclang-rt-18-dev.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
work="$repo/target/wireshark"
jobs="$(nproc 2>/dev/null || echo 4)"
while [ $# -gt 0 ]; do
	case "$1" in
	--work) work="$2"; shift 2 ;;
	--jobs) jobs="$2"; shift 2 ;;
	*) echo "profile.sh: unknown option $1" >&2; exit 2 ;;
	esac
done

"$here/build.sh" --instrument --work "$work" --jobs "$jobs"
work="$(cd "$work" && pwd)"
raw="$(mktemp -d "$work/profile.XXXXXX")"

# The engine kills its worker, which would lose the measurements. It kills this script instead,
# and the worker, whose input ends then, exits by itself.
cat >"$raw/packetide-worker" <<END
#!/bin/bash
export LLVM_PROFILE_FILE="$raw/%2m.profraw"
"$work/build-profile/run/packetide-worker" "\$@" <&0 &
wait
END
chmod +x "$raw/packetide-worker"

cd "$repo"
cargo build --release -p xtask
bench=("${CARGO_TARGET_DIR:-target}/release/xtask" bench --worker "$raw/packetide-worker" --rounds 1)
unset PACKETIDE_TSHARK
echo "==> measuring"
"${bench[@]}" --packets 20000
# Not every file there is a capture.
find "$work"/wireshark-*/test/captures -maxdepth 1 -type f -print0 |
	{ xargs -0 -P "$jobs" -I{} "${bench[@]}" --file {} || true; } >"$raw/log" 2>&1
echo "==> $(grep -c 'index and colors' "$raw/log") of Wireshark's captures"
while pgrep -f "$work/build-profile/run/packetide-worker" >/dev/null; do sleep 1; done

# Without the functions that nothing ran: they aren't unimportant, only not in these captures.
llvm-profdata merge -sparse -o "$raw/worker.profdata" "$raw"/*.profraw
mkdir -p "$here/profile"
xz -9e -c "$raw/worker.profdata" >"$here/profile/worker.profdata.xz"
rm -rf -- "$raw"
echo "==> wrote $here/profile/worker.profdata.xz"
