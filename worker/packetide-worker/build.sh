#!/usr/bin/env bash
# Builds packetide-worker (and the matching tshark the oracle compares against) from the
# pinned Wireshark release plus Packetide's patch, then optionally stages a relocatable
# worker folder for the app.
#
#   worker/packetide-worker/build.sh [--work DIR] [--stage DIR] [--jobs N] [--no-tshark]
#
#   --work DIR    where the source, build tree and download live (default: target/wireshark)
#   --stage DIR   copy the worker, its libraries and data files to DIR/worker, the folder
#                 the app looks for next to its executable (see packetide-engine::find_worker)
#   --jobs N      parallel build jobs (default: all CPUs)
#   --no-tshark   don't build tshark (only needed by `cargo xtask oracle`)
#
# Re-running is incremental: the download is reused once its checksum matches, and the patch
# is applied only if it isn't already.
#
# Linux build dependencies (Ubuntu 24.04 names): cmake ninja-build gcc g++ flex bison perl
# python3 libglib2.0-dev libpcre2-dev zlib1g-dev libgcrypt20-dev libc-ares-dev libpcap-dev
# libgnutls28-dev libxml2-dev liblz4-dev libzstd-dev libnghttp2-dev libbrotli-dev
# libspeexdsp-dev libnl-3-dev libnl-route-3-dev libicu-dev
#
# Windows builds use Wireshark's own Windows toolchain and are not covered by this script.

set -euo pipefail

WS_VERSION=5.0.1
WS_SHA256=5be0b0432a0d9db9a178d71ac3f58b7fc6b53471bfcbdd18be93d4caf79aa251
WS_URL="https://2.na.dl.wireshark.org/src/all-versions/wireshark-${WS_VERSION}.tar.xz"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
work="$repo/target/wireshark"
stage=""
jobs="$(nproc 2>/dev/null || echo 4)"
tshark=1

while [ $# -gt 0 ]; do
	case "$1" in
	--work) work="$2"; shift 2 ;;
	--stage) stage="$2"; shift 2 ;;
	--jobs) jobs="$2"; shift 2 ;;
	--no-tshark) tshark=0; shift ;;
	-h | --help) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) echo "build.sh: unknown option $1 (try --help)" >&2; exit 2 ;;
	esac
done

for tool in cmake ninja curl sha256sum tar patch; do
	command -v "$tool" >/dev/null || { echo "build.sh: $tool is required" >&2; exit 1; }
done

mkdir -p "$work"
work="$(cd "$work" && pwd)"
tarball="$work/wireshark-${WS_VERSION}.tar.xz"
src="$work/wireshark-${WS_VERSION}"
build="$work/build"
patch_file="$here/patches/wireshark-v${WS_VERSION}-packetide.patch"

verify() { echo "${WS_SHA256}  $1" | sha256sum --check --status; }

# 1. Pinned source, checked against the release's published SHA-256.
if [ ! -f "$tarball" ] || ! verify "$tarball"; then
	echo "==> downloading Wireshark ${WS_VERSION}"
	curl --fail --location --silent --show-error -o "$tarball.part" "$WS_URL"
	verify "$tarball.part" || { echo "build.sh: checksum mismatch for $WS_URL" >&2; rm -f "$tarball.part"; exit 1; }
	mv "$tarball.part" "$tarball"
fi
# A source tree is reused only if this script extracted it from the verified tarball.
stamp="$src/.packetide-source"
extract() {
	echo "==> extracting"
	rm -rf -- "$src"
	tar -xJf "$tarball" -C "$work"
	echo "$WS_SHA256" > "$stamp"
}
if [ ! -f "$stamp" ] || [ "$(cat "$stamp")" != "$WS_SHA256" ]; then
	extract
fi

# 2. The patch refers to the worker sources as ../src from the Wireshark tree.
if [ -e "$work/src" ] && [ ! -L "$work/src" ]; then
	echo "build.sh: $work/src exists and isn't a link to the worker sources; remove it" >&2
	exit 1
fi
ln -sfn "$here/src" "$work/src"
applied() { patch -d "$src" -p1 --dry-run --reverse --force --silent < "$patch_file" >/dev/null 2>&1; }
applies() { patch -d "$src" -p1 --dry-run --forward --silent < "$patch_file" >/dev/null 2>&1; }
if applied; then
	echo "==> patch already applied"
else
	if ! applies; then
		# Partly applied or edited by hand: start again from the release.
		echo "==> source tree doesn't match the patch; re-extracting"
		extract
	fi
	echo "==> applying $(basename "$patch_file")"
	patch -d "$src" -p1 --forward --silent < "$patch_file"
fi

# 3. Headless build: no GUI, no Lua, no capture tools (the app runs the system's dumpcap).
cmake_args=(
	-G Ninja -S "$src" -B "$build"
	-DCMAKE_BUILD_TYPE=RelWithDebInfo
	-DBUILD_wireshark=OFF -DBUILD_stratoshark=OFF -DBUILD_logray=OFF
	-DBUILD_tshark=ON -DBUILD_dumpcap=OFF -DBUILD_sharkd=OFF -DBUILD_rawshark=OFF
	-DBUILD_tfshark=OFF -DBUILD_dftest=OFF -DBUILD_fuzzshark=OFF
	-DBUILD_capinfos=OFF -DBUILD_captype=OFF -DBUILD_editcap=OFF -DBUILD_mergecap=OFF
	-DBUILD_reordercap=OFF -DBUILD_text2pcap=OFF -DBUILD_randpkt=OFF
	-DBUILD_androiddump=OFF -DBUILD_sshdump=OFF -DBUILD_ciscodump=OFF -DBUILD_udpdump=OFF
	-DBUILD_randpktdump=OFF -DBUILD_wifidump=OFF -DBUILD_dpauxmon=OFF -DBUILD_sdjournal=OFF
	-DBUILD_etwdump=OFF -DBUILD_strato=OFF
	-DENABLE_LUA=OFF
)
echo "==> configuring"
cmake "${cmake_args[@]}" >"$work/cmake.log" 2>&1 || { tail -30 "$work/cmake.log" >&2; exit 1; }

targets=(packetide-worker copy_data_files)
[ "$tshark" = 1 ] && targets+=(tshark)
echo "==> building ${targets[*]} with $jobs jobs (log: $work/ninja.log)"
ninja -C "$build" -j "$jobs" "${targets[@]}" >"$work/ninja.log" 2>&1 || { tail -40 "$work/ninja.log" >&2; exit 1; }

run="$build/run"
echo "==> built $run/packetide-worker"

# 4. Optional: a self-contained worker folder (binaries find their libraries via $ORIGIN).
if [ -n "$stage" ]; then
	dest="$stage/worker"
	echo "==> staging to $dest"
	rm -rf "$dest"
	mkdir -p "$dest"
	cp -a "$run"/packetide-worker "$run"/lib*.so* "$dest"/
	[ "$tshark" = 1 ] && cp -a "$run/tshark" "$dest"/
	cp -a "$run/share" "$dest"/
	[ -d "$run/plugins" ] && cp -a "$run/plugins" "$dest"/
	cp -a "$src/COPYING" "$dest/COPYING.wireshark"
	echo "==> staged; run the app with this folder next to it, or set PACKETIDE_WORKER=$dest/packetide-worker"
fi
