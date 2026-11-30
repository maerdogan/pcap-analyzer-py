#!/usr/bin/env bash
# Build bundle/ on a Linux x86_64 machine with internet. Needs curl, tar, sha256sum and objdump, but not sudo.
# The bundle holds Python, the Python packages and tshark. The application runs from ../src, so it is not in here.
# Build again only when a Python package, Python or tshark changes.
set -euo pipefail
trap 'echo "error: build-bundle.sh stopped at line $LINENO with status $?" >&2' ERR

HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
ROOT=$(dirname "$HERE")
PBS_TAG=20261026
PYTHON=3.13.18
DUCKDB=1.5.6 # Newer versions need glibc 2.27. Update MIN_GLIBC in run.sh when this changes.
ALPINE=v3.24 # Source of tshark
PART_SIZE=45m # GitHub warns about files over 50 MB

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
OUT=$WORK/out/runtime
mkdir -p "$OUT/tshark/bin" "$OUT/tshark/lib" "$OUT/tshark/share"

echo "Downloading Python $PYTHON..."
file=cpython-$PYTHON+$PBS_TAG-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz
base=https://github.com/astral-sh/python-build-standalone/releases/download/$PBS_TAG
curl -fsSL -o "$WORK/$file" "$base/${file//+/%2B}"
curl -fsSL -o "$WORK/SHA256SUMS" "$base/SHA256SUMS"
(cd "$WORK" && grep " $file\$" SHA256SUMS | sha256sum -c -)
tar xzf "$WORK/$file" -C "$OUT"

echo "Installing the Python packages..."
"$OUT/python/bin/python3" -c '
import sys, tomllib
for dep in tomllib.load(open(sys.argv[1], "rb"))["project"]["dependencies"]:
    if not dep.startswith("duckdb"):
        print(dep)' "$ROOT/pyproject.toml" >"$WORK/requirements.txt"
"$OUT/python/bin/python3" -m pip install -q --no-warn-script-location "duckdb==$DUCKDB" -r "$WORK/requirements.txt"
# pip picks the newest build its host can run, which may need a newer glibc than the servers have.
# Packages with compiled code must run on glibc 2.17 (CentOS 7), so they get their manylinux2014 build.
for pkg in cryptography cffi; do
  ver=$("$OUT/python/bin/python3" -c 'import sys, importlib.metadata as m; print(m.version(sys.argv[1]))' "$pkg")
  "$OUT/python/bin/python3" -m pip download -q --no-deps --only-binary=:all: --platform manylinux2014_x86_64 \
    --python-version 3.13 --implementation cp "$pkg==$ver" -d "$WORK/wheels"
done
"$OUT/python/bin/python3" -m pip install -q --no-warn-script-location --no-deps --force-reinstall "$WORK"/wheels/*.whl
# pip is needed only to build the bundle; its own copies of urllib3, msgpack and setuptools would ship known vulnerabilities.
"$OUT/python/bin/python3" -m pip uninstall -q -y pip
# Refuse a bundle that would not start on old servers: nothing but DuckDB (swapped on glibc 2.17) may need more than glibc 2.17.
too_new=$(find "$OUT/python/lib" -name '*.so*' ! -name '_duckdb*' -type f -exec sh -c '
  objdump -T "$1" 2>/dev/null | grep -o "GLIBC_2\.[0-9]*" | sort -t. -k2 -n | tail -1 | grep -qE "GLIBC_2\.(1[89]|[2-9][0-9])" && echo "$1"' _ {} \;)
[[ -z $too_new ]] || { echo "error: these need a glibc newer than 2.17:" >&2; echo "$too_new" >&2; exit 1; }

echo "Installing tshark..."
T=$WORK/alpine
mkdir "$T"
"$OUT/python/bin/python3" "$HERE/fetch-tshark.py" "$ALPINE" "$T" | tee "$OUT/tshark/PACKAGES"  # the Alpine packages and versions, for vulnerability checks
cp -a "$T/usr/bin/tshark" "$OUT/tshark/bin/tshark.real"
find "$T" -maxdepth 3 -name '*.so*' -path '*/lib/*' \( -type f -o -type l \) -exec cp -a {} "$OUT/tshark/lib/" \;
ln -sf ld-musl-x86_64.so.1 "$OUT/tshark/lib/libc.musl-x86_64.so.1"
# Alpine links liblua into a subfolder, so these links break when copied. Replace them with the file.
for link in "$OUT"/tshark/lib/*; do
  [[ -e $link ]] || cp -L --remove-destination "$T/usr/lib/$(basename "$link")" "$link"
done
cp -r "$T/usr/share/wireshark" "$OUT/tshark/share/"
rm -rf "$OUT/tshark/share/wireshark/doc"
# tshark runs through Alpine's musl loader, so it finds its libraries wherever the folder is.
cp -a "$T/usr/bin/mergecap" "$OUT/tshark/bin/mergecap.real"
for tool in tshark mergecap; do
  cat >"$OUT/tshark/bin/$tool" <<EOF
#!/bin/sh
dir=\$(dirname "\$(readlink -f "\$0")")/..
exec "\$dir/lib/ld-musl-x86_64.so.1" --library-path "\$dir/lib" "\$dir/bin/$tool.real" "\$@"
EOF
  chmod +x "$OUT/tshark/bin/$tool"
done

echo "Checking the runtime from another path..."
mkdir "$WORK/moved"
cp -r "$OUT" "$WORK/moved/runtime"
TEST=$WORK/moved/runtime
env -i PATH="$TEST/tshark/bin:/usr/bin:/bin" WIRESHARK_DATA_DIR="$TEST/tshark/share/wireshark" tshark --version | head -1
env -i PYTHONPATH="$ROOT/src" "$TEST/python/bin/python3" -c "import duckdb, fastapi, openpyxl, uvicorn, pcap_analyzer.cli; print('duckdb', duckdb.__version__)"
if [[ -f $ROOT/samples/http_scenarios.pcap ]]; then
  env -i HOME="$WORK" PATH="$TEST/tshark/bin:/usr/bin:/bin" WIRESHARK_DATA_DIR="$TEST/tshark/share/wireshark" \
    PYTHONPATH="$ROOT/src" PCAP_ANALYZER_WORKDIR="$WORK/data" "$TEST/python/bin/python3" -m pcap_analyzer.cli analyze "$ROOT/samples/http_scenarios.pcap" | head -5
fi

echo "Writing bundle/..."
mkdir -p "$HERE/bundle"
rm -f "$HERE"/bundle/runtime-linux-x86_64.tar.gz.part-* "$HERE/bundle/runtime.sha256"
tar czf - -C "$WORK/out" runtime | split -b "$PART_SIZE" -d - "$HERE/bundle/runtime-linux-x86_64.tar.gz.part-"
(cd "$HERE/bundle" && sha256sum runtime-linux-x86_64.tar.gz.part-* >runtime.sha256)
du -sh "$HERE/bundle"
ls -la "$HERE/bundle"
