#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="${ROOT}/dist"
VERSION="$(python3 -c "import json; print(json.load(open('${ROOT}/manifest.json'))['version'])")"
PLUGIN_ID="$(python3 -c "import json; print(json.load(open('${ROOT}/manifest.json'))['id'])")"
BINARY_NAME="dbx-plugin-ftp"

mkdir -p "${DIST_DIR}"

build_target() {
  local target="$1"
  local goos goarch exe_name
  case "${target}" in
    windows-x64)   goos=windows; goarch=amd64; exe_name="${BINARY_NAME}.exe" ;;
    darwin-arm64)  goos=darwin;  goarch=arm64; exe_name="${BINARY_NAME}" ;;
    darwin-x64)    goos=darwin;  goarch=amd64; exe_name="${BINARY_NAME}" ;;
    linux-x64)     goos=linux;   goarch=amd64; exe_name="${BINARY_NAME}" ;;
    linux-arm64)   goos=linux;   goarch=arm64; exe_name="${BINARY_NAME}" ;;
    *) echo "Unknown target: ${target}" >&2; exit 1 ;;
  esac

  local stage
  stage="$(mktemp -d)"
  trap "rm -rf '${stage}'" RETURN

  mkdir -p "${stage}/bin/${target}"
  echo "==> Building ${target} (GOOS=${goos} GOARCH=${goarch} CGO_ENABLED=0)"
  (
    cd "${ROOT}/backend"
    CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" \
      go build -trimpath -o "${stage}/bin/${target}/${exe_name}" .
  )

  cp -R "${ROOT}/assets" "${stage}/assets"
  cp -R "${ROOT}/ui" "${stage}/ui"

  python3 - "${ROOT}/manifest.json" "${stage}/manifest.json" "bin/${target}/${exe_name}" <<'PY'
import json, sys
src, dst, exe_path = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src, "r", encoding="utf-8") as f:
    manifest = json.load(f)
manifest["entrypoints"]["backend"]["executable"] = exe_path
with open(dst, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2, ensure_ascii=False)
    f.write("\n")
PY

  local out_dbxp="${DIST_DIR}/${PLUGIN_ID}-${VERSION}-${target}.dbxp"
  local out_meta="${DIST_DIR}/${PLUGIN_ID}-${VERSION}-${target}.artifact.json"

  python3 - "${stage}" "${out_dbxp}" "${out_meta}" "${target}" <<'PY'
import hashlib, json, os, sys, zipfile

stage, out_dbxp, out_meta, target = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

files = {}
for root, _, names in os.walk(stage):
    for name in names:
        full = os.path.join(root, name)
        rel = os.path.relpath(full, stage).replace(os.sep, "/")
        if rel == "checksums.json":
            continue
        h = hashlib.sha256()
        with open(full, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        files[rel] = h.hexdigest()

checksums = {
    "algorithm": "sha256",
    "files": dict(sorted(files.items())),
}
checksums_path = os.path.join(stage, "checksums.json")
with open(checksums_path, "w", encoding="utf-8") as f:
    json.dump(checksums, f, indent=2)
    f.write("\n")

with zipfile.ZipFile(out_dbxp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for rel in sorted(list(files.keys()) + ["checksums.json"]):
        full = os.path.join(stage, rel)
        zi = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED
        if rel.startswith("bin/") and not rel.endswith(".exe"):
            zi.external_attr = 0o100755 << 16
        else:
            zi.external_attr = 0o100644 << 16
        with open(full, "rb") as f:
            zf.writestr(zi, f.read())

h = hashlib.sha256()
with open(out_dbxp, "rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
meta = {
    "target": target,
    "url": os.path.basename(out_dbxp),
    "sha256": h.hexdigest(),
    "size": os.path.getsize(out_dbxp),
}
with open(out_meta, "w", encoding="utf-8") as f:
    json.dump(meta, f, indent=2)
    f.write("\n")
print(f"    Packaged: {out_dbxp} ({meta['size']} bytes, sha256={meta['sha256'][:12]}...)")
PY
}

TARGETS=("$@")
if [ "${#TARGETS[@]}" -eq 0 ]; then
  TARGETS=("windows-x64" "darwin-arm64")
elif [ "${TARGETS[0]}" = "all" ]; then
  TARGETS=("windows-x64" "darwin-arm64" "darwin-x64" "linux-x64" "linux-arm64")
fi

for t in "${TARGETS[@]}"; do
  build_target "${t}"
done

(
  cd "${DIST_DIR}"
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 *.dbxp > SHA256SUMS.txt
  else
    sha256sum *.dbxp > SHA256SUMS.txt
  fi
)
echo "==> Done. Checksums written to ${DIST_DIR}/SHA256SUMS.txt"
