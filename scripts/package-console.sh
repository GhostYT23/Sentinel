#!/usr/bin/env bash
# Package the Linux console with license notices. No credentials or sensor.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ "$(uname -sm)" == "Linux x86_64" ]] || { echo 'Use a Linux x86-64 build host' >&2; exit 1; }
version="$(node -p "require('./frontend/package.json').version")"
name="sentinel-console-v${version}-linux-amd64"
make build
mkdir -p dist
stage="$(mktemp -d "$PWD/dist/package.XXXXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
out="$stage/$name"
mkdir -p "$out/web" "$out/notices"
install -m 755 bin/sentinel "$out/sentinel"
cp LICENSE "$out/"
cp -r frontend/dist/index.html frontend/dist/mark.svg frontend/dist/assets "$out/web/"
# Ask the bundler for the actual client dependency list and license texts.
(cd frontend && node --input-type=module -e \
  "import {build} from 'vite'; await build({build:{license:true,outDir:process.argv[1]}})" "$stage/ui")
diff -r "$stage/ui/assets" "$out/web/assets"
cp "$stage/ui/.vite/license.md" "$out/notices/web.md"
cp "$(go env GOROOT)/LICENSE" "$out/notices/Go-LICENSE"
go version -m bin/sentinel > "$out/notices/build.txt"
while read -r module; do
  dir="$(cd backend && go list -m -f '{{.Dir}}' "$module")"
  [[ -f "$dir/LICENSE" ]]
  for file in LICENSE PATENTS NOTICE.txt; do
    if [[ -f "$dir/$file" ]]; then cp "$dir/$file" "$out/notices/${module//\//-}-$file"; fi
  done
done < <(awk '$1=="dep" {print $2}' "$out/notices/build.txt")
cat > "$out/START.txt" <<'NOTE'
Run from this directory on Linux x86-64
    ./sentinel -demo -static web
Open http://127.0.0.1:8090 and stop with Ctrl+C.
Anonymous local administration with synthetic data. Keep it on loopback.
See https://github.com/GhostYT23/Sentinel for the sensor source, lab setup
and security guidance. Non-commercial terms apply. Read LICENSE and notices.
NOTE
tar --sort=name --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' \
  --mtime="@$(git log -1 --format=%ct)" -C "$stage" -czf "dist/$name.tar.gz" "$name"
(cd dist && sha256sum "$name.tar.gz" > "$name.sha256" && sha256sum -c "$name.sha256")
