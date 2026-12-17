#!/usr/bin/env bash
set -euo pipefail

NAME="mcpmap"
PKG="./cmd/mcpmap"
VERSION_PKG="github.com/Amirhosseing/mcpmap/internal/version"

VERSION="${VERSION:-0.1.0}"
VERSION="${VERSION#v}"
COMMIT="${COMMIT:-unknown}"
COMMIT="${COMMIT:0:7}"
DATE="${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"

mkdir -p dist
rm -f dist/*.tar.gz dist/*.zip dist/checksums.txt

for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os="${target%/*}"
  arch="${target#*/}"
  out="dist/${NAME}_${VERSION}_${os}_${arch}"
  mkdir -p "$out"
  ext=""
  if [ "$os" = "windows" ]; then ext=".exe"; fi
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X ${VERSION_PKG}.Version=${VERSION} -X ${VERSION_PKG}.Commit=${COMMIT} -X ${VERSION_PKG}.Date=${DATE}" \
    -o "$out/${NAME}${ext}" "$PKG"
  cp README.md LICENSE "$out/"
  if [ "$os" = "windows" ]; then
    (cd dist && python3 -c "import shutil; shutil.make_archive('${NAME}_${VERSION}_${os}_${arch}', 'zip', '.', '${NAME}_${VERSION}_${os}_${arch}')")
  else
    tar -C dist -czf "dist/${NAME}_${VERSION}_${os}_${arch}.tar.gz" "${NAME}_${VERSION}_${os}_${arch}"
  fi
  rm -rf "$out"
done

(cd dist && sha256sum *.tar.gz *.zip > checksums.txt)
ls -lh dist
