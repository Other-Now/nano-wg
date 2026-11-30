#!/bin/bash
# Build all binaries into $BIN and run the unit tests.
set -e
. "$(dirname "$0")/env.sh"
cd $NWG
mkdir -p $BIN
go mod tidy >/dev/null
go vet ./...
go build -o $BIN/ ./cmd/...
[ "${1:-}" = notest ] || go test ./... 2>&1
