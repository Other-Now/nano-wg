#!/bin/bash
set -e
. "$(dirname "$0")/env.sh"
cd $NWG
[ -f go.mod ] || go mod init github.com/Other-Now/nano-wg
go get golang.org/x/crypto@v0.40.0 golang.org/x/sys@v0.34.0
mkdir -p $HOME_U/wg-deps/bin
GOBIN=$HOME_U/wg-deps/bin go install golang.zx2c4.com/wireguard@v0.0.0-20250521234502-f333402bd9cb
ls -la $HOME_U/wg-deps/bin
