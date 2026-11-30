#!/bin/bash
# Run a command as root with the lab environment: scripts/root.sh python3 -m unittest ...
. "$(dirname "$0")/env.sh"
export WG=$HOME_U/wg-deps/root/usr/bin/wg WGGO=$HOME_U/wg-deps/bin/wireguard NWG_BIN=$BIN
cd $NWG
exec "$@"
