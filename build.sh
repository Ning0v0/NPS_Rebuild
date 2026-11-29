#!/usr/bin/env bash
set -euo pipefail

export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}"

BUILD_SDK="${BUILD_SDK:-1}" ./build.assets.sh
