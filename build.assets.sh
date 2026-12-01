#!/usr/bin/env bash
set -euo pipefail

export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}"

build_client() {
  local os="$1" arch="$2" arm="${3:-}" out_name="$4" bin_name="npc"
  if [[ "$os" == "windows" ]]; then
    bin_name="npc.exe"
  fi
  echo "Building ${out_name}..."
  rm -f npc npc.exe
  if [[ -n "$arm" ]]; then
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" GOARM="$arm" go build -trimpath -ldflags "-s -w" -o "$bin_name" ./cmd/npc
  else
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "-s -w" -o "$bin_name" ./cmd/npc
  fi
  tar -czf "${out_name}.tar.gz" "$bin_name" conf/npc.conf conf/multi_account.conf
  rm -f "$bin_name"
}

build_server() {
  local os="$1" arch="$2" arm="${3:-}" out_name="$4" bin_name="nps"
  if [[ "$os" == "windows" ]]; then
    bin_name="nps.exe"
  fi
  echo "Building ${out_name}..."
  rm -f nps nps.exe
  if [[ -n "$arm" ]]; then
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" GOARM="$arm" go build -trimpath -ldflags "-s -w" -o "$bin_name" ./cmd/nps
  else
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "-s -w" -o "$bin_name" ./cmd/nps
  fi
  tar -czf "${out_name}.tar.gz" conf/nps.conf conf/tasks.json conf/clients.json conf/hosts.json conf/server.key conf/server.pem web/views web/static "$bin_name"
  rm -f "$bin_name"
}

if [[ "${BUILD_SDK:-0}" == "1" ]]; then
  echo "Building npc_sdk..."
  env GOOS=windows GOARCH=386 CGO_ENABLED=1 CC="${WIN32_CC:-i686-w64-mingw32-gcc}" go build -trimpath -ldflags "-s -w" -buildmode=c-shared -o npc_sdk.dll ./cmd/npc-sdk
  env GOOS=linux GOARCH=386 CGO_ENABLED=1 CC="${LINUX32_CC:-gcc}" go build -trimpath -ldflags "-s -w" -buildmode=c-shared -o npc_sdk.so ./cmd/npc-sdk
  tar -czf npc_sdk.tar.gz npc_sdk.dll npc_sdk.so npc_sdk.h
  rm -f npc_sdk.dll npc_sdk.so npc_sdk.h
fi

build_client linux amd64 "" linux_amd64_client
build_client linux 386 "" linux_386_client
build_client freebsd 386 "" freebsd_386_client
build_client freebsd amd64 "" freebsd_amd64_client
build_client freebsd arm "" freebsd_arm_client
build_client freebsd arm64 "" freebsd_arm64_client
build_client linux arm "" linux_arm_client
build_client linux arm 7 linux_arm_v7_client
build_client linux arm 6 linux_arm_v6_client
build_client linux arm 5 linux_arm_v5_client
build_client linux arm64 "" linux_arm64_client
build_client linux mips64 "" linux_mips64_client
build_client linux mips64le "" linux_mips64le_client
build_client linux mipsle "" linux_mipsle_client
build_client linux mips "" linux_mips_client
build_client windows 386 "" windows_386_client
build_client windows amd64 "" windows_amd64_client
build_client windows arm64 "" windows_arm64_client
build_client darwin amd64 "" darwin_amd64_client
build_client darwin arm64 "" darwin_arm64_client

build_server linux amd64 "" linux_amd64_server
build_server linux 386 "" linux_386_server
build_server linux arm "" linux_arm_server
build_server linux arm 5 linux_arm_v5_server
build_server linux arm 6 linux_arm_v6_server
build_server linux arm 7 linux_arm_v7_server
build_server linux arm64 "" linux_arm64_server
build_server freebsd arm "" freebsd_arm_server
build_server freebsd arm64 "" freebsd_arm64_server
build_server freebsd 386 "" freebsd_386_server
build_server freebsd amd64 "" freebsd_amd64_server
build_server linux mips "" linux_mips_server
build_server linux mips64 "" linux_mips64_server
build_server linux mips64le "" linux_mips64le_server
build_server linux mipsle "" linux_mipsle_server
build_server darwin amd64 "" darwin_amd64_server
build_server darwin arm64 "" darwin_arm64_server
build_server windows amd64 "" windows_amd64_server
build_server windows 386 "" windows_386_server
build_server windows arm64 "" windows_arm64_server
