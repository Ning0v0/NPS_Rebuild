#!/usr/bin/env bash
set -euo pipefail

export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}"

cd /app
go mod download
go install fyne.io/fyne/v2/cmd/fyne@latest
cd gui/npc
fyne package -appID org.nps.client -os android -icon ../../docs/logo.png
mv npc.apk /app/android_client.apk
echo "android build success"
