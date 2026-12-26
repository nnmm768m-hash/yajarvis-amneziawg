#!/usr/bin/env sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
cd "$(dirname "$0")"
test -f vendor/modules.txt || go mod vendor
GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=0 go test -mod=vendor ./...
node --test import-config.test.cjs
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -mod=vendor -buildvcs=false -trimpath -ldflags '-s -w -buildid=' -o amnezia-bridge .
python3 package.py

