#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")"

mkdir -p static

esbuild js/app.ts --minify --bundle --target=chrome66 --outfile=static/app.js
