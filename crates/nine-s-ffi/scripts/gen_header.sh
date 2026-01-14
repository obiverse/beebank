#!/usr/bin/env sh
set -euo pipefail

cbindgen --config cbindgen.toml --crate nine-s-ffi --output include/nine_s.h
