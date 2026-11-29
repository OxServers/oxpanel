#!/usr/bin/env bash
# Build the fixture release: OUTDIR/wordpress-fixture.tar.gz and its .sha1.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:?usage: build.sh OUTDIR}"
mkdir -p "$out"
tar --owner=0 --group=0 --numeric-owner --mode=u+rw,go+r,go-w --sort=name \
  -czf "$out/wordpress-fixture.tar.gz" -C "$here" wordpress
sha1sum "$out/wordpress-fixture.tar.gz" | cut -d' ' -f1 > "$out/wordpress-fixture.tar.gz.sha1"
chmod 0644 "$out/wordpress-fixture.tar.gz" "$out/wordpress-fixture.tar.gz.sha1"
