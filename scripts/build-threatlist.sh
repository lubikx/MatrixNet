#!/usr/bin/env bash
#
# Downloads the IPsum aggregate threat list and the Tor bulk exit list, and
# converts them to the compact binary table bundled with the app at
# App/Resources/threatlist.dat (format v2: blocklist + tor-exit sections). The
# sources are NOT committed (they change daily); run this before a release, or
# rely on the previously-published rolling asset that the app auto-downloads.
#
# IPsum (https://github.com/stamparm/ipsum) is released under the Unlicense
# (public domain). Level 3 = IPs present on 3+ independent blocklists (a low
# false-positive threshold). The Tor exit list is the Tor Project's own bulk
# exit list (https://check.torproject.org/torbulkexitlist).
set -euo pipefail

LEVEL="${1:-3}"
IPSUM_URL="https://raw.githubusercontent.com/stamparm/ipsum/master/levels/${LEVEL}.txt"
TOR_URL="https://check.torproject.org/torbulkexitlist"
TMP="$(mktemp -d)"
OUT="App/Resources/threatlist.dat"

echo "==> Downloading $IPSUM_URL"
if ! curl -fsSL "$IPSUM_URL" -o "$TMP/ipsum.txt"; then
  echo "Download failed for level $LEVEL."
  exit 1
fi

echo "==> Downloading $TOR_URL"
if ! curl -fsSL "$TOR_URL" -o "$TMP/torexits.txt"; then
  echo "Download failed for the Tor exit list."
  exit 1
fi

mkdir -p App/Resources
swift run -c release ThreatConvert "$TMP/ipsum.txt" "$TMP/torexits.txt" "$OUT"
rm -rf "$TMP"
echo "==> Done: $OUT"
