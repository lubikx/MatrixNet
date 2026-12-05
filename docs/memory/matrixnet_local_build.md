---
name: Local macOS build
description: Recovering a stalled Sparkle binary download on the development Mac
metadata:
  type: reference
---

On this Mac, Xcode 27.2 paused after checking out Sparkle 2.10.1. The package's artifact directory stayed empty while a direct download of the URL in Sparkle's Package.swift completed. The cause of the delay was undetermined.

The local build succeeded after downloading the ZIP, verifying its SHA-256 against the checked-out manifest, placing it in the SwiftPM artifact cache using the same URL-derived filename convention as the existing Sparkle entry, and retrying the CI build command. Use the URL and checksum from the resolved revision if this recurs.
