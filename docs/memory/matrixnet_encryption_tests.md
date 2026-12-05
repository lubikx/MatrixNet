---
name: Encryption regression fixtures
description: Reproducing protocol and native UI checks on macOS
metadata:
  type: reference
---

The QUIC vectors start from RFC 9001 Appendix A. Both directions use AES for Initial protection. The modified, reauthenticated server vector chooses ChaCha20-Poly1305 for application traffic, which catches accidentally reporting the Initial algorithm. The OpenSSH fixture contains only the initial negotiation through NEWKEYS and can be replayed in either endpoint role without credentials.

Run the package suite for wire-level coverage. Regenerate the project with `xcodegen generate` before running the native `MatrixNetEncryptionTests` scheme when adding a test file. Its AppKit hosting tests exercise the real SwiftUI table and inspector and its capture receiver tests run without registering a system helper.
