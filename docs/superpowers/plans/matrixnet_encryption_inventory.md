# MatrixNet encryption inventory

The approved Encryption tab groups captured connections by cipher, application or endpoint. A connection can have different SSH ciphers in each direction. Data protection and key exchange get separate assessments. Show dated NSA guidance with its scope and source.

1. Cover final TLS ServerHello, SSH negotiation through NEWKEYS and matching WireGuard handshake messages with deterministic wire-format tests. Incomplete evidence stays unknown. Test malformed lengths, nonstandard ports, out-of-order packets and retransmissions.
2. Track bounded handshake prefixes in capture order outside the UI thread. Scope results to the observed socket, interface and capture session. Verify connection reuse, concurrent endpoints in one process, rejected cross-flow evidence, truncated captures and bounded retention. Preserve protocol-specific evidence with each observation.
3. Group observations in the model and render the three views in SwiftUI. Exercise directional counts, mixed results, missing evidence, IPv6 endpoints, capture states and separately attributed security guidance.
4. Run the package suite with coverage, regenerate the Xcode project, build the app with its extension and helper, and check localization and changed code against the project's lint rules.
