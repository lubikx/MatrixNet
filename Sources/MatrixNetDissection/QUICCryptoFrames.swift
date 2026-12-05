/// Reads the CRYPTO stream fragments carried by a decrypted QUIC Initial.
enum QUICCryptoFrames {
    static func reassembleClientHello(_ plaintext: [UInt8]) -> [UInt8]? {
        var fragments = [(offset: Int, data: [UInt8])]()
        visit(plaintext) { offset, data in
            fragments.append((offset, Array(data)))
        }
        guard !fragments.isEmpty else { return nil }

        var result = [UInt8]()
        for fragment in fragments.sorted(by: { $0.offset < $1.offset }) {
            guard fragment.offset == result.count else { return nil } // non-contiguous
            result.append(contentsOf: fragment.data)
        }
        return result
    }

    static func visit(_ bytes: [UInt8], fragment: (Int, ArraySlice<UInt8>) -> Void) {
        var cursor = 0
        func next() -> Int? {
            guard let integer = QUICVarint.decode(bytes, at: cursor) else { return nil }
            cursor += integer.length
            return Int(integer.value)
        }
        while let type = next() {
            switch type {
            case 0, 1: continue // PADDING, PING
            case 2, 3: // ACK or ACK_ECN
                guard next() != nil, next() != nil, let ranges = next(), next() != nil,
                      ranges <= (bytes.count - cursor) / 2 else { return }
                for _ in 0 ..< ranges {
                    guard next() != nil, next() != nil else { return }
                }
                if type == 3 {
                    guard next() != nil, next() != nil, next() != nil else { return }
                }
            case 6:
                guard let offset = next(), let length = next(), length <= bytes.count - cursor else { return }
                fragment(offset, bytes[cursor ..< cursor + length])
                cursor += length
            default: return // CONNECTION_CLOSE or an unsupported frame.
            }
        }
    }
}
