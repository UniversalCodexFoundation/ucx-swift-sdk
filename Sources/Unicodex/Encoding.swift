// =============================================================================
// Encoding.swift —— Base64 / Hex / PEM 编解码工具。
//
// - Base64：标准字母表 + 填充（RFC 4648），用于 MANIFEST 摘要（UCX-FORMAT §3.2）。
// - Hex：lowercase，用于证书指纹（UCX-FORMAT §6.3）。
// - PEM：RFC 7468，解码指定 label 的 DER。
// =============================================================================

import Foundation

enum Base64 {
    /// 标准 Base64（带 = 填充）编码原始字节。
    static func encode(_ bytes: [UInt8]) -> String {
        return Data(bytes).base64EncodedString()
    }

    /// 标准 Base64 解码（允许带或不带填充）。失败返回 nil。
    static func decode(_ s: String) -> [UInt8]? {
        let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
        // Foundation 要求填充对齐；补足 "="。
        var padded = trimmed
        let mod = padded.count % 4
        if mod != 0 {
            padded += String(repeating: "=", count: 4 - mod)
        }
        guard let d = Data(base64Encoded: padded) else { return nil }
        return [UInt8](d)
    }
}

enum Hex {
    private static let table = Array("0123456789abcdef")

    /// lowercase-hex 编码。
    static func encode(_ bytes: [UInt8]) -> String {
        var chars = [Character]()
        chars.reserveCapacity(bytes.count * 2)
        for b in bytes {
            chars.append(table[Int(b >> 4)])
            chars.append(table[Int(b & 0x0f)])
        }
        return String(chars)
    }
}

enum Pem {
    /// 解码 PEM 文本中指定 label 的 DER 内容。label 例如 "CERTIFICATE"。
    static func decode(_ text: String, label: String) -> [UInt8]? {
        let begin = "-----BEGIN \(label)-----"
        let end = "-----END \(label)-----"
        guard let beginRange = text.range(of: begin),
              let endRange = text.range(of: end),
              beginRange.upperBound <= endRange.lowerBound else {
            return nil
        }
        let body = text[beginRange.upperBound..<endRange.lowerBound]
        // 去除所有空白后做 Base64 解码。
        let b64 = body.components(separatedBy: .whitespacesAndNewlines).joined()
        return Base64.decode(b64)
    }
}
