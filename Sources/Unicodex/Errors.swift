// =============================================================================
// Errors.swift —— 统一错误模型（对齐 SDK-API.md §5）。
//
// 类别一一对应契约表；Swift 用一个 enum 错误类型承载，可被 do/catch 捕获。
//   - invalidFormat  非 ZIP / mimetype 不符 / UCX MAJOR>1 / UCXE magic/version 非法
//   - notFound       请求的条目/章节不存在
//   - parseError     JSON / MANIFEST 解析失败
//   - unsupported    该 SDK 未实现的算法/KDF/能力
//   - decryptionError 任何解密失败（不透明：统一文案，防 oracle）
//   - ioError        文件读写失败
// =============================================================================

import Foundation

/// Unicodex SDK 的统一错误类型。
public enum UcxError: Error, Equatable, CustomStringConvertible {
    /// 非法格式：非 ZIP、mimetype 不符、UCX 主版本过高、UCXE magic/version 非法等。
    case invalidFormat(String)
    /// 请求的条目/章节不存在。
    case notFound(String)
    /// JSON / MANIFEST 解析失败。
    case parseError(String)
    /// 该 SDK 未实现的算法/KDF/能力。
    case unsupported(String)
    /// 解密失败。**不透明**：文案统一、不区分根因，避免给攻击者解密 oracle。
    case decryptionError
    /// 文件读写等 I/O 失败。
    case ioError(String)

    /// 人类可读描述。注意 decryptionError 必须返回**统一**文案，不泄露细节。
    public var description: String {
        switch self {
        case .invalidFormat(let m): return "InvalidFormat: \(m)"
        case .notFound(let m): return "NotFound: \(m)"
        case .parseError(let m): return "ParseError: \(m)"
        case .unsupported(let m): return "Unsupported: \(m)"
        case .decryptionError: return "DecryptionError: decryption failed"
        case .ioError(let m): return "IoError: \(m)"
        }
    }
}
