// =============================================================================
// ConformanceTests.swift —— SDK-API.md §8 一致性测试 T1–T10。
//
// 断言取自 testdata/expected.json。夹具通过 SwiftPM resources 打包到测试 bundle。
// =============================================================================

import XCTest
@testable import Unicodex

final class ConformanceTests: XCTestCase {

    /// 直接密钥（32 字节 ASCII "0123456789abcdef0123456789abcdef"）。
    private let directKey = Array("0123456789abcdef0123456789abcdef".utf8)
    /// 期望明文（45 字节）。
    private let plaintext = "The quick brown fox jumps over the lazy dog.\n"

    /// 读取测试夹具字节。
    /// 资源由 Package.swift 的 `.copy("testdata")` 打包，bundle 内保留目录名 "testdata"。
    private func fixture(_ name: String) throws -> [UInt8] {
        guard let url = Bundle.module.url(forResource: name, withExtension: nil, subdirectory: "testdata") else {
            throw XCTSkip("fixture not found in bundle: \(name)")
        }
        return [UInt8](try Data(contentsOf: url))
    }

    private func openSample() throws -> UcxArchive {
        return try UcxArchive.openBytes(try fixture("sample.ucx"))
    }

    // ---- T1：codex ----
    func testT1Codex() throws {
        let archive = try openSample()
        XCTAssertEqual(archive.codex.ucxId, "urn:ucx:fe944340-2d18-4346-ba19-f291e7b00604")
        XCTAssertEqual(archive.codex.title.main, "Sample Novel")
        XCTAssertEqual(archive.codex.creators.first?.name, "UCX Team")
        XCTAssertEqual(archive.codex.creators.first?.role, "author")
        XCTAssertEqual(archive.codex.language, "en")
    }

    // ---- T2：chapters ----
    func testT2Chapters() throws {
        let archive = try openSample()
        let chapters = archive.chapters()
        XCTAssertEqual(chapters.count, 1)
        XCTAssertEqual(chapters.first?.title, "第一章")
        XCTAssertEqual(chapters.first?.file, "chapter-001.md")
        XCTAssertEqual(chapters.first?.path, "content/chapter-001.md")
    }

    // ---- T3：readChapterText ----
    func testT3ChapterText() throws {
        let archive = try openSample()
        let text = try archive.readChapterText("chapter-001.md")
        XCTAssertEqual(text, "# Chapter One\n\nThe quick brown fox jumps over the lazy dog.\n")
    }

    // ---- T4：verifyIntegrity ----
    func testT4Integrity() throws {
        let archive = try openSample()
        let result = try archive.verifyIntegrity()
        XCTAssertTrue(result.valid)
        XCTAssertEqual(result.entries.count, 3)
        for e in result.entries {
            XCTAssertTrue(e.valid, "entry \(e.name) failed: expected=\(e.expected) actual=\(e.actual)")
        }
        // 抽样核对 Base64 摘要。
        let codexEntry = result.entries.first { $0.name == "metadata/codex.json" }
        XCTAssertEqual(codexEntry?.actual, "hDx0KxVez4D1mSuDWyGrug4FintPE+zAcxN9ZGAtDmk=")
    }

    // ---- T5：verifySignatures（已签名）----
    func testT5SignedVerify() throws {
        let archive = try UcxArchive.openBytes(try fixture("sample-signed.ucx"))
        let result = archive.verifySignatures()
        XCTAssertEqual(result.status, .verified)
        XCTAssertTrue(result.layer1Valid)
        XCTAssertTrue(result.layer2Valid)
        XCTAssertEqual(result.signers.first?.signerId, "AUTHOR")
        XCTAssertEqual(result.signers.first?.subjectCn, "UCX Sample Signer")
        XCTAssertEqual(result.signers.first?.fingerprint,
                       "c7eda2f7b775e395c583c220ff171a7b22c1c0ce3c887b9a3db3d74c944219d0")
        // [P1] 断言 certType 字段（来自 expected.json：signers[0].certType == "self-signed"）。
        XCTAssertEqual(result.signers.first?.certType, "self-signed")
    }

    // ---- T6：verifySignatures（未签名）----
    func testT6UnsignedVerify() throws {
        let archive = try openSample()
        let result = archive.verifySignatures()
        XCTAssertEqual(result.status, .unsigned)
    }

    // ---- T7：decryptWithKey（AES-GCM）----
    func testT7DecryptAesGcm() throws {
        let ucxe = try fixture("plain-aesgcm.ucxe")
        let pt = try Unicodex.decryptWithKey(ucxe, key: directKey)
        XCTAssertEqual(String(bytes: pt, encoding: .utf8), plaintext)
    }

    // ---- T8：decryptWithKey（ChaCha20）----
    func testT8DecryptChaCha() throws {
        let ucxe = try fixture("plain-chacha.ucxe")
        let pt = try Unicodex.decryptWithKey(ucxe, key: directKey)
        XCTAssertEqual(String(bytes: pt, encoding: .utf8), plaintext)
    }

    // ---- T9：decryptWithPassphrase（Argon2id）----
    func testT9DecryptPassphrase() throws {
        let ucxe = try fixture("plain-pass.ucxe")
        let pt = try Unicodex.decryptWithPassphrase(ucxe, passphrase: "sdktest-passphrase")
        XCTAssertEqual(String(bytes: pt, encoding: .utf8), plaintext)
    }

    // ---- T10：篡改 → DecryptionError ----
    func testT10TamperFails() throws {
        var ucxe = try fixture("plain-aesgcm.ucxe")
        // 翻转最后一个密文/标签字节。
        ucxe[ucxe.count - 1] ^= 0xFF
        XCTAssertThrowsError(try Unicodex.decryptWithKey(ucxe, key: directKey)) { error in
            guard let e = error as? UcxError, case .decryptionError = e else {
                XCTFail("expected DecryptionError, got \(error)")
                return
            }
        }
    }

    // ---- 额外：BLAKE3 自检（确保内置实现正确）----
    func testBlake3KnownVectors() {
        // 官方测试向量：空输入。
        let empty = Blake3.hash([UInt8]())
        XCTAssertEqual(Hex.encode(empty),
                       "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        // "abc" 的 BLAKE3。
        let abc = Blake3.hash(Array("abc".utf8))
        XCTAssertEqual(Hex.encode(abc),
                       "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
    }

    // ---- 额外：capabilities ----
    func testCapabilities() {
        let caps = Unicodex.capabilities()
        XCTAssertTrue(caps.parse)
        XCTAssertTrue(caps.integrity)
        XCTAssertTrue(caps.verifySignatures)
        XCTAssertTrue(caps.decryptDirectKey)
        XCTAssertTrue(caps.decryptPassphrase)
    }
}
