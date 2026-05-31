// =============================================================================
// SignatureVerifier.swift —— Ed25519 双层签名验证（对齐 UCX-FORMAT §6）。
//
// Layer 1（JAR 风格 SF/EC，每签名者）：
//   - {SIGNER}.SF 文本含 BLAKE3-Digest-Manifest = Base64(BLAKE3(整个 MANIFEST.MF))。
//   - {SIGNER}.EC 自定义二进制 blob：algoId(u32LE)|sigLen(u32LE)|sig64|certLen(u32LE)|certDER。
//     Ed25519 对 .SF 原始字节验签；公钥取自证书 SPKI（OID 1.3.101.112，32 字节 raw key）。
//   - 若存在 {SIGNER}.cert.pem，其 DER 必须与 .EC 内嵌证书逐字节相等。
//   - 校验证书有效期（notBefore/notAfter vs now）。
//
// Layer 2（APK-v2 风格 UCX Signing Block）：
//   - 块位于最后 local file 数据与 Central Directory 之间，magic "UCX Sig Block 1\0"。
//   - 签名覆盖“移除签名块后重建的 ZIP”的分块 BLAKE3 摘要（chunk 前缀 0xA5 / top 前缀 0x5A）。
//
// 状态判定严格遵循 §6 状态表：两层都在→任一失败即 INVALID。
// =============================================================================

import Foundation
import Crypto
import X509

enum SignatureVerifier {
    /// 对整份归档执行双层签名验证。
    static func verify(zip: ZipReader, manifestBytes: [UInt8]) -> SignatureResult {
        // ---- Layer 1 ----
        let l1Signers = zip.entries
            .filter { $0.name.hasPrefix("META-INF/signatures/") && $0.name.hasSuffix(".SF") }
            .map { String($0.name.dropFirst("META-INF/signatures/".count).dropLast(".SF".count)) }

        var signerInfos: [String: (l1Valid: Bool, subjectCn: String?, fingerprint: String?, certType: String?)] = [:]
        let layer1Present = !l1Signers.isEmpty
        var layer1Valid = layer1Present

        for signerId in l1Signers {
            let result = verifyLayer1Signer(zip: zip, signerId: signerId, manifestBytes: manifestBytes)
            signerInfos[signerId] = result
            if !result.l1Valid { layer1Valid = false }
        }
        if l1Signers.isEmpty { layer1Valid = false }

        // ---- Layer 2 ----
        let (l2Present, l2Valid, l2SignerFps) = verifyLayer2(zip: zip)
        let layer2Present = l2Present
        let layer2Valid = l2Valid

        // ---- 合并签名者列表 ----
        var signers: [Signer] = []
        for signerId in l1Signers.sorted() {
            let info = signerInfos[signerId]!
            // 该签名者的 fingerprint 是否也出现在 L2 中。
            let l2ForSigner = info.fingerprint.map { l2SignerFps.contains($0) } ?? false
            signers.append(Signer(
                signerId: signerId,
                subjectCn: info.subjectCn,
                fingerprint: info.fingerprint,
                certType: info.certType,
                layer1Valid: info.l1Valid,
                layer2Valid: l2ForSigner && layer2Valid
            ))
        }

        // ---- 状态判定（UCX-FORMAT §6 状态表）----
        let status = decideStatus(
            l1Present: layer1Present, l1Valid: layer1Valid,
            l2Present: layer2Present, l2Valid: layer2Valid
        )

        return SignatureResult(
            status: status,
            layer1Present: layer1Present,
            layer1Valid: layer1Present ? layer1Valid : false,
            layer2Present: layer2Present,
            layer2Valid: layer2Present ? layer2Valid : false,
            signers: signers
        )
    }

    /// 状态决策表（UCX-FORMAT §6）。
    private static func decideStatus(l1Present: Bool, l1Valid: Bool, l2Present: Bool, l2Valid: Bool) -> SignatureStatus {
        switch (l1Present, l2Present) {
        case (false, false):
            return .unsigned
        case (true, true):
            return (l1Valid && l2Valid) ? .verified : .invalid
        case (true, false):
            return l1Valid ? .validWithWarnings : .invalid
        case (false, true):
            return l2Valid ? .validWithWarnings : .invalid
        }
    }

    // -------------------------------------------------------------------------
    // Layer 1
    // -------------------------------------------------------------------------

    private static func verifyLayer1Signer(
        zip: ZipReader,
        signerId: String,
        manifestBytes: [UInt8]
    ) -> (l1Valid: Bool, subjectCn: String?, fingerprint: String?, certType: String?) {
        let sfName = "META-INF/signatures/\(signerId).SF"
        let ecName = "META-INF/signatures/\(signerId).EC"
        let pemName = "META-INF/certs/\(signerId).cert.pem"

        guard let sfBytes = try? zip.readEntry(sfName),
              let ecBytes = try? zip.readEntry(ecName) else {
            return (false, nil, nil, nil)
        }

        // 1) SF 的 BLAKE3-Digest-Manifest 必须等于 Base64(BLAKE3(manifest))。
        guard let sfText = String(bytes: sfBytes, encoding: .utf8) else {
            return (false, nil, nil, nil)
        }
        let expectedManifestDigest = Base64.encode(Blake3.hash(manifestBytes))
        let sfDigest = extractSFField(sfText, key: "BLAKE3-Digest-Manifest")
        // [SECURITY] CT-DIGEST：使用常量时间比较防止时序侧信道，
        // 先将字符串转换为 [UInt8] 再调用 constantTimeEquals。
        let digestMatches: Bool
        if let sfd = sfDigest {
            let sfBytes = Array(sfd.utf8)
            let expBytes = Array(expectedManifestDigest.utf8)
            digestMatches = constantTimeEquals(sfBytes, expBytes)
        } else {
            digestMatches = false
        }

        // 2) 解析 .EC blob。
        guard let ec = parseECBlob(ecBytes) else {
            return (false, nil, nil, nil)
        }

        // 3) 从证书 DER 读取 Ed25519 公钥并验签（对 SF 原始字节）。
        //    证书解析失败 → 该签名者无效。
        guard let certInfo = parseCertificate(ec.certDER) else {
            return (false, nil, nil, nil)
        }
        let sigValid = ed25519Verify(publicKey: certInfo.publicKey, message: sfBytes, signature: ec.signature)

        // 4) 证书有效期。
        let timeValid = certInfo.notBefore <= Date() && Date() <= certInfo.notAfter

        // 5) cert.pem 交叉校验（若存在）。
        var pemMatch = true
        if zip.hasEntry(pemName), let pemBytes = try? zip.readEntry(pemName),
           let pemText = String(bytes: pemBytes, encoding: .utf8) {
            if let pemDER = Pem.decode(pemText, label: "CERTIFICATE") {
                // [SECURITY] CT-DIGEST：证书 DER 比较使用常量时间，防止时序侧信道。
                pemMatch = constantTimeEquals(pemDER, ec.certDER)
            } else {
                pemMatch = false
            }
        }

        let fingerprint = Hex.encode(Blake3.hash(ec.certDER))
        let valid = digestMatches && sigValid && timeValid && pemMatch
        return (valid, certInfo.subjectCn, fingerprint, certInfo.certType)
    }

    /// 解析 SF 文本中的某 key（"Key: Value"）。
    private static func extractSFField(_ text: String, key: String) -> String? {
        let normalized = text.replacingOccurrences(of: "\r\n", with: "\n")
        for line in normalized.split(separator: "\n") {
            let s = String(line)
            if let range = s.range(of: ": "), s[s.startIndex..<range.lowerBound] == Substring(key) {
                return String(s[range.upperBound...])
            }
        }
        return nil
    }

    /// .EC blob：algoId(u32LE)|sigLen(u32LE)|sig|certLen(u32LE)|certDER。
    private static func parseECBlob(_ bytes: [UInt8]) -> (signature: [UInt8], certDER: [UInt8])? {
        var p = 0
        func readU32() -> UInt32? {
            guard p + 4 <= bytes.count else { return nil }
            let v = UInt32(bytes[p]) | (UInt32(bytes[p + 1]) << 8) | (UInt32(bytes[p + 2]) << 16) | (UInt32(bytes[p + 3]) << 24)
            p += 4
            return v
        }
        guard let algoId = readU32(), algoId == UcxConstants.sigAlgoEd25519Blake3 else { return nil }
        guard let sigLen = readU32(), Int(sigLen) == UcxConstants.ed25519SigLen else { return nil }
        guard p + Int(sigLen) <= bytes.count else { return nil }
        let sig = Array(bytes[p..<p + Int(sigLen)]); p += Int(sigLen)
        guard let certLen = readU32() else { return nil }
        guard p + Int(certLen) <= bytes.count else { return nil }
        let cert = Array(bytes[p..<p + Int(certLen)])
        return (sig, cert)
    }

    // -------------------------------------------------------------------------
    // Layer 2
    // -------------------------------------------------------------------------

    /// 返回 (present, valid, signerFingerprints)。
    private static func verifyLayer2(zip: ZipReader) -> (Bool, Bool, Set<String>) {
        let data = zip.data
        let cdOffset = Int(zip.centralDirectoryOffset)
        let magic = UcxConstants.l2BlockMagic

        // CD 前 16 字节必须等于 magic，否则无 L2。
        guard cdOffset >= 16 + 8 else { return (false, false, []) }
        let magicStart = cdOffset - 16
        guard Array(data[magicStart..<cdOffset]) == magic else {
            return (false, false, [])
        }

        // 末尾 size_of_block（u64 LE，位于 magicStart-8）。
        let trailingSizeOffset = magicStart - 8
        let trailingSize = readU64LE(data, trailingSizeOffset)
        // [SECURITY] trailingSize 可能超过 Int.max，使用 Int(exactly:) 防止截断崩溃。
        guard let trailingSizeInt = Int(exactly: trailingSize) else {
            return (true, false, [])
        }
        let blockStart = cdOffset - 8 - trailingSizeInt
        guard blockStart >= 0, blockStart < trailingSizeOffset else {
            return (true, false, [])
        }
        // 起始 size_of_block 必须等于末尾。
        let leadingSize = readU64LE(data, blockStart)
        guard leadingSize == trailingSize else {
            return (true, false, [])
        }
        let blockSize = cdOffset - blockStart

        // 解析块体：pair_size(u64) | pair_id(u32) | signers_data。
        var p = blockStart + 8
        guard p + 8 <= data.count else { return (true, false, []) }
        let pairSize = readU64LE(data, p); p += 8
        // [SECURITY] PAIRSIZE-GUARD：pairSize 必须 >= 4（含 pair_id），且不超过 Int.max。
        guard pairSize >= 4 else { return (true, false, []) }
        guard let pairSizeInt = Int(exactly: pairSize) else { return (true, false, []) }
        guard p + 4 <= data.count else { return (true, false, []) }
        let pairId = ZipReader.readU32(data, p); p += 4
        guard pairId == UcxConstants.l2PairId else { return (true, false, []) }
        let signersDataLen = pairSizeInt - 4
        guard signersDataLen >= 0, p + signersDataLen <= data.count else { return (true, false, []) }
        let signersData = Array(data[p..<p + signersDataLen])

        // 计算 protected-content digest（移除签名块后重建 ZIP）。
        guard let topDigest = computeLayer2Digest(zip: zip, blockStart: blockStart, blockSize: blockSize, cdOffset: cdOffset) else {
            return (true, false, [])
        }

        // 解析 signers_data 中的单个签名者 blob。
        guard let signer = parseLayer2Signer(signersData) else {
            return (true, false, [])
        }

        // [SECURITY] CT-DIGEST：使用常量时间比较防止时序侧信道。
        let digestMatches = constantTimeEquals(signer.digest, topDigest)

        // Ed25519 验签（对 signed_data）。
        let sigValid = ed25519Verify(publicKey: signer.publicKey, message: signer.signedData, signature: signer.signature)

        // 证书有效期。
        var timeValid = true
        var fingerprints = Set<String>()
        if let certInfo = parseCertificate(signer.certDER) {
            timeValid = certInfo.notBefore <= Date() && Date() <= certInfo.notAfter
            fingerprints.insert(Hex.encode(Blake3.hash(signer.certDER)))
        } else {
            timeValid = false
        }

        let valid = digestMatches && sigValid && timeValid
        return (true, valid, fingerprints)
    }

    private struct Layer2Signer {
        let signedData: [UInt8]
        let digest: [UInt8]
        let certDER: [UInt8]
        let signature: [UInt8]
        let publicKey: [UInt8]
    }

    /// 解析 signers_data：
    ///   signed_data_length(u32) | signed_data{ digestAlgo(u32)|digest(32)|certLen(u32)|certDER }
    ///   | sigAlgo(u32) | sigLen(u32) | sig(64) | pubLen(u32) | pub(32)
    private static func parseLayer2Signer(_ data: [UInt8]) -> Layer2Signer? {
        var p = 0
        func readU32() -> UInt32? {
            guard p + 4 <= data.count else { return nil }
            let v = ZipReader.readU32(data, p); p += 4
            return v
        }
        guard let sdLen = readU32() else { return nil }
        guard p + Int(sdLen) <= data.count else { return nil }
        let signedData = Array(data[p..<p + Int(sdLen)])
        // 解析 signed_data 内部。
        var q = 0
        func sdReadU32() -> UInt32? {
            guard q + 4 <= signedData.count else { return nil }
            let v = ZipReader.readU32(signedData, q); q += 4
            return v
        }
        guard let digestAlgo = sdReadU32(), digestAlgo == UcxConstants.sigAlgoEd25519Blake3 else { return nil }
        guard q + 32 <= signedData.count else { return nil }
        let digest = Array(signedData[q..<q + 32]); q += 32
        guard let certLen = sdReadU32(), q + Int(certLen) <= signedData.count else { return nil }
        let certDER = Array(signedData[q..<q + Int(certLen)])

        p += Int(sdLen)
        guard let sigAlgo = readU32(), sigAlgo == UcxConstants.sigAlgoEd25519Blake3 else { return nil }
        guard let sigLen = readU32(), Int(sigLen) == 64, p + 64 <= data.count else { return nil }
        let signature = Array(data[p..<p + 64]); p += 64
        guard let pubLen = readU32(), Int(pubLen) == 32, p + 32 <= data.count else { return nil }
        let publicKey = Array(data[p..<p + 32])

        return Layer2Signer(signedData: signedData, digest: digest, certDER: certDER, signature: signature, publicKey: publicKey)
    }

    /// 计算 Layer2 protected-content 的分块 BLAKE3 摘要。
    private static func computeLayer2Digest(zip: ZipReader, blockStart: Int, blockSize: Int, cdOffset: Int) -> [UInt8]? {
        let data = zip.data
        guard blockStart <= cdOffset, cdOffset <= data.count else { return nil }

        // 重建去除签名块的原始 ZIP：entries[0..blockStart] ‖ cd_and_eocd[cdOffset..end]。
        var reconstructed = Array(data[0..<blockStart])
        reconstructed.append(contentsOf: data[cdOffset..<data.count])

        // 修补 EOCD 的 CD 偏移：新偏移 = cdOffset - blockSize。
        // 找到重建后字节里的 EOCD 并改写其 +16 处的 u32。
        guard let newEocd = ZipReader.findEOCD(reconstructed) else { return nil }
        let newCdOffset = UInt32(cdOffset - blockSize)
        reconstructed[newEocd + 16] = UInt8(newCdOffset & 0xff)
        reconstructed[newEocd + 17] = UInt8((newCdOffset >> 8) & 0xff)
        reconstructed[newEocd + 18] = UInt8((newCdOffset >> 16) & 0xff)
        reconstructed[newEocd + 19] = UInt8((newCdOffset >> 24) & 0xff)

        // 分块摘要：CHUNK_SIZE = 1 MiB；空输入 → 一个空 chunk。
        let chunkSize = UcxConstants.l2ChunkSize
        var chunkDigests: [[UInt8]] = []
        if reconstructed.isEmpty {
            chunkDigests.append(chunkDigest([], prefix: UcxConstants.l2ChunkPrefix))
        } else {
            var offset = 0
            while offset < reconstructed.count {
                let end = min(offset + chunkSize, reconstructed.count)
                let chunk = Array(reconstructed[offset..<end])
                chunkDigests.append(chunkDigest(chunk, prefix: UcxConstants.l2ChunkPrefix))
                offset = end
            }
        }

        // top_digest = BLAKE3( 0x5A ‖ u32_le(chunk_count) ‖ chunk_digest[0] ‖ ... )。
        var topInput: [UInt8] = [UcxConstants.l2TopPrefix]
        let count = UInt32(chunkDigests.count)
        topInput.append(UInt8(count & 0xff))
        topInput.append(UInt8((count >> 8) & 0xff))
        topInput.append(UInt8((count >> 16) & 0xff))
        topInput.append(UInt8((count >> 24) & 0xff))
        for cd in chunkDigests {
            topInput.append(contentsOf: cd)
        }
        return Blake3.hash(topInput)
    }

    /// chunk_digest = BLAKE3( prefix ‖ u32_le(len) ‖ chunk )。
    private static func chunkDigest(_ chunk: [UInt8], prefix: UInt8) -> [UInt8] {
        var input: [UInt8] = [prefix]
        let len = UInt32(chunk.count)
        input.append(UInt8(len & 0xff))
        input.append(UInt8((len >> 8) & 0xff))
        input.append(UInt8((len >> 16) & 0xff))
        input.append(UInt8((len >> 24) & 0xff))
        input.append(contentsOf: chunk)
        return Blake3.hash(input)
    }

    // -------------------------------------------------------------------------
    // 证书与 Ed25519
    // -------------------------------------------------------------------------

    private struct CertInfo {
        let publicKey: [UInt8]   // 32 字节 raw Ed25519
        let subjectCn: String?
        let notBefore: Date
        let notAfter: Date
        let certType: String     // "self-signed" | "ca-issued"
    }

    /// 解析 DER 证书：用 swift-certificates 取 CN/有效期，直接从 DER 取 Ed25519 公钥。
    ///
    /// 公钥提取**不**依赖 swift-certificates 的 SPKI 序列化 API（其可用性随版本变化），
    /// 而是直接在证书 DER 中定位 Ed25519 SPKI 的固定字节模式，最稳健、零 API 漂移风险。
    private static func parseCertificate(_ der: [UInt8]) -> CertInfo? {
        guard let cert = try? Certificate(derEncoded: der) else { return nil }

        // 提取 Ed25519 公钥（32 字节 raw）：从整张证书 DER 中定位 SPKI 模式。
        guard let pub = extractEd25519PublicKey(fromCertDER: der) else { return nil }

        // subject / issuer CN。
        let subjectCn = commonName(of: cert.subject)
        let issuerCn = commonName(of: cert.issuer)
        let certType = (subjectCn != nil && subjectCn == issuerCn) ? "self-signed" : "ca-issued"

        return CertInfo(
            publicKey: pub,
            subjectCn: subjectCn,
            notBefore: cert.notValidBefore,
            notAfter: cert.notValidAfter,
            certType: certType
        )
    }

    /// 从完整证书 DER 中提取 32 字节 raw Ed25519 公钥。
    ///
    /// Ed25519 的 SubjectPublicKeyInfo 是固定的 44 字节序列，模式唯一：
    ///   30 2A                      ; SEQUENCE, len 42
    ///     30 05 06 03 2B 65 70     ;   AlgorithmIdentifier: OID 1.3.101.112 (Ed25519)
    ///     03 21 00 <32 字节公钥>    ;   BIT STRING, len 33, unused=0, 公钥
    /// 因此在证书 DER 中查找 12 字节前缀 `30 2A 30 05 06 03 2B 65 70 03 21 00`，
    /// 其后紧跟的 32 字节即公钥。该模式在合法 Ed25519 证书中唯一出现。
    private static func extractEd25519PublicKey(fromCertDER der: [UInt8]) -> [UInt8]? {
        let prefix: [UInt8] = [0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00]
        guard prefix.count + 32 <= der.count else { return nil }
        for i in 0...(der.count - prefix.count - 32) {
            if Array(der[i..<i + prefix.count]) == prefix {
                return Array(der[i + prefix.count..<i + prefix.count + 32])
            }
        }
        return nil
    }

    /// 从 DistinguishedName 取 CN。
    ///
    /// CN 的 OID 是 2.5.4.3。这里通过比较 OID 的 `description`（"2.5.4.3"）来匹配，
    /// 避免依赖 swift-certificates 不同版本的命名静态（如 `.RDNAttributeType.commonName`），
    /// 降低 API 漂移风险。
    private static func commonName(of name: DistinguishedName) -> String? {
        for rdn in name {
            for attr in rdn {
                if String(describing: attr.type) == "2.5.4.3" {
                    return String(attr.value)
                }
            }
        }
        return nil
    }

    /// Ed25519 验签（swift-crypto）。
    private static func ed25519Verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        guard publicKey.count == 32, signature.count == 64 else { return false }
        guard let pk = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey) else { return false }
        return pk.isValidSignature(Data(signature), for: Data(message))
    }

    // ---- 小工具 ----

    private static func readU64LE(_ b: [UInt8], _ o: Int) -> UInt64 {
        var v: UInt64 = 0
        for i in 0..<8 {
            v |= UInt64(b[o + i]) << (8 * i)
        }
        return v
    }

    /// 常量时间字节比较（防时序侧信道）。
    /// 与 Ucxe.constantTimeEquals 逻辑一致，在签名验证上下文中独立提供。
    private static func constantTimeEquals(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        let minLen = min(a.count, b.count)
        var diff: UInt8 = 0
        for i in 0..<minLen {
            diff |= a[i] ^ b[i]
        }
        if a.count != b.count {
            diff |= 1
        }
        return diff == 0
    }
}
