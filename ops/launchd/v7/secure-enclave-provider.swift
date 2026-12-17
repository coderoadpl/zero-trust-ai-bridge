import CryptoKit
import Darwin
import Foundation
import IOKit
import LocalAuthentication
import Security

struct CustodyBinding: Equatable {
    let installationId: String
    let deviceId: String
    let uid: UInt32
    let accessGroup: String
}

enum CustodyPurpose: String {
    case ownerSigning = "owner-signing"
    case agentSigning = "agent-signing"
    case executorSigning = "executor-signing"
    case ownerReview = "owner-review"
    case agentReply = "agent-reply"
    case executorRecipient = "executor-recipient"

    var signing: Bool {
        switch self {
        case .ownerSigning, .agentSigning, .executorSigning: return true
        case .ownerReview, .agentReply, .executorRecipient: return false
        }
    }
}

enum CustodyFloor: String {
    case hardwareRequired = "hardware-required"
    case hardwareSignerWithWrappedRecipient = "hardware-signer-with-wrapped-recipient"
    case softwareFixture = "software-fixture"
}

struct CustodyScope {
    let tenantId: String
    let purpose: CustodyPurpose
    let floor: CustodyFloor
}

struct CustodyEvidence {
    let id: String
    let binding: CustodyBinding
    let scope: CustodyScope
    let spki: String
    let kid: String
    let provenance = "secure-enclave"
}

struct CustodyHpkeInput {
    let enc: Data
    let wrappedKey: Data
    let info: Data
    let aad: Data
}

enum CustodyOperation {
    case create
    case describe(id: String)
    case sign(id: String, bytes: Data)
    case open(id: String, input: CustodyHpkeInput)
}

enum CustodyOutput {
    case evidence(CustodyEvidence)
    case bytes(Data)
}

enum CustodyFailure: String, Error {
    case invalidInput = "invalid_input"
    case wrongScopeOrPurpose = "wrong_scope_or_purpose"
    case lostHandle = "lost_handle"
    case assuranceFloor = "assurance_floor"
    case refused = "operation_refused"
}

@available(macOS 12.0, *)
struct SecureEnclaveCustodyProvider {
    private static let uuidV4 = #"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\z"#
    private static let uuid = #"\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z"#
    private static let accessGroupPattern = #"\A[A-Za-z0-9]+\.[A-Za-z0-9.-]+\z"#
    private static let signatureAlgorithm = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256
    private static let exchangeAlgorithm = SecKeyAlgorithm.ecdhKeyExchangeStandard
    private static let maxHpkeBytes = 32 * 1024
    private static let spkiPrefix = Data([0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
                                          0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00])
    private let expected: CustodyBinding

    init(expected: CustodyBinding) {
        self.expected = expected
    }

    func perform(binding: CustodyBinding, scope: CustodyScope, operation: CustodyOperation) -> Result<CustodyOutput, CustodyFailure> {
        let authentication = LAContext()
        authentication.interactionNotAllowed = true
        defer { authentication.invalidate() }
        do {
            try authorize(binding: binding, scope: scope)
            guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, nil) else {
                throw CustodyFailure.assuranceFloor
            }
            switch operation {
            case .create:
                return .success(.evidence(try create(scope: scope, access: access, authentication: authentication)))
            case .describe(let id):
                return .success(.evidence(try select(id: id, scope: scope, access: access, authentication: authentication).evidence))
            case .sign(let id, let bytes):
                guard scope.purpose.signing else { throw CustodyFailure.wrongScopeOrPurpose }
                guard bytes.count <= 64 * 1024 else { throw CustodyFailure.invalidInput }
                let selected = try select(id: id, scope: scope, access: access, authentication: authentication)
                guard let signature = SecKeyCreateSignature(selected.key, Self.signatureAlgorithm, bytes as CFData, nil) else {
                    throw CustodyFailure.refused
                }
                let der = signature as Data
                let parsed = try P256.Signing.ECDSASignature(derRepresentation: der)
                guard parsed.derRepresentation == der, parsed.rawRepresentation.count == 64 else { throw CustodyFailure.refused }
                return .success(.bytes(parsed.rawRepresentation))
            case .open(let id, let input):
                guard !scope.purpose.signing else { throw CustodyFailure.wrongScopeOrPurpose }
                try Self.validate(input)
                let selected = try select(id: id, scope: scope, access: access, authentication: authentication)
                return .success(.bytes(try Self.open(input, key: selected.key, recipient: selected.point)))
            }
        } catch let failure as CustodyFailure {
            return .failure(failure)
        } catch {
            return .failure(.refused)
        }
    }

    private func authorize(binding: CustodyBinding, scope: CustodyScope) throws {
        guard scope.tenantId.range(of: Self.uuidV4, options: .regularExpression) != nil,
              binding.installationId.range(of: Self.uuidV4, options: .regularExpression) != nil,
              binding.deviceId.range(of: Self.uuid, options: .regularExpression) != nil,
              binding.uid > 0, binding.uid < UInt32.max,
              binding.accessGroup.utf8.count <= 128,
              binding.accessGroup.range(of: Self.accessGroupPattern, options: .regularExpression) != nil else {
            throw CustodyFailure.invalidInput
        }
        guard binding == expected, geteuid() == expected.uid, getuid() == expected.uid,
              let task = SecTaskCreateFromSelf(nil),
              let groups = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil) as? [String],
              groups.contains(expected.accessGroup), Self.deviceId() == expected.deviceId else {
            throw CustodyFailure.wrongScopeOrPurpose
        }
        guard scope.floor != .softwareFixture, SecureEnclave.isAvailable else { throw CustodyFailure.assuranceFloor }
    }

    private static func deviceId() -> String? {
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        guard service != 0 else { return nil }
        defer { IOObjectRelease(service) }
        let property = IORegistryEntryCreateCFProperty(service, "IOPlatformUUID" as CFString, kCFAllocatorDefault, 0)
        return (property?.takeRetainedValue() as? String)?.lowercased()
    }

    private func query(slot: String, scope: CustodyScope, authentication: LAContext) -> [String: Any] {
        let tag = ["ztab/v7/macos", expected.installationId, expected.deviceId, String(expected.uid), expected.accessGroup,
                   scope.tenantId, scope.purpose.rawValue, slot].joined(separator: "/")
        return [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrAccessGroup as String: expected.accessGroup,
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
            kSecUseAuthenticationContext as String: authentication,
        ]
    }

    private func create(scope: CustodyScope, access: SecAccessControl, authentication: LAContext) throws -> CustodyEvidence {
        let slot = UUID().uuidString.lowercased()
        let match = query(slot: slot, scope: scope, authentication: authentication)
        guard let tag = match[kSecAttrApplicationTag as String] as? Data else { throw CustodyFailure.refused }
        let attributes: [String: Any] = [
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecUseDataProtectionKeychain as String: true,
            kSecUseAuthenticationContext as String: authentication,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessGroup as String: expected.accessGroup,
                kSecAttrSynchronizable as String: false,
                kSecAttrAccessControl as String: access,
            ] as [String: Any],
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil) else { throw CustodyFailure.refused }
        do {
            let created = try observe(key: key, slot: slot, scope: scope)
            return try select(id: created.evidence.id, scope: scope, access: access, authentication: authentication).evidence
        } catch {
            SecItemDelete(match as CFDictionary)
            throw error
        }
    }

    private func select(id: String, scope: CustodyScope, access: SecAccessControl, authentication: LAContext) throws -> (key: SecKey, point: Data, evidence: CustodyEvidence) {
        let components = id.split(separator: ".", omittingEmptySubsequences: false)
        guard components.count == 2,
              components[0].range(of: Self.uuidV4, options: .regularExpression) != nil,
              components[1].range(of: #"\A[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]\z"#, options: .regularExpression) != nil else {
            throw CustodyFailure.invalidInput
        }
        let slot = String(components[0])
        var match = query(slot: slot, scope: scope, authentication: authentication)
        match[kSecReturnAttributes as String] = true
        match[kSecReturnRef as String] = true
        match[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(match as CFDictionary, &result)
        if status == errSecItemNotFound { throw CustodyFailure.lostHandle }
        guard status == errSecSuccess else { throw CustodyFailure.refused }
        guard let item = result as? [String: Any],
              let key = item[kSecValueRef as String], CFGetTypeID(key as CFTypeRef) == SecKeyGetTypeID(),
              let actualAccess = item[kSecAttrAccessControl as String], CFGetTypeID(actualAccess as CFTypeRef) == SecAccessControlGetTypeID(),
              CFEqual(actualAccess as CFTypeRef, access),
              item[kSecAttrApplicationTag as String] as? Data == match[kSecAttrApplicationTag as String] as? Data,
              item[kSecAttrAccessGroup as String] as? String == expected.accessGroup,
              item[kSecAttrSynchronizable as String] as? Bool == false else {
            throw CustodyFailure.assuranceFloor
        }
        let selected = try observe(key: key as! SecKey, slot: slot, scope: scope)
        guard selected.evidence.id == id else { throw CustodyFailure.lostHandle }
        return selected
    }

    private func observe(key: SecKey, slot: String, scope: CustodyScope) throws -> (key: SecKey, point: Data, evidence: CustodyEvidence) {
        guard let attrs = SecKeyCopyAttributes(key) as? [String: Any],
              attrs[kSecAttrTokenID as String] as? String == kSecAttrTokenIDSecureEnclave as String,
              attrs[kSecAttrKeyClass as String] as? String == kSecAttrKeyClassPrivate as String,
              attrs[kSecAttrKeyType as String] as? String == kSecAttrKeyTypeECSECPrimeRandom as String,
              attrs[kSecAttrKeySizeInBits as String] as? Int == 256,
              scope.purpose.signing ? SecKeyIsAlgorithmSupported(key, .sign, Self.signatureAlgorithm)
                                    : SecKeyIsAlgorithmSupported(key, .keyExchange, Self.exchangeAlgorithm) else {
            throw CustodyFailure.assuranceFloor
        }
        guard let publicKey = SecKeyCopyPublicKey(key), let exported = SecKeyCopyExternalRepresentation(publicKey, nil) else {
            throw CustodyFailure.refused
        }
        let point = exported as Data
        guard point.count == 65, point.first == 4 else { throw CustodyFailure.refused }
        _ = try P256.KeyAgreement.PublicKey(x963Representation: point)
        let spki = Self.spkiPrefix + point
        let kid = Self.base64url(Data(SHA256.hash(data: spki)))
        return (key, point, CustodyEvidence(id: slot + "." + kid, binding: expected, scope: scope, spki: Self.base64url(spki), kid: kid))
    }

    private static func base64url(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    private static func validate(_ input: CustodyHpkeInput) throws {
        guard input.enc.count == 65, input.enc.first == 4,
              (17...(maxHpkeBytes + 16)).contains(input.wrappedKey.count),
              input.info.count <= maxHpkeBytes, input.aad.count <= maxHpkeBytes else { throw CustodyFailure.invalidInput }
        _ = try P256.KeyAgreement.PublicKey(x963Representation: input.enc)
    }

    private static func extract(_ suite: Data, _ label: String, _ salt: SymmetricKey, _ input: Data) -> Data {
        var mac = HMAC<SHA256>(key: salt)
        mac.update(data: Data("HPKE-v1".utf8) + suite + Data(label.utf8))
        mac.update(data: input)
        return Data(mac.finalize())
    }

    private static func expandBlock(_ suite: Data, _ label: String, _ prk: SymmetricKey, _ info: Data, _ length: UInt8) -> HMAC<SHA256>.MAC {
        var mac = HMAC<SHA256>(key: prk)
        mac.update(data: Data([0, length]) + Data("HPKE-v1".utf8) + suite + Data(label.utf8) + info + Data([1]))
        return mac.finalize()
    }

    private static func wipingKey(_ bytes: inout Data) -> SymmetricKey {
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        return SymmetricKey(data: bytes)
    }

    private static func open(_ input: CustodyHpkeInput, key: SecKey, recipient: Data) throws -> Data {
        let peerAttributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 256,
        ]
        guard let peer = SecKeyCreateWithData(input.enc as CFData, peerAttributes as CFDictionary, nil),
              let exchange = SecKeyCopyKeyExchangeResult(key, exchangeAlgorithm, peer, [:] as CFDictionary, nil),
              CFDataGetLength(exchange) == 32, let pointer = CFDataGetBytePtr(exchange) else { throw CustodyFailure.refused }
        var dh = withExtendedLifetime(exchange) { Data(bytes: pointer, count: 32) }
        defer { dh.resetBytes(in: 0..<dh.count) }
        let kemSuite = Data("KEM".utf8) + Data([0, 0x10])
        let suite = Data("HPKE".utf8) + Data([0, 0x10, 0, 1, 0, 2])
        let zero = SymmetricKey(data: Data(repeating: 0, count: 32))
        var extracted = extract(kemSuite, "eae_prk", zero, dh)
        let eaePrk = wipingKey(&extracted)
        let shared = SymmetricKey(data: expandBlock(kemSuite, "shared_secret", eaePrk, input.enc + recipient, 32))
        let context = Data([0]) + extract(suite, "psk_id_hash", zero, Data()) + extract(suite, "info_hash", zero, input.info)
        var scheduleSecret = extract(suite, "secret", shared, Data())
        let secret = wipingKey(&scheduleSecret)
        let aeadKey = SymmetricKey(data: expandBlock(suite, "key", secret, context, 32))
        let nonce = try AES.GCM.Nonce(data: Data(expandBlock(suite, "base_nonce", secret, context, 12).prefix(12)))
        let sealed = try AES.GCM.SealedBox(nonce: nonce, ciphertext: input.wrappedKey.dropLast(16), tag: input.wrappedKey.suffix(16))
        return try AES.GCM.open(sealed, using: aeadKey, authenticating: input.aad)
    }
}
