import AppKit
import Carbon
import Darwin
import Foundation
import IOKit
import Security
import SystemConfiguration

private struct NativeRequest: Decodable {
    struct Binding: Decodable {
        let installationId: String
        let deviceId: String
        let uid: UInt32
        let accessGroup: String

        var custody: CustodyBinding {
            CustodyBinding(installationId: installationId, deviceId: deviceId, uid: uid, accessGroup: accessGroup)
        }
    }

    struct Scope: Decodable {
        let tenantId: String
        let purpose: String
        let floor: String
    }

    let binding: Binding
    let scope: Scope
    let id: String?
}

private let binding = CustodyBinding(installationId: PilotPin.installationId, deviceId: PilotPin.deviceId,
                                     uid: PilotPin.uid, accessGroup: PilotPin.accessGroup)
private let maximumInput = 32 * 1024
private let maximumData = 64 * 1024
private var preparedTenant: String?

private func authorizeCreation(_ scope: CustodyScope) -> Bool {
    if !scope.purpose.signing {
        guard preparedTenant == scope.tenantId else { return false }
        preparedTenant = nil
        return true
    }
    let item: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "ztab/v7/pilot/provisioning",
        kSecAttrAccount as String: "\(binding.installationId)/\(binding.deviceId)/\(binding.uid)/\(scope.tenantId)/\(PilotPin.role)",
        kSecAttrAccessGroup as String: binding.accessGroup,
        kSecAttrSynchronizable as String: false,
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        kSecValueData as String: Data([1]),
    ]
    guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { return false }
    preparedTenant = scope.tenantId
    return true
}

private func allowedPurpose(_ purpose: CustodyPurpose) -> Bool {
    switch PilotPin.role {
    case "owner-signer-reviewer": return purpose == .ownerSigning || purpose == .ownerReview
    case "requester": return purpose == .agentSigning || purpose == .agentReply
    case "outbound-executor": return purpose == .executorSigning || purpose == .executorRecipient
    default: return false
    }
}

private func liveSeat() -> Bool {
    guard getuid() == binding.uid, geteuid() == binding.uid, Thread.isMainThread else { return false }
    var consoleUID: uid_t = 0
    guard SCDynamicStoreCopyConsoleUser(nil, &consoleUID, nil) != nil, consoleUID == binding.uid else { return false }
    var session: SecuritySessionId = 0
    var attributes = SessionAttributeBits(rawValue: 0)
    guard SessionGetInfo(callerSecuritySession, &session, &attributes) == errAuthorizationSuccess,
          attributes.rawValue & 0x0010 != 0, attributes.rawValue & 0x1000 == 0 else { return false }
    let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
    guard service != 0 else { return false }
    defer { IOObjectRelease(service) }
    let property = IORegistryEntryCreateCFProperty(service, "IOPlatformUUID" as CFString, kCFAllocatorDefault, 0)
    return (property?.takeRetainedValue() as? String)?.lowercased() == binding.deviceId
}

@_cdecl("ztab_pilot_seat_v1")
public func pilotSeat() -> Int32 {
    liveSeat() ? 1 : 0
}

private func copy(_ source: UnsafePointer<UInt8>?, _ count: Int) throws -> Data {
    guard count >= 0, count <= maximumData else { throw CustodyFailure.invalidInput }
    if count == 0 { return Data() }
    guard let source else { throw CustodyFailure.invalidInput }
    return Data(bytes: source, count: count)
}

private func evidenceJSON(_ evidence: CustodyEvidence) throws -> Data {
    try JSONSerialization.data(withJSONObject: [
        "id": evidence.id, "spki": evidence.spki, "kid": evidence.kid, "provenance": evidence.provenance,
        "binding": ["installationId": evidence.binding.installationId, "deviceId": evidence.binding.deviceId,
                    "uid": evidence.binding.uid, "accessGroup": evidence.binding.accessGroup],
        "scope": ["tenantId": evidence.scope.tenantId, "purpose": evidence.scope.purpose.rawValue,
                  "floor": evidence.scope.floor.rawValue],
    ])
}

private func code(_ error: CustodyFailure) -> Int32 {
    switch error {
    case .invalidInput: return -1
    case .wrongScopeOrPurpose: return -2
    case .lostHandle: return -3
    case .assuranceFloor: return -4
    case .refused: return -5
    }
}

@_cdecl("ztab_pilot_key_v1")
public func pilotKey(_ opcode: UInt32, _ metadata: UnsafePointer<UInt8>?, _ metadataSize: Int,
                     _ first: UnsafePointer<UInt8>?, _ firstSize: Int, _ second: UnsafePointer<UInt8>?, _ secondSize: Int,
                     _ third: UnsafePointer<UInt8>?, _ thirdSize: Int, _ fourth: UnsafePointer<UInt8>?, _ fourthSize: Int,
                     _ output: UnsafeMutablePointer<UInt8>?, _ capacity: Int) -> Int32 {
    guard liveSeat(), let output, capacity > 0, capacity <= maximumData, metadataSize <= 2048 else { return -5 }
    do {
        let request = try JSONDecoder().decode(NativeRequest.self, from: copy(metadata, metadataSize))
        guard request.binding.custody == binding, let purpose = CustodyPurpose(rawValue: request.scope.purpose), allowedPurpose(purpose),
              request.scope.floor == CustodyFloor.hardwareRequired.rawValue else { return -2 }
        let scope = CustodyScope(tenantId: request.scope.tenantId, purpose: purpose, floor: .hardwareRequired)
        let provider = SecureEnclaveCustodyProvider(expected: binding)
        var signInput = Data()
        defer { signInput.resetBytes(in: 0..<signInput.count) }
        let operation: CustodyOperation
        switch (opcode, request.id) {
        case (0, nil) where firstSize == 0 && secondSize == 0 && thirdSize == 0 && fourthSize == 0:
            guard authorizeCreation(scope) else { return -5 }
            operation = .create
        case (1, .some(let id)) where firstSize == 0 && secondSize == 0 && thirdSize == 0 && fourthSize == 0:
            operation = .describe(id: id)
        case (2, .some(let id)) where purpose.signing && secondSize == 0 && thirdSize == 0 && fourthSize == 0:
            signInput = try copy(first, firstSize)
            operation = .sign(id: id, bytes: signInput)
        case (3, .some(let id)) where !purpose.signing && secondSize == 48:
            operation = .open(id: id, input: try CustodyHpkeInput(enc: copy(first, firstSize), wrappedKey: copy(second, secondSize),
                                                                  info: copy(third, thirdSize), aad: copy(fourth, fourthSize)))
        default: return -1
        }
        switch provider.perform(binding: binding, scope: scope, operation: operation) {
        case .failure(let failure): return code(failure)
        case .success(.evidence(let evidence)):
            let data = try evidenceJSON(evidence)
            guard data.count <= capacity else { return -5 }
            data.copyBytes(to: output, count: data.count)
            return Int32(data.count)
        case .success(.bytes(var data)):
            defer { data.resetBytes(in: 0..<data.count) }
            guard data.count <= capacity else { return -5 }
            data.copyBytes(to: output, count: data.count)
            return Int32(data.count)
        }
    } catch let failure as CustodyFailure {
        return code(failure)
    } catch {
        return -1
    }
}

private func within(_ deadline: Double) -> Bool {
    Date().timeIntervalSince1970 * 1000 < deadline
}

@MainActor
private func withExpiry<T>(_ deadline: Double, _ body: () -> T) -> T {
    let interval = min(60, max(0.001, deadline / 1000 - Date().timeIntervalSince1970))
    let timer = Timer(timeInterval: interval, repeats: false) { _ in
        MainActor.assumeIsolated { NSApp.abortModal() }
    }
    RunLoop.main.add(timer, forMode: .modalPanel)
    defer { timer.invalidate() }
    return body()
}

private final class ProtectedInput: NSView {
    private let output: UnsafeMutablePointer<UInt8>
    private let capacity: Int
    private let deadline: Double
    private(set) var size = 0

    init(output: UnsafeMutablePointer<UInt8>, capacity: Int, deadline: Double) {
        self.output = output
        self.capacity = capacity
        self.deadline = deadline
        super.init(frame: NSRect(x: 0, y: 0, width: 440, height: 110))
        let instruction = NSTextField(labelWithString: "Type the credential here. Input is not displayed.\nReturn seals it. Escape cancels.")
        instruction.frame = NSRect(x: 20, y: 30, width: 400, height: 50)
        addSubview(instruction)
    }

    required init?(coder: NSCoder) { nil }
    override var acceptsFirstResponder: Bool { true }
    override func performKeyEquivalent(with event: NSEvent) -> Bool { false }

    override func keyDown(with event: NSEvent) {
        guard within(deadline), event.modifierFlags.intersection([.command, .control, .option]).isEmpty,
              !event.isARepeat else { return }
        switch event.keyCode {
        case 53:
            NSApp.abortModal()
        case 36, 76:
            if size > 0 { NSApp.stopModal(withCode: .OK) }
        case 51, 117:
            if size > 0 {
                size -= 1
                output[size] = 0
            }
        default:
            guard let characters = event.characters else { return }
            let octets = characters.utf8
            guard octets.count == 1, let byte = octets.first, byte > 32, byte < 127 else { return }
            if size == capacity { NSApp.abortModal(); return }
            output[size] = byte
            size += 1
        }
    }
}

@_cdecl("ztab_pilot_input_v1")
public func pilotInput(_ output: UnsafeMutablePointer<UInt8>?, _ capacity: Int, _ deadline: Double) -> Int32 {
    guard PilotPin.role == "owner-signer-reviewer", liveSeat(), within(deadline), deadline.isFinite,
          let output, capacity > 0, capacity <= maximumInput else { return -5 }
    return MainActor.assumeIsolated { attendInput(output, capacity, deadline) }
}

@MainActor
private func attendInput(_ output: UnsafeMutablePointer<UInt8>, _ capacity: Int, _ deadline: Double) -> Int32 {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    app.finishLaunching()
    guard EnableSecureEventInput() == noErr else { return -5 }
    defer { _ = DisableSecureEventInput() }
    let input = ProtectedInput(output: output, capacity: capacity, deadline: deadline)
    let panel = NSPanel(contentRect: input.frame, styleMask: [.titled], backing: .buffered, defer: false)
    panel.title = "ZTAB · Protected local input"
    panel.isReleasedWhenClosed = false
    panel.contentView = input
    panel.initialFirstResponder = input
    panel.center()
    panel.makeKeyAndOrderFront(nil)
    app.activate(ignoringOtherApps: true)
    defer {
        panel.orderOut(nil)
        panel.contentView = nil
        panel.close()
    }
    guard withExpiry(deadline, { app.runModal(for: panel) }) == .OK, within(deadline), liveSeat() else {
        _ = memset_s(output, capacity, 0, capacity)
        return -5
    }
    return Int32(input.size)
}

@_cdecl("ztab_pilot_review_v1")
public func pilotReview(_ input: UnsafePointer<UInt8>?, _ size: Int, _ deadline: Double) -> Int32 {
    guard PilotPin.role == "owner-signer-reviewer", liveSeat(), within(deadline), deadline.isFinite,
          size > 0, size <= maximumData, let input,
          let canonical = String(bytes: UnsafeBufferPointer(start: input, count: size), encoding: .utf8) else { return -5 }
    return MainActor.assumeIsolated { attendReview(canonical, deadline) }
}

@MainActor
private func attendReview(_ canonical: String, _ deadline: Double) -> Int32 {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    app.finishLaunching()
    app.activate(ignoringOtherApps: true)
    let display = NSAlert()
    display.messageText = "Review the exact attended effect"
    display.informativeText = "The action is signed for this principal, audience, destination and deadline only."
    display.addButton(withTitle: "Cancel")
    display.addButton(withTitle: "Approve exact effect")
    let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 560, height: 240))
    let text = NSTextView(frame: scroll.bounds)
    text.isEditable = false
    text.isSelectable = false
    text.string = canonical
    text.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
    scroll.documentView = text
    scroll.hasVerticalScroller = true
    display.accessoryView = scroll
    let result = withExpiry(deadline) { display.runModal() }
    return result == .alertSecondButtonReturn && within(deadline) && liveSeat() ? 1 : 0
}
