import Foundation
import Security
import ServiceManagement

enum BridgeEntrypoint {
    private static let agent = "app.glide.mac.oxdot-bridge.plist"

    static func runIfRequested() {
        guard CommandLine.arguments.count == 2 else { return }
        let operation = CommandLine.arguments[1]
        guard ["--register-oxdot-bridge", "--unregister-oxdot-bridge", "--serve-oxdot-bridge"].contains(operation)
        else { return }

        do {
            let service = SMAppService.agent(plistName: agent)
            switch operation {
            case "--unregister-oxdot-bridge":
                try service.unregister()
            case "--register-oxdot-bridge":
                _ = try signingTeam()
                if service.status != .enabled {
                    // Background Task Management can report approval as pending
                    // before a registration record exists for this bundle path.
                    do {
                        try service.register()
                    } catch {
                        guard service.status == .enabled else { throw error }
                    }
                }
                guard service.status == .enabled else { throw BridgeFailure.registrationPending }
            default:
                let listener = MacBridge.listen(clientTeam: try signingTeam())
                withExtendedLifetime(listener) { dispatchMain() }
            }
            exit(0)
        } catch {
            FileHandle.standardError.write(Data("SkynNeedle bridge: \(error)\n".utf8))
            exit(1)
        }
    }

    // Both release apps must be signed by the same team. Fail closed for ad-hoc builds.
    private static func signingTeam() throws -> String {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else {
            throw BridgeFailure.missingSigningTeam
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else {
            throw BridgeFailure.missingSigningTeam
        }
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let team = (information as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
        else { throw BridgeFailure.missingSigningTeam }
        return team
    }

    private enum BridgeFailure: Error {
        case missingSigningTeam
        case registrationPending
    }
}
