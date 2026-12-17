import AppKit
import CoreGraphics
import Foundation
import XPC

// Read-only bridge. The caller provisions the Mach service in the user's
// launchd session and supplies the expected release signing team.
enum MacBridge {
    static let service = "app.glide.mac.oxdot-bridge"
    static let version: Int64 = 1

    enum Failure: Error {
        case invalidTeam, peerRequirement, timeout, invalidReply
    }

    static func requirePeer(_ connection: xpc_connection_t, bundle: String, team: String) throws {
        let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".utf8)
        guard team.utf8.count == 10, team.utf8.allSatisfy(allowed.contains) else {
            throw Failure.invalidTeam
        }
        let requirement = "anchor apple generic and identifier \"\(bundle)\" and certificate leaf[subject.OU] = \"\(team)\""
        guard xpc_connection_set_peer_code_signing_requirement(connection, requirement) == 0 else {
            throw Failure.peerRequirement
        }
    }

    static func listen(clientTeam: String) -> xpc_connection_t {
        let listener = xpc_connection_create_mach_service(
            service, nil, UInt64(XPC_CONNECTION_MACH_SERVICE_LISTENER)
        )
        xpc_connection_set_event_handler(listener) { event in
            guard xpc_get_type(event) == XPC_TYPE_CONNECTION else { return }
            let peer = event
            do {
                try requirePeer(peer, bundle: "com.0xdot.desktop", team: clientTeam)
            } catch {
                xpc_connection_cancel(peer)
                return
            }
            xpc_connection_set_event_handler(peer) { request in handle(request) }
            xpc_connection_resume(peer)
        }
        xpc_connection_resume(listener)
        return listener
    }

    private static func handle(_ request: xpc_object_t) {
        guard xpc_get_type(request) == XPC_TYPE_DICTIONARY,
              let reply = xpc_dictionary_create_reply(request),
              let peer = xpc_dictionary_get_remote_connection(request) else { return }
        defer { xpc_connection_send_message(peer, reply) }
        guard xpc_dictionary_get_int64(request, "version") == version else {
            xpc_dictionary_set_string(reply, "error", "incompatible_version")
            return
        }
        xpc_dictionary_set_int64(reply, "version", version)
        guard let operation = xpc_dictionary_get_string(request, "op"),
              String(cString: operation) == "observe",
              CGPreflightScreenCaptureAccess(),
              let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID)
                as? [[String: Any]] else {
            xpc_dictionary_set_string(reply, "error", "observation_unavailable")
            return
        }
        let requestedID = xpc_dictionary_get_int64(request, "window")
        guard requestedID > 0, let window = windows.first(where: {
            ($0[kCGWindowNumber as String] as? NSNumber)?.int64Value == requestedID
                && ($0[kCGWindowLayer as String] as? NSNumber)?.intValue == 0
        }), let pid = window[kCGWindowOwnerPID as String] as? NSNumber else {
            xpc_dictionary_set_string(reply, "error", "window_unavailable")
            return
        }
        xpc_dictionary_set_int64(reply, "window", requestedID)
        xpc_dictionary_set_int64(reply, "pid", pid.int64Value)
    }

    static func observe(window: UInt32, glideTeam: String) async throws -> Int64 {
        let connection = xpc_connection_create_mach_service(service, nil, 0)
        try requirePeer(connection, bundle: "app.glide.mac", team: glideTeam)
        xpc_connection_set_event_handler(connection) { _ in }
        xpc_connection_resume(connection)
        let request = xpc_dictionary_create(nil, nil, 0)
        xpc_dictionary_set_int64(request, "version", version)
        xpc_dictionary_set_int64(request, "window", Int64(window))
        xpc_dictionary_set_string(request, "op", "observe")
        let (replies, continuation) = AsyncStream<xpc_object_t>.makeStream(bufferingPolicy: .bufferingNewest(1))
        defer {
            continuation.finish()
            xpc_connection_cancel(connection)
        }
        xpc_connection_send_message_with_reply(connection, request, nil) { response in
            continuation.yield(response)
            continuation.finish()
        }
        let timer = Task {
            try await Task.sleep(for: .seconds(5))
            continuation.finish()
        }
        defer { timer.cancel() }
        var iterator = replies.makeAsyncIterator()
        guard let reply = await iterator.next() else { throw Failure.timeout }
        guard xpc_get_type(reply) == XPC_TYPE_DICTIONARY,
              xpc_dictionary_get_int64(reply, "version") == version,
              xpc_dictionary_get_int64(reply, "window") == Int64(window),
              xpc_dictionary_get_int64(reply, "pid") > 0 else { throw Failure.invalidReply }
        return xpc_dictionary_get_int64(reply, "pid")
    }
}
