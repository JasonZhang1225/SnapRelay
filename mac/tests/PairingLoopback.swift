import Foundation
import Network

// Isolated fixture: no real bearer, no pasteboard writes, loopback addresses only.
@main
struct PairingLoopback {
  static func main() throws {
    signal(SIGPIPE, SIG_IGN)
    setbuf(stdout, nil)
    token = UUID().uuidString
    let session = Pairing.shared
    let invalidated = session.issue()
    let code = session.issue()
    precondition(session.redeem("Bearer " + invalidated) == .unauthorized)
    let (lan, pin) = try lanParameters("192.168.1.1")
    let (overlay, overlayPin) = try lanParameters("100.64.0.1", tailscale: true)
    precondition(pin == overlayPin)
    var ready = Set<String>()
    var listeners: [NWListener] = []
    for (key, params) in [("LAN", lan), ("TS-TLS", overlay), ("TS", NWParameters.tcp)] {
      params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
      let listener = try NWListener(using: params)
      listeners.append(listener)
      listener.newConnectionHandler = { _ = Request($0, key) }
      listener.stateUpdateHandler = { state in
        if case .failed = state { exit(1) }
        guard case .ready = state else { return }
        ready.insert(key)
        guard ready.count == 3 else { return }
        // A private pipe, supplied by the test runner, separates fixture data from logs.
        let pipe = FileHandle(fileDescriptor: Int32(CommandLine.arguments[1])!)
        var test = ["pin": pin, "code": code, "token": token, "id": session.id]
        for (index, route) in ["LAN", "TS-TLS", "TS"].enumerated() {
          test[route] = String(listeners[index].port!.rawValue)
        }
        if let payload = try? JSONEncoder().encode(test) {
          pipe.write(payload + Data([10]))
        }
      }
      listener.start(queue: .main)
    }
    RunLoop.main.run()
  }
}
