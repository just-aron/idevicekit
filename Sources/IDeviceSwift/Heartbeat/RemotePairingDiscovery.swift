//
//  RemotePairingDiscovery.swift
//  Feather
//

import Foundation
import dnssd
import OSLog

enum RemotePairingDiscovery {
	private static let _type = "_remotepairing._tcp"

	static func ports(timeout: TimeInterval = 2.0) -> [UInt16] {
		let names = _browse(timeout: timeout)
		var ports: [UInt16] = []
		for name in names {
			if let port = _resolve(name: name, timeout: 1.0), !ports.contains(port) {
				ports.append(port)
			}
		}
		Logger.heartbeat.info("Found remotepairing ports: \(ports.map(String.init).joined(separator: ","), privacy: .public)")
		return ports
	}

	private final class _Names {
		var values: [String] = []
	}

	private static func _browse(timeout: TimeInterval) -> [String] {
		let box = _Names()
		let context = Unmanaged.passRetained(box)
		defer { context.release() }

		var ref: DNSServiceRef?
		let err = DNSServiceBrowse(&ref, 0, 0, _type, "local.", { _, flags, _, error, name, _, _, context in
			guard error == kDNSServiceErr_NoError,
				  flags & kDNSServiceFlagsAdd != 0,
				  let name, let context
			else { return }
			let box = Unmanaged<_Names>.fromOpaque(context).takeUnretainedValue()
			let value = String(cString: name)
			if !box.values.contains(value) {
				box.values.append(value)
			}
		}, context.toOpaque())
		guard err == kDNSServiceErr_NoError, let ref else { return [] }
		defer { DNSServiceRefDeallocate(ref) }

		_pump(ref, until: Date().addingTimeInterval(timeout)) { false }
		return box.values
	}

	private final class _Port {
		var value: UInt16?
	}

	private static func _resolve(name: String, timeout: TimeInterval) -> UInt16? {
		let box = _Port()
		let context = Unmanaged.passRetained(box)
		defer { context.release() }

		var ref: DNSServiceRef?
		let err = DNSServiceResolve(&ref, 0, 0, name, _type, "local.", { _, _, _, error, _, _, port, _, _, context in
			guard error == kDNSServiceErr_NoError, let context else { return }
			Unmanaged<_Port>.fromOpaque(context).takeUnretainedValue().value = UInt16(bigEndian: port)
		}, context.toOpaque())
		guard err == kDNSServiceErr_NoError, let ref else { return nil }
		defer { DNSServiceRefDeallocate(ref) }

		_pump(ref, until: Date().addingTimeInterval(timeout)) { box.value != nil }
		return box.value
	}

	private static func _pump(_ ref: DNSServiceRef, until deadline: Date, done: () -> Bool) {
		let fd = DNSServiceRefSockFD(ref)
		guard fd >= 0 else { return }

		while !done() {
			let remaining = deadline.timeIntervalSinceNow
			if remaining <= 0 { break }

			var readSet = fd_set()
			__darwin_fd_set(fd, &readSet)

			var tv = timeval(
				tv_sec: Int(remaining),
				tv_usec: __darwin_suseconds_t((remaining - floor(remaining)) * 1_000_000)
			)

			let ready = select(fd + 1, &readSet, nil, nil, &tv)
			if ready > 0 {
				if DNSServiceProcessResult(ref) != kDNSServiceErr_NoError { break }
			} else if ready < 0, errno != EINTR {
				break
			} else if ready == 0 {
				break
			}
		}
	}
}
