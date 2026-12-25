//
//  Heartbeat+pair.swift
//  Feather
//

import Foundation
import OSLog
import IDevice

extension HeartbeatManager {
	public func pairAsHost(name: String, pin: @escaping @MainActor (String) -> Void) async throws {
		let host = _PairableHost(name: name, pin: pin)

		try await withTaskCancellationHandler {
			try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
				let thread = Thread {
					do {
						try host.run(writingTo: Self.pairingFile())
						continuation.resume()
					} catch {
						continuation.resume(throwing: error)
					}
				}
				thread.name = "idevice-pairable-host"
				thread.qualityOfService = .userInitiated
				thread.start()
			}
		} onCancel: {
			host.cancel()
		}
	}
}

private final class _PairableHost: NSObject, NetServiceDelegate, @unchecked Sendable {
	private let _name: String
	private let _pin: @MainActor (String) -> Void
	private let _lock = NSLock()
	private var _listener: Int32 = -1
	private var _connection: Int32 = -1
	private var _wakeRead: Int32 = -1
	private var _wakeWrite: Int32 = -1
	private var _isCancelled = false
	private var _failure: IDeviceSwiftError?
	private var _service: NetService?

	init(name: String, pin: @escaping @MainActor (String) -> Void) {
		_name = name
		_pin = pin
	}

	func run(writingTo path: String) throws {
		var handle: OpaquePointer?
		var serviceID: UnsafeMutablePointer<CChar>?
		var txtData: UnsafeMutablePointer<UInt8>?
		var txtLength: UInt = 0

		if let err = pairable_host_prepare(_name, "Mac17,7", false, &handle, &serviceID, &txtData, &txtLength, nil) {
			throw IDeviceSwiftError(err)
		}
		defer {
			pairable_host_free(handle)
			idevice_string_free(serviceID)
			idevice_data_free(txtData, txtLength)
		}

		defer { _close() }
		let port = try _listen()

		let txt = txtData.map { Self._txtRecord(Data(bytes: $0, count: Int(txtLength))) } ?? [:]
		_advertise(name: serviceID.map { String(cString: $0) } ?? _name, port: port, txt: txt)
		defer { _stopAdvertising() }

		Logger.heartbeat.info("Pairable host waiting on port \(port)")

		let box = Unmanaged.passRetained(_PinBox(_pin))
		defer { box.release() }

		while true {
			let connection = try _accept()
			defer { _endAttempt() }

			// any iPhone on the network can see the service, only pair with this one
			guard Self._isSameDevice(connection) else { continue }

			var pairingFile: OpaquePointer?
			let result = pairable_host_accept_fd(
				handle,
				connection,
				{ pin, context in
					guard let pin, let context else { return }
					Unmanaged<_PinBox>.fromOpaque(context).takeUnretainedValue().show(String(cString: pin))
				},
				box.toOpaque(),
				nil,
				&pairingFile
			)

			if let err = result {
				let error = IDeviceSwiftError(err)
				idevice_error_free(err)
				rp_pairing_file_free(pairingFile)
				if _lock.withLock({ _isCancelled }) {
					throw CancellationError()
				}
				Logger.heartbeat.error("On-device pairing attempt failed: \(error.description, privacy: .public)")
				continue
			}
			guard let file = pairingFile else { continue }
			defer { rp_pairing_file_free(file) }

			try Self._save(file, to: path)
			Logger.heartbeat.info("On-device pairing saved")
			return
		}
	}

	private static func _save(_ pairingFile: OpaquePointer, to path: String) throws {
		let temporary = path + ".pairing"
		if let err = rp_pairing_file_write(pairingFile, temporary) {
			let error = IDeviceSwiftError(err)
			idevice_error_free(err)
			unlink(temporary)
			throw error
		}

		let size = (try? FileManager.default.attributesOfItem(atPath: temporary)[.size] as? Int) ?? 0
		guard size > 0 else {
			unlink(temporary)
			throw IDeviceSwiftError(message: "The pairing file came out empty")
		}
		guard rename(temporary, path) == 0 else {
			let reason = String(cString: strerror(errno))
			unlink(temporary)
			throw IDeviceSwiftError(message: "Unable to save the pairing file: \(reason)")
		}
	}

	private static func _isSameDevice(_ fd: Int32) -> Bool {
		var peer = sockaddr_in()
		var local = sockaddr_in()
		var length = socklen_t(MemoryLayout<sockaddr_in>.size)
		let peerResult = withUnsafeMutablePointer(to: &peer) {
			$0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(fd, $0, &length) }
		}
		length = socklen_t(MemoryLayout<sockaddr_in>.size)
		let localResult = withUnsafeMutablePointer(to: &local) {
			$0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
		}
		return peerResult == 0 && localResult == 0 && peer.sin_addr.s_addr == local.sin_addr.s_addr
	}

	func cancel() {
		_lock.withLock {
			_isCancelled = true
			_wake()
			// idevice works on a dup of this, shutting it down ends that too
			if _connection >= 0 { shutdown(_connection, SHUT_RDWR) }
		}
	}

	private func _wake() {
		// shutdown on a listening socket doesn't wake accept on Darwin
		guard _wakeWrite >= 0 else { return }
		var byte: UInt8 = 0
		_ = write(_wakeWrite, &byte, 1)
	}

	private func _accept() throws -> Int32 {
		let (listener, wake) = _lock.withLock { (_listener, _wakeRead) }

		while true {
			if _lock.withLock({ _isCancelled }) {
				throw CancellationError()
			}

			var fds = [
				pollfd(fd: listener, events: Int16(POLLIN), revents: 0),
				pollfd(fd: wake, events: Int16(POLLIN), revents: 0),
			]
			let ready = poll(&fds, nfds_t(fds.count), -1)
			if ready < 0 {
				if errno == EINTR { continue }
				throw IDeviceSwiftError(message: "Unable to wait for pairing: \(String(cString: strerror(errno)))")
			}
			if fds[1].revents != 0 || _lock.withLock({ _isCancelled }) {
				if let failure = _lock.withLock({ _failure }) { throw failure }
				throw CancellationError()
			}
			guard fds[0].revents & Int16(POLLIN) != 0 else {
				throw IDeviceSwiftError(message: "Pairing listener closed")
			}

			let connection = accept(listener, nil, nil)
			if connection < 0 {
				if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED { continue }
				throw IDeviceSwiftError(message: "Unable to accept pairing: \(String(cString: strerror(errno)))")
			}

			let flags = fcntl(connection, F_GETFL, 0)
			if flags >= 0 { _ = fcntl(connection, F_SETFL, flags & ~O_NONBLOCK) }
			var yes: Int32 = 1
			setsockopt(connection, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))

			let isCancelled = _lock.withLock {
				_connection = connection
				return _isCancelled
			}
			if isCancelled {
				throw CancellationError()
			}
			return connection
		}
	}

	private func _listen() throws -> Int32 {
		var pipeFDs: [Int32] = [-1, -1]
		guard pipe(&pipeFDs) == 0 else {
			throw IDeviceSwiftError(message: "Unable to open a pipe")
		}
		for fd in pipeFDs {
			_ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK)
		}
		_lock.withLock {
			_wakeRead = pipeFDs[0]
			_wakeWrite = pipeFDs[1]
		}

		let fd = socket(AF_INET, SOCK_STREAM, 0)
		guard fd >= 0 else {
			throw IDeviceSwiftError(message: "Unable to open a socket")
		}

		var yes: Int32 = 1
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

		var addr = sockaddr_in()
		addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
		addr.sin_family = sa_family_t(AF_INET)
		addr.sin_addr.s_addr = INADDR_ANY
		addr.sin_port = 0

		var length = socklen_t(MemoryLayout<sockaddr_in>.size)
		let bound = withUnsafeMutablePointer(to: &addr) {
			$0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
				Darwin.bind(fd, $0, length) == 0 && listen(fd, 4) == 0 && getsockname(fd, $0, &length) == 0
			}
		}
		guard bound else {
			close(fd)
			throw IDeviceSwiftError(message: "Unable to listen for pairing")
		}

		_ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK)

		_lock.withLock { _listener = fd }
		if _lock.withLock({ _isCancelled }) {
			throw CancellationError()
		}
		return Int32(CFSwapInt16BigToHost(addr.sin_port))
	}

	private func _endAttempt() {
		_lock.withLock {
			if _connection >= 0 { close(_connection) }
			_connection = -1
		}
	}

	private func _close() {
		_lock.withLock {
			for fd in [_connection, _listener, _wakeRead, _wakeWrite] where fd >= 0 {
				close(fd)
			}
			_connection = -1
			_listener = -1
			_wakeRead = -1
			_wakeWrite = -1
		}
	}

	private func _advertise(name: String, port: Int32, txt: [String: Data]) {
		// NetService publishes on the run loop it's made on
		DispatchQueue.main.sync {
			let service = NetService(domain: "", type: "_remotepairing-pairable-host._tcp.", name: name, port: port)
			service.setTXTRecord(NetService.data(fromTXTRecord: txt))
			service.delegate = self
			service.publish()
			_service = service
		}
	}

	private func _stopAdvertising() {
		DispatchQueue.main.async { [self] in
			_service?.stop()
			_service = nil
		}
	}

	func netService(_ sender: NetService, didNotPublish errorDict: [String: NSNumber]) {
		let code = errorDict[NetService.errorCode]?.intValue ?? 0
		Logger.heartbeat.error("Pairable host advertising failed: \(code)")
		_lock.withLock {
			guard _connection < 0 else { return }
			_failure = IDeviceSwiftError(
				Int32(code),
				message: "Unable to show Feather in Settings. Allow Local Network access for Feather and try again."
			)
			_wake()
		}
	}

	private static func _txtRecord(_ data: Data) -> [String: Data] {
		guard
			let plist = try? PropertyListSerialization.propertyList(from: data, format: nil),
			let dictionary = plist as? [String: Any]
		else {
			return [:]
		}

		return dictionary.mapValues { value in
			switch value {
			case let data as Data: data
			case let string as String: Data(string.utf8)
			default: Data("\(value)".utf8)
			}
		}
	}
}

private final class _PinBox {
	private let _show: @MainActor (String) -> Void

	init(_ show: @escaping @MainActor (String) -> Void) {
		_show = show
	}

	func show(_ pin: String) {
		DispatchQueue.main.async { [_show] in
			MainActor.assumeIsolated { _show(pin) }
		}
	}
}
