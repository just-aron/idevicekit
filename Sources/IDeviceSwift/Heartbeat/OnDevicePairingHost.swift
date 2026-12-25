//
//  OnDevicePairingHost.swift
//  IDeviceKit
//

import Darwin
import Foundation
import IDevice
import OSLog

public extension HeartbeatManager {
	/// Advertises a local `_remotepairing-pairable-host._tcp.` Bonjour service so
	/// the current iOS device can pair with itself from Settings > Developer.
	func pairAsHost(
		name: String,
		onPin: @escaping @Sendable (String) -> Void
	) async throws {
		let session = OnDevicePairingSession(hostName: name, pinHandler: onPin)
		try await session.run()
	}
}

private final class PairingPinRelay: @unchecked Sendable {
	let callback: @Sendable (String) -> Void

	init(_ callback: @escaping @Sendable (String) -> Void) {
		self.callback = callback
	}
}

private final class OnDevicePairingSession: NSObject, NetServiceDelegate, @unchecked Sendable {
	private static let serviceType = "_remotepairing-pairable-host._tcp."
	private static let serviceDomain = ""

	private let hostName: String
	private let pinHandler: @Sendable (String) -> Void
	private let workQueue = DispatchQueue(label: "com.ipastudio.ondevice-pairing", qos: .userInitiated)
	private let stateLock = NSLock()

	private var listenFD: Int32 = -1
	private var acceptSource: DispatchSourceRead?
	private var netService: NetService?
	private var hostHandle: OpaquePointer?
	private var continuation: CheckedContinuation<Void, Error>?
	private var isFinished = false

	init(hostName: String, pinHandler: @escaping @Sendable (String) -> Void) {
		self.hostName = hostName
		self.pinHandler = pinHandler
		super.init()
	}

	func run() async throws {
		try await withTaskCancellationHandler {
			try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
				self.stateLock.lock()
				self.continuation = cont
				self.stateLock.unlock()
				self.startHost()
			}
		} onCancel: {
			self.finish(with: .failure(CancellationError()))
		}
	}

	private func startHost() {
		var preparedHandle: OpaquePointer?
		var serviceIDPtr: UnsafeMutablePointer<CChar>?
		var txtPtr: UnsafeMutablePointer<UInt8>?
		var txtLength: Int = 0

		let prepError = pairable_host_prepare(
			hostName,
			"Mac15,3",
			false,
			&preparedHandle,
			&serviceIDPtr,
			&txtPtr,
			&txtLength,
			nil
		)
		if let prepError {
			let swiftErr = IDeviceSwiftError(prepError)
			idevice_error_free(prepError)
			finish(with: .failure(swiftErr))
			return
		}

		guard let preparedHandle, let serviceIDPtr, let txtPtr, txtLength > 0 else {
			if let preparedHandle { pairable_host_free(preparedHandle) }
			if let serviceIDPtr { idevice_string_free(serviceIDPtr) }
			if let txtPtr { idevice_data_free(txtPtr, UInt(txtLength)) }
			finish(with: .failure(IDeviceSwiftError(message: "Failed to initialize pairing host.")))
			return
		}

		let serviceID = String(cString: serviceIDPtr)
		let rawTxtPlist = Data(bytes: txtPtr, count: txtLength)
		let txtRecord = Self.encodeTXTRecord(fromPlistData: rawTxtPlist)
		idevice_string_free(serviceIDPtr)
		idevice_data_free(txtPtr, UInt(txtLength))

		let (fd, boundPort) = Self.openListeningSocket()
		guard fd >= 0, boundPort > 0 else {
			pairable_host_free(preparedHandle)
			finish(with: .failure(IDeviceSwiftError(message: "Failed to open local pairing socket.")))
			return
		}

		stateLock.lock()
		if isFinished {
			stateLock.unlock()
			close(fd)
			pairable_host_free(preparedHandle)
			return
		}
		self.hostHandle = preparedHandle
		self.listenFD = fd
		stateLock.unlock()

		let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: workQueue)
		source.setEventHandler { [weak self] in
			self?.handleIncomingConnection()
		}
		source.setCancelHandler { [weak self] in
			guard let self else { return }
			self.stateLock.lock()
			let closingFD = self.listenFD
			self.listenFD = -1
			self.stateLock.unlock()
			if closingFD >= 0 {
				close(closingFD)
			}
		}

		stateLock.lock()
		self.acceptSource = source
		stateLock.unlock()
		source.resume()

		DispatchQueue.main.async { [weak self] in
			guard let self else { return }
			self.stateLock.lock()
			let aborted = self.isFinished
			self.stateLock.unlock()
			if aborted { return }

			let service = NetService(
				domain: Self.serviceDomain,
				type: Self.serviceType,
				name: serviceID,
				port: Int32(boundPort)
			)
			service.delegate = self
			service.setTXTRecord(txtRecord)
			service.publish()

			self.stateLock.lock()
			self.netService = service
			self.stateLock.unlock()
		}
	}

	private func handleIncomingConnection() {
		stateLock.lock()
		let serverFD = listenFD
		let handle = hostHandle
		let finished = isFinished
		stateLock.unlock()

		guard !finished, serverFD >= 0, let handle else { return }

		var clientAddr = sockaddr_in()
		var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
		let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
			ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
				accept(serverFD, sockPtr, &clientLen)
			}
		}
		guard clientFD >= 0 else { return }

		var noSigPipe: Int32 = 1
		setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

		guard Self.isLocalInterfaceAddress(clientAddr.sin_addr) else {
			close(clientFD)
			return
		}

		let relay = PairingPinRelay(pinHandler)
		let unmanagedRelay = Unmanaged.passRetained(relay)
		defer { unmanagedRelay.release() }

		var pairingFile: OpaquePointer?
		let acceptErr = pairable_host_accept_fd(
			handle,
			clientFD,
			{ pinPtr, ctx in
				guard let pinPtr, let ctx else { return }
				let box = Unmanaged<PairingPinRelay>.fromOpaque(ctx).takeUnretainedValue()
				box.callback(String(cString: pinPtr))
			},
			unmanagedRelay.toOpaque(),
			nil,
			&pairingFile
		)

		if let acceptErr {
			let swiftErr = IDeviceSwiftError(acceptErr)
			idevice_error_free(acceptErr)
			if let pairingFile { rp_pairing_file_free(pairingFile) }
			Logger.heartbeat.warning("Pairing handshake attempt failed: \(swiftErr.description)")
			return
		}

		guard let pairingFile else {
			Logger.heartbeat.warning("Pairing succeeded without returning a pairing file handle.")
			return
		}
		defer { rp_pairing_file_free(pairingFile) }

		do {
			try Self.writePairingFileAtomically(pairingFile)
			finish(with: .success(()))
		} catch {
			finish(with: .failure(error))
		}
	}

	func netService(_ sender: NetService, didNotPublish errorDict: [String: NSNumber]) {
		let code = errorDict[NetService.errorCode]?.int32Value ?? -1
		finish(with: .failure(IDeviceSwiftError(code, message: "Bonjour publish failed (code \(code)). Allow Local Network access in iOS Settings and try again.")))
	}

	private static func encodeTXTRecord(fromPlistData data: Data) -> Data {
		guard
			let plist = try? PropertyListSerialization.propertyList(from: data, format: nil),
			let dict = plist as? [String: Any]
		else {
			return data
		}
		var mapped: [String: Data] = [:]
		mapped.reserveCapacity(dict.count)
		for (key, value) in dict {
			switch value {
			case let d as Data:
				mapped[key] = d
			case let s as String:
				mapped[key] = Data(s.utf8)
			default:
				mapped[key] = Data("\(value)".utf8)
			}
		}
		return NetService.data(fromTXTRecord: mapped)
	}

	private func finish(with result: Result<Void, Error>) {
		stateLock.lock()
		if isFinished {
			stateLock.unlock()
			return
		}
		isFinished = true
		let cont = continuation
		continuation = nil
		let source = acceptSource
		acceptSource = nil
		let service = netService
		netService = nil
		let handle = hostHandle
		hostHandle = nil
		let fd = listenFD
		if source == nil {
			listenFD = -1
		}
		stateLock.unlock()

		source?.cancel()
		if source == nil && fd >= 0 {
			close(fd)
		}
		if let service {
			DispatchQueue.main.async {
				service.stop()
			}
		}
		if let handle {
			pairable_host_free(handle)
		}

		if let cont {
			switch result {
			case .success:
				cont.resume()
			case .failure(let error):
				cont.resume(throwing: error)
			}
		}
	}

	private static func openListeningSocket() -> (Int32, UInt16) {
		let fd = socket(AF_INET, SOCK_STREAM, 0)
		guard fd >= 0 else { return (-1, 0) }

		var reuse: Int32 = 1
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

		var addr = sockaddr_in()
		addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
		addr.sin_family = sa_family_t(AF_INET)
		addr.sin_port = 0
		addr.sin_addr = in_addr(s_addr: INADDR_ANY)

		let bindOK = withUnsafePointer(to: &addr) { ptr in
			ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
				bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
			}
		}
		guard bindOK, listen(fd, 8) == 0 else {
			close(fd)
			return (-1, 0)
		}

		var bound = sockaddr_in()
		var len = socklen_t(MemoryLayout<sockaddr_in>.size)
		let nameOK = withUnsafeMutablePointer(to: &bound) { ptr in
			ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
				getsockname(fd, sockPtr, &len) == 0
			}
		}
		guard nameOK else {
			close(fd)
			return (-1, 0)
		}

		return (fd, UInt16(bigEndian: bound.sin_port))
	}

	private static func isLocalInterfaceAddress(_ peer: in_addr) -> Bool {
		if peer.s_addr == inet_addr("127.0.0.1") {
			return true
		}
		var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
		guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else {
			return false
		}
		defer { freeifaddrs(first) }

		var cursor: UnsafeMutablePointer<ifaddrs>? = first
		while let iface = cursor {
			if let addr = iface.pointee.ifa_addr, addr.pointee.sa_family == sa_family_t(AF_INET) {
				let sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
				if sin.sin_addr.s_addr == peer.s_addr {
					return true
				}
			}
			cursor = iface.pointee.ifa_next
		}
		return false
	}

	private static func writePairingFileAtomically(_ pairingFile: OpaquePointer) throws {
		let destination = URL(fileURLWithPath: HeartbeatManager.pairingFile())
		let fm = FileManager.default
		try fm.createDirectory(at: destination.deletingLastPathComponent(), withIntermediateDirectories: true)

		let tempURL = destination.deletingLastPathComponent()
			.appendingPathComponent(".pairing-\(UUID().uuidString).plist")
		defer { try? fm.removeItem(at: tempURL) }

		if let err = rp_pairing_file_write(pairingFile, tempURL.path) {
			let swiftErr = IDeviceSwiftError(err)
			idevice_error_free(err)
			throw swiftErr
		}

		if fm.fileExists(atPath: destination.path) {
			_ = try fm.replaceItemAt(destination, withItemAt: tempURL)
		} else {
			try fm.moveItem(at: tempURL, to: destination)
		}
	}
}
