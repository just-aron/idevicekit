//
//  Heartbeat.swift
//  IDeviceKit
//
//  Created by samara on 23.04.2025.
//

import Foundation
import UIKit.UIApplication
import Combine
import IDevice

// MARK: - Class
public class HeartbeatManager {
	static public let shared = HeartbeatManager()

	typealias IdevicePairingFile = OpaquePointer
	typealias RpPairingFileHandle = OpaquePointer
	public typealias TcpProviderHandle = OpaquePointer
	public typealias AdapterHandle = OpaquePointer
	typealias RemoteServerHandle = OpaquePointer
	public typealias RsdHandshakeHandle = OpaquePointer
	typealias HeartbeatClientHandle = OpaquePointer

	public var fileManager = FileManager.default
	public var provider: TcpProviderHandle?
	public var heartbeatThread: Thread?

	public var sessionId: UInt32? = nil
	public let ipAddress: String = "10.7.0.1"
	public let port: UInt16 = UInt16(LOCKDOWN_PORT)
	public let port_rsd: UInt16 = UInt16(49152)

	public let restartLock = NSLock()
	public var isRestartInProgress = false
	public var restartBackoffTime: TimeInterval = 1.0
	public var restartWorkItem: DispatchWorkItem?
	public var firstRun = false

	public var cancellable: AnyCancellable?

	public init() {
		#if DEBUG
		idevice_init_logger(IdeviceLogLevel.init(3), Disabled, nil)
		#endif

		cancellable = NotificationCenter.default
			.publisher(for: UIApplication.willEnterForegroundNotification)
			.receive(on: DispatchQueue.main)
			.sink { _ in
				let forceRestart = self.firstRun
				self.firstRun = true
				self.start(forceRestart)
			}
	}

	public var isRsd: Bool {
		guard #available(iOS 17.4, *) else {
			return false
		}
		if #available(iOS 26.4, *) {
			return true
		}
		if let lockdownPairing = getPairing() {
			idevice_pairing_file_free(lockdownPairing)
			return false
		}
		return true
	}

	static public func pairingFile() -> String {
		FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
			.appendingPathComponent("pairingFile.plist").relativePath
	}
}
