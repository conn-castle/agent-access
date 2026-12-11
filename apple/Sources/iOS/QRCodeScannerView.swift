import AVFoundation
import SwiftUI
import UIKit

public struct QRCodeScannerView: View {
    private let onCodeScanned: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var manualCode = ""
    @State private var showManualEntry = false
    @State private var unavailabilityReason: String?
    @State private var cameraPermissionDenied = false

    public init(onCodeScanned: @escaping (String) -> Void) {
        self.onCodeScanned = onCodeScanned
    }

    public var body: some View {
        NavigationStack {
            Group {
                #if targetEnvironment(simulator)
                manualFallbackView(
                    reason: "Camera QR scanning is unavailable in the iOS Simulator. Enter or paste the pairing code from `agent-access init`."
                )
                #else
                if showManualEntry || unavailabilityReason != nil {
                    manualFallbackView(reason: unavailabilityReason)
                } else {
                    liveCameraScannerView
                }
                #endif
            }
            .navigationTitle("Scan Pairing QR")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        dismiss()
                    }
                }
            }
            .task {
                await prepareCameraIfAvailable()
            }
        }
    }

    @ViewBuilder
    private var liveCameraScannerView: some View {
        ZStack(alignment: .bottom) {
            QRCameraPreviewRepresentable { code in
                onCodeScanned(code)
                dismiss()
            } onUnavailable: { reason in
                unavailabilityReason = reason
            }
            .ignoresSafeArea(edges: .bottom)

            VStack(spacing: 16) {
                Spacer()

                RoundedRectangle(cornerRadius: 16)
                    .strokeBorder(.white.opacity(0.85), lineWidth: 2.5)
                    .frame(width: 240, height: 240)
                    .background(.clear)

                Spacer()

                VStack(spacing: 10) {
                    Text("Point your camera at the QR code printed by `agent-access init`.")
                        .font(.footnote)
                        .foregroundStyle(.white)
                        .multilineTextAlignment(.center)

                    Button("Enter Code Manually") {
                        showManualEntry = true
                    }
                    .buttonStyle(.borderedProminent)
                }
                .padding()
                .frame(maxWidth: .infinity)
                .background(.ultraThinMaterial)
            }
        }
    }

    private func manualFallbackView(reason: String?) -> some View {
        Form {
            if let reason {
                Section {
                    Label(reason, systemImage: "camera.fill")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)

                    if cameraPermissionDenied,
                       let settingsURL = URL(string: UIApplication.openSettingsURLString) {
                        Link("Open Camera Settings", destination: settingsURL)
                    }
                }
            }

            Section("Manual Pairing Code or URI") {
                TextField("XXXX-XXXX-XXXX-XXXX-XXXX or agent-access://pair?code=...", text: $manualCode)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.characters)

                Button {
                    if let pasted = UIPasteboard.general.string {
                        manualCode = pasted
                    }
                } label: {
                    Label("Paste from Clipboard", systemImage: "doc.on.clipboard")
                }
            }

            Section {
                Button("Approve Host Pairing") {
                    let trimmed = manualCode.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !trimmed.isEmpty else { return }
                    onCodeScanned(trimmed)
                    dismiss()
                }
                .disabled(manualCode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                #if !targetEnvironment(simulator)
                if unavailabilityReason == nil {
                    Button("Back to Camera Scanner") {
                        showManualEntry = false
                    }
                }
                #endif
            }
        }
    }

    private func prepareCameraIfAvailable() async {
        #if targetEnvironment(simulator)
        unavailabilityReason = "Camera QR scanning is unavailable in the iOS Simulator."
        #else
        guard AVCaptureDevice.default(for: .video) != nil else {
            unavailabilityReason = "No camera is available on this device. Enter the pairing code manually."
            return
        }

        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            unavailabilityReason = nil
            cameraPermissionDenied = false
        case .notDetermined:
            let granted = await AVCaptureDevice.requestAccess(for: .video)
            if !granted {
                cameraPermissionDenied = true
                unavailabilityReason = "Camera access was denied. Enable camera access in Settings or enter the pairing code manually."
            }
        case .denied, .restricted:
            cameraPermissionDenied = true
            unavailabilityReason = "Camera access is unavailable. Enable camera access in Settings or enter the pairing code manually."
        @unknown default:
            unavailabilityReason = "Camera access is unavailable. Enter the pairing code manually."
        }
        #endif
    }
}

private struct QRCameraPreviewRepresentable: UIViewRepresentable {
    let onScanned: @MainActor (String) -> Void
    let onUnavailable: @MainActor (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onScanned: onScanned, onUnavailable: onUnavailable)
    }

    func makeUIView(context: Context) -> CameraPreviewUIView {
        let view = CameraPreviewUIView()
        context.coordinator.attachPreview(to: view)
        context.coordinator.startSession()
        return view
    }

    func updateUIView(_ uiView: CameraPreviewUIView, context: Context) {}

    static func dismantleUIView(_ uiView: CameraPreviewUIView, coordinator: Coordinator) {
        coordinator.stopSession()
    }

    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate, @unchecked Sendable {
        private let onScanned: @MainActor (String) -> Void
        private let onUnavailable: @MainActor (String) -> Void
        private let session = AVCaptureSession()
        private let sessionQueue = DispatchQueue(label: "dev.agentaccess.qr-scanner")
        private let stateLock = NSLock()
        private var configured = false
        private var didEmitCode = false
        private weak var previewLayer: AVCaptureVideoPreviewLayer?

        init(
            onScanned: @escaping @MainActor (String) -> Void,
            onUnavailable: @escaping @MainActor (String) -> Void
        ) {
            self.onScanned = onScanned
            self.onUnavailable = onUnavailable
            super.init()
        }

        @MainActor
        func attachPreview(to view: CameraPreviewUIView) {
            let layer = AVCaptureVideoPreviewLayer(session: session)
            layer.videoGravity = .resizeAspectFill
            view.setPreviewLayer(layer)
            self.previewLayer = layer
        }

        func startSession() {
            sessionQueue.async { [weak self] in
                guard let self else { return }
                if !self.configured {
                    guard self.configureSession() else { return }
                    self.configured = true
                }
                if !self.session.isRunning {
                    self.session.startRunning()
                }
            }
        }

        func stopSession() {
            sessionQueue.async { [weak self] in
                guard let self else { return }
                if self.session.isRunning {
                    self.session.stopRunning()
                }
            }
        }

        private func configureSession() -> Bool {
            session.beginConfiguration()
            defer { session.commitConfiguration() }

            guard let device = AVCaptureDevice.default(for: .video) else {
                notifyUnavailable("No camera device available.")
                return false
            }

            do {
                let input = try AVCaptureDeviceInput(device: device)
                guard session.canAddInput(input) else {
                    notifyUnavailable("Unable to configure camera input.")
                    return false
                }
                session.addInput(input)
            } catch {
                notifyUnavailable("Unable to open camera: \(error.localizedDescription)")
                return false
            }

            let metadataOutput = AVCaptureMetadataOutput()
            guard session.canAddOutput(metadataOutput) else {
                notifyUnavailable("Unable to configure QR metadata scanner.")
                return false
            }
            session.addOutput(metadataOutput)
            metadataOutput.setMetadataObjectsDelegate(self, queue: sessionQueue)
            if metadataOutput.availableMetadataObjectTypes.contains(.qr) {
                metadataOutput.metadataObjectTypes = [.qr]
            } else {
                notifyUnavailable("QR metadata scanning is unsupported on this camera.")
                return false
            }

            return true
        }

        private func notifyUnavailable(_ message: String) {
            Task { @MainActor [onUnavailable] in
                onUnavailable(message)
            }
        }

        func metadataOutput(
            _ output: AVCaptureMetadataOutput,
            didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            for object in metadataObjects {
                guard let readable = object as? AVMetadataMachineReadableCodeObject,
                      readable.type == .qr,
                      let value = readable.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !value.isEmpty else {
                    continue
                }

                let shouldEmit = stateLock.withLock { () -> Bool in
                    guard !didEmitCode else { return false }
                    didEmitCode = true
                    return true
                }
                guard shouldEmit else { return }

                session.stopRunning()
                Task { @MainActor [onScanned] in
                    let generator = UINotificationFeedbackGenerator()
                    generator.notificationOccurred(.success)
                    onScanned(value)
                }
                return
            }
        }
    }
}

private final class CameraPreviewUIView: UIView {
    private var previewLayer: AVCaptureVideoPreviewLayer?

    func setPreviewLayer(_ layer: AVCaptureVideoPreviewLayer) {
        previewLayer?.removeFromSuperlayer()
        layer.frame = bounds
        self.layer.addSublayer(layer)
        self.previewLayer = layer
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        previewLayer?.frame = bounds
    }
}
