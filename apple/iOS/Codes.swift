import CoreImage.CIFilterBuiltins
import SwiftUI
import VisionKit

/// The camera, which gives the text of each new QR code that it sees.
struct Scanner: UIViewControllerRepresentable {
    let found: (String) -> Void

    /// False in a simulator, on a device with no camera, and when the owner
    /// refused the camera.
    static var works: Bool { DataScannerViewController.isSupported && DataScannerViewController.isAvailable }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let c = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])], isHighlightingEnabled: true)
        c.delegate = context.coordinator
        try? c.startScanning()
        return c
    }

    func updateUIViewController(_: DataScannerViewController, context: Context) { context.coordinator.found = found }
    static func dismantleUIViewController(_ c: DataScannerViewController, coordinator: Coordinator) { c.stopScanning() }
    func makeCoordinator() -> Coordinator { Coordinator(found: found) }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        var found: (String) -> Void
        private var last: String?

        init(found: @escaping (String) -> Void) { self.found = found }

        func dataScanner(_: DataScannerViewController, didAdd items: [RecognizedItem], allItems: [RecognizedItem]) {
            for case .barcode(let b) in items {
                guard let text = b.payloadStringValue, text != last else { continue }
                last = text
                found(text)
            }
        }
    }
}

struct ScanSection: View {
    let take: (String) -> Void

    var body: some View {
        Section {
            if Scanner.works {
                Scanner(found: take).frame(height: 320).listRowInsets(EdgeInsets())
            } else {
                #if targetEnvironment(simulator)
                LabeledContent("Copy the code on the other simulator") { PasteButton(payloadType: String.self) { $0.first.map(take) } }
                #else
                Text("This app needs the camera for this. Turn it on in Settings.").foregroundStyle(.secondary)
                #endif
            }
        }
    }
}

struct CodeImage: View {
    let text: String

    var body: some View {
        if let image {
            Image(decorative: image, scale: 1).interpolation(.none).resizable().scaledToFit()
                .frame(maxWidth: 360)
                .padding().background(.white) // a camera needs dark on light
                .frame(maxWidth: .infinity)
                .accessibilityLabel("QR code")
            #if targetEnvironment(simulator)
            Button("Copy the code") { UIPasteboard.general.string = text }
            #endif
        }
    }

    private var image: CGImage? {
        let f = CIFilter.qrCodeGenerator()
        f.message = Data(text.utf8)
        return f.outputImage.flatMap { CIContext().createCGImage($0, from: $0.extent) }
    }
}
