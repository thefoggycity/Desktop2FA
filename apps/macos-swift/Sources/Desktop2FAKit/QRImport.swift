import AppKit
import CoreGraphics
import CoreImage
import Vision

/// Image helpers for QR import. Decoding goes through the Rust core
/// (`importQrRgba`); Vision is used only as a fallback detector that extracts
/// the payload string (then `importUri`).
public enum QRImage {
    public struct RGBA: Sendable {
        public let width: UInt32
        public let height: UInt32
        public let pixels: Data
    }

    /// Longest side we hand to the decoder (huge Retina screenshots are scaled down).
    static let maxSide = 4096

    public static func cgImage(from image: NSImage) -> CGImage? {
        var rect = CGRect(origin: .zero, size: image.size)
        return image.cgImage(forProposedRect: &rect, context: nil, hints: nil)
    }

    public static func cgImage(contentsOf url: URL) -> CGImage? {
        guard let src = CGImageSourceCreateWithURL(url as CFURL, nil) else { return nil }
        return CGImageSourceCreateImageAtIndex(src, 0, nil)
    }

    public static func cgImage(data: Data) -> CGImage? {
        guard let src = CGImageSourceCreateWithData(data as CFData, nil) else { return nil }
        return CGImageSourceCreateImageAtIndex(src, 0, nil)
    }

    /// Render into tightly packed RGBA8 (premultiplied-last over white, so
    /// transparent PNG QR codes still have contrast).
    public static func rgba(_ image: CGImage) -> RGBA? {
        var w = image.width, h = image.height
        guard w > 0, h > 0 else { return nil }
        let scale = min(1.0, Double(maxSide) / Double(max(w, h)))
        if scale < 1 { w = max(1, Int(Double(w) * scale)); h = max(1, Int(Double(h) * scale)) }
        var data = Data(count: w * h * 4)
        let ok: Bool = data.withUnsafeMutableBytes { buf in
            guard let ctx = CGContext(data: buf.baseAddress, width: w, height: h, bitsPerComponent: 8,
                                      bytesPerRow: w * 4, space: CGColorSpaceCreateDeviceRGB(),
                                      bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return false }
            ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
            ctx.fill(CGRect(x: 0, y: 0, width: w, height: h))
            ctx.interpolationQuality = .high
            ctx.draw(image, in: CGRect(x: 0, y: 0, width: w, height: h))
            return true
        }
        return ok ? RGBA(width: UInt32(w), height: UInt32(h), pixels: data) : nil
    }

    /// Vision fallback: all QR payload strings found in the image.
    public static func visionPayloads(_ image: CGImage) -> [String] {
        let req = VNDetectBarcodesRequest()
        req.symbologies = [.qr]
        let handler = VNImageRequestHandler(cgImage: image, options: [:])
        do { try handler.perform([req]) } catch { return [] }
        return (req.results ?? []).compactMap(\.payloadStringValue)
    }

    /// A QR code image for `text` (used to show an exported account).
    public static func makeQR(_ text: String, scale: CGFloat = 8) -> CGImage? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(text.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let out = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: scale, y: scale)) else { return nil }
        return CIContext(options: [.cacheIntermediates: false]).createCGImage(out, from: out.extent)
    }

    /// An image currently on the general pasteboard, if any.
    @MainActor
    public static func imageFromPasteboard(_ pb: NSPasteboard = .general) -> CGImage? {
        if let urls = pb.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL],
           let url = urls.first, let img = cgImage(contentsOf: url) {
            return img
        }
        guard let images = pb.readObjects(forClasses: [NSImage.self], options: nil) as? [NSImage],
              let first = images.first else { return nil }
        return cgImage(from: first)
    }
}

/// Screen-region capture by driving `/usr/sbin/screencapture -i` (interactive
/// selection) into a private temp file, which is deleted right after reading.
/// Needs no entitlement; macOS asks for Screen Recording permission on first
/// use. If permission is denied, screencapture yields no file or an image
/// without the other apps' windows, so callers just see "no QR code".
public enum ScreenRegionCapture {
    public enum Outcome: Sendable {
        case image(CGImageBox)
        case cancelled
        case failed(String)
    }

    /// CGImage is immutable; box it to pass across concurrency domains.
    public final class CGImageBox: @unchecked Sendable {
        public let image: CGImage
        public init(_ image: CGImage) { self.image = image }
    }

    public static func capture() async -> Outcome {
        await Task.detached(priority: .userInitiated) { () -> Outcome in
            let fm = FileManager.default
            let dir = fm.temporaryDirectory.appendingPathComponent("d2fa-capture-\(UUID().uuidString)", isDirectory: true)
            do {
                try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            } catch {
                return .failed("Could not create a temporary file.")
            }
            defer { try? fm.removeItem(at: dir) }
            let file = dir.appendingPathComponent("region.png")
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
            // -i interactive selection, -x no sound, -o no window shadow, -r no metadata
            p.arguments = ["-i", "-x", "-o", "-r", "-t", "png", file.path]
            do { try p.run() } catch { return .failed("Could not start screencapture.") }
            p.waitUntilExit()
            guard fm.fileExists(atPath: file.path) else { return .cancelled }  // Esc, or blocked
            let data = try? Data(contentsOf: file)
            try? fm.removeItem(at: file)
            guard let data, let img = QRImage.cgImage(data: data) else { return .failed("The capture could not be read.") }
            return .image(CGImageBox(img))
        }.value
    }
}
