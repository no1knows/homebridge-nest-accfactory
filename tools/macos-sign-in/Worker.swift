// Google Home Sign-in - Catalyst challenge worker
// Part of homebridge-nest-accfactory
//
// Provides native framework reflection to the macOS command without starting
// UIKit's application lifecycle or presenting an interface.
//
// Responsibilities:
// - Report local framework readiness and version
// - Validate bounded challenge input received through the parent-owned pipe
// - Execute one challenge off the main thread and return its primitive result
// - Dump the complete live catalog for cross-platform reference snapshots
// Code version 2026.11.29

// Define Apple frameworks
import UIKit
import DeviceCheck

// Define system interfaces
import Darwin

@main
struct ChallengeWorker {
    // Only the native command invokes these modes; stdout is the result channel.
    // --dump is the one mode invoked directly (by CI) and takes an output path.
    static func main() {
        let mode = Array(CommandLine.arguments.dropFirst())
        let operation = mode.first ?? ""
        let single = mode.count == 1 && ["--check", "--version", "--run"].contains(operation)
        guard single || (mode.count == 2 && operation == "--dump") else {
            exit(64)
        }

        // Load the same native frameworks before checking or snapshotting metadata.
        _ = UIDevice.current.systemVersion
        _ = DCAppAttestService.shared.isSupported
        guard ProcessInfo.processInfo.isMacCatalystApp, NSClassFromString("UIView") != nil else {
            exit(1)
        }

        if operation == "--version" {
            FileHandle.standardOutput.write(Data(UIDevice.current.systemVersion.utf8))
            exit(0)
        }

        // The bridge reports thread state, so checks and live execution must both
        // run off the main thread. dispatchMain keeps the process alive until exit.
        DispatchQueue.global().async {
            do {
                if operation == "--dump" {
                    do {
                        try dumpCatalog(to: mode[1])
                    } catch {
                        // The worker's exit code is the parent's only signal; a CI
                        // dump can report the reason on stderr without changing it.
                        note("dump failed: \(error)")
                        throw error
                    }
                } else if operation == "--check" {
                    try RuntimeEngine.check()
                    FileHandle.standardOutput.write(Data("OK".utf8))
                } else {
                    // Read to EOF in bounded chunks; a pipe read may return only
                    // part of the serialized request. The parent supplies a deadline.
                    var data = Data()
                    while let part = try FileHandle.standardInput.read(upToCount: 65536), part.isEmpty == false {
                        guard data.count + part.count <= inputLimit * 2 else {
                            exit(1)
                        }
                        data.append(part)
                    }

                    // Require the complete private request shape before execution.
                    guard data.count <= inputLimit * 2,
                        let values = try JSONSerialization.jsonObject(with: data) as? [String: String],
                        Set(values.keys) == Set(["setup", "challenge", "deviceId", "bundleId"])
                    else {
                        exit(1)
                    }

                    let result = try RuntimeEngine.run(
                        setup: values["setup"]!, challenge: values["challenge"]!,
                        deviceId: values["deviceId"]!, bundleId: values["bundleId"]!)
                    guard result.utf8.count <= inputLimit else {
                        exit(1)
                    }
                    FileHandle.standardOutput.write(Data(result.utf8))
                }
                exit(0)
            } catch {
                exit(1)
            }
        }
        dispatchMain()
    }

    // Emit the complete live catalog through the same read-only boundary the
    // challenge uses, so the snapshot matches a genuine execution's runtime view.
    static func dumpCatalog(to path: String) throws {
        let metadata = try RuntimeMetadata()
        guard let tables = try reflect(metadata, ["op": "tables"]) as? [String: [String]],
            let images = tables["images"], let names = tables["classes"] else {
            throw SignInFailure("Catalog dump requires the class and image tables")
        }

        // Keep native table order; classes stay grouped by their declaring image.
        note("tables images=\(images.count) classes=\(names.count)")
        var index = [String: Int]()
        for (position, image) in images.enumerated() {
            index[image] = position
        }

        // Resolve each class's declaring image through the same boundary.
        var recordImage = [String: String]()
        for image in images {
            guard let grouped = try reflect(metadata, ["op": "imageClasses", "name": image]) as? [String] else {
                throw SignInFailure("Catalog dump lost a snapshotted image")
            }
            for name in grouped {
                recordImage[name] = image
            }
        }
        note("imageClasses resolved \(recordImage.count) of \(names.count)")

        var classes = [[Any]]()
        for name in names {
            let row: Any?
            do {
                row = try reflect(metadata, ["op": "class", "name": name])
            } catch {
                // A bounded class record can be refused by the native boundary.
                // Keep the class in the table, since the hashed tables succeeded.
                note("refused \(name): \(error)")
                classes.append([name, NSNull(), index[recordImage[name] ?? ""] ?? NSNull(), []])
                continue
            }
            guard let record = row as? [String: Any],
                let text = record["text"] as? String else {
                note("no record for \(name)")
                classes.append([name, NSNull(), index[recordImage[name] ?? ""] ?? NSNull(), []])
                continue
            }

            // Method rows keep the implementing image, which can differ from the
            // declaring class's image.
            var methods = [[Any]]()
            for method in record["methods"] as? [[Any]] ?? [] {
                let selector: Any = method[0] as? String ?? NSNull()
                let encoding: Any = method.count > 1 ? method[1] as? String ?? NSNull() : NSNull()
                let image: Any = method.count > 2 ? index[method[2] as? String ?? ""] ?? NSNull() : NSNull()
                methods.append([selector, encoding, image])
            }

            let declaring: Any = index[record["image"] as? String ?? ""] ?? NSNull()
            classes.append([text, record["superclass"] as? String ?? NSNull(), declaring, methods])
        }

        let catalog: [String: Any] = ["images": images, "classes": classes]
        let data = try JSONSerialization.data(withJSONObject: catalog)
        note("wrote bytes=\(data.count) classes=\(classes.count)")
        try data.write(to: URL(fileURLWithPath: path))
    }

    // Diagnostic channel for direct CI invocation; stdout stays the result channel.
    static func note(_ text: String) {
        FileHandle.standardError.write(Data("catalog-dump \(text)\n".utf8))
    }

    // Drive the Objective-C boundary with serialized requests; responses are JSON text.
    static func reflect(_ metadata: RuntimeMetadata, _ request: [String: String]) throws -> Any? {
        let text = String(data: try JSONSerialization.data(withJSONObject: request), encoding: .utf8)!
        return try JSONSerialization.jsonObject(with: Data(try metadata.query(text).utf8))
    }
}
