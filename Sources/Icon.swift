import AppKit

let folder = CommandLine.arguments[1]
try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
for size in [16, 32, 64, 128, 256, 512, 1024] {
    let image = NSImage(size: NSSize(width: size, height: size))
    image.lockFocus()
    let s = CGFloat(size) / 1024
    let transform = NSAffineTransform()
    transform.scale(by: s)
    transform.concat()
    NSColor(calibratedRed: 0.06, green: 0.10, blue: 0.12, alpha: 1).setFill()
    NSBezierPath(roundedRect: NSRect(x: 20, y: 20, width: 984, height: 984), xRadius: 218, yRadius: 218).fill()
    let shield = NSBezierPath()
    shield.move(to: NSPoint(x: 512, y: 844))
    shield.line(to: NSPoint(x: 794, y: 728))
    shield.line(to: NSPoint(x: 764, y: 430))
    shield.curve(to: NSPoint(x: 512, y: 180), controlPoint1: NSPoint(x: 740, y: 300), controlPoint2: NSPoint(x: 600, y: 210))
    shield.curve(to: NSPoint(x: 260, y: 430), controlPoint1: NSPoint(x: 424, y: 210), controlPoint2: NSPoint(x: 284, y: 300))
    shield.line(to: NSPoint(x: 230, y: 728))
    shield.close()
    NSColor(calibratedRed: 0.34, green: 0.83, blue: 0.65, alpha: 1).setStroke()
    shield.lineWidth = 35
    shield.stroke()
    let route = NSBezierPath()
    route.move(to: NSPoint(x: 380, y: 600))
    route.line(to: NSPoint(x: 500, y: 480))
    route.line(to: NSPoint(x: 680, y: 660))
    route.lineWidth = 45
    route.lineCapStyle = .round
    route.lineJoinStyle = .round
    NSColor(calibratedRed: 0.90, green: 0.79, blue: 0.62, alpha: 1).setStroke()
    route.stroke()
    image.unlockFocus()
    let bitmap = NSBitmapImageRep(data: image.tiffRepresentation!)!
    let png = bitmap.representation(using: .png, properties: [:])!
    let name = size == 1024 ? "icon_512x512@2x.png" : "icon_\(size)x\(size).png"
    try png.write(to: URL(fileURLWithPath: folder).appendingPathComponent(name))
    if [32, 64, 256, 512].contains(size) {
        try png.write(to: URL(fileURLWithPath: folder).appendingPathComponent("icon_\(size/2)x\(size/2)@2x.png"))
    }
}
