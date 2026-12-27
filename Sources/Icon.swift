import AppKit

private func rgb(_ hex: Int) -> NSColor {
    NSColor(srgbRed: CGFloat(hex >> 16) / 255, green: CGFloat(hex >> 8 & 255) / 255,
            blue: CGFloat(hex & 255) / 255, alpha: 1)
}

private func block(_ rect: CGRect, radius: CGFloat, colors: [Int], depth: CGFloat = 0, rim: CGFloat = 0) {
    if depth > 0 {
        rgb(0xb8472d).setFill()
        NSBezierPath(roundedRect: rect.offsetBy(dx: 0, dy: -depth), xRadius: radius, yRadius: radius).fill()
    }
    let face = NSBezierPath(roundedRect: rect, xRadius: radius, yRadius: radius)
    NSGradient(colors: colors.map(rgb))!.draw(in: face, angle: -90)
    if rim > 0 {
        NSColor.white.withAlphaComponent(0.17).setStroke()
        let edge = NSBezierPath(roundedRect: rect.insetBy(dx: rim / 2, dy: rim / 2), xRadius: radius, yRadius: radius)
        edge.lineWidth = rim
        edge.stroke()
    }
}

// The crab holds the traffic display. Small icons use solid sides and a bolder trace.
private func drawMark(_ ctx: CGContext, small: Bool) {
    let bounds = CGRect(x: 72, y: 72, width: 880, height: 880)
    ctx.saveGState()
    if !small {
        ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 24, color: NSColor.black.withAlphaComponent(0.28).cgColor)
    }
    block(bounds, radius: 204, colors: [0xfffdf8, 0xf7eddf], rim: small ? 0 : 5)
    ctx.restoreGState()

    let body = CGRect(x: 260, y: 389, width: 504, height: 378)
    let unit: CGFloat = small ? 60 : 48
    let depth: CGFloat = small ? 0 : 14
    let radius: CGFloat = small ? 1 : 8
    let orange = [0xffac78, 0xff8658, 0xf37147]
    ctx.saveGState()
    if !small {
        ctx.setShadow(offset: CGSize(width: 0, height: -16), blur: 24, color: rgb(0x1c0903).withAlphaComponent(0.24).cgColor)
    }
    for x in [320, 416, 560, 656] as [CGFloat] {
        let foot = CGRect(x: x - (unit - 48) / 2, y: 235, width: unit, height: 176)
        block(foot, radius: radius, colors: [0xd35331, 0xff8758], depth: depth * 0.6)
    }
    block(body, radius: radius * 1.6, colors: orange, depth: depth, rim: small ? 0 : 4)
    ctx.restoreGState()
    for x in [368, 608] as [CGFloat] {
        let eye = CGRect(x: x - (unit - 48) / 2, y: 592, width: unit, height: 96)
        block(eye, radius: radius / 2, colors: [0x140f15, 0x33232a])
    }

    let screen = CGRect(x: 228, y: 325, width: 568, height: 218)
    block(screen.offsetBy(dx: 0, dy: -12), radius: 36, colors: [0x090e16, 0x15161e])
    block(screen, radius: 36, colors: [0x323742, 0x131922], rim: 5)
    ctx.setLineWidth(small ? 43 : 29)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.setStrokeColor(rgb(0x61f9c0).cgColor)
    ctx.addLines(between: [
        CGPoint(x: 339, y: 425), CGPoint(x: 423, y: 425), CGPoint(x: 474, y: 503),
        CGPoint(x: 540, y: 361), CGPoint(x: 591, y: 444), CGPoint(x: 685, y: 444)
    ])
    ctx.strokePath()
    for x in [167, 754] {
        block(CGRect(x: x, y: 385, width: 103, height: 110), radius: radius, colors: orange, depth: depth, rim: small ? 0 : 4)
    }
}

let folder = URL(fileURLWithPath: CommandLine.arguments[1])
try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
for size in [16, 32, 64, 128, 256, 512, 1024] {
    let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    let graphics = NSGraphicsContext(bitmapImageRep: bitmap)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = graphics
    let scale = CGFloat(size) / 1024
    graphics.cgContext.scaleBy(x: scale, y: scale)
    drawMark(graphics.cgContext, small: size <= 32)
    NSGraphicsContext.restoreGraphicsState()
    let png = bitmap.representation(using: .png, properties: [:])!
    if size != 1024 {
        try png.write(to: folder.appendingPathComponent("icon_\(size)x\(size).png"))
    }
    if [32, 64, 256, 512, 1024].contains(size) {
        try png.write(to: folder.appendingPathComponent("icon_\(size/2)x\(size/2)@2x.png"))
    }
}
