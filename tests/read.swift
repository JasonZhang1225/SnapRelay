import AppKit
let board = NSPasteboard.general
guard let data = board.data(forType: .png), let rep = NSBitmapImageRep(data: data), NSImage(pasteboard:board) != nil else { exit(1) }
print(rep.pixelsWide,rep.pixelsHigh, board.types?.map { $0.rawValue } ?? [])
