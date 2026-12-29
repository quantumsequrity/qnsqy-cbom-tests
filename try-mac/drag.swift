// drag <x> <y>: click there. drag <from x> <from y> <to x> <to y>: take hold of
// something and let it go elsewhere.
import CoreGraphics
import Foundation
let a = CommandLine.arguments.dropFirst().compactMap { Double($0) }
func post(_ type: CGEventType, _ x: Double, _ y: Double) {
  CGEvent(mouseEventSource: nil, mouseType: type, mouseCursorPosition: CGPoint(x: x, y: y), mouseButton: .left)?.post(tap: .cghidEventTap)
  usleep(40_000)
}
post(.mouseMoved, a[0], a[1]); usleep(400_000)
post(.leftMouseDown, a[0], a[1])
if a.count == 2 { usleep(80_000); post(.leftMouseUp, a[0], a[1]); exit(0) }
usleep(700_000)
for step in 1...40 { let t = Double(step) / 40; post(.leftMouseDragged, a[0] + (a[2] - a[0]) * t, a[1] + (a[3] - a[1]) * t) }
usleep(1_500_000)
post(.leftMouseUp, a[2], a[3])
