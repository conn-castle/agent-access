"""CoreGraphics access for window ownership and native PNG checks."""

import ctypes as c
import plistlib


class Point(c.Structure):
    _fields_ = [("x", c.c_double), ("y", c.c_double)]


class Size(c.Structure):
    _fields_ = [("width", c.c_double), ("height", c.c_double)]


class Rect(c.Structure):
    _fields_ = [("origin", Point), ("size", Size)]


def framework(name):
    return c.CDLL(f"/System/Library/Frameworks/{name}.framework/{name}")


def bind(library, name, result, *arguments):
    function = getattr(library, name)
    function.restype = result
    function.argtypes = arguments
    return function


class Graphics:
    def __init__(self):
        cf = framework("CoreFoundation")
        cg = framework("CoreGraphics")
        image_io = framework("ImageIO")
        ref = c.c_void_p
        self.release = bind(cf, "CFRelease", None, ref)
        self.plist_data = bind(cf, "CFPropertyListCreateData", ref, ref, ref, c.c_long, c.c_ulong, ref)
        self.data_length = bind(cf, "CFDataGetLength", c.c_long, ref)
        self.data_bytes = bind(cf, "CFDataGetBytePtr", ref, ref)
        self.create_data = bind(cf, "CFDataCreate", ref, ref, c.c_char_p, c.c_long)
        self.session = bind(cg, "CGSessionCopyCurrentDictionary", ref)
        self.window_list = bind(cg, "CGWindowListCopyWindowInfo", ref, c.c_uint32, c.c_uint32)
        self.display_list = bind(cg, "CGGetActiveDisplayList", c.c_int32, c.c_uint32, ref, ref)
        self.display_bounds = bind(cg, "CGDisplayBounds", Rect, c.c_uint32)
        self.image_source = bind(image_io, "CGImageSourceCreateWithData", ref, ref, ref)
        self.image_status = bind(image_io, "CGImageSourceGetStatusAtIndex", c.c_int32, ref, c.c_size_t)
        self.create_image = bind(image_io, "CGImageSourceCreateImageAtIndex", ref, ref, c.c_size_t, ref)
        self.image_width = bind(cg, "CGImageGetWidth", c.c_size_t, ref)
        self.image_height = bind(cg, "CGImageGetHeight", c.c_size_t, ref)
        self.color_space = bind(cg, "CGColorSpaceCreateDeviceRGB", ref)
        self.bitmap = bind(cg, "CGBitmapContextCreate", ref, ref, c.c_size_t, c.c_size_t,
                           c.c_size_t, c.c_size_t, ref, c.c_uint32)
        self.draw_image = bind(cg, "CGContextDrawImage", None, ref, Rect, ref)

    def read_plist(self, value):
        if not value:
            raise RuntimeError("WindowServer returned no information")
        try:
            binary = self.plist_data(None, value, 200, 0, None)  # Binary plist v1.0
            if not binary:
                raise RuntimeError("Could not read WindowServer information")
            try:
                return plistlib.loads(c.string_at(self.data_bytes(binary), self.data_length(binary)))
            finally:
                self.release(binary)
        finally:
            self.release(value)

    def check_mac_access(self):
        session = self.read_plist(self.session())
        if not session.get("kCGSSessionOnConsoleKey") or session.get("CGSSessionScreenIsLocked"):
            raise RuntimeError("Mac capture requires an unlocked GUI session on the console")

    def owned_bounds(self, window, pid, width, height):
        # kCGWindowListOptionOnScreenOnly. No window names or other owners' data are retained.
        windows = self.read_plist(self.window_list(1, 0))
        entry = next((item for item in windows if item["kCGWindowNumber"] == window), None)
        if not entry or entry.get("kCGWindowOwnerPID") != pid:
            raise RuntimeError(f"Window {window} is not on screen and owned by PID {pid}")
        if entry.get("kCGWindowAlpha", 1) <= 0:
            raise RuntimeError(f"Window {window} is transparent")
        bounds = entry["kCGWindowBounds"]
        x, y, actual_width, actual_height = (bounds[key] for key in ("X", "Y", "Width", "Height"))
        if abs(actual_width - width) > 1 or abs(actual_height - height) > 1:
            raise RuntimeError(f"Window {window} is {actual_width}×{actual_height} pt; "
                               f"readiness reported {width}×{height} pt")
        ids = (c.c_uint32 * 32)()
        count = c.c_uint32()
        if self.display_list(len(ids), ids, c.byref(count)):
            raise RuntimeError("Could not query active Mac displays")
        for display_id in ids[:count.value]:
            display = self.display_bounds(display_id)
            if (x >= display.origin.x and y >= display.origin.y
                    and x + actual_width <= display.origin.x + display.size.width
                    and y + actual_height <= display.origin.y + display.size.height):
                return dict(x=x, y=y, width=actual_width, height=actual_height)
        raise RuntimeError(f"Window {window} is clipped by the display bounds")

    def png_size(self, path):
        data = path.read_bytes()
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise RuntimeError(f"{path.name} is not a PNG")
        refs = []

        def keep(ref):
            if not ref:
                raise RuntimeError(f"Could not decode {path.name}")
            refs.append(ref)
            return ref

        try:
            source = keep(self.image_source(keep(self.create_data(None, data, len(data))), None))
            if self.image_status(source, 0) != 0:  # kCGImageStatusComplete
                raise RuntimeError(f"{path.name} is incomplete")
            image = keep(self.create_image(source, 0, None))
            # Inspect a native downsample rather than scanning or decoding the whole PNG in Python.
            side = 64
            pixels = (c.c_ubyte * (side * side * 4))()
            color = keep(self.color_space())
            context = keep(self.bitmap(pixels, side, side, 8, side * 4, color, 1))
            self.draw_image(context, Rect(Point(0, 0), Size(side, side)), image)
            visible = [tuple(pixels[i:i + 3]) for i in range(0, len(pixels), 4) if pixels[i + 3] > 8]
            if not visible or all(max(channel) - min(channel) <= 2 for channel in zip(*visible)):
                raise RuntimeError(f"{path.name} is blank")
            return self.image_width(image), self.image_height(image)
        finally:
            for ref in reversed(refs):
                self.release(ref)
