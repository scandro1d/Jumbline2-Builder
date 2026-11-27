"""Minimal DEX reader: lists native methods and their signatures.

Replaces the SDK's dexdump tool so the builder needs nothing from the
Android SDK besides the NDK compiler."""
import struct

ACC_STATIC = 0x8
ACC_NATIVE = 0x100


def _uleb(d, p):
    v = shift = 0
    while True:
        b = d[p]
        p += 1
        v |= (b & 0x7f) << shift
        if not b & 0x80:
            return v, p
        shift += 7


class Dex:
    def __init__(self, data):
        if data[:4] != b'dex\n':
            raise ValueError('not a dex file')
        self.d = data
        u32 = lambda o: struct.unpack_from('<I', data, o)[0]
        self.string_ids = (u32(0x38), u32(0x3c))
        self.type_ids = (u32(0x40), u32(0x44))
        self.proto_ids = (u32(0x48), u32(0x4c))
        self.method_ids = (u32(0x58), u32(0x5c))
        self.class_defs = (u32(0x60), u32(0x64))

    def u16(self, o):
        return struct.unpack_from('<H', self.d, o)[0]

    def u32(self, o):
        return struct.unpack_from('<I', self.d, o)[0]

    def string(self, i):
        p = self.u32(self.string_ids[1] + 4 * i)
        _, p = _uleb(self.d, p)
        e = self.d.index(b'\0', p)
        return self.d[p:e].decode('utf-8', 'replace')

    def type_name(self, i):
        return self.string(self.u32(self.type_ids[1] + 4 * i))

    def proto_sig(self, i):
        o = self.proto_ids[1] + 12 * i
        ret = self.type_name(self.u32(o + 4))
        poff = self.u32(o + 8)
        params = []
        if poff:
            for k in range(self.u32(poff)):
                params.append(self.type_name(self.u16(poff + 4 + 2 * k)))
        return '(%s)%s' % (''.join(params), ret)

    def method(self, i):
        o = self.method_ids[1] + 8 * i
        return self.type_name(self.u16(o)), self.proto_sig(self.u16(o + 2)), self.string(self.u32(o + 4))

    def native_methods(self):
        """Yield (class descriptor, name, signature, access flags)."""
        n, off = self.class_defs
        for c in range(n):
            cdata = self.u32(off + 32 * c + 24)
            if not cdata:
                continue
            p = cdata
            sf, p = _uleb(self.d, p)
            inf, p = _uleb(self.d, p)
            dm, p = _uleb(self.d, p)
            vm, p = _uleb(self.d, p)
            for _ in range(2 * (sf + inf)):
                _, p = _uleb(self.d, p)
            for count in (dm, vm):
                idx = 0
                for _ in range(count):
                    diff, p = _uleb(self.d, p)
                    acc, p = _uleb(self.d, p)
                    _, p = _uleb(self.d, p)
                    idx += diff
                    if acc & ACC_NATIVE:
                        cls, sig, name = self.method(idx)
                        yield cls, name, sig, acc


def jni_name(cls, name):
    c = cls[1:-1] if cls.startswith('L') else cls
    return 'Java_' + c.replace('_', '_1').replace('/', '_') + '_' + name.replace('_', '_1')


def natives_from_apk(zf):
    """{Java_export_name: (signature, is_static)} across all classes*.dex."""
    out = {}
    for n in sorted(zf.namelist()):
        if n.startswith('classes') and n.endswith('.dex') and '/' not in n:
            for cls, name, sig, acc in Dex(zf.read(n)).native_methods():
                out[jni_name(cls, name)] = (sig, bool(acc & ACC_STATIC))
    return out
