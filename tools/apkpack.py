"""Rebuild an APK with new native libraries, then align and sign it.

Pure Python (no Android SDK or Java needed):
- drops META-INF/ (old signature) and lib/ (old 32-bit libraries)
- adds the recompiled lib/<abi>/*.so files
- patches minSdkVersion/targetSdkVersion in the binary manifest
- optionally replaces the launcher icon PNGs
- 4-byte aligns stored entries and signs with APK Signature Scheme v2
"""
import datetime
import hashlib
import io
import os
import struct
import zipfile
import zlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

ZIP_TIME = (0, 0x4821)  # 2016-01-01 00:00 in DOS format


# ------------------------------------------------------------ manifest

def _axml_strings(d, o):
    u16 = lambda x: struct.unpack_from('<H', d, x)[0]
    u32 = lambda x: struct.unpack_from('<I', d, x)[0]
    n, flags, ss = u32(o + 8), u32(o + 16), u32(o + 20)
    h = u16(o + 2)
    out = []
    for i in range(n):
        p = o + ss + u32(o + h + i * 4)
        if flags & 0x100:
            l = d[p]
            p += 2 if l & 0x80 else 1
            l = d[p]
            if l & 0x80:
                l = ((l & 0x7f) << 8) | d[p + 1]
                p += 1
            p += 1
            out.append(bytes(d[p:p + l]).decode('utf8', 'replace'))
        else:
            l = u16(p)
            out.append(bytes(d[p + 2:p + 2 + l * 2]).decode('utf16'))
    return out


def manifest_info(axml):
    """Return {(element, attribute): value} for the first occurrence of each."""
    d = axml
    u16 = lambda x: struct.unpack_from('<H', d, x)[0]
    u32 = lambda x: struct.unpack_from('<I', d, x)[0]
    o, strs, info = 8, [], {}
    while o < len(d):
        t, sz = u16(o), u32(o + 4)
        if t == 1:
            strs = _axml_strings(d, o)
        elif t == 0x102:
            el = strs[u32(o + 20)]
            ac, ao = u16(o + 28), o + 16 + u16(o + 24)
            for i in range(ac):
                a = ao + i * 20
                raw = u32(a + 8)
                val = strs[raw] if raw != 0xffffffff else u32(a + 16)
                info.setdefault((el, strs[u32(a + 4)]), val)
        o += sz
    return info


def patch_sdk_versions(axml, min_sdk, target_sdk, log=print):
    d = bytearray(axml)
    u16 = lambda x: struct.unpack_from('<H', d, x)[0]
    u32 = lambda x: struct.unpack_from('<I', d, x)[0]
    o, strs, done = 8, [], set()
    want = {'minSdkVersion': min_sdk, 'targetSdkVersion': target_sdk}
    while o < len(d):
        t, sz = u16(o), u32(o + 4)
        if t == 1:
            strs = _axml_strings(d, o)
        elif t == 0x102 and strs[u32(o + 20)] == 'uses-sdk':
            ac, ao = u16(o + 28), o + 16 + u16(o + 24)
            for i in range(ac):
                a = ao + i * 20
                name = strs[u32(a + 4)]
                if name in want and u32(a + 8) == 0xffffffff and d[a + 15] == 0x10:
                    old = u32(a + 16)
                    if old < want[name]:
                        struct.pack_into('<I', d, a + 16, want[name])
                        log('%s %d -> %d' % (name, old, want[name]))
                    done.add(name)
        o += sz
    if 'targetSdkVersion' not in done:
        raise ValueError('targetSdkVersion not found in AndroidManifest.xml')
    return bytes(d)


# ------------------------------------------------------------ icons

def icon_png(src_png, size):
    from PIL import Image
    im = Image.open(src_png).convert('RGBA').resize((size, size), Image.LANCZOS)
    b = io.BytesIO()
    im.save(b, 'PNG', optimize=True)
    return b.getvalue()


def png_size(data):
    if data[:8] != b'\x89PNG\r\n\x1a\n':
        return None
    return struct.unpack('>I', data[16:20])[0]


# ------------------------------------------------------------ zip writer

class _Entry:
    __slots__ = ('name', 'method', 'crc', 'csize', 'usize', 'offset', 'attr')


def write_zip(entries, align=4, so_align=16384):
    """entries: list of (name, data, store). Returns zip bytes (no comment)."""
    out = io.BytesIO()
    cd = []
    for name, data, store in entries:
        nb = name.encode('utf-8')
        e = _Entry()
        e.name, e.usize, e.crc = nb, len(data), zlib.crc32(data) & 0xffffffff
        if store:
            e.method, payload = 0, data
        else:
            co = zlib.compressobj(9, zlib.DEFLATED, -15)
            payload = co.compress(data) + co.flush()
            e.method = 8
        e.csize = len(payload)
        e.offset = out.tell()
        extra = b''
        if store:
            a = so_align if name.endswith('.so') else align
            base = e.offset + 30 + len(nb)
            pad = (-(base + 6)) % a
            extra = struct.pack('<HHH', 0xd935, 2 + pad, a) + b'\0' * pad
        out.write(struct.pack('<IHHHHHIIIHH', 0x04034b50, 20, 0x0800, e.method, ZIP_TIME[0], ZIP_TIME[1],
                              e.crc, e.csize, e.usize, len(nb), len(extra)))
        out.write(nb)
        out.write(extra)
        out.write(payload)
        cd.append(e)
    cd_off = out.tell()
    for e in cd:
        out.write(struct.pack('<IHHHHHHIIIHHHHHII', 0x02014b50, 20, 20, 0x0800, e.method, ZIP_TIME[0],
                              ZIP_TIME[1], e.crc, e.csize, e.usize, len(e.name), 0, 0, 0, 0, 0, e.offset))
        out.write(e.name)
    cd_size = out.tell() - cd_off
    out.write(struct.pack('<IHHHHIIH', 0x06054b50, 0, 0, len(cd), len(cd), cd_size, cd_off, 0))
    return out.getvalue(), cd_off, cd_size


# ------------------------------------------------------------ signing

def load_or_create_key(path, log=print):
    if os.path.exists(path):
        pem = open(path, 'rb').read()
        key = serialization.load_pem_private_key(pem, None)
        cert = x509.load_pem_x509_certificate(pem)
        return key, cert
    log('creating a new signing key: ' + path)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Jumbline2 Recomp')])
    now = datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365 * 50))
            .sign(key, hashes.SHA256()))
    save_key(path, key, cert)
    return key, cert


def save_key(path, key, cert):
    with open(path, 'wb') as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def _lp(b):
    return struct.pack('<I', len(b)) + b


def _chunked_digest(sections):
    chunks = []
    for s in sections:
        for i in range(0, len(s), 1 << 20):
            c = s[i:i + (1 << 20)]
            chunks.append(hashlib.sha256(b'\xa5' + struct.pack('<I', len(c)) + c).digest())
    return hashlib.sha256(b'\x5a' + struct.pack('<I', len(chunks)) + b''.join(chunks)).digest()


def sign_v2(zipdata, cd_off, cd_size, key, cert):
    entries = zipdata[:cd_off]
    cdir = zipdata[cd_off:cd_off + cd_size]
    eocd = zipdata[cd_off + cd_size:]
    algo = 0x0103  # RSASSA-PKCS1-v1_5 with SHA2-256
    digest = _chunked_digest([entries, cdir, eocd])
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    signed_data = _lp(_lp(struct.pack('<I', algo) + _lp(digest))) + _lp(_lp(cert_der)) + _lp(b'')
    sig = key.sign(signed_data, padding.PKCS1v15(), hashes.SHA256())
    pub = key.public_key().public_bytes(serialization.Encoding.DER,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    signer = _lp(signed_data) + _lp(_lp(struct.pack('<I', algo) + _lp(sig))) + _lp(pub)
    value = _lp(_lp(signer))
    pair = struct.pack('<QI', 4 + len(value), 0x7109871a) + value
    size = len(pair) + 8 + 16
    block = struct.pack('<Q', size) + pair + struct.pack('<Q', size) + b'APK Sig Block 42'
    new_eocd = bytearray(eocd)
    struct.pack_into('<I', new_eocd, 16, cd_off + len(block))
    return entries + block + cdir + bytes(new_eocd)


# ------------------------------------------------------------ main entry

def build_apk(src_apk, libs, out_path, key_path, icon=None, min_sdk=24, target_sdk=24, log=print):
    """libs: {abi: path to .so}. icon: path to a square PNG, or None."""
    zin = zipfile.ZipFile(src_apk)
    man = zin.read('AndroidManifest.xml')
    entries = []
    icons = 0
    for info in zin.infolist():
        n = info.filename
        if n.startswith('META-INF/') or n.startswith('lib/') or n.endswith('/'):
            continue
        data = zin.read(n)
        if n == 'AndroidManifest.xml':
            data = patch_sdk_versions(man, min_sdk, target_sdk, log)
        elif icon and n.startswith('res/drawable') and os.path.basename(n) == 'icon.png':
            sz = png_size(data)
            if sz:
                data = icon_png(icon, sz)
                icons += 1
        store = info.compress_type == zipfile.ZIP_STORED or n == 'resources.arsc'
        entries.append((n, data, store))
    if icon:
        log('replaced %d launcher icon images' % icons)
    for abi, path in sorted(libs.items()):
        entries.append(('lib/%s/%s' % (abi, os.path.basename(path)), open(path, 'rb').read(), False))
    data, cd_off, cd_size = write_zip(entries)
    key, cert = load_or_create_key(key_path, log)
    signed = sign_v2(data, cd_off, cd_size, key, cert)
    with open(out_path, 'wb') as f:
        f.write(signed)
    log('wrote %s (%.1f MB)' % (out_path, len(signed) / 1e6))
    return out_path
