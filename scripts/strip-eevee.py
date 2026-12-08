#!/usr/bin/env python3
"""Removes EeveeSpotify from a decrypted Spotify IPA before Vitrine is injected into it.

    scripts/strip-eevee.py <spotify.ipa>       (rewrites the IPA in place)

An IPA handed out as "unpatched" can already carry EeveeSpotify: EeveeSpotify.dylib, its Swift
Protobuf and Orion frameworks, EeveeSpotify.bundle, and SpotifyAudioProbe.dylib, to which the main
executable's AudioToolbox imports are rebound. Vitrine hooks the same parts of Spotify, and with both
Spotify can freeze at launch (App/Onboarding/Environment.m). This takes the load commands out of the
main executable, binds the rebound Audio* imports to AudioToolbox again, renumbers the imports after
the removed libraries, and drops their files. An IPA without EeveeSpotify is left untouched.

Only thin arm64 executables with chained fixups are handled; anything else stops the build rather than
shipping a half-cleaned app. The executable's code signature no longer matches afterwards, which does
not matter here: cyan fakesigns every binary again when it injects the tweak.
"""
import os
import plistlib
import re
import shutil
import struct
import sys
import tempfile
import zipfile

REMOVED_LIB = re.compile(r'(^|/)(EeveeSpotify[^/]*\.dylib|EeveeSpotify\.framework/[^/]+|'
                         r'EeveeSwiftProtobuf\.framework/EeveeSwiftProtobuf|SpotifyAudioProbe\.dylib)$')
REMOVED_FILES = re.compile(r'^(Frameworks/(EeveeSpotify[^/]*\.dylib|EeveeSpotify\.framework|EeveeSwiftProtobuf\.framework|'
                           r'Orion\.framework|SpotifyAudioProbe\.dylib)|EeveeSpotify\.bundle)(/|$)')
AUDIO_TOOLBOX = '/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox'
DYLIB_CMDS = {0xc, 0x80000018, 0x8000001f, 0x20, 0x80000023}
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_DYLD_INFO, LC_DYLD_INFO_ONLY = 0x22, 0x80000022


def fail(msg):
    sys.exit(f"strip-eevee: {msg}")


def load_commands(d):
    ncmds, sizeofcmds = struct.unpack_from('<II', d, 16)
    cmds, p = [], 32
    for _ in range(ncmds):
        c, s = struct.unpack_from('<II', d, p)
        cmds.append((p, s, c))
        p += s
    return cmds, sizeofcmds


def strip_executable(d):
    if struct.unpack_from('<I', d, 0)[0] != 0xfeedfacf or struct.unpack_from('<I', d, 4)[0] != 0x0100000c:
        fail("the main executable is not a thin arm64 Mach-O")
    cmds, sizeofcmds = load_commands(d)
    libs = []  # (ordinal, name, command offset)
    for p, s, c in cmds:
        if c in DYLIB_CMDS:
            o = struct.unpack_from('<I', d, p + 8)[0]
            libs.append((len(libs) + 1, d[p + o:p + s].split(b'\0')[0].decode(), p))
    removed = [(o, n, p) for o, n, p in libs if REMOVED_LIB.search(n)]
    if not removed:
        return None, []
    if any(c in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY) for _, _, c in cmds):
        fail("the executable binds through LC_DYLD_INFO, which this script does not rewrite")
    fixups = [p for p, s, c in cmds if c == LC_DYLD_CHAINED_FIXUPS]
    if len(fixups) != 1:
        fail("no chained fixups in the main executable")
    removed_ords = {o for o, _, _ in removed}
    toolbox = next((o for o, n, _ in libs if n == AUDIO_TOOLBOX), None)
    probe = {o for o, n, _ in removed if n.endswith('SpotifyAudioProbe.dylib')}

    dataoff = struct.unpack_from('<I', d, fixups[0] + 8)[0]
    _, _, imports, syms, count, fmt, _ = struct.unpack_from('<7I', d, dataoff)
    width, mask, special = {1: (4, 0xff, 0xf0), 2: (8, 0xff, 0xf0), 3: (16, 0xffff, 0xfff0)}.get(fmt, (0, 0, 0))
    if not width:
        fail(f"unknown chained import format {fmt}")
    rebound = 0
    for i in range(count):
        a = dataoff + imports + width * i
        v = struct.unpack_from('<Q' if fmt == 3 else '<I', d, a)[0]
        o = v & mask
        if o == 0 or o >= special:
            continue
        if o in removed_ords:
            name_off = (v >> 32) if fmt == 3 else (v >> 9)
            name = d[dataoff + syms + name_off:].split(b'\0', 1)[0].decode()
            if o in probe and toolbox and name.startswith('_Audio'):
                o = toolbox
                rebound += 1
            else:
                fail(f"{name} is imported from {libs[o - 1][1]}; not removing it")
        o -= sum(1 for r in removed_ords if r < o)
        struct.pack_into('<Q' if fmt == 3 else '<I', d, a, (v & ~mask) | o)

    gone = {p for _, _, p in removed}
    body = b''.join(bytes(d[p:p + s]) for p, s, c in cmds if p not in gone)
    d[32:32 + sizeofcmds] = body + b'\0' * (sizeofcmds - len(body))
    struct.pack_into('<II', d, 16, len(cmds) - len(gone), len(body))
    print(f"strip-eevee: removed {', '.join(n for _, n, _ in removed)}; "
          f"{rebound} audio import(s) bound to AudioToolbox again")
    return d, [n for _, n, _ in removed]


def main():
    if len(sys.argv) != 2:
        fail("usage: strip-eevee.py <spotify.ipa>")
    ipa = sys.argv[1]
    with zipfile.ZipFile(ipa) as z:
        names = z.namelist()
        app = next((m.group(0) for n in names for m in [re.match(r'Payload/[^/]+\.app/', n)] if m), None)
        if not app:
            fail("no Payload/*.app in the IPA")
        exe = app + plistlib.loads(z.read(app + 'Info.plist'))['CFBundleExecutable']
        patched, removed = strip_executable(bytearray(z.read(exe)))
        if patched is None:
            print("strip-eevee: no EeveeSpotify in this IPA")
            return
        drop = [n for n in names if REMOVED_FILES.match(n[len(app):]) and n.startswith(app)]
        fd, tmp = tempfile.mkstemp(suffix='.ipa', dir=os.path.dirname(os.path.abspath(ipa)))
        os.close(fd)
        with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as out:
            for info in z.infolist():
                if info.filename in drop:
                    continue
                if info.filename == exe:
                    out.writestr(info, bytes(patched), zipfile.ZIP_DEFLATED, 6)
                else:
                    with z.open(info) as src, out.open(info, 'w') as dst:
                        shutil.copyfileobj(src, dst, 1 << 20)
    os.replace(tmp, ipa)
    print(f"strip-eevee: dropped {len(drop)} files: "
          f"{', '.join(sorted({n[len(app):].split('/')[0] if not n[len(app):].startswith('Frameworks/') else '/'.join(n[len(app):].split('/')[:2]) for n in drop}))}")


if __name__ == '__main__':
    main()
