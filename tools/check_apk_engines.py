#!/usr/bin/env python3
"""Fails (exit 1) unless the APK carries every engine, for every ABI, as a real ELF file
for that CPU. One engine per protocol family:
  libgojni.so      Xray (VLESS, VMess, Trojan, Shadowsocks, WireGuard, Hysteria2, SOCKS, HTTP)
  libhy1.so        UDP Custom (Hysteria v1)
  libdnstt.so      SSH over DNS (dnstt)
  libvaydns.so     SSH over DNS (VayDNS, fast engine)
  libslipstream.so SSH over DNS (Slipstream)
  libovpn.so       OpenVPN
SSH (all modes) and SOCKS run inside the app itself (Kotlin), so they need no file here."""
import sys, zipfile

ENGINES = ["libgojni.so", "libhy1.so", "libdnstt.so", "libvaydns.so", "libslipstream.so", "libovpn.so"]
ABIS = {"arm64-v8a": (2, 183), "armeabi-v7a": (1, 40)}   # ELF class (1=32 bit, 2=64 bit), e_machine
MIN_SIZE = 500_000

def check(path):
    bad = []
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        for abi, (cls, mach) in ABIS.items():
            for e in ENGINES:
                n = "lib/%s/%s" % (abi, e)
                if n not in names:
                    bad.append(n + " is missing"); continue
                info = z.getinfo(n)
                head = z.open(n).read(20)
                if head[:4] != b"\x7fELF": bad.append(n + " is not an ELF file"); continue
                if head[4] != cls: bad.append(n + " is built for the wrong CPU width"); continue
                if int.from_bytes(head[18:20], "little") != mach: bad.append(n + " is built for the wrong CPU"); continue
                if info.file_size < MIN_SIZE: bad.append(n + " is too small (%d bytes)" % info.file_size)
    return bad

if __name__ == "__main__":
    if len(sys.argv) < 2: print("usage: check_apk_engines.py app.apk"); sys.exit(2)
    fails = []
    for p in sys.argv[1:]:
        for b in check(p): fails.append(p + ": " + b)
    for f in fails: print("::error::" + f)
    if fails: sys.exit(1)
    print("All engines present for " + ", ".join(ABIS) + ": " + ", ".join(ENGINES))
