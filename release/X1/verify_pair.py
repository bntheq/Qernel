"""Cross-check an actual release APK's signing identity and compiled kernel."""
import argparse
import gzip
import hashlib
from pathlib import Path
import struct
import subprocess
import zipfile
import zlib

def read_u32(data, pos):
    if pos + 4 > len(data):
        raise ValueError("truncated length")
    return struct.unpack_from("<I", data, pos)[0]

def lp(data, pos=0):
    size = read_u32(data, pos)
    end = pos + 4 + size
    if end > len(data):
        raise ValueError("length outside record")
    return data[pos+4:end], end

def certificate_v2(path):
    data = Path(path).read_bytes()
    # Locate the EOCD using its comment length, not merely an arbitrary magic.
    eocd = -1
    for pos in range(len(data)-22, max(-1,len(data)-65558), -1):
        if data[pos:pos+4] == b"PK\x05\x06":
            if pos + 22 + struct.unpack_from("<H",data,pos+20)[0] == len(data):
                eocd = pos
                break
    if eocd < 0:
        raise ValueError("EOCD not found")
    central = read_u32(data, eocd+16)
    if central < 24 or central > eocd or data[central-16:central] != b"APK Sig Block 42":
        raise ValueError("APK signing block not found")
    size = struct.unpack_from("<Q",data,central-24)[0]
    begin = central-8-size
    if begin < 0 or begin+8 > central-24 or struct.unpack_from("<Q",data,begin)[0] != size:
        raise ValueError("invalid block size")
    pos = begin+8
    found = []
    while pos < central-24:
        if pos+8 > central-24:
            raise ValueError("truncated pair")
        n = struct.unpack_from("<Q",data,pos)[0]
        pos += 8
        if n < 4 or pos+n > central-24:
            raise ValueError("invalid pair length")
        if read_u32(data,pos) == 0x7109871a:
            found.append(data[pos+4:pos+n])
        pos += n
    if pos != central-24 or len(found) != 1:
        raise ValueError("expected one v2 signing block")
    signers, last = lp(found[0])
    if last != len(found[0]):
        raise ValueError("extra bytes after signers")
    signer, last = lp(signers)
    if last != len(signers):
        raise ValueError("expected exactly one signer")
    signed, _ = lp(signer)
    _, pos = lp(signed)
    certs, _ = lp(signed, pos)
    cert, pos = lp(certs)
    if pos != len(certs):
        raise ValueError("expected one certificate")
    return cert

def verify_apk(apk, signer_jar, cert):
    result = subprocess.run(["java","-jar",str(signer_jar),"verify","--verbose",
                             "--print-certs",str(apk)], check=True,
                            capture_output=True,text=True)
    if "Verified using v2 scheme (APK Signature Scheme v2): true" not in result.stdout:
        raise ValueError("APK v2 signature was not verified")
    parsed = certificate_v2(apk)
    if parsed != Path(cert).read_bytes():
        raise ValueError("APK certificate does not match release certificate")
    print("APK certificate size:", len(parsed))
    print("APK certificate SHA-256:", hashlib.sha256(parsed).hexdigest())
    with zipfile.ZipFile(apk) as z:
        if z.testzip() is not None or "AndroidManifest.xml" not in z.namelist():
            raise ValueError("invalid APK ZIP")
        required = ("lib/arm64-v8a/libkernelsu.so", "lib/arm64-v8a/libadbroot.so",
                    "lib/arm64-v8a/libksud.so")
        for name in required:
            if name not in z.namelist():
                raise ValueError("missing essential native component: "+name)
            elf = z.read(name)
            if len(elf) < 64 or elf[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H",elf,18)[0] != 183:
                raise ValueError("native component is not arm64 ELF: "+name)
            if name.endswith("libksud.so"):
                if len(elf) < 100000:
                    raise ValueError("native daemon is unexpectedly small")
                if struct.unpack_from("<H",elf,16)[0] not in (2,3):
                    raise ValueError("daemon is not an executable ELF")
                print("QSU arm64 daemon SHA-256:",hashlib.sha256(elf).hexdigest())
    return hashlib.sha256(parsed).hexdigest()

def verify_kernel(image, cert_hash, source_config):
    dec = zlib.decompressobj(16+zlib.MAX_WBITS)
    raw = dec.decompress(Path(image).read_bytes()) + dec.flush()
    if not dec.eof or dec.unused_data:
        raise ValueError("kernel is not exactly one complete gzip stream")
    for marker in (b"Linux version 4.14.357-Qernel", cert_hash.encode()):
        if marker not in raw:
            raise ValueError("missing compiled kernel marker: "+repr(marker))
    # Clang 23 -O3 folds the exclusive manager strcmp into two overlapping
    # 8-byte comparisons. Verify the actual compare instruction sequence in
    # this build, including the terminating NUL, if no string survives.
    package = b"com.bntheq.qsu\x00"
    if package not in raw:
        seq = (0xd28dec6a,0xf2a5cdaa,0xf2cdcc4a,0xf2ed0e8a,0xeb0a011f,
               0xd28cad08,0xf2a5ce28,0xf2ce6e28,0xf2e00ea8,0xfa480120)
        def decode_movs(words):
            value = 0
            for word in words:
                value |= ((word >> 5) & 0xffff) << (((word >> 21) & 3) * 16)
            return value.to_bytes(8,"little")
        first, last = decode_movs(seq[:4]), decode_movs(seq[5:9])
        if first + last[1:] != package or raw.count(struct.pack("<10I", *seq)) != 1:
            raise ValueError("compiled exclusive-manager package compare not verified")
        print("Exclusive manager package verified in optimized ARM64 comparison")
    start = raw.index(b"IKCFG_ST")+8
    end = raw.index(b"IKCFG_ED",start)
    cfg = gzip.decompress(raw[start:end])
    if cfg != Path(source_config).read_bytes():
        raise ValueError("embedded configuration differs from build configuration")
    lines = set(cfg.decode().splitlines())
    expected = ["CONFIG_KSU=y","CONFIG_QSU_EXCLUSIVE_MANAGER=y",
                "CONFIG_PSI=y","CONFIG_MEMCG=y","CONFIG_MEMCG_SWAP=y",
                "CONFIG_SCHED_WALT=y","CONFIG_IKCONFIG_PROC=y",
                "CONFIG_MODULES=y","CONFIG_MODVERSIONS=y","CONFIG_MODULE_SIG_FORCE=y",
                "# CONFIG_KSU_DEBUG is not set",
                "# CONFIG_KSU_MULTI_MANAGER_SUPPORT is not set",
                "# CONFIG_PSI_DEFAULT_DISABLED is not set"]
    for line in expected:
        if line not in lines:
            raise ValueError("unexpected kernel configuration: "+line)
    if "CONFIG_ANDROID_SIMPLE_LMK=y" in lines:
        raise ValueError("conflicting simple LMK enabled")
    print("Kernel release markers and embedded configuration verified")

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--apk",required=True,type=Path)
    p.add_argument("--apksigner",required=True,type=Path)
    p.add_argument("--certificate",required=True,type=Path)
    p.add_argument("--kernel",type=Path)
    p.add_argument("--config",type=Path)
    a=p.parse_args()
    h=verify_apk(a.apk,a.apksigner,a.certificate)
    if a.kernel or a.config:
        if not (a.kernel and a.config): p.error("kernel and config must be provided together")
        verify_kernel(a.kernel,h,a.config)

if __name__=="__main__":
    main()

