"""Check actual reference ROM modules against the new kernel ABI and trust.

Only public certificates that are already embedded in the hash-verified stock
boot image and that authenticate an original module can be exported.
"""
import argparse
import gzip
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path

REF_BOOT_SHA = "4b5652d39667d5e6ac641b54e22ebdf0485b23a87c32a64e81fce12c226eebf8"
MARKER = b"~Module signature appended~\n"

def sha(d):
    return hashlib.sha256(d).hexdigest()

def openssl(args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True)

def boot_kernel(p):
    raw = p.read_bytes()
    assert sha(raw) == REF_BOOT_SHA, "wrong reference boot"
    assert raw[:8] == b"ANDROID!"
    size, = struct.unpack_from("<I", raw, 8)
    page, = struct.unpack_from("<I", raw, 36)
    assert page == 4096 and 0 < size <= len(raw)-page
    return gzip.decompress(raw[page:page+size])

def certs_from_kernel(raw):
    seen = {}
    # A kernel X.509 certificate is a complete DER sequence. Reject arbitrary
    # DER fragments before asking OpenSSL to parse potential certificates.
    for m in re.finditer(rb"\x30\x82(..)\x30\x82(..)", raw, re.DOTALL):
        pos=m.start()
        n=4+int.from_bytes(m[1],"big")
        tbs=4+int.from_bytes(m[2],"big")
        if not (300 <= n <= 8192 and tbs < n-8 and pos+n <= len(raw)):
            continue
        der=raw[pos:pos+n]
        h=sha(der)
        if h in seen:
            continue
        p=openssl(["x509","-inform","DER","-outform","PEM"],der)
        if p.returncode==0 and p.stdout.startswith(b"-----BEGIN CERTIFICATE-----"):
            seen[h]=p.stdout
    return seen

def split_signature(raw):
    if not raw.endswith(MARKER):
        raise ValueError("no Linux module signature trailer")
    end=len(raw)-len(MARKER)
    if end<12:
        raise ValueError("truncated module")
    algo, hash_algo, id_type, signer_len, key_id_len, padding, signature_len = struct.unpack(">5B3sI",raw[end-12:end])
    if id_type!=2 or signer_len or key_id_len or padding!=b"\0\0\0":
        raise ValueError("not a standard PKCS#7 module signature")
    start=end-12-signature_len
    if start<=0 or signature_len<=0:
        raise ValueError("invalid module signature length")
    return raw[:start],raw[start:end-12]

def signed_by(raw, certs):
    body,sig=split_signature(raw)
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        (root/"body").write_bytes(body)
        (root/"signature.der").write_bytes(sig)
        matched=[]
        for h,pem in certs.items():
            (root/"cert.pem").write_bytes(pem)
            # Verify the detached cryptographic signature against this exact
            # pinned certificate. Do not trust any embedded or system cert.
            ret=openssl(["cms","-verify","-binary","-inform","DER",
                         "-in",str(root/"signature.der"),"-content",str(root/"body"),
                         "-certfile",str(root/"cert.pem"),"-nointern","-noverify",
                         "-out","/dev/null"])
            if ret.returncode==0:
                matched.append(h)
        if len(matched)!=1:
            raise ValueError("expected exactly one embedded stock signing certificate; found "+str(len(matched)))
        return matched[0]

def module_bytes(p):
    if p.suffix==".gz":
        return gzip.decompress(p.read_bytes())
    if p.suffix==".xz":
        import lzma
        return lzma.decompress(p.read_bytes())
    if p.suffix==".zst":
        return subprocess.check_output(["zstd","-d","-c",str(p)])
    return p.read_bytes()

def parse_crc(p):
    d={}
    for line in p.read_text().splitlines():
        fields=line.split()
        if len(fields)<2:
            continue
        try:
            crc=int(fields[0],0)
        except ValueError:
            raise ValueError(f"bad module CRC in {p.name}")
        if fields[1] in d and d[fields[1]]!=crc:
            raise ValueError(f"inconsistent CRC for {fields[1]}")
        d[fields[1]]=crc
    return d

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--boot",required=True,type=Path)
    ap.add_argument("--inventory",required=True,type=Path)
    ap.add_argument("--symvers",required=True,type=Path)
    ap.add_argument("--trusted-pem",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    a=ap.parse_args()
    module_paths=sorted(p for p in a.inventory.rglob("*") if p.is_file() and
                        p.name.endswith((".ko",".ko.gz",".ko.xz",".ko.zst")))
    raw=boot_kernel(a.boot)
    certs=certs_from_kernel(raw) if module_paths else {}
    symvers=parse_crc(a.symvers)
    used=set()
    records=[]
    for p in module_paths:
        checks={"module":str(p.relative_to(a.inventory))}
        try:
            key=signed_by(module_bytes(p),certs)
            used.add(key)
            checks["stock_certificate_sha256"]=key
        except ValueError as e:
            checks["signature_error"]=str(e)
        cs=parse_crc(p.with_name(p.name+".modversions"))
        checks["imported_symbols"]=len(cs)
        checks["missing_or_mismatched_crc"]=[
            {"symbol":s,"stock_crc":hex(v),"new_crc":hex(symvers[s]) if s in symvers else None}
            for s,v in cs.items() if symvers.get(s)!=v]
        if not cs:
            checks["crc_error"]="Module version information missing"
        records.append(checks)
    a.trusted_pem.write_bytes(b"".join(certs[k] for k in sorted(used)))
    passed=all(not any(k in rec for k in ("signature_error","crc_error")) and
               not rec["missing_or_mismatched_crc"] for rec in records)
    result={"reference_modules":len(records),"stock_certificates_found":len(certs),
            "trusted_certificate_digests":sorted(used),"static_checks_pass":passed,
            "modules":records,
            "note":"This tests signature authenticity and imported CRC compatibility, not actual driver loading."}
    a.report.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k!="modules"},indent=2))
    if not passed:
        raise SystemExit(1)

if __name__=="__main__":
    main()
