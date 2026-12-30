"""Insert the real arm64 daemon into the pinned unsigned manager, then align.
Signing is a separate offline step; no private signing material is read here.
"""
import argparse
import hashlib
import shutil
import struct
import subprocess
import zipfile
from pathlib import Path

SOURCE_PIN = "80c2740f8d60349aaddd4183f6c2bcaecbab7979"
DAEMON = "lib/arm64-v8a/libksud.so"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--unsigned", type=Path, required=True)
    ap.add_argument("--daemon", type=Path, required=True)
    ap.add_argument("--provenance", type=Path, required=True)
    ap.add_argument("--zipalign", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    a=ap.parse_args()
    assert a.provenance.read_text().strip()==SOURCE_PIN
    binary=a.daemon.read_bytes()
    assert len(binary)>100000 and binary[:6]==b"\x7fELF\x02\x01"
    assert struct.unpack_from("<H",binary,18)[0]==183
    temp=a.output.with_suffix(".unaligned.apk")
    if a.output.exists() or temp.exists():
        raise FileExistsError("refusing to overwrite previous output")
    shutil.copyfile(a.unsigned,temp)
    with zipfile.ZipFile(temp,"a") as z:
        assert DAEMON not in z.namelist()
        assert len(z.namelist())==len(set(z.namelist()))
        ent=zipfile.ZipInfo(DAEMON,(1981,1,1,1,1,0))
        ent.create_system=3
        ent.external_attr=0o100755<<16
        ent.compress_type=zipfile.ZIP_DEFLATED
        z.writestr(ent,binary,compresslevel=9)
    subprocess.run([str(a.zipalign.resolve()),"-f","-P","16","4",str(temp),str(a.output)],check=True)
    subprocess.run([str(a.zipalign.resolve()),"-c","-P","16","4",str(a.output)],check=True)
    with zipfile.ZipFile(a.unsigned) as old, zipfile.ZipFile(a.output) as new:
        assert new.testzip() is None
        assert set(new.namelist())==set(old.namelist())|{DAEMON}
        for name in old.namelist():
            assert sha(old.read(name))==sha(new.read(name)), f"changed APK entry: {name}"
        assert new.read(DAEMON)==binary
    temp.unlink()
    print("Original manifest and every original APK entry unchanged")
    print("Arm64 daemon SHA-256:",sha(binary))
    print("Aligned unsigned manager SHA-256:",sha(a.output.read_bytes()))

if __name__=="__main__":
    main()
