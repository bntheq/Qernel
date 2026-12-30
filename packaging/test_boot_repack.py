"""Host-only reference boot image repack test: no real partition access."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

REF_BOOT_SHA = "4b5652d39667d5e6ac641b54e22ebdf0485b23a87c32a64e81fce12c226eebf8"
def sha(p):
    with Path(p).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def run(args, cwd, env=None):
    p = subprocess.run(args, cwd=cwd, env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, timeout=180)
    if p.returncode:
        raise RuntimeError(f"{args[0]} failed ({p.returncode}): {p.stdout[-4000:]}")
    return p.stdout

def parse_header(p):
    values = {}
    for line in p.read_text().splitlines():
        k, sep, v = line.partition("=")
        if sep:
            if k in values:
                raise ValueError("duplicate boot header key " + k)
            values[k] = v
    assert "cmdline" in values
    return values

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--boot", type=Path, required=True)
    ap.add_argument("--installer", type=Path, required=True)
    ap.add_argument("--report", type=Path, required=True)
    ap.add_argument("--qemu", default="qemu-arm-static")
    a = ap.parse_args()
    boot, installer, report = (p.resolve() for p in (a.boot,a.installer,a.report))
    assert sha(boot) == REF_BOOT_SHA, "reference boot mismatch"
    with tempfile.TemporaryDirectory(prefix="qernel-repack-") as tmp:
        root = Path(tmp)
        package, source, result = (root / n for n in ("package", "source", "result"))
        for d in (package, source, result):
            d.mkdir()
        with zipfile.ZipFile(installer) as z:
            assert z.testzip() is None
            names = z.namelist()
            assert len(names) == len(set(names))
            assert all(not Path(n).is_absolute() and ".." not in Path(n).parts for n in names)
            assert not any(n.endswith((".img", ".bin", ".ko")) for n in names), "unexpected flash payload"
            assert "Image.gz" in names and "anykernel.sh" in names
            assert "tools/magiskboot" in names
            z.extractall(package)
        kernel = package / "Image.gz"
        digest, name = (package/"kernel.sha256").read_text().split()
        assert name == "Image.gz" and digest == sha(kernel)
        magiskboot = package / "tools/magiskboot"
        magiskboot.chmod(0o755)
        command = [a.qemu, str(magiskboot)]
        first_log = run(command + ["unpack", "-h", str(boot)], source)
        original_header = parse_header(source/"header")
        assert (source/"ramdisk.cpio").is_file()
        assert (source/"dtb").is_file(), "expected reference boot v2 DTB"
        assert (source/"kernel").is_file()
        assert b"Linux version 4.14.357-SuperPotato/8132efb8" in (source/"kernel").read_bytes()
        protected = {p.name: sha(p) for p in source.iterdir()
                     if p.is_file() and p.name not in ("header","kernel")}
        # Execute the precise script block that will run in recovery, against
        # a normal directory with no device nodes or boot partition.
        script = (package/"anykernel.sh").read_text()
        start = script.index('header="$SPLITIMG/header"')
        end = script.index('ui_print "Global PSI',start)
        run(["sh","-c",'abort() { echo "$*"; exit 1; };\n'+script[start:end]],
            source, dict(os.environ,SPLITIMG=str(source)))
        updated_header = parse_header(source/"header")
        assert updated_header["cmdline"].split() == [
            token for token in original_header["cmdline"].split()
            if token != "cgroup_disable=pressure"]
        assert {k:v for k,v in updated_header.items() if k!="cmdline"} == {
            k:v for k,v in original_header.items() if k!="cmdline"}
        shutil.copyfile(kernel, source/"kernel")
        boot_new = root/"boot-new.img"
        repack_log = run(command+["repack",str(boot),str(boot_new)],source,
                         dict(os.environ,PATCHVBMETAFLAG="false"))
        assert 0<boot_new.stat().st_size<=boot.stat().st_size
        last_log = run(command+["unpack","-h",str(boot_new)],result)
        assert (result/"kernel").read_bytes() == gzip.decompress(kernel.read_bytes())
        assert parse_header(result/"header")==updated_header
        for name, h in protected.items():
            assert (result/name).is_file(), f"missing original payload {name}"
            assert sha(result/name)==h, f"changed original payload {name}"
        payload = {
            "reference_boot_sha256": sha(boot),
            "installer_sha256": sha(installer),
            "kernel_sha256": sha(kernel),
            "repacked_boot_sha256": sha(boot_new),
            "original_boot_bytes": boot.stat().st_size,
            "repacked_boot_bytes": boot_new.stat().st_size,
            "original_cmdline": original_header["cmdline"],
            "repacked_cmdline": updated_header["cmdline"],
            "unchanged_payloads": protected,
            "test": "actual pinned magiskboot unpack/repack/unpack via QEMU; no real device boot or partition write",
        }
        report.parent.mkdir(parents=True,exist_ok=True)
        report.write_text(json.dumps(payload,indent=2)+"\n")
        print(report.read_text())
if __name__ == "__main__":
    main()
