"""Host-only fault injection. No real block devices or recovery mounts are used."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).with_name("anykernel.sh").read_text()
MOCK = r'''
AKHOME="$PWD"
BOOTIMG="$PWD/boot.img"
SPLITIMG="$PWD/split_img"
abort() { printf '%s\n' "$*" >&2; exit 83; }
ui_print() { printf '%s\n' "$*"; }
split_boot() { :; }
cp() {
  if [ "$MOCK_COPY_FAILURE" = 1 ]; then
    printf 'incomplete' > "$2"
    return 1
  fi
  command cp "$@"
}
cmp() {
  if [ "$MOCK_COMPARE_FAILURE" = 1 ]; then return 1; fi
  command cmp "$@"
}
sync() { :; }
flash_boot() {
  [ -s "$backup" ] && [ -s "$backup.sha256" ] || abort "mock: backup absent"
  sha256sum -c "$backup.sha256" || abort "mock: backup checksum invalid"
  printf '%s\n' "$BLOCK" > "$PWD/flash-marker"
  printf 'new boot test data' > "$AKHOME/boot-new.img"
  BLOCK="$PWD/partition"
  command cp "$AKHOME/boot-new.img" "$BLOCK"
  if [ "$MOCK_READBACK_FAILURE" = 1 ]; then printf 'corrupted boot' > "$BLOCK"; fi
}
'''

class InstallerTests(unittest.TestCase):
    def run_case(self, *, prop=True, patch=True, kernel=True, boot=True, checksum=True,
                 storage=True, mount=True, copy_failure=False, compare_failure=False,
                 cmdline="androidboot.hardware=qcom cgroup_disable=pressure loop.max_part=7",
                 readback_failure=False):
        with tempfile.TemporaryDirectory(prefix="qernel-recovery-test-") as root:
            p = Path(root)
            for name in ("tools", "split_img", "system", "proc"):
                (p / name).mkdir()
            if storage:
                (p / "data/media/0/Download").mkdir(parents=True)
            (p / "proc/mounts").write_text("mock /data ext4 rw 0 0\n" if mount else "")
            (p / "system/build.prop").write_text(
                ("ro.build.date.utc=1798542997\n" if prop else "ro.build.date.utc=123\n")
                + ("ro.build.version.security_patch=2026-12-01\n" if patch else "ro.build.version.security_patch=2026-11-01\n")
            )
            (p / "tools/ak3-core.sh").write_text(MOCK)
            (p / "Image.gz").write_bytes(b"mock kernel payload")
            (p / "kernel.sha256").write_text(
                (hashlib.sha256(b"mock kernel payload").hexdigest()
                 if checksum else "0"*64) + "  Image.gz\n"
            )
            if boot:
                (p / "boot.img").write_bytes(b"original image sample")
            (p / "split_img/kernel").write_bytes(
                b"Linux version 4.14.357-SuperPotato/8132efb8\n" if kernel
                else b"Linux version 4.14.357-unknown\n"
            )
            (p / "split_img/header").write_text("name=test\ncmdline=" + cmdline + "\nos_version=16.0.0\n")
            # Redirect only literal absolute test paths, leaving installer logic intact.
            source = SOURCE
            for prefix in ("/system", "/product", "/proc/mounts", "/data/media"):
                source = source.replace(prefix, root + prefix)
            script = p / "installer.sh"
            script.write_text(source)
            env = dict(os.environ, MOCK_COPY_FAILURE=str(int(copy_failure)),
                       MOCK_COMPARE_FAILURE=str(int(compare_failure)),
                       MOCK_READBACK_FAILURE=str(int(readback_failure)))
            result = subprocess.run(["sh", str(script)], cwd=p, env=env,
                                    text=True, capture_output=True, timeout=10)
            flashed = (p / "flash-marker").exists()
            backups = list((p / "data/media/0/Download/Qernel-Backup").glob("*.img"))
            if result.returncode == 0:
                self.assertTrue(flashed, result.stdout + result.stderr)
                self.assertEqual((p / "flash-marker").read_text().strip(), "boot")
                self.assertEqual(len(backups), 1)
                self.assertEqual(backups[0].read_bytes(), b"original image sample")
                self.assertIn("cmdline=androidboot.hardware=qcom loop.max_part=7", (p / "split_img/header").read_text())
            elif readback_failure:
                self.assertTrue(flashed, result.stdout + result.stderr)
                self.assertEqual(len(backups), 1)
                self.assertIn("Restore", result.stderr)
            else:
                self.assertFalse(flashed, result.stdout + result.stderr)
                self.assertFalse(list((p / "data/media/0/Download/Qernel-Backup").glob("*.partial")))
            return result.returncode

    def test_good(self):
        self.assertEqual(self.run_case(), 0)

    def test_unknown_pressure_override(self):
        self.assertEqual(self.run_case(cmdline="androidboot.hardware=qcom cgroup_disable=pressure,memory loop.max_part=7"), 83)

    def test_psi_disabled_override(self):
        self.assertEqual(self.run_case(cmdline="androidboot.hardware=qcom psi=0 loop.max_part=7"), 83)

    def test_readback_verification_failure_after_write(self):
        self.assertEqual(self.run_case(readback_failure=True), 83)

    def test_wrong_rom(self):
        self.assertEqual(self.run_case(prop=False), 83)

    def test_wrong_patch(self):
        self.assertEqual(self.run_case(patch=False), 83)

    def test_bad_kernel_checksum(self):
        self.assertEqual(self.run_case(checksum=False), 83)

    def test_wrong_original_kernel(self):
        self.assertEqual(self.run_case(kernel=False), 83)

    def test_missing_boot(self):
        self.assertEqual(self.run_case(boot=False), 83)

    def test_locked_storage(self):
        self.assertEqual(self.run_case(storage=False), 83)

    def test_unmounted_data(self):
        self.assertEqual(self.run_case(mount=False), 83)

    def test_backup_copy_failure(self):
        self.assertEqual(self.run_case(copy_failure=True), 83)

    def test_backup_compare_failure(self):
        self.assertEqual(self.run_case(compare_failure=True), 83)

if __name__ == "__main__":
    unittest.main(verbosity=2)

