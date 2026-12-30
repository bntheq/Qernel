# Qernel X1 / QSU X1 — reference build

Target: POCO X3 NFC `surya`, Lunaris AOSP 3.15 GMS Community, ROM build timestamp `1798542997` and security patch `2026-12-01` only. Linux kernel base: `Fox-Prjkt/msm-4.14` commit `8132efb8bee8b12889a16218cc240aa8ba4c7d93`. QSU: `bntheq/QSU` commit `80c2740f8d60349aaddd4183f6c2bcaecbab7979`. AnyKernel3 installer template: `osm0sis/AnyKernel3` commit `41f04bdb4ee30a44e429c2c1131d5e8bb32b15f1`. All upstream licenses remain applicable; the patch is distributed under the kernel GPL-2.0 license. The source and the patch together correspond to the compiled target. Virtual machine/emulation testing here means executing the boot-image packaging utility, not booting the custom kernel.

## Source preparation

Use a Linux x86-64 host with Clang/LLD r614150 (Android clang 23.0.1), the Fox ARM32 GCC 17 toolchain, and GNU make, bison, flex, m4, bc, OpenSSL development headers, and standard kernel build dependencies. The toolchain layout and exact acquisition steps are in the pinned `offline-build-context.yml` workflow on this branch. Its earlier source edits are superseded by the final patch when starting from the clean pinned upstream commit.

```sh
mkdir -p qernel-local && cd qernel-local
# Use the actual clean base and the corresponding public QSU source.
git clone https://github.com/Fox-Prjkt/msm-4.14.git kernel
git -C kernel checkout 8132efb8bee8b12889a16218cc240aa8ba4c7d93
git -C kernel apply /path/to/Qernel-X1-source.patch
git clone https://github.com/bntheq/QSU.git kernel/KernelSU
git -C kernel/KernelSU checkout 80c2740f8d60349aaddd4183f6c2bcaecbab7979
ln -s ../KernelSU/kernel kernel/drivers/kernelsu
cp /path/to/Qernel-X1.config reference.config
cp /path/to/build-local.sh .
# Put pinned clang, gcc32, and portable helper tools under this directory.
# When using the workflow's downloaded portable host tools:
export M4="$PWD/portable/bin/m4"
BUILD_JOBS=7 ./build-local.sh
```

The final targets are `Image.gz modules`. The reference ROM's device tree, ramdisk and DTBO are intentionally retained, not replaced by unrelated SoC DTBs. The upstream tree contains duplicate labels in unrelated reference-board DTBs; full all-board `dtbs` is not claimed successful. `build.log` records the successful target build, including all 13 enabled loadable modules. No external modules were found in the reference ROM; these separately built modules are not installed by the ZIP. Module CRC/signature enforcement remains enabled. A rebuild is not promised bit-identical due to build metadata and the kernel's locally generated module-signing key.

## Signing and tests

The manager APK was built from the pinned QSU revision, combined with the matching arm64 `ksud` daemon (see `qsu-release-manager.yml`, `qsu-daemon.yml`), zipaligned, and signed using the release signing identity. Only the public certificate is here. The private signing key is not published. Package `com.bntheq.qsu`, manager version code 35354, certificate size 759, SHA-256 `7276c95e7dfe23db9db5eb30cb1d017538b6e8f0a128a51aef97dd85227ead9f`. The compiled kernel checks that matching certificate and package exclusively. `verify_pair.py` verifies the real APK and kernel (including the compiler's optimized package comparison). `test_installer.py` tests safe abort/backups/readback with mocked partitions. `test_boot_repack.py` repacks the SHA-verified reference boot with the real ARM Magiskboot under QEMU and compares the result. No physical device has been boot-tested. The release is a device-specific test candidate, not a general stable release. No battery life, gaming improvement, runtime PSI/MEMCG, thermal or hardware safety claims have been established by compilation alone.

## Release artifacts (SHA-256)

- `QSU-Manager-X1.apk`: `f0737f3536c7a2b4cf92b4bf1aab8ff0c20b21e8e8720164fbaab94cfb0693b6`
- `Qernel-X1-surya-Lunaris-3.15.zip`: `6acfcead80661d18ee24afd830c84bd7fe015fc8dc23d7f2711ff452b03f9979`
- Kernel gzip: `3f556a2cefff7e078b39ab9a6ec5a8b4600b080c1ec0f0fe7790c97d8ba8b78c`

Host verification results: see `boot-repack-report.json` and `module-report.json`. The installer backs up the existing boot partition before writing and checks the actual written image. It refuses mismatched ROMs, locked internal storage, and unrecognized kernels. It does not wipe the device. The user still needs a recoverable OrangeFox installation and a backup of essential data.
