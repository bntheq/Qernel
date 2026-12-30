#!/bin/bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")" && pwd)
export PATH="$root/portable/bin:$root/clang/bin:$root/gcc32/bin:$PATH"
export KSU_MANAGER_PACKAGE=com.bntheq.qsu
export KSU_EXPECTED_SIZE=759
export KSU_EXPECTED_HASH=7276c95e7dfe23db9db5eb30cb1d017538b6e8f0a128a51aef97dd85227ead9f
cd "$root/kernel"
mkdir -p out
if [ ! -f out/.config ]; then cp ../reference.config out/.config; fi
make O=out ARCH=arm64 CC=clang LLVM=1 LLVM_IAS=1 olddefconfig
make -k -j"${BUILD_JOBS:-4}" O=out ARCH=arm64 CC=clang LD=ld.lld LLVM=1 LLVM_IAS=1 CROSS_COMPILE=aarch64-linux-gnu- CROSS_COMPILE_ARM32=arm-eabi- Image.gz modules
