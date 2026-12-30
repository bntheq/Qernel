# Qernel X1 / QSU release pairing
# Based on the AnyKernel3 template by osm0sis.
properties() { '
kernel.string=Qernel X1 for POCO X3 NFC (surya)
do.devicecheck=1
do.modules=0
do.systemless=0
do.cleanup=1
do.cleanuponabort=0
device.name1=surya
supported.versions=16
supported.patchlevels=2026-12 - 2026-12
supported.vendorpatchlevels=
'; }

BLOCK=boot;
IS_SLOT_DEVICE=0;
RAMDISK_COMPRESSION=auto;
PATCH_VBMETA_FLAG=0;
. tools/ak3-core.sh;

# This package is for the exact reference Lunaris build, not arbitrary ROMs.
reference_match=0
reference_patch=0
for props in /system/build.prop /system/system/build.prop /system_root/system/build.prop /product/build.prop /system_ext/build.prop /system_ext/etc/build.prop; do
  [ -f "$props" ] || continue
  if grep -qxE 'ro\.(build|system\.build)\.date\.utc=1798542997' "$props"; then
    reference_match=1
  fi
  if grep -qxE 'ro\.build\.version\.security_patch=2026-12-01' "$props"; then
    reference_patch=1
  fi
done
[ "$reference_patch" = 1 ] || abort "December 2026 security patch could not be verified. No partition written."
[ "$reference_match" = 1 ] || abort "Lunaris 3.15 reference build could not be verified. No partition written."

cd "$AKHOME" || abort "Installer directory missing"
sha256sum -c kernel.sha256 || abort "Kernel checksum mismatch"
split_boot
[ -s "$BOOTIMG" ] || abort "Original boot image could not be read"
[ -s "$SPLITIMG/kernel" ] || abort "Original kernel could not be inspected"
if ! strings "$SPLITIMG/kernel" | grep -Eq 'Linux version 4\.14\.357-(SuperPotato/8132efb8|Qernel)'; then
  abort "Current boot kernel is outside the validated source family. No partition written."
fi

# Require decrypted internal storage and retain the full original boot image
# before touching the boot partition. Never overwrite a previous backup.
grep -q ' /data ' /proc/mounts || abort "Data partition is not mounted. No partition written."
[ -d /data/media/0/Download ] || abort "Internal storage is not accessible. No partition written."
backup_dir=/data/media/0/Download/Qernel-Backup
mkdir -p "$backup_dir" || abort "Could not create backup directory"
backup="$backup_dir/boot-before-Qernel-$(date +%Y%m%d-%H%M%S)-$$.img"
[ ! -e "$backup" ] && [ ! -e "$backup.partial" ] || abort "Backup filename collision"
if ! cp "$BOOTIMG" "$backup.partial" || ! cmp -s "$BOOTIMG" "$backup.partial"; then
  rm -f "$backup.partial"
  abort "Boot backup failed verification. No partition written."
fi
mv "$backup.partial" "$backup" || abort "Boot backup could not be finalized"
sha256sum "$backup" > "$backup.sha256" || abort "Boot backup checksum could not be saved"
sync
ui_print "Verified boot backup: $backup"

# Preserve the original ramdisk, DTB, DTBO, and command line. Only boot is written.
flash_boot

