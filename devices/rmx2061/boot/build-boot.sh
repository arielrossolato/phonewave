#!/bin/sh
# Build the Realme 6 Pro (rmx2061, SM7125) boot image: the kernel, the early
# userspace ramdisk unpacked from INIT_BOOT, and the small compressed erofs
# tail packed by image/boot-tail. Vendor firmware stays in the phone's stock
# partitions (modem, super/vendor, super/odm, bluetooth) and is bind-mounted
# at boot by tail/stock-firmware.conf so the image fits inside the 64 MiB
# boot partition.
#
# --dtb is intentionally omitted so the stock template DTB is kept for Oplus
# ABL matching and fdt-handoff.
#
# Flashing: ALWAYS `fastboot flash boot boot-NAME.img && fastboot reboot`.
# NEVER use `fastboot boot` or `fastboot continue` on RMX2061.
#
# Usage: build-boot.sh N INIT_BOOT [--name NAME] [BUILD-OPTIONS...]
set -eu
N=${1:?usage: build-boot.sh N INIT_BOOT [--name NAME]}
INIT_BOOT=${2:?usage: build-boot.sh N INIT_BOOT [--name NAME]}
INIT_BOOT=$(CDPATH= cd -- "$(dirname -- "$INIT_BOOT")" && pwd)/$(basename -- "$INIT_BOOT")
shift 2
NAME=$N
if [ "${1:-}" = --name ]; then
	NAME=${2:?name}
	shift 2
fi

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../../.." && pwd)
P=${PERPETUA_BUILD:?set PERPETUA_BUILD to the linux-perpetua-build directory}
K=${PHONEWAVE_KERNEL:?set PHONEWAVE_KERNEL to the linux-perpetua checkout}
V=${PHONEWAVE_VAULT:?set PHONEWAVE_VAULT to the device vault}/rmx2061
OUT=$P/releases/devices-$N-rmx2061

# Android header-v2 gzip template from the phone's stock boot.img.
if [ -e "$V/boot.img" ]; then
	TEMPLATE=$V/boot.img
elif [ -e "$V/stock/boot.img" ]; then
	TEMPLATE=$V/stock/boot.img
else
	echo "missing template boot.img at $V/boot.img or $V/stock/boot.img" >&2
	exit 1
fi

# Vault images are never rewritten: a name is used once.
[ ! -e "$V/boot/boot-$NAME.img" ] ||
	{ echo "boot-$NAME.img is already in the vault; take a new name" >&2; exit 1; }
for tool in unpack_bootimg mkfs.erofs python3; do
	command -v "$tool" >/dev/null || { echo "$tool is missing" >&2; exit 1; }
done

[ -e "$OUT/manifest.json" ] || "$P/tools/devices-build" rmx2061 "$N" "$@"
REL=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["release"])' "$OUT/manifest.json")

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

unpack_bootimg --boot_img "$INIT_BOOT" --out "$T/init_boot" >/dev/null
[ -s "$T/init_boot/ramdisk" ] || { echo "$INIT_BOOT holds no ramdisk" >&2; exit 1; }

mkdir "$T/device"
cp -a "$HERE/tail/." "$T/device/"

# Only tiny non-partition overrides (e.g. ath10k firmware-5.bin / board-2.bin)
# belong in tail/firmware/; large DSP/modem/vendor blobs stay in the stock
# partitions bound by tail/stock-firmware.conf.
if [ -d "$V/firmware/tail" ]; then
	if [ -f "$V/firmware/tail/SHA256SUMS" ]; then
		(cd "$V/firmware/tail" && sha256sum -c --quiet SHA256SUMS)
	fi
	mkdir -p "$T/device/firmware"
	(cd "$V/firmware/tail" && find . -type f ! -name SHA256SUMS -print0 | cpio -0 -pdm --quiet "$T/device/firmware")
fi

"$ROOT/image/boot-tail" "$OUT" "$T/device" "$T/tail.erofs"

mkdir -p "$V/boot"
cd "$V/boot"
[ -e "kernel-Image-$N" ] || cp "$OUT/artifacts/Image" "kernel-Image-$N"
cmp -s "kernel-Image-$N" "$OUT/artifacts/Image" ||
	{ echo "kernel-Image-$N differs from release $N" >&2; exit 1; }

# Omit --dtb so the stock template DTB is preserved for Oplus ABL + fdt-handoff.
"$K/devices/boot/android-v2" "$TEMPLATE" "kernel-Image-$N" \
	"$T/init_boot/ramdisk" "$T/boot.img" --tail "$T/tail.erofs"

# Guard the 64 MiB boot partition limit (67108864 bytes).
SIZE=$(stat -c %s "$T/boot.img")
if [ "$SIZE" -gt 67108864 ]; then
	echo "boot-$NAME.img ($SIZE bytes) exceeds 64 MiB boot partition limit" >&2
	exit 1
fi

mv "$T/boot.img" "boot-$NAME.img"
sha256sum "boot-$NAME.img" >>SHA256SUMS
echo "built boot-$NAME.img ($REL, $SIZE bytes)"
