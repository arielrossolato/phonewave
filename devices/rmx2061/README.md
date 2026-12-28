# Realme 6 Pro (rmx2061)

Qualcomm SM7125 (atoll), Adreno 618, 6 or 8 GB RAM, UFS, non-A/B partition
layout. Runs Denial on linux-perpetua from the shared image (`image/`) on
`userdata`, with the kernel, early userspace ramdisk, and compressed erofs
tail packed into the 64 MiB `boot` partition.

## Fastboot rules (critical)

- **NEVER** run `fastboot boot` or `fastboot continue` on RMX2061.
- **ALWAYS** flash and reboot explicitly:

```sh
fastboot flash boot boot-NAME.img
fastboot reboot
```

- Never switch slots or write `dtbo`, `bootbak`, `dtbobak`, `vbmeta`,
  `modemst1`, `modemst2`, `fsg`, `fsc`, `persist`, `oppodycnvbk`,
  `oppostanvbk`, or `opporeserve*`.

## Building `boot.img`

`boot/build-boot.sh` takes a `linux-perpetua-build` release number and an
`init_boot.img` built by `image/init-boot`:

```sh
devices/rmx2061/boot/build-boot.sh N INIT_BOOT [--name NAME]
```

Set `PERPETUA_BUILD`, `PHONEWAVE_KERNEL` and `PHONEWAVE_VAULT`; stock inputs are read only from `$PHONEWAVE_VAULT/rmx2061`.

- Uses `$V/boot.img` (falling back to `$V/stock/boot.img`) as the Android
  header-v2 gzip template.
- Unpacks the ramdisk from `INIT_BOOT` (`unpack_bootimg`).
- Keeps `tail.erofs` small (well inside the 64 MiB `boot` partition) because
  `boot/tail/stock-firmware.conf` bind-mounts `modem`, `super/vendor`,
  `super/odm`, and `bluetooth` read-only at boot. Only optional tiny overrides
  in `$V/firmware/tail/` (such as `ath10k` `firmware-5.bin`/`board-2.bin`) are
  copied into the tail.
- Calls `linux-perpetua/devices/boot/android-v2` **without `--dtb`** so the
  stock template DTB stays in place for Oplus ABL and `fdt-handoff`.

## Notes

- **Audio**: `services/audio/ucm/ucm2/Qualcomm/sm7125/Realme-rmx2061/`
  (linked from `conf.d/sm8250/Realme-rmx2061.conf`) and
  `51-phone-audio.conf` (`S16LE`, `48000` Hz, headroom `1024`). Call audio
  uses `VoiceMMode1` (`hw:${CardId},2`) exclusively via `callaudio`.
- **Modem**: `rmtfs` serves `oppostanvbk`/`oppodycnvbk` read-only from a RAM
  shadow and synthesizes `/oppo/oem_partion` (`rmtfs-realme-nv-backup.patch`).
  `dmail` uses IPA v4.2 (`qmap = "v4"`, `rx = 1`, `tx = 9`).
- **Fingerprint**: Goodix GF3626 side capacitive sensor (`Worker=gf3626-qsee`
  in `boot/tail/fingerprint/sensor.conf`). No `tail-units` rule is wired yet
  because the QSEECOM GF3626 resident unit is pending.
- **Sleep**: disabled initially (no `systemd/sleep.conf.d/70-phone-sleep.conf`
  override in the tail).
- **Firmware**: `boot/tail/stock-firmware.conf` binds the non-A/B stock
  partitions; populate `boot/tail/stock-firmware.sha256` and confirm exact
  `firmware-name` subpaths during first bring-up.
