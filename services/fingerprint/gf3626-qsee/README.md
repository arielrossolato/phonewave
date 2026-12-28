# Goodix GF3626 QSEE side sensor (`goodixfp`)

The Realme 6 Pro (`rmx2061`, SM7125) side capacitive fingerprint sensor. The
vendor's signed trustlet (`goodixfp.mdt` + `.b00`..`.b07`, ELF32) lives in
`odm/vendor/firmware` and loads through `/dev/qseecom_app`. `/dev/tee_fp`
controls power, reset, and the touch interrupt.

- `gf3626-qsee-proto.h`: 64-byte Milan header packing, strict command
  allowlist, ELF32 segment check, and request builders (refuses `fid == 0`
  delete).
- `gf3626-qsee-worker.c`: resident UFW1/UFF1 worker (`serve -` via
  `system/gf3626-qsee-resident.service`). Runs the cold boot sequence once per
  process (keymaster64 `0x205` -> entry-2 `109`, `1000` x4, `1001`, `1104`,
  `1005`, `1017`, two idle `1016` polls, single `1014`).
- `gf3626-qsee-files.h`: QSEE file listener `0x0a` (`0x5000` buffer), strictly
  confined to `/data/vendor_de/0/fpdata/*` inside
  `/var/lib/phonewave-fingerprint/gf3626-qsee/` (`openat` with `O_NOFOLLOW`).
  `/persist/data/gxfp/*` is not requested by `goodixfp` and is rejected.
- `gf3626-qsee-gpfs.h`: QSEE GPFS listener `0x7000` handler for the same
  namespace, dispatched by `qseecom-secure-storage` right beside
  `chipone-gpfs.h` so `0x7000` stays owned globally by one service.
- `test-files.c`: host ASan/UBSan test covering `0x0a`, `0x7000`, path-escape
  rejection, Milan 64-byte header packing, ELF32 validation, and `fid == 0`
  delete rejection.

Security notes:

- Template dump (`1079`), debug dump (`1080`), and screen-off (`1018`) commands
  are excluded from the allowlist.
- `delete` refuses `fid == 0`, which would wipe the entire TA group.
- `verify` fails closed (`status == 0 && result == 0 && fid != 0` and known).
- Raw HATs, wrapped keys, and sensor serials are never logged.
