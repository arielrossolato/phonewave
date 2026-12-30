/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Resident UFW1/UFF1 worker for the Goodix GF3626 capacitive fingerprint
 * sensor on Realme 6 Pro (RMX2061, SM7125) over legacy QSEECOM
 * (/dev/qseecom_app) and /dev/tee_fp.
 *
 * Loads the phone's signed ELF32 goodixfp trustlet (.mdt + .b00..b07), runs
 * the one-time cold boot sequence per resident process (keymaster64 0x205 ->
 * entry-2 cmd 109, 1000 DETECT x4, 1001 INIT, 1104, 1005 INIT_FINISHED, 1017
 * SCREEN_ON, two idle 1016 polls, single 1014 SET_ACTIVE_GROUP), serves the
 * QSEE file listener (0x0a) confined to /var/lib/phonewave-fingerprint/
 * gf3626-qsee/, and handles UFW1 verify/enroll/list/delete/suspend/resume
 * over /run/phonewave-fingerprint/worker.sock.
 *
 * GPFS listener 0x7000 is owned globally by qseecom-secure-storage, which
 * includes gf3626-qsee-gpfs.h. Template dumps (1079), debug dumps (1080) and
 * screen-off (1018) are deliberately omitted; keys, HATs and serials are
 * never logged. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/qcom_qseecom.h>
#include <linux/tee_fp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include "gf3626-qsee-files.h"
#include "gf3626-qsee-proto.h"

#define GOODIX_NATIVE_GROUP		941003u

static volatile sig_atomic_t worker_stopping;

#include "../goodix/goodix-authorization.h"

#define GF_FP_DEVICE			"/dev/tee_fp"
#define GF_QSEECOM_DEVICE		"/dev/qseecom_app"
#define GF_FIRMWARE_PRIMARY		"/run/stock-firmware/odm/vendor/firmware/goodixfp.mdt"
#define GF_FIRMWARE_TAIL		"/run/phonewave-fingerprint/tail/firmware/goodixfp/goodixfp.mdt"
#define GF_FIRMWARE_SUBPATH		"goodixfp/goodixfp.mdt"
#define GF_MAX_APP			(8 * 1024 * 1024)
#define GF_KEYMASTER_APP		"keymaster64"
#define GF_FILE_LISTENER		0x0au
#define KM_GET_AUTH_KEY			0x205u
#define KM_AUTH_TYPE_FP			2u

#define GF_STATE_DIR			"/var/lib/phonewave-fingerprint"
#define GF_DB_DIR			GF_STATE_DIR "/gf3626-qsee"
#define GF_FIDS_FILE			"fids.list"
#define GF_RUNTIME_DIR			"/run/phonewave-fingerprint"
#define GF_SOCKET_PATH			GF_RUNTIME_DIR "/worker.sock"

#define GF_VERIFY_MAX_RETRY_FRAMES	8u
#define GF_VERIFY_MAX_PREPROCESS_RETRIES 3u
#define GF_VERIFY_MAX_PREPROCESS_SESSION 6u
#define GF_VERIFY_FINGER_UP_TIMEOUT_MS	2000
#define GF_VERIFY_ACTIVE_POLL_MS	60
#define GF_VERIFY_BURST_TAIL_MS		550
#define GF_VERIFY_UP_TAIL_MS		150
#define GF_COLD_BOOT_RELEASE_MS		1500
#define GF_ENROLL_TOTAL_EST		20u

struct gf_res {
	uint32_t status;
	uint32_t result;
	uint32_t data_len;
	bool refused;
};

struct gf_ctx {
	int qfd;		/* owns the loaded app: closing unloads it */
	uint32_t app;
	uint32_t seq;
	uint64_t op_id;
	uint8_t *req;		/* GF_MILAN_HDR */
	uint8_t *rsp;		/* GF_MILAN_HDR */
	uint8_t *cap_buf;	/* persistent GF_CAP_LEN body */
	bool cap_initialized;
	uint8_t hmac_cache[GF_LEN_HMAC_RELAY];
	size_t hmac_cache_len;
	int fp_fd;
	int ctrl_fd;
	int lfd;		/* file listener 0x0a */
	pthread_t listener;
	bool listening;
	struct gf3626_qsee_files files;
	bool powered;
	bool booted;		/* true after one-time cold boot completes */
	bool broken;
	bool resident;
	uint32_t fids[GF_MAX_FINGERS];
	uint32_t n_fids;
	bool need_finger_up;
	FILE *records;
};

static int64_t monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
		return 0;
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static uint64_t realtime_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_REALTIME, &ts) < 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

struct gf_verify_diag {
	int64_t ms;
	uint32_t status;
	uint32_t result;
	uint32_t irq;
	uint32_t op;
	uint32_t mode;
	uint32_t step;
	uint32_t fid;
	uint32_t retry_frames;
	uint32_t preprocess_retries;
	uint32_t n_fids;
	int fid_known;
	int touch_down;
};

static bool gf_verify_debug_enabled(void)
{
	static int cached = -1;
	if (cached < 0) {
		const char *v = getenv("GF3626_DEBUG_VERIFY");
		cached = v && *v && strcmp(v, "0") != 0;
	}
	return cached != 0;
}

static void gf_verify_diag(const char *event,
			   const struct gf_verify_diag *d)
{
	fprintf(stderr,
		"gf3626-qsee-worker: verify %s ms=%lld status=%u result=%u irq=0x%x op=%u mode=%u step=%u fid=%u fid_known=%d retry_frames=%u preprocess_retries=%u touch_down=%d n_fids=%u\n",
		event, (long long)d->ms, d->status, d->result, d->irq,
		d->op, d->mode, d->step, d->fid, d->fid_known,
		d->retry_frames, d->preprocess_retries, d->touch_down,
		d->n_fids);
}

static void resident_notify(const char *msg)
{
	const char *path = getenv("NOTIFY_SOCKET");
	struct sockaddr_un addr = { .sun_family = AF_UNIX };

	if (!path || !*path || strlen(path) >= sizeof(addr.sun_path))
		return;
	size_t len = strlen(path);
	memcpy(addr.sun_path, path, len + 1);
	if (path[0] == '@')
		addr.sun_path[0] = '\0';
	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd >= 0) {
		sendto(fd, msg, strlen(msg), MSG_NOSIGNAL,
		       (const struct sockaddr *)&addr,
		       (socklen_t)(offsetof(struct sockaddr_un, sun_path) + len +
				   (path[0] != '@')));
		close(fd);
	}
}

static void on_signal(int sig)
{
	(void)sig;
	worker_stopping = 1;
}

static void on_wake(int sig)
{
	(void)sig;
}

static int emit_line(struct gf_ctx *f, const char *line)
{
	return fprintf(f->records, "%s\n", line) < 0 || fflush(f->records) ?
	       -EPIPE : 0;
}

/* Host-side known-fid list inside GF_DB_DIR (used to fail-closed verify and
 * answer list when 1015 ENUMERATE returns a short response without array). */
static void gf_fids_load(struct gf_ctx *f)
{
	f->n_fids = 0;
	if (f->files.dir < 0)
		return;
	int fd = openat(f->files.dir, GF_FIDS_FILE,
			O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return;
	struct stat st;
	if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > 256) {
		close(fd);
		return;
	}
	char buf[257];
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return;
	buf[n] = '\0';
	char *save = NULL;
	for (char *tok = strtok_r(buf, "\n", &save);
	     tok && f->n_fids < GF_MAX_FINGERS;
	     tok = strtok_r(NULL, "\n", &save)) {
		char *end = NULL;
		errno = 0;
		unsigned long v = strtoul(tok, &end, 10);
		if (errno || !end || *end || !v || v > UINT32_MAX)
			continue;
		bool dup = false;
		for (uint32_t i = 0; i < f->n_fids; i++)
			if (f->fids[i] == (uint32_t)v)
				dup = true;
		if (!dup)
			f->fids[f->n_fids++] = (uint32_t)v;
	}
}

static int gf_fids_save(struct gf_ctx *f)
{
	if (f->files.dir < 0) {
		fprintf(stderr,
			"gf3626-qsee-worker: save %s failed: state directory unavailable\n",
			GF_FIDS_FILE);
		return -EBADF;
	}
	char tmp[40];
	snprintf(tmp, sizeof(tmp), "%s.tmp", GF_FIDS_FILE);
	int fd = openat(f->files.dir, tmp,
			O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
			0600);
	if (fd < 0) {
		int err = errno;
		fprintf(stderr,
			"gf3626-qsee-worker: save %s failed: open temp: %s\n",
			GF_FIDS_FILE, strerror(err));
		return -err;
	}
	char buf[160];
	size_t off = 0;
	for (uint32_t i = 0; i < f->n_fids && off < sizeof(buf); i++) {
		int w = snprintf(buf + off, sizeof(buf) - off, "%u\n", f->fids[i]);
		if (w <= 0 || (size_t)w >= sizeof(buf) - off)
			break;
		off += (size_t)w;
	}
	errno = 0;
	bool ok = !off ||
		  gf_fs_write_all(fd, (const uint8_t *)buf, off) == (ssize_t)off;
	if (ok && fsync(fd) < 0)
		ok = false;
	int err = ok ? 0 : (errno ? errno : EIO);
	if (close(fd) < 0 && ok) {
		ok = false;
		err = errno ? errno : EIO;
	}
	if (!ok) {
		int rc = -(err ? err : EIO);
		(void)unlinkat(f->files.dir, tmp, 0);
		fprintf(stderr, "gf3626-qsee-worker: save %s failed: %s\n",
			GF_FIDS_FILE, strerror(-rc));
		return rc;
	}
	if (renameat(f->files.dir, tmp, f->files.dir, GF_FIDS_FILE) < 0) {
		int rerr = errno ? errno : EIO;
		(void)unlinkat(f->files.dir, tmp, 0);
		fprintf(stderr, "gf3626-qsee-worker: save %s failed: rename: %s\n",
			GF_FIDS_FILE, strerror(rerr));
		return -rerr;
	}
	if (fsync(f->files.dir) < 0) {
		int derr = errno ? errno : EIO;
		fprintf(stderr,
			"gf3626-qsee-worker: save %s failed: directory fsync: %s\n",
			GF_FIDS_FILE, strerror(derr));
		return -derr;
	}
	return 0;
}

static bool gf_fid_known(const struct gf_ctx *f, uint32_t fid)
{
	if (!fid)
		return false;
	for (uint32_t i = 0; i < f->n_fids; i++)
		if (f->fids[i] == fid)
			return true;
	return false;
}

static void gf_fid_add(struct gf_ctx *f, uint32_t fid)
{
	if (!fid || gf_fid_known(f, fid) || f->n_fids >= GF_MAX_FINGERS)
		return;
	f->fids[f->n_fids++] = fid;
	(void)gf_fids_save(f);
}

static void gf_fid_remove(struct gf_ctx *f, uint32_t fid)
{
	for (uint32_t i = 0; i < f->n_fids; i++) {
		if (f->fids[i] == fid) {
			f->fids[i] = f->fids[--f->n_fids];
			(void)gf_fids_save(f);
			return;
		}
	}
}

static int gf_send(struct gf_ctx *f, uint32_t entry, uint32_t cmd_id,
		   uint8_t *data, uint32_t data_len, struct gf_res *res)
{
	if (!data || data_len > QCOM_QSEECOM_MAX_SEND_BUF)
		return -EINVAL;
	if (!gf_milan_pack_hdr(f->req, entry, cmd_id, ++f->seq,
			       realtime_ms(), data_len))
		return -EINVAL;
	memset(f->rsp, 0, GF_MILAN_HDR);

	struct qcom_qseecom_send_data sd = {
		.send = {
			.app_id = f->app,
			.req_len = GF_MILAN_HDR,
			.rsp_len = GF_MILAN_HDR,
			.req_ptr = (uintptr_t)f->req,
			.rsp_ptr = (uintptr_t)f->rsp,
		},
		.data_ptr = (uintptr_t)data,
		.data_len = data_len,
		.data_offset = 0,
	};
	int rc = 0;
	if (ioctl(f->qfd, QCOM_QSEECOM_IOC_SEND_DATA, &sd) < 0) {
		rc = -errno;
		fprintf(stderr, "gf3626-qsee-worker: cmd %u not sent: %s\n",
			cmd_id, strerror(-rc));
		f->broken = true;
	} else if (res) {
		res->refused = gf_get32(f->rsp, 0x04) == GF_TA_REFUSED;
		if (entry == GF_ENTRY_USER_CMD) {
			res->status = res->refused ? GF_TA_DEAD : gf_get32(f->rsp, 0x00);
			res->result = res->status;
			res->data_len = 0;
		} else {
			res->status = res->refused ? GF_TA_DEAD : gf_get32(f->rsp, 0x1c);
			res->result = data_len >= 0x10u ? gf_get32(data, 0x0c) : 0;
			res->data_len = data_len >= 0x14u ? gf_get32(data, 0x10) : 0;
		}
	}
	explicit_bzero(f->req, GF_MILAN_HDR);
	explicit_bzero(f->rsp, GF_MILAN_HDR);
	return rc;
}

static int gf_step(const char *what, int rc, const struct gf_res *res)
{
	if (rc) {
		fprintf(stderr, "gf3626-qsee-worker: %s transport failed: %d\n",
			what, rc);
		return -EIO;
	}
	if (res && res->status != GF_SUCCESS) {
		fprintf(stderr, "gf3626-qsee-worker: %s failed: status=%u result=%u\n",
			what, res->status, res->result);
		return -EIO;
	}
	return 0;
}

/* QSEE file listener 0x0a loop; requests arrive while a TA command runs. */
static void *listener_run(void *arg)
{
	struct gf_ctx *f = arg;
	uint8_t *buf = calloc(1, GF_FS_BUF);

	while (buf) {
		struct qcom_qseecom_listener_buf io = {
			.buf_ptr = (uintptr_t)buf,
			.buf_size = GF_FS_BUF,
		};
		if (ioctl(f->lfd, QCOM_QSEECOM_IOC_LISTENER_WAIT, &io) < 0) {
			if (errno == EINTR && f->listening)
				continue;
			break;
		}
		gf3626_qsee_files_serve(&f->files, buf);
		io.status = 0;
		if (ioctl(f->lfd, QCOM_QSEECOM_IOC_LISTENER_REPLY, &io) < 0)
			break;
		explicit_bzero(buf, GF_FS_BUF);
	}
	if (buf)
		explicit_bzero(buf, GF_FS_BUF);
	free(buf);
	return NULL;
}

static int private_folder(const char *path)
{
	struct stat st;

	if (mkdir(path, 0700) && errno != EEXIST)
		return -errno;
	int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	if (fstat(fd, &st) || st.st_uid || (st.st_mode & 077)) {
		close(fd);
		return -EACCES;
	}
	return fd;
}

static int gf_listen(struct gf_ctx *f)
{
	int parent = private_folder(GF_STATE_DIR);
	if (parent < 0)
		return parent;
	close(parent);
	f->files.path = GF_FS_VIRTUAL_DIR;
	f->files.dir = private_folder(GF_DB_DIR);
	if (f->files.dir < 0)
		return f->files.dir;
	gf_fids_load(f);

	struct qcom_qseecom_listener_reg reg = {
		.listener_id = GF_FILE_LISTENER,
		.buf_size = GF_FS_BUF,
	};
	f->lfd = open(GF_QSEECOM_DEVICE, O_RDWR | O_CLOEXEC);
	if (f->lfd < 0 ||
	    ioctl(f->lfd, QCOM_QSEECOM_IOC_REGISTER_LISTENER, &reg) < 0)
		return -errno;

	sigset_t stop, old;
	sigemptyset(&stop);
	sigaddset(&stop, SIGTERM);
	sigaddset(&stop, SIGINT);
	sigaddset(&stop, SIGHUP);
	pthread_sigmask(SIG_BLOCK, &stop, &old);
	f->listening = true;
	int rc = pthread_create(&f->listener, NULL, listener_run, f);
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	if (rc)
		f->listening = false;
	return -rc;
}

static int gf_load_from(struct gf_ctx *f, const char *mdt)
{
	size_t stem = strlen(mdt);
	char path[PATH_MAX];
	uint8_t *img;
	struct qcom_qseecom_load l = { 0 };
	unsigned segments = 0;
	int rc = 0;

	if (stem < 5 || stem >= sizeof(path) || strcmp(mdt + stem - 4, ".mdt"))
		return -EINVAL;
	img = malloc(GF_MAX_APP);
	if (!img)
		return -ENOMEM;
	for (unsigned i = 0; !rc && i <= segments; i++) {
		if (i)
			snprintf(path, sizeof(path), "%.*s.b%02u",
				 (int)stem - 4, mdt, i - 1);
		else
			snprintf(path, sizeof(path), "%s", mdt);
		int fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0) {
			rc = -errno;
			if (i != 0 || rc != -ENOENT)
				fprintf(stderr,
					"gf3626-qsee-worker: open %s: %s\n",
					path, strerror(-rc));
			break;
		}
		for (;;) {
			size_t room = GF_MAX_APP - l.img_len;
			ssize_t n = read(fd, img + l.img_len, room);
			if (n < 0 && errno == EINTR)
				continue;
			if (n < 0 || (n && (size_t)n == room))
				rc = n < 0 ? -errno : -EFBIG;
			if (n <= 0 || rc)
				break;
			l.img_len += (uint32_t)n;
		}
		close(fd);
		if (!i && !rc) {
			if (!gf_milan_elf32_phnum(img, l.img_len, &segments))
				rc = -ENOEXEC;
			l.mdt_len = l.img_len;
		}
	}
	if (!rc) {
		l.img_ptr = (uintptr_t)img;
		if (ioctl(f->qfd, QCOM_QSEECOM_IOC_LOAD, &l) < 0) {
			rc = -errno;
			fprintf(stderr,
				"gf3626-qsee-worker: TrustZone refused goodixfp: %s\n",
				strerror(-rc));
		} else {
			f->app = l.app_id;
		}
	}
	free(img);
	return rc;
}

static int gf_load(struct gf_ctx *f, const char *firmware)
{
	if (firmware && *firmware && strcmp(firmware, "-"))
		return gf_load_from(f, firmware);

	int rc = gf_load_from(f, GF_FIRMWARE_PRIMARY);
	/* fprintd sets ProtectKernelModules=true and binds the tail here. */
	if (rc == -ENOENT)
		rc = gf_load_from(f, GF_FIRMWARE_TAIL);
	if (rc == -ENOENT) {
		struct utsname u;
		char fallback[PATH_MAX];
		if (!uname(&u) &&
		    snprintf(fallback, sizeof(fallback),
			     "/usr/lib/modules/%s/firmware/%s",
			     u.release, GF_FIRMWARE_SUBPATH) < (int)sizeof(fallback))
			rc = gf_load_from(f, fallback);
	}
	if (rc == -ENOENT)
		fprintf(stderr, "gf3626-qsee-worker: goodixfp.mdt not found\n");
	return rc;
}

static int gf_reset(struct gf_ctx *f)
{
	return ioctl(f->fp_fd, TEE_FP_IOC_RESET) < 0 ? -errno : 0;
}

static void gf_power_off(struct gf_ctx *f)
{
	if (!f->powered)
		return;
	(void)ioctl(f->fp_fd, TEE_FP_IOC_DISABLE_POWER);
	f->powered = false;
}

static int gf_power_on(struct gf_ctx *f)
{
	if (f->powered)
		return 0;
	if (ioctl(f->fp_fd, TEE_FP_IOC_ENABLE_POWER) < 0)
		return -errno;
	f->powered = true;
	int rc = gf_reset(f);
	if (rc)
		gf_power_off(f);
	return rc;
}

static void gf_drain_irq(struct gf_ctx *f)
{
	struct pollfd p = { .fd = f->fp_fd, .events = POLLIN };
	uint32_t seq;
	while (poll(&p, 1, 0) > 0 && (p.revents & POLLIN)) {
		if (read(f->fp_fd, &seq, sizeof(seq)) <= 0)
			break;
	}
}

static int gf_irq_level(struct gf_ctx *f)
{
	struct tee_fp_state st = { 0 };
	if (ioctl(f->fp_fd, TEE_FP_IOC_GET_STATE, &st) < 0)
		return -errno;
	return st.irq_level ? 1 : 0;
}

/* Fetch keymaster64's wrapped auth-token key once per resident process and
 * relay it via entry-2 cmd 109. Never logs key material. */
static int gf_relay_hmac_key(struct gf_ctx *f)
{
	uint8_t frame[GF_LEN_HMAC_STAGE];
	struct gf_res res = { 0 };

	if (!f->hmac_cache_len) {
		struct qcom_qseecom_lookup lk = { .name = GF_KEYMASTER_APP };
		uint32_t ask[16] = { KM_GET_AUTH_KEY, KM_AUTH_TYPE_FP };
		uint8_t reply[256] = { 0 };

		if (ioctl(f->qfd, QCOM_QSEECOM_IOC_LOOKUP, &lk) < 0 || !lk.app_id)
			return gf_step("finding keymaster64", -ENOENT, NULL);

		struct qcom_qseecom_send s = {
			.app_id = lk.app_id,
			.req_len = sizeof(ask),
			.rsp_len = sizeof(reply),
			.req_ptr = (uintptr_t)ask,
			.rsp_ptr = (uintptr_t)reply,
		};
		if (ioctl(f->qfd, QCOM_QSEECOM_IOC_SEND, &s) < 0)
			return gf_step("keymaster 0x205", -errno, NULL);

		uint32_t status = gf_get32(reply, 0);
		uint32_t off = gf_get32(reply, 4);
		uint32_t len = gf_get32(reply, 8);
		bool valid = !status && off >= 12u && off <= sizeof(reply) &&
			     len > 0 && len <= sizeof(reply) - off &&
			     len <= GF_LEN_HMAC_RELAY - 0x0cu;
		if (valid) {
			memcpy(f->hmac_cache, reply + off, len);
			f->hmac_cache_len = len;
		}
		explicit_bzero(reply, sizeof(reply));
		if (!valid)
			return gf_step("keymaster 0x205 reply", -EPROTO, NULL);
	}

	memset(frame, 0, sizeof(frame));
	if (!gf_milan_build_hmac_relay(frame, f->hmac_cache, f->hmac_cache_len))
		return -EINVAL;
	int rc = gf_send(f, GF_ENTRY_USER_CMD, GF_HMAC_KEY_RELAY,
			 frame, GF_LEN_HMAC_RELAY, &res);
	explicit_bzero(frame, sizeof(frame));
	int step_rc = gf_step("hmac_key relay", rc, &res);
	if (!step_rc)
		fprintf(stderr,
			"gf3626-qsee-worker: hmac_key relay ok (encap_len=%zu status=%u)\n",
			f->hmac_cache_len, res.status);
	return step_rc;
}

static int gf_op_irq_capture(struct gf_ctx *f, struct gf_res *res)
{
	if (!f->cap_initialized) {
		memset(f->cap_buf, 0, GF_CAP_LEN);
		f->cap_initialized = true;
	}
	gf_milan_stage_cap_cfg(f->cap_buf);
	int rc = gf_send(f, GF_ENTRY_INVOKE, GF_CMD_IRQ,
			 f->cap_buf, GF_CAP_LEN, res);
	if (rc)
		return rc;
	uint32_t step = gf_get32(f->cap_buf, GF_CTX_STEP);
	if (step < 2u || step > 6u)
		gf_put32(f->cap_buf, GF_CTX_STEP, 1u);
	return 0;
}

static void gf_cap_clear_event(struct gf_ctx *f)
{
	if (!f->cap_buf)
		return;
	gf_put32(f->cap_buf, GF_CTX_IRQ_TYPE, 0u);
	gf_put32(f->cap_buf, GF_CTX_OP, 0u);
	gf_put32(f->cap_buf, GF_CTX_MODE, 0u);
	gf_put32(f->cap_buf, GF_EV_FID_OFF, 0u);
}

static int gf_op_screen_on(struct gf_ctx *f)
{
	uint8_t b[GF_LEN_SCREEN_ON] = { 0 };
	struct gf_res res = { 0 };
	int rc = gf_send(f, GF_ENTRY_INVOKE, GF_CMD_SCREEN_ON,
			 b, sizeof(b), &res);
	if (rc)
		return rc;
	if (res.status != GF_SUCCESS)
		fprintf(stderr, "gf3626-qsee-worker: screen_on status=%u result=%u\n",
			res.status, res.result);
	return 0;
}

static int gf_op_authenticate(struct gf_ctx *f, uint32_t gid)
{
	uint8_t b[GF_LEN_AUTH];
	struct gf_res res = { 0 };

	if (!f->op_id)
		f->op_id = (uint64_t)monotonic_ms();
	f->op_id++;
	if (!f->op_id)
		f->op_id = 1;
	gf_milan_build_auth(b, gid, f->op_id);
	int rc = gf_send(f, GF_ENTRY_INVOKE, GF_CMD_AUTHENTICATE,
			 b, sizeof(b), &res);
	return gf_step("authenticate", rc, &res);
}

static int gf_op_cancel(struct gf_ctx *f)
{
	uint8_t b[GF_LEN_CANCEL] = { 0 };
	struct gf_res res = { 0 };
	return gf_send(f, GF_ENTRY_INVOKE, GF_CMD_CANCEL, b, sizeof(b), &res);
}

static int gf_op_enumerate(struct gf_ctx *f, uint32_t out[GF_MAX_FINGERS],
			   uint32_t *count, bool *array_present)
{
	uint8_t b[GF_LEN_ENUMERATE] = { 0 };
	struct gf_res res = { 0 };
	int rc = gf_send(f, GF_ENTRY_INVOKE, GF_CMD_ENUMERATE,
			 b, sizeof(b), &res);
	if (gf_step("enumerate", rc, &res))
		return -EIO;
	*count = 0;
	if (array_present)
		*array_present = false;
	if (res.data_len < 0x94u)
		return 0;
	if (array_present)
		*array_present = true;
	/* Layout B (own TA RE: count@+0x60, fids@+0x64+4i), fallback layout A
	 * (fids@+0x90+4i). */
	for (uint32_t i = 0; i < 10u && 0x64u + 4u * i + 4u <= res.data_len; i++) {
		uint32_t fid = gf_get32(b, 0x64u + 4u * i);
		if (fid && *count < GF_MAX_FINGERS)
			out[(*count)++] = fid;
	}
	if (!*count) {
		for (uint32_t i = 0; i < 10u && 0x90u + 4u * i + 4u <= res.data_len; i++) {
			uint32_t fid = gf_get32(b, 0x90u + 4u * i);
			if (fid && *count < GF_MAX_FINGERS)
				out[(*count)++] = fid;
		}
	}
	return 0;
}

/* One-time cold boot sequence per resident process: no duplicate 109, no
 * duplicate 1014, no warm 1001. */
static int gf_cold_boot(struct gf_ctx *f)
{
	struct gf_res res = { 0 };
	int rc;

	if (f->booted)
		return 0;

	/* 1. keymaster64 0x205 -> entry-2 cmd 109 */
	rc = gf_relay_hmac_key(f);
	if (rc)
		return rc;

	/* 2. 1000 DETECT (4x retry with countdown @ +0x200, reset + 5 ms) */
	bool detected = false;
	for (uint32_t attempt = 4u; attempt >= 1u; attempt--) {
		uint8_t b[GF_LEN_DETECT] = { 0 };
		gf_put32(b, 0x200, attempt);
		rc = gf_send(f, GF_ENTRY_INVOKE, GF_CMD_DETECT,
			     b, sizeof(b), &res);
		if (!rc && res.status == GF_SUCCESS) {
			detected = true;
			break;
		}
		fprintf(stderr,
			"gf3626-qsee-worker: detect attempt %u/4 failed (rc=%d status=%u)\n",
			attempt, rc, res.status);
		if (attempt > 1u) {
			(void)gf_reset(f);
			usleep(5000);
		}
	}
	if (!detected)
		return -EIO;

	/* 3. 1001 INIT -> 1104 -> 1005 INIT_FINISHED -> 1017 SCREEN_ON */
	{
		uint8_t b[GF_LEN_INIT] = { 0 };
		rc = gf_step("init", gf_send(f, GF_ENTRY_INVOKE, GF_CMD_INIT,
					     b, sizeof(b), &res), &res);
		if (rc)
			return rc;
	}
	{
		uint8_t b[GF_LEN_1104] = { 0 };
		rc = gf_step("cmd_1104", gf_send(f, GF_ENTRY_INVOKE, GF_CMD_1104,
						 b, sizeof(b), &res), &res);
		if (rc)
			return rc;
	}
	{
		uint8_t b[GF_LEN_INIT_FINISHED] = { 0 };
		rc = gf_step("init_finished",
			     gf_send(f, GF_ENTRY_INVOKE, GF_CMD_INIT_FINISHED,
				     b, sizeof(b), &res), &res);
		if (rc)
			return rc;
	}
	(void)gf_op_screen_on(f);

	/* 4. Guard against a finger resting on the power button at cold boot. */
	if (gf_irq_level(f) > 0) {
		int64_t deadline = monotonic_ms() + GF_COLD_BOOT_RELEASE_MS;
		while (gf_irq_level(f) > 0) {
			int64_t now = monotonic_ms();
			if (now >= deadline) {
				fprintf(stderr,
					"gf3626-qsee-worker: cold boot finger still pressed after %d ms\n",
					GF_COLD_BOOT_RELEASE_MS);
				break;
			}
			int64_t rem = deadline - now;
			struct pollfd p = { .fd = f->fp_fd, .events = POLLIN };
			int wait = rem > 25 ? 25 : (int)rem;
			int r = poll(&p, 1, wait);
			if (r > 0 && (p.revents & POLLIN))
				gf_drain_irq(f);
			else if (r > 0 && (p.revents & (POLLERR | POLLNVAL)))
				break;
		}
	}

	/* 5. Two idle 1016 polls with the persistent capture buffer */
	for (int i = 0; i < 2; i++) {
		rc = gf_op_irq_capture(f, &res);
		if (gf_step("boot irq poll", rc, &res))
			return -EIO;
	}

	/* 6. Single 1014 SET_ACTIVE_GROUP */
	{
		uint8_t b[GF_LEN_SET_ACTIVE_GROUP] = { 0 };
		rc = gf_step("set_active_group",
			     gf_send(f, GF_ENTRY_INVOKE, GF_CMD_SET_ACTIVE_GROUP,
				     b, sizeof(b), &res), &res);
		if (rc)
			return rc;
	}

	f->booted = true;
	return 0;
}

static void gf_close_session(struct gf_ctx *f)
{
	/* Unloads goodixfp before tearing down listener 0x0a */
	if (f->qfd >= 0)
		close(f->qfd);
	f->qfd = -1;
	f->app = 0;
	f->booted = false;
	if (f->listening) {
		f->listening = false;
		struct timespec gap = { .tv_nsec = 20000000 };
		do {
			pthread_kill(f->listener, SIGUSR1);
			nanosleep(&gap, NULL);
		} while (pthread_tryjoin_np(f->listener, NULL) == EBUSY);
	}
	if (f->lfd >= 0)
		close(f->lfd);
	f->lfd = -1;
	gf3626_qsee_files_close(&f->files);
	if (f->files.dir >= 0)
		close(f->files.dir);
	f->files.dir = -1;
	gf_power_off(f);
	if (f->fp_fd >= 0)
		close(f->fp_fd);
	f->fp_fd = -1;
	if (f->cap_buf)
		explicit_bzero(f->cap_buf, GF_CAP_LEN);
	explicit_bzero(f->hmac_cache, sizeof(f->hmac_cache));
	f->hmac_cache_len = 0;
	free(f->req);
	free(f->rsp);
	free(f->cap_buf);
	f->req = f->rsp = f->cap_buf = NULL;
	f->cap_initialized = false;
}

static int gf_open_session(struct gf_ctx *f, const char *firmware)
{
	int rc = -ENOMEM;

	f->qfd = f->lfd = f->fp_fd = f->files.dir = -1;
	f->broken = f->booted = f->cap_initialized = false;
	f->req = calloc(1, GF_MILAN_HDR);
	f->rsp = calloc(1, GF_MILAN_HDR);
	f->cap_buf = calloc(1, GF_CAP_LEN);
	if (!f->req || !f->rsp || !f->cap_buf)
		goto fail;

	f->qfd = open(GF_QSEECOM_DEVICE, O_RDWR | O_CLOEXEC);
	f->fp_fd = open(GF_FP_DEVICE, O_RDWR | O_CLOEXEC);
	if (f->qfd < 0 || f->fp_fd < 0) {
		rc = -errno;
		goto fail;
	}
	rc = gf_listen(f);
	if (!rc)
		rc = gf_load(f, firmware);
	if (!rc)
		rc = gf_power_on(f);
	if (!rc)
		rc = gf_cold_boot(f);
	if (rc)
		goto fail;
	return 0;
fail:
	fprintf(stderr, "gf3626-qsee-worker: no session: %s\n", strerror(-rc));
	gf_close_session(f);
	return rc;
}

static int read_control_line(struct gf_ctx *f, char *line, size_t cap,
			     int timeout_ms)
{
	size_t used = 0;
	struct timespec start, now;

	if (clock_gettime(CLOCK_MONOTONIC, &start) < 0)
		return -EIO;

	while (used + 1 < cap) {
		if (worker_stopping)
			return -ECANCELED;
		if (f->resident)
			resident_notify("WATCHDOG=1");
		int wait = 500;
		if (timeout_ms >= 0) {
			if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
				return -EIO;
			long elapsed = (now.tv_sec - start.tv_sec) * 1000L +
				       (now.tv_nsec - start.tv_nsec) / 1000000L;
			if (elapsed >= timeout_ms)
				return -ETIMEDOUT;
			wait = (int)(timeout_ms - elapsed);
			if (wait > 500)
				wait = 500;
		}
		struct pollfd p = { .fd = f->ctrl_fd, .events = POLLIN };
		int r = poll(&p, 1, wait);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0)
			return -errno;
		if (!r)
			continue;
		if (p.revents & (POLLERR | POLLNVAL))
			return -EIO;
		char c;
		ssize_t n = read(f->ctrl_fd, &c, 1);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -ECANCELED;
		if (c == '\n') {
			line[used] = '\0';
			return 0;
		}
		if ((unsigned char)c < ' ' || (unsigned char)c > '~')
			return -EPROTO;
		line[used++] = c;
	}
	return -EOVERFLOW;
}

static int gf_authorize(struct gf_ctx *f, uint8_t hat[GF_HAT_SIZE])
{
	uint8_t pre[GF_LEN_PRE_ENROLL] = { 0 };
	struct gf_res res = { 0 };
	int rc = gf_step("pre_enroll",
			 gf_send(f, GF_ENTRY_INVOKE, GF_CMD_PRE_ENROLL,
				 pre, sizeof(pre), &res), &res);
	if (rc)
		return rc;
	uint64_t challenge = gf_get64(pre, 0x60);
	if (!challenge)
		challenge = gf_get64(pre, 0x20);
	if (!challenge)
		return -EPROTO;

	if (authorization_available())
		return worker_authorize(NULL, challenge, hat);

	if (fprintf(f->records, "UFW1 challenge %llu\n",
		    (unsigned long long)challenge) < 0 ||
	    fflush(f->records))
		return -EPIPE;
	char line[16];
	rc = read_control_line(f, line, sizeof(line), 30000);
	if (!rc && strcmp(line, "hat"))
		rc = -ENOKEY;
	size_t used = 0;
	int64_t deadline = monotonic_ms() + 30000;
	while (!rc && used < GF_HAT_SIZE) {
		if (worker_stopping) {
			rc = -ECANCELED;
			break;
		}
		if (f->resident)
			resident_notify("WATCHDOG=1");
		int64_t rem = deadline - monotonic_ms();
		if (rem <= 0) {
			rc = -ETIMEDOUT;
			break;
		}
		struct pollfd p = { .fd = f->ctrl_fd, .events = POLLIN };
		int r = poll(&p, 1, rem > 500 ? 500 : (int)rem);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0) {
			rc = -errno;
			break;
		}
		if (!r)
			continue;
		ssize_t n = read(f->ctrl_fd, hat + used, GF_HAT_SIZE - used);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			rc = -ENOKEY;
		else
			used += (size_t)n;
	}
	if (rc)
		explicit_bzero(hat, GF_HAT_SIZE);
	return rc;
}

static int do_enroll(struct gf_ctx *f)
{
	uint8_t hat[GF_HAT_SIZE] = { 0 };
	uint8_t ebuf[GF_LEN_ENROLL];
	struct gf_res res = { 0 };
	uint32_t fid = 0, accepted = 0, total = GF_ENROLL_TOTAL_EST;
	char cmd[64];
	int rc;

	rc = gf_authorize(f, hat);
	if (rc)
		return rc;

	bool latched = false;
	uint32_t last_step = UINT32_MAX;

	rc = gf_op_screen_on(f);
	if (rc)
		return rc;
	gf_milan_build_enroll(ebuf, 0u, hat);
	explicit_bzero(hat, sizeof(hat));
	rc = gf_step("enroll start",
		     gf_send(f, GF_ENTRY_INVOKE, GF_CMD_ENROLL,
			     ebuf, sizeof(ebuf), &res), &res);
	explicit_bzero(ebuf, sizeof(ebuf));
	if (rc || res.result != GF_SUCCESS)
		fprintf(stderr,
			"gf3626-qsee-worker: enroll start failed: status=%u result=%u\n",
			res.status, res.result);
	if (rc || res.result != GF_SUCCESS) {
		rc = rc ? rc : -EIO;
		goto post;
	}
	gf_drain_irq(f);
	gf_cap_clear_event(f);
	rc = emit_line(f, "UFW1 prepared");
	if (rc)
		goto cancel;

	for (unsigned round = 0; !rc && round < 100u; round++) {
		rc = read_control_line(f, cmd, sizeof(cmd), 120000);
		if (rc || strcmp(cmd, "capture")) {
			rc = rc ? rc : -EPROTO;
			break;
		}
		uint32_t code = 3u, remaining = total > accepted ? total - accepted : 1u;
		bool completed = false, saw_touch = false, press_accepted = false;
		int64_t touch_deadline = 0;

		while (!worker_stopping && !completed) {
			if (saw_touch && touch_deadline &&
			    monotonic_ms() >= touch_deadline) {
				if (press_accepted) {
					code = 0u;
					accepted++;
					remaining = total > accepted ?
						    total - accepted : 1u;
				} else {
					code = 3u;
				}
				break;
			}
			if (f->resident)
				resident_notify("WATCHDOG=1");
			struct pollfd p[2] = {
				{ .fd = f->ctrl_fd, .events = POLLIN },
				{ .fd = f->fp_fd, .events = POLLIN },
			};
			int r = poll(p, 2, latched ? 120 : 500);
			if (r < 0 && errno == EINTR)
				continue;
			if (r < 0) {
				rc = -errno;
				break;
			}
			if (p[0].revents) {
				rc = -ECANCELED;
				break;
			}
			if (p[1].revents & (POLLERR | POLLNVAL)) {
				rc = -EIO;
				break;
			}
			bool got_irq = (p[1].revents & POLLIN) != 0;
			if (got_irq)
				gf_drain_irq(f);
			if (!latched && !got_irq && gf_irq_level(f) <= 0)
				continue;

			if (gf_op_irq_capture(f, &res)) {
				rc = -EIO;
				break;
			}
			uint32_t irq = gf_get32(f->cap_buf, GF_CTX_IRQ_TYPE);
			uint32_t op = gf_get32(f->cap_buf, GF_CTX_OP);
			uint32_t mode = gf_get32(f->cap_buf, GF_CTX_MODE);
			uint32_t step = gf_get32(f->cap_buf, GF_CTX_STEP);
			if ((irq & GF_IRQ_FINGER_DOWN) || saw_touch)
				latched = true;
			if ((irq & GF_IRQ_FINGER_DOWN) ||
			    (!saw_touch && step >= 2u && step != last_step &&
			     res.status == GF_SUCCESS && res.result == GF_SUCCESS)) {
				saw_touch = true;
				latched = true;
				if (!touch_deadline)
					touch_deadline = monotonic_ms() + 15000;
			}
			last_step = step;
			if (op == GF_OP_COMPLETED && mode == 2u &&
			    res.status == GF_SUCCESS) {
				uint32_t ev_fid = gf_get32(f->cap_buf, GF_EV_FID_OFF);
				if (ev_fid != 0u) {
					fid = ev_fid;
					code = 0u;
					remaining = 0u;
					completed = true;
					break;
				}
			}
			if (saw_touch && !(irq & GF_IRQ_FINGER_UP) &&
			    res.status == GF_SUCCESS && res.result == GF_SUCCESS)
				press_accepted = true;
			if (saw_touch && (irq & GF_IRQ_FINGER_UP)) {
				if (press_accepted ||
				    (res.status == GF_SUCCESS &&
				     res.result == GF_SUCCESS)) {
					code = 0u;
					accepted++;
					remaining = total > accepted ?
						    total - accepted : 1u;
				} else {
					code = 3u;
				}
				break;
			}
		}
		if (!rc && worker_stopping && !completed)
			rc = -ECANCELED;
		if (rc)
			break;
		rc = emit_line(f, "UFW1 captured");
		if (rc)
			break;
		if (fprintf(f->records, "UFW1 sample %u %u %u %u\n",
			    code, remaining, completed ? fid : 0u, total) < 0 ||
		    fflush(f->records)) {
			rc = -EPIPE;
			break;
		}
		rc = read_control_line(f, cmd, sizeof(cmd), 10000);
		if (rc || strcmp(cmd, "finish")) {
			rc = rc ? rc : -EPROTO;
			break;
		}
		if (completed) {
			uint8_t sbuf[GF_LEN_SAVE];
			gf_milan_build_save(sbuf, 0u, fid);
			/* Ignore rsp+0x50: only status==0 && result==0 proves save. */
			int sr = gf_send(f, GF_ENTRY_INVOKE, GF_CMD_SAVE,
					 sbuf, sizeof(sbuf), &res);
			if (gf_step("save", sr, &res) || res.result != GF_SUCCESS) {
				rc = -EIO;
				break;
			}
			gf_fid_add(f, fid);
			break;
		}
		rc = emit_line(f, "UFW1 idle");
	}
cancel:
	if (rc || !fid)
		(void)gf_op_cancel(f);
post:
	{
		uint8_t pbuf[GF_LEN_POST_ENROLL] = { 0 };
		struct gf_res pres = { 0 };
		(void)gf_send(f, GF_ENTRY_INVOKE, GF_CMD_POST_ENROLL,
			      pbuf, sizeof(pbuf), &pres);
	}
	if (!rc && !fid)
		rc = -ECANCELED;
	if (!rc)
		rc = emit_line(f, "UFW1 cleaned");
	if (!rc && (fprintf(f->records, "UFF1 result 0 %u\n", fid) < 0 ||
		    fflush(f->records)))
		rc = -EPIPE;
	return rc;
}

static int gf_verify_suspend_cycle(struct gf_ctx *f)
{
	char cmd[64];
	(void)gf_op_cancel(f);
	gf_drain_irq(f);
	int rc = emit_line(f, "UFW1 suspended");
	if (rc)
		return rc;
	for (;;) {
		rc = read_control_line(f, cmd, sizeof(cmd), -1);
		if (rc)
			return rc;
		if (!strcmp(cmd, "resume"))
			break;
	}
	return emit_line(f, "UFW1 resumed");
}

static int gf_verify_wait_release(struct gf_ctx *f, int timeout_ms,
				  bool *timed_out)
{
	*timed_out = false;
	int64_t deadline = monotonic_ms() + timeout_ms;
	while (!worker_stopping) {
		if (gf_irq_level(f) <= 0) {
			gf_drain_irq(f);
			f->need_finger_up = false;
			return 0;
		}
		int64_t now = monotonic_ms();
		if (now >= deadline) {
			*timed_out = true;
			return 0;
		}
		if (f->resident)
			resident_notify("WATCHDOG=1");
		int64_t rem = deadline - now;
		int wait = rem > 50 ? 50 : (int)rem;
		struct pollfd p[2] = {
			{ .fd = f->ctrl_fd, .events = POLLIN },
			{ .fd = f->fp_fd, .events = POLLIN },
		};
		int r = poll(p, 2, wait);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0)
			return -errno;
		if (p[0].revents) {
			char cmd[64];
			int cr = read_control_line(f, cmd, sizeof(cmd), 100);
			if (cr)
				return cr;
			if (!strcmp(cmd, "suspend")) {
				int sr = gf_verify_suspend_cycle(f);
				if (sr)
					return sr;
				continue;
			}
			return -EPROTO;
		}
		if (p[1].revents & (POLLERR | POLLNVAL))
			return -EIO;
		if (p[1].revents & POLLIN)
			gf_drain_irq(f);
	}
	return -ECANCELED;
}

static int gf_verify_arm(struct gf_ctx *f)
{
	struct gf_res res = { 0 };
	int rc = gf_op_screen_on(f);
	if (rc)
		return rc;
	gf_drain_irq(f);
	gf_cap_clear_event(f);
	/* Stock/reference baseline 1016 poll before arming 1010. */
	rc = gf_op_irq_capture(f, &res);
	if (rc)
		return rc;
	if (res.status != GF_SUCCESS)
		fprintf(stderr,
			"gf3626-qsee-worker: verify baseline irq poll status=%u result=%u\n",
			res.status, res.result);
	rc = gf_op_authenticate(f, 0u);
	if (rc)
		return rc;
	gf_drain_irq(f);
	gf_cap_clear_event(f);
	return 0;
}

static bool gf_verify_retry_cap(uint32_t *retry_frames,
				const char **exit_reason)
{
	(*retry_frames)++;
	if (*retry_frames < GF_VERIFY_MAX_RETRY_FRAMES)
		return false;
	*exit_reason = "retry-frame-cap";
	return true;
}

static int do_verify(struct gf_ctx *f)
{
	uint32_t code = 1u, matched_fid = 0u;
	uint32_t retry_frames = 0u, preprocess_retries = 0u;
	uint32_t preprocess_session_retries = 0u;
	bool captured = false, touch_down = false, helper_capturing = false;
	bool timeout_exit = false;
	const char *exit_reason = NULL;
	bool debug = gf_verify_debug_enabled();
	int64_t burst_until = 0, tail_deadline = 0, next_poll = 0;
	struct gf_verify_diag diag = { 0 };
	char cmd[64];
	int rc;

	if (f->need_finger_up || gf_irq_level(f) > 0) {
		bool timed_out = false;
		rc = gf_verify_wait_release(f, GF_VERIFY_FINGER_UP_TIMEOUT_MS,
					    &timed_out);
		if (rc)
			return rc;
		if (timed_out) {
			diag.ms = monotonic_ms();
			diag.touch_down = 1;
			diag.n_fids = f->n_fids;
			gf_verify_diag("finger-up-timeout", &diag);
		}
	}

	rc = gf_verify_arm(f);
	if (rc)
		return rc;
	rc = emit_line(f, "UFW1 standby");
	if (rc)
		goto cancel;

	while (!worker_stopping && !rc) {
		int64_t now = monotonic_ms();
		if (!touch_down && tail_deadline && now >= tail_deadline) {
			/* Case A: too-short/retryable press, leave Denial armed. */
			code = 3u;
			matched_fid = 0u;
			timeout_exit = true;
			exit_reason = "finger-up-tail-timeout";
			break;
		}
		if (f->resident)
			resident_notify("WATCHDOG=1");

		bool active_hint = touch_down || helper_capturing || tail_deadline ||
				   burst_until > now;
		int wait_ms;
		if (active_hint) {
			if (next_poll <= now) {
				wait_ms = 0;
			} else {
				int64_t rem = next_poll - now;
				wait_ms = rem > 1000 ? 1000 : (int)rem;
			}
		} else {
			/* Event-driven idle; slow tick only for the service watchdog. */
			wait_ms = 1000;
		}
		struct pollfd p[2] = {
			{ .fd = f->ctrl_fd, .events = POLLIN },
			{ .fd = f->fp_fd, .events = POLLIN },
		};
		int r = poll(p, 2, wait_ms);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0) {
			rc = -errno;
			break;
		}
		if (p[0].revents) {
			int cr = read_control_line(f, cmd, sizeof(cmd), 100);
			if (cr < 0) {
				rc = -ECANCELED;
				break;
			}
			if (!strcmp(cmd, "suspend")) {
				if (touch_down || helper_capturing) {
					rc = emit_line(f, "UFW1 suspend-busy");
					continue;
				}
				rc = gf_verify_suspend_cycle(f);
				if (rc)
					break;
				tail_deadline = 0;
				burst_until = 0;
				next_poll = 0;
				rc = gf_verify_arm(f);
				if (rc)
					break;
				continue;
			}
			rc = -ECANCELED;
			break;
		}
		if (p[1].revents & (POLLERR | POLLNVAL)) {
			rc = -EIO;
			break;
		}
		bool irq_event = false;
		if (p[1].revents & POLLIN) {
			gf_drain_irq(f);
			irq_event = true;
		}
		now = monotonic_ms();
		if (irq_event) {
			burst_until = now + GF_VERIFY_BURST_TAIL_MS;
			if (!active_hint)
				next_poll = now;
		}
		int level = gf_irq_level(f);
		if (level > 0) {
			burst_until = now + GF_VERIFY_BURST_TAIL_MS;
			if (!active_hint)
				next_poll = now;
		}
		bool active = touch_down || helper_capturing || tail_deadline ||
			      burst_until > now || level > 0;
		if (!active) {
			next_poll = 0;
			continue;
		}
		if (next_poll > now)
			continue;
		next_poll = now + GF_VERIFY_ACTIVE_POLL_MS;

		struct gf_res res = { 0 };
		if (gf_op_irq_capture(f, &res)) {
			rc = -EIO;
			break;
		}
		now = monotonic_ms();
		uint32_t irq = gf_get32(f->cap_buf, GF_CTX_IRQ_TYPE);
		uint32_t op = gf_get32(f->cap_buf, GF_CTX_OP);
		uint32_t mode = gf_get32(f->cap_buf, GF_CTX_MODE);
		uint32_t step = gf_get32(f->cap_buf, GF_CTX_STEP);
		uint32_t ev_fid = gf_get32(f->cap_buf, GF_EV_FID_OFF);
		uint32_t fid = (op == GF_OP_COMPLETED) ? ev_fid : 0u;
		bool matched = (op == GF_OP_COMPLETED &&
				res.status == GF_SUCCESS &&
				res.result == GF_SUCCESS &&
				fid && gf_fid_known(f, fid));

		if (irq & (GF_IRQ_FINGER_DOWN | GF_IRQ_FINGER_UP))
			burst_until = now + GF_VERIFY_BURST_TAIL_MS;
		if (irq & GF_IRQ_FINGER_DOWN)
			tail_deadline = 0;

		if (((irq & GF_IRQ_FINGER_DOWN) && !touch_down) ||
		    (op == GF_OP_COMPLETED && !helper_capturing)) {
			touch_down = true;
			tail_deadline = 0;
			if (!helper_capturing) {
				rc = emit_line(f, "UFW1 down");
				while (!rc && !helper_capturing) {
					rc = read_control_line(f, cmd, sizeof(cmd), 15000);
					if (rc)
						break;
					if (!strcmp(cmd, "capture"))
						helper_capturing = true;
					else if (!strcmp(cmd, "suspend"))
						rc = emit_line(f, "UFW1 suspend-busy");
					else
						rc = -EPROTO;
				}
				if (rc)
					break;
			}
			if (!captured) {
				rc = emit_line(f, "UFW1 captured");
				if (rc)
					break;
				captured = true;
			}
		}

		if (irq & GF_IRQ_FINGER_UP) {
			touch_down = false;
			retry_frames = 0u;
			preprocess_retries = 0u;
			if (gf_irq_level(f) <= 0)
				f->need_finger_up = false;
			if (helper_capturing && !tail_deadline)
				tail_deadline = now + GF_VERIFY_UP_TAIL_MS;
		}

		diag.status = res.status;
		diag.result = res.result;
		diag.irq = irq;
		diag.op = op;
		diag.mode = mode;
		diag.step = step;
		diag.fid = ev_fid;
		diag.fid_known = gf_fid_known(f, ev_fid) ? 1 : 0;
		diag.retry_frames = retry_frames;
		diag.preprocess_retries = preprocess_retries;
		diag.touch_down = touch_down ? 1 : 0;
		diag.n_fids = f->n_fids;
		diag.ms = now;
		if (debug)
			gf_verify_diag("poll", &diag);

		if (op == GF_OP_COMPLETED &&
		    (touch_down || helper_capturing ||
		     (irq & GF_IRQ_FINGER_DOWN) || ev_fid != 0u)) {
			if (matched) {
				code = 0u;
				matched_fid = fid;
				exit_reason = "match";
				break;
			}
			if (res.result != GF_AUTH_RETRY &&
			    !gf_retryable_acquisition(res.result)) {
				/* Genuine completed mismatch, or fail-closed unknown. */
				code = 1u;
				matched_fid = 0u;
				exit_reason = "completed-mismatch";
				break;
			}
		}

		/*
		 * The TA emits one retry status for a press, then result=0
		 * frames while the finger stays down. Count those held frames
		 * too so a sustained wrong-finger press reaches the cap, while
		 * an early FINGER_UP still resets the count and exits code=3.
		 */
		if (touch_down && retry_frames > 0u &&
		    res.result == GF_SUCCESS && op != GF_OP_COMPLETED &&
		    ev_fid == 0u) {
			if (gf_verify_retry_cap(&retry_frames, &exit_reason)) {
				code = 1u;
				matched_fid = 0u;
				break;
			}
		}

		if (res.result == GF_AUTH_RETRY) {
			if (gf_verify_retry_cap(&retry_frames, &exit_reason)) {
				code = 1u;
				matched_fid = 0u;
				break;
			}
			continue;
		}

		if (res.result == GF_ERR_PREPROCESS) {
			bool finger_still_down =
				touch_down && !(irq & GF_IRQ_FINGER_UP) &&
				(((irq & GF_IRQ_FINGER_DOWN) != 0) ||
				 gf_irq_level(f) > 0);
			if (finger_still_down &&
			    preprocess_retries < GF_VERIFY_MAX_PREPROCESS_RETRIES &&
			    preprocess_session_retries <
				    GF_VERIFY_MAX_PREPROCESS_SESSION) {
				preprocess_retries++;
				preprocess_session_retries++;
				int pr = gf_op_cancel(f);
				struct gf_res rr = { 0 };
				if (!pr)
					pr = gf_op_irq_capture(f, &rr);
				if (!pr)
					pr = gf_op_authenticate(f, 0u);
				diag.ms = monotonic_ms();
				diag.preprocess_retries = preprocess_retries;
				diag.retry_frames = retry_frames;
				diag.touch_down = touch_down ? 1 : 0;
				diag.n_fids = f->n_fids;
				gf_verify_diag("1009-recovery", &diag);
				if (pr) {
					rc = pr;
					break;
				}
				next_poll = monotonic_ms() + GF_VERIFY_ACTIVE_POLL_MS;
				continue;
			}
			if (gf_verify_retry_cap(&retry_frames, &exit_reason)) {
				code = 1u;
				matched_fid = 0u;
				break;
			}
			continue;
		}

		if (gf_retryable_acquisition(res.result)) {
			if (gf_verify_retry_cap(&retry_frames, &exit_reason)) {
				code = 1u;
				matched_fid = 0u;
				break;
			}
			continue;
		}

		if (res.result == GF_ERR_NOT_MATCH) {
			code = 1u;
			matched_fid = 0u;
			exit_reason = "not-match";
			break;
		}

		if (res.result != GF_SUCCESS) {
			code = 1u;
			matched_fid = 0u;
			exit_reason = "status-mismatch";
			break;
		}
	}

	if (!rc && worker_stopping)
		rc = -ECANCELED;
	if (!rc && code != 0u) {
		if (touch_down || gf_irq_level(f) > 0)
			f->need_finger_up = true;
		else
			f->need_finger_up = false;
	}
	if (!rc && (code == 1u || timeout_exit)) {
		diag.ms = monotonic_ms();
		diag.retry_frames = retry_frames;
		diag.preprocess_retries = preprocess_retries;
		diag.touch_down = touch_down ? 1 : 0;
		diag.n_fids = f->n_fids;
		gf_verify_diag(exit_reason ? exit_reason : "exit", &diag);
	}

	if (!rc && !helper_capturing)
		rc = -ECANCELED;
	if (!rc) {
		if (!captured)
			rc = emit_line(f, "UFW1 captured");
		if (!rc && (fprintf(f->records, "UFW1 sample %u 0 %u 0\n",
				    code, matched_fid) < 0 ||
			    fflush(f->records)))
			rc = -EPIPE;
		if (!rc)
			rc = read_control_line(f, cmd, sizeof(cmd), 10000);
		if (!rc && strcmp(cmd, "finish"))
			rc = -EPROTO;
	}
cancel:
	(void)gf_op_cancel(f);
	if (!rc)
		rc = emit_line(f, "UFW1 cleaned");
	if (!rc && (fprintf(f->records, "UFF1 result %u %u\n",
			    code, matched_fid) < 0 ||
		    fflush(f->records)))
		rc = -EPIPE;
	return rc;
}

static int gf_operate(struct gf_ctx *f, const char *op, uint32_t id)
{
	int rc = 0;

	if (!strcmp(op, "probe") || !strcmp(op, "open")) {
		/* Cold boot already ran DETECT/INIT/1104/INIT_FINISHED/SAG. */
		rc = 0;
	} else if (!strcmp(op, "list")) {
		uint32_t ta_fids[GF_MAX_FINGERS] = { 0 };
		uint32_t count = 0;
		bool present = false;
		rc = gf_op_enumerate(f, ta_fids, &count, &present);
		if (!rc) {
			const uint32_t *src = present ? ta_fids : f->fids;
			uint32_t n = present ? count : f->n_fids;
			for (uint32_t i = 0; i < n; i++) {
				if (fprintf(f->records, "UFF1 item %u\n", src[i]) < 0) {
					rc = -EPIPE;
					break;
				}
			}
		}
	} else if (!strcmp(op, "delete")) {
		uint8_t rbuf[GF_LEN_REMOVE];
		struct gf_res res = { 0 };
		/* Strictly refuse fid == 0 (wipes entire group). */
		if (!gf_milan_build_remove(rbuf, 0u, id))
			return -EINVAL;
		rc = gf_step("remove",
			     gf_send(f, GF_ENTRY_INVOKE, GF_CMD_REMOVE,
				     rbuf, sizeof(rbuf), &res), &res);
		if (!rc) {
			gf_fid_remove(f, id);
			uint32_t dummy[GF_MAX_FINGERS], cnt = 0;
			(void)gf_op_enumerate(f, dummy, &cnt, NULL);
		}
	} else if (!strcmp(op, "enroll")) {
		return do_enroll(f);
	} else if (!strcmp(op, "verify")) {
		return do_verify(f);
	} else {
		fprintf(stderr, "gf3626-qsee-worker: unknown operation '%s'\n", op);
		return -EINVAL;
	}
	return rc ? rc : emit_line(f, "UFF1 result 0 0");
}

static bool runtime_private(void)
{
	struct stat d;
	return !lstat(GF_RUNTIME_DIR, &d) && S_ISDIR(d.st_mode) &&
	       !d.st_uid && !(d.st_mode & 077);
}

static int resident_write(int fd, const void *data, size_t size)
{
	const uint8_t *p = data;
	while (size) {
		ssize_t n = send(fd, p, size, MSG_NOSIGNAL);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -EPIPE;
		p += (size_t)n;
		size -= (size_t)n;
	}
	return 0;
}

static int parse_template_id(const char *s, uint32_t *id_out)
{
	if (!s || s[0] < '0' || s[0] > '9')
		return -EINVAL;
	errno = 0;
	char *end = NULL;
	unsigned long v = strtoul(s, &end, 10);
	if (errno || !end || *end || !v || v > UINT32_MAX)
		return -EINVAL;
	*id_out = (uint32_t)v;
	return 0;
}

static int resident_parse_request(const char *line, char op_out[16],
				  uint32_t *id_out)
{
	*id_out = 0;
	if (strncmp(line, "UFFC1 ", 6))
		return -EPROTO;
	const char *p = line + 6;
	const char *sp = strchr(p, ' ');
	size_t olen = sp ? (size_t)(sp - p) : strlen(p);
	if (!olen || olen >= 16)
		return -EPROTO;
	memcpy(op_out, p, olen);
	op_out[olen] = '\0';
	if (sp) {
		if (strcmp(op_out, "delete") || parse_template_id(sp + 1, id_out))
			return -EPROTO;
	}
	return 0;
}

static int resident_serve(const char *firmware_path)
{
	if (!runtime_private()) {
		fprintf(stderr,
			"gf3626-qsee-worker: %s is missing or not root-only\n",
			GF_RUNTIME_DIR);
		return 1;
	}

	int64_t t0 = monotonic_ms();
	struct gf_ctx f = {
		.qfd = -1,
		.lfd = -1,
		.fp_fd = -1,
		.ctrl_fd = -1,
		.resident = true,
	};

	if (gf_open_session(&f, firmware_path) < 0)
		return 1;

	int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (listener < 0) {
		gf_close_session(&f);
		return 1;
	}

	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	memcpy(addr.sun_path, GF_SOCKET_PATH, sizeof(GF_SOCKET_PATH));
	struct stat owned;
	bool bound = false;
	int ret = 1;

	unlink(GF_SOCKET_PATH);
	if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) ||
	    lstat(GF_SOCKET_PATH, &owned))
		goto done;
	bound = true;
	if (chmod(GF_SOCKET_PATH, 0600) || listen(listener, 4))
		goto done;

	fprintf(stderr, "Goodix GF3626 QSEE resident session ready after %lld ms\n",
		(long long)(monotonic_ms() - t0));
	resident_notify("READY=1\nSTATUS=Holding the GF3626 QSEE session");

	while (!worker_stopping) {
		resident_notify("WATCHDOG=1");
		struct pollfd p = { .fd = listener, .events = POLLIN };
		int ready = poll(&p, 1, 1000);
		if (ready < 0 && errno == EINTR)
			continue;
		if (ready < 0 || (p.revents & (POLLERR | POLLHUP | POLLNVAL)))
			goto done;
		if (!ready)
			continue;

		int client = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
		if (client < 0) {
			if (errno == EINTR)
				continue;
			goto done;
		}
		struct ucred peer;
		socklen_t psz = sizeof(peer);
		if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &peer, &psz) ||
		    psz != sizeof(peer) || peer.uid) {
			close(client);
			continue;
		}

		f.ctrl_fd = client;
		char line[80];
		char op[16];
		uint32_t id = 0;
		if (read_control_line(&f, line, sizeof(line), 2000) ||
		    resident_parse_request(line, op, &id)) {
			close(client);
			f.ctrl_fd = -1;
			continue;
		}
		int dup_fd = dup(client);
		if (dup_fd < 0) {
			close(client);
			f.ctrl_fd = -1;
			continue;
		}
		FILE *records = fdopen(dup_fd, "w");
		if (!records) {
			close(dup_fd);
			close(client);
			f.ctrl_fd = -1;
			continue;
		}
		f.records = records;
		(void)gf_operate(&f, op, id);
		fclose(records);
		f.records = NULL;
		close(client);
		f.ctrl_fd = -1;
		if (f.broken) {
			fprintf(stderr, "gf3626-qsee-worker: session broken, reopening\n");
			gf_close_session(&f);
			if (gf_open_session(&f, firmware_path) < 0) {
				fprintf(stderr, "gf3626-qsee-worker: reopen failed, exiting\n");
				goto done;
			}
		}
	}
	ret = 0;

done:
	close(listener);
	if (bound) {
		struct stat cur;
		if (!lstat(GF_SOCKET_PATH, &cur) && cur.st_dev == owned.st_dev &&
		    cur.st_ino == owned.st_ino)
			unlink(GF_SOCKET_PATH);
	}
	gf_close_session(&f);
	return ret;
}

static int resident_connect(void)
{
	struct stat node, self, server;
	if (!runtime_private() || lstat(GF_SOCKET_PATH, &node) ||
	    !S_ISSOCK(node.st_mode) || node.st_uid || (node.st_mode & 077))
		return -1;
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	memcpy(addr.sun_path, GF_SOCKET_PATH, sizeof(GF_SOCKET_PATH));
	struct ucred peer;
	socklen_t psz = sizeof(peer);
	char exe[80];
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) ||
	    getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &psz) ||
	    psz != sizeof(peer) || peer.uid || peer.pid <= 1)
		goto fail;
	snprintf(exe, sizeof(exe), "/proc/%d/exe", peer.pid);
	if (stat("/proc/self/exe", &self) || stat(exe, &server) ||
	    self.st_dev != server.st_dev || self.st_ino != server.st_ino)
		goto fail;
	return fd;
fail:
	close(fd);
	return -1;
}

static int resident_client(int fd, const char *op, const char *id_str,
			   FILE *records)
{
	char req[80];
	int ret = 1;
	int n = snprintf(req, sizeof(req), "UFFC1 %s%s%s\n", op,
			 id_str ? " " : "", id_str ? id_str : "");
	if (n <= 0 || n >= (int)sizeof(req) || resident_write(fd, req, (size_t)n))
		goto done;

	char received[16385] = { 0 };
	size_t total = 0;
	bool cancelled = false;
	bool interactive = !strcmp(op, "verify") || !strcmp(op, "enroll");
	int64_t deadline = INT64_MAX;

	for (;;) {
		if (worker_stopping && !cancelled) {
			shutdown(fd, SHUT_WR);
			cancelled = true;
			deadline = monotonic_ms() + 15000;
		}
		if (monotonic_ms() >= deadline)
			break;
		struct pollfd p[2] = {
			{ .fd = fd, .events = POLLIN },
			{ .fd = cancelled || !interactive ? -1 : STDIN_FILENO,
			  .events = POLLIN },
		};
		int ready = poll(p, 2, 100);
		if (ready < 0 && errno == EINTR)
			continue;
		if (ready < 0 || (p[0].revents & (POLLERR | POLLNVAL)))
			break;
		if (p[0].revents & (POLLIN | POLLHUP)) {
			char buf[1024];
			ssize_t cnt = read(fd, buf, sizeof(buf));
			if (cnt == 0) {
				if (!cancelled && (!strncmp(received, "UFF1 result ", 12) ||
						   strstr(received, "\nUFF1 result ")))
					ret = 0;
				break;
			}
			if (cnt < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			if ((size_t)cnt > sizeof(received) - 1 - total)
				break;
			memcpy(received + total, buf, (size_t)cnt);
			total += (size_t)cnt;
			if (fwrite(buf, 1, (size_t)cnt, records) != (size_t)cnt ||
			    fflush(records))
				break;
		}
		if (p[1].revents & (POLLIN | POLLHUP)) {
			uint8_t buf[256];
			ssize_t cnt = read(STDIN_FILENO, buf, sizeof(buf));
			if (cnt < 0 && errno == EINTR)
				continue;
			if (cnt <= 0) {
				shutdown(fd, SHUT_WR);
				cancelled = true;
				deadline = monotonic_ms() + 15000;
			} else {
				int failed = resident_write(fd, buf, (size_t)cnt);
				explicit_bzero(buf, sizeof(buf));
				if (failed)
					break;
			}
		}
	}
done:
	shutdown(fd, SHUT_RDWR);
	close(fd);
	return ret;
}

int main(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr,
			"usage: gf3626-qsee-worker <probe|open|list|delete|enroll|verify|serve> <app.mdt|-> [id]\n");
		return 1;
	}
	const char *op = argv[1];
	const char *firmware = argv[2];
	const struct rlimit none = { 0, 0 };
	(void)prctl(PR_SET_DUMPABLE, 0);
	(void)setrlimit(RLIMIT_CORE, &none);

	struct sigaction sa = { 0 };
	sa.sa_handler = on_signal;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	sa.sa_handler = on_wake;
	sigaction(SIGUSR1, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	if (!strcmp(op, "serve"))
		return resident_serve(firmware);

	int rec_fd = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 4);
	if (rec_fd < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0)
		return 2;
	FILE *records = fdopen(rec_fd, "w");
	if (!records) {
		close(rec_fd);
		return 2;
	}

	int resident = resident_connect();
	if (resident >= 0) {
		const char *id_str = (!strcmp(op, "delete") && argc >= 4) ?
				     argv[3] : NULL;
		int status = resident_client(resident, op, id_str, records);
		if (fclose(records))
			status = 1;
		return status ? 1 : 0;
	}

	struct gf_ctx f = {
		.qfd = -1,
		.lfd = -1,
		.fp_fd = -1,
		.ctrl_fd = STDIN_FILENO,
		.records = records,
	};

	int rc = gf_open_session(&f, firmware);
	if (!rc) {
		uint32_t id = 0;
		if (!strcmp(op, "delete") &&
		    (argc < 4 || parse_template_id(argv[3], &id)))
			rc = -EINVAL;
		if (!rc)
			rc = gf_operate(&f, op, id);
		gf_close_session(&f);
	}
	if (fclose(records))
		rc = -EPIPE;

	return rc ? 1 : 0;
}
