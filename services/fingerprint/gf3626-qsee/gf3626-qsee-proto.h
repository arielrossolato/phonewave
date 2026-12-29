/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Milan command framing and strict allowlist for the Realme 6 Pro (RMX2061)
 * Goodix GF3626 QSEE trusted application (goodixfp).
 *
 * All offsets are verified against goodixqsee_transport.c and
 * references/fingerprint/fingerprint.md. Commands 1079 (template dump), 1080
 * (algo/state debug dump) and 1018 (screen-off) are deliberately omitted. */
#ifndef GF3626_QSEE_PROTO_H
#define GF3626_QSEE_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define GF_MILAN_HDR		64u
#define GF_CAP_LEN		0x4ffa0u
#define GF_HAT_SIZE		69u
#define GF_MAX_FINGERS		5u

/* TA status / result codes (numeric IDs match gf3626/gf3626-packets.h) */
#define GF_SUCCESS		0u
#define GF_TA_DEAD		1049u
#define GF_TA_REFUSED		0xFFFFFFFFu
#define GF_ERR_NOT_MATCH	1006u
#define GF_ERR_PREPROCESS	1009u
#define GF_ERR_ACQUIRED_PARTIAL	1011u
#define GF_ERR_ACQUIRED_IMAGER_DIRTY 1012u
#define GF_ERR_DUPLICATE	1013u
#define GF_ERR_DUPLICATE_AREA	1045u
#define GF_ERR_INVALID_FINGER_PRESS 1052u
#define GF_ALREADY_DETECT	1062u
#define GF_AUTH_RETRY		1064u
#define GF_ERR_FINGER_NOT_LEAVE	1065u
#define GF_ERR_TOO_FAST		1094u
#define GF_ERR_ALGO_DIRTY_FINGER 1101u
#define GF_ERR_PREPROCESS_RETRY	1102u
#define GF_ERR_CRC_RETRY	1103u
#define GF_ERR_ALGO_PALM_DETECT	1110u
#define GF_ERR_TOO_SLOW		1117u
#define GF_ERR_ALGO_FAKE	1119u

/* Milan header entry types (+0x0c) */
#define GF_ENTRY_INVOKE		1u
#define GF_ENTRY_USER_CMD	2u

/* Allowed wire command IDs */
#define GF_HMAC_KEY_RELAY	109u	/* entry 2 (0x6d) */
#define GF_CMD_DETECT		1000u
#define GF_CMD_INIT		1001u
#define GF_CMD_INIT_FINISHED	1005u
#define GF_CMD_PRE_ENROLL	1006u
#define GF_CMD_ENROLL		1007u
#define GF_CMD_POST_ENROLL	1008u
#define GF_CMD_CANCEL		1009u
#define GF_CMD_AUTHENTICATE	1010u
#define GF_CMD_SAVE		1012u
#define GF_CMD_REMOVE		1013u
#define GF_CMD_SET_ACTIVE_GROUP	1014u
#define GF_CMD_ENUMERATE	1015u
#define GF_CMD_IRQ		1016u
#define GF_CMD_SCREEN_ON	1017u
#define GF_CMD_ARM_KEY_MODE	1101u
#define GF_CMD_1104		1104u

/* Request body lengths */
#define GF_LEN_HMAC_RELAY	0x100u
#define GF_LEN_HMAC_STAGE	0x120u
#define GF_LEN_DETECT		0x208u
#define GF_LEN_INIT		0x158u
#define GF_LEN_1104		0x74u
#define GF_LEN_INIT_FINISHED	0x64u
#define GF_LEN_SCREEN_ON	0x64u
#define GF_LEN_SET_ACTIVE_GROUP	0x64u
#define GF_LEN_ENUMERATE	0xb4u
#define GF_LEN_AUTH		0x78u
#define GF_LEN_ARM_KEY_MODE	0x60u
#define GF_LEN_CANCEL		0x64u
#define GF_LEN_PRE_ENROLL	0x68u
#define GF_LEN_ENROLL		0xb0u
#define GF_LEN_SAVE		0x6cu
#define GF_LEN_POST_ENROLL	0x60u
#define GF_LEN_REMOVE		0xbcu

/* IRQ capture context offsets (0x4ffa0 persistent body) */
#define GF_CTX_IRQ_TYPE		0x60u
#define GF_CTX_OP		0x64u
#define GF_CTX_MODE		0x68u
#define GF_EV_FID_OFF		0x4fcc4u
#define GF_CAP_CFG_ZERO		0x4fd4cu
#define GF_CAP_CFG_FLAG		0x4fd65u
#define GF_CAP_CFG_VAL		0x4fd94u
#define GF_CTX_DONE_FLAG	0x4ff98u
#define GF_CTX_STEP		0x4ff9cu
#define GF_OP_COMPLETED		52u

/* Request/response IRQ bits */
#define GF_IRQ_FINGER_DOWN	0x2u
#define GF_IRQ_FINGER_UP	0x4u

static inline void gf_put32(uint8_t *p, size_t off, uint32_t v)
{
	memcpy(p + off, &v, sizeof(v));
}

static inline uint32_t gf_get32(const uint8_t *p, size_t off)
{
	uint32_t v;
	memcpy(&v, p + off, sizeof(v));
	return v;
}

static inline void gf_put64(uint8_t *p, size_t off, uint64_t v)
{
	memcpy(p + off, &v, sizeof(v));
}

static inline uint64_t gf_get64(const uint8_t *p, size_t off)
{
	uint64_t v;
	memcpy(&v, p + off, sizeof(v));
	return v;
}

/* Retryable TA acquisition/preprocess codes (gf_is_retryable_status in
 * gf3626-packets.h). 1006 is GF_ERROR_NOT_MATCH and 1064 is per-frame
 * MATCH_FAIL_AND_RETRY, so both are handled separately by the worker. */
static inline bool gf_retryable_acquisition(uint32_t code)
{
	switch (code) {
	case GF_ERR_PREPROCESS:
	case GF_ERR_ACQUIRED_PARTIAL:
	case GF_ERR_ACQUIRED_IMAGER_DIRTY:
	case GF_ERR_DUPLICATE:
	case GF_ERR_DUPLICATE_AREA:
	case GF_ERR_INVALID_FINGER_PRESS:
	case GF_ERR_FINGER_NOT_LEAVE:
	case GF_ERR_TOO_FAST:
	case GF_ERR_ALGO_DIRTY_FINGER:
	case GF_ERR_PREPROCESS_RETRY:
	case GF_ERR_CRC_RETRY:
	case GF_ERR_ALGO_PALM_DETECT:
	case GF_ERR_TOO_SLOW:
	case GF_ERR_ALGO_FAKE:
		return true;
	default:
		return false;
	}
}

/* Strict command allowlist: rejects 1079 (template dump), 1080 (debug dump),
 * 1018 (screen off), and any unlisted command. */
static inline bool gf_milan_allowed(uint32_t entry, uint32_t cmd_id)
{
	if (entry == GF_ENTRY_USER_CMD)
		return cmd_id == GF_HMAC_KEY_RELAY;
	if (entry != GF_ENTRY_INVOKE)
		return false;
	switch (cmd_id) {
	case GF_CMD_DETECT:
	case GF_CMD_INIT:
	case GF_CMD_INIT_FINISHED:
	case GF_CMD_PRE_ENROLL:
	case GF_CMD_ENROLL:
	case GF_CMD_POST_ENROLL:
	case GF_CMD_CANCEL:
	case GF_CMD_AUTHENTICATE:
	case GF_CMD_SAVE:
	case GF_CMD_REMOVE:
	case GF_CMD_SET_ACTIVE_GROUP:
	case GF_CMD_ENUMERATE:
	case GF_CMD_IRQ:
	case GF_CMD_SCREEN_ON:
	case GF_CMD_ARM_KEY_MODE:
	case GF_CMD_1104:
		return true;
	default:
		return false;
	}
}

/* Pack the 64-byte Milan transport header sent via QCOM_QSEECOM_IOC_SEND_DATA
 * with data_offset = 0 (the kernel patches the 32-bit physical address of the
 * side buffer into offset 0x00). */
static inline bool gf_milan_pack_hdr(uint8_t hdr[GF_MILAN_HDR], uint32_t entry,
				     uint32_t cmd_id, uint32_t seq,
				     uint64_t ts_ms, uint32_t data_len)
{
	if (!gf_milan_allowed(entry, cmd_id))
		return false;
	if (data_len < 0x60u && entry != GF_ENTRY_USER_CMD)
		return false;
	memset(hdr, 0, GF_MILAN_HDR);
	/* +0x00: patched with side buffer physical address by kernel */
	gf_put32(hdr, 0x04, data_len);
	gf_put32(hdr, 0x08, seq);
	gf_put32(hdr, 0x0c, entry);
	gf_put64(hdr, 0x10, ts_ms);
	/* +0x18: log level = 0, +0x1c: result/status = 0 */
	gf_put32(hdr, 0x20, cmd_id);
	gf_put32(hdr, 0x24, data_len);
	return true;
}

static inline void gf_milan_stage_cap_cfg(uint8_t cap[GF_CAP_LEN])
{
	cap[GF_CAP_CFG_ZERO] = 0;
	gf_put32(cap, GF_CAP_CFG_FLAG, 0x2000000u);
	gf_put32(cap, GF_CAP_CFG_VAL, 0x200u);
}

/* goodixfp entry-2 cmd 109 (gf_ta_set_hmac_key -> gf_set_hmac_key) copies
 * 0x100 bytes from data[0], reads token_encap_key_offset at +0x04 and
 * token_encap_key_len at +0x08 (keymaster64 0x205 reply struct layout),
 * and calls qsee_decapsulate_inter_app_message() on data + offset. */
static inline bool gf_milan_build_hmac_relay(uint8_t out[GF_LEN_HMAC_RELAY],
					     const uint8_t *blob, size_t len)
{
	if (!blob || !len || len > GF_LEN_HMAC_RELAY - 0x0cu)
		return false;
	memset(out, 0, GF_LEN_HMAC_RELAY);
	gf_put32(out, 0x00, 0u);
	gf_put32(out, 0x04, 0x0cu);
	gf_put32(out, 0x08, (uint32_t)len);
	memcpy(out + 0x0c, blob, len);
	return true;
}

static inline void gf_milan_build_auth(uint8_t out[GF_LEN_AUTH],
				       uint32_t gid, uint64_t op_id)
{
	memset(out, 0, GF_LEN_AUTH);
	gf_put32(out, 0x60, gid);
	gf_put64(out, 0x68, op_id);
	/* 0xFFFFFFFF leaves the TA screen-on flag untouched. */
	gf_put32(out, 0x70, 0xFFFFFFFFu);
}

static inline void gf_milan_build_enroll(uint8_t out[GF_LEN_ENROLL],
					 uint32_t gid,
					 const uint8_t hat[GF_HAT_SIZE])
{
	memset(out, 0, GF_LEN_ENROLL);
	gf_put32(out, 0x60, gid);
	out[0x69] = hat[0];
	memcpy(out + 0x6a, hat, GF_HAT_SIZE);
}

static inline void gf_milan_build_save(uint8_t out[GF_LEN_SAVE],
				       uint32_t gid, uint32_t fid)
{
	memset(out, 0, GF_LEN_SAVE);
	gf_put32(out, 0x60, gid);
	gf_put32(out, 0x64, fid);
}

/* Strictly refuses fid == 0, which wipes the entire TA group. */
static inline bool gf_milan_build_remove(uint8_t out[GF_LEN_REMOVE],
					 uint32_t gid, uint32_t fid)
{
	if (!fid)
		return false;
	memset(out, 0, GF_LEN_REMOVE);
	gf_put32(out, 0x60, gid);
	gf_put32(out, 0x64, fid);
	return true;
}

/* ELF32 header check for goodixfp.mdt; returns segment count via @phnum. */
static inline bool gf_milan_elf32_phnum(const uint8_t *mdt, size_t len,
					unsigned *phnum)
{
	if (!mdt || len < 52u || memcmp(mdt, "\177ELF\1", 5) != 0)
		return false;
	unsigned n = (unsigned)mdt[44] | ((unsigned)mdt[45] << 8);
	if (!n || n > 32u)
		return false;
	*phnum = n;
	return true;
}

#endif
