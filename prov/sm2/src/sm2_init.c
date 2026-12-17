/*
 * Copyright (c) Intel Corporation. All rights reserved.
 * Copyright (c) Amazon.com, Inc. or its affiliates. All rights reserved.
 *
 * This software is available to you under a choice of one of two
 * licenses.  You may choose to be licensed under the terms of the GNU
 * General Public License (GPL) Version 2, available from the file
 * COPYING in the main directory of this source tree, or the
 * BSD license below:
 *
 *     Redistribution and use in source and binary forms, with or
 *     without modification, are permitted provided that the following
 *     conditions are met:
 *
 *      - Redistributions of source code must retain the above
 *        copyright notice, this list of conditions and the following
 *        disclaimer.
 *
 *      - Redistributions in binary form must reproduce the above
 *        copyright notice, this list of conditions and the following
 *        disclaimer in the documentation and/or other materials
 *        provided with the distribution.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#include <rdma/fi_errno.h>

#include "sm2.h"
#include "sm2_fbox.h"
#include "sm2_fifo.h"
#include <ofi_hmem.h>
#include <ofi_prov.h>

size_t sm2_xfer_entry_size = SM2_XFER_ENTRY_SIZE_DEFAULT;
size_t sm2_num_xfer_entries = SM2_NUM_XFER_ENTRIES_DEFAULT;
size_t sm2_inject_size =
	SM2_XFER_ENTRY_SIZE_DEFAULT - sizeof(struct sm2_xfer_hdr);

size_t sm2_calculate_size_offsets(ptrdiff_t *rq_offset, ptrdiff_t *fs_offset,
				  ptrdiff_t *fbox_offset)
{
	size_t total_size;

	total_size = sizeof(struct sm2_region);

	if (rq_offset)
		*rq_offset = total_size;
	total_size += sizeof(struct sm2_fifo);

	if (fs_offset)
		*fs_offset = total_size;
	total_size += freestack_size(sm2_xfer_entry_size, sm2_num_xfer_entries);

	/* FI_SM2_FBOX: the fast box area is reserved for every
	 * region whether or not the gate is on, because ep_region_size is
	 * host wide and fixed by the process that created the file. */
	total_size = (total_size + SM2_FBOX_ALIGNMENT - 1) &
		     ~((size_t) SM2_FBOX_ALIGNMENT - 1);
	if (fbox_offset)
		*fbox_offset = total_size;
	total_size += sm2_fbox_num * sm2_fbox_stride();

	return total_size;
}

int sm2_create(const struct fi_provider *prov, const struct sm2_attr *attr,
	       struct sm2_mmap *sm2_mmap, sm2_gid_t *gid)
{
	ptrdiff_t recv_queue_offset, freestack_offset, fbox_offset;
	int i;
	int ret;
	void *mapped_addr;
	struct sm2_region *smr;

	sm2_calculate_size_offsets(&recv_queue_offset, &freestack_offset,
				   &fbox_offset);

	FI_INFO(prov, FI_LOG_EP_CTRL, "Claiming an entry for (%s)\n",
		attr->name);
	sm2_file_lock(sm2_mmap);
	ret = sm2_entry_allocate(attr->name, sm2_mmap, gid, true);

	if (ret) {
		FI_WARN(prov, FI_LOG_EP_CTRL,
			"Failed to allocate an entry in the SHM file for "
			"ourselves\n");
		sm2_file_unlock(sm2_mmap);
		return ret;
	}

	mapped_addr = sm2_mmap_ep_region(sm2_mmap, *gid);

	if (mapped_addr == MAP_FAILED) {
		FI_WARN(prov, FI_LOG_EP_CTRL, "mmap error\n");
		ret = -errno;
		goto remove;
	}

	smr = mapped_addr;

	smr->version = SM2_VERSION;
	smr->flags = attr->flags;
	smr->recv_queue_offset = recv_queue_offset;
	smr->freestack_offset = freestack_offset;
	smr->fbox_offset = fbox_offset;

	/*
	 * FI_SM2_FBOX: a slot must start with its owner word clear
	 * and the first header of its ring reading as tag 0. Zero exactly
	 * those, not the whole ring.
	 *
	 * Zeroing the whole area touches every page of it, so tmpfs backs the
	 * entire reservation at region creation and the slots are reserved
	 * eagerly in resident memory however few are claimed. Measured: with
	 * the full memset, resident grew from 102 KB to 4.2 MB as the slot
	 * count went 1 to 64, tracking the reservation rather than the use.
	 *
	 * The rest of a ring does not need clearing. A fresh region is already
	 * zero, because the file was extended by ftruncate() and tmpfs returns
	 * zero pages; a recycled region may hold stale headers past the first,
	 * but a sender zeroes the next header before publishing each entry, so
	 * no reader reaches one.
	 */
	for (i = 0; i < (int) sm2_fbox_num; i++) {
		struct sm2_fbox_meta *meta = sm2_fbox_meta(smr, i);

		memset(meta, 0, sizeof(*meta));
		*(uint64_t *) sm2_fbox_ring(smr, i) = 0;
	}

	sm2_fifo_init(sm2_recv_queue(smr));
	smr_freestack_init(sm2_freestack(smr), sm2_num_xfer_entries,
			   sm2_xfer_entry_size);

	/*
	 * Need to set PID in header here...
	 * this will unblock other processes trying to send to us
	 */
	assert(sm2_mmap_entries(sm2_mmap)[*gid].pid == getpid());
	sm2_mmap_entries(sm2_mmap)[*gid].startup_ready = true;
	atomic_wmb();

	/* Need to unlock coordinator so that others can add themselves to
	 * header */
	sm2_file_unlock(sm2_mmap);

	FI_WARN(&sm2_prov, FI_LOG_EP_CTRL,
		"Created sm2 endpoint at allocation[%d]\n", *gid);
	return 0;

remove:
	sm2_file_unlock(sm2_mmap);
	return ret;
}

/*
 * Convert strings node + service into a single string addr
 */
static void sm2_resolve_addr(const char *node, const char *service, char **addr,
			     size_t *addrlen)
{
	char temp_name[OFI_NAME_MAX];

	FI_INFO(&sm2_prov, FI_LOG_EP_CTRL, "resolving node=%s, service=%s\n",
		node ? node : "NULL", service ? service : "NULL");
	if (service) {
		if (node)
			*addrlen =
				snprintf(temp_name, OFI_NAME_MAX - 1, "%s%s:%s",
					 SM2_PREFIX_NS, node, service);
		else
			*addrlen = snprintf(temp_name, OFI_NAME_MAX - 1, "%s%s",
					    SM2_PREFIX_NS, service);
	} else {
		if (node)
			*addrlen = snprintf(temp_name, OFI_NAME_MAX - 1, "%s%s",
					    SM2_PREFIX, node);
		else
			*addrlen = snprintf(temp_name, OFI_NAME_MAX - 1, "%s%d",
					    SM2_PREFIX, getpid());
	}
	*addr = strndup(temp_name, OFI_NAME_MAX - 1);
	FI_INFO(&sm2_prov, FI_LOG_EP_CTRL, "resolved to %s\n", temp_name);
}

/*
 * The sm2_shm_space_check is to check if there's enough shm space we
 * need under /dev/shm.
 * Here we use #core instead of sm2_MAX_PEERS, as it is the most likely
 * value and has less possibility of failing fi_getinfo calls that are
 * currently passing, and breaking currently working app
 */
static int sm2_shm_space_check(size_t tx_count, size_t rx_count)
{
	/* TODO: call AFTER we have mmap, but BEFORE we allocate space. */
	/* TODO: Base return value on the contents of header region size. */
	/* TODO: ignore existing file allocation size when stat() /dev/shm/ */
	struct statvfs stat;
	char shm_fs[] = "/dev/shm";
	uint64_t available_size, shm_size_needed;
	int num_of_core, err;

	num_of_core = ofi_sysconf(_SC_NPROCESSORS_ONLN);
	if (num_of_core < 0) {
		FI_WARN(&sm2_prov, FI_LOG_CORE,
			"Get number of processors failed (%s)\n",
			strerror(errno));
		return -errno;
	}
	shm_size_needed =
		num_of_core * sm2_calculate_size_offsets(NULL, NULL, NULL);
	err = statvfs(shm_fs, &stat);
	if (err) {
		FI_WARN(&sm2_prov, FI_LOG_CORE,
			"Get filesystem %s statistics failed (%s)\n", shm_fs,
			strerror(errno));
	} else {
		available_size = stat.f_bsize * stat.f_bavail;
		if (available_size < shm_size_needed) {
			FI_WARN(&sm2_prov, FI_LOG_CORE,
				"Not enough available space in %s.\n", shm_fs);
			return -FI_ENOSPC;
		}
	}
	/* TODO: we should ignore space already reserved in the global shm file.
	 */
	return 0;
}

static int sm2_getinfo(uint32_t version, const char *node, const char *service,
		       uint64_t flags, const struct fi_info *hints,
		       struct fi_info **info)
{
	struct fi_info *cur;
	int ret;

	ret = util_getinfo(&sm2_util_prov, version, node, service, flags, hints,
			   info);
	if (ret)
		return ret;

	ret = sm2_shm_space_check((*info)->tx_attr->size,
				  (*info)->rx_attr->size);
	if (ret) {
		fi_freeinfo(*info);
		return ret;
	}

	for (cur = *info; cur; cur = cur->next) {
		if (!(flags & FI_SOURCE) && !cur->dest_addr)
			sm2_resolve_addr(node, service,
					 (char **) &cur->dest_addr,
					 &cur->dest_addrlen);

		if (!cur->src_addr) {
			if (flags & FI_SOURCE)
				sm2_resolve_addr(node, service,
						 (char **) &cur->src_addr,
						 &cur->src_addrlen);
			else
				sm2_resolve_addr(NULL, NULL,
						 (char **) &cur->src_addr,
						 &cur->src_addrlen);
		}
	}
	return 0;
}

static void sm2_fini(void)
{
	/* no-op */
}

/*
 * Read one size_t parameter and hold it between min and max, warning when the
 * configured value does not survive.
 */
static size_t sm2_param_get_size(const char *name, const char *env_name,
				 size_t min, size_t max)
{
	size_t value;
	int ret;

	ret = fi_param_get_size_t(&sm2_prov, name, &value);
	if (ret)
		return 0;

	if (value < min || value > max) {
		FI_WARN(&sm2_prov, FI_LOG_CORE,
			"%s of %zu is outside the supported range [%zu, %zu], "
			"ignoring it\n",
			env_name, value, min, max);
		return 0;
	}

	return value;
}

static void sm2_init_env(void)
{
	size_t value;
	char *dir;

	value = sm2_param_get_size("xfer_entry_size", "FI_SM2_XFER_ENTRY_SIZE",
				   SM2_XFER_ENTRY_SIZE_MIN,
				   SM2_XFER_ENTRY_SIZE_MAX);
	if (value)
		sm2_xfer_entry_size = value;

	value = sm2_param_get_size("num_xfer_entries",
				   "FI_SM2_NUM_XFER_ENTRIES",
				   SM2_NUM_XFER_ENTRIES_MIN,
				   SM2_NUM_XFER_ENTRIES_MAX);
	if (value)
		sm2_num_xfer_entries = value;

	sm2_inject_size = sm2_xfer_entry_size - sizeof(struct sm2_xfer_hdr);

	value = sm2_param_get_size("fbox_num", "FI_SM2_FBOX_NUM",
				   SM2_FBOX_NUM_MIN, SM2_FBOX_NUM_MAX);
	if (value)
		sm2_fbox_num = value;

	value = sm2_param_get_size("fbox_threshold", "FI_SM2_FBOX_THRESHOLD",
				   SM2_FBOX_THRESHOLD_MIN,
				   SM2_FBOX_THRESHOLD_MAX);
	if (value)
		sm2_fbox_threshold = value;

	value = sm2_param_get_size("fbox_out_max", "FI_SM2_FBOX_OUT_MAX",
				   SM2_FBOX_OUT_MAX_MIN, SM2_FBOX_OUT_MAX_MAX);
	if (value)
		sm2_fbox_out_max = value;

	/* The ring carries whole entries under the 25% refusal rule, so it
	 * needs four of them, rounded up to a power of two because the ring
	 * is indexed with a mask. */
	sm2_fbox_size = roundup_power_of_two(4 * sm2_xfer_entry_size);

	if (!fi_param_get_str(&sm2_prov, "coordination_dir", &dir))
		sm2_set_coordination_dir(dir);

	FI_INFO(&sm2_prov, FI_LOG_CORE,
		"xfer entry size %zu, inject size %zu, %zu entries per peer, "
		"fast box ring %zu x %zu slots (%zu bytes), threshold %zu, "
		"out cap %zu, region size %zu, coordination dir %s\n",
		sm2_xfer_entry_size, sm2_inject_size, sm2_num_xfer_entries,
		sm2_fbox_size, sm2_fbox_num,
		sm2_fbox_num * sm2_fbox_stride(), sm2_fbox_threshold,
		sm2_fbox_out_max,
		sm2_calculate_size_offsets(NULL, NULL, NULL),
		sm2_get_coordination_dir());
}

struct fi_provider sm2_prov = {
	.name = "sm2",
	.version = OFI_VERSION_DEF_PROV,
	.fi_version = OFI_VERSION_LATEST,
	.getinfo = sm2_getinfo,
	.fabric = sm2_fabric,
	.cleanup = sm2_fini,
};

struct util_prov sm2_util_prov = {
	.prov = &sm2_prov,
	.info = &sm2_info,
	.flags = 0,
};

/* FI_SM2_FBOX: off by default. */
bool sm2_fbox_enabled = false;
bool sm2_fbox_trace = false;

size_t sm2_fbox_size = 4 * SM2_XFER_ENTRY_SIZE_DEFAULT;
size_t sm2_fbox_num = SM2_FBOX_NUM_DEFAULT;
size_t sm2_fbox_threshold = SM2_FBOX_THRESHOLD_DEFAULT;
size_t sm2_fbox_out_max = SM2_FBOX_OUT_MAX_DEFAULT;
size_t sm2_inline_copy_max = SM2_INLINE_COPY_MAX_DEFAULT;
struct sm2_copy_stats sm2_copy_stats;

SM2_INI
{
	int val = 0;
	size_t size_val = 0;

	fi_param_define(&sm2_prov, "xfer_entry_size", FI_PARAM_SIZE_T,
			"Size in bytes of one transfer entry. A message of up "
			"to this size minus the %zu byte header is copied into "
			"shared memory; a larger one is read out of the "
			"sender with a process_vm_readv() syscall per message. "
			"Every process sharing a host must use the same value. "
			"Range: [%d, %d]. Default: %d",
			sizeof(struct sm2_xfer_hdr), SM2_XFER_ENTRY_SIZE_MIN,
			SM2_XFER_ENTRY_SIZE_MAX, SM2_XFER_ENTRY_SIZE_DEFAULT);
	fi_param_define(&sm2_prov, "num_xfer_entries", FI_PARAM_SIZE_T,
			"Number of transfer entries each peer owns. Entry size "
			"times this count is what each peer costs in "
			"/dev/shm. Every process sharing a host must use the "
			"same value. Range: [%d, %d]. Default: %d",
			SM2_NUM_XFER_ENTRIES_MIN, SM2_NUM_XFER_ENTRIES_MAX,
			SM2_NUM_XFER_ENTRIES_DEFAULT);
	fi_param_define(&sm2_prov, "coordination_dir", FI_PARAM_STRING,
			"Directory holding the coordination file that peers "
			"use to find each other. Processes that set different "
			"directories cannot see each other, which is how a "
			"test run isolates itself from everything else on the "
			"host. Unset means the shared default, so leaving it "
			"alone changes nothing. Default: %s",
			SM2_COORDINATION_DIR_DEFAULT);

	fi_param_define(&sm2_prov, "fbox_num", FI_PARAM_SIZE_T,
			"Fast box slots reserved in each peer region. A cap on "
			"how many peers can hold a box at once, not an "
			"allocation: slots are claimed lazily, and each "
			"reserved slot costs one page of the coordination "
			"file per region. RAISING THIS CAN COST A GREAT DEAL "
			"OF PERFORMANCE at many peers, because the slot count "
			"decides how much traffic goes through boxes and at "
			"many peers box traffic is the slower path. The "
			"default is low because a low cap is what bounds that "
			"regression. The measured figures are in fi_sm2(7), "
			"which is the only place they are kept. "
			"Range: [%d, %d]. Default: %d",
			SM2_FBOX_NUM_MIN, SM2_FBOX_NUM_MAX,
			SM2_FBOX_NUM_DEFAULT);
	fi_param_define(&sm2_prov, "fbox_threshold", FI_PARAM_SIZE_T,
			"Inject sends to one peer before a fast box slot is "
			"claimed in that peer's region. LOWERING THIS ON AN "
			"OVERSUBSCRIBED MACHINE is measurably the worst thing "
			"that can be done to this provider: see the "
			"OVERSUBSCRIPTION section of fi_sm2(7). "
			"Range: [%d, %d]. "
			"Default: %d",
			SM2_FBOX_THRESHOLD_MIN, SM2_FBOX_THRESHOLD_MAX,
			SM2_FBOX_THRESHOLD_DEFAULT);
	fi_param_define(&sm2_prov, "fbox_out_max", FI_PARAM_SIZE_T,
			"Fast boxes this endpoint will claim across all peers. "
			"Range: [%d, %d]. Default: %d",
			SM2_FBOX_OUT_MAX_MIN, SM2_FBOX_OUT_MAX_MAX,
			SM2_FBOX_OUT_MAX_DEFAULT);
	sm2_init_env();

	fi_param_define(&sm2_prov, "fbox", FI_PARAM_BOOL,
			"Carry inject sends in a per-peer fast box instead of "
			"a freestack xfer_entry round trip. NOT A GENERAL "
			"SMALL-MESSAGE WIN, and the peer count where it stops "
			"winning DEPENDS ON THE MESSAGE SIZE, so there is no "
			"single number. It is worth the most in a SMALL "
			"all-to-all and loses a two-process ping-pong at "
			"small sizes on x86_64. It "
			"also only helps a program that interleaves peers or "
			"drains as it goes, because a sender with an entry "
			"still outstanding to a peer never claims that peer's "
			"box. THE MEASURED ENVELOPE IS IN fi_sm2(7), the FAST "
			"BOX section, and that is the only place the figures "
			"are kept; read it before turning this on "
			"(default: no)");
	if (!fi_param_get_bool(&sm2_prov, "fbox", &val) && val) {
		if (!sm2_fbox_fits()) {
			FI_WARN(&sm2_prov, FI_LOG_CORE,
				"sm2 fast box NOT enabled: an inject "
				"of %zu bytes plus a %zu byte header does not "
				"fit a quarter of the %zu byte ring, so every "
				"send would fall back to the FIFO. Lower "
				"FI_SM2_XFER_ENTRY_SIZE\n",
				sm2_inject_size,
				sizeof(struct sm2_xfer_hdr), sm2_fbox_size);
		} else {
			sm2_fbox_enabled = true;
			FI_WARN(&sm2_prov, FI_LOG_CORE,
				"sm2 fast box enabled: inject only, "
				"single threaded\n");
#ifdef SM2_FBOX_TEST_NO_SAS
			FI_WARN(&sm2_prov, FI_LOG_CORE,
				"sm2 built with SM2_FBOX_TEST_NO_SAS: the "
				"fast box ordering rule is off and this "
				"endpoint advertises an ordering it does not "
				"keep. Test builds only\n");
#endif
			/* The envelope, where somebody who never read
			 * fi_info -e will still see it. One line, at INFO: a
			 * warn would cry wolf on a configuration that is
			 * correct and measurably faster. */
			FI_INFO(&sm2_prov, FI_LOG_CORE,
				"sm2 fast box envelope: in an all-to-all, "
				"faster to 16 peers at 1 byte, 8 peers at "
				"64 bytes and 4 peers at 1 KiB on aarch64, "
				"to 16 peers at every one of those sizes on "
				"x86_64, break-even or worse past that, and "
				"slower than no box in a two-process "
				"ping-pong on x86_64; see fi_sm2(7)\n");
		}
	}

	fi_param_define(&sm2_prov, "fbox_trace", FI_PARAM_BOOL,
			"Print the fast box discriminator's input and verdict "
			"for every entry the receive path handles "
			"(default: no)");
	val = 0;
	if (!fi_param_get_bool(&sm2_prov, "fbox_trace", &val) && val)
		sm2_fbox_trace = true;

	fi_param_define(&sm2_prov, "inline_copy_max", FI_PARAM_SIZE_T,
			"Largest payload copied inline rather than through "
			"ofi_copy_*_mr_iov, in bytes. 0 disables the inline "
			"path (default: %zu)",
			(size_t) SM2_INLINE_COPY_MAX_DEFAULT);
	if (!fi_param_get_size_t(&sm2_prov, "inline_copy_max", &size_val)) {
		if (size_val > SM2_INLINE_COPY_MAX_LIMIT) {
			FI_WARN(&sm2_prov, FI_LOG_CORE,
				"FI_SM2_INLINE_COPY_MAX %zu above the %d byte "
				"limit, keeping %zu\n",
				size_val, SM2_INLINE_COPY_MAX_LIMIT,
				sm2_inline_copy_max);
		} else {
			sm2_inline_copy_max = size_val;
		}
	}

	return &sm2_prov;
}
