/*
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

#ifndef _SM2_COORDINATION_H_
#define _SM2_COORDINATION_H_

#include "config.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/un.h>

#include <ofi_atom.h>
#include <ofi_hmem.h>
#include <ofi_mem.h>
#include <ofi_proto.h>
#include <ofi_rbuf.h>
#include <ofi_tree.h>

#include <rdma/providers/fi_prov.h>

#define SM2_MAX_UNIVERSE_SIZE 256

/* FI_SM2_FBOX: per-region fast box area.
 *
 * The region layout has no allocator and ep_region_size is fixed once by
 * whichever process creates the coordination file, so the fast boxes are a
 * fixed array reserved at file creation. They are reserved unconditionally -
 * only their USE is gated by FI_SM2_FBOX - so that a process with the gate off
 * computes the same stride as one with it on.
 *
 * The ring size follows the configured transfer entry size; see sm2_fbox_size
 * below.
 */
#define SM2_FBOX_ALIGNMENT 64
#define SM2_FBOX_POLL_COUNT 31

/*
 * Ring bytes per fast box.  The ring must hold the largest inject message
 * under the 25% refusal rule inherited from btl/sm, and the inject size is a
 * runtime parameter, so the ring follows it: the next power of two at or above
 * 4 x the configured transfer entry size.  Set once in sm2_init_env(), before
 * any region exists, and read-only after that.  sm2_fbox_fits() remains as a
 * backstop for the case this arithmetic ever fails to cover.
 */
extern size_t sm2_fbox_size;

/*
 * Boxes reserved in each region.  This is a CAP, not an allocation: a region
 * reserves this many slots and senders claim them one at a time, so a host
 * with two peers pays the reservation and uses one slot.  The stride is fixed
 * at file creation and sm2 has no allocator inside a region, so the array has
 * to be reserved even though it is used lazily.
 *
 * It has a SECOND role, and it is the more important one. The number of peers
 * that can hold a box is what decides how much of a large job's traffic goes
 * through boxes, and at many peers that traffic is slower than the FIFO, not
 * faster. The low default is not only a memory decision - it is the bound on
 * that regression, and raising it in a large job removes the bound. The
 * measured figures are in fi_sm2(7), which is the only place they are kept,
 * so a correction has one site.
 */
#define SM2_FBOX_NUM_MIN     1
#define SM2_FBOX_NUM_MAX     64
#define SM2_FBOX_NUM_DEFAULT 4
extern size_t sm2_fbox_num;

/*
 * Sends to one peer before this process will claim a box in that peer's
 * region.  btl/sm counts the same way, for the same reason: a peer a process
 * exchanges two messages with should not take a slot a busy peer needs, and
 * the count costs one increment on a path that is already slow.
 */
#define SM2_FBOX_THRESHOLD_MIN	   1
#define SM2_FBOX_THRESHOLD_MAX	   (1 << 20)
#define SM2_FBOX_THRESHOLD_DEFAULT 16
extern size_t sm2_fbox_threshold;

/*
 * Boxes this process will claim across all peers.  Bounds what one sender
 * costs in touched pages and what its receive side costs in poll work, which
 * the slot count alone does not: a process could otherwise hold a box in every
 * peer's region on the host.
 */
#define SM2_FBOX_OUT_MAX_MIN	 1
#define SM2_FBOX_OUT_MAX_MAX	 256
#define SM2_FBOX_OUT_MAX_DEFAULT 8
extern size_t sm2_fbox_out_max;

/*
 * Largest payload copied inline rather than through ofi_copy_*_mr_iov.
 *
 * The default is where the inline copy stops paying, swept on a c7gn: the gain
 * is a flat 0.040 usec to 64 bytes, 0.015 at 256, 0.010 at 512 and 1024, and
 * inside the run to run spread from 2048 up. Above about 2 KiB the copy itself
 * dominates and the wrapper it avoids is no longer measurable. See
 * r2y-inline-copy.md.
 *
 * The limit exists only so that a mistyped environment variable cannot ask
 * for a copy larger than an entry can hold.
 */
#define SM2_INLINE_COPY_MAX_DEFAULT 1024
#define SM2_INLINE_COPY_MAX_LIMIT   SM2_XFER_ENTRY_SIZE_MAX
/* TODO: Tune max GDRCopy size for SM2 */
#define SM2_MAX_GDRCOPY_SIZE 3072

/*
 * Size of one transfer entry, and how many of them each peer owns.  Both are
 * set once at provider init from FI_SM2_XFER_ENTRY_SIZE and
 * FI_SM2_NUM_XFER_ENTRIES, and are read, never written, after that.  Together
 * they decide the stride between peer regions, so processes that disagree on
 * them cannot share a coordination file; sm2_mmap_check_compatibility()
 * refuses that case.
 *
 * The floor exists because the atomic entry's layout is still compile-time
 * sized against it: an entry smaller than the floor could not hold a
 * struct sm2_atomic_entry.
 */
#define SM2_XFER_ENTRY_SIZE_MIN 4096
#define SM2_XFER_ENTRY_SIZE_MAX (1 << 20)
/*
 * 4096 bytes of payload plus the 56 byte header, rounded up to 64 so entries
 * stay 64-byte aligned relative to each other. A 4096-byte message is the
 * commonest size there is and an entry of exactly 4096 bytes puts it one
 * header over the inject threshold, onto CMA: 11.12 usec against 0.61 on
 * x86_64, measured.
 */
#define SM2_XFER_ENTRY_SIZE_DEFAULT 4160
#define SM2_NUM_XFER_ENTRIES_MIN     8
#define SM2_NUM_XFER_ENTRIES_MAX     (1 << 20)
#define SM2_NUM_XFER_ENTRIES_DEFAULT 1024

extern size_t sm2_xfer_entry_size;
extern size_t sm2_num_xfer_entries;

typedef unsigned int sm2_gid_t;

struct sm2_mmap {
	char *base;
	size_t size;
	int fd;
};

struct sm2_ep_allocation_entry {
	int pid; /* This is for allocation startup */
	char ep_name[OFI_NAME_MAX];
	bool startup_ready; /* TODO Do I need to make atomic */
};

/*
 * A process joining an existing coordination file was built from some other
 * version of this library, and the only field it can be sure to find is the
 * one at offset zero.  file_version must therefore stay the first field, and
 * any new field must be appended after the existing ones.  Bump SM2_VERSION
 * whenever this struct or the layout of a peer region changes.
 */
struct sm2_coord_file_header {
	int file_version;
	pthread_mutex_t write_lock;
	/* Stride between peer regions.  The creator stamps what its build
	 * computed; every joining process checks it against its own, because
	 * two builds with different strides would address, and write into,
	 * each other's regions. */
	int64_t ep_region_size;

	ptrdiff_t ep_allocation_offset; /* struct sm2_ep_allocation_entry */
	ptrdiff_t ep_regions_offset; /* struct ep_region */
};

#ifdef static_assert
static_assert(offsetof(struct sm2_coord_file_header, file_version) == 0,
	      "file_version must be the first field of the coordination file");
#endif

struct sm2_attr {
	const char *name;
	uint16_t flags;
};

/* FI_SM2_FBOX: one fast box.  Lives in the RECEIVER's region, so
 * the receiver polls its own memory and the sender writes remotely, the same
 * direction the FIFO already goes.
 *
 * owner_gid_p1 is 0 when unclaimed (the file is zero filled) and gid+1 once a
 * sender has claimed the box with a compare-exchange.  start is the receiver's
 * read offset, published as one plain store once per poll batch; the sender
 * reads it only when it runs short of room.  Both sit on their own cache line
 * because they are written from opposite sides.
 */
struct sm2_fbox_meta {
	uintptr_t owner_gid_p1;
	uint8_t pad0[SM2_FBOX_ALIGNMENT - sizeof(uintptr_t)];
	uint64_t start;
	uint8_t pad1[SM2_FBOX_ALIGNMENT - sizeof(uint64_t)];
};

struct sm2_region {
	uint8_t version;
	uint8_t resv;
	uint16_t flags;

	/* offsets from start of sm2_region */
	ptrdiff_t recv_queue_offset;
	ptrdiff_t freestack_offset;
	/* FI_SM2_FBOX */
	ptrdiff_t fbox_offset;
};

/* FI_SM2_FBOX: bytes used by one fast box, metadata plus ring. */
static inline size_t sm2_fbox_stride(void)
{
	return sizeof(struct sm2_fbox_meta) + sm2_fbox_size;
}

size_t sm2_calculate_size_offsets(ptrdiff_t *rq_offset, ptrdiff_t *fs_offset,
				  ptrdiff_t *fbox_offset);
int sm2_create(const struct fi_provider *prov, const struct sm2_attr *attr,
	       struct sm2_mmap *sm2_mmap, sm2_gid_t *gid);

ssize_t sm2_mmap_cleanup(struct sm2_mmap *map);

ssize_t sm2_entry_allocate(const char *name, struct sm2_mmap *map,
			   sm2_gid_t *gid, bool self);
void sm2_entry_free(struct sm2_mmap *map, sm2_gid_t gid);

/* The shared path every sm2 build used before the directory was a parameter,
 * and still the default. It is here rather than in sm2_coordination.c because
 * the parameter's own help text quotes it. */
#define SM2_COORDINATION_DIR_DEFAULT "/dev/shm"

int sm2_set_coordination_dir(const char *dir);
const char *sm2_get_coordination_dir(void);
ssize_t sm2_file_open_or_create(struct sm2_mmap *map_shared);
void sm2_file_lock(struct sm2_mmap *map);
void sm2_file_unlock(struct sm2_mmap *map);

static inline struct sm2_ep_allocation_entry *
sm2_mmap_entries(struct sm2_mmap *map)
{
	struct sm2_coord_file_header *header = (void *) map->base;
	char *alloc_offset = map->base + header->ep_allocation_offset;
	return (struct sm2_ep_allocation_entry *) alloc_offset;
}

static inline struct sm2_region *sm2_mmap_ep_region(struct sm2_mmap *map,
						    sm2_gid_t gid)
{
	struct sm2_coord_file_header *header = (void *) map->base;
	return (struct sm2_region *) (map->base + header->ep_regions_offset +
				      header->ep_region_size * gid);
}

#endif /* _SM2_COORDINATION_H_ */
