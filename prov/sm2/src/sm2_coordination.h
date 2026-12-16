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

/* PROTOTYPE (FI_SM2_FBOX): per-region fast box area.
 *
 * The region layout has no allocator and ep_region_size is fixed once by
 * whichever process creates the coordination file, so the fast boxes are a
 * fixed array reserved at file creation. They are reserved unconditionally -
 * only their USE is gated by FI_SM2_FBOX - so that a process with the gate off
 * computes the same stride as one with it on.
 *
 * SM2_FBOX_SIZE is a power of two and must be at least 4x the largest entry a
 * fast box will carry (btl/sm refuses anything over 25% of the box). The
 * largest inject message is sizeof(sm2_xfer_hdr) + SM2_INJECT_SIZE = 4096
 * bytes of data, so 16 KiB covers the whole inject range and the 25% rule
 * never fires.
 */
#define SM2_FBOX_NUM	   8
/*
 * The ring must hold the largest inject message under the 25% refusal rule
 * inherited from btl/sm, so it follows the configured transfer entry size:
 * 4 x SM2_XFER_ENTRY_SIZE_DEFAULT (4160) rounded up to a power of two. A
 * larger FI_SM2_XFER_ENTRY_SIZE outgrows it, and sm2_fbox_fits() turns the
 * fast box off rather than silently refusing every message into the FIFO.
 */
#define SM2_FBOX_SIZE	   32768
#define SM2_FBOX_ALIGNMENT 64
#define SM2_FBOX_POLL_COUNT 31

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

/* PROTOTYPE (FI_SM2_FBOX): one fast box.  Lives in the RECEIVER's region, so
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
	/* PROTOTYPE (FI_SM2_FBOX) */
	ptrdiff_t fbox_offset;
};

/* PROTOTYPE (FI_SM2_FBOX): bytes used by one fast box, metadata plus ring. */
#define SM2_FBOX_STRIDE (sizeof(struct sm2_fbox_meta) + SM2_FBOX_SIZE)

size_t sm2_calculate_size_offsets(ptrdiff_t *rq_offset, ptrdiff_t *fs_offset,
				  ptrdiff_t *fbox_offset);
int sm2_create(const struct fi_provider *prov, const struct sm2_attr *attr,
	       struct sm2_mmap *sm2_mmap, sm2_gid_t *gid);

ssize_t sm2_mmap_cleanup(struct sm2_mmap *map);

ssize_t sm2_entry_allocate(const char *name, struct sm2_mmap *map,
			   sm2_gid_t *gid, bool self);
void sm2_entry_free(struct sm2_mmap *map, sm2_gid_t gid);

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
