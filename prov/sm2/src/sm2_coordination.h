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

/*
 * How many endpoints one host's coordination file holds.  Set once at provider
 * init from FI_SM2_UNIVERSE_SIZE, and read, never written, after that.  It
 * decides the length of the allocation table and, with the region size, the
 * extent of the file, so processes that disagree on it cannot share a file;
 * sm2_mmap_check_compatibility() refuses that case.
 *
 * Entries are shared across every peer a process talks to rather than held per
 * peer, and a geometry below about four entries per peer spends most of its
 * time returning -FI_EAGAIN.  FI_SM2_NUM_XFER_ENTRIES therefore has to be
 * raised alongside this: its 1024 default is four per peer at a universe of
 * 256, and two per peer at 512.
 *
 * The ceiling below is a compile-time constant because things outside the
 * file are sized and checked against it and cannot read a variable: the AV's
 * reverse_lookup array, the two gid asserts, and the ep_cnt the provider
 * advertises.  Against the ceiling those are the honest answer for the
 * provider; against one file's universe_size they would be the answer for one
 * file.  Raising the ceiling is a rebuild, not a file-format change.
 */
#define SM2_UNIVERSE_SIZE_MIN	  8
#define SM2_UNIVERSE_SIZE_DEFAULT 256
/*
 * 1024 covers every instance EFA asks ncores slots for - the largest EC2
 * instance today is 896 vCPUs - and costs 8 bytes per slot per AV in
 * reverse_lookup and nothing at all in the file, whose extent follows
 * universe_size.
 */
#define SM2_MAX_UNIVERSE_SIZE	  1024

extern size_t sm2_universe_size;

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
#define SM2_NUM_XFER_ENTRIES_MIN 8
/*
 * The entries live in a struct smr_freestack, whose free, top and entry_next[]
 * are int16_t while its size is a size_t (include/ofi_mem.h:219-226).  So
 * smr_freestack_isfull() compares an int16_t against a size_t and cannot be
 * true above INT16_MAX, and every gate that hands a slot back reads that
 * macro.  The ceiling is what the structure can represent, not what the file
 * could hold.
 */
#define SM2_NUM_XFER_ENTRIES_MAX     32767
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
	/* Published with a release store and read with an acquire load, so
	 * that a peer reading it true also sees the initialized region.
	 *
	 * Wrapped in a struct rather than left a bare bool so that
	 * `entries[gid].startup_ready = 0` does not compile and the ordering
	 * has to be chosen deliberately.  Reach the bool as .v, and only
	 * through atomic_store_bool_release() and atomic_load_bool_acquire().
	 * It does not stop a determined `.v = 0`; it stops the accident, which
	 * is what happened once already in this file. */
	struct {
		bool v;
	} startup_ready;
	/* Incremented every time this slot's ep_name changes, which is every
	 * time it changes hands.  A process that mapped a name to this gid
	 * keeps the value it saw and compares before using the slot, so a slot
	 * can be reused without waiting for anyone to agree: a referrer that
	 * missed the change finds out instead of addressing the new tenant.
	 * 64 bits at one increment per change of tenancy does not wrap.
	 */
	uint64_t generation;
};

/*
 * A process joining an existing coordination file was built from some other
 * version of this library, and the only field it can be sure to find is the
 * one at offset zero.  file_version must therefore stay the first field, and
 * any new field must be appended after the existing ones.
 *
 * Bump SM2_VERSION when a joining process cannot detect the change for
 * itself: a field appended here, a field reordered, or a field whose meaning
 * changed at the same size.  Do not bump for a change to one of the geometry
 * numbers below, because each of them is stamped by the creator and checked
 * by sm2_mmap_check_compatibility(), which refuses the mismatch with a
 * diagnostic naming both values.  Growing a peer region, changing the entry
 * size or count, changing the universe size, and growing
 * struct sm2_ep_allocation_entry are all in that second class.
 */
struct sm2_coord_file_header {
	int file_version;
	pthread_mutex_t write_lock;
	/* Stride between peer regions.  The creator stamps what its build
	 * computed; every joining process checks it against its own, because
	 * two builds with different strides would address, and write into,
	 * each other's regions. */
	int64_t ep_region_size;
	/* How many entries the allocation table holds, and how many regions
	 * the file was sized for.  Stamped and checked like ep_region_size,
	 * and for the same reason: a joining process that assumed a different
	 * length would run off the end of the table, and address regions the
	 * file does not have. */
	int64_t universe_size;

	ptrdiff_t ep_allocation_offset; /* struct sm2_ep_allocation_entry */
	ptrdiff_t ep_regions_offset; /* struct ep_region */

	/* Stride between allocation table entries, which is
	 * sizeof(struct sm2_ep_allocation_entry) in the build that created the
	 * file.  Stamped and checked for the same reason as the two above: a
	 * joining process strides the table with its own sizeof, so two builds
	 * that disagree address different bytes for the same gid and write
	 * over each other's slots.  Unlike the region size this cannot be
	 * derived from anything else in the file, which is why it has to be
	 * recorded. */
	int64_t ep_allocation_entry_size;
};

#ifdef static_assert
static_assert(offsetof(struct sm2_coord_file_header, file_version) == 0,
	      "file_version must be the first field of the coordination file");
/* The stride between allocation entries is stamped in the header and checked
 * by every joining process, so a change to this struct's size is a format
 * change.  Wrapping startup_ready was meant to be a style change: hold it to
 * that.  A compiler where the wrapper is not bool-shaped fails here rather
 * than at a mismatched file. */
static_assert(sizeof(struct sm2_ep_allocation_entry) == 80,
	      "allocation entry size moved; this is a format change and needs "
	      "an SM2_VERSION bump, not just a rebuild");
#endif

struct sm2_attr {
	const char *name;
	uint16_t flags;
};

struct sm2_region {
	uint8_t version;
	uint8_t resv;
	uint16_t flags;

	/* offsets from start of sm2_region */
	ptrdiff_t recv_queue_offset;
	ptrdiff_t freestack_offset;
};

size_t sm2_calculate_size_offsets(ptrdiff_t *rq_offset, ptrdiff_t *fs_offset);
int sm2_create(const struct fi_provider *prov, const struct sm2_attr *attr,
	       struct sm2_mmap *sm2_mmap, sm2_gid_t *gid);

ssize_t sm2_mmap_cleanup(struct sm2_mmap *map);

ssize_t sm2_entry_allocate(const char *name, struct sm2_mmap *map,
			   sm2_gid_t *gid, bool self);
void sm2_entry_free(struct sm2_mmap *map, sm2_gid_t gid);

/* Release a slot this process reserved for a peer that never started.  Does
 * nothing to a slot owned by a live endpoint, which is the owner's to free.
 * Requires the file lock, like sm2_entry_allocate() and sm2_entry_free(). */
void sm2_entry_drop_reservation(struct sm2_mmap *map, sm2_gid_t gid);

/* Read FI_SM2_UNIVERSE_SIZE once.  Callers that need sm2_universe_size before
 * the coordination file is open call this first; it is idempotent. */
void sm2_universe_init_env(void);

ssize_t sm2_file_open_or_create(struct sm2_mmap *map_shared);
void sm2_file_lock(struct sm2_mmap *map);
void sm2_file_unlock(struct sm2_mmap *map);

/*
 * The length of the allocation table in an open file.  Walks over an existing
 * file take it from here rather than from sm2_universe_size, so the file stays
 * the authority on its own layout even though the compatibility check has
 * already made the two agree.
 */
static inline size_t sm2_mmap_universe_size(struct sm2_mmap *map)
{
	struct sm2_coord_file_header *header = (void *) map->base;
	return (size_t) header->universe_size;
}

static inline struct sm2_ep_allocation_entry *
sm2_mmap_entries(struct sm2_mmap *map)
{
	struct sm2_coord_file_header *header = (void *) map->base;
	char *alloc_offset = map->base + header->ep_allocation_offset;
	return (struct sm2_ep_allocation_entry *) alloc_offset;
}

/* The generation of a slot in an open file, for a referrer to store at
 * insert and compare before use. */
static inline uint64_t sm2_mmap_entry_generation(struct sm2_mmap *map,
						 sm2_gid_t gid)
{
	return sm2_mmap_entries(map)[gid].generation;
}

static inline struct sm2_region *sm2_mmap_ep_region(struct sm2_mmap *map,
						    sm2_gid_t gid)
{
	struct sm2_coord_file_header *header = (void *) map->base;
	return (struct sm2_region *) (map->base + header->ep_regions_offset +
				      header->ep_region_size * gid);
}

#endif /* _SM2_COORDINATION_H_ */
