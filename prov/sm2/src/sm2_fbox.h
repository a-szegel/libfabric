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

/*
 * A fast box for prov/sm2, modelled on Open MPI's opal/mca/btl/sm fast box
 * (btl_sm_fbox.h).
 *
 * The normal sm2 inject send is a buffer ROUND TRIP, not a delivery.  The
 * sender pops an entry off its own freestack, formats it, and swaps it onto
 * the peer's FIFO tail; the receiver consumes it and enqueues it BACK on the
 * sender's FIFO; the sender dequeues the return and pushes it on the
 * freestack.  Two FIFO traversals and, at pingpong queue depth, four atomic
 * read-modify-writes per one-way message.
 *
 * A fast box is a ring owned by one sender-receiver pair, living in the
 * RECEIVER's region.  The sender writes a 64-bit header plus the message and
 * is done; the receiver copies the payload out and releases the slot by
 * advancing a local read offset, which it publishes once per poll batch as a
 * single plain store.  The sender reads that offset only when it runs short of
 * room.  No atomic read-modify-write on either path after the one-time claim.
 *
 * This file holds the ring's own format.  The per-peer state and the send and
 * receive paths that use it are added by the following commit.
 *
 * Ring entry layout, SM2_FBOX_ALIGNMENT aligned:
 *
 *   +0   uint64_t            fast box header, published last
 *   +8   struct sm2_xfer_hdr the sm2 header the receive path already reads
 *   +64  payload
 *
 * Because struct sm2_xfer_entry is packed and its user_data begins at
 * offsetof 56 == sizeof(struct sm2_xfer_hdr), a pointer to the +8 position
 * can be handed to the existing receive path as a struct sm2_xfer_entry *.
 * Only hdr and the first hdr.size bytes of user_data are ever touched.
 */

#ifndef _SM2_FBOX_H_
#define _SM2_FBOX_H_

#include "sm2.h"
#include "sm2_atom.h"
#include <stdint.h>
#include <string.h>

#define SM2_FBOX_OFFSET_MASK ((uint64_t) SM2_FBOX_SIZE - 1)

/* The cast of a ring position to struct sm2_xfer_entry * relies on these. */
#ifdef static_assert
static_assert(offsetof(struct sm2_xfer_entry, user_data) ==
		      sizeof(struct sm2_xfer_hdr),
	      "sm2_xfer_entry payload must follow its header with no gap");
static_assert((SM2_FBOX_SIZE & (SM2_FBOX_SIZE - 1)) == 0,
	      "SM2_FBOX_SIZE must be a power of two");
/* The inject size is a runtime parameter, so this is all a compile-time check
 * can say: the ring holds the inject range of the SMALLEST entry sm2 accepts,
 * under the 25% refusal rule inherited from btl/sm. A larger configured entry
 * is a runtime question, and a later commit in this series answers it. Until
 * then a box with an entry above the floor refuses every send into the FIFO,
 * which is one more reason this commit is not usable on its own. */
static_assert(sizeof(struct sm2_xfer_hdr) + SM2_INJECT_SIZE_MIN <=
		      (SM2_FBOX_SIZE >> 2),
	      "a fast box must hold the smallest inject range under the 25% "
	      "rule");
static_assert(sizeof(struct sm2_fbox_meta) % SM2_FBOX_ALIGNMENT == 0,
	      "fast box rings must start aligned");
#endif

/* Tag values.  0 means "no entry here yet", which is what the zeroed ring
 * reads as.  0xff marks bytes to skip at the end of the ring. */
#define SM2_FBOX_TAG_MSG  1
#define SM2_FBOX_TAG_SKIP 0xff

/* size in the high 32 bits, tag and seq together in the low 32 so that a
 * reader can never see a new seq with an old tag.  Same reasoning as
 * mca_btl_sm_fbox_hdr_t. */
union sm2_fbox_hdr {
	struct {
		uint16_t tag;
		uint16_t seq;
		uint32_t size;
	} data;
	struct {
		uint32_t low;
		uint32_t high;
	} halves;
	uint64_t ival;
};

static inline uint64_t sm2_fbox_align(uint64_t size)
{
	return (size + SM2_FBOX_ALIGNMENT - 1) &
	       ~((uint64_t) SM2_FBOX_ALIGNMENT - 1);
}

static inline void sm2_fbox_set_hdr(void *dst, uint16_t tag, uint16_t seq,
				    uint32_t size)
{
	union sm2_fbox_hdr tmp = {
		.data = {.tag = tag, .seq = seq, .size = size}};

	atomic_wmb();
	*(volatile uint64_t *) dst = tmp.ival;
}

static inline union sm2_fbox_hdr sm2_fbox_read_hdr(void *src)
{
	volatile union sm2_fbox_hdr *p = src;
	union sm2_fbox_hdr tmp;

	tmp.halves.low = p->halves.low;
	atomic_rmb();
	tmp.halves.high = p->halves.high;
	return tmp;
}

#endif /* _SM2_FBOX_H_ */
