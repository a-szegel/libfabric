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
 * WHEN THIS IS WORTH TURNING ON. Read this before setting FI_SM2_FBOX=1; the
 * box is not a general small-message optimisation and "small messages" is the
 * wrong description of what it helps.
 *
 * THIS FILE IS THE ONE PLACE THE NUMBERS LIVE. The parameter descriptions in
 * sm2_init.c carry the warning and point here, so a figure that needs
 * correcting has a single site rather than three. prov/sm2 has no man page; if
 * one is ever written (prov/shm has man/fi_shm.7.md) this block is what moves
 * into it.
 *
 * EVERY FIGURE BELOW CARRIES ITS SAMPLE COUNT AND WHAT ITS TIMED WINDOW HELD
 * CONSTANT. Three earlier versions of these numbers were artefacts of sample
 * count or run length rather than of the code, each one a short timed interval
 * under a table that happened to look monotone, so a figure without its
 * sample count is not reportable here.
 *
 * WHERE IT IS WORTH THE MOST, which is not where the series leads. The best
 * case measured is a SMALL all-to-all, not the two-process pingpong the
 * commits quote microseconds from: at 2 and 4 peers the box takes 28% to 40%
 * off total wall time, 0.60 to 0.72 of the no-box run at one and 64 bytes.
 * That is the case to reach for.
 *
 * The win shrinks as the peer count rises, and how far it reaches depends on
 * the message size. Wall time with the box against wall time without it,
 * aarch64 (c7gn, 64 cores), all-to-all:
 *
 *   samples per cell: 512 messages per peer, so 1024 messages at 2 peers up
 *     to 2,064,384 at 64 peers; median of 5 runs per cell
 *   held constant: messages per peer, payload, core count, the harness, and
 *     that every cell delivered every message it sent
 *   varied: peer count and payload only
 *
 *            2 peers  4 peers  8 peers  16 peers  32 peers  64 peers
 *      1 B     0.67     0.60     0.83      0.93      1.00      1.01
 *     64 B     0.72     0.63     0.87      0.97      1.01      1.02
 *   1 KiB      0.86     0.84     0.98      1.01      1.02      1.04
 *   4 KiB      0.93     0.95     1.00      1.00      1.02      1.02
 *
 * THE PEER COUNT WHERE THE WIN ENDS DEPENDS ON THE MESSAGE SIZE, and there is
 * no single number to quote. The bigger the message, the fewer peers it
 * survives:
 *
 *   1 B    wins to 16 peers
 *   64 B   wins to 8 peers
 *   1 KiB  wins to 4 peers
 *   4 KiB  wins to 4 peers
 *
 * So "wins to 16 peers" is true only at one byte. A job sending kilobytes to
 * eight peers is already past the turn and should leave this off.
 *
 * On x86_64 it is a LOSS at every size measured, growing with size:
 * 0.040 us worse at 1 and 8 bytes and 0.080 us worse at 1 KiB, where the same
 * sizes gain 0.090 to 0.270 us on Graviton. That architecture difference is
 * why the gate ships off. Those two-process figures are pingpong latency and
 * not the all-to-all above, and are not this author's measurement.
 *
 * WHAT FI_SM2_FBOX_NUM COSTS, since raising it is the obvious and wrong
 * response to the win shrinking with peer count. Same run, 64 peers, against
 * no fast box: the default of 4 slots is within noise, 16 slots is 10% slower
 * and 64 slots is 55% slower, because the slot count decides how much traffic
 * goes through boxes and at 64 peers box traffic is the slower path. Each
 * reserved slot also costs one page per region, 16 KiB per region at the
 * default against 256 KiB at 64. Same samples and controls as the table
 * above, with the slot count varied instead of the peer count.
 *
 * Where that 55% goes, as far as it has been taken apart:
 *
 *   40%  page faults taken inside the measured interval. Prefaulting every
 *        ring page before timing removes 6.2 ms of the 15.6 ms gap, delivery
 *        unchanged. 5 runs per cell, 2,064,384 messages per run.
 *   19%  the receive-side scan below. Measured fault-free - in-window faults
 *        fall from 188 at 0 claimed boxes to 81 at 62 - so it does not
 *        overlap the 40%. 5 runs per cell, 20,000 iterations per run.
 *    0%  the sender writing into many rings rather than one. A standalone
 *        benchmark of that write pattern - no provider, no IPC, nothing to
 *        drain - gives 5.67 to 6.13 ns per write from 1 ring to 63, and is
 *        NON-MONOTONE in between: 16 and 32 rings are the fastest cells.
 *        20,000,000 writes per cell, pinned to one core, pages prefaulted,
 *        and the per-write figure holds within 3% between 2,000,000 and
 *        20,000,000 writes, so it is a rate. At most 0.37 ns per send, which
 *        is under 0.1% of the gap. An earlier +53% for this was withdrawn:
 *        the harness that produced it timed a window whose length scaled
 *        with the ring count.
 *   41%  not attributed.
 *
 * It also only helps a program whose SEND SHAPE lets a box be claimed. The
 * FI_ORDER_SAS rule sits ahead of the claim, so while this endpoint has an
 * entry outstanding on a peer's FIFO every send to that peer is routed to the
 * FIFO and never reaches the claim. A program that issues several sends to one
 * peer before reading its completion queue - a nearest-neighbour exchange, the
 * commonest shape there is - therefore never claims a box and runs at FIFO
 * speed. Driven: 62 processes sending concurrently to one receiver claimed 19
 * boxes between them with 64 slots free, and claimed all 62 once the claims
 * were serialised, over 48 claim messages per process. The measured win above belongs to programs that interleave
 * peers or drain as they go.
 *
 * Limits taken here, all of them deliberate:
 *   - gated behind FI_SM2_FBOX=1, so the default is the unmodified path plus
 *     a flag load and a predicted branch where the box would have been taken;
 *   - single threaded only;
 *   - inject protocol only, routed AFTER sm2_select_proto, so CMA and IPC
 *     keep their return leg;
 *   - no FI_ORDER_SAS guarantee between the fast box and the FIFO yet;
 *   - correctness is only claimed for fi_rdm_pingpong and
 *     fi_rdm_tagged_pingpong.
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

#define SM2_FBOX_OFFSET_MASK ((uint64_t) sm2_fbox_size - 1)

/*
 * sm2_fbox_send() refuses for two reasons that have opposite correct answers,
 * so the caller has to tell them apart:
 *
 *   -FI_EAGAIN         the ring is full. Drain it and try the box again; the
 *                      message has to go in the box to stay ordered behind
 *                      what the box already holds.
 *   SM2_FBOX_REROUTE   the ordering rule sent this message to the FIFO. Fall
 *                      through to the FIFO path, which is the unmodified one.
 *
 * This value is internal to the provider and must never be returned to an
 * application: -FI_ENOMSG is not a documented fi_send() return, so if one ever
 * escapes it is visible rather than mistaken for a retry hint.
 */
#define SM2_FBOX_REROUTE (-FI_ENOMSG)

/* The cast of a ring position to struct sm2_xfer_entry * relies on these. */
#ifdef static_assert
static_assert(offsetof(struct sm2_xfer_entry, user_data) ==
		      sizeof(struct sm2_xfer_hdr),
	      "sm2_xfer_entry payload must follow its header with no gap");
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

/*
 * The inject size is now a runtime parameter, so whether a fast box can carry
 * the whole inject range is a runtime question. Checked once at init: a
 * configured entry larger than a quarter of the ring would be refused by
 * sm2_fbox_reserve() on every send, which looks like a working fast box that
 * never carries anything.
 */
static inline bool sm2_fbox_fits(void)
{
	return sizeof(struct sm2_xfer_hdr) + sm2_inject_size <=
	       (sm2_fbox_size >> 2);
}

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

/* Bytes we may write at fbox_out->end without passing the receiver's read
 * offset or running off the end of the ring. */
static inline uint64_t sm2_fbox_out_free(struct sm2_fbox_out *out)
{
	uint64_t masked_end = out->end & SM2_FBOX_OFFSET_MASK;
	uint64_t avail;

	if (OFI_UNLIKELY(out->end <= sm2_fbox_size &&
			 out->start > sm2_fbox_size))
		avail = (out->start & SM2_FBOX_OFFSET_MASK) - masked_end;
	else
		avail = sm2_fbox_size - (out->end - out->start);

	return MIN(avail, sm2_fbox_size - masked_end);
}

/*
 * The other half of the FI_ORDER_SAS rule.
 *
 * Draining the box before a FIFO send stops a box message overtaking a FIFO
 * message. It does nothing about the reverse: a LATER box message overtaking an
 * EARLIER FIFO message still in flight, because the receiver drains the boxes
 * before it reads the FIFO head.
 *
 * The answer is a route decision rather than a wait. While this endpoint has an
 * entry outstanding on a peer's FIFO, a message that could have gone in that
 * peer's box goes on the FIFO instead, where it is ordered behind the earlier
 * message by the queue itself. No spin and no wait: the fallback path is the
 * unmodified one, and reaching it is the whole point, so the refusal is
 * reported as SM2_FBOX_REROUTE and never as -FI_EAGAIN. Returning -FI_EAGAIN
 * here would reach the application, which may legitimately retry fi_send()
 * without ever progressing the endpoint, and the condition only clears when
 * this endpoint reaps its own returns.
 *
 * Cost on the send path when nothing is outstanding, which is the common case
 * and the one the fast box exists for: one load from a line already dirtied by
 * the send, and one branch that predicts taken.
 */
static inline bool sm2_fifo_outstanding(struct sm2_ep *ep, sm2_gid_t peer_gid)
{
	return ep->fifo_out[peer_gid] != 0;
}

/*
 * Record that an entry of ours is on a peer's FIFO, so the return leg knows
 * which peer to credit. Keyed by freestack index, which costs a division on a
 * path that already pops an entry and traverses a queue.
 */
static inline void sm2_fifo_out_track(struct sm2_ep *ep, sm2_gid_t peer_gid,
				      struct sm2_xfer_entry *xfer_entry)
{
	int16_t idx;

	/* With the gate off there is no box to order against, and this
	 * endpoint has no fifo_dest. Both call sites are on the ordinary FIFO
	 * send path, so without this test every send in a build with the box
	 * compiled in but switched off would pay the index division and two
	 * array touches - and the gate's whole claim is that the unmodified
	 * path is what runs. Not measurable at the one-way latency this
	 * provider has, see r5h-knob-warning-and-baseline-step.md; it is here
	 * because the claim has to be true, not because a number moved. */
	if (!sm2_fbox_enabled)
		return;

	idx = smr_freestack_get_index(sm2_freestack(ep->self_region),
				      (char *) xfer_entry);

	if (OFI_UNLIKELY(idx < 0 || (size_t) idx >= sm2_num_xfer_entries))
		return;

	ep->fifo_dest[idx] = (int16_t) peer_gid;
	ep->fifo_out[peer_gid]++;
}

/* Credit the peer an entry was sent to, as it comes home. */
static inline void sm2_fifo_out_release(struct sm2_ep *ep,
					struct sm2_xfer_entry *xfer_entry)
{
	int16_t idx;
	int16_t dest;

	/* Same reason as sm2_fifo_out_track: this runs from
	 * sm2_progress_return() on every entry that comes home, box or no
	 * box. */
	if (!sm2_fbox_enabled)
		return;

	idx = smr_freestack_get_index(sm2_freestack(ep->self_region),
				      (char *) xfer_entry);

	if (OFI_UNLIKELY(idx < 0 || (size_t) idx >= sm2_num_xfer_entries))
		return;

	dest = ep->fifo_dest[idx];
	if (dest < 0)
		return;

	ep->fifo_dest[idx] = -1;
	if (ep->fifo_out[dest])
		ep->fifo_out[dest]--;
}

/* One-time claim of a box in the peer's region.  Takes the lowest free index,
 * so a receiver that has seen n boxes claimed knows they are 0..n-1. */
static inline void sm2_fbox_out_claim(struct sm2_ep *ep, sm2_gid_t peer_gid)
{
	struct sm2_fbox_out *out = &ep->fbox_out[peer_gid];
	struct sm2_region *peer_region;
	struct sm2_fbox_meta *meta;
	uintptr_t expect;
	int i;

	peer_region = sm2_peer_region(ep, peer_gid);

	for (i = 0; i < sm2_fbox_num; i++) {
		meta = sm2_fbox_meta(peer_region, i);
		expect = 0;
		if (!atomic_compare_exchange(&meta->owner_gid_p1, &expect,
					     (uintptr_t) ep->gid + 1))
			continue;

		out->meta = meta;
		out->start = 0;
		out->end = 0;
		out->seq = 0;
		/* Published last: nothing above may be reordered past the
		 * pointer a later send tests to decide the box is usable. */
		atomic_wmb();
		out->ring = sm2_fbox_ring(peer_region, i);
		ep->fbox_out_count++;
		return;
	}

	/* Every slot in that peer's region is taken. Never ask again: this
	 * send and every later one to this peer go over the FIFO, which is
	 * the unmodified path and is correct, only slower. */
	out->tried = true;
	FI_INFO(&sm2_prov, FI_LOG_EP_CTRL,
		"all %zu fast box slots in peer %u's region are claimed, this "
		"peer will use the FIFO\n",
		sm2_fbox_num, peer_gid);
}

/* Reserve room for one entry and draw its sequence number.  Called with
 * ep->util_ep.lock held, which the send path already takes: the number must
 * be drawn under the same lock as the slot, or two senders to one peer swap
 * numbers and the receiver waits forever for a number that never comes. */
static inline uint8_t *sm2_fbox_reserve(struct sm2_fbox_out *out,
					uint32_t data_size, uint16_t *seq)
{
	uint64_t need = sm2_fbox_align(data_size + sizeof(uint64_t));
	uint64_t avail;
	uint8_t *dst;

	/* Same refusal rule as btl/sm: never let one message take more than a
	 * quarter of the box.  With a 16 KiB box this never fires for the
	 * inject range. */
	if (OFI_UNLIKELY(data_size > (sm2_fbox_size >> 2)))
		return NULL;

	avail = sm2_fbox_out_free(out);
	dst = out->ring + (out->end & SM2_FBOX_OFFSET_MASK);

	if (OFI_UNLIKELY(avail < need)) {
		/* Only now is it worth reading the receiver's offset. */
		out->start = out->meta->start;
		atomic_rmb();
		avail = sm2_fbox_out_free(out);

		/* At the end of the ring with a gap too small for the entry:
		 * mark the gap to be skipped and start again at offset 0. */
		if (OFI_UNLIKELY(avail > 0 && avail < need &&
				 ((out->end + avail) & SM2_FBOX_OFFSET_MASK) ==
					 0)) {
			uint64_t gap = avail;

			out->end += gap;
			avail = sm2_fbox_out_free(out);
			if (OFI_UNLIKELY(avail < need)) {
				out->end -= gap;
				return NULL;
			}

			*(volatile uint64_t *) out->ring = 0;
			atomic_wmb();
			sm2_fbox_set_hdr(dst, SM2_FBOX_TAG_SKIP, out->seq++,
					 (uint32_t) (gap - sizeof(uint64_t)));
			dst = out->ring;
		}

		if (avail < need)
			return NULL;
	}

	*seq = out->seq++;
	out->end += need;

	/* Leave the next header reading as tag 0 so the receiver stops there. */
	if (avail > need) {
		*(volatile uint64_t *) (out->ring +
					(out->end & SM2_FBOX_OFFSET_MASK)) = 0;
		atomic_wmb();
	}

	return dst;
}

/* Inject send over the fast box.  Returns FI_SUCCESS, or -FI_EAGAIN when the
 * caller should fall back to the FIFO path. */
static inline ssize_t sm2_fbox_send(struct sm2_ep *ep, sm2_gid_t peer_gid,
				    uint32_t op, uint64_t tag, uint64_t data,
				    uint64_t op_flags, struct ofi_mr **mr,
				    const struct iovec *iov, size_t iov_count,
				    size_t total_len, void *context)
{
	struct sm2_fbox_out *out = &ep->fbox_out[peer_gid];
	struct sm2_xfer_entry *xfer;
	uint32_t data_size;
	uint16_t seq;
	uint8_t *dst;
	ssize_t copied;

	/* FI_ORDER_SAS, second half: an earlier message of ours is still on
	 * this peer's FIFO, so this one goes there too and is ordered behind
	 * it by the queue. Checked before anything else, including the claim,
	 * because it is the cheapest test and the one that must not be
	 * skipped.
	 *
	 * SM2_FBOX_REROUTE, not -FI_EAGAIN: the caller must route to the FIFO,
	 * and only this function knows which of its two refusals this is. */
	if (OFI_UNLIKELY(sm2_fbox_sas && sm2_fifo_outstanding(ep, peer_gid))) {
		ep->fbox_sas_fifo++;
		return SM2_FBOX_REROUTE;
	}

	if (OFI_UNLIKELY(!out->ring)) {
		if (out->tried) {
			ep->fbox_capped++;
			return -FI_EAGAIN;
		}
		/* Cap 1: enough traffic with this peer to be worth a slot. */
		if (++out->sends < sm2_fbox_threshold)
			return -FI_EAGAIN;
		/* Cap 2: how many boxes this sender will hold at all. */
		if (ep->fbox_out_count >= sm2_fbox_out_max) {
			out->tried = true;
			ep->fbox_capped++;
			FI_INFO(&sm2_prov, FI_LOG_EP_CTRL,
				"this endpoint already holds %zu fast boxes, "
				"peer %u will use the FIFO\n",
				sm2_fbox_out_max, peer_gid);
			return -FI_EAGAIN;
		}
		/* Cap 3, inside the claim: slots the receiver reserved. */
		sm2_fbox_out_claim(ep, peer_gid);
		if (!out->ring)
			return -FI_EAGAIN;
	}

	data_size = (uint32_t) (sizeof(struct sm2_xfer_hdr) + total_len);

	dst = sm2_fbox_reserve(out, data_size, &seq);
	if (OFI_UNLIKELY(!dst))
		return -FI_EAGAIN;

	xfer = (struct sm2_xfer_entry *) (dst + sizeof(uint64_t));

	sm2_generic_format(xfer, ep->gid, op, tag, data, op_flags, context);
	xfer->hdr.proto = sm2_proto_inject;
	xfer->hdr.proto_flags = SM2_FBOX;
	xfer->hdr.next = 0;

	if (sm2_inline_copy_ok(mr, iov_count, total_len) &&
	    iov[0].iov_len >= total_len) {
		memcpy(xfer->user_data, iov[0].iov_base, total_len);
		copied = total_len;
		sm2_copy_stats.tx_inline++;
	} else {
		copied = ofi_copy_from_mr_iov(xfer->user_data, total_len, mr,
					      iov, iov_count, 0);
		sm2_copy_stats.tx_general++;
	}
	if (OFI_UNLIKELY(copied < 0 || (size_t) copied != total_len)) {
		/* Give the slot back: nothing has been published, so winding
		 * end and seq back is enough. */
		out->end -= sm2_fbox_align(data_size + sizeof(uint64_t));
		out->seq--;
		return copied < 0 ? copied : -FI_EAGAIN;
	}
	xfer->hdr.size = total_len;

	sm2_fbox_set_hdr(dst, SM2_FBOX_TAG_MSG, seq, data_size);
	ep->fbox_sent++;
	return FI_SUCCESS;
}

/*
 * FI_ORDER_SAS across the two paths.
 *
 * sm2 advertises FI_ORDER_SAS in all four attribute blocks, so two message
 * sends to one peer must arrive in the order they were issued. A fast box and
 * the FIFO are independent queues: a message in the box and a later one on the
 * FIFO can be consumed in either order, because the receiver drains the boxes
 * first and then reads the FIFO head.
 *
 * The rule this implements: once a peer holds a box, every inject-protocol
 * message to it goes through the box, and any message forced onto the FIFO
 * instead - CMA, IPC, or a box with no room - first waits until the receiver's
 * published read offset shows the box drained.
 *
 * "Waits" is one re-read of the receiver's published offset, not a spin.
 * Returns FI_SUCCESS when the box is empty, or there is no box, and
 * -FI_EAGAIN when it is not: the application retries after progressing its
 * endpoint, which is what -FI_EAGAIN means.
 *
 * It does not spin because spinning buys nothing here. Only the receiver can
 * empty the box, and it publishes its read offset once per poll batch, so
 * either that store has landed - which the first read sees - or the receiver
 * is not polling, which no amount of waiting in the sender changes. Measured
 * across six orders of magnitude of spin budget, 1 to 1000000: every budget
 * gives the same outcome, 15 boxes already empty, 1 drained, 1 refused, and
 * the one that drained did so on spin 0 at every budget. What the budget does
 * change is the cost of a refusal, exactly linearly: 0.100 us at 100 spins,
 * 5.51 at 10000, 54.6 at 100000, 545 at 1000000, against 0.070 us for a send
 * that goes through. A refusal is returned to the application, which retries,
 * so a budget of 100000 makes every turn of an ordinary retry loop cost 780
 * times a successful send while the receiver it is waiting for gets no
 * nearer to polling.
 */
static inline ssize_t sm2_fbox_drain(struct sm2_ep *ep, sm2_gid_t peer_gid)
{
	struct sm2_fbox_out *out = &ep->fbox_out[peer_gid];

	if (!out->ring || out->start == out->end)
		return FI_SUCCESS;

	out->start = out->meta->start;
	atomic_rmb();
	if (out->start == out->end) {
		ep->fbox_drains++;
		return FI_SUCCESS;
	}

	ep->fbox_drain_busy++;
	return -FI_EAGAIN;
}

/* True once this peer holds a box, so a message that cannot use it has to be
 * ordered against what the box still holds. */
static inline bool sm2_fbox_active(struct sm2_ep *ep, sm2_gid_t peer_gid)
{
	/* Building with -DSM2_FBOX_TEST_NO_SAS=1 turns the ordering rule off,
	 * so the hazard it prevents can be provoked and seen, which is the
	 * only way to know the rule does anything. It is a build flag and not
	 * a runtime one because with the rule off sm2 advertises FI_ORDER_SAS
	 * and does not honour it, silently; see sm2.h. */
	return sm2_fbox_sas && ep->fbox_out[peer_gid].ring != NULL;
}

int sm2_fbox_dispatch(struct sm2_ep *ep, struct sm2_xfer_entry *xfer_entry);

/* Drain one box.  Returns how many entries were consumed. */
static inline int sm2_fbox_poll_one(struct sm2_ep *ep, struct sm2_fbox_in *in)
{
	union sm2_fbox_hdr hdr;
	uint64_t off;
	int n = 0;

	for (; n < SM2_FBOX_POLL_COUNT; n++) {
		off = in->start & SM2_FBOX_OFFSET_MASK;
		hdr = sm2_fbox_read_hdr(in->ring + off);

		if (hdr.data.tag == 0 || hdr.data.seq != in->seq)
			break;

		in->seq++;
		atomic_rmb();

		if (OFI_LIKELY(hdr.data.tag == SM2_FBOX_TAG_MSG)) {
			struct sm2_xfer_entry *xfer =
				(struct sm2_xfer_entry *) (in->ring + off +
							   sizeof(uint64_t));

			/* The payload is copied out, or copied to an
			 * xfer_ctx when the receive is not yet posted,
			 * before start moves, so the sender may reuse the
			 * slot the moment it sees the new start. */
			if (sm2_fbox_trace)
				FI_WARN(&sm2_prov, FI_LOG_EP_CTRL,
					"TRACE box_poll gid=%u entry=%p "
					"proto=%u proto_flags=0x%x size=%zu\n",
					ep->gid, (void *) xfer, xfer->hdr.proto,
					xfer->hdr.proto_flags,
					(size_t) xfer->hdr.size);
			if (sm2_fbox_dispatch(ep, xfer))
				break;
			ep->fbox_recvd++;
		}

		in->start += sm2_fbox_align(hdr.data.size + sizeof(uint64_t));
	}

	if (n) {
		/* One plain store, once per batch: this is the whole of the
		 * back pressure the sender ever reads. */
		atomic_mb();
		in->meta->start = in->start;
	}

	return n;
}

/* Learn about a box claimed since we last looked.  Only ever runs on a poll
 * that found nothing, so it is never on a message's arrival path. */
static inline void sm2_fbox_in_discover(struct sm2_ep *ep)
{
	struct sm2_fbox_meta *meta;
	struct sm2_fbox_in *in;

	if (ep->fbox_in_count >= (int) sm2_fbox_num)
		return;

	meta = sm2_fbox_meta(ep->self_region, ep->fbox_in_count);
	if (!meta->owner_gid_p1)
		return;

	atomic_rmb();
	in = &ep->fbox_in[ep->fbox_in_count];
	in->meta = meta;
	in->ring = sm2_fbox_ring(ep->self_region, ep->fbox_in_count);
	in->start = 0;
	in->seq = 0;
	ep->fbox_in_count++;
}

static inline int sm2_fbox_check(struct sm2_ep *ep)
{
	int i, n = 0;

	for (i = 0; i < ep->fbox_in_count; i++)
		n += sm2_fbox_poll_one(ep, &ep->fbox_in[i]);

	if (!n)
		sm2_fbox_in_discover(ep);

	return n;
}

#endif /* _SM2_FBOX_H_ */
