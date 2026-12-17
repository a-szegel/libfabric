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

#ifndef _FI_EXT_SM2_H_
#define _FI_EXT_SM2_H_

#include <stdint.h>
#include <stddef.h>
#include <rdma/fabric.h>
#include <rdma/fi_endpoint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Endpoint extension ops, obtained with
 *
 *   struct fi_sm2_ops_ep *ops;
 *   fi_open_ops(&ep->fid, FI_SM2_EP_OPS, 0, (void **) &ops, NULL);
 *
 * which returns -FI_ENOSYS on any endpoint that is not sm2's.
 */
#define FI_SM2_EP_OPS "sm2 ep ops"

/*
 * What the fast box did on this endpoint, readable while the job runs.
 *
 * The same counters are printed when the endpoint closes, and two of them are
 * reported from the paths that produce them, but both of those are log lines:
 * they require FI_LOG_LEVEL to be set, which it is not by default, so a job
 * that wants to know what its own fast box is doing cannot find out from the
 * library without this.
 *
 * box_share is not a field. A caller computes it from fbox_sent and
 * fifo_inject_sent, which is every inject send this endpoint made.
 *
 * The counters are read without a lock. They are plain 64-bit counts written
 * by the thread that owns the endpoint, and the fast box is single threaded,
 * so a reader racing a sender can see a count one behind. That is a
 * statistic, not a state machine.
 */
struct fi_sm2_box_stats {
	/* Set by the caller to sizeof(struct fi_sm2_box_stats) as the caller's
	 * header declares it. The provider fills whichever of the two sizes is
	 * smaller and writes back how much it filled, so an old caller with a
	 * new library and a new caller with an old library both work. */
	size_t size;
	uint64_t fbox_sent;	  /* inject sends carried by a fast box */
	uint64_t fbox_recvd;	  /* fast box entries consumed */
	uint64_t fifo_inject_sent; /* inject sends that took the FIFO */
	uint64_t capped;	  /* sends that wanted a box and could not
				     have one: slots or the per-endpoint cap */
	uint64_t sas_fifo;	  /* sends the ordering rule put on the FIFO
				     because an earlier one is outstanding */
	uint64_t drains;	  /* waits for a peer's ring to empty that
				     found it empty */
	uint64_t drain_busy;	  /* waits that found it not empty, which is
				     the stall */
	uint64_t rejected;	  /* box entries the dispatch check refused */
	size_t boxes_held;	  /* slots this endpoint currently holds */
	int enabled;		  /* whether the fast box is on at all */
};

struct fi_sm2_ops_ep {
	/* Fills stats for this endpoint. -FI_EINVAL if stats is NULL or its
	 * size is too small to hold any counter. */
	int (*get_box_stats)(struct fid_ep *ep,
			     struct fi_sm2_box_stats *stats);
};

#ifdef __cplusplus
}
#endif

#endif /* _FI_EXT_SM2_H_ */
