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

#ifndef _UTIL_SRX_POST_QUEUE_H_
#define _UTIL_SRX_POST_QUEUE_H_

#include <rdma/fabric.h>
#include <rdma/fi_errno.h>

#include <ofi_list.h>
#include <ofi_indexer.h>

/*
 * The queue a posted receive goes on, for a source address the application
 * supplied rather than one a provider resolved.
 *
 * FI_ADDR_UNSPEC is the application asking for an undirected receive, and gets
 * the queue searched for any sender.  A directed receive names one peer, so an
 * address the per-source array cannot hold is a permanent error in the request:
 * answering it with the undirected queue would widen what was asked for, and
 * that is the difference between this side and the receive side, where an
 * address with no per-source queue simply means the peer has none.  A NULL from
 * an address that is in range is the array failing to grow, which is transient.
 *
 * It lives in a header of its own, with no dependency beyond the two list and
 * array headers it indexes through, so prov/util/test can link it without the
 * library.  The three answers below are what that test asserts, and a test that
 * cannot distinguish them cannot tell this function from the assert it replaced.
 */
static inline struct slist *util_srx_post_queue(struct ofi_dyn_arr *arr,
						struct slist *any_queue,
						fi_addr_t addr, ssize_t *err)
{
	struct slist *queue;

	if (addr == FI_ADDR_UNSPEC)
		return any_queue;

	if (addr > OFI_IDX_MAX_INDEX) {
		*err = -FI_EINVAL;
		return NULL;
	}

	queue = ofi_array_at(arr, addr);
	if (!queue)
		*err = -FI_ENOMEM;

	return queue;
}

/*
 * Whether the post side may proceed with this source address at all.
 *
 * util_srx_src_keyed() answers a narrower question - can this address key a
 * per-source queue - and it is false for two addresses that must be handled
 * differently: FI_ADDR_UNSPEC, where searching the queues for any sender is
 * precisely what the application asked for, and an address above
 * OFI_IDX_MAX_INDEX, where it is not.  The post side used to search the
 * unexpected queues before reaching the refusal in util_srx_post_queue()
 * above, so a directed receive naming an address the array cannot hold
 * matched another peer's message and returned success, and the FI_MULTI_RECV
 * path returned -FI_EINVAL after delivering completions for it.  Asked before
 * the search, this keeps the two cases apart.
 */
static inline bool util_srx_src_postable(fi_addr_t addr)
{
	return addr == FI_ADDR_UNSPEC || addr <= OFI_IDX_MAX_INDEX;
}

#endif /* _UTIL_SRX_POST_QUEUE_H_ */
