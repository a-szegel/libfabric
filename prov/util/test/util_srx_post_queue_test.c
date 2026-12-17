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
 * What a posted receive's source address is allowed to be, and what each kind
 * of refusal is called.
 *
 * Before util_srx_post_queue() existed the post path read
 *
 *	queue = addr == FI_ADDR_UNSPEC ? &srx->msg_queue :
 *		ofi_array_at(&srx->src_recv_queues, addr);
 *	assert(queue);
 *
 * and configure.ac puts -DNDEBUG in CFLAGS for every build that is not
 * --enable-debug, so the assert is absent from anything anyone installs and a
 * NULL queue was dereferenced.  The two reasons for that NULL are different
 * kinds of thing - an address the array can never hold is a permanent error in
 * the request, an address in range that would not fit is the allocator failing
 * right now - and the caller has to tell them apart to pick a return code.
 *
 * So the three answers are the contract, and this checks all three.  It needs
 * neither the library nor cmocka: the function under test is the whole of
 * util_srx_post_queue.h, and the one external it reaches, ofi_array_grow(), is
 * defined here so the allocation failure is forceable rather than hoped for.
 */

/* config.h first: it carries _GNU_SOURCE, which linux/osd.h needs before
 * any system header is parsed.  Same order the tree's own sources use. */
#include <config.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>

#include "util_srx_post_queue.h"

static int failures;

#define CHECK(cond, fmt, ...)						\
	do {								\
		if (!(cond)) {						\
			printf("FAIL %s:%d: " fmt "\n",			\
			       __func__, __LINE__, ##__VA_ARGS__);	\
			failures++;					\
		}							\
	} while (0)

/*
 * ofi_array_grow() is declared in ofi_indexer.h and defined in src/indexer.c,
 * which would drag the library in.  Defining it here keeps the test standalone
 * and, more usefully, makes "the array cannot grow" a case the test can ask
 * for: grow_fails says what the next call answers.
 */
static int grow_fails;
static int grow_calls;

int ofi_array_grow(struct ofi_dyn_arr *arr, int index)
{
	int c = ofi_idx_chunk_id(index);

	grow_calls++;
	if (grow_fails) {
		errno = ENOMEM;
		return -1;
	}

	arr->chunk[c] = calloc(OFI_IDX_CHUNK_SIZE, arr->item_size);
	if (!arr->chunk[c])
		return -1;

	/* The real one returns the index, not zero; ofi_array_at() tests < 0. */
	return index;
}

static void arr_init(struct ofi_dyn_arr *arr)
{
	memset(arr, 0, sizeof(*arr));
	ofi_array_init(arr, sizeof(struct slist), NULL);
}

static void arr_destroy(struct ofi_dyn_arr *arr)
{
	size_t i;

	for (i = 0; i < OFI_IDX_MAX_CHUNKS; i++)
		free(arr->chunk[i]);
}

/* FI_ADDR_UNSPEC is an undirected receive and gets the any-sender queue. */
static void test_unspec_takes_the_any_queue(void)
{
	struct ofi_dyn_arr arr;
	struct slist any_queue;
	ssize_t err = 0;
	struct slist *q;

	arr_init(&arr);
	slist_init(&any_queue);

	q = util_srx_post_queue(&arr, &any_queue, FI_ADDR_UNSPEC, &err);
	CHECK(q == &any_queue, "unspec did not get the any-sender queue");
	CHECK(err == 0, "unspec set err to %zd, expected it untouched", err);
	CHECK(grow_calls == 0, "unspec touched the array (%d grow calls)",
	      grow_calls);

	arr_destroy(&arr);
}

/*
 * An address above what the array can hold is a permanent error in the
 * request, and must be named -FI_EINVAL rather than quietly becoming the
 * undirected queue.  The pre-fix code answered it with a NULL and an assert.
 */
static void test_above_the_bound_is_einval(void)
{
	struct ofi_dyn_arr arr;
	struct slist any_queue;
	struct slist *q;
	size_t i;
	const fi_addr_t over[] = {
		OFI_IDX_MAX_INDEX + 1,
		1ULL << 32,		/* narrowing this to int gives 0 */
		0xfffffffffffffffULL - 1,
	};

	arr_init(&arr);
	slist_init(&any_queue);

	for (i = 0; i < sizeof(over) / sizeof(over[0]); i++) {
		ssize_t err = 0;

		q = util_srx_post_queue(&arr, &any_queue, over[i], &err);
		CHECK(q == NULL, "addr %ju returned a queue",
		      (uintmax_t) over[i]);
		CHECK(q != &any_queue, "addr %ju became the any-sender queue",
		      (uintmax_t) over[i]);
		CHECK(err == -FI_EINVAL,
		      "addr %ju set err %zd, expected -FI_EINVAL (%d)",
		      (uintmax_t) over[i], err, -FI_EINVAL);
	}

	arr_destroy(&arr);
}

/* The largest address the array can hold is in range, not over it. */
static void test_the_bound_itself_is_in_range(void)
{
	struct ofi_dyn_arr arr;
	struct slist any_queue;
	ssize_t err = 0;
	struct slist *q;

	arr_init(&arr);
	slist_init(&any_queue);
	grow_fails = 0;

	q = util_srx_post_queue(&arr, &any_queue, OFI_IDX_MAX_INDEX, &err);
	CHECK(q != NULL, "the largest holdable address was refused");
	CHECK(q != &any_queue, "a directed receive got the any-sender queue");
	CHECK(err == 0, "an in-range address set err to %zd", err);

	arr_destroy(&arr);
}

/*
 * An in-range address whose chunk cannot be allocated is the other NULL, and
 * it is -FI_ENOMEM: transient, and a different answer from the one above.
 */
static void test_allocation_failure_is_enomem(void)
{
	struct ofi_dyn_arr arr;
	struct slist any_queue;
	ssize_t err = 0;
	struct slist *q;

	arr_init(&arr);
	slist_init(&any_queue);
	grow_fails = 1;
	grow_calls = 0;

	q = util_srx_post_queue(&arr, &any_queue, 7, &err);
	CHECK(grow_calls == 1, "the array was not asked to grow");
	CHECK(q == NULL, "a failed allocation still returned a queue");
	CHECK(err == -FI_ENOMEM,
	      "a failed allocation set err %zd, expected -FI_ENOMEM (%d)",
	      err, -FI_ENOMEM);

	grow_fails = 0;
	arr_destroy(&arr);
}

/*
 * The two failures must not be the same value, which is the whole point of
 * telling them apart: a caller returning one for the other tells the
 * application to retry a request that can never succeed, or gives up on one
 * that would.
 *
 * Both answers are taken from the function, not from the two macros.  Written
 * as CHECK(-FI_EINVAL != -FI_ENOMEM, ...) this case compared two constants and
 * the compiler settled it: it would have passed with both paths returning the
 * same thing, which is the only way it can ever be wrong.
 */
static void test_the_two_failures_differ(void)
{
	struct ofi_dyn_arr arr;
	struct slist any_queue;
	ssize_t out_of_range = 0, allocation = 0;
	struct slist *q;

	arr_init(&arr);
	slist_init(&any_queue);

	grow_fails = 0;
	q = util_srx_post_queue(&arr, &any_queue, OFI_IDX_MAX_INDEX + 1,
				&out_of_range);
	CHECK(q == NULL, "an address above the bound returned a queue");

	grow_fails = 1;
	q = util_srx_post_queue(&arr, &any_queue, 7, &allocation);
	CHECK(q == NULL, "a failed allocation returned a queue");
	grow_fails = 0;

	CHECK(out_of_range != allocation,
	      "both refusals answered %zd, so nothing distinguishes them",
	      out_of_range);

	arr_destroy(&arr);
}

int main(void)
{
	test_unspec_takes_the_any_queue();
	test_above_the_bound_is_einval();
	test_the_bound_itself_is_in_range();
	test_allocation_failure_is_enomem();
	test_the_two_failures_differ();

	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	printf("util_srx_post_queue: all checks passed\n");
	return 0;
}
