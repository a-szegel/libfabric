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
 * What ofi_array_at() does with an index the array cannot hold.
 *
 * These arrays are indexed by fi_addr_t, and an fi_addr_t on an endpoint with
 * FI_AV_USER_ID is whatever value the application chose - it is not a handle
 * the provider minted and can vouch for.  ofi_array_at() used to take the
 * index as int and assert the bound:
 *
 *	static inline void *ofi_array_at(struct ofi_dyn_arr *arr, int index)
 *	{
 *		assert(index <= OFI_IDX_MAX_INDEX);
 *
 * configure.ac puts -DNDEBUG in CFLAGS for every build that is not
 * --enable-debug, so in anything anyone installs that assert is absent and the
 * narrowing is what remains: a user id of 2^32 becomes int 0 and the call
 * returns element 0 - a real pointer to the wrong peer's queue, silently.  The
 * bound is now tested rather than asserted, and the index is 64 bits so there
 * is nothing to narrow before the test.
 *
 * Needs neither the library nor cmocka: everything under test is in
 * ofi_indexer.h, and ofi_array_grow(), its one external, is defined here.
 */

/* config.h first: it carries _GNU_SOURCE, which linux/osd.h needs before
 * any system header is parsed.  Same order the tree's own sources use. */
#include <config.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>

#include <ofi_indexer.h>

static int failures;

#define CHECK(cond, fmt, ...)						\
	do {								\
		if (!(cond)) {						\
			printf("FAIL %s:%d: " fmt "\n",			\
			       __func__, __LINE__, ##__VA_ARGS__);	\
			failures++;					\
		}							\
	} while (0)

int ofi_array_grow(struct ofi_dyn_arr *arr, int index)
{
	int c = ofi_idx_chunk_id(index);

	arr->chunk[c] = calloc(OFI_IDX_CHUNK_SIZE, arr->item_size);
	if (!arr->chunk[c]) {
		errno = ENOMEM;
		return -1;
	}
	return index;
}

static void arr_init(struct ofi_dyn_arr *arr)
{
	ofi_array_init(arr, sizeof(uint64_t), NULL);
}

static void arr_destroy(struct ofi_dyn_arr *arr)
{
	size_t i;

	for (i = 0; i < OFI_IDX_MAX_CHUNKS; i++)
		free(arr->chunk[i]);
}

/* Every index up to and including the largest holdable one is served. */
static void test_in_range_indices_are_served(void)
{
	struct ofi_dyn_arr arr;
	const uint64_t in[] = { 0, 1, 1023, 1024, 65535, OFI_IDX_MAX_INDEX };
	size_t i;

	arr_init(&arr);
	for (i = 0; i < sizeof(in) / sizeof(in[0]); i++)
		CHECK(ofi_array_at(&arr, in[i]) != NULL,
		      "index %ju was refused and should not be",
		      (uintmax_t) in[i]);
	arr_destroy(&arr);
}

/*
 * Above the bound the answer is NULL, not a pointer.  2^32 is the case the old
 * narrowing turned into index 0, so it is checked both ways round: NULL, and
 * not the same pointer index 0 gives.
 */
static void test_above_the_bound_is_null(void)
{
	struct ofi_dyn_arr arr;
	const uint64_t over[] = {
		OFI_IDX_MAX_INDEX + 1,
		1ULL << 20,
		1ULL << 32,
		(1ULL << 32) + 1,
		UINT64_MAX,
	};
	void *zero;
	size_t i;

	arr_init(&arr);
	zero = ofi_array_at(&arr, 0);
	CHECK(zero != NULL, "index 0 was refused, so the comparison below is void");

	for (i = 0; i < sizeof(over) / sizeof(over[0]); i++) {
		void *p = ofi_array_at(&arr, over[i]);

		CHECK(p == NULL, "index %ju returned %p, expected NULL",
		      (uintmax_t) over[i], p);
		CHECK(p != zero, "index %ju returned the element index 0 gives,"
		      " which is the narrowing fault", (uintmax_t) over[i]);
	}
	arr_destroy(&arr);
}

/*
 * The bound is exactly OFI_IDX_MAX_INDEX: one below is served, one above is
 * refused.  Stated as its own case because an off-by-one here is a wrong peer
 * rather than an error.
 */
static void test_the_boundary_is_where_it_says(void)
{
	struct ofi_dyn_arr arr;

	arr_init(&arr);
	CHECK(ofi_array_at(&arr, OFI_IDX_MAX_INDEX) != NULL,
	      "OFI_IDX_MAX_INDEX itself was refused");
	CHECK(ofi_array_at(&arr, OFI_IDX_MAX_INDEX + 1) == NULL,
	      "one past OFI_IDX_MAX_INDEX was served");
	arr_destroy(&arr);
}

/*
 * How far ofi_array_at() agrees with ofi_idm_lookup(), which is the function
 * the commit message says it was made to agree with.
 *
 * The agreement is the bound, and it stops below 2^32: ofi_idm_lookup() takes
 * the index as int, so a user id of 2^32 is narrowed to 0 and served out of
 * chunk 0, while ofi_array_at() refuses it.  That is the half of the citation
 * a reader would not expect, so it is the half this case pins.
 *
 * What this case deliberately does not check is ofi_idm_lookup()'s answer
 * above the bound.  There is no memory up there to disagree about: an index
 * past OFI_IDX_MAX_INDEX has a chunk id past the end of chunk[], so with the
 * bound deleted the function reads out of bounds, which is undefined.  Driven
 * both ways at this tree's own flags (-O2 -DNDEBUG, gcc 7.3.1): with the
 * bound deleted the read of idm.chunk[1024] still answers NULL - the compiler
 * folds the out-of-bound load rather than reading the count[] that follows -
 * and it answers NULL whether the chunk below is populated or not.  So an
 * above-bound check on ofi_idm_lookup() cannot fail however the map is set
 * up, and it is not written.  ofi_array_at()'s own above-bound answer is
 * checked: there the bound is all that stands between the call and a wild
 * ofi_array_grow(), and deleting it kills this binary.
 */
static void *idm_chunk_zero[OFI_IDX_CHUNK_SIZE];

static void test_how_far_it_agrees_with_ofi_idm_lookup(void)
{
	const uint64_t over_32_bits = 1ULL << 32;
	struct index_map idm;
	struct ofi_dyn_arr arr;
	int item = 1;

	/* One real chunk, holding index 0, so that an answer from the map
	 * means something.  Set directly rather than through ofi_idm_set(),
	 * which is an external, the same way this file defines
	 * ofi_array_grow() itself. */
	memset(&idm, 0, sizeof(idm));
	memset(idm_chunk_zero, 0, sizeof(idm_chunk_zero));
	idm.chunk[ofi_idx_chunk_id(0)] = idm_chunk_zero;
	idm.count[ofi_idx_chunk_id(0)] = 1;
	idm_chunk_zero[ofi_idx_offset(0)] = &item;

	arr_init(&arr);

	CHECK(ofi_idm_lookup(&idm, 0) == &item,
	      "ofi_idm_lookup() did not serve an index it holds");

	/* Where the agreement stops.  The value is passed uncast, so the
	 * narrowing happens in the call to ofi_idm_lookup() and the width of
	 * its parameter is what the check is reading: writing (int) here
	 * instead would narrow in the test and the check would pass however
	 * wide the parameter became.  The conversion is implementation-defined
	 * rather than undefined, and every compiler this tree builds with
	 * truncates. */
	CHECK(ofi_idm_lookup(&idm, over_32_bits) == &item,
	      "ofi_idm_lookup() did not narrow 2^32 to index 0, so the"
	      " agreement is wider than the commit message claims");
	CHECK(ofi_array_at(&arr, over_32_bits) == NULL,
	      "ofi_array_at() served 2^32, which is the narrowing fault");

	CHECK(ofi_array_at(&arr, OFI_IDX_MAX_INDEX + 1) == NULL,
	      "ofi_array_at() served an index above the bound");

	arr_destroy(&arr);
}

int main(void)
{
	/* Unbuffered: a wrong answer from any of these functions is an
	 * out-of-bound access, so the run after a FAIL may well crash, and a
	 * buffered FAIL line is lost when it does - leaving a bare signal and
	 * nothing to read.  Driven: with the bound deleted from
	 * ofi_array_at() this binary dies, and the difference between knowing
	 * why and not knowing is this line. */
	setvbuf(stdout, NULL, _IONBF, 0);

	test_in_range_indices_are_served();
	test_above_the_bound_is_null();
	test_the_boundary_is_where_it_says();
	test_how_far_it_agrees_with_ofi_idm_lookup();

	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	printf("ofi_array_at bound: all checks passed\n");
	return 0;
}
