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
 * What the wait API does with a descriptor it cannot serve.
 *
 * One shape, four sites.  A CQ, EQ or counter opened with FI_WAIT_NONE has no
 * wait object at all; a FI_WAIT_YIELD object has one whose wait_try was never
 * assigned; a CQ bound to a wait set has a wait object it does not own.  Each
 * of those used to reach a dereference, in ofi_trywait(), ofi_cq_sreadfrom(),
 * xnet_trywait() and rxd_cq_sreadfrom(), and the preconditions that should
 * have stopped them were assert()s - which configure.ac:155 removes with
 * -DNDEBUG from every build that is not --enable-debug.
 *
 * This test covers the two pieces of that shape which live in prov/util and
 * are therefore the same code for every provider that uses the shared layer:
 *
 *   ofi_trywait()		  the predicate and its answer, -FI_ENOSYS
 *   ofi_cq_warn_no_own_wait()	  the answer the two fi_cq_sread guards share,
 *				  -FI_EINVAL, and which of the two conditions
 *				  it reports
 *
 * Both are called directly on hand-built fids.  Neither needs a fabric, a
 * provider or a socket, because both read only the fclass and the wait pointer
 * of the object handed to them - everything provider-specific in those
 * functions happens after the guard returns.
 *
 * Two things this deliberately does NOT cover, so that the gap is written down
 * rather than implied:
 *
 *   - prov/tcp's xnet_trywait() and prov/rxd's rxd_cq_sreadfrom() are each a
 *     provider's own copy of the predicate.  The first reaches it through a
 *     static helper and the second is guarded by an assert at the call site,
 *     so a test can reach neither without a real CQ from fi_cq_open().  Both
 *     copies are therefore uncovered by anything in this tree; a cell that
 *     opens a real CQ and does cover them exists, but it is not here, and
 *     this comment does not name it as though a reader could go and read it.
 *   - the assert() that follows the warning inside ofi_cq_sreadfrom() fires
 *     under --enable-debug.  This test calls the warning helper, which has no
 *     assert, so it behaves the same in both builds.  The call site itself
 *     does not, and that is why this test stops at the helper.
 */

/* config.h first: it carries _GNU_SOURCE, which linux/osd.h needs before
 * any system header is parsed.  Same order the tree's own sources use. */
#include <config.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rdma/fi_errno.h>
#include <ofi_util.h>

static int failures;

#define CHECK(cond, fmt, ...)						\
	do {								\
		if (!(cond)) {						\
			printf("FAIL %s:%d: " fmt "\n",			\
			       __func__, __LINE__, ##__VA_ARGS__);	\
			failures++;					\
		}							\
	} while (0)

static int wait_try_calls;

static int wait_try_ok(struct util_wait *wait)
{
	wait_try_calls++;
	return 0;
}

/* A CQ with no wait object of its own, as fi_cq_open(FI_WAIT_NONE) leaves it.
 * domain and prov are set because ofi_cq_warn_no_own_wait() logs through
 * cq->domain->prov; nothing else in either guard reads them. */
static struct fi_provider test_prov = {
	.name = "test-wait-guard",
};
static struct util_domain test_domain;

static void cq_init(struct util_cq *cq)
{
	memset(cq, 0, sizeof(*cq));
	cq->cq_fid.fid.fclass = FI_CLASS_CQ;
	test_domain.prov = &test_prov;
	cq->domain = &test_domain;
}

/* ofi_trywait() on a CQ with no wait object answers -FI_ENOSYS: a fid it
 * understands and cannot serve.  Before the guard this read wait->wait_try
 * through a NULL wait. */
static void test_trywait_cq_with_no_wait_object(void)
{
	struct util_cq cq;
	struct fid *fids[1];
	int ret;

	cq_init(&cq);
	fids[0] = &cq.cq_fid.fid;

	ret = ofi_trywait(NULL, fids, 1);
	CHECK(ret == -FI_ENOSYS,
	      "ofi_trywait() on a FI_WAIT_NONE CQ returned %d, expected %d",
	      ret, -FI_ENOSYS);
}

/* A wait object whose wait_try is NULL is the FI_WAIT_YIELD case:
 * ofi_wait_yield_open() assigns only signal, because yielding has nothing to
 * arm.  Same answer, second condition of the same predicate. */
static void test_trywait_wait_object_with_no_wait_try(void)
{
	struct util_wait wait;
	struct fid *fids[1];
	int ret;

	memset(&wait, 0, sizeof(wait));
	wait.wait_fid.fid.fclass = FI_CLASS_WAIT;
	wait.wait_try = NULL;
	fids[0] = &wait.wait_fid.fid;

	ret = ofi_trywait(NULL, fids, 1);
	CHECK(ret == -FI_ENOSYS,
	      "ofi_trywait() on a wait object with no wait_try returned %d, "
	      "expected %d", ret, -FI_ENOSYS);
}

/* The negative control, without which the two checks above would pass against
 * a guard that refused everything: a wait object this call CAN serve is served,
 * and its wait_try is actually called. */
static void test_trywait_still_serves_a_servable_fid(void)
{
	struct util_wait wait;
	struct fid *fids[1];
	int ret;

	memset(&wait, 0, sizeof(wait));
	wait.wait_fid.fid.fclass = FI_CLASS_WAIT;
	wait.wait_try = wait_try_ok;
	fids[0] = &wait.wait_fid.fid;

	wait_try_calls = 0;
	ret = ofi_trywait(NULL, fids, 1);
	CHECK(ret == 0, "ofi_trywait() refused a servable wait object: %d", ret);
	CHECK(wait_try_calls == 1,
	      "ofi_trywait() called wait_try %d times, expected 1",
	      wait_try_calls);
}

/* The two returns must stay distinct.  -FI_ENOSYS is "a fid I understand and
 * cannot serve"; -FI_EINVAL is "an fclass I do not handle at all", which is the
 * caller passing the wrong kind of thing.  cff60966's reasoning turns on that
 * difference, so a test that let them collapse would not be testing it. */
static void test_an_fclass_it_does_not_handle_is_einval(void)
{
	struct fid fid;
	struct fid *fids[1];
	int ret;

	memset(&fid, 0, sizeof(fid));
	fid.fclass = FI_CLASS_EP;
	fids[0] = &fid;

	ret = ofi_trywait(NULL, fids, 1);
	CHECK(ret == -FI_EINVAL,
	      "ofi_trywait() on an unhandled fclass returned %d, expected %d",
	      ret, -FI_EINVAL);
}

/* The answer both fi_cq_sread guards share, in the two states it distinguishes:
 * no wait object at all (FI_WAIT_NONE) and a wait object it does not own
 * (FI_WAIT_SET).  Same return for both; the message differs, which is the only
 * reason the function looks at cq->wait at all. */
static void test_sread_answer_for_both_conditions(void)
{
	struct util_wait wait;
	struct util_cq cq;
	ssize_t ret;

	cq_init(&cq);
	ret = ofi_cq_warn_no_own_wait(&cq);
	CHECK(ret == -FI_EINVAL,
	      "no wait object: returned %zd, expected %d", ret, -FI_EINVAL);

	memset(&wait, 0, sizeof(wait));
	cq_init(&cq);
	cq.wait = &wait;
	cq.internal_wait = 0;
	ret = ofi_cq_warn_no_own_wait(&cq);
	CHECK(ret == -FI_EINVAL,
	      "wait set it does not own: returned %zd, expected %d",
	      ret, -FI_EINVAL);
}

int main(void)
{
	test_trywait_cq_with_no_wait_object();
	test_trywait_wait_object_with_no_wait_try();
	test_trywait_still_serves_a_servable_fid();
	test_an_fclass_it_does_not_handle_is_einval();
	test_sread_answer_for_both_conditions();

	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	printf("wait-object guards: all checks passed\n");
	return 0;
}
