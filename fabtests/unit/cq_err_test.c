/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0-only */
/* SPDX-FileCopyrightText: Copyright Amazon.com, Inc. or its affiliates. All rights reserved. */

/*
 * ft_cq_readerr() refuses a completion error whose err is not a positive
 * errno, and ft_exit_code() fails the run when it has. Both halves need a
 * test that does not depend on a provider being wrong, because the only
 * provider that is wrong today is being fixed, and when it is, nothing else
 * in the tree exercises either half.
 *
 * No fabric is opened. A fi_cq_err_entry is handed to ft_cq_readerr() through
 * a fid_cq whose readerr op returns whatever the case asks for, which is the
 * only way to reach the check from fabtests: ofi_cq_write_error() is a local
 * symbol inside libfabric and libfabric.map hides everything it does not
 * export, so a test linked against the installed library cannot call it.
 *
 * The refusal count only ever goes up -- there is no way to clear it, and the
 * harness does not need one -- so the case that asserts a well-formed entry is
 * NOT refused has to run before any case that provokes a refusal, and the two
 * cases that depend on an earlier refusal have to run after. The array below
 * is in that order on purpose, and both of those cases fail with a message
 * saying so rather than passing vacuously if it is ever reordered.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rdma/fi_errno.h>

#include "shared.h"
#include "unit_common.h"

static char err_buf[512];

/* What the fake queue will hand back on the next readerr, and what it will
 * return. A real provider returns 1 or a negative errno; staged_ret exists so
 * the out-of-contract 0 can be tested too. */
static struct fi_cq_err_entry staged;
static ssize_t staged_ret = 1;

static ssize_t fake_readerr(struct fid_cq *cq, struct fi_cq_err_entry *buf,
			    uint64_t flags)
{
	*buf = staged;
	return staged_ret;
}

static const char *fake_strerror(struct fid_cq *cq, int prov_errno,
				 const void *err_data, char *buf, size_t len)
{
	return "staged by fi_cq_err_test";
}

static struct fi_ops_cq fake_cq_ops = {
	.size = sizeof(fake_cq_ops),
	.readerr = fake_readerr,
	.strerror = fake_strerror,
};

static struct fid_cq fake_cq = {
	.ops = &fake_cq_ops,
};

/* Stage one entry, read it back through the harness, and report both what
 * ft_cq_readerr() returned and whether it refused. */
static int read_staged(int err, int prov_errno, int *ret_out, int *refused_out)
{
	int before = ft_cq_err_refused();

	memset(&staged, 0, sizeof(staged));
	staged.err = err;
	staged.prov_errno = prov_errno;

	*ret_out = ft_cq_readerr(&fake_cq);
	*refused_out = ft_cq_err_refused() - before;
	return 0;
}

/* A positive errno is what fi_cq(3) asks for. It must pass through untouched
 * and must not be counted. Runs first: see the file comment. */
static int positive_err_is_not_refused(void)
{
	int ret, refused;

	read_staged(FI_ETRUNC, 1, &ret, &refused);

	if (refused != 0) {
		sprintf(err_buf, "a positive err was refused %d time(s)",
			refused);
		return FAIL;
	}
	if (ret != -FI_ETRUNC) {
		sprintf(err_buf, "expected %d, got %d", -FI_ETRUNC, ret);
		return FAIL;
	}

	/* And the run still passes, which is the behaviour that existed
	 * before the refusal was added and must survive it. */
	opts.expect_error = FI_ETRUNC;
	if (ft_exit_code(ret) != EXIT_SUCCESS) {
		sprintf(err_buf, "--expect-error %d no longer accepts %d",
			FI_ETRUNC, ret);
		opts.expect_error = 0;
		return FAIL;
	}
	opts.expect_error = 0;

	return PASS;
}

/* The bug this exists for: a provider storing the negative errno. */
static int negative_err_is_refused(void)
{
	int ret, refused;

	read_staged(-FI_ETRUNC, FI_ETRUNC, &ret, &refused);

	if (refused != 1) {
		sprintf(err_buf, "a negative err was refused %d time(s), "
			"expected 1", refused);
		return FAIL;
	}
	/* Normalised, so every caller comparing against 1 still sees a
	 * negative number rather than reading 265 as a completion count. */
	if (ret != -FI_ETRUNC) {
		sprintf(err_buf, "expected the normalised %d, got %d",
			-FI_ETRUNC, ret);
		return FAIL;
	}

	return PASS;
}

/* An entry that says the error is not an error, which is what a path that
 * memsets the entry and forgets to set err produces. */
static int zero_err_is_refused(void)
{
	int ret, refused;

	read_staged(0, 0, &ret, &refused);

	if (refused != 1) {
		sprintf(err_buf, "err=0 was refused %d time(s), expected 1",
			refused);
		return FAIL;
	}
	if (ret != -FI_EOTHER) {
		sprintf(err_buf, "expected %d, got %d", -FI_EOTHER, ret);
		return FAIL;
	}

	return PASS;
}

/* A readerr that returns 0 read no entry at all. The entry it leaves behind
 * is the all-zero memset, so without its own arm this reaches the err <= 0
 * check and is reported as a provider writing err=0 -- for an entry nobody
 * wrote. Distinct from zero_err_is_refused above, which is a successful read
 * of an entry whose err really is zero and must stay refused. Same zeros,
 * different cause, opposite answers. */
static int failed_read_is_not_refused(void)
{
	int before = ft_cq_err_refused();
	int ret;

	memset(&staged, 0, sizeof(staged));
	staged_ret = 0;
	ret = ft_cq_readerr(&fake_cq);
	staged_ret = 1;

	if (ft_cq_err_refused() != before) {
		sprintf(err_buf, "a readerr returning 0 was counted as a "
			"provider writing a bad entry");
		return FAIL;
	}
	if (ret != -FI_EOTHER) {
		sprintf(err_buf, "expected %d, got %d", -FI_EOTHER, ret);
		return FAIL;
	}

	return PASS;
}

/* The count is what the verdict prints, so a second bad entry has to reach
 * it, and the count has to survive between calls. */
static int second_refusal_counts_to_two(void)
{
	int before = ft_cq_err_refused();
	int ret, refused;

	if (before == 0) {
		sprintf(err_buf, "nothing had been refused yet, so this is "
			"not a second refusal: the cases above did not run");
		return FAIL;
	}

	read_staged(-FI_EIO, FI_EIO, &ret, &refused);
	if (refused != 1) {
		sprintf(err_buf, "the second refusal added %d, expected 1",
			refused);
		return FAIL;
	}
	if (ft_cq_err_refused() != before + 1) {
		sprintf(err_buf, "count is %d, expected %d",
			ft_cq_err_refused(), before + 1);
		return FAIL;
	}

	return PASS;
}

/* The verdict. Having refused anything, the run fails whatever it was going
 * to exit with -- including the case that passed before, where ft_exit_code()
 * compares the absolute value and so accepts a negative return. */
static int refusal_fails_the_run(void)
{
	if (ft_cq_err_refused() == 0) {
		sprintf(err_buf, "nothing was refused, so there is no verdict "
			"to check: the cases above did not run");
		return FAIL;
	}

	if (ft_exit_code(0) != EXIT_FAILURE) {
		sprintf(err_buf, "a refused entry did not fail a run that "
			"returned 0");
		return FAIL;
	}

	opts.expect_error = FI_ETRUNC;
	if (ft_exit_code(-FI_ETRUNC) != EXIT_FAILURE) {
		sprintf(err_buf, "--expect-error %d absorbed a refused entry",
			FI_ETRUNC);
		opts.expect_error = 0;
		return FAIL;
	}
	opts.expect_error = 0;

	return PASS;
}

struct test_entry test_array[] = {
	TEST_ENTRY(positive_err_is_not_refused,
		   "a positive err passes through and is not counted"),
	TEST_ENTRY(negative_err_is_refused,
		   "a negative err is refused and still normalised"),
	TEST_ENTRY(zero_err_is_refused,
		   "an entry whose err is 0 is refused"),
	TEST_ENTRY(failed_read_is_not_refused,
		   "a readerr returning 0 read no entry and is not refused"),
	TEST_ENTRY(second_refusal_counts_to_two,
		   "a second bad entry increments the count"),
	TEST_ENTRY(refusal_fails_the_run,
		   "a refusal fails the run, --expect-error notwithstanding"),
	{ NULL, "", "" },
};

int main(int argc, char **argv)
{
	int op, failed;

	opts = INIT_OPTS;

	while ((op = getopt(argc, argv, FAB_OPTS "h")) != -1) {
		switch (op) {
		case '?':
		case 'h':
			ft_unit_usage(argv[0], "Unit test for the fabtests "
				      "completion-error check. Opens no "
				      "fabric; -p and -f are accepted and "
				      "ignored.");
			return EXIT_FAILURE;
		default:
			/* -p, -f and -d are accepted so the harness can run
			 * this like any other unit test, and ignored because
			 * no provider is involved. */
			break;
		}
	}

	printf("Testing the fabtests completion-error check, no fabric\n");
	failed = run_tests(test_array, err_buf);
	if (failed > 0)
		printf("Summary: %d tests failed\n", failed);
	else
		printf("Summary: all tests passed\n");

	/* Not ft_exit_code(): this test refuses entries on purpose, so
	 * ft_exit_code() would report failure for exactly the reason the test
	 * is asserting. That it would is the last case above. */
	return failed > 0 ? EXIT_FAILURE : EXIT_SUCCESS;
}
