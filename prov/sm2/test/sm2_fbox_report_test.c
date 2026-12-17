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
 * The fast box's mid-run reporting decides how often it speaks by counting,
 * and both faults found while driving it by hand were in that counting rather
 * than in what it printed: reports landing on three consecutive occurrences,
 * and a report on the first occurrence of something a healthy run also does.
 * Each case below is one of those or a boundary next to one.
 *
 * No libfabric and no cmocka: the function under test is the whole of
 * sm2_fbox_report.h, which is why that header has no other dependency.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "sm2_fbox_report.h"

static int failures;

#define CHECK(cond, fmt, ...)                                                  \
	do {                                                                   \
		if (!(cond)) {                                                 \
			printf("FAIL %s:%d: " fmt "\n", __func__, __LINE__,    \
			       ##__VA_ARGS__);                                 \
			failures++;                                            \
		}                                                              \
	} while (0)

/* The ordinary case: a counter climbing from zero past a floor of 100. */
static void floor_then_decades(void)
{
	uint64_t next = 0;
	uint64_t count;
	int reports = 0;

	for (count = 1; count <= 10000; count++) {
		bool due = sm2_fbox_report_due(count, &next, 100);

		if (due) {
			reports++;
			CHECK(count == 100 || count == 1000 || count == 10000,
			      "reported at %llu, expected 100, 1000 or 10000",
			      (unsigned long long) count);
		} else {
			CHECK(count != 100 && count != 1000 && count != 10000,
			      "silent at %llu, expected a report",
			      (unsigned long long) count);
		}
	}
	CHECK(reports == 3, "%d reports over 10000 counts, expected 3",
	      reports);
}

/*
 * The first fault found by driving: the caller gates on something else, so the
 * count is already past the floor the first time this is reached. Reports must
 * not then land on three consecutive counts.
 */
static void late_first_call_does_not_stutter(void)
{
	uint64_t next = 0;
	uint64_t count;
	int reports = 0;
	uint64_t at[8];

	for (count = 221; count <= 30000; count++) {
		if (sm2_fbox_report_due(count, &next, 1)) {
			if (reports < 8)
				at[reports] = count;
			reports++;
		}
	}
	CHECK(reports == 3, "%d reports from 221 to 30000, expected 3",
	      reports);
	if (reports >= 3) {
		CHECK(at[0] == 221, "first report at %llu, expected 221",
		      (unsigned long long) at[0]);
		CHECK(at[1] == 2210, "second report at %llu, expected 2210",
		      (unsigned long long) at[1]);
		CHECK(at[2] == 22100, "third report at %llu, expected 22100",
		      (unsigned long long) at[2]);
	}
}

/* A floor of 1, which is what the stall site uses: the first call reports. */
static void floor_of_one_reports_immediately(void)
{
	uint64_t next = 0;

	CHECK(sm2_fbox_report_due(1, &next, 1), "no report on the first count");
	CHECK(next == 10, "next is %llu, expected 10",
	      (unsigned long long) next);
	CHECK(!sm2_fbox_report_due(2, &next, 1), "reported again at 2");
	CHECK(!sm2_fbox_report_due(9, &next, 1), "reported again at 9");
	CHECK(sm2_fbox_report_due(10, &next, 1), "no report at 10");
}

/* Nothing below the floor may speak, however many times it is called. */
static void below_the_floor_is_silent(void)
{
	uint64_t next = 0;
	uint64_t count;

	for (count = 1; count < 1600; count++)
		CHECK(!sm2_fbox_report_due(count, &next, 1600),
		      "reported at %llu, below the floor of 1600",
		      (unsigned long long) count);
	CHECK(sm2_fbox_report_due(1600, &next, 1600), "no report at the floor");
}

/* A counter that jumps decades between calls reports once, not once per
 * decade skipped, and the threshold never goes backwards. */
static void jumps_report_once(void)
{
	uint64_t next = 0;
	uint64_t previous;

	CHECK(sm2_fbox_report_due(1000000, &next, 100),
	      "no report on a count that starts far past the floor");
	previous = next;
	CHECK(next == 10000000, "next is %llu, expected 10000000",
	      (unsigned long long) next);
	CHECK(!sm2_fbox_report_due(1000001, &next, 100),
	      "reported again one past a jump");
	CHECK(next == previous, "threshold moved while silent");
}

/* The decade pointer only ever rises, which is what bounds the line count. */
static void threshold_is_monotonic(void)
{
	uint64_t next = 0;
	uint64_t count, last = 0;

	for (count = 1; count <= 100000; count++) {
		(void) sm2_fbox_report_due(count, &next, 7);
		CHECK(next >= last, "threshold fell from %llu to %llu",
		      (unsigned long long) last, (unsigned long long) next);
		last = next;
	}
}

int main(void)
{
	floor_then_decades();
	late_first_call_does_not_stutter();
	floor_of_one_reports_immediately();
	below_the_floor_is_silent();
	jumps_report_once();
	threshold_is_monotonic();

	printf("sm2_fbox_report_due: %s (%d failures)\n",
	       failures ? "FAILED" : "ok", failures);
	return failures ? 1 : 0;
}
