/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0-only */
/* SPDX-FileCopyrightText: Copyright Amazon.com, Inc. or its affiliates. All rights reserved. */

/*
 * fi_av_insert() must refuse a user id it cannot key a receive queue by, and
 * must accept one it can.
 *
 * Under FI_AV_USER_ID the application chooses the fi_addr_t a peer is known
 * by, and the per-source receive queues are keyed by that value through an
 * index whose range is smaller than fi_addr_t's. An id outside the range
 * cannot name a queue. A provider that takes it anyway hands the application
 * an address the AV accepted and the receive path cannot use, and the
 * application finds out at the receive rather than at the insert.
 *
 * The contract this asserts is only about the insert:
 *
 *   accepted   ids a receive queue can be keyed by. At least one must be
 *              accepted in the same run, or "refused" below cannot be told
 *              apart from an AV that refuses everything.
 *   refused    ids above the index range. A negative return, not a zero
 *              count: the application needs the errno and the warning naming
 *              which id was wrong.
 *
 * It deliberately does NOT post a receive on a refused id. On a provider
 * without the bound that receive is what the id reaches, and on at least one
 * tree it dereferences a NULL and takes the process with it, so a case built
 * that way cannot report a verdict on the provider it is meant to test. The
 * crash is the reason for the bound, not the thing this asserts.
 *
 * 1048576 is the first id above libfabric's own index range (1048575). 2^32
 * and UINT64_MAX are asserted because an id is a 64-bit value and a bound
 * written for one width must hold at the others. UINT64_MAX is also
 * FI_ADDR_NOTAVAIL, so a provider may refuse it for that reason instead; it is
 * asserted anyway, because either reason is a refusal and silence is not.
 *
 * To see this test fail: build the provider without its user-id bound - for
 * prov/sm2, remove the OFI_IDX_MAX_INDEX check at the top of sm2_av_insert()
 * - and run it again. Every SUBJECT row reports "accepted" and the case exits
 * non-zero.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <inttypes.h>

#include <rdma/fi_cm.h>
#include <rdma/fi_errno.h>

#include "shared.h"
#include "unit_common.h"

#define AV_USER_ID_NAME_LEN 256

/* libfabric keys its per-source queues by an index of this range; the
 * constant lives in a provider-internal header this test cannot include, so
 * the number is here and the rows below report what the provider actually
 * did with it. */
#define AV_USER_ID_INDEX_MAX 1048575ULL

struct av_user_id_case {
	const char *label;
	uint64_t id;
	int must_accept;  /* 1 accept, 0 refuse, -1 report only */
};

static struct av_user_id_case cases[] = {
	{ "CONTROL  lowest     ", 0ULL, 1 },
	{ "CONTROL  small      ", 7ULL, 1 },
	{ "boundary itself     ", AV_USER_ID_INDEX_MAX, -1 },
	{ "SUBJECT  first above", AV_USER_ID_INDEX_MAX + 1, 0 },
	{ "SUBJECT  2^32       ", (uint64_t) 1 << 32, 0 },
	{ "SUBJECT  UINT64_MAX ", UINT64_MAX, 0 },
};

static char base_addr[AV_USER_ID_NAME_LEN];

static int get_base_addr(void)
{
	size_t len = sizeof(base_addr) - 32;
	int ret;

	memset(base_addr, 0, sizeof(base_addr));
	ret = fi_getname(&ep->fid, base_addr, &len);
	if (ret) {
		FT_PRINTERR("fi_getname", ret);
		return ret;
	}
	base_addr[sizeof(base_addr) - 1] = '\0';
	return 0;
}

/* One insert of one generated name under one chosen user id. */
static int insert_with_user_id(int index, uint64_t user_id, fi_addr_t *out)
{
	char addr[AV_USER_ID_NAME_LEN];
	int len;

	len = snprintf(addr, sizeof(addr), "%s_uid%d", base_addr, index);
	if (len < 0 || len >= (int) sizeof(addr))
		return -FI_ETOOSMALL;

	*out = (fi_addr_t) user_id;
	return fi_av_insert(av, addr, 1, out, FI_AV_USER_ID, NULL);
}

/* One insert of two names where only the second id is out of range, so that
 * the refusal can be seen to happen before anything is inserted. */
static int insert_mixed(int index, uint64_t bad_id, int *ret_out)
{
	char addrs[2 * AV_USER_ID_NAME_LEN];
	fi_addr_t ids[2];
	int first, second;

	memset(addrs, 0, sizeof(addrs));
	first = snprintf(addrs, AV_USER_ID_NAME_LEN, "%s_mix%da", base_addr,
			 index);
	second = snprintf(addrs + first + 1, AV_USER_ID_NAME_LEN,
			  "%s_mix%db", base_addr, index);
	if (first < 0 || second < 0)
		return -FI_ETOOSMALL;

	ids[0] = 9;
	ids[1] = (fi_addr_t) bad_id;
	*ret_out = fi_av_insert(av, addrs, 2, ids, FI_AV_USER_ID, NULL);
	return 0;
}

static int av_user_id(void)
{
	fi_addr_t out;
	size_t i;
	int ret, mixed = 0, accepted = 0, wrong = 0;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		ret = insert_with_user_id((int) i, cases[i].id, &out);
		printf("%s id %-20" PRIu64 " fi_av_insert = %-4d %s\n",
		       cases[i].label, cases[i].id, ret,
		       ret < 0 ? fi_strerror(-ret)
			       : (ret == 1 ? "accepted" : "no insertion"));

		if (cases[i].must_accept == 1) {
			if (ret == 1)
				accepted++;
			else
				wrong++;
		} else if (cases[i].must_accept == 0) {
			if (ret >= 0)
				wrong++;
		}
	}

	if (!accepted) {
		printf("CONTROL FAILED - no in-range user id was accepted, so "
		       "the subject rows say nothing about a bound\n");
		return -FI_EOTHER;
	}

	ret = insert_mixed(0, AV_USER_ID_INDEX_MAX + 1, &mixed);
	if (ret)
		return ret;
	printf("MIXED    two ids, second out of range: fi_av_insert = %-4d "
	       "%s\n",
	       mixed, mixed < 0 ? fi_strerror(-mixed) : "inserted");
	if (mixed >= 0) {
		printf("MIXED FAILED - an out-of-range id in the array did not "
		       "refuse the call\n");
		wrong++;
	}

	if (wrong) {
		printf("FAILED - %d row(s) did not match the contract\n", wrong);
		return -FI_EOTHER;
	}

	printf("PASSED - %d in-range id(s) accepted, every out-of-range id "
	       "refused\n",
	       accepted);
	return 0;
}

static void usage(char *name)
{
	ft_unit_usage(name, "Unit test for the user id bound in fi_av_insert");
}

int main(int argc, char **argv)
{
	int op, ret, cleanup_ret;

	hints = fi_allocinfo();
	if (!hints)
		return EXIT_FAILURE;

	while ((op = getopt(argc, argv, FAB_OPTS "h")) != -1) {
		switch (op) {
		default:
			ft_parseinfo(op, optarg, hints, &opts);
			break;
		case '?':
		case 'h':
			usage(argv[0]);
			return EXIT_FAILURE;
		}
	}

	hints->ep_attr->type = FI_EP_RDM;
	hints->caps = FI_MSG | FI_SOURCE | FI_DIRECTED_RECV;
	hints->mode = ~0;
	hints->domain_attr->mode = ~0;
	hints->domain_attr->mr_mode = ~OFI_MR_DEPRECATED;

	ret = ft_getinfo(hints, &fi);
	if (ret)
		goto out;

	if (fi->addr_format != FI_ADDR_STR) {
		printf("address format %s is not supported\n",
		       fi_tostr(&fi->addr_format, FI_TYPE_ADDR_FORMAT));
		ret = -FI_ENOSYS;
		goto out;
	}

	ret = ft_open_fabric_res();
	if (ret)
		goto out;

	ret = ft_alloc_active_res(fi);
	if (ret)
		goto out;

	ret = ft_enable_ep(ep, eq, av, txcq, rxcq, txcntr, rxcntr, rma_cntr);
	if (ret)
		goto out;

	ret = get_base_addr();
	if (ret)
		goto out;

	ret = av_user_id();
out:
	cleanup_ret = ft_free_res();
	return ft_exit_code(ret ? ret : cleanup_ret);
}
