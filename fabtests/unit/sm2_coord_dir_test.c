/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0-only */
/* SPDX-FileCopyrightText: Copyright Amazon.com, Inc. or its affiliates. All rights reserved. */

/*
 * FI_SM2_COORDINATION_DIR moves the file sm2 peers use to find each other.
 * Nothing tested it, and a regression that silently ignored it would leave
 * every provider green: every pair would quietly share the default path again,
 * which is the state the parameter exists to end.
 *
 * Three things are asserted, and the third is the one that makes the first two
 * safe:
 *
 *   - a directory that was asked for is the directory used, and the default
 *     path is left alone;
 *   - two directories hold two separate files, which is what isolation means;
 *   - the compatibility check still refuses a mismatched file inside a
 *     non-default directory, because isolating the file would be worth nothing
 *     if it also stopped refusing an incompatible one.
 *
 * The provider reads the parameter once when it loads, so one process can use
 * one directory. The parent therefore re-executes this binary with a prepared
 * environment for each case, and inspects the filesystem between runs.
 */

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>

#include <rdma/fi_errno.h>

#include "shared.h"
#include "unit_common.h"

#define COORD_FILE "fi_sm2_mmaps"
#define DEFAULT_DIR "/dev/shm"

static char err_buf[512];
static char dir_a[128];
static char dir_b[128];
static char self_path[512];

/* Cases that actually exercised the parameter. Zero with nothing failed means
 * every case skipped, which is a Notrun and not a pass. */
static int cases_ran;

/* Child: load sm2 and get far enough to join the coordination file, which is
 * what opening the AV does. Nothing is transferred; no peer is needed. */
static int child_open_sm2(void)
{
	int ret;

	hints = fi_allocinfo();
	if (!hints)
		return EXIT_FAILURE;

	hints->fabric_attr->prov_name = strdup("sm2");
	hints->ep_attr->type = FI_EP_RDM;
	hints->caps = FI_MSG;
	hints->domain_attr->mr_mode = opts.mr_mode;

	ret = fi_getinfo(FT_FIVERSION, NULL, NULL, 0, hints, &fi);
	if (ret) {
		FT_PRINTERR("fi_getinfo", ret);
		goto out;
	}

	ret = ft_open_fabric_res();
	if (ret)
		goto out;

	ret = ft_alloc_active_res(fi);
out:
	/* No ft_free_res() on purpose. This child exists to make the provider
	 * join a coordination file and then say whether that worked; it never
	 * allocated the buffers and contexts ft_free_res() walks, and calling
	 * it here faults. The process exits immediately either way, and the
	 * parent is what checks the filesystem. */
	/* FI_ENODATA tells the parent sm2 is not available at all, which is a
	 * skip rather than a failure. Everything else is this test's answer. */
	return ret ? ft_exit_code(ret) : EXIT_SUCCESS;
}

/* Run this binary again with one extra environment entry, and return its exit
 * code. setenv() in the parent would not do: the provider has already loaded
 * here, and the point is to give a fresh process a fresh parameter. */
static int run_child(const char *var, const char *value, const char *extra_var,
		     const char *extra_value)
{
	pid_t pid;
	int status;

	pid = fork();
	if (pid < 0)
		return -errno;

	if (!pid) {
		setenv(var, value, 1);
		if (extra_var)
			setenv(extra_var, extra_value, 1);
		execl(self_path, self_path, "--child", (char *) NULL);
		_exit(127);
	}

	if (waitpid(pid, &status, 0) < 0)
		return -errno;
	if (!WIFEXITED(status))
		return -FI_EOTHER;
	return WEXITSTATUS(status);
}

static bool file_in(const char *dir)
{
	char path[256];
	struct stat st;

	snprintf(path, sizeof(path), "%s/%s", dir, COORD_FILE);
	return stat(path, &st) == 0;
}

static void unlink_in(const char *dir)
{
	char path[256];

	snprintf(path, sizeof(path), "%s/%s", dir, COORD_FILE);
	(void) unlink(path);
}

/* Remove what this test put in /dev/shm. Safe to call twice and safe from a
 * signal handler: unlink, rmdir and a guarded strlen only. */
static void cleanup_dirs(void)
{
	if (*dir_a) {
		unlink_in(dir_a);
		rmdir(dir_a);
	}
	if (*dir_b) {
		unlink_in(dir_b);
		rmdir(dir_b);
	}
}

static void cleanup_and_reraise(int sig)
{
	cleanup_dirs();
	signal(sig, SIG_DFL);
	raise(sig);
}

/* Clear what an earlier run left in /dev/shm when it was killed outright.
 * SIGKILL cannot be handled, so the only cleanup that survives it is one that
 * runs afterwards, and the next run of this test is the one thing certain to
 * come along. The directory name carries its creator's pid: a pid that is
 * still alive belongs to a live run and is left alone, and a recycled pid
 * leaves a directory behind, which is the safe direction to be wrong in. */
static void sweep_stale_dirs(void)
{
	struct dirent *e;
	char path[256];
	long pid;
	DIR *d;

	d = opendir(DEFAULT_DIR);
	if (!d)
		return;

	while ((e = readdir(d))) {
		if (sscanf(e->d_name, "fi_sm2_coord_a_%ld", &pid) != 1 &&
		    sscanf(e->d_name, "fi_sm2_coord_b_%ld", &pid) != 1)
			continue;
		if (pid <= 0 || kill((pid_t) pid, 0) == 0 || errno != ESRCH)
			continue;

		/* A name this test wrote is about thirty characters; anything
		 * that would not fit is not one of ours, and a truncated path
		 * would name a directory nobody asked to remove. */
		if (snprintf(path, sizeof(path), "%s/%s", DEFAULT_DIR,
			     e->d_name) >= (int) sizeof(path))
			continue;

		unlink_in(path);
		rmdir(path);
	}
	closedir(d);
}

/* The directory asked for is the one used, and the shared default is not
 * touched. The default is only ever read here, never written or removed: it
 * is shared with every other sm2 process on the host. */
static int asked_dir_is_used(void)
{
	bool default_before, default_after;
	int rc;

	default_before = file_in(DEFAULT_DIR);
	unlink_in(dir_a);

	rc = run_child("FI_SM2_COORDINATION_DIR", dir_a, NULL, NULL);
	if (rc == FI_ENODATA) {
		sprintf(err_buf, "sm2 is not available");
		return SKIPPED;
	}
	if (rc) {
		sprintf(err_buf, "child exited %d with %s", rc, dir_a);
		return FAIL;
	}
	if (!file_in(dir_a)) {
		sprintf(err_buf, "no %s in %s", COORD_FILE, dir_a);
		return FAIL;
	}

	cases_ran++;

	default_after = file_in(DEFAULT_DIR);
	if (default_after != default_before) {
		sprintf(err_buf, "%s/%s appeared or vanished while the "
			"parameter named %s", DEFAULT_DIR, COORD_FILE, dir_a);
		return FAIL;
	}

	return PASS;
}

/* Two directories, two files. If the parameter were ignored both runs would
 * share the default and neither directory would hold anything, which is what
 * this fails on. */
static int two_dirs_two_files(void)
{
	int rc;

	unlink_in(dir_a);
	unlink_in(dir_b);

	rc = run_child("FI_SM2_COORDINATION_DIR", dir_a, NULL, NULL);
	if (rc == FI_ENODATA) {
		sprintf(err_buf, "sm2 is not available");
		return SKIPPED;
	}
	if (rc) {
		sprintf(err_buf, "child exited %d with %s", rc, dir_a);
		return FAIL;
	}
	rc = run_child("FI_SM2_COORDINATION_DIR", dir_b, NULL, NULL);
	if (rc == FI_ENODATA) {
		sprintf(err_buf, "sm2 is not available");
		return SKIPPED;
	}
	if (rc) {
		sprintf(err_buf, "child exited %d with %s", rc, dir_b);
		return FAIL;
	}

	cases_ran++;

	if (!file_in(dir_a) || !file_in(dir_b)) {
		sprintf(err_buf, "expected a file in both %s and %s, got %s "
			"and %s", dir_a, dir_b,
			file_in(dir_a) ? "one" : "none",
			file_in(dir_b) ? "one" : "none");
		return FAIL;
	}

	return PASS;
}

/* The compatibility check has to keep working inside a moved directory. A
 * file created at one transfer entry size is refused by a process built for
 * another, and the refusal must happen in the directory the parameter named
 * rather than being lost with the compiled-in path. */
static int refusal_still_fires_per_dir(void)
{
	const char *dirs[2];
	int i, rc;

	dirs[0] = dir_a;
	dirs[1] = dir_b;

	for (i = 0; i < 2; i++) {
		unlink_in(dirs[i]);

		rc = run_child("FI_SM2_COORDINATION_DIR", dirs[i], NULL, NULL);
		if (rc == FI_ENODATA) {
			sprintf(err_buf, "sm2 is not available");
			return SKIPPED;
		}
		if (rc) {
			sprintf(err_buf, "could not create a file in %s: %d",
				dirs[i], rc);
			return FAIL;
		}

		cases_ran++;

		/* Same directory, a stride this build does not agree with. */
		rc = run_child("FI_SM2_COORDINATION_DIR", dirs[i],
			       "FI_SM2_XFER_ENTRY_SIZE", "8192");
		if (!rc) {
			sprintf(err_buf, "a mismatched entry size was accepted "
				"in %s: the check does not follow the "
				"directory", dirs[i]);
			return FAIL;
		}
	}

	return PASS;
}

struct test_entry test_array[] = {
	TEST_ENTRY(asked_dir_is_used,
		   "the directory asked for is used and the default is not"),
	TEST_ENTRY(two_dirs_two_files,
		   "two directories hold two separate coordination files"),
	TEST_ENTRY(refusal_still_fires_per_dir,
		   "an incompatible file is still refused in either directory"),
	{ NULL, "", "" },
};

int main(int argc, char **argv)
{
	int failed;

	opts = INIT_OPTS;

	if (argc > 1 && !strcmp(argv[1], "--child"))
		return child_open_sm2();

	if (!realpath(argv[0], self_path)) {
		FT_ERR("cannot resolve my own path to re-run: %s", argv[0]);
		return EXIT_FAILURE;
	}

	sweep_stale_dirs();

	snprintf(dir_a, sizeof(dir_a), "/dev/shm/fi_sm2_coord_a_%d", getpid());
	snprintf(dir_b, sizeof(dir_b), "/dev/shm/fi_sm2_coord_b_%d", getpid());
	if (mkdir(dir_a, 0700) || mkdir(dir_b, 0700)) {
		FT_ERR("cannot create the test directories");
		return EXIT_FAILURE;
	}

	/* /dev/shm is shared with everything else on the host, so the
	 * directories go away even if this process is killed. The handlers
	 * clean up and re-raise so the exit status is still the signal; the
	 * leftovers would otherwise need a person, and a test that litters a
	 * shared filesystem is a small version of a hazard this provider has
	 * already had a larger one of. */
	signal(SIGINT, cleanup_and_reraise);
	signal(SIGTERM, cleanup_and_reraise);
	signal(SIGHUP, cleanup_and_reraise);

	printf("Testing FI_SM2_COORDINATION_DIR with %s and %s\n", dir_a,
	       dir_b);
	failed = run_tests(test_array, err_buf);
	if (failed > 0) {
		printf("Summary: %d tests failed\n", failed);
	} else if (!cases_ran) {
		/* Every case skipped. Saying "all tests passed" here is the
		 * defect this series took out of fi_mr_cache_evict: green with
		 * nothing exercised. FI_ENODATA is what runfabtests.sh:508 and
		 * pytest/common.py:240 read as Notrun. */
		printf("Summary: sm2 is not available, nothing was tested\n");
		cleanup_dirs();
		return FI_ENODATA;
	} else {
		printf("Summary: all tests passed\n");
	}

	cleanup_dirs();

	return failed > 0 ? EXIT_FAILURE : EXIT_SUCCESS;
}
