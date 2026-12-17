#!/usr/bin/env python3
"""R6-AG piece 3: built binaries against the commands any case composes.

R5-P measured thirteen unrun binaries by hand four rounds ago and nothing has
measured it since. This makes it a check.

Two authorities, kept apart and labelled:

  DRIVEN   the binaries are the files a real build produced and installed, and
           the names are taken from the commands the pytest harness ITSELF
           composed in a collect-and-skip run. Neither comes from reading a
           Makefile.
  READ     the shell runner (scripts/runfabtests.sh) names binaries in static
           arrays. That path is read, not driven: driving it needs two hosts.
           Counted separately and never folded into the driven number.

NOT this check's question: which library a binary loads once it runs. Another
chat owns that and this does not touch it.

  usage: check-binaries-named.py <install-bin> <fabtests-src> [--expected <f>]
                                 <cases.tsv> [...]

WITH --expected it is a CHECK and not only a report. The file lists the test
binaries known to be named by nothing -- today the ten that R6-AL triaged, four
of which are waiting on a shim and two on a fix. The check refuses an ADDITION
to that set and passes a REMOVAL, because the two are not symmetric: a new
unrun binary is the defect, and a binary that has gained a case is the thing
this series is for. A removal prints a line asking for the list to be trimmed.

What it cannot see is in the report body below: the shell-runner and helper
naming paths are read, not driven, and a named binary is not a run one.
"""
import os
import re
import sys


# READ, and the provenance matters: these are the nine files R5-P's own
# inventory separates from the 69 fabtests test binaries -- five harness
# scripts and four libfabric utilities. They are listed here so this round's
# number is like-for-like with R5-P's thirteen rather than counted against a
# different denominator. Verified by READING r5p-binary-inventory.txt lines
# 3-9 (pin a02ee451) rather than by citing it: "5 harness scripts ... 4
# libfabric utilities ... and 69 fabtests test binaries", and "The
# report's denominator is 13 of 69."
NOT_TESTS = {
    "runfabtests.sh", "runfabtests.py", "runmultinode.sh", "runmultinode.py",
    "rft_yaml_to_junit_xml",
    "fi_info", "fi_mon_sampler", "fi_pingpong", "fi_strerror",
}


def binaries_built(bindir):
    """What the build actually installed. Driven: these are files on disk."""
    out = set()
    for n in sorted(os.listdir(bindir)):
        p = os.path.join(bindir, n)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            out.add(n)
    return out


def names_in_cases(paths, built=frozenset()):
    """Every binary name any composed case starts its command with.

    Matched against the set of binaries the build produced, not against a name
    prefix. R6-BI found the prefix version could never match
    ep_close_eq_events, pep_close_eq_read, sock_test or lpp_regression -- four
    of the ten it reports -- so wiring a shim for any of them would not have
    moved the number. A check that cannot observe a fix is the shape this
    series keeps finding, and giving this one a refusal path is what exposed it
    in the tool itself.
    """
    named = {}
    for p in paths:
        for line in open(p):
            f = line.rstrip("\n").split("\t")
            if len(f) < 3 or not f[2].strip():
                continue
            cmd = f[2].strip()
            # a multinode row carries the populated command, so find the
            # fi_ token wherever it sits rather than taking the first word
            hit = None
            for tok in re.findall(r'[A-Za-z_][\w.-]*', cmd):
                if tok in built:
                    hit = tok
                    break
            if hit is None:
                m = re.search(r'\b((?:fi_|sighandler)\w*)', cmd)
                hit = m.group(1) if m else None
            if hit:
                named.setdefault(hit, set()).add(
                    os.path.basename(p).split("-")[0])
    return named


def names_in_harness_source(src):
    """READ: a binary the harness runs from inside a helper rather than as a
    case. fi_check_hmem (pytest/common.py:177) and cuda_check_dmabuf
    (pytest/efa/efa_common.py:281) are built into an ssh command string by a
    probe that decides what to collect, so they never appear in any composed
    case and a case-based check calls them unnamed. R6-AG over-reported by
    exactly these two before this source was added."""
    out = {}
    for root, _, files in os.walk(os.path.join(src, "pytest")):
        for f in files:
            if not f.endswith(".py"):
                continue
            path = os.path.join(root, f)
            text = open(path, errors="replace").read()
            for m in re.finditer(r'["\'/]((?:fi_|cuda_|sighandler)\w+)["\'/]',
                                 text):
                out.setdefault(m.group(1), set()).add(
                    os.path.relpath(path, src))
    return out


BUILT_HINT = set()


def names_in_shell_runner(src):
    """READ, not driven: the static arrays in the shell runner."""
    out = set()
    for rel in ("scripts/runfabtests.sh", "scripts/runfabtests.py"):
        p = os.path.join(src, rel)
        if not os.path.exists(p):
            continue
        text = open(p, errors="replace").read()
        out |= set(re.findall(r'\b((?:fi_|sighandler)\w+)', text))
        out |= {t for t in re.findall(r'[A-Za-z_][\w.-]*', text)
                if t in BUILT_HINT}
    return out


def main():
    argv = sys.argv[1:]
    expected_path = None
    if "--expected" in argv:
        i = argv.index("--expected")
        expected_path = argv[i + 1]
        del argv[i:i + 2]
    bindir, src = argv[0], argv[1]
    cases = argv[2:]

    built = binaries_built(bindir)
    BUILT_HINT.update(built)
    named = names_in_cases(cases, built)
    shell = names_in_shell_runner(src)
    helpers = names_in_harness_source(src)

    print("== built binaries against composed cases ==")
    print("  binaries installed by the build:        %d   DRIVEN" % len(built))
    print("  named by a composed pytest case:        %d   DRIVEN"
          % len(built & set(named)))
    print("  case lists read: %s" % ", ".join(os.path.basename(c)
                                              for c in cases))

    unnamed = sorted(built - set(named))
    print("  built and named by NO composed case:    %d   DRIVEN"
          % len(unnamed))
    also_helper = [b for b in unnamed if b in helpers]
    also_shell = [b for b in unnamed if b in shell and b not in helpers]
    only_pytest_gap = [b for b in unnamed
                       if b not in shell and b not in helpers]
    print("     of those, run by a harness HELPER:    %d   READ (a probe "
          "builds the command, no case carries it)" % len(also_helper))
    for b in also_helper:
        print("        %-41s %s" % (b, ",".join(sorted(helpers[b]))))
    print("     of those, named in the shell runner: %d   READ (two hosts "
          "needed to drive it)" % len(also_shell))
    print("     named by nothing at all:             %d   DRIVEN for pytest, "
          "READ for the shell runner" % len(only_pytest_gap))
    nothing_tests = [b for b in only_pytest_gap if b not in NOT_TESTS]
    print("     of those, NOT a test binary (R5-P's own split): %d   READ"
          % len([b for b in only_pytest_gap if b in NOT_TESTS]))
    print("     TEST BINARIES NAMED BY NOTHING:      %d" % len(nothing_tests))
    for b in nothing_tests:
        print("        %s" % b)

    if expected_path is not None:
        try:
            with open(expected_path) as f:
                expected = {l.split("#")[0].strip() for l in f}
        except OSError as e:
            print("  CHECK FAILED: cannot read the expected list: %s" % e)
            return 2
        expected = {e for e in expected if e}
        got = set(nothing_tests)
        new = sorted(got - expected)
        gone = sorted(expected - got)
        print("  == check against %s ==" % os.path.basename(expected_path))
        print("     expected unnamed: %d   found: %d" % (len(expected), len(got)))
        for b in gone:
            print("     NOW NAMED  %-38s remove it from the list" % b)
        if new:
            for b in new:
                print("     REFUSED    %-38s built, and no case names it" % b)
            print("  %d built test binary/binaries are named by nothing and are "
                  "not in the expected list." % len(new))
            return 1
        print("     no new unnamed test binary")

    extra = sorted(set(named) - built)
    if extra:
        print("  named by a case but NOT built here:     %d" % len(extra))
        for b in extra:
            print("     %-44s %s" % (b, ",".join(sorted(named[b]))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
