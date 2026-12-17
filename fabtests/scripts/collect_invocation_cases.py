"""R6-R: make the harness compose its own case list, instead of modelling it.

The R6-D case list was written by hand from a reading of prepare_base_command()
and _populate_normal_command(). A licence checked against a hand model is a
licence over the model. This plugin takes the commands from the harness itself:
the composition in ClientServerTest.__init__ / UnitTest.__init__ is pure Python
and needs no hosts -- only run() reaches ssh -- so run() is replaced with a
recorder and the case list comes out of a plain --collect-and-skip run.

    PYTHONPATH=<review-dir> pytest -p r6r_collect_cases --provider sm2 \
        --server-id 127.0.0.1 --client-id 127.0.0.1 --cases-out cases.tsv sm2

Host memory only: a non-host memory_type calls has_hmem_support(), which ssh's
to the host, so those cases are recorded as skipped by the harness rather than
composed. That is the same limit the runtime arm has and it is stated, not
hidden.
"""
import pytest

_current = {"nodeid": ""}
_rows = []


def pytest_addoption(parser):
    parser.addoption("--cases-out", action="store", default="/tmp/r6r-cases.tsv")


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_protocol(item, nextitem):
    _current["nodeid"] = item.nodeid
    return None


def pytest_configure(config):
    import common

    def record(kind, cmd, extra=""):
        _rows.append((_current["nodeid"], kind, cmd, extra))
        pytest.skip("fabtests: composed and recorded, not run")

    def cs_run(self, *a, **k):
        s = self._server_base_command
        c = self._client_base_command
        record("cs", s, "" if s == c else "per-side client: " + c)

    def unit_run(self, *a, **k):
        record("unit", self._base_command)

    def multinode_run(self, *a, **k):
        # MultinodeTest keeps only the POPULATED command (ssh + timeout +
        # options already wrapped round it), never the base one, so this is
        # not comparable with the others and is recorded as its own kind.
        # default/test_multinode.py is a HAND_CHECKED invocation anyway
        # (r6k 3.4); recording it keeps the case visible instead of absent.
        record("multinode", self._server_base_command)

    common.ClientServerTest.run = cs_run
    common.UnitTest.run = unit_run
    for name in ("MultinodeTest", "ClientServerTestMultinode"):
        cls = getattr(common, name, None)
        if cls is not None:
            cls.run = multinode_run


def pytest_sessionfinish(session, exitstatus):
    out = session.config.getoption("--cases-out")
    with open(out, "w") as f:
        for nid, kind, cmd, extra in _rows:
            f.write("%s\t%s\t%s\t%s\n" % (nid, kind, cmd, extra))
    print("\nfabtests: %d composed cases written to %s" % (len(_rows), out))
