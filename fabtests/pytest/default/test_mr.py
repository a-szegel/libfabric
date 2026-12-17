import pytest

@pytest.mark.pr_ci
@pytest.mark.unit
def test_mr(cmdline_args):
    from common import UnitTest
    test = UnitTest(cmdline_args, "fi_mr_test")
    test.run()

# Collected so that a provider with no MR cache to evict reports Notrun
# rather than going unrun. On every provider this host has, the binary exits
# FI_ENODATA -- sm2 needs no registration for these capabilities and shm and
# tcp refuse fi_mr_reg for the memory types it uses -- so this records a skip
# everywhere here. A recorded Notrun is not the same thing as a binary nobody
# runs, which is what it was.
@pytest.mark.pr_ci
@pytest.mark.unit
def test_mr_cache_evict(cmdline_args):
    from common import UnitTest
    test = UnitTest(cmdline_args, "fi_mr_cache_evict")
    test.run()


@pytest.mark.pr_ci
@pytest.mark.functional
@pytest.mark.parametrize("endpoint_type", ["msg", "rdm"])
def test_multi_mr(cmdline_args, endpoint_type):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_multi_mr -e " + endpoint_type)
    test.run()
