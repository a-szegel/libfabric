import pytest


# fi_multi_iov segfaulted on sm2, shm and tcp in this mode, server and client
# both, and no set collected it, so nothing noticed. See the guard in
# exchange_info().
@pytest.mark.pr_ci
@pytest.mark.functional
def test_multi_iov(cmdline_args):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_multi_iov")
    test.run()


# The RMA half asks for FI_MSG | FI_RMA, so it is collected separately: a
# provider that advertises FI_MSG without FI_RMA can run the case above and
# refuses these two at fi_getinfo.
@pytest.mark.pr_ci
@pytest.mark.functional
@pytest.mark.parametrize("rma_op", ["write", "read"])
def test_multi_iov_rma(cmdline_args, rma_op):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, f"fi_multi_iov -o {rma_op}")
    test.run()
