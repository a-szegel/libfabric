import pytest


# Resource management: the test drives a provider past its declared limits and
# checks the error behaviour. Driven on this host as an OOB pair on sm2, shm and
# tcp -- server and client both exit 0 and the client prints
# "100 GOOD, Completed Overflow Testing" on all three.
@pytest.mark.functional
def test_resmgmt(cmdline_args):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_resmgmt_test")
    test.run()
