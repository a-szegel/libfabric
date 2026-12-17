import pytest


# Only default/: the test asks for FI_EP_MSG (regression/ep_close_eq_events.c:95)
# and sm2 and shm offer none, so a provider shim for either would be a red row.
# Driven: -p tcp exits 0 with two PASS lines, -p sm2 and -p shm exit 1 with
# fi_getinfo -61, and fi_info -t FI_EP_MSG returns 4 providers for tcp and 0 for
# sm2, shm and udp.
#
# The binary parses its own options (getopt "p:s:P:h"), not the shared parser,
# so it accepts the -p this adds and nothing else. That is why it is a UnitTest:
# a ClientServerTest would add -E or -s and -E is not in its option string.
@pytest.mark.unit
def test_ep_close_eq_events(cmdline_args):
    from common import UnitTest
    test = UnitTest(cmdline_args, "ep_close_eq_events")
    test.run()
