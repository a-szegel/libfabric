import pytest


# A single process talking to itself: loopback.c takes no address options at
# all (getopt "h" INFO_OPTS), which is why this is a UnitTest and not a pair.
# Driven on this host: -p sm2, -p shm and -p tcp each exit 0 and each print
# "Data check OK".
@pytest.mark.unit
def test_loopback(cmdline_args):
    from common import UnitTest
    test = UnitTest(cmdline_args, "fi_loopback")
    test.run()
