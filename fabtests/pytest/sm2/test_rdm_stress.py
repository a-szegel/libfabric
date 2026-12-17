import os

import pytest

CONFIG_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..",
                                          "test_configs", "rdm_stress"))


# Recorded as a skip BECAUSE SM2 ADVERTISES NO RMA ON THIS BRANCH, not because
# the test does not apply to sm2. fi_rdm_stress asks for
# FI_MSG | FI_TAGGED | FI_RMA, and SM2_TX_CAPS in sm2_attr.c carries
# OFI_TX_MSG_CAPS, FI_TAGGED, FI_ATOMICS, FI_READ and FI_WRITE but not
# OFI_TX_RMA_CAPS, so fi_getinfo returns -FI_ENODATA and both sides exit 61
# before a single transfer. The run reports this as skipped, with ENODATA as
# the reason.
#
# The condition has an owner: the sm2 RMA work is in progress elsewhere. When
# it lands, this stops being a skip and starts being a test, and whoever reads
# the report should notice the change rather than find an absence. That is the
# whole reason it is wired rather than left out: a skip on a missing capability
# expires, a test that was never written does not.
@pytest.mark.serial
@pytest.mark.functional
def test_rdm_stress(cmdline_args):
    from common import ClientServerTest
    config = os.path.join(CONFIG_DIR, "stress.json")
    test = ClientServerTest(
        cmdline_args,
        executable={"server": "fi_rdm_stress",
                    "client": "fi_rdm_stress -u " + config})
    test.run()
