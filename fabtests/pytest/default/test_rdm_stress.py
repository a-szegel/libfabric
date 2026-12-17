import os

import pytest

# The control files live beside the pytest tree in both layouts: from source
# this is fabtests/test_configs, and from an installation it is
# <prefix>/share/fabtests/test_configs. They are installed as of the commit
# that added them to Makefile.am; before it, three binaries had no data to run.
CONFIG_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..",
                                          "test_configs", "rdm_stress"))

# Every control file shipped for this binary. Timed on tcp at the binary's own
# defaults, 16 clients and one iteration: stress 267 ms, stress-msg 50 ms,
# stress-rd 110 ms, stress-wr 116 ms, so all four together add about 0.54 s to
# a run. Raising iterations is what costs: -I 5 is 5.4 s and -I 20 is 23.9 s
# for stress.json alone, which is why nothing here passes -I. No smaller
# control file was needed at these times.
CONTROL_FILES = ["stress", "stress-msg", "stress-rd", "stress-wr"]


# Serial because the client forks sixteen processes and the server runs
# thirty-two threads: under the parallel runner this would compete with
# whatever else holds the node, and the parallel runner also requires OOB
# address exchange, which this binary skips.
@pytest.mark.serial
@pytest.mark.functional
@pytest.mark.parametrize("control_file", CONTROL_FILES)
def test_rdm_stress(cmdline_args, control_file):
    from common import ClientServerTest
    config = os.path.join(CONFIG_DIR, control_file + ".json")
    test = ClientServerTest(
        cmdline_args,
        executable={"server": "fi_rdm_stress",
                    "client": "fi_rdm_stress -u " + config})
    test.run()
