import os

import pytest

CONFIG_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..",
                                          "test_configs", "rdm_stress"))

# Every control file shipped for this binary, as in default/. Timed on shm at
# the binary's own defaults, 16 clients and one iteration.
CONTROL_FILES = ["stress", "stress-msg", "stress-rd", "stress-wr"]

# shm answers -FI_ENOSYS for an FI_WAIT_FD completion queue
# (prov/shm/src/smr_cq.c:49), and this binary asks for the FD method by
# default, so every case here selects another one. Without this the cases would
# skip on ENOSYS rather than run.
SREAD = "-c sread"


@pytest.mark.serial
@pytest.mark.functional
@pytest.mark.parametrize("control_file", CONTROL_FILES)
def test_rdm_stress(cmdline_args, control_file):
    from common import ClientServerTest
    config = os.path.join(CONFIG_DIR, control_file + ".json")
    test = ClientServerTest(
        cmdline_args,
        executable={"server": f"fi_rdm_stress {SREAD}",
                    "client": f"fi_rdm_stress {SREAD} -u {config}"})
    test.run()


# The yield completion method, which nothing else in the suite passes. It
# reached a null function pointer in ofi_trywait() until the test stopped
# sending every non-sread method down the FD path, and shm is the only provider
# collected here that accepts FI_WAIT_YIELD at all -- tcp refuses it with
# -FI_EINVAL and sm2 cannot run this binary. So the option is covered here or
# nowhere.
@pytest.mark.serial
@pytest.mark.functional
def test_rdm_stress_yield(cmdline_args):
    from common import ClientServerTest
    config = os.path.join(CONFIG_DIR, "stress.json")
    test = ClientServerTest(
        cmdline_args,
        executable={"server": "fi_rdm_stress -c yield",
                    "client": f"fi_rdm_stress -c yield -u {config}"})
    test.run()
