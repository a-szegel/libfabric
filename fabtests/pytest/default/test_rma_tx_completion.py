import pytest


# RMA transmit-completion benchmark. No sm2 shim: the test asks for FI_RMA
# (benchmarks/rma_tx_completion.c:94) and sm2 offers none, so it is refused at
# fi_getinfo with -61. Driven on this host as an OOB pair: shm and tcp both
# exit 0 with a throughput table, sm2 exits 61 on the server.
@pytest.mark.functional
@pytest.mark.parametrize("rma_op", ["write", "writedata"])
def test_rma_tx_completion(cmdline_args, rma_op):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_rma_tx_completion -o " + rma_op)
    test.run()
