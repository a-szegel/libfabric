import pytest

@pytest.mark.pr_ci
@pytest.mark.unit
def test_rdm_g00n13s(cmdline_args):
    from common import UnitTest
    test = UnitTest(cmdline_args, "fi_rdm g00n13s", is_negative=True)
    test.run()

@pytest.mark.pr_ci
@pytest.mark.functional
def test_rdm(cmdline_args, completion_semantic):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_rdm", completion_semantic=completion_semantic)
    test.run()

@pytest.mark.pr_ci
@pytest.mark.functional
def test_rdm_rma_event(cmdline_args):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_rdm_rma_event")
    test.run()

@pytest.mark.pr_ci
@pytest.mark.functional
def test_rdm_rma_trigger(cmdline_args):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_rdm_rma_trigger")
    test.run()

@pytest.mark.pr_ci
@pytest.mark.functional
def test_rdm_tagged_peek(cmdline_args):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_rdm_tagged_peek")
    test.run()

@pytest.mark.pr_ci
@pytest.mark.functional
def test_rdm_shared_av(cmdline_args):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_rdm_shared_av")
    test.run()

@pytest.mark.pr_ci
@pytest.mark.functional
def test_rdm_bw_functional(cmdline_args, completion_semantic):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_flood -e rdm -v -T 1", completion_semantic=completion_semantic)
    test.run()

@pytest.mark.parametrize("iteration_type",
                         [pytest.param("short", marks=pytest.mark.short),
                          pytest.param("standard", marks=pytest.mark.standard)])
@pytest.mark.pr_ci
def test_rdm_atomic(cmdline_args, iteration_type, completion_semantic):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_rdm_atomic", iteration_type, completion_semantic)
    test.run()

@pytest.mark.parametrize("iteration_type",
                         [pytest.param("short", marks=pytest.mark.short),
                          pytest.param("standard", marks=pytest.mark.standard)])
@pytest.mark.pr_ci
def test_rdm_cntr_pingpong(cmdline_args, iteration_type):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_rdm_cntr_pingpong", iteration_type)
    test.run()

@pytest.mark.parametrize("iteration_type",
                         [pytest.param("short", marks=pytest.mark.short),
                          pytest.param("standard", marks=pytest.mark.standard)])
@pytest.mark.pr_ci
def test_rdm_pingpong(cmdline_args, iteration_type,
                      prefix_type, datacheck_type, completion_semantic):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_rdm_pingpong", iteration_type,
                            completion_semantic, prefix_type, datacheck_type)
    test.run()

@pytest.mark.parametrize("iteration_type",
                         [pytest.param("short", marks=pytest.mark.short),
                          pytest.param("standard", marks=pytest.mark.standard)])
@pytest.mark.pr_ci
def test_rdm_tagged_pingpong(cmdline_args, iteration_type,
                             datacheck_type, completion_semantic):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_rdm_tagged_pingpong", iteration_type,
                            completion_semantic, datacheck_type=datacheck_type)
    test.run()

@pytest.mark.parametrize("iteration_type",
                         [pytest.param("short", marks=pytest.mark.short),
                          pytest.param("standard", marks=pytest.mark.standard)])
@pytest.mark.pr_ci
def test_rdm_tagged_bw(cmdline_args, iteration_type, datacheck_type, completion_semantic):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_rdm_tagged_bw", iteration_type,
                            completion_semantic, datacheck_type=datacheck_type)
    test.run()

# The mode this drives: -b is out-of-band address exchange AND out-of-band
# sync, which is the only configuration in which ft_sync() never calls
# ft_sync_inband() and so never reaps the receive ft_enable_ep_recv() posted.
# That carried receive is floored at FT_MAX_CTRL_MSG, and the first size above
# 1024 truncates into it -- the defect "fabtests/benchmarks: post the whole
# receive slot, not just this size" fixes. Nothing else runs this mode: the
# three binaries reaching bw_rx_loop() never set FT_OPT_OOB_SYNC themselves,
# and -b is a documented option, so a user gets here and the suite did not.
# Reverting that commit hangs this case at the 4k row on shm and tcp.
@pytest.mark.pr_ci
@pytest.mark.functional
def test_rdm_tagged_bw_oob_sync(cmdline_args):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_rdm_tagged_bw -b", "short")
    test.run()


# The same mode on the second of the three binaries that reach bw_rx_loop().
# fi_msg_bw is the third and gets no case: it cannot be driven into this mode
# at all. shm and sm2 refuse a FI_EP_MSG endpoint at fi_getinfo (-61), and on
# tcp the run dies at "fi_connect(): ret=-22 (Invalid argument)" before the
# sweep begins, identically with and without the slot fix, because -b forces
# out-of-band address exchange and a connection-oriented endpoint has nothing
# to exchange that way. So the mode needs an RDM endpoint, and these two cases
# are all of it.
@pytest.mark.pr_ci
@pytest.mark.functional
def test_rdm_bw_oob_sync(cmdline_args):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_rdm_bw -b", "short")
    test.run()

@pytest.mark.parametrize("iteration_type",
                         [pytest.param("short", marks=pytest.mark.short),
                          pytest.param("standard", marks=pytest.mark.standard)])
@pytest.mark.pr_ci
def test_rdm_bw_mt(cmdline_args, iteration_type, datacheck_type, completion_semantic):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args, "fi_rdm_bw_mt -n 4", iteration_type,
                            completion_semantic, datacheck_type=datacheck_type)
    test.run()


