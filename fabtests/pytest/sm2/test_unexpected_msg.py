import pytest

# Large enough that -T's halved receive is still above FT_MAX_CTRL_MSG (1024),
# which fi_unexpected_msg now requires, and small enough to stay inside sm2's
# default transfer entry (4160 bytes), so this exercises the inject path.
SM2_TRUNCATED_RECV_MSG_SIZE = 4096

FI_ETRUNC = 265


# A receive posted shorter than the message truncates, and sm2 owes the
# application an error completion for it. Nothing else sm2 collects reaches an
# error completion at all, so without this case the whole sm2 error-reporting
# path is uncovered: sm2 has no fi_rma_bw, no fi_rma_pingpong and no
# fi_multi_recv either, and this is the only sm2 case that gets there.
#
# It covers the path, not the sign. ft_cq_readerr() compares the absolute value
# through ft_exit_code(), so a provider storing err negative and one storing it
# positive both exit 265 here. What this case would have caught is the failure
# it was written from: before the error entry was read at all, the truncated
# receive was reported as a completion and the run printed "GOOD all done".
@pytest.mark.pr_ci
@pytest.mark.functional
def test_unexpected_msg_truncated_recv(cmdline_args):
    from common import ClientServerTest
    test = ClientServerTest(cmdline_args,
                            f"fi_unexpected_msg -e rdm -M 4 -T "
                            f"--expect-error {FI_ETRUNC}",
                            message_size=SM2_TRUNCATED_RECV_MSG_SIZE,
                            iteration_type="short")
    test.run()
