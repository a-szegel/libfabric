import pytest
from sm2.sm2_common import sm2_provider_limits, sm2_run_client_server_test


@pytest.mark.pr_ci
@pytest.mark.functional
@pytest.mark.parametrize("msg_size", [1, 512, 9000]) # below the inject size, mid-range, and above it
@pytest.mark.parametrize("msg_count", [1, 1024, 2048]) # below, at, and above sm2's default rx size
def test_unexpected_msg(cmdline_args, msg_size, msg_count, memory_type, completion_semantic):
    # Same skip as shm's copy of this test, with the two sizes read from the
    # provider rather than written down here: both are compile-time constants
    # today and are slated to become runtime parameters. See
    # sm2_provider_limits.
    inject_size, rx_size = sm2_provider_limits(cmdline_args)
    if (msg_size > inject_size or memory_type != "host_to_host"
            or completion_semantic == "delivery_complete") \
            and msg_count > rx_size:
        pytest.skip("sm2 cannot reliably handle more than rx size unexpected "
                    "messages outside its inject size")
    sm2_run_client_server_test(cmdline_args, f"fi_unexpected_msg -e rdm -M {msg_count}", iteration_type="short",
                               completion_semantic=completion_semantic, memory_type=memory_type,
                               message_size=msg_size, completion_type="queue", timeout=1800)
