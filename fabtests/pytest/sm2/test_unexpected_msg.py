import pytest
from sm2.sm2_common import sm2_provider_limits, sm2_run_client_server_test


@pytest.mark.pr_ci
@pytest.mark.functional
@pytest.mark.parametrize("msg_size", [1, 512, 9000]) # below the inject size, mid-range, and above it
@pytest.mark.parametrize("msg_count", [1, 1024, 2048]) # below, at, and above sm2's default rx size
def test_unexpected_msg(cmdline_args, msg_size, msg_count, memory_type, completion_semantic):
    # The rx size is read from the provider rather than written down here: it
    # is a compile-time constant today and is slated to become a runtime
    # parameter. See sm2_provider_limits.
    #
    # shm's version of this test also skips host memory above its inject size
    # and under delivery_complete. sm2 does not need that: all 18 host-memory
    # permutations of this parametrization, both completion semantics
    # included, pass on sm2, 2048 unexpected 9000-byte messages among them.
    # Only the device-memory IPC path is untested above the rx size.
    _, rx_size = sm2_provider_limits(cmdline_args)
    if memory_type != "host_to_host" and msg_count > rx_size:
        pytest.skip("sm2's IPC path is unverified above rx size unexpected messages")
    sm2_run_client_server_test(cmdline_args, f"fi_unexpected_msg -e rdm -M {msg_count}", iteration_type="short",
                               completion_semantic=completion_semantic, memory_type=memory_type,
                               message_size=msg_size, completion_type="queue", timeout=1800)
