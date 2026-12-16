import re
import subprocess

_limits_cache = {}


def parse_provider_limits(fi_info_output):
    """Pick (inject_size, rx_size) out of `fi_info -p <provider> -v` output.

    Takes them from the first fi_info entry, which is the host-memory one.
    sm2's hmem entry advertises inject_size 0 (sm2_attr.c, sm2_hmem_tx_attr)
    and a test on device memory is bounded by the message count anyway.
    """
    inject_size = rx_size = None
    section = None
    for line in fi_info_output.splitlines():
        stripped = line.strip()
        if stripped in ("fi_tx_attr:", "fi_rx_attr:"):
            section = stripped
            continue
        match = re.fullmatch(r"(inject_size|size): (\d+)", stripped)
        if not match:
            continue
        field, value = match.group(1), int(match.group(2))
        if section == "fi_tx_attr:" and field == "inject_size" \
                and inject_size is None:
            inject_size = value
        elif section == "fi_rx_attr:" and field == "size" and rx_size is None:
            rx_size = value

    if inject_size is None or rx_size is None:
        raise RuntimeError("could not parse inject_size and rx size out of: {}"
                           .format(fi_info_output))

    return inject_size, rx_size


def sm2_provider_limits(cmdline_args):
    """Return (inject_size, rx_size) as sm2 advertises them on the server.

    Both come from compile-time constants today -- SM2_XFER_ENTRY_SIZE in
    prov/sm2/src/sm2_coordination.h feeds the tx inject_size, and the rx size
    is fi_rx_attr.size in sm2_attr.c -- and both are slated to become runtime
    parameters. A test that writes either number down breaks the moment they
    do, so ask the running provider instead.
    """
    key = (cmdline_args.server_id, cmdline_args.provider)
    if key in _limits_cache:
        return _limits_cache[key]

    env = cmdline_args.environments + " " if cmdline_args.environments else ""
    command = "ssh {} '{}fi_info -p {} -v'".format(cmdline_args.server_id, env,
                                                   cmdline_args.provider)
    proc = subprocess.run(command, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, shell=True,
                          universal_newlines=True)
    if proc.returncode != 0:
        raise RuntimeError("could not read provider limits, {} failed: {}"
                           .format(command, proc.stdout))

    _limits_cache[key] = parse_provider_limits(proc.stdout)
    return _limits_cache[key]


def sm2_run_client_server_test(cmdline_args, executable, iteration_type,
                               completion_semantic, memory_type, message_size=None,
                               warmup_iteration_type=None, timeout=None,
                               completion_type="queue", additional_env='',
                               hmem_device_offset=0):
    from common import ClientServerTest

    test = ClientServerTest(cmdline_args, executable, iteration_type,
                            completion_semantic=completion_semantic,
                            datacheck_type="with_datacheck",
                            memory_type=memory_type,
                            message_size=message_size,
                            warmup_iteration_type=warmup_iteration_type,
                            completion_type=completion_type, timeout=timeout,
                            additional_env=additional_env,
                            hmem_device_offset=hmem_device_offset)
    test.run()
