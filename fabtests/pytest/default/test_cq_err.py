import pytest

@pytest.mark.pr_ci
@pytest.mark.unit
def test_cq_err(cmdline_args):
    from common import UnitTest
    test = UnitTest(cmdline_args, "fi_cq_err_test")
    test.run()
