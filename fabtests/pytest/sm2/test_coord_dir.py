import pytest

@pytest.mark.pr_ci
@pytest.mark.unit
def test_sm2_coord_dir(cmdline_args):
    from common import UnitTest
    test = UnitTest(cmdline_args, "fi_sm2_coord_dir_test")
    test.run()
