import pytest
from common import UnitTest


# fi_av_insert must refuse a user id it cannot key a receive queue by.  Scoped
# to sm2 rather than the shared set because prov/shm stores a user id the same
# way and unbounded, so it fails this case today; running it there would
# assert a fix nobody has made.
@pytest.mark.unit
def test_av_user_id(cmdline_args):
    test = UnitTest(cmdline_args, "fi_av_user_id_test")
    test.run()
