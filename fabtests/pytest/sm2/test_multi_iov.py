# The msg mode only. test_multi_iov_rma is deliberately not imported: sm2 does
# not advertise FI_RMA, so fi_multi_iov -o write and -o read are refused at
# fi_getinfo with -FI_ENODATA before the test runs. prov/sm2/src/sm2_attr.c:155
# advertises SM2_TX_CAPS | SM2_RX_CAPS | FI_MULTI_RECV | FI_LOCAL_COMM, and
# while SM2_TX_CAPS carries FI_READ | FI_WRITE and SM2_RX_CAPS carries
# FI_REMOTE_READ | FI_REMOTE_WRITE | FI_RMA_EVENT, neither carries FI_RMA
# itself. That is a capability sm2 does not offer, not a case to skip:
# "fi_info -p sm2 -e rdm -c FI_RMA" returns -61 where shm and tcp return info.
# If sm2 gains FI_RMA, import test_multi_iov_rma here too.
from default.test_multi_iov import test_multi_iov
