/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0-only */
/* SPDX-FileCopyrightText: Copyright Amazon.com, Inc. or its affiliates. All rights reserved. */

#ifndef _EFA_PROTO_OPE_H
#define _EFA_PROTO_OPE_H

#include <assert.h>

#include "efa_cacheline.h"
#include "efa_proto_pke.h"

#define EFA_PROTO_IOV_LIMIT		(4)

struct efa_proto_atomic_proto;

/**
 * @brief Whether an ope is the TX or the RX side of a transfer
 */
enum efa_proto_ope_side {
	EFA_PROTO_TXE = 1, /**< this ope is for an TX operation */
	EFA_PROTO_RXE,     /**< this ope is for an RX operation */
};

/*
 * These values are serialized in efa_proto_peer_error_hdr
 * (emitter_ope_type), so they are wire format and may never change.
 */
static_assert(EFA_PROTO_TXE == 1 && EFA_PROTO_RXE == 2,
	      "efa_proto_ope_side values are serialized in efa_proto_peer_error_hdr");

/**
 * @brief An ope's type: whether it is a txe or an rxe, and which fields it uses
 *
 * A txe's type names its protocol. Protocols whose rxes use the same fields
 * share an rxe type. Every txe type comes before every rxe type.
 */
enum efa_proto_ope_type {
	/* txe types; efa_proto_ope_is_txe() relies on them coming first */
	EFA_PROTO_TXE_EAGER_MSG = 1,	/**< eager message */
	EFA_PROTO_TXE_ZERO_COPY_MSG,	/**< zero copy message */
	EFA_PROTO_TXE_MEDIUM_MSG,		/**< medium message */
	EFA_PROTO_TXE_LONGCTS_MSG,	/**< long CTS message */
	EFA_PROTO_TXE_LONGREAD_MSG,	/**< long read message */
	EFA_PROTO_TXE_RUNTREAD_MSG,	/**< runt read message */
	EFA_PROTO_TXE_RMA_BEFORE_HANDSHAKE, /**< RMA waiting for the peer's handshake */
	EFA_PROTO_TXE_EAGER_WRITE,	/**< emulated eager write */
	EFA_PROTO_TXE_LONGCTS_WRITE,	/**< emulated long CTS write */
	EFA_PROTO_TXE_LONGREAD_WRITE,	/**< emulated long read write */
	EFA_PROTO_TXE_SHORT_RTR,		/**< emulated short read */
	EFA_PROTO_TXE_LONGCTS_RTR,	/**< emulated long CTS read */
	EFA_PROTO_TXE_DEVICE_WRITE,	/**< RDMA write */
	EFA_PROTO_TXE_DEVICE_READ,	/**< RDMA read, local read */
	EFA_PROTO_TXE_HANDSHAKE,		/**< HANDSHAKE packet */
	EFA_PROTO_TXE_ATOMIC,		/**< write, fetch and compare atomic */

	/* rxe types; efa_proto_ope_is_rxe() relies on them coming last */
	EFA_PROTO_RXE_MSG,		/**< eager, medium, long CTS */
	EFA_PROTO_RXE_MSG_READ,		/**< long read, runt read */
	EFA_PROTO_RXE_WRITE,		/**< eager write, long CTS write */
	EFA_PROTO_RXE_WRITE_READ,		/**< long read write */
	EFA_PROTO_RXE_READ_RSP,		/**< short RTR, long CTS RTR responder */
	EFA_PROTO_RXE_ATOMIC,		/**< atomic responder */
};

/**
 * @brief EFA proto operation entry (ope)'s state
 */
enum efa_proto_ope_state {
	EFA_PROTO_TXE_REQ = 1,	/**< txe sending REQ packet */
	EFA_PROTO_OPE_SEND,	/**< ope sending data in progress */
	EFA_PROTO_RXE_INIT,	/**< rxe ready to recv RTM */
	EFA_PROTO_RXE_UNEXP,	/**< rxe unexp msg waiting for post recv */
	EFA_PROTO_RXE_MATCHED,	/**< rxe matched with RTM */
	EFA_PROTO_RXE_RECV,	/**< rxe large msg recv data pkts */
	EFA_PROTO_OPE_ERR, /*< ope is in error state */
};

/**
 * @brief basic information of an atomic operation
 * used by all 3 types of atomic operations: fetch, compare and write
 */
struct efa_proto_atomic_hdr {
	/* atomic_op is different from tx_op */
	uint32_t atomic_op;
	uint32_t datatype;
};

/**
 * @brief extra information that is not included in fi_msg_atomic
 * used by fetch atomic and compare atomic.
 *     resp stands for response
 *     comp stands for compare
 */
struct efa_proto_atomic_ex {
	struct iovec resp_iov[EFA_PROTO_IOV_LIMIT];
	int resp_iov_count;
	struct iovec comp_iov[EFA_PROTO_IOV_LIMIT];
	int comp_iov_count;
	void *result_desc[EFA_PROTO_IOV_LIMIT];
	void *compare_desc[EFA_PROTO_IOV_LIMIT];
};

/**
 * @brief how to copy data from bounce buffer to CUDA receive buffer
 */
enum efa_proto_cuda_copy_method {
	EFA_PROTO_CUDA_COPY_UNSPEC = 0,
	EFA_PROTO_CUDA_COPY_BLOCKING,   /** gdrcopy or cudaMemcpy */
	EFA_PROTO_CUDA_COPY_LOCALREAD   /** device driven copy by using local RDMA read */
};

/**
 * @brief progress of an ope that sends the data of a transfer
 */
struct efa_proto_ope_sender {
	/** bytes the receiver allows to be sent */
	int64_t window;
	uint64_t bytes_sent;
	uint64_t bytes_acked;
	/** bytes sent in the REQ packets of a runt read */
	uint64_t bytes_runt;
	/** runt bytes sent and not yet completed */
	uint64_t bytes_runt_in_flight;
};

/**
 * @brief progress of an ope that receives the data of a transfer
 */
struct efa_proto_ope_receiver {
	/** bytes the receiver allowed the sender to send */
	int64_t window;
	uint64_t bytes_received;
	uint64_t bytes_received_via_mulreq;
	uint64_t bytes_copied;
	uint64_t bytes_queued_blocking_copy;
	enum efa_proto_cuda_copy_method cuda_copy_method;
	/** error from posting the next CTS of an rxe, or zero */
	int cts_post_err;
};

/**
 * @brief EFA proto operation entry (ope)
 *
 */
struct efa_proto_ope {
	/* Line 0: fields every operation reads or writes. */

	/** @brief enum efa_proto_ope_type */
	uint8_t type;
	/**
	 * @brief generation of this pool slot
	 *
	 * Bumped on release and preserved across the release-time poisoning,
	 * so it tells this occupant of the slot from any earlier one. A pke
	 * snapshots it to catch a stale ope back-pointer, and a txe id carries
	 * it so a peer's id stops resolving once the slot moves on. That second
	 * use is not debug only, so this must stay correct in release builds.
	 */
	uint8_t gen;
	/** @brief enum efa_proto_ope_state */
	uint8_t state;
	/** @brief the ofi_op_* operation */
	uint8_t op;
	/** @brief The REQ packet type selected for this ope. */
	uint8_t req_pkt_type;
	uint8_t iov_count;
	/** @brief control packet type queued to be posted */
	uint8_t queued_ctrl_type;
	/**
	 * @brief bit i is set when the provider registered desc[i], and
	 * closes that MR at release
	 */
	uint8_t mr_owned;

	/**
	 * @brief used by EFA provider to check status of an operation entry
	 * @details
	 * flags whose name started with EFA_PROTO_TXE or EFA_PROTO_RXE are
	 * applied (such as #EFA_PROTO_TXE_DELIVERY_COMPLETE_REQUESTED)
	 * on internal_flags, and is not visible from user.
	 * This flag is different from #cq_entry.flags, which is
	 * applied to CQ entry's returned to user.
	 */
	uint32_t internal_flags;
	uint32_t tx_id;
	uint32_t rx_id;
	uint32_t msg_id;

	struct efa_proto_ep *ep;
	struct efa_proto_peer *peer;
	/** protocol selected for the operation; NULL when it uses none */
	struct efa_proto_proto *proto;
	uint64_t fi_flags;
	uint64_t total_len;

	/* --- cacheline 1 boundary (64 bytes) --- */
	/* Line 1: the local buffers a send or a receive reads. */
	struct iovec iov[EFA_PROTO_IOV_LIMIT];

	/* --- cacheline 2 boundary (128 bytes) --- */
	/* Line 2: what posting a packet reads besides the buffers. */
	void *desc[EFA_PROTO_IOV_LIMIT];
	/**
	 * Snapshots of each desc[i] efa_proto_mr generation counter,
	 * captured at dispatch time (and re-captured whenever desc[] is
	 * rewritten). Used by the data path to detect a closed MR.
	 */
	uint32_t desc_gen[EFA_PROTO_IOV_LIMIT];
	/** @brief tag of a tagged message, sent in its RTM header */
	uint64_t tag;
	uint32_t efa_outstanding_tx_ops;
	/**
	 * @brief Provider errno to attach when emitting an EFA_PROTO_PEER_ERROR_PKT
	 *
	 * Set by efa_proto_rxe_emit_peer_error (LONGREAD direction), by the LONGCTS
	 * sender-side abort path, and read by efa_proto_pke_init_peer_error to
	 * populate the wire header's prov_errno field. Has no meaning if no
	 * PEER_ERROR_PKT is being emitted from this ope.
	 */
	int peer_error_prov_errno;

	/* --- cacheline 3 boundary (192 bytes) --- */
	/* Line 3: the completion entry and the endpoint's ope list. */
	struct fi_cq_tagged_entry cq_entry;
	/* ep_entry is linked to base_ep.ope_list */
	struct dlist_entry ep_entry;

	/* --- cacheline 4 boundary (256 bytes) --- */
	/* Line 4: what releasing an ope reads, and the lists an ope is on only
	 * while it is queued, acked or sending long CTS data. */
	/* linked with tx/rxe_list in rdm_peer */
	struct dlist_entry peer_entry;
	/* Queued packets due to TX queue full or RNR backoff */
	struct dlist_entry queued_pkts;

	/* queued_entry is linked with ope_queued_list in efa_proto_ep */
	struct dlist_entry queued_entry;

	/* An ope that sends long CTS data never sends a RECEIPT or an EOR, so
	 * it is never on both lists. */
	union {
		/* linked with ope_longcts_send_list in efa_proto_ep */
		struct dlist_entry entry;
		/* linked to ope_posted_ack_list in efa_proto_ep */
		struct dlist_entry ack_list_entry;
	};

#if ENABLE_DEBUG
	/* linked with ope_recv_list in efa_proto_ep */
	struct dlist_entry pending_recv_entry;
#endif
};

EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, type, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, gen, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, state, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, op, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, req_pkt_type, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, iov_count, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, queued_ctrl_type, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, mr_owned, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, internal_flags, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, tx_id, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, rx_id, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, msg_id, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, ep, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, peer, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, proto, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, fi_flags, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, total_len, 0);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, iov, 1);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, desc, 2);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, desc_gen, 2);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, tag, 2);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, efa_outstanding_tx_ops, 2);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, cq_entry, 3);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, ep_entry, 3);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, peer_entry, 4);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, queued_pkts, 4);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, queued_entry, 4);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, entry, 4);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_ope, ack_list_entry, 4);

#if !ENABLE_DEBUG
static_assert(sizeof(struct efa_proto_ope) == 320,
	      "struct efa_proto_ope must stay 320 bytes (5 cache lines)");
#endif

static_assert(ofi_op_max <= UINT8_MAX + 1,
	      "every ofi_op_* value must fit in efa_proto_ope::op");
static_assert(EFA_PROTO_EXTRA_REQ_PKT_END <= UINT8_MAX + 1,
	      "every packet type must fit in efa_proto_ope::req_pkt_type and queued_ctrl_type");
static_assert(EFA_PROTO_IOV_LIMIT <= UINT8_MAX,
	      "every iov count must fit in efa_proto_ope::iov_count");
static_assert(EFA_PROTO_IOV_LIMIT <=
	      8 * sizeof(((struct efa_proto_ope *) NULL)->mr_owned),
	      "every iov must have a bit in efa_proto_ope::mr_owned");
/* EFA_PROTO_OPE_ERR and EFA_PROTO_RXE_ATOMIC are the last of their enums */
static_assert(EFA_PROTO_OPE_ERR <= UINT8_MAX,
	      "every ope state must fit in efa_proto_ope::state");
static_assert(EFA_PROTO_RXE_ATOMIC <= UINT8_MAX,
	      "every ope type must fit in efa_proto_ope::type");

static_assert(EFA_PROTO_TXE_ATOMIC + 1 == EFA_PROTO_RXE_MSG,
	      "every txe type comes before every rxe type");

/**
 * @brief Whether an ope is a txe
 */
static inline bool efa_proto_ope_is_txe(const struct efa_proto_ope *ope)
{
	return ope->type <= EFA_PROTO_TXE_ATOMIC;
}

/**
 * @brief Whether an ope is an rxe
 */
static inline bool efa_proto_ope_is_rxe(const struct efa_proto_ope *ope)
{
	return ope->type >= EFA_PROTO_RXE_MSG;
}

/**
 * @brief Which side of a transfer an ope is on
 */
static inline enum efa_proto_ope_side efa_proto_ope_side(const struct efa_proto_ope *ope)
{
	return efa_proto_ope_is_txe(ope) ? EFA_PROTO_TXE : EFA_PROTO_RXE;
}

/**
 * @brief the remote memory an ope writes, reads or applies an atomic to
 */
struct efa_proto_ope_rma {
	size_t rma_iov_count;
	struct fi_rma_iov rma_iov[EFA_PROTO_IOV_LIMIT];
};

/**
 * @brief progress of the RDMA reads an ope posts
 */
struct efa_proto_ope_read {
	uint64_t bytes_read_completed;
	uint64_t bytes_read_submitted;
	uint64_t bytes_read_total_len;
	uint64_t bytes_read_offset;
};

/**
 * @brief progress of the RDMA writes a txe posts
 */
struct efa_proto_ope_write {
	uint64_t bytes_write_completed;
	uint64_t bytes_write_submitted;
	uint64_t bytes_write_total_len;
};

/*
 * Each TX protocol has its own txe struct, which embeds struct efa_proto_ope as
 * its first member and adds only the groups that protocol uses.
 *
 * An RMA txe fills its remote iovs before its protocol is chosen, so every RMA
 * and atomic txe starts with the rma group, and takes its protocol's type in
 * place once the protocol is chosen.
 */

/** @brief txe of an eager message (EFA_PROTO_TXE_EAGER_MSG) */
struct efa_proto_txe_eager_msg {
	struct efa_proto_ope base;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_eager_msg, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_eager_msg, base, 5);
#endif

/** @brief txe of a zero copy message (EFA_PROTO_TXE_ZERO_COPY_MSG) */
struct efa_proto_txe_zero_copy_msg {
	struct efa_proto_ope base;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_zero_copy_msg, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_zero_copy_msg, base, 5);
#endif

/** @brief txe of a medium message (EFA_PROTO_TXE_MEDIUM_MSG) */
struct efa_proto_txe_medium_msg {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_sender sender;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_medium_msg, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_medium_msg, base, 5);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_txe_medium_msg, sender, 5);
#endif

/** @brief txe of a long CTS message (EFA_PROTO_TXE_LONGCTS_MSG) */
struct efa_proto_txe_longcts_msg {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_sender sender;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_longcts_msg, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_longcts_msg, base, 5);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_txe_longcts_msg, sender, 5);
#endif

/** @brief txe of a long read message (EFA_PROTO_TXE_LONGREAD_MSG) */
struct efa_proto_txe_longread_msg {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_sender sender;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_longread_msg, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_longread_msg, base, 5);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_txe_longread_msg, sender, 5);
#endif

/** @brief txe of a runt read message (EFA_PROTO_TXE_RUNTREAD_MSG) */
struct efa_proto_txe_runtread_msg {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_sender sender;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_runtread_msg, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_runtread_msg, base, 5);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_txe_runtread_msg, sender, 5);
#endif

/**
 * @brief The start of every RMA and atomic txe, and the txe of an RMA waiting
 * for the peer's handshake (EFA_PROTO_TXE_RMA_BEFORE_HANDSHAKE)
 */
struct efa_proto_txe_rma {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_rma rma;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_rma, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_rma, base, 5);
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_rma, rma);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_rma, rma, 2);
#endif

/** @brief txe of an emulated eager write (EFA_PROTO_TXE_EAGER_WRITE) */
struct efa_proto_txe_eager_write {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_rma rma;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_eager_write, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_eager_write, base, 5);
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_eager_write, rma);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_eager_write, rma, 2);
#endif

/** @brief txe of an emulated long CTS write (EFA_PROTO_TXE_LONGCTS_WRITE) */
struct efa_proto_txe_longcts_write {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_rma rma;
	/* --- cacheline 6 boundary (384 bytes) was 40 bytes ago --- */
	struct efa_proto_ope_sender sender;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_longcts_write, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_longcts_write, base, 5);
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_longcts_write, rma);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_longcts_write, rma, 2);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_longcts_write, sender, 2);
#endif

/** @brief txe of an emulated long read write (EFA_PROTO_TXE_LONGREAD_WRITE) */
struct efa_proto_txe_longread_write {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_rma rma;
	/* --- cacheline 6 boundary (384 bytes) was 40 bytes ago --- */
	struct efa_proto_ope_sender sender;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_longread_write, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_longread_write, base, 5);
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_longread_write, rma);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_longread_write, rma, 2);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_longread_write, sender, 2);
#endif

/** @brief txe of an emulated short read (EFA_PROTO_TXE_SHORT_RTR) */
struct efa_proto_txe_short_rtr {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_rma rma;
	/* --- cacheline 6 boundary (384 bytes) was 40 bytes ago --- */
	struct efa_proto_ope_receiver receiver;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_short_rtr, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_short_rtr, base, 5);
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_short_rtr, rma);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_short_rtr, rma, 2);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_short_rtr, receiver, 2);
#endif

/** @brief txe of an emulated long CTS read (EFA_PROTO_TXE_LONGCTS_RTR) */
struct efa_proto_txe_longcts_rtr {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_rma rma;
	/* --- cacheline 6 boundary (384 bytes) was 40 bytes ago --- */
	struct efa_proto_ope_receiver receiver;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_longcts_rtr, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_longcts_rtr, base, 5);
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_longcts_rtr, rma);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_longcts_rtr, rma, 2);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_longcts_rtr, receiver, 2);
#endif

/** @brief txe of an RDMA write (EFA_PROTO_TXE_DEVICE_WRITE) */
struct efa_proto_txe_device_write {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_rma rma;
	/* --- cacheline 6 boundary (384 bytes) was 40 bytes ago --- */
	struct efa_proto_ope_write write;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_device_write, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_device_write, base, 5);
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_device_write, rma);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_device_write, rma, 2);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_txe_device_write, write, 6);
#endif

/** @brief txe of an RDMA read or a local read (EFA_PROTO_TXE_DEVICE_READ) */
struct efa_proto_txe_device_read {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_rma rma;
	/* --- cacheline 6 boundary (384 bytes) was 40 bytes ago --- */
	struct efa_proto_ope_read read;
	/* --- cacheline 7 boundary (448 bytes) was 8 bytes ago --- */
	/** the source packet entry of a local read */
	struct efa_proto_pke *local_read_pkt_entry;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_device_read, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_device_read, base, 5);
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_device_read, rma);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_device_read, rma, 2);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_device_read, read, 2);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_txe_device_read, local_read_pkt_entry, 7);
#endif

/** @brief txe of an atomic operation (EFA_PROTO_TXE_ATOMIC) */
struct efa_proto_txe_atomic {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_rma rma;
	/* --- cacheline 6 boundary (384 bytes) was 40 bytes ago --- */
	struct efa_proto_atomic_hdr atomic_hdr;
	const struct efa_proto_atomic_proto *atomic_proto;
	/** only fetch and compare atomics use this */
	struct efa_proto_atomic_ex atomic_ex;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_atomic, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_atomic, base, 5);
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_txe_atomic, rma);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_atomic, rma, 2);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_txe_atomic, atomic_hdr, 6);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_txe_atomic, atomic_proto, 6);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_txe_atomic, atomic_ex, 5);
#endif

#define EFA_PROTO_TXE_ASSERT_RMA_FIRST(type)					\
	static_assert(offsetof(type, rma) == offsetof(struct efa_proto_txe_rma, rma), \
		      #type " must start with the rma group")
EFA_PROTO_TXE_ASSERT_RMA_FIRST(struct efa_proto_txe_eager_write);
EFA_PROTO_TXE_ASSERT_RMA_FIRST(struct efa_proto_txe_longcts_write);
EFA_PROTO_TXE_ASSERT_RMA_FIRST(struct efa_proto_txe_longread_write);
EFA_PROTO_TXE_ASSERT_RMA_FIRST(struct efa_proto_txe_short_rtr);
EFA_PROTO_TXE_ASSERT_RMA_FIRST(struct efa_proto_txe_longcts_rtr);
EFA_PROTO_TXE_ASSERT_RMA_FIRST(struct efa_proto_txe_device_write);
EFA_PROTO_TXE_ASSERT_RMA_FIRST(struct efa_proto_txe_device_read);
EFA_PROTO_TXE_ASSERT_RMA_FIRST(struct efa_proto_txe_atomic);

/**
 * @brief rxe of a message (EFA_PROTO_RXE_MSG and EFA_PROTO_RXE_MSG_READ)
 *
 * Only EFA_PROTO_RXE_MSG_READ uses the rma and read groups.
 */
struct efa_proto_rxe_msg {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	/* what matching reads, and the progress of a read based receive */
	/** unexpected packets held until the message is matched */
	struct efa_proto_pke *unexp_pkt;
	/** used by peer SRX ops */
	struct fi_peer_rx_entry *peer_rxe;
	/** the rxe_map this rxe was inserted into */
	struct efa_proto_rxe_map *rxe_map;
	/** bytes the sender sent in the REQ packets of a runt read */
	uint64_t bytes_runt;
	struct efa_proto_ope_read read;
	/* --- cacheline 6 boundary (384 bytes) --- */
	/* what receiving the data reads */
	struct efa_proto_ope_receiver receiver;
	struct efa_proto_ope_rma rma;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_rxe_msg, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_rxe_msg, base, 5);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_rxe_msg, unexp_pkt, 5);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_rxe_msg, peer_rxe, 5);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_rxe_msg, rxe_map, 5);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_rxe_msg, bytes_runt, 5);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_rxe_msg, read, 5);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_rxe_msg, receiver, 6);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_rxe_msg, rma, 3);
#endif

/**
 * @brief rxe of an emulated write (EFA_PROTO_RXE_WRITE and
 * EFA_PROTO_RXE_WRITE_READ)
 *
 * Only EFA_PROTO_RXE_WRITE_READ uses the rma and read groups.
 */
struct efa_proto_rxe_write {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_receiver receiver;
	struct efa_proto_ope_rma rma;
	/* --- cacheline 7 boundary (448 bytes) was 24 bytes ago --- */
	struct efa_proto_ope_read read;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_rxe_write, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_rxe_write, base, 5);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_rxe_write, receiver, 5);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_rxe_write, rma, 3);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_rxe_write, read, 7);
#endif

/**
 * @brief rxe of an emulated read responder (EFA_PROTO_RXE_READ_RSP)
 */
struct efa_proto_rxe_read_rsp {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_ope_sender sender;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_rxe_read_rsp, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_rxe_read_rsp, base, 5);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_rxe_read_rsp, sender, 5);
#endif

/**
 * @brief rxe of an atomic responder (EFA_PROTO_RXE_ATOMIC)
 */
struct efa_proto_rxe_atomic {
	struct efa_proto_ope base;
	/* --- cacheline 5 boundary (320 bytes) --- */
	struct efa_proto_atomic_hdr atomic_hdr;
	char *atomrsp_data;
};

#if !ENABLE_DEBUG
EFA_ASSERT_FIELD_STARTS_CACHELINE(struct efa_proto_rxe_atomic, base);
EFA_ASSERT_FIELD_MAX_CACHELINES(struct efa_proto_rxe_atomic, base, 5);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_rxe_atomic, atomic_hdr, 5);
EFA_ASSERT_FIELD_IN_CACHELINE(struct efa_proto_rxe_atomic, atomrsp_data, 5);
#endif

/*
 * Cache line budgets. An eager or zero copy message txe is the header, 5 cache
 * lines, and every other message txe fits in 6. The remote iovs alone take 104
 * bytes, so RMA txes get 8 and atomic txes 11. A message rxe also holds the
 * remote iovs of a read based receive and gets 9, an emulated write rxe 8.
 */
#if !ENABLE_DEBUG
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_eager_msg, 5);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_zero_copy_msg, 5);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_medium_msg, 6);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_longcts_msg, 6);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_longread_msg, 6);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_runtread_msg, 6);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_rma, 8);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_eager_write, 8);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_longcts_write, 8);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_longread_write, 8);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_short_rtr, 8);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_longcts_rtr, 8);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_device_write, 8);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_device_read, 8);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_txe_atomic, 11);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_rxe_msg, 9);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_rxe_write, 8);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_rxe_read_rsp, 6);
EFA_ASSERT_MAX_CACHELINES(struct efa_proto_rxe_atomic, 6);
#endif

/**
 * @brief An entry of the txe pool, which holds a txe of any type.
 */
union efa_proto_txe_slot {
	struct efa_proto_ope base;
	struct efa_proto_txe_eager_msg eager_msg;
	struct efa_proto_txe_zero_copy_msg zero_copy_msg;
	struct efa_proto_txe_medium_msg medium_msg;
	struct efa_proto_txe_longcts_msg longcts_msg;
	struct efa_proto_txe_longread_msg longread_msg;
	struct efa_proto_txe_runtread_msg runtread_msg;
	struct efa_proto_txe_rma rma;
	struct efa_proto_txe_eager_write eager_write;
	struct efa_proto_txe_longcts_write longcts_write;
	struct efa_proto_txe_longread_write longread_write;
	struct efa_proto_txe_short_rtr short_rtr;
	struct efa_proto_txe_longcts_rtr longcts_rtr;
	struct efa_proto_txe_device_write device_write;
	struct efa_proto_txe_device_read device_read;
	struct efa_proto_txe_atomic atomic;
};

/**
 * @brief An entry of the rxe pool, which holds an rxe of any type.
 */
union efa_proto_rxe_slot {
	struct efa_proto_ope base;
	struct efa_proto_rxe_msg msg;
	struct efa_proto_rxe_write write;
	struct efa_proto_rxe_read_rsp read_rsp;
	struct efa_proto_rxe_atomic atomic;
};

/* The slots set the memory of the txe and rxe pools. */
#if !ENABLE_DEBUG
EFA_ASSERT_MAX_CACHELINES(union efa_proto_txe_slot, 11);
EFA_ASSERT_MAX_CACHELINES(union efa_proto_rxe_slot, 9);
#endif

static inline struct efa_proto_txe_atomic *efa_proto_txe_atomic(struct efa_proto_ope *txe)
{
	assert(txe->type == EFA_PROTO_TXE_ATOMIC);
	return (struct efa_proto_txe_atomic *) txe;
}

static inline struct efa_proto_rxe_atomic *efa_proto_rxe_atomic(struct efa_proto_ope *rxe)
{
	assert(rxe->type == EFA_PROTO_RXE_ATOMIC);
	return (struct efa_proto_rxe_atomic *) rxe;
}

/**
 * @brief Whether a txe is an RMA txe
 */
static inline bool efa_proto_txe_is_rma(const struct efa_proto_ope *txe)
{
	return txe->type >= EFA_PROTO_TXE_RMA_BEFORE_HANDSHAKE &&
	       txe->type <= EFA_PROTO_TXE_DEVICE_READ;
}

/**
 * @brief The rma group every RMA and atomic txe starts with
 */
static inline struct efa_proto_txe_rma *efa_proto_txe_rma(struct efa_proto_ope *txe)
{
	assert(efa_proto_txe_is_rma(txe) || txe->type == EFA_PROTO_TXE_ATOMIC);
	return (struct efa_proto_txe_rma *) txe;
}

static inline struct efa_proto_txe_device_read *efa_proto_txe_device_read(struct efa_proto_ope *txe)
{
	assert(txe->type == EFA_PROTO_TXE_DEVICE_READ);
	return (struct efa_proto_txe_device_read *) txe;
}

/**
 * @brief Whether an rxe is a message rxe
 */
static inline bool efa_proto_rxe_is_msg(const struct efa_proto_ope *rxe)
{
	return rxe->type == EFA_PROTO_RXE_MSG ||
	       rxe->type == EFA_PROTO_RXE_MSG_READ;
}

static inline struct efa_proto_rxe_msg *efa_proto_rxe_msg(struct efa_proto_ope *rxe)
{
	assert(efa_proto_rxe_is_msg(rxe));
	return (struct efa_proto_rxe_msg *) rxe;
}

static inline struct efa_proto_rxe_write *efa_proto_rxe_write(struct efa_proto_ope *rxe)
{
	assert(rxe->type == EFA_PROTO_RXE_WRITE ||
	       rxe->type == EFA_PROTO_RXE_WRITE_READ);
	return (struct efa_proto_rxe_write *) rxe;
}

static inline struct efa_proto_rxe_read_rsp *efa_proto_rxe_read_rsp(struct efa_proto_ope *rxe)
{
	assert(rxe->type == EFA_PROTO_RXE_READ_RSP);
	return (struct efa_proto_rxe_read_rsp *) rxe;
}

/**
 * @brief Whether an ope has the rma group.
 */
static inline bool efa_proto_ope_has_rma(const struct efa_proto_ope *ope)
{
	return efa_proto_txe_is_rma(ope) ||
	       ope->type == EFA_PROTO_TXE_ATOMIC ||
	       ope->type == EFA_PROTO_RXE_MSG_READ ||
	       ope->type == EFA_PROTO_RXE_WRITE_READ;
}

/**
 * @brief The remote memory of an RMA or atomic txe, or of an rxe that reads
 * its data from the sender.
 */
static inline struct efa_proto_ope_rma *efa_proto_ope_rma(struct efa_proto_ope *ope)
{
	switch ((enum efa_proto_ope_type) ope->type) {
	case EFA_PROTO_RXE_MSG_READ:
		return &efa_proto_rxe_msg(ope)->rma;
	case EFA_PROTO_RXE_WRITE_READ:
		return &efa_proto_rxe_write(ope)->rma;
	default:
		return &efa_proto_txe_rma(ope)->rma;
	}
}

/**
 * @brief The RDMA read progress of a device read txe, or of an rxe that reads
 * its data from the sender.
 */
static inline struct efa_proto_ope_read *efa_proto_ope_read(struct efa_proto_ope *ope)
{
	switch ((enum efa_proto_ope_type) ope->type) {
	case EFA_PROTO_RXE_MSG_READ:
		return &efa_proto_rxe_msg(ope)->read;
	case EFA_PROTO_RXE_WRITE_READ:
		return &efa_proto_rxe_write(ope)->read;
	default:
		return &efa_proto_txe_device_read(ope)->read;
	}
}

/**
 * @brief Whether an ope tracks send progress.
 */
static inline bool efa_proto_ope_has_sender(const struct efa_proto_ope *ope)
{
	switch ((enum efa_proto_ope_type) ope->type) {
	case EFA_PROTO_TXE_MEDIUM_MSG:
	case EFA_PROTO_TXE_LONGCTS_MSG:
	case EFA_PROTO_TXE_LONGREAD_MSG:
	case EFA_PROTO_TXE_RUNTREAD_MSG:
	case EFA_PROTO_TXE_LONGCTS_WRITE:
	case EFA_PROTO_TXE_LONGREAD_WRITE:
	case EFA_PROTO_RXE_READ_RSP:
		return true;
	default:
		return false;
	}
}

/**
 * @brief Whether an ope has the receiver group.
 */
static inline bool efa_proto_ope_has_receiver(const struct efa_proto_ope *ope)
{
	switch ((enum efa_proto_ope_type) ope->type) {
	case EFA_PROTO_TXE_SHORT_RTR:
	case EFA_PROTO_TXE_LONGCTS_RTR:
	case EFA_PROTO_RXE_MSG:
	case EFA_PROTO_RXE_MSG_READ:
	case EFA_PROTO_RXE_WRITE:
	case EFA_PROTO_RXE_WRITE_READ:
		return true;
	default:
		return false;
	}
}

/**
 * @brief The send progress of an ope that sends a transfer's data.
 */
static inline struct efa_proto_ope_sender *efa_proto_ope_sender(struct efa_proto_ope *ope)
{
	switch ((enum efa_proto_ope_type) ope->type) {
	case EFA_PROTO_TXE_LONGCTS_MSG:
		return &((struct efa_proto_txe_longcts_msg *) ope)->sender;
	case EFA_PROTO_TXE_MEDIUM_MSG:
		return &((struct efa_proto_txe_medium_msg *) ope)->sender;
	case EFA_PROTO_TXE_LONGREAD_MSG:
		return &((struct efa_proto_txe_longread_msg *) ope)->sender;
	case EFA_PROTO_TXE_RUNTREAD_MSG:
		return &((struct efa_proto_txe_runtread_msg *) ope)->sender;
	case EFA_PROTO_TXE_LONGCTS_WRITE:
		return &((struct efa_proto_txe_longcts_write *) ope)->sender;
	case EFA_PROTO_TXE_LONGREAD_WRITE:
		return &((struct efa_proto_txe_longread_write *) ope)->sender;
	default:
		return &efa_proto_rxe_read_rsp(ope)->sender;
	}
}

/**
 * @brief The receive progress of an ope that receives a transfer's data.
 */
static inline struct efa_proto_ope_receiver *efa_proto_ope_receiver(struct efa_proto_ope *ope)
{
	switch ((enum efa_proto_ope_type) ope->type) {
	case EFA_PROTO_RXE_MSG:
	case EFA_PROTO_RXE_MSG_READ:
		return &efa_proto_rxe_msg(ope)->receiver;
	case EFA_PROTO_RXE_WRITE:
	case EFA_PROTO_RXE_WRITE_READ:
		return &efa_proto_rxe_write(ope)->receiver;
	case EFA_PROTO_TXE_SHORT_RTR:
		return &((struct efa_proto_txe_short_rtr *) ope)->receiver;
	default:
		assert(ope->type == EFA_PROTO_TXE_LONGCTS_RTR);
		return &((struct efa_proto_txe_longcts_rtr *) ope)->receiver;
	}
}

/**
 * @brief The error from posting an rxe's next CTS, or zero.
 */
static inline int efa_proto_rxe_cts_post_err(struct efa_proto_ope *rxe)
{
	assert(efa_proto_ope_is_rxe(rxe));
	switch ((enum efa_proto_ope_type) rxe->type) {
	case EFA_PROTO_RXE_MSG:
	case EFA_PROTO_RXE_MSG_READ:
		return efa_proto_rxe_msg(rxe)->receiver.cts_post_err;
	case EFA_PROTO_RXE_WRITE:
	case EFA_PROTO_RXE_WRITE_READ:
		return efa_proto_rxe_write(rxe)->receiver.cts_post_err;
	default:
		return 0;
	}
}

/**
 * @brief Start the send progress of an ope that sends its data.
 */
static inline void efa_proto_txe_init_sender(struct efa_proto_ope *txe)
{
	memset(efa_proto_ope_sender(txe), 0, sizeof(struct efa_proto_ope_sender));
}

/**
 * @brief Start the receive progress of a txe that receives its data.
 */
static inline void efa_proto_txe_init_receiver(struct efa_proto_ope *txe)
{
	memset(efa_proto_ope_receiver(txe), 0, sizeof(struct efa_proto_ope_receiver));
}

/**
 * @brief The RDMA write progress of a device write txe.
 */
static inline struct efa_proto_ope_write *efa_proto_txe_write(struct efa_proto_ope *txe)
{
	assert(txe->type == EFA_PROTO_TXE_DEVICE_WRITE);
	return &((struct efa_proto_txe_device_write *) txe)->write;
}

/* Every bit set is reserved as an ope id that is never legal, so a peer-owned
 * id that has not been learned yet cannot be mistaken for a pool index. */
#define EFA_PROTO_OPE_ID_INVALID		UINT32_MAX

/* Bit 31 of an ope id tags the kind, set for a txe id and clear for an rxe id,
 * and the 31 bits below it carry the id. */
#define EFA_PROTO_OPE_ID_TAG		((uint32_t) 1 << 31)
#define EFA_PROTO_OPE_ID_MASK		(~EFA_PROTO_OPE_ID_TAG)

/* An rxe id spends the whole payload on its pool index, and its pool holds at
 * most as many entries as that payload can name. */
#define EFA_PROTO_RXE_POOL_MAX_CNT	((size_t) EFA_PROTO_OPE_ID_MASK + 1)

/* A txe id splits the payload: bits 21:0 are its pool index and bits 29:22 the
 * slot generation, which tells a live id from one that outlived the slot. That
 * leaves bit 30 unspent, which is what keeps a txe id clear of the sentinel. */
#define EFA_PROTO_TXE_ID_INDEX_BITS	(22)
#define EFA_PROTO_TXE_ID_INDEX_MASK \
	(((uint32_t) 1 << EFA_PROTO_TXE_ID_INDEX_BITS) - 1)
#define EFA_PROTO_TXE_ID_GEN_SHIFT	(EFA_PROTO_TXE_ID_INDEX_BITS)
/* the generation field is exactly as wide as ope::gen, so a generation always
 * fits the field it is shifted into and never needs masking on the way in */
#define EFA_PROTO_TXE_ID_GEN_MASK \
	((uint32_t) UINT8_MAX << EFA_PROTO_TXE_ID_GEN_SHIFT)
#define EFA_PROTO_TXE_POOL_MAX_CNT \
	((size_t) 1 << EFA_PROTO_TXE_ID_INDEX_BITS)

/* Default cap on concurrent tx operations, see FI_EFA_RDM_TXE_POOL_SIZE. */
/* TODO: lower this in the future. */
#define EFA_PROTO_TXE_POOL_SIZE_DEFAULT	EFA_PROTO_TXE_POOL_MAX_CNT

/* Entries the txe pool starts at and grows by. */
#define EFA_PROTO_TXE_POOL_CHUNK_SIZE	(8192)

static_assert((EFA_PROTO_OPE_ID_INVALID & EFA_PROTO_OPE_ID_TAG) != 0,
	      "the sentinel must be txe tagged so no rxe id can reach it");
static_assert(EFA_PROTO_RXE_POOL_MAX_CNT - 1 <= EFA_PROTO_OPE_ID_MASK,
	      "an rxe pool index must fit in the ope id payload");
static_assert((EFA_PROTO_TXE_ID_GEN_MASK & EFA_PROTO_TXE_ID_INDEX_MASK) == 0,
	      "a txe id's generation and index fields must not overlap");
static_assert((EFA_PROTO_OPE_ID_TAG | EFA_PROTO_TXE_ID_GEN_MASK |
	       EFA_PROTO_TXE_ID_INDEX_MASK) < EFA_PROTO_OPE_ID_INVALID,
	      "the largest txe id must stop short of the sentinel");
static_assert(EFA_PROTO_TXE_POOL_SIZE_DEFAULT <= EFA_PROTO_TXE_POOL_MAX_CNT,
	      "the default txe pool cap must fit in a txe id");
static_assert(sizeof(((struct efa_proto_ope *) NULL)->gen) == sizeof(uint8_t),
	      "the generation field must match the width of ope::gen");

/**
 * @brief whether an ope id names an rxe, which is to say its tag is clear
 */
static inline bool efa_proto_ope_id_is_rxe(uint32_t ope_id)
{
	return !(ope_id & EFA_PROTO_OPE_ID_TAG);
}

/**
 * @brief pool index named by an rxe id
 */
static inline size_t efa_proto_rxe_id_index(uint32_t rxe_id)
{
	return rxe_id & EFA_PROTO_OPE_ID_MASK;
}

/**
 * @brief pool index named by a txe id
 */
static inline size_t efa_proto_txe_id_index(uint32_t txe_id)
{
	return txe_id & EFA_PROTO_TXE_ID_INDEX_MASK;
}

/**
 * @brief slot generation named by a txe id
 */
static inline uint32_t efa_proto_txe_id_gen(uint32_t txe_id)
{
	return (txe_id & EFA_PROTO_TXE_ID_GEN_MASK) >> EFA_PROTO_TXE_ID_GEN_SHIFT;
}

/**
 * @brief Initialize the ope id
 */
static inline uint32_t efa_proto_ope_get_ope_id(struct efa_proto_ope *ope)
{
	size_t index = ofi_buf_index(ope);

	/* the type picks the id's side, so it must be set first */
	assert(ope->type);
	/* each index must fit the id field that will carry it */
	if (efa_proto_ope_is_rxe(ope)) {
		assert(index <= EFA_PROTO_OPE_ID_MASK);
		return (uint32_t) index;	/* the clear tag marks it rxe */
	}

	assert(index <= EFA_PROTO_TXE_ID_INDEX_MASK);
	return EFA_PROTO_OPE_ID_TAG |
	       ((uint32_t) ope->gen << EFA_PROTO_TXE_ID_GEN_SHIFT) |
	       (uint32_t) index;
}

/**
 * @brief Initialize the txe fields that every TX path needs.
 *
 * Does not touch the buffers: efa_proto_proto_txe_init_buffers() fills
 * txe->iov, iov_count, total_len, txe->mr_owned, txe->desc and the MR
 * generation snapshot before the txe is filled, so that protocol selection can
 * attempt memory registration. Callers that have not already filled them must
 * use efa_proto_txe_construct() instead.
 */
void efa_proto_txe_construct_common(struct efa_proto_ope *txe,
				  struct efa_proto_ep *ep,
				  struct efa_proto_peer *peer,
				  const struct fi_msg *msg,
				  uint32_t op, uint8_t type, uint64_t fi_flags,
				  uint32_t internal_flags);

void efa_proto_txe_construct(struct efa_proto_ope *txe,
			   struct efa_proto_ep *ep,
		      	   struct efa_proto_peer *peer,
			   const struct fi_msg *msg,
			   uint32_t op, uint8_t type, uint64_t fi_flags,
			   uint32_t internal_flags);

void efa_proto_txe_release(struct efa_proto_ope *txe);

void efa_proto_txe_continue_after_read_nack(struct efa_proto_ope *txe);

void efa_proto_rxe_release(struct efa_proto_ope *rxe);

void efa_proto_rxe_release_control_error_if_drained(struct efa_proto_ope *rxe, int pkt_type);

void efa_proto_rxe_release_internal(struct efa_proto_ope *rxe);

/* The follow flags are applied to the internal_flags field
 * of an efa_proto_ope*/

/**
 * @brief indicate an ope's receive has been cancel
 *
 * @todo: In future we will send RECV_CANCEL signal to sender,
 * to stop transmitting large message, this flag is also
 * used for fi_discard which has similar behavior.
 */
#define EFA_PROTO_RXE_RECV_CANCEL		BIT_ULL(3)

/**
 * @brief Flag to tell if the transmission is using FI_DELIVERY_COMPLETE
 * protocols
 */
#define EFA_PROTO_TXE_DELIVERY_COMPLETE_REQUESTED	BIT_ULL(6)

/**
 * @brief flag to tell if an ope encouter RNR when sending packets
 *
 * If an ope has this flag, it is on the ope_queued_list
 * of the endpoint.
 */
#define EFA_PROTO_OPE_QUEUED_RNR BIT_ULL(9)

/**
 * @brief Flag to indicate an rxe has an EOR or RECEIPT in flight.
 *
 * This flag is set when an EOR or RECEIPT packet has been sent or
 * queued but its send completion has not yet arrived. While set,
 * the rxe cannot be released.
 *
 * For EOR: set in efa_proto_pke_handle_rma_read_completion,
 *          cleared in efa_proto_pke_handle_eor_send_completion.
 * For RECEIPT: set in efa_proto_ope_handle_recv_completed (before
 *              posting RECEIPT), cleared in
 *              efa_proto_pke_handle_receipt_send_completion.
 */
#define EFA_PROTO_RXE_ACK_IN_FLIGHT BIT_ULL(10)

/**
 * @brief The peer-abort machinery owns this ope's drain-gated cleanup.
 *
 * Set on the first peer-abort failure (rxe: efa_proto_rxe_mark_peer_aborted_if_needed();
 * txe: the sender-side abort paths) -- one shared bit since an ope is only ever
 * one type, sticky until free. Once every WR using the ope as wr_id has drained
 * (efa_outstanding_tx_ops == 0, nothing queued), the type's drain helper writes
 * the deferred FI_ECANCELED / FI_EFA_ERR_PEER_ABORTED completion and frees the
 * ope. The rxe emits its PEER_ERROR_PKT eagerly at mark time; the txe defers the
 * emit/suppress into its drain helper.
 */
#define EFA_PROTO_OPE_PEER_ABORT_PENDING BIT_ULL(20)

/**
 * @brief flag to indicate an ope has queued ctrl packet,
 *
 * If this flag is on, the op_entyr is on the ope_queued_list
 * of the endpoint
 */
#define EFA_PROTO_OPE_QUEUED_CTRL BIT_ULL(11)

/**
 * @brief flag to indicate an ope has queued read requests
 *
 * When this flag is on, the ope is on ope_queued_list
 * of the endpoint
 */
#define EFA_PROTO_OPE_QUEUED_READ 	BIT_ULL(12)

/**
 * @brief flag to indicate that the ope corresponds to a long CTS transfer
 * that's used as a fallback for long read protocol
 *
 */
#define EFA_PROTO_OPE_READ_NACK 	BIT_ULL(13)

/**
 * @brief flag to indicate that the ope was queued because it hasn't
 * made a handshake with the peer. Because this happens before
 * EFA provider makes any protocol selection, the progress engine
 * needs to determine the protocol from the peer status when
 * progressing the queued opes.
 */
#define EFA_PROTO_OPE_QUEUED_BEFORE_HANDSHAKE	BIT_ULL(14)

/**
 * @brief flag to indicate that the ope was created
 * for internal operations, so it should not generate
 * any cq entry or err entry.
 */
#define EFA_PROTO_OPE_INTERNAL			BIT_ULL(15)

/**
 * @brief Flag to indicate that a txe has received a remote
 * acknowledgment (RECEIPT or ATOMRSP).
 *
 * For DC protocols: set in efa_proto_proto_handle_receipt_recv when
 *                   the RECEIPT packet arrives from the remote.
 * For fetch/compare atomics: set in efa_proto_pke_handle_atomrsp_recv
 *                            when the ATOMRSP packet arrives.
 *
 * The txe can only be released when both this flag is set AND all
 * outstanding TX ops have completed (efa_outstanding_tx_ops == 0).
 */
#define EFA_PROTO_TXE_REMOTE_ACK_RECEIVED		BIT_ULL(16)

/**
 * @brief flag to indicate an ope does not need to report completion to user
 *
 * This flag suppresses the success CQ entry; counters are still
 * updated unless #EFA_PROTO_TXE_NO_COUNTER is also set.
 *
 * It is used by emulated injection (per inject semantics, the op
 * completes without a CQ entry but still counts as a completed
 * transfer), by #efa_proto_ep_trigger_handshake, and by the partial-post
 * error paths (see #EFA_PROTO_TXE_NO_COUNTER).
 */
#define EFA_PROTO_TXE_NO_COMPLETION	BIT_ULL(17)
/**
 * @brief flag to indicate an ope does not need to increase counter
 *
 * This flag suppresses the counter update; a CQ entry is still
 * written unless #EFA_PROTO_TXE_NO_COMPLETION is also set.
 *
 * It is used by #efa_proto_ep_trigger_handshake, and by the partial-post
 * error paths of efa_proto_rma_generic_writemsg() /
 * efa_proto_rma_generic_readmsg(): those paths report the error to the
 * app synchronously (via the return value of the data transfer call)
 * and set EFA_PROTO_TXE_NO_COMPLETION | EFA_PROTO_TXE_NO_COUNTER so the
 * in-flight segments' deferred completions are fully silent.
 *
 * A non-internal txe with both flags set is an op whose error was
 * already returned synchronously: efa_proto_txe_handle_error() relies on
 * this combination to suppress the duplicate error CQ entry and error
 * counter. Inject ops set only EFA_PROTO_TXE_NO_COMPLETION, so an inject
 * op that fails asynchronously still writes the error CQ entry required
 * by fi_msg(3) / fi_rma(3).
 */
#define EFA_PROTO_TXE_NO_COUNTER		BIT_ULL(18)

/**
 * @brief flag to indicate that efa_proto_ope_handle_recv_completed was called.
 *
 * For txe: this means an emulated read protocol received all data from
 * the remote. For rxe: this means all data has been received and copied
 * to the application buffer. The ope can only be released when both
 * this flag is set AND all outstanding TX ops have completed.
 */
#define EFA_PROTO_OPE_RECV_COMPLETED		BIT_ULL(19)

/**
 * @brief flag to indicate the ope has already emitted its PEER_ERROR_PKT.
 */
#define EFA_PROTO_PEER_ERROR_EMITTED_OR_SKIPPED	BIT_ULL(21)

/**
 * @brief flag: this txe bumped num_read_msg_in_flight.
 *
 * Set at every site that bumps the counter (LONGREAD RTM sent; first
 * segment of a tail-read RUNTREAD sent); consumed, exactly once per
 * txe, by whichever decrement site resolves the transfer first --
 * EOR, READ_NACK, or PEER_ERROR receipt, or the sender-side abort
 * path -- via efa_proto_txe_release_read_msg_slot(). An RTM canceled before
 * its first post never set the flag.
 */
#define EFA_PROTO_TXE_READ_MSG_COUNTED		BIT_ULL(22)

/**
 * @brief release this txe's num_read_msg_in_flight slot, if it holds one.
 *
 * Test-and-clears EFA_PROTO_TXE_READ_MSG_COUNTED so concurrent resolution
 * paths (receiver's terminal packet vs. sender-side abort) decrement
 * exactly once between them. No-op for a txe that never bumped.
 */
void efa_proto_txe_release_read_msg_slot(struct efa_proto_ope *txe);

#define EFA_PROTO_OPE_QUEUED_FLAGS (EFA_PROTO_OPE_QUEUED_RNR | EFA_PROTO_OPE_QUEUED_CTRL | EFA_PROTO_OPE_QUEUED_READ | EFA_PROTO_OPE_QUEUED_BEFORE_HANDSHAKE)

bool efa_proto_ope_is_internal_atomic_response(const struct efa_proto_ope *ope, int pkt_type);

/**
 * @brief Whether an ope is in scope for the peer-abort (MR abort) protocol.
 *
 * Only msg/tagged ops are: they own a per-peer msg_id and owe exactly one
 * terminal completion. Emulated RMA and atomic ops are not supported, and
 * device RMA needs no efa protocol cleanup.
 */
static inline bool efa_proto_ope_is_peer_abort_capable(struct efa_proto_ope *ope)
{
	return ope->op == ofi_op_msg || ope->op == ofi_op_tagged;
}

void efa_proto_ope_try_fill_desc(struct efa_proto_ope *ope, int mr_iov_start, uint64_t access);

int efa_proto_txe_prepare_to_be_read(struct efa_proto_ope *txe,
				    struct fi_rma_iov *read_iov);

size_t efa_proto_ope_mulreq_total_data_size(struct efa_proto_ope *ope, int pkt_type);

bool efa_proto_txe_handle_error(struct efa_proto_ope *txe, int err, int prov_errno);

void efa_proto_txe_release_error_if_drained(struct efa_proto_ope *txe);

void efa_proto_rxe_handle_error(struct efa_proto_ope *rxe, int err, int prov_errno);

void efa_proto_rxe_handle_cts_post_error(struct efa_proto_ope *rxe, int err);
void efa_proto_rxe_finish_cts_post_error(struct efa_proto_ope *rxe);

bool efa_proto_rxe_mark_peer_aborted_if_needed(struct efa_proto_ope *rxe, int prov_errno);

void efa_proto_rxe_emit_peer_error(struct efa_proto_ope *rxe, int prov_errno);

void efa_proto_txe_progress_peer_abort_if_drained(struct efa_proto_ope *txe);

void efa_proto_rxe_release_peer_abort_if_drained(struct efa_proto_ope *rxe);

void efa_proto_txe_report_completion(struct efa_proto_ope *txe);

void efa_proto_rxe_report_completion(struct efa_proto_ope *rxe);

void efa_proto_ope_handle_recv_completed(struct efa_proto_ope *ope);

void efa_proto_ope_handle_send_completed(struct efa_proto_ope *ope);

/**
 * @brief Check if a DC or atomic txe is ready for release.
 *
 * Used by: DC eager/medium/longcts msg/tag/write, callback-based DC_WRITE_RTA,
 *          DC CTSDATA, callback-based FETCH_RTA/COMPARE_RTA.
 *
 * These protocols require a remote acknowledgment (RECEIPT for DC,
 * ATOMRSP for fetch/compare atomics) before the txe can complete.
 * The txe is only released when both:
 * 1. The remote ack has arrived (EFA_PROTO_TXE_REMOTE_ACK_RECEIVED set)
 * 2. All packet send completions have arrived (efa_outstanding_tx_ops == 0)
 *
 * @param[in] txe TX operation entry to check
 * @return true if txe is ready for release, false otherwise
 */
static inline bool efa_proto_txe_with_remote_ack_ready_for_release(struct efa_proto_ope *txe)
{
	return (txe->efa_outstanding_tx_ops == 0 &&
	       (txe->internal_flags & EFA_PROTO_TXE_REMOTE_ACK_RECEIVED));
}

/**
 * @brief Whether none of an ope's packets are in flight and none of its work
 * is queued to be sent.
 */
static inline bool efa_proto_ope_drained(struct efa_proto_ope *ope)
{
	return ope->efa_outstanding_tx_ops == 0 &&
	       !(ope->internal_flags & EFA_PROTO_OPE_QUEUED_FLAGS);
}

/**
 * @brief Whether all of an ope's data is acked, none of its packets are in
 * flight, and none of its work is queued to be sent.
 */
static inline bool efa_proto_ope_send_done(struct efa_proto_ope *ope,
					 const struct efa_proto_ope_sender *sender)
{
	return ope->total_len == sender->bytes_acked &&
	       efa_proto_ope_drained(ope);
}

/**
 * @brief Check if a longcts rxe is ready for release.
 *
 * Used by: CTS send completion handler for longcts msg/write
 * (both DC and non-DC).
 *
 * The rxe can only be released when all of:
 * 1. Recv completed (EFA_PROTO_OPE_RECV_COMPLETED set)
 * 2. All send completions arrived (efa_outstanding_tx_ops == 0)
 * 3. For DC: no ack packet (RECEIPT) is in flight
 *    (EFA_PROTO_RXE_ACK_IN_FLIGHT clear). The ACK_IN_FLIGHT check
 *    is needed because RECEIPT may be queued (not yet posted),
 *    in which case efa_outstanding_tx_ops has not been
 *    incremented yet.
 *
 * @param[in] rxe RX operation entry to check
 * @return true if rxe is ready for release, false otherwise
 */
static inline bool efa_proto_rxe_cts_ready_for_release(struct efa_proto_ope *rxe)
{
	return (rxe->efa_outstanding_tx_ops == 0 &&
		(rxe->internal_flags & EFA_PROTO_OPE_RECV_COMPLETED) &&
		!(rxe->internal_flags & EFA_PROTO_RXE_ACK_IN_FLIGHT));
}

/**
 * @brief Check if an emulated read txe is ready for release.
 *
 * Used by: SHORT_RTR and LONGCTS_RTR send completion handlers,
 *          and CTS send completion handler for emulated longcts read.
 *
 * In emulated read, the txe posts an RTR (or CTS for longcts read)
 * and then receives data from the remote. The txe can only be
 * released when both:
 * 1. Recv completed (EFA_PROTO_OPE_RECV_COMPLETED set)
 * 2. All send completions arrived (efa_outstanding_tx_ops == 0)
 *
 * @param[in] txe TX operation entry to check
 * @return true if txe is ready for release, false otherwise
 */
static inline bool efa_proto_txe_emulated_read_ready_for_release(struct efa_proto_ope *txe)
{
	return (txe->efa_outstanding_tx_ops == 0 &&
	       (txe->internal_flags & EFA_PROTO_OPE_RECV_COMPLETED));
}

int efa_proto_ope_prepare_to_post_read(struct efa_proto_ope *ope);

void efa_proto_ope_prepare_to_post_write(struct efa_proto_ope *ope);

int efa_proto_ope_post_read(struct efa_proto_ope *ope);

int efa_proto_ope_post_remote_write(struct efa_proto_ope *ope);

int efa_proto_ope_post_remote_read_or_queue(struct efa_proto_ope *ope);

int efa_proto_rxe_post_local_read_or_queue(struct efa_proto_ope *rxe,
					  size_t rx_data_offset,
					  struct efa_proto_pke *pkt_entry,
					  char *pkt_data, size_t data_size);

ssize_t efa_proto_ope_post_send_or_queue(struct efa_proto_ope *ope, int pkt_type);

ssize_t efa_proto_ope_repost_ope_queued_before_handshake(struct efa_proto_ope *ope);

ssize_t efa_proto_txe_prepare_local_read_pkt_entry(struct efa_proto_ope *txe);

int efa_proto_ope_process_queued_ope(struct efa_proto_ope *ope);

#endif
