---
layout: page
title: fi_sm2(7)
tagline: Libfabric Programmer's Manual
---
{% include JB/setup %}

# NAME

fi_sm2 \- The SM2 Fabric Provider

# OVERVIEW

The SM2 provider is a shared memory provider for Linux systems supporting
shared memory and the process_vm_readv/process_vm_writev calls.  It carries
communication between processes on the same system and nothing else; a job
that also has to reach another node pairs it with a second provider.

Each process owns one region in a coordination file in /dev/shm, holding a
FIFO queue, a free stack of transfer entries, and the fast box area described
below.  A message that fits in a transfer entry is copied into an entry and
handed to the receiver's FIFO; the receiver copies the payload out and returns
the entry to the sender.  A message too large for an entry is read directly out
of the sender's address space with one process_vm_readv call, or moved through
a device IPC handle when the buffer is device memory.

# SUPPORTED FEATURES

The SM2 provider offers the following support:

*Endpoint types*
: The provider supports only endpoint type *FI_EP_RDM*.

*Endpoint capabilities*
: Endpoints support the data transfer capabilities *FI_MSG*, *FI_TAGGED* and
  *FI_ATOMICS*, which can be further defined by *FI_SEND*, *FI_RECV*,
  *FI_READ*, *FI_WRITE*, *FI_REMOTE_READ* and *FI_REMOTE_WRITE* to limit the
  direction of operations.  Receive endpoints also support *FI_SOURCE*,
  *FI_DIRECTED_RECV* and *FI_MULTI_RECV*.  The provider advertises
  *FI_LOCAL_COMM* only.

*Modes*
: The provider does not require the use of any mode bits.

*Threading*
: The provider supports *FI_THREAD_SAFE*.  The fast box is the exception and
  is not tested with more than one thread; see FAST BOX.

*Progress*
: The provider supports *FI_PROGRESS_AUTO* for control operations and
  *FI_PROGRESS_MANUAL* for data operations.

*Message ordering*
: The provider supports *FI_ORDER_SAS*: transfers to one peer are delivered in
  the order the application issued them.

*Address Format*
: The SM2 provider uses the address format FI_ADDR_STR, which follows the
  general format pattern "[prefix]://[addr]".  An address the application
  supplies in a valid FI_ADDR_STR format (one containing "://") is used as is.
  Otherwise the provider resolves it as follows:

  (flags & FI_SOURCE) ? src_addr : dest_addr =
   - if (node && service) : "fi_ns://node:service"
   - if (service) : "fi_ns://service"
   - if (node && !service) : "fi_sm2://node"
   - if (!node && !service) : "fi_sm2://PID"

  The "fi_ns://" prefix signals an address already unique; the "fi_sm2://"
  prefix signals one that is not, and on endpoint creation the provider
  appends a unique endpoint name to it.  The prefix is stripped before the
  name is used, since it cannot appear in a shared memory region name, so
  addresses differing only in their prefix name the same region.

*MR registration mode*
: No extra MR modes are required for host memory.  If *FI_HMEM* support is
  requested, the provider requires *FI_MR_HMEM*.

*Atomic operations*
: Atomics are supported for host memory.  The *FI_HMEM* endpoint does not
  advertise *FI_ATOMICS*.  The inject size reported in the transmit attributes
  is the atomic inject size, which is laid out against the smallest transfer
  entry the provider accepts (4096 bytes) less the sm2 and atomic headers, and
  therefore does not grow when *FI_SM2_XFER_ENTRY_SIZE* is raised.

# FAST BOX

A fast box is a ring buffer owned by one sender-receiver pair and living in
the receiver's region.  The sender writes a header and the payload into the
ring and is finished; the receiver copies the payload out and releases the
slot by advancing a read offset it publishes once per poll batch.  This
replaces the transfer entry round trip for inject-sized sends, removing both
FIFO traversals and the atomic read-modify-writes that go with them.  It is
modelled on the Open MPI btl/sm fast box.

The fast box is off by default and is enabled with *FI_SM2_FBOX=1*.  It is not
a general small-message optimisation, and whether it helps or hurts depends on
the shape of the send loop first, then the peer count and the message size,
and least of all the architecture.  Read this section before turning it on.

## Measured envelope

Unless stated otherwise, every figure below comes from the same workload: an
all-to-all between forked processes on one aarch64 machine (c7gn, 64 cores),
512 messages per peer per run, so 1024 messages at 2 peers up to 2,064,384 at
64 peers, median of 5 runs per cell, every cell having delivered every message
it sent.  Peer count and payload are the only things varied.

**Two things to carry out of this page, and neither of them is a number.**
Every figure here is given with the conditions it was measured under -- the
machine, the payload, the peer count, whether it was observed or projected,
whether it is a bound or a value -- and those conditions are load-bearing:
**a figure quoted without the clause that bounds it is a figure this page does
not support.**  And **the mechanisms here travel to other machines while the
numbers do not**: a different Graviton generation, a different core count or a
multi-node x86_64 box gets the send shapes, the two-cap arithmetic and the
ordering rule, and gets none of the ratios.

**Placement was checked at three of this table's twenty-four cells and did not
matter in any of them.**  This machine has one NUMA node, so every core is the
same distance from memory, and the mechanism says placement should not matter
anywhere in the table.  What was measured is narrower than that: pinning each
rank to its own core against leaving them to the scheduler changes the no-box
arm's median by 1.3% at 64 ranks and one byte, and not at all at 32 and 64 ranks
at 4 KiB (178.1 ms either way at 32 ranks, 20 runs per cell).  **At 2, 4, 8 and
16 ranks placement was not varied on this machine at all** -- and those are the
counts the page tells a reader to reach for, and the counts at which the
companion machine's placement effect is largest, a factor of two at 2, 4 and 8
ranks against 1.06 at 16.  So the small-peer columns of the table below rest on
the single-NUMA mechanism and not on a measurement.  Dispersion does move --
at 64 peers and one byte, 20 runs per cell, unpinned is up to three times
wider, 4.50% against 1.57% -- so the figures in this section are
steadier pinned than the scheduler leaves them.  **Where placement was varied
here -- 32 and 64 ranks -- the central values did not move; at 2, 4, 8 and 16 it
was not varied, so for those columns this is an argument and not a result.**  The
x86_64 section below varied placement at every rank count it reports, so a reader
comparing the two tables is comparing a measured arrangement with an argued one,
and the small-peer columns are where that difference bites.

Wall time with the fast box divided by wall time without it, so below 1.00 is
a win:

|         | 2 peers | 4 peers | 8 peers | 16 peers | 32 peers | 64 peers |
|---------|---------|---------|---------|----------|----------|----------|
| 1 B     | 0.67    | 0.60    | 0.83    | 0.93     | 1.00     | 1.01     |
| 64 B    | 0.72    | 0.63    | 0.87    | 0.97     | 1.01     | 1.02     |
| 1 KiB   | 0.86    | 0.84    | 0.98    | 1.01     | 1.02     | 1.04     |
| 4 KiB   | 0.93    | 0.95    | 1.00    | 1.00     | 1.02     | 1.02     |

The best case is a small all-to-all rather than a two-process ping-pong: at 2
and 4 peers the box takes 28% to 40% off total wall time at 1 and 64 bytes.
That is the case to reach for.

**The two-peer column understates it, because 512 messages is a short run.**  A
box is claimed on the sixteenth send to a peer and not before, and at two peers
that transient is a measurable fraction of the run: the box share in those cells
is 92% to 97% rather than 100%, and the claim lands between the 16th and the
42nd send.  Re-measured on the same machine with the run lengthened to 32,768
messages per ordered pair -- 20 runs per arm, share then 99.9% -- the ratio is
**0.61 at one byte and 0.63 at 64 bytes**, against the 0.67 and 0.72 above, and
unchanged at 4 KiB.  So the steady-state two-peer win is about 39% rather than
33%.  Two-process runs are also unpinned here, and their ratio still spans about
0.2 **from one run to the next** at a saturated share, so a single two-peer
measurement is worth little however long it is.  **The 39% is the median of 20
runs and the 0.2 is a single run's spread**, which is why both statements stand:
a span bounds one draw and says little about the middle of twenty.

Five runs per arm, arms interleaved, one session.  The peer count at which the
win ends depends on the message size, and there is no single number to quote.
Scoring each cell against the spread of its own paired ratio rather than against
the no-box arm's range, the box is resolvably faster out to 16 peers at 1 byte
(6.7 standard errors), out to 8 peers at 64 bytes, and out to 4 peers at 1 KiB
(11.7) and 4 KiB (26.0); the 8-peer cell at 1 KiB is 0.98 at 2.3 standard
errors, which is a candidate rather than a win.  **Those four scores are not
computed from the table above.**  They come from a re-run of the identical sweep
on the same machine at a later commit, whose cells agree with the table to
within 0.03 but are not the same measurement, and the paired spreads this page
can show are that session's.  **The 64-byte edge is given at 8 peers and not 16
for that reason**: its 16-peer cell scores 3.1 standard errors in the re-run and
sits inside the no-box arm's own spread in the session the table is from, so it
is resolvable in one of the two and the report that measured both declined to
move it.  A score from one session's own spread is the weaker of the two
yardsticks this project uses; the stronger one is agreement between independent
sessions, and these cells have that for their ratios and not for their
resolvability.  A job sending kilobytes to eight peers is at
or past the turn and should measure before leaving the box on.  At 32 peers the
box is break-even at every size, and at 64 peers it is break-even to about 4%
slower; the two rows print 1.00--1.02 and 1.01--1.04 with no per-cell errors, so
the page cannot tell them apart more finely than that and does not try.  The turn should be read as the last peer count at which a win was
resolvable in this one session, not as a boundary located to a peer count.

## The same workload on x86_64

The table above is one machine.  The same sweep on x86_64 (hpc6a.48xlarge,
EPYC 7R13, 96 cores, idle, same build, same arms, same 512 messages per peer,
median of 5, the two arms rotated inside every cell):

|         | 2 peers | 4 peers | 8 peers | 16 peers | 32 peers | 64 peers |
|---------|---------|---------|---------|----------|----------|----------|
| 1 B     | 0.76    | 0.54    | 0.82    | 0.92     | 0.97     | 0.99     |
| 64 B    | 0.75    | 0.53    | 0.81    | 0.92     | 0.99     | 1.03     |
| 1 KiB   | 0.82    | 0.69    | 0.86    | 0.95     | 0.99     | 1.01     |
| 4 KiB   | 0.92    | 0.86    | 0.93    | 0.98     | 0.98     | 0.98     |

The all-to-all win is therefore not an aarch64 property.  On this machine the
box wins out to 16 peers at 1 byte, 64 bytes and 1 KiB and is within 3% at
4 KiB -- the report that produced the table declines to call that last cell a
win at 0.976 against a 1.3% baseline spread -- which is further than the
aarch64 turn at 1 KiB, and the 2 to 4 peer win is larger.  With the
small-peer cells run eight times longer (4096 messages per peer, where the
one-off cost of claiming a box has amortised, median of 5 runs per arm), 4
peers is 0.46 of the no-box run at 1 and 64 bytes, 0.58 at 1 KiB and 0.83 at
4 KiB.

**These figures were taken with the ranks unpinned, and on a four-node machine
that is a condition rather than a default.**  Measured at 4 KiB, 2,048 messages
per ordered pair, 20 runs per cell, the no-box arm's median changes by a factor
of two with placement at small rank counts: pinning 2, 4 or 8 ranks onto one
NUMA node makes the run 1.7 to 2.0 times faster than spreading them across four,
and the Linux scheduler's own choice tracks the spread arrangement rather than
the packed one.

**Packing is not always the faster arrangement, and a number taken at one
payload does not give the direction at the other.**  On the same four-node
hpc6a.48xlarge, 20 runs per cell, the two payloads disagree about which way
placement runs once the ranks outnumber a node's 24 cores.  At one byte, total
messages held near nine million, packing is faster at every rank count measured
up to 64: 347.3 ms against the scheduler's 843.3 at 16 ranks, 244.8 against
429.8 at 32, and 204.6 against 232.1 at 64.  At 4 KiB, 2,048 messages per
ordered pair, the direction changes above 16 ranks -- the scheduler's own choice
is 1.006 of the packed median at 16 ranks, 0.685 at 32 (316.3 ms against 461.4)
and 0.786 at 64 (1,078.5 against 1,372.4) -- because 24 cores per node is fewer
than the ranks, so a job packed onto consecutive cores at those counts is
spanning nodes anyway.  So the rank count at which packing
stops paying is a property of the payload: above 16 at 4 KiB, and not below 64
at one byte.

That reaches the ratio, **and how far it reaches depends on the payload**.  At
4 peers and 4 KiB, 20 runs per cell, the box is a 19% win with the ranks spread
and a 2.7% win with them packed, so only a seventh of that win survives packing.  At 1 byte and 64
bytes -- the sizes the table's largest small-peer figures use -- the same
comparison, at the same 4 peers, 32,768 messages per ordered pair and 20 runs
per cell, is a 57% win spread
against a 38% win packed, so **two thirds of the
win survives**: there the advantage is mostly a property of the two paths and
only partly a distance effect.  *Mostly a property of the two paths* is as far
as that goes: at four ranks the packed arm is four cores of one node, so the
surviving two thirds is a within-node figure on this processor, and whether it
would survive on another is not something either machine in this page can
answer -- the single-node machine above is a different microarchitecture, so it
cannot separate "intrinsic to the protocol" from "intrinsic to this chip".  The mechanism is the same either way -- the FIFO
path bounces an entry between two address spaces and pays cross-node distance,
where the box path writes once into a ring -- but at 4 KiB it also taxes the bulk
copy, which is what makes that cell's win almost entirely a placement artefact.
How much of the small-payload win a job keeps by pinning its ranks together
falls with its rank count: two thirds at four ranks, a little over 40% at 16
(45% and 42% in two independent sessions), and none at all at 48 and 64, where
the packed box is the net loss reported below.  **Of the 4 KiB win, how much
packing keeps runs the other way**, measured at two rank counts on the four-node
hpc6a.48xlarge at 2,048 messages per ordered pair, 20 runs per cell: a seventh
at four ranks, 2.7% against 19.0%, and about two thirds at 16 ranks, 1.99%
against 2.95%, with a bootstrap 95% interval on that fraction of 0.54 to 0.87.
Two thirds of a small win is still a small win -- the 4 KiB box at 16 ranks is
worth 2% packed and 3% spread, where at one byte it is worth 3.7% and 8.8% --
so the two payloads differ in how much placement explains their win and also in
how much win there is to explain.  Nothing between or beyond those two rank
counts has been measured at 4 KiB.  The box share is identical across placements
in every cell, so none of this is an arming difference.  Where placement stops mattering also depends on the
payload: at 4 KiB it is 16 peers (1.06 spread against packed there, and 1.006
for the scheduler's own choice against packed) and above that it reverses,
because 24 cores per node is fewer than the ranks.  **At one byte there is no
such point below 64 peers.**  Measured at 16, 24, 32, 48 and 64 ranks with the
total message count held near nine million, the no-box arm is slower spread than
packed by 2.09, 1.74, 1.54, 1.60 and 1.11 times -- a gradual decay that is still
resolvable at 64 peers, where the run-to-run spread is about 3%.  Two
consequences for the table above.  Every small-payload row in it was taken
unpinned, and unpinned is not merely spread-like but slightly worse than
deliberate round-robin spreading at every rank count measured (843 ms against
724 at 16 ranks, 642 against 552 at 24).  And **with its ranks packed the box is
a net loss at 48 and 64 peers** -- 1.0022 and 1.0193 against the unpinned 0.9823
and 1.0020 -- so the break-even this page reports at high peer counts is itself
a consequence of the ranks being spread.  The box share is identical across
placements in every one of those cells, so none of it is an arming difference.  The figures above are what the scheduler gives; they are
not what a packed job gets.

**Which memory the distance is in.**  On a 96-core four-node hpc6a.48xlarge
(EPYC 7R13), 16 ranks, one byte, 20 runs per cell, binding every page a rank
allocates to a remote NUMA node costs 124.9 ns **per message-event, counting a
rank's sends and its receives separately**, at 8,192 messages per
ordered pair and 129.2 ns at 32,768.  That cost is paid per message and not once
per run: over a 64-fold span of message counts on the same host and rank count,
20 runs per cell, the penalty fits 0.52 ms plus 3.85 ms per thousand messages
per pair, so the fixed term is 0.4% of the penalty at 32,768.  Placing a rank's
own send and receive buffers back on its local node while the coordination file
stays remote recovers none of it -- the file side alone accounts for 133.3 and
134.9 ns against those two totals, 20 runs per cell -- so **the distance a job
pays for is the traffic through the coordination file, not a rank's own
memory.**  The limit on that sentence: the provider's own per-endpoint state is
allocated under the same policy as the file and stays remote with it, so what is
separated is the file plus the provider's internal state from the application's
buffers, and not the file on its own.

**One effect in those measurements is unexplained, and the two obvious
explanations are already excluded.**  On the host, rank count and payload above,
20 runs per cell, the arm with local buffers is about 1% *slower* than the arm
with everything remote: 1.08%, 0.90% and 1.12% in three measurements across two
sessions and two binaries, each at p < 0.005.  Buffer layout is not the cause --
real `malloc` is indistinguishable from a 64-byte-strided slab at p = 0.98 -- and
neither is poll count, measured directly at 0.9932 of the remote arm's
`fi_cq_read` calls per send, p = 0.65.  No figure in this page rests on it.

**Which payload measures more steadily depends on the machine, and it is not the
one this page assumed for six rounds.**  On the single-NUMA Graviton3 at 64
peers, 20 runs per cell, the 4 KiB cells are three to five times steadier than
the one-byte cells: 0.49% against 1.57% with ranks pinned, 0.89% against 4.50%
unpinned.  A long bulk-copy run averages its own noise where a short
overhead-dominated one does not.  On the four-node hpc6a at the same peer count
the order reverses, 6.41% at 4 KiB against 3.27% at one byte unpinned.  **That
3.27% and the 2.80% in the series below are the same cell measured in two
sessions**, 226.9 ms and 230.95 ms, agreeing inside the sampling error that
series states.  **A small
effect and a noisy measurement are different quantities**: the 4 KiB end is the
smaller effect on both machines and the steadier measurement on only one.

**Two test harnesses produced the figures in this section, and anyone adding a
row should know which.**  The per-message costs just above -- 124.9 and 129.2 ns,
and the 133.3 and 134.9 ns file-side figures, and the 1% local-buffer effect --
come from a harness that takes every send and receive buffer from one
64-byte-strided anonymous mapping.  Every other figure in this section,
including the 0.52 ms plus 3.85 ms fit, all the spread-against-packed ratios and
all the dispersions, comes from an earlier harness that allocated each buffer
separately.  The per-message penalty reproduces across that change -- 124.9 and
129.2 ns against the 123.8 to 139.2 ns measured on the earlier harness at four
message counts spanning 64-fold, 16 ranks, one byte, 20 runs per cell -- which is
why figures from the two are quoted in one paragraph.  **Absolute wall times
from the two harnesses are not comparable**, and no comparison here crosses
them.

**The two-peer column here carries a larger claim transient than the aarch64
one, and understates the win by more.**  At 512 messages per ordered pair the
box share in these cells runs from 16% to 97% -- the claim can arrive as late as
the 431st send of 512 -- so most of what that column measures is when the box was
claimed.  Re-measured at 32,768 messages per pair, where the share is 99.9% in
every run (20 runs per arm, arms interleaved): **0.56 at one byte, 0.56 at 64
bytes and 0.88 at 4 KiB**, against the 0.76, 0.75 and 0.92 above.  So the
two-peer win on this machine is about 44% rather than 25%, and on the aarch64
machine about 39% rather than 33%: **the two tables' two-peer columns are the
same measurement at two different effective run lengths**, which is why they
disagree about which machine wins there.

Two conditions belong with those numbers.  A box is claimed on the sixteenth
send to a peer and the claim point is a fixed number of sends, not a fraction of
the run, so a short two-peer run always reports less than the steady state; and
a single two-peer ratio is worth little at any length, because with both
processes pinned the box arm reproduces to 0.3% while the no-box arm it is
divided by varies by 6% to 9% run to run, at one byte and at 64 bytes.

**How much of the scatter in a table is the no-box arm, by peer count.**  Every
ratio on this page divides by a no-box run, and that run's own variation falls
as the pair count rises.  **Measured on the c7gn of the section above, not on
this section's machine**: pinned, at one byte, 20 runs per cell, the no-box
arm's coefficient of variation is 6.6% at 2 peers, 4.2% at 4, 3.2% at 8, 2.0%
at 16 and 1.1% at 32, close to falling as the square root of the pair count, so
a figure from five runs there carries about 3% of its own value from the
baseline alone at 2 peers, 1.4% at 8 and 0.9% at 16.  **On the four-node x86_64
machine the same quantity does not fall that way**, and the counting argument
that a baseline averages better over more pairs does not survive the move.
Measured on the hpc6a.48xlarge, one byte, 2,048 messages per ordered pair, 20
runs per cell, the no-box arm's coefficient of variation is 1.28%, 0.91%, 0.77%,
0.68%, 0.87% and 4.43% at 2, 4, 8, 16, 32 and 64 peers with the ranks pinned to
cores 0 upward, and 2.35%, 1.01%, 0.86%, 0.76%, 1.53% and 2.80% with the ranks
left to the scheduler, each carrying about a sixth of its own value as sampling
error at that run count.  **Both series fall to a minimum near 16 peers and rise
after it**, so on this machine the widest column is the 64-peer one rather than
the two-peer one, by a factor of 3.5 pinned.  **Why the turn is near 16 peers was
not measured and no mechanism is offered for it.**  The two machines therefore
have no common law here: one falls across the whole range and the other is a U,
and a reader wanting the baseline's contribution to a cell should take the
number for the machine and peer count in front of them rather than a rule.  What
a figure of this kind bounds, on whichever machine it was
taken, is how much a cell moves when nothing changes; it says nothing about
whether the cell is right, and a cell can be reproducible and still measure the
wrong thing.

What x86_64 does lose is the two-process ping-pong, and that is the shape the
figures this page used to carry came from.  A ping-pong also cannot reach the
stall described under OVERSUBSCRIPTION: its receiver has consumed the previous
entry before the next send is issued, so the ring never fills.  Measured, 4
KiB, 20,000 iterations each way: *drain_busy* and *capped* are both 0.  No
ping-pong figure anywhere says anything about that path.  On the same hpc6a machine as the
table above, fi_rdm_pingpong with 20,000 iterations, 7 runs per arm, the two
processes pinned to cores 0 and 1: 0.21 us against 0.19 at 1 byte, 0.21
against 0.20 at 8 bytes, no measurable difference at 1 KiB, and 0.45 against
0.49 at 4 KiB.  So the box costs 0.020 us per transfer at a byte and saves
0.040 at 4 KiB, with the tool reporting to 0.010 us, which is the resolution
of those four figures.  An earlier measurement on a different x86_64 machine
(EPYC 9R14, 16 cores, not this author's) put the ping-pong loss at 0.040 us at
1 and 8 bytes and 0.080 us at 1 KiB.  The two x86_64 chips agree on the sign
at small sizes and disagree on the size of the loss.

For whether to turn the box on at all, the useful statement is about the shape
rather than the architecture.  A ping-pong has one message in flight at a
time, which is the shape the box has least to offer: nothing queues, so there
is no round trip to remove, and the ring's footprint is pure cost.  An
all-to-all that interleaves peers is the shape it was built for, and it wins
there on both architectures measured.

**The ring size is the exception: that one is per chip.**  The ring is sized
in entries, and a send consumes the header plus the payload rounded up to the
ring's alignment, so one span is a different number of messages at different
sizes: a 16 KiB ring holds 3 messages of 4 KiB, 15 of 1 KiB and 128 of one
byte -- derived from the entry size and alignment, not measured.  Two effects set the size and only one of them is on every machine.  A
ring that holds a single entry can be refilled only after it has gone
completely empty, so it stalls under any traffic with more than one message in
flight, which *drain_busy* and *drains* on the endpoint close line count; that
floor applies everywhere.  On x86_64 there is also a ceiling, the cost rising
with the bytes the live entries touch, measured as extra L2 refills on both
the sending and the receiving side, so a larger ring is not free.  On aarch64
(Neoverse V1) no such ceiling was found out to a 256 KiB ring, eight times
that core's L1 data cache.  Both halves were measured with two processes, the
ceiling on one EPYC 9R14 and its absence on one c7gn, so each is one chip.  Those two effects point in opposite directions on
the two chips: on x86_64 towards a smaller ring than the 32 KiB default, on
aarch64 towards a larger one.

**None of that is a setting, and the x86_64 half is not reachable at all.**
The ring is derived from *FI_SM2_XFER_ENTRY_SIZE* rather than set directly,
and the smaller ring the x86_64 measurement points at cannot be configured
with a 4 KiB payload: the box refuses to enable unless the header plus the
inject size fits a quarter of the ring, and a quarter of 16 KiB is 4096
against the 4160 such a message needs.  **At the shipped entry size the gate
passes and the box enables**: 4 x 4160 rounds up to a 32 KiB ring whose quarter
is 8192 bytes, and the 4160 a default-sized message needs fits it.  The refusal
below was driven against a **three-entry measurement build**, whose span is
16 KiB and which no *FI_SM2_\** value produces, and it is shown because it is the
only place this page prints what the gate says when it declines:

    three-entry build, 16 KiB ring (not reachable from any FI_SM2_* value)
      "sm2 fast box NOT enabled: an inject of 4104 bytes plus a 56 byte
       header does not fit a quarter of the 16384 byte ring"

Lowering the entry size to make the ring legal makes the payload ineligible
instead, because a 4096-byte entry carries only 4040 bytes of inject.  So the
x86_64 direction is a statement about what the quarter-ring rule and the
default should be, not advice a user can act on, and it is not offered here as
a configuration.

**And at many peers a bigger ring is slower, by a few percent.**  All the
figures above come from two processes on one pair of cores, where a rank holds
one box.  In the all-to-all this page's own envelope is about, a rank holds up
to twelve rings at once.  Sweeping the ring across the whole legal range at one
rank per core moves less than the no-box arm's own run-to-run spread, which is
why an earlier version of this page said it moved nothing; scored against the
spread of the quantity actually being compared -- the armed run divided by its
own paired unarmed run -- the bigger rings are consistently the slower ones.
**The ordered effect is clearest where the box carries most of the traffic**: on
a Graviton3 at 8 peers and one byte, 30 runs per ring in each of three different
cell orderings pooled to 90 runs, the 256 KiB and 512 KiB rings cost 3.2% and
2.6% of the armed run against the shipped 32 KiB (5.4 and 4.7 standard errors),
and at 16 peers about 2% (3.1 and 3.6).  Where it carries less, the effect is
there and not ordered -- the hpc6a.48xlarge sweep at 4 KiB, medians of five runs
per arm, whose differences are small enough that nothing can be read from their
order:

| ring | 32 KiB | 64 KiB | 128 KiB | 256 KiB | 512 KiB |
|---|---|---|---|---|---|
| 8 peers | 0.900 | 0.895 | 0.887 | 0.912 | 0.912 |
| 16 peers | 0.952 | 0.954 | 0.946 | 0.960 | 0.955 |  The paired no-box
arm stays flat to within 0.7% across the same rings, so this is the ring and
not a drift across the session, and the amplitude falls with the share of
traffic the box carries -- in a cell where only a quarter of the ordered pairs
hold a box it is not resolvable at all.  The memory the ring occupies is the
likely mechanism, and the page can only say *likely*: minor faults in the timed
window rise from 1,621 to 9,341 at 8 peers across that ring range **on the
hpc6a**, 5 runs per arm, and the equivalent count was never taken on the
Graviton3 whose cost figures the sentence before gives.  A ring's resident pages
are a ring's resident pages, so the mechanism very likely carries; that is an
inference and not this page's measurement.  The stall counter that sets the floor at two processes
(*drain_busy*) is zero per send in all of these cells -- 1,563 of 1,565 armed
runs at 8 and 16 peers across this work, over 574 million messages.  At 64
peers the **hpc6a** sweep is unreadable either way: its no-box arm's spread
there is 32% to 40% over five runs, wider than any ring effect in the table
above.  Pinned at one byte on the Graviton3 the same quantity is a 6.5% span, so
that is a property of that cell on that machine rather than of 64 peers
everywhere.

**What a bigger ring costs and what it buys, for anyone deciding.**  The cost
grows with the share of the traffic the box carries, and the cleanest way to
read it is as a fraction of what the box wins: a 256 KiB ring hands back about
a sixth to a quarter of the fast box's own benefit.  Measured on a Graviton3 at
one byte, 60 runs per ring in two cell orderings:

| peers | box share | the box saves | a 256 KiB ring gives back |
|---|---|---|---|
| 4     | 99.2%     | 44.2%         | 7.0 points, 16% of the win |
| 8     | 56.7%     | 18.9%         | 2.6 points, 14% of the win |
| 16    | 26.5%     | 6.6%          | 1.6 points, 25% of the win |

It also costs memory, in proportion: the fast-box area of a region is
*FI_SM2_FBOX_NUM* times the ring plus 128 bytes of metadata, so 128 KiB per
region at the shipped 32 KiB ring against 2 MiB at 512 KiB -- 2 MiB against 32
MiB of coordination file for a sixteen-rank job.  Those four are derived from
the slot count and the ring size rather than measured.  The reservation is sparse,
and the part that becomes resident grows with it: minor faults in the timed
window go from 1,621 to 9,341 across that range -- the same hpc6a measurement at
4 KiB and 8 peers as above, 5 runs per arm.

What a bigger ring buys is stall relief, and only in a configuration the
shipped settings do not reach.  Measured on this section's own
hpc6a.48xlarge, **at 4 KiB**, with four ranks confined to one core and
*FI_SM2_FBOX_THRESHOLD* lowered to 1, 2,048 messages per peer, median of 5:
every doubling of the ring halves the regression -- 48.9x, 22.9x, 10.3x, 5.2x,
3.0x from 32 KiB to 512 KiB, with the drain's wait count halving in step.  **The
relief is a 4 KiB result and the ring was swept at no other payload.**  The
nearest evidence at one byte and 64 bytes is a different sweep -- the same four
ranks on one core at the shipped ring, median of 5 -- where the box runs
1.089 and 1.088 times the no-box arm, about 9% slower: the one-byte figure sits
inside that cell's 13.8% box-off spread and the 64-byte one just outside its
7.8%.  A 32 KiB ring holds about 250 one-byte messages and only 7 of 4 KiB.
At the shipped threshold that cell claims
no boxes at all, so there is no stall to relieve; at one rank per core the
drain counter is zero per send in 1,563 of 1,565 armed runs over 574 million
messages.  **So the honest summary is that a bigger ring costs a few percent of
run time and several times the memory to relieve a stall the shipped threshold
already prevents.**  **Only the smaller ring is out of reach.**  The ring is
`roundup_power_of_two(4 x FI_SM2_XFER_ENTRY_SIZE)`, so raising that documented
parameter raises the ring with it, and a reader who does so for inject reasons
buys the few percent above as well -- the same change multiplies
*FI_SM2_NUM_XFER_ENTRIES* bytes per region, so it is not free in either
direction.  The sweep above stops at 512 KiB; the parameter reaches a 4 MiB
ring.  This page makes no
recommendation about the default: the numbers above are for whoever owns that
code to weigh.

## What the slot count costs

Raising *FI_SM2_FBOX_NUM* is the obvious response to the win shrinking with
peer count, and it is the wrong one -- though the measurement behind that
warning raised a second parameter alongside it, and a reader needs to know
which configuration was measured.  **Measured on the c7gn**, in that machine's
own all-to-all at 64 peers, 512 messages per peer, **a 64-byte payload**, median
of 5 runs, **one session whose raw data was not kept**: **with *FI_SM2_FBOX_NUM*
and *FI_SM2_FBOX_OUT_MAX* both raised to 16 and then to 64**, the run is 9.9%
and 54.5% slower.  That session also put the shipped default within run-to-run
spread of no fast box at all, and **that verdict is withdrawn**.  Two later
sessions each measured the default arm against no fast box in a paired pass of
20 reps with the arms rotated inside each rep: **+2.5%** and **+3.8%**, agreeing
inside their combined standard error, with the box arm slower in **37 of those
40 paired reps**.  **So the shipped default costs about 3% on this cell rather
than nothing**, resolved by both yardsticks this page uses -- a cell scored
against the spread of its own paired ratio, and agreement between independent
sessions.  The withdrawn verdict came from a median of 5 unpaired runs, the
weaker of the two statistics.  **The 16/16 arm has since been re-measured in a second session at
14.0%, and the page gives it as 10% to 14% rather than either figure**: one
session each, no band on either, and the session difference does not explain the
gap, since the 64/64 arm moved only from 54.5% to 57.4% between the same two
sessions.  The box shares of those arms -- 6.2%, 23.9% and 97.1% -- are the
shares the two-cap arithmetic above gives for the **paired** settings and not for
the slot count alone, which is how the pairing can be read off the published
figures.  The equivalent sweep has not been run on the four-node x86_64 machine.

**Raising the slot count alone has since been measured, and it costs almost as
much as the paired arm.**  On the same c7gn, 64 peers, 512 messages per peer, a
64-byte payload, with *FI_SM2_FBOX_NUM* at 64 and *FI_SM2_FBOX_OUT_MAX* left at
its shipped 8: **+51.7%** against no fast box, from medians of 5 runs a cell,
and **+54.2%** from a paired pass of 20 reps with the arms rotated inside each
rep.  The paired 64/64 arm re-measured in the same session at +57.4%, inside the
band its published 54.5% sets, which is what makes the two comparable.  **That
is measured, not derived.**

**The cost is proportional to the slots reserved, and there is no threshold to
stay under.**  Measured on the same c7gn and the same cell at ten slot counts --
4, 8, 9, 12, 16, 20, 24, 32, 48 and 64, all at the shipped outgoing cap, 20
paired reps each, with the 4-slot and 64-slot arms reproducing their earlier
figures inside the combined standard error -- the cost climbs **about 0.85% per
reserved slot** from 9 slots to 64 with **no step between the slot counts
measured**: the largest single interval carries 15.0 points of a 51.4-point
rise, against the 30.9 points a step was defined to need and the 15.4 a knee
was, both set before the run, **so it clears the knee band by half a point**.
**And that statistic cannot see a step narrower than the spacing of the arms.**
The two widest gaps span 16 slots each, and on a perfectly straight line at this
slope either would carry 13.7 points unaided -- 27% of the 30% a knee needs --
so the margin above is 1.3 points of departure from a straight line, and a step
hidden inside 32 to 48 or 48 to 64 slots would not move the statistic at all.
**What is measured is that there is no step between the points, and the test is
weakest where the points are sparsest.**  **So no slot count can be named as the
one to stay below**: the
only number this page can give is the shipped default, and every slot above it
costs about that much.  Two candidate boundaries were computed from the region
layout before the sweep ran -- 16 slots is half this chip's private L2 and 32
slots is all of it -- and the curve walks past both without a kink.  The 8- and
9-slot arms sit 2.0 and 3.7 points **below** that line, which is the one feature
of the curve that is not straight and is not explained here.

**The 16-slot arm at the shipped outgoing cap is +12.7%, and that is not a
confirmation of the 10% to 14% above.**  They are different configurations: the
16/16 arm claims twice as many boxes per region and carries twice the box share,
23.9% measured against about 12.3% from the arithmetic above.  Two different
configurations landing near the same number at the same slot count is a
coincidence of this cell and not a second measurement of one thing.

**Half of what this page said about that configuration is confirmed exactly and
half is wrong.**  The share half is confirmed: 12.33% measured against 12.30%
from the arithmetic above, so raising the slot count past the outgoing cap does
buy almost no additional box traffic.  The cost half said it *"still costs the
memory below"*, and that is withdrawn -- it costs about 52%, which is nine tenths
of what the arm this page priced costs.  **What the cost is made of is not
known.**  The same sweep takes 29% of the cliff arm's in-window page faults while
paying 90% of its wall cost, so faults are not the dominant term, and no
measurement anyone has run says what the rest is.  The page states the cost and
declines to state a cause.

Each reserved slot also costs one 4 KiB page of the coordination file per
region: 16 KiB per region at the default and 256 KiB at 64 slots, derived.
The 4 KiB page behind them
was measured as the resident-size delta of a 2-peer run sending one message
with the box off (4096, 4267 and 4224 bytes across three deltas), so it is a
property of the reservation and does not grow with the length of the run.

As far as the 54.5% has been taken apart.  **The parts below are not four
shares of one measurement.**  One is an ablation on the cell itself; one is a
per-operation figure measured in a different workload and multiplied into this
one; one bounds a memory-write pattern measured with no provider in it; the
fourth is what is left after subtracting the other three.  They are nested
rather than added, and the nesting is the honest way to read them: the ablation
splits the 15.6 ms gap into 6.2 ms that prefaulting removes and **9.4 ms that
survives it**.  **Most of that 9.4 ms is unexplained.**  A later measurement
bounds everything that varies with how many boxes are claimed at about a tenth
of the gap, so the scan term cannot be the large part of the surviving half that
an earlier revision of this page said it was, and nothing identifies what is.

*Page faults inside the measured interval*
: **At most 40%**, and both reports behind it say upper bound rather than
  figure, because prefaulting warms caches as well as page tables.  Prefaulting
  every ring page before timing removes 6.2 ms of the 15.6 ms gap with delivery
  unchanged -- 2,064,384 of 2,064,384 in all six arms.  An ablation on this cell,
  5 runs.  **A real job pays those faults**: the prefault pass is a harness
  feature and nothing in the series prefaults.

*The receive-side scan over claimed boxes*
: **Not known, and at most about a tenth of the gap.**  This component has
  carried three values in three revisions of this page and the history matters
  more than any of them.  It was published as 19%, which multiplied a
  per-operation delta by this run's *receive* count.  **The scan count has since been measured and is
  not the receive count**: one box scan happens per completion read, and this
  cell makes **3.27 of them per send**, 5 runs on the machine above.  The delta
  it is multiplied by is still measured elsewhere -- a two-process ping-pong
  while other ranks hold *idle* boxes, 0.302 us at 0 boxes rising to 0.395 us at
  62, 5 runs, 20,000 iterations -- and **the cell it is projected into runs at a
  97% box share**, where a scan that finds an entry copies a payload and a scan
  of an idle box does not, so the per-operation half of the figure is still
  assumed rather than measured.  Two further cautions.  **The poll regime is not
  the same at the two ends of that delta**: the ping-pong makes about 6.5 scans
  per one-way with no boxes and about one with 62, so the delta is a difference
  between two poll regimes and not the price of a scan at a fixed poll rate.
  And a later measurement bounds this term far harder than the arithmetic did.
  **A configuration holding about an eighth as many boxes per receiver costs
  nine tenths as much**: at 64 slots with the outgoing cap shipped the share is
  12.33% against the cliff arm's 97.1%, and the wall cost is +51.7% against
  +57.4%, both in one session.  Everything in the cliff that varies with how many
  boxes are claimed is therefore about **a tenth** of it, 1.58 ms of 15.98 --
  which **contradicts the half this component claims**, since the scan is a loop
  over the boxes a receiver holds.  So this figure is not just projected but
  **inconsistent with a measurement**, and the page keeps it only to say so.  The
  one assumption the bound rests on is that the 512 claims spread roughly evenly
  over the 64 regions, where the wall is the slowest rank's; the provider exposes
  no per-rank inbound-box count to check that with.  It does not overlap the fault term: in-window faults *fall*
  as boxes rise, 188 at 0 claimed boxes to 81 at 62.

*The sender writing into many rings rather than one*
: Effectively 0%, and it bounds the write pattern rather than the send path.  A
  standalone benchmark, **with no provider and nothing to drain**, gives 5.67 to
  6.13 ns per write from 1 ring to 63 and is not monotone in between.
  20,000,000 writes per cell, pinned to one core, pages prefaulted.  At most
  0.37 ns per send, under 0.1% of the gap.  What the provider's send path costs
  at 63 rings is not measured.

*Unattributed*
: **About half the gap, which is where this page started.**  It is a remainder:
  at most 40% is faults, about a tenth varies with the boxes, effectively none is
  the write pattern, and the rest -- roughly 50% -- is unexplained.  **This
  number has moved twice and is back where it began.**  The page said "at least
  41%", then "small and possibly nothing" when a measured scan count tripled the
  scan term, and now about half again because a later measurement bounds that
  term an order of magnitude lower.  The first value was the closest, and the
  revision that withdrew it was wrong.

## Send shapes that never claim a box

The box only helps a program whose sends can claim one, and several common
shapes cannot:

  - The *FI_ORDER_SAS* rule sits ahead of the claim.  While this endpoint has a
    transfer entry outstanding on a peer's FIFO, every send to that peer is
    routed to the FIFO and never reaches the claim.  A program that issues
    several sends to one peer before reading its completion queue, which is
    what a nearest-neighbour exchange does, therefore never claims a box and
    runs at FIFO speed.  Driven on the c7gn: 62 processes sending concurrently
    to one receiver claimed 19 boxes between them with 64 slots free, and
    claimed all 62 once the claims were serialised, over 48 claim messages per
    process -- a count against an ordering rule that is in the source on every
    machine, rather than a timing.
  - A box is claimed only after *FI_SM2_FBOX_THRESHOLD* inject sends to that
    peer, so a program that sends a handful of messages to each of many peers
    never reaches the threshold.
  - Only the inject protocol is routed through a box, and the routing happens
    after protocol selection, so anything large enough to take the
    process_vm_readv or IPC path keeps that path.
  - A peer finding all *FI_SM2_FBOX_NUM* slots taken in a region, or an
    endpoint already holding *FI_SM2_FBOX_OUT_MAX* boxes, keeps using the FIFO.

With the box off, the FIFO path is the unmodified one plus a load of the gate
flag and a predicted branch where the box would have been taken.

## Oversubscription

Every ratio above is one process per core.  Running more ranks than cores
changes the picture, and a job that oversubscribes should read this before
the tables.  Measured on the same idle hpc6a by confining a fixed number of
ranks to a shrinking set of cores with taskset, so the peer count and the work
stay put and the multiple is the only variable; median of 5, arms rotated.
**Two different counters are called refusals in this section.** A refused
*claim* is a rank asking for a slot and not getting one, which is what the 4
ranks on 1 core cell counts; a refused *send* is `drain_busy`, a sender finding
a full ring to a peer it cannot drain, which is what every other figure here
counts.  `get_box_stats` reports them separately and a job diagnosing itself
needs the second.

**With the shipped settings the box mostly stops claiming.**  At 4 ranks on 1
core, no box is ever claimed: the share goes from 96% at one rank per core to
zero, and stays at zero over 300 runs and 1.8 million messages, with the
sender refusing 0.6 to 1.4 million times per run.  A slot is claimed only at a moment when this endpoint has nothing
outstanding to that peer, because the ordering rule routes to the FIFO until
then, and after *FI_SM2_FBOX_THRESHOLD* sends on a machine with no spare core
that moment does not arrive.  The feature neither helps nor hurts there; it
is simply inert.  Driven: the same cell with the threshold lowered to 1 claims
on the first send and then carries 100% of the traffic.

**What sets the share, since the figures below quote it.**  With uniform
traffic the share is arithmetic rather than luck, and **two caps set it, not
one** -- the strongest derivation on this page, and since reproduced
independently to two decimals across four configurations, including one the
arithmetic predicted before it was run.  A receiver's region holds *FI_SM2_FBOX_NUM* slots, and a sender may
hold at most *FI_SM2_FBOX_OUT_MAX* boxes at once, so the number of boxed pairs
is the smaller of what the receivers can hold and what the senders may claim,
and the share is that over the ordered pairs, times the post-threshold
fraction of the run.  When every rank claims, the receiver cap is the binding
one **at 8 peers and above**, because the shipped slot count is below the
shipped outgoing cap once there are more ordered pairs than slots -- that is why
56.7% at 8 peers, 26.5% at 16 and 6.3% at 64 all follow the slot count.  **Below
6 peers neither cap binds**: the receivers hold four slots each, which is 16
boxes against 12 ordered pairs at 4 peers and 8 against 2 at two, so every pair
that wants a box gets one, which is the 99.2% share the tables report at 4
peers.  The sender cap binds instead when only some ranks
claim: at 16 peers with five claiming, each holds its eight boxes and the
share is 16.5% rather than the 26.5% the slot count alone would give.  **That
is a property of the traffic and not of the provider.**  Measured on a
Graviton3 at 8 and 16 peers, one byte, seven runs per cell: the share sits on
that arithmetic to within 0.03% of the cap -- a standard deviation of 19
messages in 65,056 over 300 runs, never above the cap -- and it does not fall
when claimers are taken away until too few are left to fill the slots -- with five of eight ranks claiming the share
is still 56.7%, and only below that does it come off its ceiling.

**Where the two caps are equal, neither of them forces the total.**  At 16
peers with 8 of 16 ranks claiming, both caps are 64 boxes, and first-come
allocation reaches 57 to 62 of them over three hundred runs: about 6% of the
capacity goes unclaimed, and the count stops being repeatable.  Priced at the
payload where the box's advantage is largest at that peer count, the shortfall
costs 0.09 ms of a 24 ms run -- 0.4%, which is at the edge of what 300 runs per
arm can resolve and is bounded under 0.8%.  So it is a capacity effect and not
a performance one, and *FI_SM2_FBOX_OUT_MAX* is not a parameter to tune.  What
it does mean is that the claim count is only repeatable while one cap binds
with room to spare: the receiver cap forces it from about a quarter's room
upward, the sender cap needs about 60%, and within those margins the total is
set by arrival order.

**A staggered start lowers the share, in proportion to the skew against the
job's own phase.**  A rank that reaches its threshold while its peer is still
starting up finds FIFO traffic outstanding to that peer and reroutes.  The
dose is the total start skew across the ranks divided by how long the phase
itself takes; the per-rank microseconds mean nothing on their own, and
expressed as a fraction two peer counts fall on one curve.  Measured on a
Graviton3, 4 KiB, 8 and 16 peers, seven runs per dose scored against the
count's own spread over 300: a skew under about a five-hundredth of a phase
costs under 0.05% of the boxed messages -- too little to resolve at 8 peers and
just resolvable at 16 -- a skew worth a fifth of a phase costs about a
twentieth of them
(5.2% at 8 peers, 4.0% at 16), and a skew as long as the phase costs about a
sixth of them (17.4% and 10.2%).  A job whose peers are unevenly loaded, or
whose pairs do not all reach the threshold, will see a different share again.

**Between those two cases there is a hazard, and it is the worst behaviour this
provider has.**  Whether a pair can hold a box at all is set by two limits, and
the smaller one wins: the slot limit, *FI_SM2_FBOX_NUM* regions over the ordered
pairs, and a scheduling limit, roughly `(cores - 1) / (ranks - 1)`, because a
box is claimed only at a moment with nothing outstanding to that peer and at
most `cores - 1` of a rank's peers are on a core with it.  Where the slot limit
is the smaller, the share is steady and so is the run.  Where the scheduling
limit is the smaller **and not zero**, the box can claim a pair that the
scheduler cannot then service, and a sender holding a full ring to a
descheduled receiver cannot fall back to the FIFO without breaking ordering --
so it spins.  Measured on a Graviton3 at 4 KiB, 20 runs per arm per cell:

| ranks | cores | smaller limit | box share | collapsed |
|-------|-------|---------------|-----------|-----------|
| 4     | 4     | neither       | 99.2%     | 0 of 20   |
| 4     | 3     | sched, 67%    | 66.2%     | 0 of 20   |
| 4     | 2     | sched, 33%    | 31--81%   | 1 of 20   |
| 4     | 1     | sched, 0%     | 0.0%      | 0 of 20   |
| 8     | 4     | sched, 43%    | 27--54%   | 8 of 20   |
| 16    | 8     | slots, 27%    | 23--26%   | 0 of 20   |

A collapsed run is one that claimed one pair more than its geometry keeps
drained.  The 4-ranks-on-2-cores row collapsed 1 of 20 in that session and 4 of
15 in each of two earlier ones, so its incidence is somewhere between 5% and
27% and is not pinned.  What it costs, against a no-box arm whose own spread is under 60% in
both cells: at 8 ranks on 4 cores the median run is 1.25 times the no-box run
while the **mean is 9.3 times** and the worst run in twenty is **42.6 times** the
no-box median; at 4 ranks on 2 cores the median is break-even, the mean is 3.6
times and the worst run is 58.6 times.  A job judged on its median sees almost
nothing; a job judged on its mean, or holding a latency bound, sees all of it.

The shipped *FI_SM2_FBOX_THRESHOLD* of 16 is what keeps the box from claiming
where the geometry cannot service it: lowered to 1, a claim lands on the first
send before any backlog exists to block it and every pair claims.  **Measured at
four ranks on two cores**, 4 KiB, 20 runs per threshold: all 20 runs collapse,
5,850 ms against the shipped threshold's 73.5 ms, with 183 million sender
refusals.  **Both of those are box-on runs**, so the 80-fold figure prices
lowering the threshold and not the box: against that cell's no-box arm of 115.5
ms the collapse is 50.7 times, and it is the 50.7 that is comparable with the
ratios elsewhere in this section.  At four ranks on **one** core the shipped
threshold claims no boxes at all, so there is no stall to relieve there.  **Whether the threshold should
scale with the ratio of ranks to cores, or the box should refuse to claim at all
when ranks exceed cores, is an open question this page does not answer.**  The
measurement above is here so that a job with more ranks than cores can see what
the feature costs it.

**Where it does still carry traffic, large payloads get much worse.**  At 64
ranks on 16 cores, 4 KiB, with the box carrying the 6.2% that peer count
gives, the run takes 2.6 times as long as with no box (3.49 s against 1.33 s,
five runs each with no overlap between the two arms), and the sender's
*-FI_EAGAIN* count rises to 394 per send against 104.  A full ring cannot fall
back to the FIFO: the message has to go in the box to stay ordered behind what
the box already holds, so the sender waits for a receiver that is not running.
At 1 byte and 64 bytes the same cells show no measurable difference, because
a 32 KiB ring holds about 250 one-byte messages and only 7 of 4 KiB.

That wait is counted rather than inferred, and the counter is on the endpoint
close line.  Of the 878 million refusals in one of those box-on runs, 837
million are *drain_busy*, which is the sender being told that the peer's ring
is not **empty** -- not that it is full.  A send that is one entry short of
room waits for the whole ring to drain, because the wait it ends up in is the
ordering rule's, which has to see the box empty before a message may go round
it.  The same run reports *drains*, the number of times that wait was
satisfied, as 150.  A job hitting this will see *drain_busy* climb into the
hundreds of millions while *drains* stays in the hundreds.

**Both states say so while the job is still running**, rather than only at
endpoint close.  A box that is enabled and has never carried a message reports
at *FI_LOG_LEVEL=info*, naming the peer and the number of sends the ordering
rule has routed to the FIFO; a stalling box reports at *FI_LOG_LEVEL=warn*,
carrying *drain_busy*, *drains*, *fbox_sent*, *capped* and *sas_fifo* in one
line.  Each reports once and then once per decade of occurrences, so a run
that stalls ten million times prints seven lines, and a healthy run prints
neither.

Both are log lines, and **libfabric's log level is unset unless the
application or the user sets it**, so neither reaches a job that has not asked
for logging: measured, the stalling case above prints 0 lines with
*FI_LOG_LEVEL* unset and 32 with it set to warn.  A job that wants to know
what its own fast box is doing, without reading a log, asks the provider:

```c
#include <rdma/fi_ext_sm2.h>

struct fi_sm2_ops_ep *ops;
struct fi_sm2_box_stats stats = { .size = sizeof(stats) };

if (!fi_open_ops(&ep->fid, FI_SM2_EP_OPS, 0, (void **) &ops, NULL) &&
    !ops->get_box_stats(ep, &stats))
        /* stats.fbox_sent of (stats.fbox_sent + stats.fifo_inject_sent)
           is this endpoint's box share so far */
```

`fi_open_ops` returns *-FI_ENOSYS* on an endpoint belonging to any other
provider, which is what an application portable across providers has to
expect.  The structure carries the counters this section quotes --
*fbox_sent*, *fbox_recvd*, *fifo_inject_sent*, *capped*, *sas_fifo*,
*drains*, *drain_busy*, *rejected*, *boxes_held* and whether the box is
enabled at all -- and its *size* field is set by the caller so that a program
built against one version of the header works with another.

**Lowering the threshold on a busy machine is the worst thing to do.**  With
*FI_SM2_FBOX_THRESHOLD=1*, so that the box is armed under the same load, 4
ranks on 1 core take 10 times as long at 1 KiB and 44 times as long at 4 KiB
as with no box, with over 12,000 refusals per send.  The shipped threshold of
16 is what keeps the shipped configuration out of that, and it does so by
accident rather than by design.

## What is not known

  - **About half the cost at 64 slots is not attributed to anything**, and that
    figure has moved twice: published as at least 41%, withdrawn to nearly
    nothing when a measured scan count tripled the scan term, and restored to
    about half when a later measurement bounded that term an order of magnitude
    lower.  The first value was the closest.  The parts are nested rather than
    added -- FAST BOX gives them and says how -- and the gap they divide was
    measured in one session whose raw data was not kept.
  - The envelope is bounded by what was measured: four payload sizes and six
    peer counts, on two machines, one core count each.  Nothing is measured
    between those points, on other Graviton generations, or at other core
    counts, and where the ratio sits within a few percent of 1.00 a different
    machine may put the turn elsewhere.  The two machines measured disagree by
    three peer counts on where the turn falls at 1 KiB.
  - Both all-to-all tables come from one process per core on an otherwise idle
    machine.  What happens when the machine is oversubscribed is in
    OVERSUBSCRIPTION below, and it is not what the tables suggest.
  - The default being off is a decision taken before the x86_64 all-to-all was
    measured, when the only x86_64 evidence was the ping-pong loss.
  - The box is not exercised with *FI_HMEM*; device memory with the box
    enabled is untested.
  - Whether the box is safe to enable in a multithreaded program is not known.
    The provider advertises
    *FI_THREAD_SAFE*, and that claim is not tested with the box enabled.

# LIMITATIONS

The SM2 provider has hard-coded maximums for supported queue sizes and data
transfers.  These values are reflected in the related fabric attribute
structures.

Every process sharing a host must agree on the transfer entry size and the
number of transfer entries.  A process whose layout differs from the one
already in the coordination file is refused, with the region size it expected
and the region size it found named in the error.

# RUNTIME PARAMETERS

The *sm2* provider checks for the following environment variables:

*FI_SM2_XFER_ENTRY_SIZE*
: Size in bytes of one transfer entry.  A message of up to this size less the
  sm2 header is copied into shared memory; a larger one is read out of the
  sender with a process_vm_readv call per message.  Every process sharing a
  host must use the same value.  Range [4096, 1048576].  Default 4160

*FI_SM2_NUM_XFER_ENTRIES*
: Number of transfer entries each peer owns.  Entry size times this count is
  what each peer costs in /dev/shm.  Every process sharing a host must use the
  same value.  Range [8, 1048576].  Default 1024

*FI_SM2_COORDINATION_DIR*
: Directory holding the coordination file that peers use to find each other.
  Processes that set different directories cannot see each other, which is how
  a test run isolates itself from everything else on the host.  Unset means
  the shared default, so leaving it alone changes nothing.  The compatibility
  checks are unaffected and name the directory they actually looked in.
  Default /dev/shm

*FI_SM2_FBOX*
: Carry inject sends in a per-peer fast box instead of a transfer entry round
  trip.  Not a general small-message win: it is worth the most in a small
  all-to-all, the peer count where it stops winning depends on the message
  size, it loses a two-process ping-pong at small sizes on x86_64 while
  winning the same machine's all-to-all, and it only helps a program whose
  sends can claim a box.  Read FAST BOX before setting this.  Default false

*FI_SM2_FBOX_NUM*
: Fast box slots reserved in each peer region.  This is a cap on how many peers
  can hold a box at once, but the area **is** allocated: the region layout
  reserves *FI_SM2_FBOX_NUM* times the ring plus 128 bytes of metadata whether
  or not the gate is on.  **At the shipped 32 KiB ring that is 128.5 KiB per
  region at the default 4 slots and 2.0 MiB per region at 64 slots, so a 64-rank
  job reserves 8.0 MiB of coordination file at the default and 128.5 MiB at 64
  slots.**  Size `/dev/shm` from the job figure, and note that the 8.0 MiB is a
  whole job at the default rather than one region at 64 slots.  The first and
  last figures share their digits for a reason rather than by accident: a
  64-rank job at 64 slots is **exactly 1,024 times** one region at the default,
  64 regions by sixteen times the slots, which is the same 1,024 that turns the
  KiB into a MiB.  All four are
  derived from the slot count, the ring size and the 128-byte metadata, not
  measured.  Of that reservation one 4 KiB page
  per slot becomes **resident** with the box off, measured, which is the figure
  the slot-count section quotes.  **Every process sharing a host must use the
  same value**, because the fast-box area is part of the region size the
  coordination file compares, and a process whose value differs is refused.
  Raising it past *FI_SM2_FBOX_OUT_MAX* buys no additional box traffic, which is
  measured: at 64 slots with the outgoing cap left at its shipped 8 the box
  carries 12.33% of sends.  **The large slowdown FAST BOX reports at 64 slots
  was measured with this parameter and *FI_SM2_FBOX_OUT_MAX* raised together,
  and this one has since been measured on its own at +51.7%** against no fast
  box, nine tenths of the paired cost.  **What that cost is made of is not
  known**, and the reservation above is not it.  See FAST BOX.  Range [1, 64].
  Default 4

*FI_SM2_FBOX_THRESHOLD*
: Inject sends to one peer before a fast box slot is claimed in that peer's
  region.  Lowering it on an oversubscribed machine is measurably the worst
  thing that can be done to this provider; see OVERSUBSCRIPTION.  Range
  [1, 1048576].  Default 16

*FI_SM2_FBOX_OUT_MAX*
: Fast boxes this endpoint will claim across all peers.  With the shipped slot
  count this is the looser of the two caps and does not bind; it becomes the
  binding one as soon as *FI_SM2_FBOX_NUM* is raised past it, which is why the
  slot-count cost in FAST BOX was measured with both raised together.
  Range [1, 256].  Default 8

*FI_SM2_FBOX_TRACE*
: Print the fast box entry discriminator's input and verdict for every entry
  the receive path handles.  Default false

*FI_SM2_INLINE_COPY_MAX*
: Largest payload copied inline rather than through the generic memory
  registration copy path, in bytes.  0 disables the inline path.
  Range [0, 1048576], the same ceiling as the transfer entry size.  Default 1024

# SEE ALSO

[`fabric`(7)](fabric.7.html),
[`fi_provider`(7)](fi_provider.7.html),
[`fi_getinfo`(3)](fi_getinfo.3.html)
