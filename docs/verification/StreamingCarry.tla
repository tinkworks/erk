----------------------------- MODULE StreamingCarry ----------------------------
(***************************************************************************)
(* A streaming scanner's chunk carry buffer: a secret placed anywhere in   *)
(* a byte stream, split across any chunk boundaries, must be redacted      *)
(* before any of its bytes can be emitted. See docs/verification.md for    *)
(* the bounds, how each config runs, and the teeth check.                  *)
(*                                                                         *)
(* Bytes are abstract positions 0..N-1, not values. The ghost variables    *)
(* secretStart and secretLen choose one contiguous secret interval of      *)
(* length 1..MaxSecret nondeterministically in Init. The scanner has:      *)
(*                                                                         *)
(* - fed: positions 0..fed-1 have arrived, chunk by chunk. Feed(c) picks   *)
(*   any next chunk length c in 1..MaxChunk. Every chunking (every chunk   *)
(*   boundary and every split point) is reachable.                         *)
(* - emitted: positions 0..emitted-1 have been flushed to out; the         *)
(*   unflushed buffer is the arrived positions emitted..fed-1.             *)
(* - detected: scanning the buffer found the whole secret interval in     *)
(*   that buffer at once. Feed scans the buffer after appending, so the    *)
(*   scanner never relies on bytes that have not arrived.                  *)
(* - out: the output sequence, in position order. Each unit is either a    *)
(*   plain byte, [kind |-> "plain", pos |-> p], or a redacted placeholder  *)
(*   for the secret byte at position p, [kind |-> "redacted", pos |-> p].  *)
(*   The pos field is ghost bookkeeping to check coverage; in real output  *)
(*   a plain byte is the stream byte and a placeholder carries no secret. *)
(*                                                                         *)
(* Emit moves a prefix of at least 1 and at most fed - emitted - Carry     *)
(* bytes from the buffer to out, redacting any secret position when the    *)
(* secret has been detected. Finish (only once fed = N) scans the final    *)
(* buffer again, detects a complete secret there, then flushes all         *)
(* remaining positions as plain or redacted, in one atomic step.           *)
(*                                                                         *)
(* Carry bound: keep Carry = MaxSecret - 1 bytes in the buffer after an    *)
(* emit. An incomplete secret (end > fed) of length at most MaxSecret      *)
(* starts at end - len >= fed + 1 - MaxSecret = fed - Carry + 1, so every  *)
(* flushed position (< fed - Carry + 1) lies before it. With a smaller     *)
(* carry, an incomplete secret's start can be flushed as plain: with       *)
(* N = 5, MaxSecret = 3, Carry = 1, a secret at positions 1..3 and chunks  *)
(* of 2, 1, 1 emit position 1 before position 3 arrives. That counter-     *)
(* example is the teeth check in docs/verification.md; Carry must not be  *)
(* assumed bounded here, so the too-small run finds it.                    *)
(*                                                                         *)
(* Real Rust detectors have their own maximum match spans: context.rs     *)
(* MAX_QUOTED = 64 KiB, formats.rs KEY_BODY_LIMIT = 64 KiB, known.rs       *)
(* MAX_SECRET_LEN = 4096 bytes (docs/known-secrets.md), plus chunk         *)
(* overlap. The eventual streaming scanner's carry must cover the largest  *)
(* detector span minus one (and any chunk overlap). This spec proves the   *)
(* carry protocol independent of those detector details (implementation  *)
(* tracked in #13 and #14); it is not a proof of any detector's limits.    *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS
    N,          \* stream length in bytes (positions 0..N-1)
    MaxSecret,  \* longest secret interval in bytes
    MaxChunk,   \* largest chunk the stream may deliver at once
    Carry       \* minimum unflushed bytes kept after an emit: MaxSecret - 1 for safety

ASSUME N \in Nat \ {0}
ASSUME MaxSecret \in 1..N
ASSUME MaxChunk \in Nat \ {0}
ASSUME Carry \in Nat

VARIABLES
    secretStart,  \* ghost: first position of the chosen secret
    secretLen,    \* ghost: length of the chosen secret
    fed,          \* number of arrived positions (0..N)
    emitted,      \* number of positions flushed to out (0..fed)
    detected,     \* the secret has been seen completely in the buffer
    finished,     \* Finish has run and all positions were flushed
    out           \* emitted units, in position order

vars == <<secretStart, secretLen, fed, emitted, detected, finished, out>>

SecretPositions == secretStart .. (secretStart + secretLen - 1)

Init ==
    /\ \E s \in 0..N-1 :
         \E l \in 1..MaxSecret :
            /\ s + l <= N
            /\ secretStart = s
            /\ secretLen = l
    /\ fed = 0
    /\ emitted = 0
    /\ detected = FALSE
    /\ finished = FALSE
    /\ out = <<>>

\* One output unit for position p: plain position, or a redacted placeholder if the secret has been
\* detected and p is one of its bytes.
UnitFor(det, p) ==
    IF det /\ p \in SecretPositions
       THEN [kind |-> "redacted", pos |-> p]
       ELSE [kind |-> "plain", pos |-> p]

\* The next chunk of length c arrives. Scanning the new buffer detects the secret only if all of
\* its bytes are in the buffer at once (emitted <= secretStart and secretStart + secretLen <= fed').
Feed(c) ==
    /\ ~finished
    /\ c \in 1..MaxChunk
    /\ fed < N
    /\ fed + c <= N
    /\ fed' = fed + c
    /\ emitted' = emitted
    /\ detected' = (detected \/ (emitted <= secretStart /\ secretStart + secretLen <= fed + c))
    /\ finished' = FALSE
    /\ out' = out
    /\ UNCHANGED <<secretStart, secretLen>>

\* Flush a prefix of the buffer, leaving at least Carry bytes unflushed. The prefix is any length
\* k >= 1 with fed - (emitted + k) >= Carry; all emission granularities are reachable.
Emit ==
    \E k \in 1..N :
        /\ ~finished
        /\ emitted + k <= fed
        /\ fed - (emitted + k) >= Carry
        /\ emitted' = emitted + k
        /\ out' = out \o [i \in 1..k |-> UnitFor(detected, emitted + i - 1)]
        /\ UNCHANGED <<secretStart, secretLen, fed, detected, finished>>

\* The buffer holds the whole secret: emitted <= secretStart and its end is fed or earlier.
SecretInBuffer ==
    /\ emitted <= secretStart
    /\ secretStart + secretLen <= fed

FinishDetected == detected \/ SecretInBuffer

\* On Finish: scan the final buffer (detect a secret whose whole interval is still in it), then
\* flush every remaining position as plain or redacted.
Finish ==
    /\ ~finished
    /\ fed = N
    /\ emitted <= N
    /\ finished' = TRUE
    /\ detected' = FinishDetected
    /\ emitted' = N
    /\ out' = out \o [i \in 1..(N - emitted) |-> UnitFor(FinishDetected, emitted + i - 1)]
    /\ UNCHANGED <<secretStart, secretLen, fed>>

\* Spelled out so TLC's deadlock check still flags any other stuck state.
Done == finished /\ fed = N /\ emitted = N

Next ==
    \/ \E c \in 1..MaxChunk : Feed(c)
    \/ Emit
    \/ Finish
    \/ Done /\ UNCHANGED vars

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Properties the carry protocol has (StreamingCarry.cfg, every PR that    *)
(* touches docs/verification/).                                            *)

TypeOK ==
    /\ secretStart \in 0..N-1
    /\ secretLen \in 1..MaxSecret
    /\ secretStart + secretLen <= N
    /\ fed \in 0..N
    /\ emitted \in 0..fed
    /\ detected \in BOOLEAN
    /\ finished \in BOOLEAN
    /\ out \in Seq([kind : {"plain", "redacted"}, pos : Nat])

\* out lists positions 0..emitted-1 in order, each plain or redacted.
OutputPositions ==
    /\ Len(out) = emitted
    /\ \A i \in 1..(Len(out)) :
          /\ out[i].kind \in {"plain", "redacted"}
          /\ out[i].pos = i - 1

\* Safety: a plain (unredacted) emitted byte is never a position inside the secret, for every
\* secret placement, length, and chunking.
NoPlainSecretByte ==
    \A i \in 1..(Len(out)) :
        out[i].kind = "plain" => ~(out[i].pos \in SecretPositions)

\* The scanner detects a secret as soon as its whole interval is in the buffer; it never emits a
\* complete buffered secret before scanning it.
ScannedBeforeEmit ==
    (emitted <= secretStart /\ secretStart + secretLen <= fed) => detected

\* Detection/completion: once Finish has run, the secret was detected and every one of its bytes
\* was emitted as a redacted placeholder (nothing of the secret survives in the output).
FinishedDetectsSecret == finished => detected

FinishedRedactsSecret ==
    finished =>
        /\ fed = N
        /\ emitted = N
        /\ Len(out) = N
        /\ \A p \in SecretPositions :
              \E i \in 1..(Len(out)) : out[i] = [kind |-> "redacted", pos |-> p]

\* Every step before Done advances fed, emitted or finished, so the only cycle is Done's stutter
\* and TLC's deadlock check flags any other stuck state; Finish is always enabled once fed = N.
=============================================================================
