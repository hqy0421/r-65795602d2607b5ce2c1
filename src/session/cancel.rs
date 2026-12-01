use crate::stream::SendCancelReport;

/// Traceable settlement of a local stream cancellation.
///
/// The receipt is the caller-facing audit record for
/// [`Connection::cancel_stream`](crate::session::Connection::cancel_stream)
/// (and the idempotent [`Connection::reset_stream`](crate::session::Connection::reset_stream)).
/// Every byte bucket is sampled at the single atomic cancellation transition,
/// so the caller can reconcile how the bytes still in the send pipeline were
/// settled:
///
/// * [`CancelReceipt::queued_bytes_released`] — application bytes that had never
///   consumed a stream offset (still sitting in the send buffer).  Their buffers
///   are dropped immediately; they are not part of the advertised final size.
/// * [`CancelReceipt::offset_bytes_held`] — bytes whose offsets had already been
///   consumed by a prepared frame.  They continue to occupy the connection and
///   stream **absolute** send credit (no refund) and define
///   [`CancelReceipt::final_size`], the one size the peer is told about.
/// * [`CancelReceipt::in_flight_bytes`] — stream-frame payload still tracked as
///   in-flight by the loss recovery layer at the cancellation instant.  Those
///   packets remain on the link and are still acknowledged; their later loss
///   reports are neutralized by the cancellation tombstone.
/// * [`CancelReceipt::retransmit_bytes_retired`] — bytes covered by pending
///   retransmit intervals that were retired and will never be packetized again.
///
/// The settlement identity is `queued_bytes_released + offset_bytes_held ==
/// written_bytes`.  Repeated cancellations return the same receipt value and
/// neither enqueue another `ResetStream` frame nor move credit; the first
/// `code`/`final_size` is the only reason and size the peer observes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CancelReceipt {
    /// The cancelled stream id.
    pub stream_id: u64,
    /// The stable cancellation reason code — the single reason the peer observes.
    pub code: u64,
    /// The one final size advertised to the peer in `ResetStream`.
    pub final_size: u64,
    /// Unpacketized queued bytes released from the send buffer immediately.
    pub queued_bytes_released: u64,
    /// Offset-used bytes that keep occupying the absolute flow quota.
    pub offset_bytes_held: u64,
    /// Stream payload bytes in packets still in the loss tracker at cancel time.
    pub in_flight_bytes: u64,
    /// Pending retransmit span retired by the cancellation.
    pub retransmit_bytes_retired: u64,
    /// Connection-level absolute send credit committed right after cancellation.
    pub connection_committed: u64,
    /// Stream-level absolute send credit committed right after cancellation.
    pub stream_committed: u64,

    // --- Vocabulary aliases for the same settlement quantities -------------
    /// Alias for [`CancelReceipt::queued_bytes_released`] (the queued bucket).
    pub queued_bytes: u64,
    /// Alias for [`CancelReceipt::queued_bytes_released`] (pending fresh bytes).
    pub pending_bytes: u64,
    /// Alias for [`CancelReceipt::offset_bytes_held`] (already framed bytes).
    pub framed_bytes: u64,
    /// Alias for [`CancelReceipt::offset_bytes_held`] (packetized/offset-used).
    pub packetized_bytes: u64,
    /// Alias for [`CancelReceipt::retransmit_bytes_retired`].
    pub retransmit_bytes: u64,
    /// Alias for [`CancelReceipt::retransmit_bytes_retired`].
    pub retired_retransmit_bytes: u64,
}

impl CancelReceipt {
    pub(crate) fn new(
        report: &SendCancelReport,
        in_flight_bytes: u64,
        connection_committed: u64,
        stream_committed: u64,
    ) -> Self {
        Self {
            stream_id: report.stream_id,
            code: report.code,
            final_size: report.final_size,
            queued_bytes_released: report.queued_bytes,
            offset_bytes_held: report.offset_used_bytes,
            in_flight_bytes,
            retransmit_bytes_retired: report.retired_retransmit_bytes,
            connection_committed,
            stream_committed,
            queued_bytes: report.queued_bytes,
            pending_bytes: report.queued_bytes,
            framed_bytes: report.offset_used_bytes,
            packetized_bytes: report.offset_used_bytes,
            retransmit_bytes: report.retired_retransmit_bytes,
            retired_retransmit_bytes: report.retired_retransmit_bytes,
        }
    }

    /// Total application bytes written to the stream before cancellation.
    pub fn written_bytes(&self) -> u64 {
        self.queued_bytes_released + self.offset_bytes_held
    }

    /// Returns true when the cancellation released a non-zero queued buffer.
    pub fn released_queued_buffers(&self) -> bool {
        self.queued_bytes_released > 0
    }

    // --- Short-vocabulary accessors for the same settlement buckets --------

    /// Unpacketized bytes released immediately (alias of
    /// [`CancelReceipt::queued_bytes_released`]).
    pub fn queued(&self) -> u64 {
        self.queued_bytes_released
    }

    /// Offset-used bytes that keep occupying the absolute quota (alias of
    /// [`CancelReceipt::offset_bytes_held`]).
    pub fn offset_used(&self) -> u64 {
        self.offset_bytes_held
    }

    /// In-flight stream payload tracked at the cancellation instant.
    pub fn in_flight(&self) -> u64 {
        self.in_flight_bytes
    }

    /// Pending retransmit span retired by the cancellation.
    pub fn retired_retransmit(&self) -> u64 {
        self.retransmit_bytes_retired
    }

    /// Bytes released from the unpacķeted send buffer.
    pub fn released_bytes(&self) -> u64 {
        self.queued_bytes_released
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::SendStream;

    #[test]
    fn receipt_buckets_reconcile_for_queued_only_cancel() {
        let mut stream = SendStream::new(0);
        stream.write(b"twelve-bytes").unwrap();
        let report = stream.cancel(9).unwrap();
        assert_eq!(report.queued_bytes, 12);
        assert_eq!(report.offset_used_bytes, 0);
        assert_eq!(report.final_size, 0);
        assert_eq!(report.written_end, 12);

        let receipt = CancelReceipt::new(&report, 0, 0, 0);
        assert_eq!(receipt.written_bytes(), 12);
        assert_eq!(receipt.queued_bytes, 12);
        assert_eq!(receipt.framed_bytes, 0);
        assert!(receipt.released_queued_buffers());
    }

    #[test]
    fn receipt_buckets_reconcile_for_partially_framed_cancel() {
        let mut stream = SendStream::new(1);
        stream.write(&[7u8; 200]).unwrap();
        let frame = stream.prepare(72, 16_384).unwrap();
        assert_eq!(frame.fresh_bytes, 72);
        let report = stream.cancel(3).unwrap();
        assert_eq!(report.final_size, 72);
        assert_eq!(report.offset_used_bytes, 72);
        assert_eq!(report.queued_bytes, 128);
        assert_eq!(report.resident_framed_bytes, 72);
        assert_eq!(report.retired_retransmit_bytes, 0);
        assert_eq!(
            report.queued_bytes + report.offset_used_bytes,
            report.written_end
        );
        // The queued tail buffer is gone; only the offset-used prefix remains.
        assert_eq!(stream.buffered_bytes(), 72);
        assert!(stream.prepare(72, 16_384).is_none());
    }
}
