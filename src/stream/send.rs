use crate::codec::StreamFrame;
use crate::error::{ProtocolError, Result};
use crate::ranges::RangeSet;
use crate::stream::state::{DirectionState, StreamLifecycle};
use std::collections::VecDeque;
use std::ops::Range;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedStreamFrame {
    pub frame: StreamFrame,
    /// Fresh bytes consume flow credit; retransmitted bytes do not.
    pub fresh_bytes: u64,
    pub retransmission: bool,
}

/// Traceable settlement of a local send-stream cancellation, measured at the
/// single atomic cancellation transition.
///
/// The buckets reconcile against the absolute offset space:
/// `written_end = queued_bytes + offset_used_bytes`, and `final_size` is the
/// offset frontier of bytes that had already consumed offsets.  The retransmit
/// bucket counts intervals that were queued for loss repair and are retired by
/// the cancellation; those intervals never produce another frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SendCancelReport {
    pub stream_id: u64,
    /// First cancellation reason; repeated cancellations keep this code.
    pub code: u64,
    /// The single final size the peer is told about (the offset-used frontier).
    pub final_size: u64,
    /// Highest absolute offset reached by application writes.
    pub written_end: u64,
    /// Bytes still in the buffer at offsets `[next_offset, written_end)`:
    /// never handed to the packetizer.  Released immediately by the cancel.
    pub queued_bytes: u64,
    /// Bytes at offsets `< final_size` that had already consumed an offset via
    /// `prepare`.  They keep occupying the absolute flow quota.
    pub offset_used_bytes: u64,
    /// Offset-used bytes still resident in the send buffer after truncation
    /// (the prefix `[base_offset, final_size)`).
    pub resident_framed_bytes: u64,
    /// Gross span of pending retransmit intervals retired by the cancel.
    pub retired_retransmit_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct SendStream {
    id: u64,
    base_offset: u64,
    buffer: Vec<u8>,
    next_offset: u64,
    retransmit: VecDeque<Range<u64>>,
    acked: RangeSet,
    fin_acked: bool,
    lifecycle: StreamLifecycle,
    /// The first cancellation settlement.  `Some` marks the retired
    /// generation: no further frames are prepared and loss reports no longer
    /// requeue intervals.  The stored report makes repeated cancels idempotent.
    cancellation: Option<SendCancelReport>,
}

impl SendStream {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            base_offset: 0,
            buffer: Vec::new(),
            next_offset: 0,
            retransmit: VecDeque::new(),
            acked: RangeSet::with_limit(256),
            fin_acked: false,
            lifecycle: StreamLifecycle::default(),
            cancellation: None,
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn write(&mut self, data: &[u8]) -> Result<Range<u64>> {
        if !matches!(self.lifecycle.send, DirectionState::Open) {
            return Err(ProtocolError::StreamClosed(self.id));
        }
        let start = self.base_offset + self.buffer.len() as u64;
        let end = start
            .checked_add(data.len() as u64)
            .ok_or(ProtocolError::InvalidRange { start, end: 0 })?;
        self.buffer.extend_from_slice(data);
        Ok(start..end)
    }

    pub fn finish(&mut self) -> Result<u64> {
        let final_size = self.base_offset + self.buffer.len() as u64;
        self.lifecycle.queue_fin(final_size)?;
        Ok(final_size)
    }

    pub fn pending_fresh_bytes(&self) -> u64 {
        let end = self.base_offset + self.buffer.len() as u64;
        end.saturating_sub(self.next_offset)
    }

    pub fn has_pending(&self) -> bool {
        !self.retransmit.is_empty()
            || self.pending_fresh_bytes() > 0
            || matches!(self.lifecycle.send, DirectionState::FinQueued { .. })
    }

    pub fn prepare(
        &mut self,
        maximum_payload: usize,
        fresh_credit: u64,
    ) -> Option<PreparedStreamFrame> {
        // A cancelled generation never packetizes again: neither retired
        // retransmit intervals nor fresh tail bytes may reach the wire.  This
        // is the commit boundary for the cancel-vs-packetize race: the cancel
        // transition is atomic and every later prepare observes the tombstone.
        if self.cancellation.is_some() {
            return None;
        }
        if maximum_payload == 0 {
            return None;
        }
        while let Some(range) = self.retransmit.pop_front() {
            let pieces = self.acked.difference(range.clone());
            if pieces.is_empty() {
                continue;
            }
            let piece = pieces[0].clone();
            let end = (piece.start + maximum_payload as u64).min(piece.end);
            if end < piece.end {
                self.retransmit.push_front(end..piece.end);
            }
            return Some(PreparedStreamFrame {
                frame: StreamFrame {
                    stream_id: self.id,
                    offset: piece.start,
                    fin: self.should_attach_fin(end),
                    data: self.bytes(piece.start..end).to_vec(),
                },
                fresh_bytes: 0,
                retransmission: true,
            });
        }

        let available = self.pending_fresh_bytes().min(fresh_credit);
        if available > 0 {
            let amount = available.min(maximum_payload as u64);
            let start = self.next_offset;
            let end = start + amount;
            self.next_offset = end;
            let fin = self.should_attach_fin(end);
            if fin {
                let _ = self.lifecycle.mark_fin_sent();
            }
            return Some(PreparedStreamFrame {
                frame: StreamFrame {
                    stream_id: self.id,
                    offset: start,
                    fin,
                    data: self.bytes(start..end).to_vec(),
                },
                fresh_bytes: amount,
                retransmission: false,
            });
        }

        if matches!(self.lifecycle.send, DirectionState::FinQueued { .. }) {
            let final_size = self.lifecycle.send.final_size().unwrap_or(self.next_offset);
            if final_size == self.next_offset {
                let _ = self.lifecycle.mark_fin_sent();
                return Some(PreparedStreamFrame {
                    frame: StreamFrame {
                        stream_id: self.id,
                        offset: final_size,
                        fin: true,
                        data: Vec::new(),
                    },
                    fresh_bytes: 0,
                    retransmission: false,
                });
            }
        }
        None
    }

    pub fn on_acked(&mut self, range: Range<u64>, fin: bool) -> Result<()> {
        if range.start < self.base_offset || range.end > self.base_offset + self.buffer.len() as u64
        {
            return Err(ProtocolError::InvalidRange {
                start: range.start,
                end: range.end,
            });
        }
        self.acked.insert(range)?;
        if fin {
            self.fin_acked = true;
            // A cancellation supersedes the FIN lifecycle: a FIN frame that was
            // already in flight when the cancel landed may be acknowledged
            // afterwards and must not drive the state out of Reset.
            if matches!(self.lifecycle.send, DirectionState::FinSent { .. }) {
                self.lifecycle.mark_fin_acked()?;
            }
        }
        self.compact_acked_prefix();
        Ok(())
    }

    pub fn on_lost(&mut self, range: Range<u64>, fin: bool) -> Result<()> {
        // Retired generation: packets already in flight at cancel time may be
        // declared lost later, but their intervals must never re-enter the
        // retransmit queue and produce another frame.
        if self.cancellation.is_some() {
            return Ok(());
        }
        if range.start > range.end || range.end > self.base_offset + self.buffer.len() as u64 {
            return Err(ProtocolError::InvalidRange {
                start: range.start,
                end: range.end,
            });
        }
        if range.end <= self.base_offset {
            return Ok(());
        }
        let relevant = range.start.max(self.base_offset)..range.end;
        for missing in self.acked.difference(relevant) {
            if !self.retransmit.iter().any(|queued| queued == &missing) {
                self.retransmit.push_back(missing);
            }
        }
        if fin && self.fin_acked {
            self.retransmit.retain(|range| !range.is_empty());
        }
        Ok(())
    }

    /// Atomically cancels the send direction and returns the traceable
    /// settlement.
    ///
    /// The transition is the single linearization point between cancellation
    /// and packetization: the bucket snapshot, buffer release, retransmit
    /// retirement and terminal state happen together.  A second call returns
    /// the original report unchanged (the first code and final size win).
    pub fn cancel(&mut self, code: u64) -> Result<SendCancelReport> {
        if let Some(report) = &self.cancellation {
            return Ok(report.clone());
        }

        // Snapshot every bucket before mutating anything so the receipt is a
        // consistent settlement statement.
        let written_end = self.base_offset + self.buffer.len() as u64;
        let final_size = self.next_offset;
        let queued_bytes = written_end.saturating_sub(final_size);
        let offset_used_bytes = final_size;
        let resident_framed_bytes = final_size.saturating_sub(self.base_offset);
        let retired_retransmit_bytes = self
            .retransmit
            .iter()
            .map(|range| range.end.saturating_sub(range.start))
            .sum();

        let report = SendCancelReport {
            stream_id: self.id,
            code,
            final_size,
            written_end,
            queued_bytes,
            offset_used_bytes,
            resident_framed_bytes,
            retired_retransmit_bytes,
        };

        // Unpacketized tail bytes are released immediately.  The kept prefix is
        // exactly the offset-used region `[base_offset, final_size)` whose
        // bytes continue to occupy the absolute flow quota.
        let keep = (final_size.saturating_sub(self.base_offset)) as usize;
        self.buffer.truncate(keep);
        self.buffer.shrink_to_fit();

        // Pending retransmit intervals retire: they are dropped and the
        // cancellation tombstone makes later loss reports inert.
        self.retransmit.clear();

        // The terminal state records the one reason/size the peer may observe.
        // Local cancellation may supersede a queued FIN whose intended size
        // included the now-released unframed tail.
        self.lifecycle.cancel_send(code, final_size);
        self.cancellation = Some(report.clone());
        Ok(report)
    }

    /// Legacy-compatible reset entry point: performs the same atomic
    /// cancellation and returns the advertised final size.
    pub fn reset(&mut self, code: u64) -> Result<u64> {
        Ok(self.cancel(code)?.final_size)
    }

    /// The settlement report from the first cancellation, if this send stream
    /// has been cancelled.
    pub fn cancellation_report(&self) -> Option<&SendCancelReport> {
        self.cancellation.as_ref()
    }

    /// Whether the send direction has entered the cancelled generation.
    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_some()
    }

    pub fn finished(&self) -> bool {
        self.lifecycle.send.terminal()
    }

    pub fn final_size(&self) -> Option<u64> {
        self.lifecycle.send.final_size()
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffer.len()
    }

    fn bytes(&self, range: Range<u64>) -> &[u8] {
        let start = (range.start - self.base_offset) as usize;
        let end = (range.end - self.base_offset) as usize;
        &self.buffer[start..end]
    }

    fn should_attach_fin(&self, end: u64) -> bool {
        matches!(
            self.lifecycle.send,
            DirectionState::FinQueued { final_size } if final_size == end
        ) || matches!(
            self.lifecycle.send,
            DirectionState::FinSent { final_size } if final_size == end
        )
    }

    fn compact_acked_prefix(&mut self) {
        let Some(first) = self.acked.ranges().first().cloned() else {
            return;
        };
        if first.start != self.base_offset {
            return;
        }
        let remove = (first.end - self.base_offset) as usize;
        self.buffer.drain(..remove);
        self.base_offset = first.end;
        self.acked.trim_before(self.base_offset);
        self.retransmit.retain(|range| range.end > self.base_offset);
        for range in &mut self.retransmit {
            range.start = range.start.max(self.base_offset);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_and_retransmitted_bytes_are_distinguished() {
        let mut stream = SendStream::new(1);
        stream.write(b"abcdefgh").unwrap();
        let first = stream.prepare(4, 4).unwrap();
        assert_eq!(first.fresh_bytes, 4);
        stream.on_lost(0..4, false).unwrap();
        let retry = stream.prepare(4, 0).unwrap();
        assert!(retry.retransmission);
        assert_eq!(retry.fresh_bytes, 0);
        assert_eq!(retry.frame.data, b"abcd");
    }

    #[test]
    fn acked_overlap_is_not_retransmitted() {
        let mut stream = SendStream::new(2);
        stream.write(b"abcdefgh").unwrap();
        let _ = stream.prepare(8, 8).unwrap();
        stream.on_acked(0..4, false).unwrap();
        stream.on_lost(0..8, false).unwrap();
        let retry = stream.prepare(8, 0).unwrap();
        assert_eq!(retry.frame.offset, 4);
        assert_eq!(retry.frame.data, b"efgh");
    }

    #[test]
    fn fin_can_travel_with_last_byte() {
        let mut stream = SendStream::new(3);
        stream.write(b"x").unwrap();
        stream.finish().unwrap();
        let frame = stream.prepare(8, 8).unwrap();
        assert!(frame.frame.fin);
        stream.on_acked(0..1, true).unwrap();
        assert!(stream.finished());
    }

    #[test]
    fn cancel_releases_queued_tail_and_keeps_offset_prefix() {
        let mut stream = SendStream::new(4);
        stream.write(&[b'a'; 20]).unwrap();
        let framed = stream.prepare(8, 8).unwrap();
        assert_eq!(framed.frame.offset, 0);
        assert_eq!(framed.fresh_bytes, 8);

        let report = stream.cancel(7).unwrap();
        assert_eq!(report.code, 7);
        assert_eq!(report.final_size, 8);
        assert_eq!(report.written_end, 20);
        assert_eq!(report.queued_bytes, 12);
        assert_eq!(report.offset_used_bytes, 8);
        assert_eq!(report.resident_framed_bytes, 8);
        assert_eq!(report.retired_retransmit_bytes, 0);
        // The unpacķeted tail is gone; the offset-used prefix remains buffered.
        assert_eq!(stream.buffered_bytes(), 8);
        assert!(stream.is_cancelled());
        assert!(matches!(stream.final_size(), Some(8)));
        // No further frame of any kind may be prepared.
        assert!(stream.prepare(8, 8).is_none());
        assert_eq!(stream.pending_fresh_bytes(), 0);
    }

    #[test]
    fn repeated_cancel_returns_identical_receipt_and_keeps_first_code() {
        let mut stream = SendStream::new(5);
        stream.write(b"abcdefgh").unwrap();
        let first = stream.cancel(11).unwrap();
        let second = stream.cancel(22).unwrap();
        let third = stream.cancel(11).unwrap();
        assert_eq!(first, second);
        assert_eq!(first, third);
        assert_eq!(first.code, 11);
        assert!(matches!(
            stream.lifecycle.send,
            DirectionState::Reset {
                code: 11,
                final_size: 0
            }
        ));
        assert_eq!(stream.cancellation_report(), Some(&first));
    }

    #[test]
    fn cancel_retires_pending_retransmit_ranges_and_loss_is_inert_afterwards() {
        let mut stream = SendStream::new(6);
        stream.write(b"abcdefgh").unwrap();
        let sent = stream.prepare(8, 8).unwrap();
        assert_eq!(sent.frame.data, b"abcdefgh");
        // The sent packet is declared lost: the interval re-enters the queue.
        stream.on_lost(0..8, false).unwrap();
        let retry = stream.prepare(8, 0).unwrap();
        assert!(retry.retransmission);
        // Pop the queue again to model a queued-but-unsent range at cancel time.
        stream.on_lost(0..8, false).unwrap();
        let report = stream.cancel(9).unwrap();
        assert_eq!(report.retired_retransmit_bytes, 8);
        assert!(stream.prepare(8, 0).is_none());
        // A late loss report for an in-flight generation must not resurrect.
        stream.on_lost(0..8, false).unwrap();
        assert!(stream.prepare(8, 0).is_none());
    }

    #[test]
    fn late_fin_ack_after_cancel_settles_without_leaving_reset() {
        let mut stream = SendStream::new(7);
        stream.write(b"x").unwrap();
        stream.finish().unwrap();
        let frame = stream.prepare(8, 8).unwrap();
        assert!(frame.frame.fin);
        // The FIN-bearing frame is still in flight when cancellation lands.
        let report = stream.cancel(42).unwrap();
        assert_eq!(report.final_size, 1);
        assert!(matches!(
            stream.lifecycle.send,
            DirectionState::Reset {
                code: 42,
                final_size: 1
            }
        ));
        // The late ACK settles the byte range and must not error on the
        // superseding Reset lifecycle.
        stream.on_acked(0..1, true).unwrap();
        assert!(matches!(
            stream.lifecycle.send,
            DirectionState::Reset {
                code: 42,
                final_size: 1
            }
        ));
        assert!(stream.prepare(8, 8).is_none());
    }

    #[test]
    fn cancel_supersedes_queued_fin_that_was_not_fully_flushed() {
        let mut stream = SendStream::new(8);
        stream.write(&[b'z'; 300]).unwrap();
        let intended = stream.finish().unwrap();
        assert_eq!(intended, 300);
        // Only the first segment consumed an offset before cancellation.
        let first = stream.prepare(72, 16_384).unwrap();
        assert_eq!(first.fresh_bytes, 72);
        assert!(!first.frame.fin);
        let report = stream.cancel(5).unwrap();
        // The advertised final size is the offset frontier, not the abandoned
        // FIN intent; the unframed remainder is the released queued bucket.
        assert_eq!(report.final_size, 72);
        assert_eq!(report.queued_bytes, 228);
        assert_eq!(report.offset_used_bytes, 72);
        assert!(matches!(
            stream.lifecycle.send,
            DirectionState::Reset {
                code: 5,
                final_size: 72
            }
        ));
        assert!(stream.prepare(72, 16_384).is_none());
    }
}
