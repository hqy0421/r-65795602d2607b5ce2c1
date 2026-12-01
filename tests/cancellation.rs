//! End-to-end coverage for traceable local stream cancellation (S11):
//! settlement receipts, idempotent repeated cancellation, single peer-visible
//! reset, retirement of pending retransmit intervals, and cancel/packetize
//! atomicity at the public Connection boundary.

use std::collections::{BTreeSet, VecDeque};
use streambraid::codec::{Frame, Packet, StreamFrame};
use streambraid::session::{Connection, SessionConfig};
use streambraid::ProtocolError;

/// Deterministic in-memory link between two connections.  Datagrams are queued
/// per direction and delivered one per drive step; selected left packet numbers
/// are discarded after being recorded (they still count as sent for loss).
struct Link {
    l2r: VecDeque<Vec<u8>>,
    r2l: VecDeque<Vec<u8>>,
    left_sent: Vec<Vec<u8>>,
    right_sent: Vec<Vec<u8>>,
    drop_left: BTreeSet<u64>,
    now: u64,
}

impl Link {
    fn new() -> Self {
        Self {
            l2r: VecDeque::new(),
            r2l: VecDeque::new(),
            left_sent: Vec::new(),
            right_sent: Vec::new(),
            drop_left: BTreeSet::new(),
            now: 0,
        }
    }

    fn step(&mut self, left: &mut Connection, right: &mut Connection) -> streambraid::Result<()> {
        let now = self.now;
        if let Some(datagram) = left.poll_transmit(now)? {
            let packet_number = Packet::decode(&datagram)?.header.packet_number;
            self.left_sent.push(datagram.clone());
            if !self.drop_left.contains(&packet_number) {
                self.l2r.push_back(datagram);
            }
        }
        if let Some(datagram) = right.poll_transmit(now + 1_000)? {
            self.right_sent.push(datagram.clone());
            self.r2l.push_back(datagram);
        }
        if let Some(datagram) = self.l2r.pop_front() {
            right.receive_datagram(&datagram, now + 2_000)?;
        }
        if let Some(datagram) = self.r2l.pop_front() {
            left.receive_datagram(&datagram, now + 3_000)?;
        }
        self.now += 100_000;
        Ok(())
    }

    fn run(
        &mut self,
        left: &mut Connection,
        right: &mut Connection,
        steps: usize,
    ) -> streambraid::Result<()> {
        for _ in 0..steps {
            self.step(left, right)?;
        }
        Ok(())
    }
}

fn reset_tuples(datagrams: &[Vec<u8>], stream_id: u64) -> Vec<(u64, u64, u64)> {
    datagrams
        .iter()
        .flat_map(|datagram| Packet::decode(datagram).unwrap().frames)
        .filter_map(|frame| match frame {
            Frame::ResetStream {
                stream_id: id,
                code,
                final_size,
            } if id == stream_id => Some((id, code, final_size)),
            _ => None,
        })
        .collect()
}

fn reset_events(
    events: Vec<streambraid::session::ConnectionEvent>,
    stream_id: u64,
) -> Vec<(u64, u64)> {
    events
        .into_iter()
        .filter_map(|event| match event {
            streambraid::session::ConnectionEvent::StreamReset {
                stream_id: id,
                code,
                final_size,
            } if id == stream_id => Some((code, final_size)),
            _ => None,
        })
        .collect()
}

fn left_stream_frames(datagrams: &[Vec<u8>], stream_id: u64) -> Vec<(u64, usize, bool)> {
    datagrams
        .iter()
        .flat_map(|datagram| Packet::decode(datagram).unwrap().frames)
        .filter_map(|frame| match frame {
            Frame::Stream(StreamFrame {
                stream_id: id,
                offset,
                data,
                fin,
            }) if id == stream_id => Some((offset, data.len(), fin)),
            _ => None,
        })
        .collect()
}

#[test]
fn queued_only_cancel_receipt_releases_buffer_and_peer_sees_one_reset() {
    let mut left = Connection::new(101, SessionConfig::default());
    let mut right = Connection::new(101, SessionConfig::default());
    let id = left.open_stream().unwrap();
    left.write_stream(id, b"queued-bytes!").unwrap(); // 13 bytes, never polled

    let receipt = left.cancel_stream(id, 7).unwrap();
    assert_eq!(receipt.stream_id, id);
    assert_eq!(receipt.code, 7);
    assert_eq!(receipt.final_size, 0);
    assert_eq!(receipt.queued_bytes_released, 13);
    assert_eq!(receipt.queued_bytes, 13);
    assert_eq!(receipt.pending_bytes, 13);
    assert_eq!(receipt.offset_bytes_held, 0);
    assert_eq!(receipt.framed_bytes, 0);
    assert_eq!(receipt.packetized_bytes, 0);
    assert_eq!(receipt.in_flight_bytes, 0);
    assert_eq!(receipt.retransmit_bytes_retired, 0);
    assert_eq!(receipt.retransmit_bytes, 0);
    assert_eq!(receipt.connection_committed, 0);
    assert_eq!(receipt.stream_committed, 0);
    assert_eq!(receipt.written_bytes(), 13);
    assert!(receipt.released_queued_buffers());

    // Repeated cancellation with a different reason replays the same receipt
    // and never moves credit.
    let replay = left.cancel_stream(id, 99).unwrap();
    assert_eq!(replay, receipt);
    assert_eq!(left.cancellation_receipt(id), Some(&receipt));
    assert_eq!(left.cancellation_receipts().len(), 1);
    assert_eq!(left.connection_send_committed(), 0);
    assert_eq!(left.stream_send_committed(id), 0);

    let mut link = Link::new();
    link.run(&mut left, &mut right, 20).unwrap();

    // The cancelled stream never emits a data frame; exactly one reset tuple
    // (first code and final size) reaches the wire.
    assert!(left_stream_frames(&link.left_sent, id).is_empty());
    assert_eq!(reset_tuples(&link.left_sent, id), vec![(id, 7, 0)]);

    // The peer observes exactly one terminal reset with the first reason.
    assert_eq!(reset_events(right.drain_events(), id), vec![(7, 0)]);
    assert!(matches!(
        right.read_stream(id, 100),
        Err(ProtocolError::StreamReset { stream_id: got, code: 7 }) if got == id
    ));
}

#[test]
fn partial_pipeline_receipt_reconciles_queued_framed_and_in_flight() {
    let mut config = SessionConfig::default();
    config.maximum_datagram_size = 256; // packetizer payload cap = 128
    let mut left = Connection::new(202, config.clone());
    let mut right = Connection::new(202, config);
    let id = left.open_stream().unwrap();
    left.write_stream(id, &[0x5a; 400]).unwrap();

    // One drive step submits exactly one fresh 128-byte frame (packet 0 also
    // carries the OpenStream control).
    let mut link = Link::new();
    link.step(&mut left, &mut right).unwrap();
    assert_eq!(link.left_sent.len(), 1);
    let first_packet = Packet::decode(&link.left_sent[0]).unwrap();
    let first_data = first_packet
        .frames
        .iter()
        .find_map(|frame| match frame {
            Frame::Stream(stream) => Some(stream),
            _ => None,
        })
        .expect("first packet carries a stream frame");
    assert_eq!(first_data.offset, 0);
    assert_eq!(first_data.data.len(), 128);
    assert!(!first_data.fin);

    let receipt = left.cancel_stream(id, 11).unwrap();
    assert_eq!(receipt.final_size, 128);
    assert_eq!(receipt.offset_bytes_held, 128);
    assert_eq!(receipt.framed_bytes, 128);
    assert_eq!(receipt.queued_bytes_released, 272);
    assert_eq!(receipt.queued_bytes, 272);
    assert_eq!(receipt.in_flight_bytes, 128);
    assert_eq!(receipt.retransmit_bytes_retired, 0);
    assert_eq!(receipt.connection_committed, 128);
    assert_eq!(receipt.stream_committed, 128);
    assert_eq!(receipt.written_bytes(), 400);

    // Cancellation must not refund the absolute quota.
    assert_eq!(left.connection_send_committed(), 128);
    assert_eq!(left.stream_send_committed(id), 128);
    let replay = left.cancel_stream(id, 12).unwrap();
    assert_eq!(replay, receipt);
    assert_eq!(left.connection_send_committed(), 128);

    // Drain acknowledgements and the reset. The pre-cancel in-flight frame is
    // ACKed through the cancelled generation without error.
    link.run(&mut left, &mut right, 30).unwrap();

    // The only data frame ever sent for the stream is the pre-cancel chunk.
    assert_eq!(
        left_stream_frames(&link.left_sent, id),
        vec![(0, 128, false)]
    );
    assert_eq!(reset_tuples(&link.left_sent, id), vec![(id, 11, 128)]);
    assert_eq!(reset_events(right.drain_events(), id), vec![(11, 128)]);
    assert!(matches!(
        right.read_stream(id, 4096),
        Err(ProtocolError::StreamReset { code: 11, .. })
    ));
}

#[test]
fn duplicate_reset_frames_are_idempotent_at_receiver_and_keep_credit() {
    // A connection receive window exactly at the reset final size: a second
    // authorization (the pre-fix double-accounting) would overflow it.
    let mut config = SessionConfig::default();
    config.connection_receive_window = 100;
    let mut right = Connection::new(303, config);

    let reset_same = Packet::new(
        303,
        0,
        vec![Frame::ResetStream {
            stream_id: 3,
            code: 42,
            final_size: 100,
        }],
    )
    .encode()
    .unwrap();
    let reset_retransmitted = Packet::new(
        303,
        1,
        vec![Frame::ResetStream {
            stream_id: 3,
            code: 42,
            final_size: 100,
        }],
    )
    .encode()
    .unwrap();
    // A conflicting duplicate with a different reason must not win.
    let reset_conflicting = Packet::new(
        303,
        2,
        vec![Frame::ResetStream {
            stream_id: 3,
            code: 99,
            final_size: 100,
        }],
    )
    .encode()
    .unwrap();

    right.receive_datagram(&reset_same, 0).unwrap();
    right.receive_datagram(&reset_retransmitted, 10).unwrap();
    right.receive_datagram(&reset_conflicting, 20).unwrap();

    assert_eq!(reset_events(right.drain_events(), 3), vec![(42, 100)]);

    // Late data for the reset direction is discarded and counted, not fatal.
    let late_data = Packet::new(
        303,
        3,
        vec![Frame::Stream(StreamFrame {
            stream_id: 3,
            offset: 0,
            fin: false,
            data: b"late".to_vec(),
        })],
    )
    .encode()
    .unwrap();
    right.receive_datagram(&late_data, 30).unwrap();
    assert_eq!(right.stats().cancelled_stream_bytes_discarded, 4);

    assert!(matches!(
        right.read_stream(3, 64),
        Err(ProtocolError::StreamReset { code: 42, .. })
    ));
}

#[test]
fn cancel_after_loss_retires_retransmit_and_silences_the_stream() {
    let mut config = SessionConfig::default();
    config.maximum_datagram_size = 256; // 128-byte payload frames
    let mut left = Connection::new(404, config.clone());
    let mut right = Connection::new(404, config);
    let id = left.open_stream().unwrap();
    left.write_stream(id, &[0x7b; 400]).unwrap();
    left.finish_stream(id).unwrap();

    let mut link = Link::new();
    // Packet 1 carries the 128..256 interval and is deliberately dropped.
    link.drop_left.insert(1);

    // Drive until loss recovery declares packet 1 lost and requeues 128..256.
    let mut receipt = None;
    for _ in 0..120 {
        link.step(&mut left, &mut right).unwrap();
        if left.stats().packets_lost >= 1 {
            receipt = Some(left.cancel_stream(id, 13).unwrap());
            break;
        }
    }
    let receipt = receipt.expect("dropped packet was declared lost");
    assert_eq!(receipt.code, 13);
    assert_eq!(receipt.final_size, 400);
    assert_eq!(receipt.queued_bytes_released, 0);
    assert_eq!(receipt.offset_bytes_held, 400);
    // The exact lost interval was sitting in the retransmit queue and is retired.
    assert_eq!(receipt.retransmit_bytes_retired, 128);
    assert_eq!(receipt.stream_committed, 400);
    let sent_at_cancel = link.left_sent.len();

    // Keep driving: late ACKs, loss scans, probes and reset repair all run.
    link.run(&mut left, &mut right, 200).unwrap();

    // Nothing after the cancel point may carry a data frame for this stream;
    // the retired 128..256 interval must never be retransmitted.
    let post_cancel = &link.left_sent[sent_at_cancel..];
    assert!(
        left_stream_frames(post_cancel, id).is_empty(),
        "cancelled stream emitted frames after cancellation"
    );
    assert_eq!(reset_tuples(&link.left_sent, id), vec![(id, 13, 400)]);

    // The peer got the data intervals that arrived before the reset, but the
    // single terminal observation is the cancellation size/reason.
    assert_eq!(reset_events(right.drain_events(), id), vec![(13, 400)]);
    assert!(matches!(
        right.read_stream(id, 4096),
        Err(ProtocolError::StreamReset { code: 13, .. })
    ));
}

#[test]
fn peer_stop_sending_triggers_same_idempotent_cancellation() {
    let mut left = Connection::new(505, SessionConfig::default());
    // The peer asks left to stop sending on stream 5 before any data exists.
    let stop = Packet::new(
        505,
        0,
        vec![Frame::StopSending {
            stream_id: 5,
            code: 21,
        }],
    )
    .encode()
    .unwrap();
    left.receive_datagram(&stop, 0).unwrap();

    let receipt = left
        .cancellation_receipt(5)
        .expect("stop-sending cancels")
        .clone();
    assert_eq!(receipt.code, 21);
    assert_eq!(receipt.final_size, 0);

    // An explicit local cancel afterwards is a replay with the first reason.
    let replay = left.cancel_stream(5, 77).unwrap();
    assert_eq!(replay, receipt);

    let datagram = left.poll_transmit(10).unwrap().expect("reset packet");
    let packet = Packet::decode(&datagram).unwrap();
    assert!(packet.frames.iter().any(|frame| matches!(
        frame,
        Frame::ResetStream {
            stream_id: 5,
            code: 21,
            final_size: 0
        }
    )));
    // Polling again produces no duplicate reset for the same generation.
    assert!(left.poll_transmit(20).unwrap().is_none());
}

#[test]
fn interleaved_cancels_and_polls_never_break_invariants() {
    // Deterministic LCG-driven churn across several streams: writes, polls and
    // cancellations are interleaved at the public boundary.  Every operation
    // must stay Ok and every cancelled stream must end with one stable receipt.
    let mut config = SessionConfig::default();
    config.maximum_datagram_size = 300; // small frames, many segments
    let mut left = Connection::new(606, config.clone());
    let mut right = Connection::new(606, config);
    let streams: Vec<u64> = (0..4).map(|_| left.open_stream().unwrap()).collect();

    let mut link = Link::new();
    link.drop_left = [2u64, 5, 9].into_iter().collect();
    let mut lcg = 0x1234_5678_u64;
    let mut cancelled = Vec::new();

    for step in 0..120 {
        lcg = lcg.wrapping_mul(6_364_136_245).wrapping_add(1);
        let choice = (lcg >> 32) as usize;
        let id = streams[choice % streams.len()];
        match choice % 5 {
            0 | 1 => {
                // A cancelled send direction rejects further writes with
                // StreamClosed; model that by skipping retired streams.
                if !cancelled.contains(&id) {
                    let size = 1 + (choice % 200);
                    left.write_stream(id, &vec![(step & 0xff) as u8; size])
                        .unwrap();
                }
            }
            2 => {
                if !cancelled.contains(&id) && choice % 3 == 0 {
                    let receipt = left.cancel_stream(id, 100 + id).unwrap();
                    assert_eq!(receipt.stream_id, id);
                    cancelled.push(id);
                }
            }
            _ => {}
        }
        link.step(&mut left, &mut right).unwrap();
    }

    // Let acknowledgements and loss repair settle (cancelled streams must stay
    // silent; non-cancelled streams simply finish what they can).
    link.run(&mut left, &mut right, 120).unwrap();

    // Drain the peer's event stream once, then check each cancelled stream.
    let peer_events = right.drain_events();
    for &id in &cancelled {
        let receipt = left.cancellation_receipt(id).unwrap().clone();
        // Repeat cancellation is stable.
        assert_eq!(left.cancel_stream(id, 999).unwrap(), receipt);
        let resets_on_wire = reset_tuples(&link.left_sent, id);
        assert!(
            resets_on_wire.iter().all(|(got_id, code, size)| {
                *got_id == id && *code == receipt.code && *size == receipt.final_size
            }),
            "reset frames must use the first reason/size: {resets_on_wire:?}"
        );
        assert_eq!(
            reset_events(peer_events.clone(), id),
            vec![(receipt.code, receipt.final_size)]
        );
    }
}
