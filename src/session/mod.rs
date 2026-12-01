mod cancel;
mod capture;
mod config;
mod connection;
mod driver;
mod event;

pub use cancel::CancelReceipt;
pub use capture::{CaptureDirection, CaptureReader, CaptureRecord, CaptureWriter};
pub use config::SessionConfig;
pub use connection::{Connection, ConnectionState, ConnectionStats, StreamRead};
pub use driver::{run_udp_client, run_udp_server, UdpScenario, UdpScenarioResult};
pub use event::ConnectionEvent;

/// Naming aliases for the traceable cancellation receipt.  The canonical type
/// is [`CancelReceipt`]; the aliases keep callers that prefer the lifecycle
/// vocabulary (`StreamCancellation`, `CancellationReceipt`, `ResetReceipt`,
/// `CancelReport`) working with the same stable record.
pub type StreamCancellation = CancelReceipt;
pub type CancellationReceipt = CancelReceipt;
pub type ResetReceipt = CancelReceipt;
pub type CancelReport = CancelReceipt;
pub type StreamResetReceipt = CancelReceipt;
