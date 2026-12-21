//! Packetide live capture: hardened `dumpcap` control plus re-exports of the live ring tailer.

pub mod dumpcap;

pub use packetide_core::pcapng::LiveRingTailer;
