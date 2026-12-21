//! Wire-level messages from dumpcap's `-Z` sync pipe that drive live tail wakes.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncPipeMessage {
    File(String),
    PacketCount(u64),
    ErrorMsg {
        primary: String,
        secondary: Option<String>,
        is_npcap_admin_only: bool,
    },
    BadFilter {
        interface_index: Option<u32>,
        message: String,
    },
    Drops {
        count: u64,
        interface: Option<String>,
    },
    ExecFailed(String),
    WarningMsg {
        primary: String,
        secondary: Option<String>,
    },
    LogMsg(String),
    Success(String),
    Quit,
    Other {
        indicator: u8,
        payload: Vec<u8>,
    },
}

