//! What [`Stats::Sessions`](crate::Stats::Sessions) is answered with: the start of every DoIP,
//! UDS and SOME/IP message, in order.

use std::io;

use crate::{R, W, bad};

/// What a name in the user's profile is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Named {
    /// An ECU's or tester's logical address.
    Ecu,
    Service,
    /// `service << 16 | method`, as the next two.
    Method,
    Client,
    Eventgroup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    Doip,
    Uds,
    SomeIp,
    /// SOME/IP service discovery: what is after the SOME/IP header.
    Discovery,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    /// Sent the first time the number is seen.
    Name { what: Named, key: u32, name: String },
    /// An address and port, by a number of this run.
    End { id: u32, address: String, port: u16 },
    /// A packet (from 1); its messages follow.
    Packet {
        frame: u32,
        /// ns since 1970.
        at: i64,
        from: u32,
        to: u32,
    },
    Message {
        protocol: Protocol,
        /// How long all of it is.
        length: u32,
        start: Vec<u8>,
    },
    /// The times of the capture's first and last packets.
    Times { first: i64, last: i64 },
}

const NAMED: [Named; 5] = [
    Named::Ecu,
    Named::Service,
    Named::Method,
    Named::Client,
    Named::Eventgroup,
];
const PROTOCOLS: [Protocol; 4] = [
    Protocol::Doip,
    Protocol::Uds,
    Protocol::SomeIp,
    Protocol::Discovery,
];

impl Part {
    pub(crate) fn encode(&self, w: &mut W) {
        match self {
            Part::Name { what, key, name } => w.u8(0).u8(*what as u8).u32(*key).str(name),
            Part::End { id, address, port } => w.u8(1).u32(*id).str(address).u16(*port),
            Part::Packet {
                frame,
                at,
                from,
                to,
            } => w.u8(2).u32(*frame).u64(*at as u64).u32(*from).u32(*to),
            Part::Message {
                protocol,
                length,
                start,
            } => w.u8(3).u8(*protocol as u8).u32(*length).bytes(start),
            Part::Times { first, last } => w.u8(4).u64(*first as u64).u64(*last as u64),
        };
    }

    pub(crate) fn decode(c: &mut R) -> io::Result<Self> {
        Ok(match c.u8()? {
            0 => Part::Name {
                what: {
                    let k = c.u8()?;
                    let known = NAMED.get(k as usize);
                    *known.ok_or_else(|| bad(format!("unknown name {k}")))?
                },
                key: c.u32()?,
                name: c.str()?,
            },
            1 => Part::End {
                id: c.u32()?,
                address: c.str()?,
                port: c.u16()?,
            },
            2 => Part::Packet {
                frame: c.u32()?,
                at: c.u64()? as i64,
                from: c.u32()?,
                to: c.u32()?,
            },
            3 => Part::Message {
                protocol: {
                    let k = c.u8()?;
                    let known = PROTOCOLS.get(k as usize);
                    *known.ok_or_else(|| bad(format!("unknown protocol {k}")))?
                },
                length: c.u32()?,
                start: c.bytes()?.to_vec(),
            },
            4 => Part::Times {
                first: c.u64()? as i64,
                last: c.u64()? as i64,
            },
            k => return Err(bad(format!("unknown part {k}"))),
        })
    }
}
