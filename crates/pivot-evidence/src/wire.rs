//! Bounded typed JSON Lines used by the worker and host.

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{self, BufRead, Write};

/// Current protocol version.
pub const VERSION: u8 = 1;
/// Maximum wire line length including LF.
pub const MAX_FRAME_BYTES: usize = 4096;
/// Byte length of a backup digest.
pub const DIGEST_BYTES: usize = 32;
/// Number of trials including rows skipped by the model.
pub const TRIALS_PER_RUN: usize = pivot_core::types::SLOTS * pivot_core::types::ROWS_PER_SLOT;

/// Fixed start actions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Confirm the isolation conditions.
    Doctor,
    /// Execute the fixed schedule.
    Run,
}

// Using this attribute on nullable fields distinguishes a required null from a missing key.
fn nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

/// Frame kind in the v1 wire representation.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Ready,
    Start,
    Trial,
    End,
    Step,
    Decision,
    Batch,
    Observed,
    Finish,
    Done,
}

/// One requested control frame.
#[allow(missing_docs)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    #[serde(rename = "type")]
    pub kind: Kind,
    pub v: u8,
    pub action: Action,
    pub run: String,
}

/// Readiness frame.
#[allow(missing_docs)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    #[serde(rename = "type")]
    pub kind: Kind,
    pub v: u8,
    pub guards: bool,
}

/// Final worker frame.
#[allow(missing_docs)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct End {
    #[serde(rename = "type")]
    pub kind: Kind,
    pub v: u8,
    pub run: String,
    pub rows: usize,
    pub children_ok: bool,
}

/// An emitted audit record with the collector's timestamp attached.
#[allow(missing_docs)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    pub layer: String,
    pub result: String,
    #[serde(deserialize_with = "nullable")]
    pub reason: Option<String>,
    pub emit_ns: u64,
    pub seen_ns: u64,
}

/// Observation emitted by the role that performed a policy decision.
#[allow(missing_docs)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Emitted {
    pub layer: String,
    pub result: String,
    #[serde(deserialize_with = "nullable")]
    pub reason: Option<String>,
    pub emit_ns: u64,
}

/// Internal messages between one worker and its supervisor.
#[allow(missing_docs)]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChildFrame {
    Ready {
        v: u8,
        guards: bool,
    },
    Start {
        v: u8,
        action: Action,
        run: String,
    },
    Step {
        slot: u16,
        row: u8,
    },
    Decision {
        slot: u16,
        row: u8,
        out: String,
        #[serde(deserialize_with = "nullable")]
        reason: Option<String>,
        receipt: bool,
        #[serde(deserialize_with = "nullable")]
        backup: Option<Backup>,
        emitted: Vec<Emitted>,
    },
    Batch {
        slot: u16,
        row: u8,
        emitted: Vec<Emitted>,
    },
    Observed {
        slot: u16,
        row: u8,
        audit: Vec<Audit>,
    },
    Finish {},
    Done {
        ok: bool,
    },
}

/// Evidence for one synthetic object version.
#[allow(missing_docs)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Object {
    pub key: String,
    pub version: String,
    pub len: u8,
    pub sha256: String,
}

/// Measured views of a storage trial.
#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    pub before: Vec<Object>,
    pub head: Vec<Object>,
    pub available: Vec<Object>,
    pub restored: Vec<Object>,
}

/// A complete line of the supervisor's trial stream.
#[allow(missing_docs)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trial {
    #[serde(rename = "type")]
    pub kind: Kind,
    pub v: u8,
    pub run: String,
    pub slot: u16,
    pub mask: u8,
    pub row: u8,
    pub lane: String,
    pub scenario: String,
    pub resource: String,
    pub op: String,
    #[serde(deserialize_with = "nullable")]
    pub parent: Option<u8>,
    pub out: String,
    #[serde(deserialize_with = "nullable")]
    pub reason: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub stop: Option<String>,
    pub receipt: bool,
    #[serde(deserialize_with = "nullable")]
    pub start_ns: Option<u64>,
    pub audit: Vec<Audit>,
    #[serde(deserialize_with = "nullable")]
    pub backup: Option<Backup>,
}

/// Whether a canonical string consists of a prescribed number of lowercase hex digits.
pub fn is_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Encode fixed-format bytes as lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    let digits = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        result.push(char::from(digits[usize::from(b >> 4)]));
        result.push(char::from(digits[usize::from(b & 15)]));
    }
    result
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Read exactly one bounded LF-terminated typed frame. Clean EOF is distinct from truncation.
pub fn read_frame<T: DeserializeOwned>(reader: &mut impl BufRead) -> io::Result<Option<T>> {
    let mut bytes = [0u8; MAX_FRAME_BYTES];
    let mut len = 0;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return if len == 0 {
                Ok(None)
            } else {
                Err(invalid("partial_frame"))
            };
        }
        let lf = buf.iter().position(|&b| b == b'\n');
        let n = lf.map_or(buf.len(), |i| i + 1);
        let end = len + n;
        if end > bytes.len() {
            return Err(invalid("frame_too_large"));
        }
        bytes[len..end].copy_from_slice(&buf[..n]);
        reader.consume(n);
        len = end;
        if lf.is_some() {
            return decode(&bytes[..len - 1]).map(Some);
        }
        if len == bytes.len() {
            return Err(invalid("frame_too_large"));
        }
    }
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    if bytes.first() != Some(&b'{') || bytes.last() != Some(&b'}') {
        return Err(invalid("invalid_frame"));
    }
    let (mut depth, mut quoted) = (0i8, false);
    for &b in bytes {
        match b {
            b'"' => quoted = !quoted,
            b'{' | b'[' if !quoted => {
                depth += 1;
                if depth > 8 {
                    return Err(invalid("frame_depth"));
                }
            }
            b'}' | b']' if !quoted => {
                depth -= 1;
                if depth < 0 {
                    return Err(invalid("frame_depth"));
                }
            }
            b'\\' => return Err(invalid("escaped_wire_string")),
            b'\t' if !quoted => {}
            0x20..=0x7e => {}
            _ => return Err(invalid("invalid_wire_character")),
        }
    }
    serde_json::from_slice(bytes).map_err(|_| invalid("invalid_schema"))
}

/// Serialize a bounded frame with a single LF.
pub fn write_frame(out: &mut impl Write, frame: &impl Serialize) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(frame)?;
    if bytes.len() >= MAX_FRAME_BYTES {
        return Err(invalid("frame_too_large"));
    }
    bytes.push(b'\n');
    out.write_all(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor};

    #[test]
    fn finish_accepts_only_its_type() -> io::Result<()> {
        let mut line = Vec::new();
        write_frame(&mut line, &ChildFrame::Finish {})?;
        assert_eq!(line, b"{\"type\":\"finish\"}\n");
        assert!(matches!(
            read_frame::<ChildFrame>(&mut line.as_slice())?,
            Some(ChildFrame::Finish {})
        ));
        for mut invalid in [
            b"{\"type\":\"finish\",\"ok\":true}\n".as_slice(),
            b"{\"row\":0,\"type\":\"finish\"}\n",
            b"{\"type\":\"finish\",\"type\":\"finish\"}\n",
        ] {
            assert!(read_frame::<ChildFrame>(&mut invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn framing_rejects_truncation_duplicates_and_overflow() -> io::Result<()> {
        let ready = Ready {
            kind: Kind::Ready,
            v: 1,
            guards: true,
        };
        let mut line = Vec::new();
        write_frame(&mut line, &ready)?;
        for capacity in 1..=line.len() {
            let mut input = BufReader::with_capacity(capacity, Cursor::new(&line));
            assert_eq!(read_frame::<Ready>(&mut input)?, Some(ready.clone()));
            assert!(read_frame::<Ready>(&mut input)?.is_none());
        }
        let mut long = line[..line.len() - 2].to_vec();
        long.resize(MAX_FRAME_BYTES - 2, b' ');
        long.extend_from_slice(b"}\n");
        assert_eq!(read_frame::<Ready>(&mut long.as_slice())?, Some(ready));
        long.insert(long.len() - 2, b' ');
        for mut bytes in [
            long.as_slice(),
            &line[..line.len() - 1],
            b"{\"type\":\"ready\",\"v\":1,\"v\":1,\"guards\":true}\n",
            b"{\"type\":\"ready\",\"v\":1.0,\"guards\":true}\n",
            b"{\"v\":1,\"other\":true}\n",
            b"{\"type\":\"ready\",\"v\":1,\"guards\":true}\r\n",
            b"{}{}\n",
        ] {
            assert!(read_frame::<Ready>(&mut bytes).is_err());
        }
        Ok(())
    }
}
