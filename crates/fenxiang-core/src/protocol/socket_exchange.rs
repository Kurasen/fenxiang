use crate::auth::AuthKeyBundle;
use crate::protocol::ccmp::{
    decode_control_frame, encode_control_frame, encode_ea, encode_frame, CcmpControlFrame,
    CcmpFrame, MAX_EA,
};
use crate::protocol::control_crypto::{
    decode_records, decrypt_control_payload, encode_mode_one_control, encode_mode_two_control,
    join_frames,
};
use crate::protocol::{ProtocolError, ProtocolResult};
use rand::rngs::OsRng;
use rand::RngCore;

const HEADER: i32 = 4;
const MAX_TAG: usize = 64;
pub const EA1_CANDIDATE_UNVERIFIED: i32 = 1;

const DTCP_CMD: &[u8] = b"DTCP:Cmd";
const DTCP_DATA: &[u8] = b"DTCP:Data";
const CAPTURED_PHONE_TAIL: &[u8] = &[0x81, 0x81, 0x81, 0x82];
const INITIATOR_TAIL: &[u8] = &[0x81];

fn default_sender8() -> Vec<u8> {
    let mut buf = vec![0u8; 8];
    OsRng.fill_bytes(&mut buf);
    buf
}

fn default_seed16() -> Vec<u8> {
    let mut buf = vec![0u8; 16];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Strict initiator-side header-4 kind-3 business-socket codec.
pub struct SocketRequestExchange {
    keys: AuthKeyBundle,
    ea1: i32,
    sender8_factory: Box<dyn Fn() -> Vec<u8>>,
    context32: Option<Vec<u8>>,
    phase: String,
    tag: Option<Vec<u8>>,
}

impl SocketRequestExchange {
    pub fn new(keys: AuthKeyBundle) -> Self {
        Self {
            keys,
            ea1: EA1_CANDIDATE_UNVERIFIED,
            sender8_factory: Box::new(default_sender8),
            context32: None,
            phase: "idle".to_string(),
            tag: None,
        }
    }

    pub fn with_options(
        keys: AuthKeyBundle,
        ea1: i32,
        sender8_factory: Option<Box<dyn Fn() -> Vec<u8>>>,
        context32: Option<Vec<u8>>,
    ) -> ProtocolResult<Self> {
        if !(0..=MAX_EA).contains(&ea1) {
            return Err(ProtocolError::argument(
                "Socket request EA1 candidate must be an integer in 0..0x0fffffff",
                "ea1",
            ));
        }
        if let Some(ref ctx) = context32 {
            if ctx.len() != 32 {
                return Err(ProtocolError::argument(
                    "context32 must contain 32 bytes",
                    "context32",
                ));
            }
        }
        Ok(Self {
            keys,
            ea1,
            sender8_factory: sender8_factory.unwrap_or_else(|| Box::new(default_sender8)),
            context32,
            phase: "idle".to_string(),
            tag: None,
        })
    }

    pub fn phase(&self) -> &str {
        &self.phase
    }

    pub fn authenticated(&self) -> bool {
        false
    }

    pub fn identity_bound(&self) -> bool {
        false
    }

    pub fn paired(&self) -> bool {
        false
    }

    /// Encodes one request; one exchange instance serves one tag.
    pub fn build_request(&mut self, tag: &[u8], mode: &str) -> ProtocolResult<Vec<u8>> {
        if self.phase != "idle" {
            return Err(ProtocolError::unsupported(
                "Socket exchange already started; use a new exchange per tag",
            ));
        }
        check_tag(tag)?;
        if mode != "plaintext" && mode != "mode1" {
            return Err(ProtocolError::argument(
                "Unsupported socket request mode",
                "mode",
            ));
        }

        let body = build_request_body(self.ea1, tag)?;
        let plain = encode_frame(&CcmpFrame::new(3, body))?;
        let wire = if mode == "plaintext" {
            encode_control_frame(&CcmpControlFrame::new(
                HEADER,
                CcmpFrame::new(0, Vec::<u8>::new()),
                plain,
            ))?
        } else {
            let sender8 = self.next_sender8()?;
            encode_mode_one_control(&plain, &self.keys, &sender8, HEADER)?
        };

        self.tag = Some(tag.to_vec());
        self.phase = "await_ack".to_string();
        Ok(wire)
    }

    /// Consumes the captured plaintext result2 acknowledgment.
    pub fn consume_ack(&mut self, packet: &[u8]) -> ProtocolResult<SocketAck> {
        let result = (|| -> ProtocolResult<SocketAck> {
            self.require_phase("await_ack", "Socket result2")?;
            let result = self.parse_result(packet, 2)?;
            if result.second != 0 || result.third != 0 || result.flag != 0 || result.sixth != 0 {
                return Err(ProtocolError::unsupported(
                    "Intermediate socket acknowledgment fields are not the captured zeros",
                ));
            }

            self.phase = "await_ready".to_string();
            Ok(SocketAck {
                result_code: 2,
                protocol: result.protocol,
                tag: result.tag,
            })
        })();

        if result.is_err() {
            self.phase = "failed".to_string();
        }
        result
    }

    /// Consumes result0. When a Mode-2 context is configured, the direct
    /// Mode-2 result0 is accepted from `await_ack` as well.
    pub fn consume_ready(&mut self, packet: &[u8]) -> ProtocolResult<SocketReady> {
        let result = (|| -> ProtocolResult<SocketReady> {
            if self.phase == "failed" {
                return Err(ProtocolError::unsupported(
                    "Socket exchange already failed; use a new exchange",
                ));
            }
            if self.context32.is_none() {
                self.require_phase("await_ready", "Socket result0")?;
            } else if self.phase != "await_ack" && self.phase != "await_ready" {
                return Err(ProtocolError::unsupported(format!(
                    "Socket result0 is not allowed in socket exchange phase {}",
                    self.phase
                )));
            }

            let result = self.parse_result(packet, 0)?;
            if result.tail.is_none() {
                if !(1..=65535).contains(&result.second) {
                    return Err(ProtocolError::unsupported(
                        "Socket result0 port must be 1..65535",
                    ));
                }
                if result.third != 0 || result.flag != 1 || result.sixth != 0 {
                    return Err(ProtocolError::unsupported(
                        "Socket result0 fields are not the captured shape",
                    ));
                }
            }

            self.phase = "ready".to_string();
            Ok(SocketReady {
                result_code: 0,
                protocol: result.protocol,
                tag: result.tag,
                port: result.second,
            })
        })();

        if result.is_err() {
            self.phase = "failed".to_string();
        }
        result
    }

    fn parse_result(&self, packet: &[u8], expected_code: i32) -> ProtocolResult<ResultFields> {
        if self.tag.is_none() {
            return Err(ProtocolError::unsupported(
                "No socket request tag was recorded",
            ));
        }

        let frame = decode_control_frame(packet)?;
        if frame.header != HEADER {
            return Err(ProtocolError::unsupported(
                "Socket result must use the captured header-4 envelope",
            ));
        }

        if self.context32.is_some() && frame.metadata.kind == 2 {
            return self.parse_mode_two_result(&frame, expected_code);
        }

        if frame.metadata.kind != 0 || !frame.metadata.body.is_empty() {
            return Err(ProtocolError::unsupported(
                "Socket result must stay plaintext header-4",
            ));
        }

        let incoming = decode_records(&frame.payload).map_err(|e| {
            ProtocolError::unsupported(format!("Malformed socket result TLV records: {}", e))
        })?;

        if incoming.len() != 1 || incoming[0].kind != 4 {
            return Err(ProtocolError::unsupported(
                "Socket result must contain one outer kind-4 record",
            ));
        }

        let body = &incoming[0].body;
        let mut cursor = 0usize;
        let mut values = [0i32; 5];
        for value in values.iter_mut() {
            *value = take_ea(body, &mut cursor, "result")?;
        }

        let result_code = values[0];
        let second = values[1];
        let third = values[2];
        let protocol = values[3];
        let tag_size = values[4];
        if tag_size < 1
            || tag_size as usize > MAX_TAG
            || cursor + tag_size as usize > body.len()
        {
            return Err(ProtocolError::ccmp(
                "Socket result tag exceeds its local bound or is truncated",
            ));
        }
        let tag = body[cursor..cursor + tag_size as usize].to_vec();
        cursor += tag_size as usize;

        let flag = take_ea(body, &mut cursor, "result")?;
        let sixth = take_ea(body, &mut cursor, "result")?;
        if cursor != body.len() {
            return Err(ProtocolError::ccmp(
                "Trailing bytes after socket result fields",
            ));
        }

        self.check_common(result_code, expected_code, protocol, &tag)?;
        Ok(ResultFields {
            result_code,
            second,
            third,
            protocol,
            tag,
            flag,
            sixth,
            tail: None,
        })
    }

    fn parse_mode_two_result(
        &self,
        frame: &CcmpControlFrame,
        expected_code: i32,
    ) -> ProtocolResult<ResultFields> {
        let plain = decrypt_control_payload(frame, &self.keys, self.context32.as_deref())
            .map_err(|e| {
                ProtocolError::unsupported(format!("Malformed Mode-2 socket result: {}", e))
            })?;

        let incoming = decode_records(&plain).map_err(|e| {
            ProtocolError::unsupported(format!("Malformed socket result TLV records: {}", e))
        })?;

        if incoming.len() != 1 || incoming[0].kind != 4 {
            return Err(ProtocolError::unsupported(
                "Socket result must contain one outer kind-4 record",
            ));
        }

        let body = &incoming[0].body;
        let mut cursor = 0usize;
        let mut values = [0i32; 5];
        for value in values.iter_mut() {
            *value = take_ea(body, &mut cursor, "result")?;
        }

        let result_code = values[0];
        let port = values[1];
        let third = values[2];
        let protocol = values[3];
        let tag_size = values[4];
        if tag_size < 1
            || tag_size as usize > MAX_TAG
            || cursor + tag_size as usize > body.len()
        {
            return Err(ProtocolError::ccmp(
                "Socket result tag exceeds its local bound or is truncated",
            ));
        }
        let tag = body[cursor..cursor + tag_size as usize].to_vec();
        cursor += tag_size as usize;

        let mut tail = Vec::new();
        while cursor < body.len() {
            tail.push(take_ea(body, &mut cursor, "result")?);
        }

        if expected_code != 0 || result_code != 0 {
            return Err(ProtocolError::unsupported(
                "Mode-2 socket result must be a direct result0",
            ));
        }
        if !(1..=65535).contains(&port) {
            return Err(ProtocolError::unsupported(
                "Socket result0 port must be 1..65535",
            ));
        }
        self.check_common(result_code, expected_code, protocol, &tag)?;
        if !is_captured_tail(&tail) {
            return Err(ProtocolError::unsupported(
                "Mode-2 socket result tail EAs are not the captured shape",
            ));
        }

        Ok(ResultFields {
            result_code,
            second: port,
            third,
            protocol,
            tag,
            flag: 0,
            sixth: 0,
            tail: Some(tail),
        })
    }

    fn check_common(
        &self,
        result_code: i32,
        expected_code: i32,
        protocol: i32,
        tag: &[u8],
    ) -> ProtocolResult<()> {
        let expected_tag = self
            .tag
            .as_ref()
            .ok_or_else(|| ProtocolError::unsupported("No socket request tag was recorded"))?;
        if result_code != expected_code {
            return Err(ProtocolError::unsupported(format!(
                "Socket result code {} is not the expected {}",
                result_code, expected_code
            )));
        }
        if tag != expected_tag.as_slice() {
            return Err(ProtocolError::unsupported(
                "Socket result tag does not match the request tag",
            ));
        }
        if protocol != self.ea1 {
            return Err(ProtocolError::unsupported(
                "Socket result protocol does not match the request EA1",
            ));
        }
        Ok(())
    }

    fn require_phase(&self, allowed: &str, action: &str) -> ProtocolResult<()> {
        if self.phase == "failed" {
            return Err(ProtocolError::unsupported(
                "Socket exchange already failed; use a new exchange",
            ));
        }
        if self.phase != allowed {
            return Err(ProtocolError::unsupported(format!(
                "{} is not allowed in socket exchange phase {}",
                action, self.phase
            )));
        }
        Ok(())
    }

    fn next_sender8(&self) -> ProtocolResult<Vec<u8>> {
        let sender8 = (self.sender8_factory)();
        if sender8.len() != 8 {
            return Err(ProtocolError::argument_plain(
                "Mode-1 sender must contain eight bytes",
            ));
        }
        Ok(sender8)
    }
}

fn build_request_body(ea1: i32, tag: &[u8]) -> ProtocolResult<Vec<u8>> {
    let mut body = Vec::with_capacity(5 + tag.len());
    body.extend_from_slice(&encode_ea(0)?);
    body.extend_from_slice(&encode_ea(ea1)?);
    body.extend_from_slice(&encode_ea(tag.len() as i32)?);
    body.extend_from_slice(tag);
    body.extend_from_slice(&encode_ea(1)?);
    Ok(body)
}

fn take_ea(body: &[u8], cursor: &mut usize, kind: &str) -> ProtocolResult<i32> {
    let mut value: i32 = 0;
    for index in 0..4 {
        if *cursor >= body.len() {
            return Err(ProtocolError::ccmp(format!("Truncated socket {} EA", kind)));
        }
        let b = body[*cursor];
        *cursor += 1;
        value |= ((b & 0x7f) as i32) << (7 * index);
        if (b & 0x80) != 0 {
            return Ok(value);
        }
    }
    Err(ProtocolError::ccmp(format!(
        "Socket {} EA has no terminator within four bytes",
        kind
    )))
}

fn is_captured_tail(tail: &[i32]) -> bool {
    (tail.len() == 2 && tail[0] == 1 && tail[1] == 0)
        || (tail.len() == 4 && tail[0] == 1 && tail[1] == 1 && tail[2] == 1 && tail[3] == 2)
}

fn check_tag(tag: &[u8]) -> ProtocolResult<()> {
    if tag.is_empty() || tag.len() > MAX_TAG {
        return Err(ProtocolError::argument(
            "Socket request tag must contain 1..64 bytes",
            "tag",
        ));
    }
    Ok(())
}

struct ResultFields {
    #[allow(dead_code)]
    result_code: i32,
    second: i32,
    third: i32,
    protocol: i32,
    tag: Vec<u8>,
    flag: i32,
    sixth: i32,
    #[allow(dead_code)]
    tail: Option<Vec<i32>>,
}

/// Validated intermediate result2 acknowledgment; not authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketAck {
    pub result_code: i32,
    pub protocol: i32,
    pub tag: Vec<u8>,
}

impl SocketAck {
    pub fn authenticated(&self) -> bool {
        false
    }
    pub fn identity_bound(&self) -> bool {
        false
    }
    pub fn paired(&self) -> bool {
        false
    }
}

/// Validated result0 with a bound listener port; not authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketReady {
    pub result_code: i32,
    pub protocol: i32,
    pub tag: Vec<u8>,
    pub port: i32,
}

impl SocketReady {
    pub fn authenticated(&self) -> bool {
        false
    }
    pub fn identity_bound(&self) -> bool {
        false
    }
    pub fn paired(&self) -> bool {
        false
    }
}

/// Decoded header-4 kind-3 business request; not authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketRequest {
    pub field0: i32,
    pub protocol: i32,
    pub tag: Vec<u8>,
    pub tail: Vec<u8>,
}

impl SocketRequest {
    pub fn authenticated(&self) -> bool {
        false
    }
    pub fn identity_bound(&self) -> bool {
        false
    }
    pub fn paired(&self) -> bool {
        false
    }
}

/// Strict receiver-side responder for a phone header-4 kind-3 business request.
pub struct SocketRequestResponder {
    keys: AuthKeyBundle,
    context32: Option<Vec<u8>>,
    seed16_factory: Box<dyn Fn() -> Vec<u8>>,
    allow_initiator_field0_zero: bool,
}

impl SocketRequestResponder {
    pub fn new(keys: AuthKeyBundle) -> Self {
        Self {
            keys,
            context32: None,
            seed16_factory: Box::new(default_seed16),
            allow_initiator_field0_zero: false,
        }
    }

    pub fn with_options(
        keys: AuthKeyBundle,
        context32: Option<Vec<u8>>,
        seed16_factory: Option<Box<dyn Fn() -> Vec<u8>>>,
        allow_initiator_field0_zero: bool,
    ) -> ProtocolResult<Self> {
        if let Some(ref ctx) = context32 {
            if ctx.len() != 32 {
                return Err(ProtocolError::argument(
                    "context32 must contain 32 bytes",
                    "context32",
                ));
            }
        }
        Ok(Self {
            keys,
            context32,
            seed16_factory: seed16_factory.unwrap_or_else(|| Box::new(default_seed16)),
            allow_initiator_field0_zero,
        })
    }

    /// Decodes one received header-4 kind-3 request envelope.
    pub fn consume_request(&self, packet: &[u8]) -> ProtocolResult<SocketRequest> {
        let frame = decode_control_frame(packet)?;
        if frame.header != HEADER {
            return Err(ProtocolError::unsupported(
                "Socket request must use the captured header-4 envelope",
            ));
        }

        let plain = decrypt_control_payload(&frame, &self.keys, self.context32.as_deref())
            .map_err(|e| {
                ProtocolError::unsupported(format!("Malformed socket request payload: {}", e))
            })?;

        let incoming = decode_records(&plain).map_err(|e| {
            ProtocolError::unsupported(format!("Malformed socket request TLV records: {}", e))
        })?;

        if incoming.len() != 1 || incoming[0].kind != 3 {
            return Err(ProtocolError::unsupported(
                "Expected one socket request kind3",
            ));
        }

        let payload = &incoming[0].body;
        let mut cursor = 0usize;
        let first = take_ea(payload, &mut cursor, "request")?;
        let protocol = take_ea(payload, &mut cursor, "request")?;
        let tag_size = take_ea(payload, &mut cursor, "request")?;
        if tag_size < 1
            || tag_size as usize > MAX_TAG
            || cursor + tag_size as usize > payload.len()
        {
            return Err(ProtocolError::ccmp(
                "Socket request tag exceeds its local bound or is truncated",
            ));
        }
        let tag = payload[cursor..cursor + tag_size as usize].to_vec();
        cursor += tag_size as usize;
        let tail = payload[cursor..].to_vec();
        if tail.len() > 32 {
            return Err(ProtocolError::ccmp(
                "Socket request opaque tail exceeds its local bound",
            ));
        }
        Ok(SocketRequest {
            field0: first,
            protocol,
            tag,
            tail,
        })
    }

    /// Builds the plaintext header-4 result2 acknowledgment.
    pub fn build_ack_reply(&self, request: &SocketRequest) -> ProtocolResult<Vec<u8>> {
        check_business_socket(request, self.allow_initiator_field0_zero)?;
        let mut body = Vec::with_capacity(16 + request.tag.len());
        append_reply_prefix(&mut body, 2, 0, 0, request)?;
        body.extend_from_slice(&encode_ea(0)?);
        body.extend_from_slice(&encode_ea(0)?);

        let plain = encode_frame(&CcmpFrame::new(4, body))?;
        encode_control_frame(&CcmpControlFrame::new(
            HEADER,
            CcmpFrame::new(0, Vec::<u8>::new()),
            plain,
        ))
    }

    /// Builds the result0 reply publishing the already-bound listener port.
    pub fn build_ready_reply(
        &self,
        request: &SocketRequest,
        port: i32,
        mode: &str,
    ) -> ProtocolResult<Vec<u8>> {
        check_business_socket(request, self.allow_initiator_field0_zero)?;
        if !(1..=65535).contains(&port) {
            return Err(ProtocolError::argument(
                "Business listener port must be 1..65535",
                "port",
            ));
        }
        if mode != "plaintext" && mode != "mode2" {
            return Err(ProtocolError::argument(
                "Unsupported socket ready reply mode",
                "mode",
            ));
        }

        let mut body = Vec::with_capacity(16 + request.tag.len());
        append_reply_prefix(&mut body, 0, port, 0, request)?;
        body.extend_from_slice(&encode_ea(1)?);
        body.extend_from_slice(&encode_ea(0)?);

        let plain = encode_frame(&CcmpFrame::new(4, body))?;
        if mode == "plaintext" {
            return encode_control_frame(&CcmpControlFrame::new(
                HEADER,
                CcmpFrame::new(0, Vec::<u8>::new()),
                plain,
            ));
        }

        let context = match &self.context32 {
            Some(c) => c,
            None => {
                return Err(ProtocolError::unsupported(
                    "Mode-2 ready reply requires a negotiated 32-byte context",
                ))
            }
        };
        let seed16 = (self.seed16_factory)();
        if seed16.len() != 16 {
            return Err(ProtocolError::argument_plain(
                "Mode-2 seed must contain sixteen bytes",
            ));
        }
        encode_mode_two_control(&plain, context, &seed16, HEADER)
    }
}

fn append_reply_prefix(
    body: &mut Vec<u8>,
    result_code: i32,
    port: i32,
    shadow: i32,
    request: &SocketRequest,
) -> ProtocolResult<()> {
    body.extend_from_slice(&encode_ea(result_code)?);
    body.extend_from_slice(&encode_ea(port)?);
    body.extend_from_slice(&encode_ea(shadow)?);
    body.extend_from_slice(&encode_ea(request.protocol)?);
    body.extend_from_slice(&encode_ea(request.tag.len() as i32)?);
    body.extend_from_slice(&request.tag);
    Ok(())
}

fn check_business_socket(request: &SocketRequest, allow_initiator_field0_zero: bool) -> ProtocolResult<()> {
    if request.field0 != 3 || request.protocol != 1 {
        if !allow_initiator_field0_zero || request.field0 != 0 || request.protocol != 1 {
            return Err(ProtocolError::unsupported(
                "Socket request field0/protocol is not the captured 3/1 shape",
            ));
        }
    }
    if request.tag != DTCP_CMD && request.tag != DTCP_DATA {
        return Err(ProtocolError::unsupported(
            "Socket request tag is not DTCP:Cmd or DTCP:Data",
        ));
    }
    if request.tail != CAPTURED_PHONE_TAIL && request.tail != INITIATOR_TAIL {
        return Err(ProtocolError::unsupported(
            "Socket request opaque tail is not a known captured shape",
        ));
    }
    Ok(())
}

// Re-exported helper avoid unused import warning and preserve parity with C# JoinFrames use.
#[allow(dead_code)]
fn _join_frames_parity(frames: &[CcmpFrame]) -> ProtocolResult<Vec<u8>> {
    join_frames(frames)
}
