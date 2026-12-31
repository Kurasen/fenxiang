use crate::auth::AuthKeyBundle;
use crate::protocol::ccmp::{
    decode_control_frame, encode_control_frame, encode_frame, CcmpControlFrame, CcmpFrame,
};
use crate::protocol::control_crypto::{
    build_initial_response, build_supported_version_response, decode_records, decrypt_control_payload,
    encode_mode_one_control, join_frames,
};
use crate::protocol::rsa_codec::{
    public_spki_from_private, rsa_decrypt, rsa_encrypt, validate_public_spki,
};
use crate::protocol::{hex_lower, ProtocolError, ProtocolResult};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

const LEGACY_VERSION_OFFER: [u8; 5] = [1, 2, 3, 4, 5];
const VERSION_OFFER_V4: [u8; 1] = [4];

const ALLOWED_INITIAL_KINDS: [&[i32]; 4] = [
    &[1, 3, 5],
    &[1, 3, 5, 16],
    &[1, 3, 5, 18],
    &[1, 3, 5, 16, 18],
];

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    OsRng.fill_bytes(&mut buf);
    buf
}

fn sha256_lower(data: &[u8]) -> String {
    hex_lower(&Sha256::digest(data))
}

fn fixed_time_equals_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..left.len() {
        diff |= left[i] ^ right[i];
    }
    diff == 0
}

fn fixed_time_equals_str(left: &str, right: &str) -> bool {
    fixed_time_equals_bytes(left.as_bytes(), right.as_bytes())
}

fn is_hex_digit(c: char) -> bool {
    c.is_ascii_hexdigit()
}

fn is_upper_hex_bytes(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

fn decode_upper_hex_12(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() != 12 || !is_upper_hex_bytes(bytes) {
        return None;
    }
    let mut out = Vec::with_capacity(6);
    for i in (0..12).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn validate_constructor_common(
    private_pkcs8: &[u8],
    public_spki: &[u8],
    local_summary6: &[u8],
    allow_unpinned_peer: bool,
    expected_peer_public_sha256: Option<&str>,
) -> ProtocolResult<Option<String>> {
    if local_summary6.len() != 6 {
        return Err(ProtocolError::argument(
            "Local summary must contain six bytes",
            "localSummary6",
        ));
    }

    let expected = if let Some(pin) = expected_peer_public_sha256 {
        if pin.len() != 64 || !pin.chars().all(is_hex_digit) {
            return Err(ProtocolError::argument(
                "Expected peer public key must be a SHA256 hex digest",
                "expectedPeerPublicSha256",
            ));
        }
        Some(pin.to_ascii_lowercase())
    } else if !allow_unpinned_peer {
        return Err(ProtocolError::argument(
            "A registered peer SPKI SHA256 pin is required",
            "expectedPeerPublicSha256",
        ));
    } else {
        None
    };

    let derived_public = public_spki_from_private(private_pkcs8)?;
    if derived_public.as_slice() != public_spki {
        return Err(ProtocolError::argument(
            "Published public key does not match the supplied private key",
            "publicSpki",
        ));
    }

    Ok(expected)
}

/// Strict offline receiver-side CCMP/RSA handshake state machine.
pub struct ReceiveHandshake {
    private_pkcs8: Vec<u8>,
    public_spki: Vec<u8>,
    keys: AuthKeyBundle,
    local_summary6: Vec<u8>,
    expected_peer_public_sha256: Option<String>,
    local_modulus_bytes: usize,

    phase: String,
    peer_public_spki: Option<Vec<u8>>,
    peer_modulus_bytes: Option<usize>,
    context32: Option<Vec<u8>>,
    peer_public_sha256: Option<String>,
    expected_public_matching: Option<bool>,
    peer_summary6: Option<Vec<u8>>,
}

impl ReceiveHandshake {
    pub fn new(
        private_pkcs8: &[u8],
        public_spki: &[u8],
        keys: AuthKeyBundle,
        local_summary6: &[u8],
        allow_unpinned_peer: bool,
        expected_peer_public_sha256: Option<&str>,
    ) -> ProtocolResult<Self> {
        let expected = validate_constructor_common(
            private_pkcs8,
            public_spki,
            local_summary6,
            allow_unpinned_peer,
            expected_peer_public_sha256,
        )?;

        let local_modulus_bytes = validate_public_spki(public_spki)?;

        let mut handshake = Self {
            private_pkcs8: private_pkcs8.to_vec(),
            public_spki: public_spki.to_vec(),
            keys,
            local_summary6: local_summary6.to_vec(),
            expected_peer_public_sha256: expected,
            local_modulus_bytes,
            phase: String::new(),
            peer_public_spki: None,
            peer_modulus_bytes: None,
            context32: None,
            peer_public_sha256: None,
            expected_public_matching: None,
            peer_summary6: None,
        };
        handshake.reset_exchange();
        Ok(handshake)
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

    pub fn peer_public_sha256(&self) -> Option<&str> {
        self.peer_public_sha256.as_deref()
    }

    pub fn peer_summary6(&self) -> Option<Vec<u8>> {
        self.peer_summary6.clone()
    }

    pub fn context32(&self) -> Option<Vec<u8>> {
        self.context32.clone()
    }

    pub fn expected_public_matching(&self) -> Option<bool> {
        self.expected_public_matching
    }

    fn reset_exchange(&mut self) {
        self.phase = "initial".to_string();
        self.peer_public_spki = None;
        self.peer_modulus_bytes = None;
        self.context32 = None;
        self.peer_public_sha256 = None;
        self.expected_public_matching = None;
        self.peer_summary6 = None;
    }

    fn fail(&mut self, reason: &str) -> ProtocolError {
        self.phase = "failed".to_string();
        self.context32 = None;
        self.peer_public_spki = None;
        self.peer_modulus_bytes = None;
        self.peer_public_sha256 = None;
        ProtocolError::unsupported(reason)
    }

    /// Builds the one response allowed by the current phase.
    pub fn respond(&mut self, packet: &[u8], sender8: &[u8]) -> ProtocolResult<Vec<u8>> {
        if sender8.len() != 8 {
            return Err(ProtocolError::argument(
                "Mode-1 sender must contain eight bytes",
                "sender8",
            ));
        }

        let request = decode_control_frame(packet)?;
        if self.phase != "initial"
            && request.header == 0
            && request.metadata.kind == 0
            && request.metadata.body.is_empty()
        {
            let incoming = decode_records(&request.payload)?;
            let kinds: HashSet<i32> = incoming.iter().map(|r| r.kind).collect();
            if [1, 3, 5].iter().all(|k| kinds.contains(k)) {
                self.reset_exchange();
            }
        }

        if self.phase == "initial" {
            let incoming = Self::plain_records(&request, "Initial query")?;
            let kinds: Vec<i32> = incoming.iter().map(|r| r.kind).collect();
            if !ALLOWED_INITIAL_KINDS
                .iter()
                .any(|allowed| *allowed == kinds.as_slice())
            {
                return Err(ProtocolError::unsupported(
                    "Initial query record order is unsupported",
                ));
            }

            if let Some(summary) = incoming.iter().find(|r| r.kind == 3) {
                self.peer_summary6 = Self::parse_summary_text(&summary.body);
            }

            let response = build_initial_response(
                &request,
                &self.local_summary6,
                &self.keys,
                sender8,
            )?;
            self.phase = "version".to_string();
            return Ok(response);
        }

        if self.phase == "version" {
            let incoming = Self::plain_records(&request, "Version offer")?;
            if incoming.len() != 1
                || incoming[0].kind != 11
                || incoming[0].body.as_slice() != LEGACY_VERSION_OFFER
            {
                return Err(ProtocolError::unsupported(
                    "Only the captured version offer is implemented",
                ));
            }
            let response =
                build_supported_version_response(&request, &self.keys, sender8)?;
            self.phase = "peer_public".to_string();
            return Ok(response);
        }

        if self.phase == "peer_public" {
            let incoming = Self::plain_records(&request, "Peer public key")?;
            if incoming.len() != 1 || incoming[0].kind != 9 {
                return Err(ProtocolError::unsupported(
                    "Expected one peer type-9 SPKI",
                ));
            }

            let peer_public = incoming[0].body.clone();
            let peer_modulus_bytes = validate_public_spki(&peer_public)?;
            let public_hash = sha256_lower(&peer_public);
            self.peer_public_sha256 = Some(public_hash.clone());
            self.expected_public_matching = self
                .expected_peer_public_sha256
                .as_ref()
                .map(|pin| fixed_time_equals_str(&public_hash, pin));
            if self.expected_public_matching == Some(false) {
                return Err(self.fail("Peer public key does not match expected SHA256"));
            }

            let response_plain =
                encode_frame(&CcmpFrame::new(10, self.public_spki.clone()))?;
            let response =
                encode_mode_one_control(&response_plain, &self.keys, sender8, 0)?;
            self.peer_public_spki = Some(peer_public);
            self.peer_modulus_bytes = Some(peer_modulus_bytes);
            self.phase = "peer_cipher".to_string();
            return Ok(response);
        }

        if self.phase == "peer_cipher" {
            let incoming =
                Self::plain_records(&request, "Peer encrypted challenge")?;
            if incoming.len() != 1 || incoming[0].kind != 13 {
                return Err(ProtocolError::unsupported(
                    "Expected one peer type-13 ciphertext",
                ));
            }

            let ciphertext = &incoming[0].body;
            if ciphertext.len() != self.local_modulus_bytes {
                return Err(ProtocolError::unsupported(
                    "Peer type-13 ciphertext length must equal the local RSA modulus size",
                ));
            }

            let challenge16 = rsa_decrypt(&self.private_pkcs8, ciphertext, 16)?;
            let context32 = random_bytes(32);
            let peer_spki = match &self.peer_public_spki {
                Some(v) => v.clone(),
                None => {
                    return Err(ProtocolError::crypto("Peer public key state is missing"))
                }
            };
            let peer_modulus = match self.peer_modulus_bytes {
                Some(v) => v,
                None => {
                    return Err(ProtocolError::crypto("Peer public key state is missing"))
                }
            };

            let mut plain48 = vec![0u8; 48];
            plain48[..32].copy_from_slice(&context32);
            plain48[32..].copy_from_slice(&challenge16);
            let encrypted48 = rsa_encrypt(&peer_spki, &plain48)?;
            if encrypted48.len() != peer_modulus {
                return Err(ProtocolError::crypto(
                    "Peer RSA ciphertext length did not match its modulus",
                ));
            }

            let response_plain = encode_frame(&CcmpFrame::new(14, encrypted48))?;
            let response =
                encode_mode_one_control(&response_plain, &self.keys, sender8, 0)?;
            self.context32 = Some(context32);
            self.phase = "keys_negotiated".to_string();
            return Ok(response);
        }

        Err(ProtocolError::unsupported(
            "No further handshake messages are implemented",
        ))
    }

    /// Decodes a control payload using the negotiated mode-1/2 context.
    pub fn decode_payload(&self, packet: &[u8]) -> ProtocolResult<Vec<u8>> {
        let frame = decode_control_frame(packet)?;
        decrypt_control_payload(&frame, &self.keys, self.context32.as_deref())
    }

    fn plain_records(
        packet: &CcmpControlFrame,
        name: &str,
    ) -> ProtocolResult<Vec<CcmpFrame>> {
        if packet.header != 0
            || packet.metadata.kind != 0
            || !packet.metadata.body.is_empty()
        {
            return Err(ProtocolError::unsupported(format!(
                "{} must use the captured plaintext envelope",
                name
            )));
        }
        decode_records(&packet.payload).map_err(|e| {
            ProtocolError::unsupported(format!("Malformed {} TLV records: {}", name, e))
        })
    }

    fn parse_summary_text(payload: &[u8]) -> Option<Vec<u8>> {
        let payload = if payload.len() == 13 && payload[payload.len() - 1] == 0x00 {
            &payload[..12]
        } else {
            payload
        };
        decode_upper_hex_12(payload)
    }
}

/// Strict offline initiator-side CCMP/RSA handshake state machine.
pub struct SendHandshake {
    private_pkcs8: Vec<u8>,
    public_spki: Vec<u8>,
    keys: AuthKeyBundle,
    local_summary6: Vec<u8>,
    expected_peer_public_sha256: Option<String>,
    local_modulus_bytes: usize,
    spent_context_sha256: HashSet<String>,

    phase: String,
    peer_public_spki: Option<Vec<u8>>,
    peer_modulus_bytes: Option<usize>,
    peer_public_sha256: Option<String>,
    expected_public_matching: Option<bool>,
    challenge16: Option<Vec<u8>>,
    context32: Option<Vec<u8>>,
    challenge_matches: bool,
}

impl SendHandshake {
    pub fn new(
        private_pkcs8: &[u8],
        public_spki: &[u8],
        keys: AuthKeyBundle,
        local_summary6: &[u8],
        allow_unpinned_peer: bool,
        expected_peer_public_sha256: Option<&str>,
    ) -> ProtocolResult<Self> {
        let expected = validate_constructor_common(
            private_pkcs8,
            public_spki,
            local_summary6,
            allow_unpinned_peer,
            expected_peer_public_sha256,
        )?;

        let local_modulus_bytes = validate_public_spki(public_spki)?;

        let mut handshake = Self {
            private_pkcs8: private_pkcs8.to_vec(),
            public_spki: public_spki.to_vec(),
            keys,
            local_summary6: local_summary6.to_vec(),
            expected_peer_public_sha256: expected,
            local_modulus_bytes,
            spent_context_sha256: HashSet::new(),
            phase: String::new(),
            peer_public_spki: None,
            peer_modulus_bytes: None,
            peer_public_sha256: None,
            expected_public_matching: None,
            challenge16: None,
            context32: None,
            challenge_matches: false,
        };
        handshake.reset_exchange();
        Ok(handshake)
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

    pub fn context32(&self) -> Option<Vec<u8>> {
        self.context32.clone()
    }

    pub fn peer_public_sha256(&self) -> Option<&str> {
        self.peer_public_sha256.as_deref()
    }

    pub fn expected_public_matching(&self) -> Option<bool> {
        self.expected_public_matching
    }

    pub fn challenge_matches(&self) -> bool {
        self.challenge_matches
    }

    fn reset_exchange(&mut self) {
        self.phase = "initial".to_string();
        self.peer_public_spki = None;
        self.peer_modulus_bytes = None;
        self.peer_public_sha256 = None;
        self.expected_public_matching = None;
        self.challenge16 = None;
        self.context32 = None;
        self.challenge_matches = false;
    }

    /// Encodes the captured initial 1/3/5 query (plaintext header 0).
    pub fn initial_query(&mut self) -> ProtocolResult<Vec<u8>> {
        if self.phase == "failed" {
            return Err(ProtocolError::unsupported(
                "Handshake session already failed; construct a new exchange",
            ));
        }
        self.reset_exchange();

        let summary_hex = crate::protocol::hex_upper(&self.local_summary6);
        let mut summary = summary_hex.into_bytes();
        summary.push(0);
        let items = [
            CcmpFrame::new(1, vec![0x05]),
            CcmpFrame::new(3, summary),
            CcmpFrame::new(5, vec![0x02]),
        ];
        Self::wrap_plain(&items)
    }

    /// Encodes the type-11 version offer; default five-byte list.
    pub fn version_offer(&mut self, offer: Option<&[u8]>) -> ProtocolResult<Vec<u8>> {
        self.require_phase("version", "Version offer")?;
        let offer = offer.unwrap_or(&LEGACY_VERSION_OFFER);
        if offer != LEGACY_VERSION_OFFER && offer != VERSION_OFFER_V4 {
            return Err(ProtocolError::argument(
                "Unsupported version offer payload",
                "offer",
            ));
        }

        let wire = Self::wrap_plain(&[CcmpFrame::new(11, offer)])?;
        self.phase = "version_sent".to_string();
        Ok(wire)
    }

    /// Encodes the local SPKI message (plaintext header 0).
    pub fn local_public_key_message(&mut self) -> ProtocolResult<Vec<u8>> {
        self.require_phase("peer_public", "Local SPKI message")?;
        let wire = Self::wrap_plain(&[CcmpFrame::new(9, self.public_spki.clone())])?;
        self.phase = "peer_public_sent".to_string();
        Ok(wire)
    }

    /// Encrypts a fresh 16-byte challenge with the pinned peer SPKI.
    pub fn challenge_message(&mut self) -> ProtocolResult<Vec<u8>> {
        self.require_phase("peer_cipher", "Challenge message")?;
        let peer_spki = match &self.peer_public_spki {
            Some(v) => v.clone(),
            None => {
                return Err(ProtocolError::unsupported("Peer public key is missing"))
            }
        };
        let peer_modulus = match self.peer_modulus_bytes {
            Some(v) => v,
            None => {
                return Err(ProtocolError::unsupported("Peer public key is missing"))
            }
        };

        let challenge = random_bytes(16);
        let ciphertext = rsa_encrypt(&peer_spki, &challenge)?;
        if ciphertext.len() != peer_modulus {
            return Err(ProtocolError::crypto(
                "Peer RSA ciphertext length did not match its modulus",
            ));
        }

        let wire = Self::wrap_plain(&[CcmpFrame::new(13, ciphertext)])?;
        self.challenge16 = Some(challenge);
        self.challenge_matches = false;
        self.phase = "challenge_sent".to_string();
        Ok(wire)
    }

    /// Consumes the mode-1 initial 2/4/6 reply.
    pub fn consume_initial_response(&mut self, packet: &[u8]) -> ProtocolResult<InitialResponse> {
        self.require_phase("initial", "Initial response")?;
        let incoming = self.mode_one_records(packet, "Initial response")?;
        if incoming.len() != 3
            || incoming[0].kind != 2
            || incoming[1].kind != 4
            || incoming[2].kind != 6
        {
            return Err(ProtocolError::unsupported(
                "Initial response must contain records 2/4/6 in request order",
            ));
        }

        let version = &incoming[0];
        let summary = &incoming[1];
        let encryption = &incoming[2];
        if version.body.as_slice() == [0x04] && encryption.body.as_slice() == [0x00] {
            let peer_summary = Self::parse_summary_text(&summary.body, "Initial response type-4")?;
            self.phase = "version".to_string();
            return Ok(InitialResponse {
                peer_version: 4,
                peer_summary6: peer_summary,
                peer_encryption: 0,
                records: incoming,
            });
        }
        if version.body.as_slice() == [0x05]
            && encryption.body.as_slice() == [0x02]
            && summary.body.len() == 13
            && summary.body[12] == 0x00
        {
            let peer_summary =
                Self::parse_summary_text(&summary.body[..12], "Initial response type-4")?;
            self.phase = "version".to_string();
            return Ok(InitialResponse {
                peer_version: 5,
                peer_summary6: peer_summary,
                peer_encryption: 2,
                records: incoming,
            });
        }

        Err(ProtocolError::unsupported(
            "Only the captured initial type-2 value 04/00 or Mate 80 05/02 is supported",
        ))
    }

    /// Consumes the mode-1 type-12 version reply.
    pub fn consume_version_response(&mut self, packet: &[u8]) -> ProtocolResult<VersionResponse> {
        self.require_phase("version_sent", "Version response")?;
        let incoming = self.mode_one_records(packet, "Version response")?;
        let version;
        if incoming.len() == 1 && incoming[0].kind == 12 {
            let body = &incoming[0].body;
            if body.as_slice() == [0x04] {
                version = 4;
            } else if body.as_slice() == [0x05] {
                version = 5;
            } else if body.as_slice() == LEGACY_VERSION_OFFER {
                version = 5;
            } else {
                return Err(ProtocolError::unsupported(
                    "Only the captured type-12 version value 04/05 or the Mate 80 five-byte version offer is supported",
                ));
            }
        } else {
            return Err(ProtocolError::unsupported(
                "Only the captured type-12 version value 04/05 or the Mate 80 five-byte version offer is supported",
            ));
        }

        self.phase = "peer_public".to_string();
        Ok(VersionResponse {
            version,
            records: incoming,
        })
    }

    /// Consumes the peer type-10 SPKI and validates any supplied pin.
    pub fn consume_peer_public(&mut self, packet: &[u8]) -> ProtocolResult<PeerPublicKey> {
        self.require_phase("peer_public_sent", "Peer public key")?;
        let incoming = self.mode_one_records(packet, "Peer public key")?;
        if incoming.len() != 1 || incoming[0].kind != 10 {
            return Err(ProtocolError::unsupported(
                "Expected exactly one type-10 peer SPKI",
            ));
        }

        let peer_public = incoming[0].body.clone();
        let modulus_bytes = validate_public_spki(&peer_public)?;
        let digest = sha256_lower(&peer_public);
        self.peer_public_sha256 = Some(digest.clone());

        let matches;
        if self.expected_peer_public_sha256.is_none() {
            matches = false;
            self.expected_public_matching = Some(false);
        } else {
            matches = fixed_time_equals_str(
                &digest,
                self.expected_peer_public_sha256.as_deref().unwrap(),
            );
            self.expected_public_matching = Some(matches);
            if !matches {
                return Err(self.fail("Peer public key does not match the registered SHA256 pin"));
            }
        }

        self.peer_public_spki = Some(peer_public.clone());
        self.peer_modulus_bytes = Some(modulus_bytes);
        self.phase = "peer_cipher".to_string();
        Ok(PeerPublicKey {
            sha256: digest,
            spki_der: peer_public,
            modulus_bytes,
            expected_public_matches: matches,
        })
    }

    /// Validates type-14: RSA decrypt, context32/challenge, replay check.
    pub fn consume_challenge_response(
        &mut self,
        packet: &[u8],
    ) -> ProtocolResult<NegotiatedKeys> {
        self.require_phase("challenge_sent", "Challenge response")?;
        let incoming = self.mode_one_records(packet, "Challenge response")?;
        if incoming.len() != 1 || incoming[0].kind != 14 {
            return Err(ProtocolError::unsupported(
                "Expected exactly one type-14 peer ciphertext",
            ));
        }

        let ciphertext = &incoming[0].body;
        if ciphertext.len() != self.local_modulus_bytes {
            return Err(self.fail(
                "Peer type-14 ciphertext length must equal the local RSA modulus size",
            ));
        }
        if self.challenge16.is_none() {
            return Err(self.fail("Issued challenge is missing"));
        }

        let plaintext48 = match rsa_decrypt(&self.private_pkcs8, ciphertext, 48) {
            Ok(v) => v,
            Err(e) => {
                return Err(self.fail(&format!(
                    "Peer type-14 decryption failed: {}",
                    e.message()
                )))
            }
        };
        if plaintext48.len() != 48 {
            return Err(self.fail("Peer type-14 plaintext must contain 48 bytes"));
        }

        let context32 = plaintext48[..32].to_vec();
        let returned_challenge = &plaintext48[32..];
        let challenge = self.challenge16.as_ref().unwrap();
        if !fixed_time_equals_bytes(returned_challenge, challenge) {
            return Err(self.fail("Peer type-14 challenge does not match the issued challenge"));
        }

        let digest = sha256_lower(&context32);
        if self.spent_context_sha256.contains(&digest) {
            return Err(self.fail("Peer reused a context from an earlier exchange"));
        }
        self.spent_context_sha256.insert(digest);

        self.context32 = Some(context32);
        self.challenge16 = None;
        self.challenge_matches = true;
        self.phase = "keys_negotiated".to_string();
        Ok(NegotiatedKeys {
            phase: "keys_negotiated".to_string(),
            context_bytes: 32,
            challenge_matches: true,
            context_replayed: false,
        })
    }

    fn require_phase(&self, allowed: &str, action: &str) -> ProtocolResult<()> {
        if self.phase == "failed" {
            return Err(ProtocolError::unsupported(
                "Handshake session already failed; construct a new exchange",
            ));
        }
        if self.phase != allowed {
            return Err(ProtocolError::unsupported(format!(
                "{} is not allowed in handshake phase {}",
                action, self.phase
            )));
        }
        Ok(())
    }

    fn fail(&mut self, reason: &str) -> ProtocolError {
        self.phase = "failed".to_string();
        self.context32 = None;
        self.challenge16 = None;
        self.peer_public_spki = None;
        self.peer_modulus_bytes = None;
        self.challenge_matches = false;
        ProtocolError::unsupported(reason)
    }

    fn wrap_plain(items: &[CcmpFrame]) -> ProtocolResult<Vec<u8>> {
        let body = join_frames(items)?;
        encode_control_frame(&CcmpControlFrame::new(
            0,
            CcmpFrame::new(0, Vec::<u8>::new()),
            body,
        ))
    }

    fn mode_one_records(&self, packet: &[u8], name: &str) -> ProtocolResult<Vec<CcmpFrame>> {
        let frame = decode_control_frame(packet)?;
        if frame.header != 0 {
            return Err(ProtocolError::unsupported(format!(
                "{} must use the captured header-0 envelope",
                name
            )));
        }
        if frame.metadata.kind != 1 {
            return Err(ProtocolError::unsupported(format!(
                "{} must use the captured mode-1 encryption metadata",
                name
            )));
        }

        let plain = decrypt_control_payload(&frame, &self.keys, None).map_err(|e| {
            ProtocolError::unsupported(format!("Malformed {} mode-1 payload: {}", name, e))
        })?;

        decode_records(&plain).map_err(|e| {
            ProtocolError::unsupported(format!("Malformed {} TLV records: {}", name, e))
        })
    }

    fn parse_summary_text(payload: &[u8], name: &str) -> ProtocolResult<Vec<u8>> {
        if payload.len() != 12 {
            return Err(ProtocolError::unsupported(format!(
                "{} must contain twelve uppercase hex digits",
                name
            )));
        }
        if !payload.iter().all(|&b| b <= 0x7f) {
            // Encoding.ASCII maps non-ASCII bytes to '?', which then fails the
            // uppercase-hex check.
            return Err(ProtocolError::unsupported(format!(
                "{} must be uppercase hexadecimal",
                name
            )));
        }
        if !is_upper_hex_bytes(payload) {
            return Err(ProtocolError::unsupported(format!(
                "{} must be uppercase hexadecimal",
                name
            )));
        }
        decode_upper_hex_12(payload).ok_or_else(|| {
            ProtocolError::unsupported(format!(
                "{} must be uppercase hexadecimal",
                name
            ))
        })
    }
}

/// Validated mode-1 reply to the initiator 1/3/5 query; not authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialResponse {
    pub peer_version: i32,
    pub peer_summary6: Vec<u8>,
    pub peer_encryption: i32,
    pub records: Vec<CcmpFrame>,
}

impl InitialResponse {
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

/// Validated mode-1 reply to the version-11 offer; not authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionResponse {
    pub version: i32,
    pub records: Vec<CcmpFrame>,
}

impl VersionResponse {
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

/// Validated type-10 SPKI compared with any registered pin; not authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPublicKey {
    pub sha256: String,
    pub spki_der: Vec<u8>,
    pub modulus_bytes: usize,
    pub expected_public_matches: bool,
}

impl PeerPublicKey {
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

/// Facts after type-14 validation; carries no context/challenge bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedKeys {
    pub phase: String,
    pub context_bytes: usize,
    pub challenge_matches: bool,
    pub context_replayed: bool,
}

impl NegotiatedKeys {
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
