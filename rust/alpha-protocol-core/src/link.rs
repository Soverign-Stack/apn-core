//! Encrypted node-to-node link over the relay.
//!
//! Two nodes that have been paired (each holds the other's node id and
//! Ed25519 public key in `links.json`) can send each other messages through
//! the relay. The relay routes on `apn.link.<recipient node id>` and sees who
//! talks to whom and when, but not what is said.
//!
//! Envelope (JSON, version 1):
//!
//! * `eph`: fresh X25519 public key for this message.
//! * key: HKDF-SHA256(ikm = DH(eph, B) || DH(A, B), salt = "apn-link-v1",
//!   info = signed header), where A and B are the sender's and recipient's
//!   static X25519 keys derived from their Ed25519 keys. The ephemeral half
//!   gives every message its own key; the static half means only the real
//!   sender could have derived it.
//! * `ct`: ChaCha20-Poly1305(key, nonce, plaintext, aad = signed header).
//! * `sig`: Ed25519 signature by the sender over the header and SHA-256(ct).
//!
//! The recipient accepts a message only if: it is addressed to it, the sender
//! is a paired peer with exactly that public key, the signature verifies, the
//! timestamp is within [`MAX_CLOCK_SKEW_SECS`], the message id was not seen
//! before, and it decrypts.

use std::{collections::HashMap, fs, io::Write, path::PathBuf};

use anyhow::{bail, Context, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::Signature;
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey};

use crate::{
    heartbeat::node_id_from_public_key,
    identity::{x25519_public_from_ed25519, NodeIdentity},
    identity_storage,
};

pub const VERSION: u8 = 1;
pub const SIGNATURE_PREFIX: &str = "apn-link-v1";
/// Messages older or newer than this (seconds) are refused.
pub const MAX_CLOCK_SKEW_SECS: i64 = 300;
/// Largest plaintext accepted for sending (bytes).
pub const MAX_PLAINTEXT: usize = 64 * 1024;

const PEERS_FILE: &str = "links.json";
const INBOX_FILE: &str = "link-inbox.jsonl";

/// Relay subject a node listens on for link messages.
pub fn inbox_subject(node_id: &str) -> String {
    format!("apn.link.{}", node_id)
}

// ── Peers ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Peer {
    pub node_id: String,
    /// Ed25519 public key, hex.
    pub public_key: String,
    #[serde(default)]
    pub label: String,
    pub added_at: i64,
}

/// The paired peers, kept in `links.json` next to the identity.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct PeerBook {
    pub peers: Vec<Peer>,
}

impl PeerBook {
    pub fn path() -> Result<PathBuf> {
        Ok(identity_storage::get_config_dir()?.join(PEERS_FILE))
    }

    pub fn load() -> Result<Self> {
        let path = Self::path()?;
        match fs::read_to_string(&path) {
            Ok(s) => {
                serde_json::from_str(&s).with_context(|| format!("Cannot parse {}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("Cannot read {}", path.display())),
        }
    }

    pub fn save(&self) -> Result<()> {
        identity_storage::write_private_file(
            &Self::path()?,
            serde_json::to_string_pretty(self)?.as_bytes(),
        )
    }

    pub fn get(&self, node_id: &str) -> Option<&Peer> {
        self.peers.iter().find(|p| p.node_id == node_id)
    }

    /// Add or replace a peer. The node id must match the public key.
    pub fn add(
        &mut self,
        node_id: &str,
        public_key_hex: &str,
        label: &str,
        now: i64,
    ) -> Result<()> {
        let key = parse_public_key(public_key_hex)?;
        let derived = node_id_from_public_key(&key);
        if derived != node_id {
            bail!(
                "node id {} does not match that public key (it belongs to {})",
                node_id,
                derived
            );
        }
        self.peers.retain(|p| p.node_id != node_id);
        self.peers.push(Peer {
            node_id: node_id.to_string(),
            public_key: hex::encode(key),
            label: label.to_string(),
            added_at: now,
        });
        Ok(())
    }

    pub fn remove(&mut self, node_id: &str) -> bool {
        let before = self.peers.len();
        self.peers.retain(|p| p.node_id != node_id);
        before != self.peers.len()
    }
}

fn parse_public_key(hex_key: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_key.trim()).context("public key is not hex")?;
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("public key must be 32 bytes"))?;
    ed25519_dalek::VerifyingKey::from_bytes(&key).context("not a valid Ed25519 public key")?;
    Ok(key)
}

/// The line a node gives to a peer so the peer can pair with it.
pub fn pairing_line(identity: &NodeIdentity) -> String {
    format!("{} {}", identity.short_id(), identity.public_key_hex())
}

// ── Envelope ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u8,
    /// Random 16-byte message id, hex.
    pub id: String,
    pub from: String,
    /// Sender's Ed25519 public key, hex.
    pub from_key: String,
    pub to: String,
    pub ts: i64,
    /// Ephemeral X25519 public key, hex.
    pub eph: String,
    /// 12-byte nonce, hex.
    pub nonce: String,
    /// Ciphertext + tag, hex.
    pub ct: String,
    /// Ed25519 signature, hex.
    pub sig: String,
}

/// What is inside an envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LinkMessage {
    /// e.g. "text"; receivers ignore kinds they do not know.
    pub kind: String,
    pub body: serde_json::Value,
}

/// A message that passed every check.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Opened {
    pub id: String,
    pub from: String,
    pub from_label: String,
    pub ts: i64,
    pub received_at: i64,
    pub message: LinkMessage,
}

impl Envelope {
    fn header(&self) -> String {
        header_string(
            self.v,
            &self.id,
            &self.from,
            &self.from_key,
            &self.to,
            self.ts,
            &self.eph,
            &self.nonce,
        )
    }

    fn signed_bytes(&self, ct: &[u8]) -> Vec<u8> {
        format!("{}|{}", self.header(), hex::encode(Sha256::digest(ct))).into_bytes()
    }
}

#[allow(clippy::too_many_arguments)]
fn header_string(
    v: u8,
    id: &str,
    from: &str,
    from_key: &str,
    to: &str,
    ts: i64,
    eph: &str,
    nonce: &str,
) -> String {
    format!("{SIGNATURE_PREFIX}|{v}|{id}|{from}|{from_key}|{to}|{ts}|{eph}|{nonce}")
}

fn derive_key(dh_eph: &[u8; 32], dh_static: &[u8; 32], header: &str) -> [u8; 32] {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(dh_eph);
    ikm[32..].copy_from_slice(dh_static);
    let hk = Hkdf::<Sha256>::new(Some(SIGNATURE_PREFIX.as_bytes()), &ikm);
    let mut key = [0u8; 32];
    hk.expand(header.as_bytes(), &mut key)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}

/// Encrypt and sign `message` for `peer`.
pub fn seal(
    identity: &NodeIdentity,
    peer: &Peer,
    message: &LinkMessage,
    now: i64,
) -> Result<Envelope> {
    let plaintext = serde_json::to_vec(message)?;
    if plaintext.len() > MAX_PLAINTEXT {
        bail!(
            "message is {} bytes; the limit is {}",
            plaintext.len(),
            MAX_PLAINTEXT
        );
    }
    let peer_key = parse_public_key(&peer.public_key)?;
    let peer_x = x25519_public_from_ed25519(&peer_key)?;

    let eph_secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
    let eph_public = PublicKey::from(&eph_secret);
    let dh_eph = eph_secret.diffie_hellman(&peer_x);
    let dh_static = identity.x25519_secret().diffie_hellman(&peer_x);
    if !dh_eph.was_contributory() || !dh_static.was_contributory() {
        bail!("peer key is a low-order point");
    }

    let mut id = [0u8; 16];
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut id);
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let mut env = Envelope {
        v: VERSION,
        id: hex::encode(id),
        from: identity.short_id(),
        from_key: identity.public_key_hex(),
        to: peer.node_id.clone(),
        ts: now,
        eph: hex::encode(eph_public.as_bytes()),
        nonce: hex::encode(nonce),
        ct: String::new(),
        sig: String::new(),
    };
    let header = env.header();
    let key = derive_key(dh_eph.as_bytes(), dh_static.as_bytes(), &header);
    let ct = ChaCha20Poly1305::new_from_slice(&key)
        .context("cipher key")?
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: header.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("encryption failed"))?;
    env.sig = hex::encode(identity.sign(&env.signed_bytes(&ct)).to_bytes());
    env.ct = hex::encode(ct);
    Ok(env)
}

/// Why an envelope was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OpenError {
    #[error("not valid link JSON")]
    Malformed,
    #[error("unsupported link version {0}")]
    Version(u8),
    #[error("addressed to {0}, not this node")]
    WrongRecipient(String),
    #[error("sender {0} is not a paired peer")]
    UnknownSender(String),
    #[error("sender key does not match the paired key for {0}")]
    KeyMismatch(String),
    #[error("bad signature")]
    BadSignature,
    #[error("timestamp outside the allowed window")]
    Stale,
    #[error("message already received")]
    Replay,
    #[error("could not decrypt")]
    Decrypt,
}

/// Check and decrypt an envelope addressed to `identity`.
pub fn open(
    identity: &NodeIdentity,
    peers: &PeerBook,
    replay: &mut ReplayGuard,
    raw: &[u8],
    now: i64,
) -> Result<Opened, OpenError> {
    let env: Envelope = serde_json::from_slice(raw).map_err(|_| OpenError::Malformed)?;
    if env.v != VERSION {
        return Err(OpenError::Version(env.v));
    }
    if env.to != identity.short_id() {
        return Err(OpenError::WrongRecipient(env.to));
    }
    let peer = peers
        .get(&env.from)
        .ok_or_else(|| OpenError::UnknownSender(env.from.clone()))?;
    if !peer.public_key.eq_ignore_ascii_case(&env.from_key) {
        return Err(OpenError::KeyMismatch(env.from.clone()));
    }
    let sender_key =
        parse_public_key(&peer.public_key).map_err(|_| OpenError::KeyMismatch(env.from.clone()))?;

    let ct = hex::decode(&env.ct).map_err(|_| OpenError::Malformed)?;
    let sig_bytes: [u8; 64] = hex::decode(&env.sig)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(OpenError::BadSignature)?;
    NodeIdentity::verify(
        &sender_key,
        &env.signed_bytes(&ct),
        &Signature::from_bytes(&sig_bytes),
    )
    .map_err(|_| OpenError::BadSignature)?;

    if (now - env.ts).abs() > MAX_CLOCK_SKEW_SECS {
        return Err(OpenError::Stale);
    }

    let eph: [u8; 32] = hex::decode(&env.eph)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(OpenError::Malformed)?;
    let nonce: [u8; 12] = hex::decode(&env.nonce)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(OpenError::Malformed)?;
    let sender_x = x25519_public_from_ed25519(&sender_key)
        .map_err(|_| OpenError::KeyMismatch(env.from.clone()))?;
    let my_secret = identity.x25519_secret();
    let dh_eph = my_secret.diffie_hellman(&PublicKey::from(eph));
    let dh_static = my_secret.diffie_hellman(&sender_x);
    if !dh_eph.was_contributory() || !dh_static.was_contributory() {
        return Err(OpenError::Decrypt);
    }
    let header = env.header();
    let key = derive_key(dh_eph.as_bytes(), dh_static.as_bytes(), &header);
    let plaintext = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| OpenError::Decrypt)?
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: header.as_bytes(),
            },
        )
        .map_err(|_| OpenError::Decrypt)?;
    let message: LinkMessage =
        serde_json::from_slice(&plaintext).map_err(|_| OpenError::Malformed)?;

    // Only authentic messages reach the replay check, so a forger cannot
    // fill the cache.
    if !replay.check_and_record(&env.id, now) {
        return Err(OpenError::Replay);
    }

    Ok(Opened {
        id: env.id,
        from: env.from,
        from_label: peer.label.clone(),
        ts: env.ts,
        received_at: now,
        message,
    })
}

// ── Replay protection ──────────────────────────────────────────────────────

/// Remembers message ids for longer than the timestamp window, so a message
/// cannot be replayed while its timestamp is still accepted.
#[derive(Debug, Default)]
pub struct ReplayGuard {
    seen: HashMap<String, i64>,
}

impl ReplayGuard {
    /// True if `id` is new (and records it).
    pub fn check_and_record(&mut self, id: &str, now: i64) -> bool {
        if self.seen.len() > 1024 {
            self.seen.retain(|_, t| now - *t <= 2 * MAX_CLOCK_SKEW_SECS);
        }
        if self.seen.contains_key(id) {
            return false;
        }
        self.seen.insert(id.to_string(), now);
        true
    }
}

// ── Inbox ──────────────────────────────────────────────────────────────────

pub fn inbox_path() -> Result<PathBuf> {
    Ok(identity_storage::get_config_dir()?.join(INBOX_FILE))
}

/// Append a received message to `link-inbox.jsonl` (owner-only).
pub fn append_inbox(opened: &Opened) -> Result<()> {
    let path = inbox_path()?;
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&path)
        .with_context(|| format!("Cannot open {}", path.display()))?;
    writeln!(f, "{}", serde_json::to_string(opened)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (NodeIdentity, NodeIdentity, PeerBook, PeerBook) {
        let a = NodeIdentity::generate().unwrap();
        let b = NodeIdentity::generate().unwrap();
        let mut a_book = PeerBook::default();
        let mut b_book = PeerBook::default();
        a_book
            .add(&b.short_id(), &b.public_key_hex(), "b", 0)
            .unwrap();
        b_book
            .add(&a.short_id(), &a.public_key_hex(), "a", 0)
            .unwrap();
        (a, b, a_book, b_book)
    }

    fn text(s: &str) -> LinkMessage {
        LinkMessage {
            kind: "text".into(),
            body: serde_json::json!(s),
        }
    }

    #[test]
    fn x25519_keys_from_ed25519_agree() {
        let a = NodeIdentity::generate().unwrap();
        let b = NodeIdentity::generate().unwrap();
        let ab = a
            .x25519_secret()
            .diffie_hellman(&x25519_public_from_ed25519(b.public_key_bytes()).unwrap());
        let ba = b
            .x25519_secret()
            .diffie_hellman(&x25519_public_from_ed25519(a.public_key_bytes()).unwrap());
        assert_eq!(ab.as_bytes(), ba.as_bytes());
    }

    #[test]
    fn round_trip() {
        let (a, b, a_book, b_book) = pair();
        let env = seal(&a, a_book.get(&b.short_id()).unwrap(), &text("hello"), 1000).unwrap();
        let raw = serde_json::to_vec(&env).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("hello"));
        let opened = open(&b, &b_book, &mut ReplayGuard::default(), &raw, 1010).unwrap();
        assert_eq!(opened.message, text("hello"));
        assert_eq!(opened.from, a.short_id());
        assert_eq!(opened.from_label, "a");
    }

    #[test]
    fn replay_is_refused() {
        let (a, b, a_book, b_book) = pair();
        let raw = serde_json::to_vec(
            &seal(&a, a_book.get(&b.short_id()).unwrap(), &text("x"), 1000).unwrap(),
        )
        .unwrap();
        let mut guard = ReplayGuard::default();
        assert!(open(&b, &b_book, &mut guard, &raw, 1000).is_ok());
        assert_eq!(
            open(&b, &b_book, &mut guard, &raw, 1001),
            Err(OpenError::Replay)
        );
    }

    #[test]
    fn unpaired_sender_is_refused() {
        let (a, b, a_book, _) = pair();
        let raw = serde_json::to_vec(
            &seal(&a, a_book.get(&b.short_id()).unwrap(), &text("x"), 1000).unwrap(),
        )
        .unwrap();
        let err = open(
            &b,
            &PeerBook::default(),
            &mut ReplayGuard::default(),
            &raw,
            1000,
        )
        .unwrap_err();
        assert!(matches!(err, OpenError::UnknownSender(_)));
    }

    #[test]
    fn third_node_cannot_read_or_impersonate() {
        let (a, b, a_book, b_book) = pair();
        let c = NodeIdentity::generate().unwrap();
        let raw = serde_json::to_vec(
            &seal(&a, a_book.get(&b.short_id()).unwrap(), &text("x"), 1000).unwrap(),
        )
        .unwrap();
        // Not addressed to c.
        let mut c_book = PeerBook::default();
        c_book
            .add(&a.short_id(), &a.public_key_hex(), "a", 0)
            .unwrap();
        assert!(matches!(
            open(&c, &c_book, &mut ReplayGuard::default(), &raw, 1000),
            Err(OpenError::WrongRecipient(_))
        ));
        // c claims to be a, using its own key.
        let fake_peer = Peer {
            node_id: b.short_id(),
            public_key: b.public_key_hex(),
            label: String::new(),
            added_at: 0,
        };
        let mut env = seal(&c, &fake_peer, &text("x"), 1000).unwrap();
        env.from = a.short_id();
        let raw = serde_json::to_vec(&env).unwrap();
        assert!(matches!(
            open(&b, &b_book, &mut ReplayGuard::default(), &raw, 1000),
            Err(OpenError::KeyMismatch(_))
        ));
        // ... or with a's public key but c's signature.
        env.from_key = a.public_key_hex();
        let raw = serde_json::to_vec(&env).unwrap();
        assert_eq!(
            open(&b, &b_book, &mut ReplayGuard::default(), &raw, 1000),
            Err(OpenError::BadSignature)
        );
    }

    #[test]
    fn tampering_is_detected() {
        let (a, b, a_book, b_book) = pair();
        let env = seal(&a, a_book.get(&b.short_id()).unwrap(), &text("x"), 1000).unwrap();
        let mut ct = env.clone();
        let mut bytes = hex::decode(&ct.ct).unwrap();
        bytes[0] ^= 1;
        ct.ct = hex::encode(bytes);
        assert_eq!(
            open(
                &b,
                &b_book,
                &mut ReplayGuard::default(),
                &serde_json::to_vec(&ct).unwrap(),
                1000
            ),
            Err(OpenError::BadSignature)
        );
        let mut ts = env.clone();
        ts.ts += 1;
        assert_eq!(
            open(
                &b,
                &b_book,
                &mut ReplayGuard::default(),
                &serde_json::to_vec(&ts).unwrap(),
                1000
            ),
            Err(OpenError::BadSignature)
        );
    }

    #[test]
    fn old_messages_are_refused() {
        let (a, b, a_book, b_book) = pair();
        let raw = serde_json::to_vec(
            &seal(&a, a_book.get(&b.short_id()).unwrap(), &text("x"), 1000).unwrap(),
        )
        .unwrap();
        assert_eq!(
            open(
                &b,
                &b_book,
                &mut ReplayGuard::default(),
                &raw,
                1000 + MAX_CLOCK_SKEW_SECS + 1
            ),
            Err(OpenError::Stale)
        );
    }

    #[test]
    fn pairing_rejects_mismatched_id() {
        let a = NodeIdentity::generate().unwrap();
        let b = NodeIdentity::generate().unwrap();
        assert!(PeerBook::default()
            .add(&a.short_id(), &b.public_key_hex(), "", 0)
            .is_err());
    }
}
