//! Operator approval for one exact network request that carries labelled data
//! (kbhh6.65).
//!
//! Information-flow control refuses to send file contents, secrets, or
//! anything a program chose after reading them. An approval lifts that refusal
//! for one request. It names the extension, the destination, the label of the
//! data and the label that steered the program, and it commits to every byte
//! of the request: method, URL, headers and body.
//!
//! - The commitment is an HMAC under a key only the operator and the runtime
//!   hold. A plain or publicly salted digest would let anyone who reads an
//!   approval test guesses of a short value.
//! - Each use is claimed before the request is sent, by creating a file that
//!   must not exist yet. Two runs cannot claim the same use, and a crash after
//!   the claim loses the use instead of allowing a second send.
//! - A redirect is a new request and needs its own approval.
//! - Validity is judged at one time per run, recorded for replay.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use url::Url;
use zeroize::Zeroizing;

use crate::deterministic_serde::{CanonicalValue, SchemaHash};
use crate::engine_object_id::ObjectDomain;
use crate::ifc_artifacts::Label;
use crate::signature_preimage::{
    SIGNATURE_SENTINEL, Signature, SignatureError, SignaturePreimage, SigningKey, VerificationKey,
    sign_object, verify_object,
};

pub const EGRESS_APPROVAL_SCHEMA_VERSION: &str = "franken-engine.egress-approval.v1";
pub const PENDING_EGRESS_SCHEMA_VERSION: &str = "franken-engine.pending-egress.v1";
/// Route name recorded for an approved request in the IFC audit.
pub const EGRESS_APPROVAL_ROUTE: &str = "operator-egress-approval";
pub const EGRESS_KEY_LEN: usize = 32;
const MAX_USES: u32 = 1_000;

/// One outgoing request, exactly as the transport receives it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    /// `None` for no body, which differs from an empty one.
    #[serde(with = "optional_hex")]
    pub body: Option<Vec<u8>>,
}

/// A request can hold protected data, so debug output shows only its size.
impl fmt::Debug for EgressRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EgressRequest({} body bytes)",
            self.body.as_ref().map_or(0, Vec::len)
        )
    }
}

mod optional_hex {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(value: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        value.as_ref().map(hex::encode).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|text| hex::decode(text).map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// Where a request goes. `Url` has already lower-cased the host, applied IDNA,
/// shortened IPv6 and removed a default port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressDestination {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
}

impl fmt::Display for EgressDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}://{}:{}",
            self.method, self.scheme, self.host, self.port
        )
    }
}

impl EgressRequest {
    /// `None` if the URL has no host the transport could reach.
    #[must_use]
    pub fn destination(&self) -> Option<EgressDestination> {
        let url = Url::parse(&self.url).ok()?;
        Some(EgressDestination {
            scheme: url.scheme().to_string(),
            host: url.host_str()?.to_string(),
            port: url.port_or_known_default()?,
            method: self.method.clone(),
        })
    }
}

/// The key that commitments are made under.
#[derive(Clone)]
pub struct EgressKey(Zeroizing<[u8; EGRESS_KEY_LEN]>);

impl fmt::Debug for EgressKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EgressKey(redacted)")
    }
}

impl EgressKey {
    #[must_use]
    pub fn from_bytes(bytes: [u8; EGRESS_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The key for one approval. A replay record holds only this, so it says
    /// nothing about any other approval made under the operator's key.
    fn for_approval(&self, approval_id: &str) -> OpeningKey {
        let mut mac = new_mac(self.0.as_slice());
        mac.update(b"franken-engine.egress-approval.opening-key.v1");
        mac.update(approval_id.as_bytes());
        OpeningKey(Zeroizing::new(mac.finalize().into_bytes().into()))
    }
}

/// Opens the commitment of one approval.
#[derive(Clone)]
struct OpeningKey(Zeroizing<[u8; EGRESS_KEY_LEN]>);

impl OpeningKey {
    /// Every field is preceded by its length, so no two requests share an
    /// encoding.
    fn commitment(&self, request: &EgressRequest) -> Hmac<Sha256> {
        let mut mac = new_mac(self.0.as_slice());
        let mut field = |bytes: &[u8]| {
            mac.update(&(bytes.len() as u64).to_be_bytes());
            mac.update(bytes);
        };
        field(request.method.as_bytes());
        field(request.url.as_bytes());
        field(&(request.headers.len() as u64).to_be_bytes());
        for (name, value) in &request.headers {
            field(name.as_bytes());
            field(value.as_bytes());
        }
        match &request.body {
            Some(body) => {
                field(b"body");
                field(body);
            }
            None => field(b"no body"),
        }
        mac
    }
}

fn new_mac(key: &[u8]) -> Hmac<Sha256> {
    <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length")
}

/// A refused request as the operator sees it. It holds the protected data, so
/// it is written only when the operator asks, never to the agent's report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingEgress {
    pub schema_version: String,
    pub extension_id: String,
    pub request: EgressRequest,
    /// Label of the request's contents.
    pub value_label: Label,
    /// Label of what the program had branched on by the time it sent.
    pub steered_by: Label,
}

/// What the operator decides, beyond the request itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalTerms {
    /// The highest label the operator accepts as having steered the program.
    pub steering_accepted: Label,
    pub max_uses: u32,
    pub not_before_ms: u64,
    pub not_after_ms: u64,
}

/// A signed permission to send one exact request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressApproval {
    pub schema_version: String,
    /// 32 random hex digits. Uses are counted against this name.
    pub approval_id: String,
    pub extension_id: String,
    pub destination: EgressDestination,
    /// Hex HMAC of the whole request.
    pub request_commitment: String,
    pub value_label: Label,
    pub steering_accepted: Label,
    pub max_uses: u32,
    pub not_before_ms: u64,
    pub not_after_ms: u64,
    pub authorized_by: VerificationKey,
    pub signature: Signature,
}

impl SignaturePreimage for EgressApproval {
    fn signature_domain(&self) -> ObjectDomain {
        ObjectDomain::EvidenceRecord
    }

    fn signature_schema(&self) -> &SchemaHash {
        static HASH: LazyLock<SchemaHash> =
            LazyLock::new(|| SchemaHash::from_definition(b"franken_engine_egress_approval_v1"));
        &HASH
    }

    fn unsigned_view(&self) -> CanonicalValue {
        let mut copy = self.clone();
        copy.signature = Signature::from_bytes(SIGNATURE_SENTINEL);
        CanonicalValue::Bytes(serde_json::to_vec(&copy).expect("an approval serializes"))
    }
}

/// Why an approval cannot be made or loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressApprovalError {
    UnsupportedSchema(String),
    MalformedId,
    NoDestination,
    InvalidUseCount(u32),
    InvalidWindow,
    NotYetValid,
    Expired,
    OtherExtension { approved: String },
    UntrustedApprover(VerificationKey),
    Signature(SignatureError),
    SteeringNotAccepted { steered_by: Label },
    Duplicate(String),
    OpeningKey,
}

impl fmt::Display for EgressApprovalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchema(found) => write!(f, "unsupported schema version `{found}`"),
            Self::MalformedId => f.write_str("the approval id is not 32 lower-case hex digits"),
            Self::NoDestination => f.write_str("the request has no usable destination"),
            Self::InvalidUseCount(count) => {
                write!(f, "use count {count} is not between 1 and {MAX_USES}")
            }
            Self::InvalidWindow => f.write_str("the approval ends before it starts"),
            Self::NotYetValid => f.write_str("the approval is not valid yet"),
            Self::Expired => f.write_str("the approval has expired"),
            Self::OtherExtension { approved } => {
                write!(f, "the approval is for extension `{approved}`")
            }
            Self::UntrustedApprover(key) => {
                write!(f, "the approval is signed by {key}, which is not trusted")
            }
            Self::Signature(error) => write!(f, "the approval's signature is invalid: {error}"),
            Self::SteeringNotAccepted { steered_by } => write!(
                f,
                "the program read {steered_by} data and branched on it before sending, so whether \
                 and when it sends can reveal that data; approving the request means accepting that"
            ),
            Self::Duplicate(id) => write!(f, "approval {id} was given twice"),
            Self::OpeningKey => f.write_str("the replay record lacks an approval's opening key"),
        }
    }
}

impl std::error::Error for EgressApprovalError {}

impl EgressApproval {
    /// Approve the request in `pending`. `id_entropy` must be fresh random
    /// bytes: reusing them would share one use count between two approvals.
    pub fn sign(
        pending: &PendingEgress,
        terms: &ApprovalTerms,
        id_entropy: [u8; 16],
        egress_key: &EgressKey,
        signing_key: &SigningKey,
    ) -> Result<Self, EgressApprovalError> {
        if pending.schema_version != PENDING_EGRESS_SCHEMA_VERSION {
            return Err(EgressApprovalError::UnsupportedSchema(
                pending.schema_version.clone(),
            ));
        }
        if !pending.steered_by.can_flow_to(&terms.steering_accepted) {
            return Err(EgressApprovalError::SteeringNotAccepted {
                steered_by: pending.steered_by.clone(),
            });
        }
        let approval_id = hex::encode(id_entropy);
        let commitment = egress_key
            .for_approval(&approval_id)
            .commitment(&pending.request);
        let mut approval = Self {
            schema_version: EGRESS_APPROVAL_SCHEMA_VERSION.to_string(),
            approval_id,
            extension_id: pending.extension_id.clone(),
            destination: pending
                .request
                .destination()
                .ok_or(EgressApprovalError::NoDestination)?,
            request_commitment: hex::encode(commitment.finalize().into_bytes()),
            value_label: pending.value_label.clone(),
            steering_accepted: terms.steering_accepted.clone(),
            max_uses: terms.max_uses,
            not_before_ms: terms.not_before_ms,
            not_after_ms: terms.not_after_ms,
            authorized_by: signing_key.verification_key(),
            signature: Signature::from_bytes(SIGNATURE_SENTINEL),
        };
        approval.check_shape()?;
        approval.signature =
            sign_object(&approval, signing_key).map_err(EgressApprovalError::Signature)?;
        Ok(approval)
    }

    fn check_shape(&self) -> Result<(), EgressApprovalError> {
        if self.schema_version != EGRESS_APPROVAL_SCHEMA_VERSION {
            return Err(EgressApprovalError::UnsupportedSchema(
                self.schema_version.clone(),
            ));
        }
        // The id becomes a file name.
        let hex_digit = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
        if self.approval_id.len() != 32 || !self.approval_id.bytes().all(hex_digit) {
            return Err(EgressApprovalError::MalformedId);
        }
        if !(1..=MAX_USES).contains(&self.max_uses) {
            return Err(EgressApprovalError::InvalidUseCount(self.max_uses));
        }
        if self.not_before_ms > self.not_after_ms {
            return Err(EgressApprovalError::InvalidWindow);
        }
        Ok(())
    }

    fn check(
        &self,
        extension_id: &str,
        approvers: &[VerificationKey],
        now_ms: u64,
    ) -> Result<(), EgressApprovalError> {
        self.check_shape()?;
        if !approvers.contains(&self.authorized_by) {
            return Err(EgressApprovalError::UntrustedApprover(
                self.authorized_by.clone(),
            ));
        }
        verify_object(self, &self.authorized_by, &self.signature)
            .map_err(EgressApprovalError::Signature)?;
        if self.extension_id != extension_id {
            return Err(EgressApprovalError::OtherExtension {
                approved: self.extension_id.clone(),
            });
        }
        if now_ms < self.not_before_ms {
            return Err(EgressApprovalError::NotYetValid);
        }
        if now_ms > self.not_after_ms {
            return Err(EgressApprovalError::Expired);
        }
        Ok(())
    }
}

/// Why no loaded approval covers a request. Ordered by how close the closest
/// approval came.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressRefusal {
    NoApproval,
    OtherDestination,
    OtherValue,
    ValueLabelAboveApproval,
    SteeringNotApproved,
    AlreadyUsed,
    /// The use could not be recorded, so nothing was sent.
    UseNotRecorded,
}

impl fmt::Display for EgressRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoApproval => "no approval was given",
            Self::OtherDestination => "the approvals are for other destinations",
            Self::OtherValue => "the approval for this destination is for a different request",
            Self::ValueLabelAboveApproval => "the data has a higher label than was approved",
            Self::SteeringNotApproved => {
                "the program branched on protected data, and the approval does not accept that"
            }
            Self::AlreadyUsed => "the approval has no uses left",
            Self::UseNotRecorded => "the use could not be recorded",
        })
    }
}

/// The first refused request of a run, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedEgress {
    pub pending: PendingEgress,
    pub reason: EgressRefusal,
}

/// What strict replay needs to reach the same decisions without the operator's
/// key and without spending a use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressReplay {
    pub approvals: Vec<EgressApproval>,
    /// One hex key per approval, in the same order.
    pub opening_keys: Vec<String>,
    pub approvers: Vec<VerificationKey>,
    pub checked_at_ms: u64,
    /// Approval ids in the order their requests were sent. A replay may use
    /// each approval exactly this often, whatever other runs did meanwhile.
    pub admitted: Vec<String>,
}

struct LoadedApproval {
    approval: EgressApproval,
    opening_key: OpeningKey,
    uses: UseRecord,
}

/// Where the uses of one approval are counted.
enum UseRecord {
    /// `<approval id>.use-<n>` files in this directory.
    Directory(PathBuf),
    /// Uses left, for replay.
    Memory(Mutex<usize>),
}

impl UseRecord {
    fn file(directory: &Path, id: &str, number: u32) -> PathBuf {
        directory.join(format!("{id}.use-{number}"))
    }

    fn claim(&self, approval: &EgressApproval) -> Result<(), EgressRefusal> {
        match self {
            Self::Directory(directory) => {
                for number in 1..=approval.max_uses {
                    let path = Self::file(directory, &approval.approval_id, number);
                    match std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(path)
                    {
                        // The name is what counts, so the directory entry must
                        // be on disk before the request leaves.
                        Ok(file) => {
                            return file
                                .sync_all()
                                .and_then(|()| std::fs::File::open(directory)?.sync_all())
                                .map_err(|_| EgressRefusal::UseNotRecorded);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(_) => return Err(EgressRefusal::UseNotRecorded),
                    }
                }
                Err(EgressRefusal::AlreadyUsed)
            }
            Self::Memory(left) => {
                let mut left = left.lock().map_err(|_| EgressRefusal::UseNotRecorded)?;
                *left = left.checked_sub(1).ok_or(EgressRefusal::AlreadyUsed)?;
                Ok(())
            }
        }
    }
}

/// The approvals of one run, checked when it is built.
pub struct EgressGate {
    extension_id: String,
    approvals: Vec<LoadedApproval>,
    approvers: Vec<VerificationKey>,
    checked_at_ms: u64,
    admitted: Mutex<Vec<String>>,
    refused: Mutex<Option<RefusedEgress>>,
}

impl fmt::Debug for EgressGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressGate")
            .field("extension_id", &self.extension_id)
            .field("approvals", &self.approvals.len())
            .finish_non_exhaustive()
    }
}

impl EgressGate {
    /// A gate with no approvals. It refuses like an ordinary run and keeps the
    /// first refused request for the operator.
    #[must_use]
    pub fn capturing(extension_id: &str) -> Self {
        Self {
            extension_id: extension_id.to_string(),
            approvals: Vec::new(),
            approvers: Vec::new(),
            checked_at_ms: 0,
            admitted: Mutex::default(),
            refused: Mutex::default(),
        }
    }

    /// Check every approval for this run. Each comes with the directory its
    /// uses are recorded in, which the guest must not be able to write.
    pub fn load(
        extension_id: &str,
        approvals: Vec<(EgressApproval, PathBuf)>,
        approvers: Vec<VerificationKey>,
        egress_key: &EgressKey,
        now_ms: u64,
    ) -> Result<Self, EgressApprovalError> {
        let loaded = approvals
            .into_iter()
            .map(|(approval, directory)| LoadedApproval {
                opening_key: egress_key.for_approval(&approval.approval_id),
                approval,
                uses: UseRecord::Directory(directory),
            })
            .collect();
        Self::checked(extension_id, loaded, approvers, now_ms)
    }

    /// Rebuild the gate of a recorded run. It touches no files.
    pub fn for_replay(
        extension_id: &str,
        replay: &EgressReplay,
    ) -> Result<Self, EgressApprovalError> {
        if replay.opening_keys.len() != replay.approvals.len() {
            return Err(EgressApprovalError::OpeningKey);
        }
        let loaded = replay
            .approvals
            .iter()
            .zip(&replay.opening_keys)
            .map(|(approval, key)| {
                let mut opening_key = Zeroizing::new([0u8; EGRESS_KEY_LEN]);
                hex::decode_to_slice(key, opening_key.as_mut_slice())
                    .map_err(|_| EgressApprovalError::OpeningKey)?;
                Ok(LoadedApproval {
                    approval: approval.clone(),
                    opening_key: OpeningKey(opening_key),
                    uses: UseRecord::Memory(Mutex::new(
                        replay
                            .admitted
                            .iter()
                            .filter(|id| **id == approval.approval_id)
                            .count(),
                    )),
                })
            })
            .collect::<Result<_, _>>()?;
        Self::checked(
            extension_id,
            loaded,
            replay.approvers.clone(),
            replay.checked_at_ms,
        )
    }

    fn checked(
        extension_id: &str,
        approvals: Vec<LoadedApproval>,
        approvers: Vec<VerificationKey>,
        checked_at_ms: u64,
    ) -> Result<Self, EgressApprovalError> {
        let mut ids = BTreeSet::new();
        for LoadedApproval { approval, .. } in &approvals {
            approval.check(extension_id, &approvers, checked_at_ms)?;
            if !ids.insert(&approval.approval_id) {
                return Err(EgressApprovalError::Duplicate(approval.approval_id.clone()));
            }
        }
        Ok(Self {
            extension_id: extension_id.to_string(),
            approvals,
            approvers,
            checked_at_ms,
            admitted: Mutex::default(),
            refused: Mutex::default(),
        })
    }

    /// Claim one use of an approval for exactly this request and return the
    /// approval's id. The caller must send the request, or give up the use.
    pub fn admit(
        &self,
        request: &EgressRequest,
        value_label: &Label,
        steered_by: &Label,
    ) -> Result<String, EgressRefusal> {
        let mut closest = EgressRefusal::NoApproval;
        for loaded in &self.approvals {
            match Self::try_one(loaded, request, value_label, steered_by) {
                Ok(()) => {
                    let id = loaded.approval.approval_id.clone();
                    if let Ok(mut admitted) = self.admitted.lock() {
                        admitted.push(id.clone());
                    }
                    return Ok(id);
                }
                Err(refusal) => closest = closest.max(refusal),
            }
        }
        if let Ok(mut refused) = self.refused.lock()
            && refused.is_none()
        {
            *refused = Some(RefusedEgress {
                pending: PendingEgress {
                    schema_version: PENDING_EGRESS_SCHEMA_VERSION.to_string(),
                    extension_id: self.extension_id.clone(),
                    request: request.clone(),
                    value_label: value_label.clone(),
                    steered_by: steered_by.clone(),
                },
                reason: closest,
            });
        }
        Err(closest)
    }

    fn try_one(
        LoadedApproval {
            approval,
            opening_key,
            uses,
        }: &LoadedApproval,
        request: &EgressRequest,
        value_label: &Label,
        steered_by: &Label,
    ) -> Result<(), EgressRefusal> {
        if request.destination().as_ref() != Some(&approval.destination) {
            return Err(EgressRefusal::OtherDestination);
        }
        // An undecodable commitment matches nothing.
        let committed = hex::decode(&approval.request_commitment).unwrap_or_default();
        opening_key
            .commitment(request)
            .verify_slice(&committed)
            .map_err(|_| EgressRefusal::OtherValue)?;
        if !value_label.can_flow_to(&approval.value_label) {
            return Err(EgressRefusal::ValueLabelAboveApproval);
        }
        if !steered_by.can_flow_to(&approval.steering_accepted) {
            return Err(EgressRefusal::SteeringNotApproved);
        }
        uses.claim(approval)
    }

    /// The first refused request, if any.
    #[must_use]
    pub fn refused(&self) -> Option<RefusedEgress> {
        self.refused.lock().ok()?.clone()
    }

    /// Ids of the approvals used, in order.
    #[must_use]
    pub fn admitted(&self) -> Vec<String> {
        self.admitted
            .lock()
            .map(|admitted| admitted.clone())
            .unwrap_or_default()
    }

    /// Recorded even without approvals: a gate moves the decision on a `fetch`
    /// from its arguments to the request, and the refusal is recorded there.
    #[must_use]
    pub fn replay_record(&self) -> EgressReplay {
        EgressReplay {
            approvals: self
                .approvals
                .iter()
                .map(|loaded| loaded.approval.clone())
                .collect(),
            opening_keys: self
                .approvals
                .iter()
                .map(|loaded| hex::encode(loaded.opening_key.0.as_slice()))
                .collect(),
            approvers: self.approvers.clone(),
            checked_at_ms: self.checked_at_ms,
            admitted: self.admitted(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000;

    fn operator() -> SigningKey {
        SigningKey::from_bytes([7; 32]).unwrap()
    }

    fn egress_key() -> EgressKey {
        EgressKey::from_bytes([9; EGRESS_KEY_LEN])
    }

    fn request(url: &str, body: &str) -> EgressRequest {
        EgressRequest {
            method: "POST".to_string(),
            url: Url::parse(url).unwrap().to_string(),
            headers: vec![("content-type".to_string(), "text/plain".to_string())],
            body: Some(body.as_bytes().to_vec()),
        }
    }

    fn pending(request: EgressRequest, steered_by: Label) -> PendingEgress {
        PendingEgress {
            schema_version: PENDING_EGRESS_SCHEMA_VERSION.to_string(),
            extension_id: "agent".to_string(),
            request,
            value_label: Label::Internal,
            steered_by,
        }
    }

    fn terms() -> ApprovalTerms {
        ApprovalTerms {
            steering_accepted: Label::Public,
            max_uses: 1,
            not_before_ms: NOW - 1,
            not_after_ms: NOW + 1,
        }
    }

    fn approve(request: EgressRequest, terms: &ApprovalTerms, id: u8) -> EgressApproval {
        EgressApproval::sign(
            &pending(request, Label::Public),
            terms,
            [id; 16],
            &egress_key(),
            &operator(),
        )
        .unwrap()
    }

    fn load(
        approvals: Vec<EgressApproval>,
        directory: &Path,
    ) -> Result<EgressGate, EgressApprovalError> {
        EgressGate::load(
            "agent",
            approvals
                .into_iter()
                .map(|approval| (approval, directory.to_path_buf()))
                .collect(),
            vec![operator().verification_key()],
            &egress_key(),
            NOW,
        )
    }

    #[test]
    fn one_approval_sends_one_request_once() {
        let directory = tempfile::tempdir().unwrap();
        let sent = request("https://service.test/in", "4711");
        let approval = approve(sent.clone(), &terms(), 1);
        let gate = load(vec![approval.clone()], directory.path()).unwrap();
        let admit = |gate: &EgressGate, request: &EgressRequest| {
            gate.admit(request, &Label::Internal, &Label::Public)
        };

        for (other, reason) in [
            (
                request("https://other.test/in", "4711"),
                EgressRefusal::OtherDestination,
            ),
            (
                request("http://service.test:443/in", "4711"),
                EgressRefusal::OtherDestination,
            ),
            (
                EgressRequest {
                    method: "PUT".to_string(),
                    ..sent.clone()
                },
                EgressRefusal::OtherDestination,
            ),
            (
                request("https://service.test/in", "4712"),
                EgressRefusal::OtherValue,
            ),
            (
                request("https://service.test/out", "4711"),
                EgressRefusal::OtherValue,
            ),
            (
                EgressRequest {
                    headers: vec![("x-extra".to_string(), "4711".to_string())],
                    ..sent.clone()
                },
                EgressRefusal::OtherValue,
            ),
            (
                EgressRequest {
                    body: None,
                    ..sent.clone()
                },
                EgressRefusal::OtherValue,
            ),
        ] {
            assert_eq!(admit(&gate, &other), Err(reason), "{}", other.url);
        }
        assert_eq!(
            gate.admit(&sent, &Label::Secret, &Label::Public),
            Err(EgressRefusal::ValueLabelAboveApproval)
        );
        assert_eq!(
            gate.admit(&sent, &Label::Internal, &Label::Internal),
            Err(EgressRefusal::SteeringNotApproved)
        );

        // None of the refusals spent the use.
        assert_eq!(admit(&gate, &sent), Ok(approval.approval_id.clone()));
        assert_eq!(admit(&gate, &sent), Err(EgressRefusal::AlreadyUsed));
        // A later run finds it spent.
        let later = load(vec![approval], directory.path()).unwrap();
        assert_eq!(admit(&later, &sent), Err(EgressRefusal::AlreadyUsed));
    }

    #[test]
    fn unusable_approvals_are_refused_before_the_run() {
        let directory = tempfile::tempdir().unwrap();
        let sent = request("https://service.test/in", "4711");
        let good = approve(sent.clone(), &terms(), 1);
        let refusal = |approval: EgressApproval| {
            load(vec![approval], directory.path())
                .map(|_| ())
                .unwrap_err()
        };

        let mut changed = good.clone();
        changed.max_uses = 2;
        assert!(matches!(
            refusal(changed),
            EgressApprovalError::Signature(_)
        ));
        let stranger = SigningKey::from_bytes([8; 32]).unwrap();
        let signed_by_stranger = EgressApproval::sign(
            &pending(sent.clone(), Label::Public),
            &terms(),
            [2; 16],
            &egress_key(),
            &stranger,
        )
        .unwrap();
        assert_eq!(
            refusal(signed_by_stranger.clone()),
            EgressApprovalError::UntrustedApprover(stranger.verification_key())
        );
        // Naming a trusted key does not make the signature theirs.
        let mut posing = signed_by_stranger;
        posing.authorized_by = operator().verification_key();
        assert!(matches!(refusal(posing), EgressApprovalError::Signature(_)));

        let window = |not_before_ms, not_after_ms| ApprovalTerms {
            not_before_ms,
            not_after_ms,
            ..terms()
        };
        assert_eq!(
            refusal(approve(sent.clone(), &window(0, NOW - 1), 3)),
            EgressApprovalError::Expired
        );
        assert_eq!(
            refusal(approve(sent.clone(), &window(NOW + 1, NOW + 2), 4)),
            EgressApprovalError::NotYetValid
        );
        assert_eq!(
            load(vec![good.clone(), good.clone()], directory.path())
                .map(|_| ())
                .unwrap_err(),
            EgressApprovalError::Duplicate(good.approval_id.clone())
        );
        assert_eq!(
            EgressGate::load(
                "another-agent",
                vec![(good, directory.path().to_path_buf())],
                vec![operator().verification_key()],
                &egress_key(),
                NOW,
            )
            .map(|_| ())
            .unwrap_err(),
            EgressApprovalError::OtherExtension {
                approved: "agent".to_string()
            }
        );
        let mut escaping = approve(sent, &terms(), 5);
        escaping.approval_id = "../../etc/cron.d/0123456789abcdef".to_string();
        assert_eq!(refusal(escaping), EgressApprovalError::MalformedId);
    }

    #[test]
    fn steering_must_be_accepted_by_name() {
        let refused = pending(request("https://service.test/in", "4711"), Label::Internal);
        let sign = |steering_accepted| {
            EgressApproval::sign(
                &refused,
                &ApprovalTerms {
                    steering_accepted,
                    ..terms()
                },
                [1; 16],
                &egress_key(),
                &operator(),
            )
        };
        assert_eq!(
            sign(Label::Public),
            Err(EgressApprovalError::SteeringNotAccepted {
                steered_by: Label::Internal
            })
        );
        let directory = tempfile::tempdir().unwrap();
        let gate = load(vec![sign(Label::Internal).unwrap()], directory.path()).unwrap();
        assert!(
            gate.admit(&refused.request, &Label::Internal, &Label::Internal)
                .is_ok()
        );
    }

    #[test]
    fn concurrent_claims_never_exceed_the_use_count() {
        let directory = tempfile::tempdir().unwrap();
        let sent = request("https://service.test/in", "4711");
        let approval = approve(
            sent.clone(),
            &ApprovalTerms {
                max_uses: 3,
                ..terms()
            },
            1,
        );
        let barrier = std::sync::Barrier::new(16);
        let sends = std::thread::scope(|scope| {
            let claims: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        // Each thread stands for a separate process.
                        let gate = load(vec![approval.clone()], directory.path()).unwrap();
                        barrier.wait();
                        gate.admit(&sent, &Label::Internal, &Label::Public).is_ok()
                    })
                })
                .collect();
            claims
                .into_iter()
                .map(|claim| claim.join().unwrap())
                .filter(|sent| *sent)
                .count()
        });
        assert_eq!(sends, 3);
    }

    #[test]
    fn an_unwritable_use_record_sends_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let sent = request("https://service.test/in", "4711");
        let gate = load(
            vec![approve(sent.clone(), &terms(), 1)],
            &directory.path().join("missing"),
        )
        .unwrap();
        assert_eq!(
            gate.admit(&sent, &Label::Internal, &Label::Public),
            Err(EgressRefusal::UseNotRecorded)
        );
        assert!(gate.admitted().is_empty());
    }

    #[test]
    fn destinations_compare_by_meaning() {
        let same = |a: &str, b: &str| {
            assert_eq!(request(a, "").destination(), request(b, "").destination());
        };
        same("https://Service.Test/in", "https://service.test:443/in");
        same("http://[0:0:0:0:0:0:0:1]:8080/", "http://[::1]:8080/");
        same("http://service.test/", "http://service.test:80/");
        assert_ne!(
            request("http://service.test/", "").destination(),
            request("https://service.test/", "").destination()
        );
        assert_eq!(
            EgressRequest {
                url: "not a url".to_string(),
                ..request("http://a.test/", "")
            }
            .destination(),
            None
        );
    }

    #[test]
    fn an_approval_does_not_confirm_guesses() {
        let sent = request("https://service.test/in", "4711");
        let approval = approve(sent, &terms(), 1);
        let text = serde_json::to_string(&approval).unwrap();
        assert!(!text.contains("4711"));
        // Everything in the approval is public, so try each value under every
        // key derivable from it: none, its own id, and the public key.
        for guess in 0..10_000 {
            let guess = request("https://service.test/in", &format!("{guess:04}"));
            for key in [
                [0; EGRESS_KEY_LEN],
                *approval.authorized_by.as_bytes(),
                *EgressKey::from_bytes([0; EGRESS_KEY_LEN])
                    .for_approval(&approval.approval_id)
                    .0,
            ] {
                let tried = OpeningKey(Zeroizing::new(key)).commitment(&guess);
                assert_ne!(
                    hex::encode(tried.finalize().into_bytes()),
                    approval.request_commitment
                );
            }
        }
    }

    #[test]
    fn replay_repeats_the_decisions_without_files_or_the_operators_key() {
        let directory = tempfile::tempdir().unwrap();
        let sent = request("https://service.test/in", "4711");
        let approval = approve(sent.clone(), &terms(), 1);
        let gate = load(vec![approval.clone()], directory.path()).unwrap();
        // Starts while the use is free, and loses it to the other run.
        let raced = load(vec![approval], directory.path()).unwrap();
        gate.admit(&sent, &Label::Internal, &Label::Public).unwrap();
        for refused in [&gate, &raced] {
            assert_eq!(
                refused.admit(&sent, &Label::Internal, &Label::Public),
                Err(EgressRefusal::AlreadyUsed)
            );
        }
        let record = gate.replay_record();
        let text = serde_json::to_string(&record).unwrap();
        assert!(!text.contains(&hex::encode([9; EGRESS_KEY_LEN])));

        let record: EgressReplay = serde_json::from_str(&text).unwrap();
        let replayed = EgressGate::for_replay("agent", &record).unwrap();
        replayed
            .admit(&sent, &Label::Internal, &Label::Public)
            .unwrap();
        assert_eq!(
            replayed.admit(&sent, &Label::Internal, &Label::Public),
            Err(EgressRefusal::AlreadyUsed)
        );
        assert_eq!(replayed.replay_record(), record);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);

        let raced = EgressGate::for_replay("agent", &raced.replay_record()).unwrap();
        assert_eq!(
            raced.admit(&sent, &Label::Internal, &Label::Public),
            Err(EgressRefusal::AlreadyUsed)
        );
    }

    #[test]
    fn the_first_refused_request_is_kept_for_the_operator() {
        let gate = EgressGate::capturing("agent");
        let first = request("https://service.test/in", "4711");
        for sent in [&first, &request("https://other.test/", "x")] {
            assert_eq!(
                gate.admit(sent, &Label::Internal, &Label::Internal),
                Err(EgressRefusal::NoApproval)
            );
        }
        let refused = gate.refused().unwrap();
        assert_eq!(refused.pending, pending(first, Label::Internal));
        let replayed = EgressGate::for_replay("agent", &gate.replay_record()).unwrap();
        assert_eq!(
            replayed.admit(&refused.pending.request, &Label::Internal, &Label::Internal),
            Err(EgressRefusal::NoApproval)
        );
        assert_eq!(replayed.refused(), Some(refused.clone()));
        assert!(!format!("{refused:?}").contains("4711"));
        let text = serde_json::to_string(&refused.pending).unwrap();
        assert_eq!(
            serde_json::from_str::<PendingEgress>(&text).unwrap(),
            refused.pending
        );
    }
}
