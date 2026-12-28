//! Generic, durable, BLAKE3-linked evidence ledger.
//!
//! Hash-chain integrity is not signer authenticity, owner authorization, or encryption.
//! Payloads must be sanitized by the caller; do not append prompts, secrets, or private keys.

use fs2::FileExt;
use std::{
    error::Error,
    ffi::OsString,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const FILE_MAGIC: &[u8] = b"SOVLEDGER-BLAKE3-256\0\x01";
const EVENT_DOMAIN: &[u8] = b"sovereignty-evidence-event-v1\0BLAKE3-256\0";
const GENESIS_PAYLOAD: &[u8] = b"sovereignty-evidence-ledger-v1:BLAKE3-256";
const MAX_EVENT_TYPE_BYTES: usize = 256;
const MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const MAX_RECORD_BODY_BYTES: usize = MAX_PAYLOAD_BYTES + MAX_EVENT_TYPE_BYTES + 128;

/// BLAKE3-256 digest. The algorithm identifier is bound into the file magic and event domain.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Digest([u8; 32]);

impl Digest {
    pub const ZERO: Self = Self([0; 32]);

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        encode_hex(&self.0)
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encode_hex(&self.0))
    }
}

/// One verified event in the append-only ledger.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceEvent {
    pub sequence: u64,
    pub event_type: String,
    pub payload: Vec<u8>,
    pub previous_hash: Digest,
    pub event_hash: Digest,
}

/// Result of a complete ledger scan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerificationReport {
    /// Includes the genesis event.
    pub event_count: u64,
    pub head_hash: Digest,
}

/// Durable append-only ledger. Each operation obtains an OS-level exclusive lock,
/// re-reads and verifies the full chain, and only then appends.
#[derive(Clone, Debug)]
pub struct FileLedger {
    path: PathBuf,
    lock_path: PathBuf,
}

#[derive(Debug)]
pub enum LedgerError {
    Io(io::Error),
    InvalidPath,
    InsecurePermissions,
    InvalidMagic,
    TruncatedHeader,
    TruncatedRecord { offset: u64 },
    OversizedRecord,
    InvalidRecordLength,
    InvalidEventType,
    InvalidUtf8EventType,
    SequenceMismatch { expected: u64, actual: u64 },
    PreviousHashMismatch { sequence: u64 },
    HashMismatch { sequence: u64 },
    MissingGenesis,
    InvalidGenesis,
    LengthOverflow,
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::InvalidPath => f.write_str("ledger path is empty, a symlink, or not a regular file"),
            Self::InsecurePermissions => f.write_str("ledger permissions expose it to group or other users"),
            Self::InvalidMagic => f.write_str("ledger header or version is invalid"),
            Self::TruncatedHeader => f.write_str("ledger header is truncated"),
            Self::TruncatedRecord { offset } => write!(f, "ledger record is truncated at byte offset {offset}"),
            Self::OversizedRecord => f.write_str("ledger record exceeds the configured size limit"),
            Self::InvalidRecordLength => f.write_str("ledger record has an invalid internal length"),
            Self::InvalidEventType => f.write_str("event type is empty, too long, or contains NUL"),
            Self::InvalidUtf8EventType => f.write_str("event type is not valid UTF-8"),
            Self::SequenceMismatch { expected, actual } => {
                write!(f, "ledger sequence mismatch: expected {expected}, found {actual}")
            }
            Self::PreviousHashMismatch { sequence } => {
                write!(f, "previous-hash mismatch at sequence {sequence}")
            }
            Self::HashMismatch { sequence } => write!(f, "BLAKE3 event hash mismatch at sequence {sequence}"),
            Self::MissingGenesis => f.write_str("ledger has no genesis event"),
            Self::InvalidGenesis => f.write_str("ledger genesis event is invalid or duplicated"),
            Self::LengthOverflow => f.write_str("record length cannot be represented by the ledger format"),
        }
    }
}

impl Error for LedgerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for LedgerError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl FileLedger {
    /// Create a new ledger without overwriting an existing path. The file and lock
    /// are private to the current user on Unix-like systems.
    pub fn create(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let path = path.as_ref().to_path_buf();
        validate_path_shape(&path)?;
        let parent = parent_dir(&path);
        fs::create_dir_all(parent)?;

        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);

        let mut file = options.open(&path)?;
        file.write_all(FILE_MAGIC)?;
        file.sync_all()?;
        sync_parent(&path)?;
        drop(file);

        let ledger = Self::from_path(path);
        ledger.with_lock(|| {
            let genesis = make_event(0, "GENESIS", GENESIS_PAYLOAD, Digest::ZERO)?;
            ledger.append_record_unlocked(&genesis)
        })?;
        ledger.verify()?;
        Ok(ledger)
    }

    /// Open and fully verify an existing ledger. No repair or truncation is attempted.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let path = path.as_ref().to_path_buf();
        validate_existing_file(&path)?;
        let ledger = Self::from_path(path);
        ledger.verify()?;
        Ok(ledger)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append an event after verifying the complete current ledger under an
    /// exclusive cross-process lock. The returned sequence is durable after return.
    pub fn append(
        &self,
        event_type: &str,
        payload: impl AsRef<[u8]>,
    ) -> Result<EvidenceEvent, LedgerError> {
        validate_event(event_type, payload.as_ref())?;
        if event_type == "GENESIS" {
            return Err(LedgerError::InvalidGenesis);
        }

        self.with_lock(|| {
            let (report, _) = self.scan_unlocked(false)?;
            let event = make_event(
                report.event_count,
                event_type,
                payload.as_ref(),
                report.head_hash,
            )?;
            self.append_record_unlocked(&event)?;
            Ok(event)
        })
    }

    pub fn verify(&self) -> Result<VerificationReport, LedgerError> {
        self.with_lock(|| {
            let (report, _) = self.scan_unlocked(false)?;
            Ok(report)
        })
    }

    pub fn read_all(&self) -> Result<Vec<EvidenceEvent>, LedgerError> {
        self.with_lock(|| {
            let (_, events) = self.scan_unlocked(true)?;
            Ok(events)
        })
    }

    fn from_path(path: PathBuf) -> Self {
        let mut lock_name: OsString = path.as_os_str().to_os_string();
        lock_name.push(".lock");
        Self {
            path,
            lock_path: PathBuf::from(lock_name),
        }
    }

    fn with_lock<T>(
        &self,
        operation: impl FnOnce() -> Result<T, LedgerError>,
    ) -> Result<T, LedgerError> {
        if let Ok(metadata) = fs::symlink_metadata(&self.lock_path) {
            if metadata.file_type().is_symlink() {
                return Err(LedgerError::InvalidPath);
            }
        }

        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        options.mode(0o600);
        let lock = options.open(&self.lock_path)?;
        #[cfg(unix)]
        if lock.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err(LedgerError::InsecurePermissions);
        }
        FileExt::lock_exclusive(&lock)?;

        let result = operation();
        let unlock_result = FileExt::unlock(&lock);
        match (result, unlock_result) {
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(LedgerError::Io(error)),
            (Ok(value), Ok(())) => Ok(value),
        }
    }

    fn append_record_unlocked(&self, event: &EvidenceEvent) -> Result<(), LedgerError> {
        let record = encode_record(event)?;
        let mut file = OpenOptions::new().append(true).write(true).open(&self.path)?;
        file.write_all(&record)?;
        file.sync_all()?;
        sync_parent(&self.path)?;
        Ok(())
    }

    fn scan_unlocked(
        &self,
        collect_events: bool,
    ) -> Result<(VerificationReport, Vec<EvidenceEvent>), LedgerError> {
        let mut file = File::open(&self.path)?;
        let mut magic = vec![0u8; FILE_MAGIC.len()];
        file.read_exact(&mut magic).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                LedgerError::TruncatedHeader
            } else {
                LedgerError::Io(error)
            }
        })?;
        if magic.as_slice() != FILE_MAGIC {
            return Err(LedgerError::InvalidMagic);
        }

        let mut offset = FILE_MAGIC.len() as u64;
        let mut expected_sequence = 0u64;
        let mut previous_hash = Digest::ZERO;
        let mut events = Vec::new();

        loop {
            let mut length_bytes = [0u8; 4];
            match file.read(&mut length_bytes[..1])? {
                0 => break,
                1 => {}
                _ => unreachable!("one-byte read cannot return more than one byte"),
            }
            file.read_exact(&mut length_bytes[1..])
                .map_err(|error| truncated_if_eof(error, offset))?;

            let body_len = u32::from_be_bytes(length_bytes) as usize;
            if body_len > MAX_RECORD_BODY_BYTES {
                return Err(LedgerError::OversizedRecord);
            }
            if body_len < 78 {
                return Err(LedgerError::InvalidRecordLength);
            }
            let mut body = vec![0u8; body_len];
            file.read_exact(&mut body)
                .map_err(|error| truncated_if_eof(error, offset))?;

            let event = decode_record_body(&body)?;
            if event.sequence != expected_sequence {
                return Err(LedgerError::SequenceMismatch {
                    expected: expected_sequence,
                    actual: event.sequence,
                });
            }
            if event.previous_hash != previous_hash {
                return Err(LedgerError::PreviousHashMismatch {
                    sequence: event.sequence,
                });
            }
            if event.sequence == 0 {
                if event.event_type != "GENESIS"
                    || event.payload.as_slice() != GENESIS_PAYLOAD
                    || event.previous_hash != Digest::ZERO
                {
                    return Err(LedgerError::InvalidGenesis);
                }
            } else if event.event_type == "GENESIS" {
                return Err(LedgerError::InvalidGenesis);
            }

            let computed = hash_event(
                event.sequence,
                &event.event_type,
                &event.payload,
                event.previous_hash,
            )?;
            if computed != event.event_hash {
                return Err(LedgerError::HashMismatch {
                    sequence: event.sequence,
                });
            }

            previous_hash = event.event_hash;
            expected_sequence = expected_sequence
                .checked_add(1)
                .ok_or(LedgerError::LengthOverflow)?;
            if collect_events {
                events.push(event);
            }
            offset = offset
                .checked_add(4 + body_len as u64)
                .ok_or(LedgerError::LengthOverflow)?;
        }

        if expected_sequence == 0 {
            return Err(LedgerError::MissingGenesis);
        }
        Ok((
            VerificationReport {
                event_count: expected_sequence,
                head_hash: previous_hash,
            },
            events,
        ))
    }
}

/// BLAKE3-256 event hash:
/// BLAKE3(domain-with-algorithm-id || canonical(sequence,event_type,payload) || previous_hash).
/// Payload bytes are hashed verbatim; callers must canonicalize them before append.
pub fn hash_event(
    sequence: u64,
    event_type: &str,
    payload: &[u8],
    previous_hash: Digest,
) -> Result<Digest, LedgerError> {
    validate_event(event_type, payload)?;
    let mut canonical = Vec::with_capacity(
        EVENT_DOMAIN.len() + 8 + 8 + event_type.len() + 8 + payload.len(),
    );
    canonical.extend_from_slice(EVENT_DOMAIN);
    canonical.extend_from_slice(&sequence.to_be_bytes());
    canonical.extend_from_slice(&(event_type.len() as u64).to_be_bytes());
    canonical.extend_from_slice(event_type.as_bytes());
    canonical.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    canonical.extend_from_slice(payload);

    let mut hasher = blake3::Hasher::new();
    hasher.update(&canonical);
    hasher.update(previous_hash.as_bytes());
    Ok(Digest::from_bytes(*hasher.finalize().as_bytes()))
}

fn make_event(
    sequence: u64,
    event_type: &str,
    payload: &[u8],
    previous_hash: Digest,
) -> Result<EvidenceEvent, LedgerError> {
    let event_hash = hash_event(sequence, event_type, payload, previous_hash)?;
    Ok(EvidenceEvent {
        sequence,
        event_type: event_type.to_owned(),
        payload: payload.to_vec(),
        previous_hash,
        event_hash,
    })
}

fn validate_event(event_type: &str, payload: &[u8]) -> Result<(), LedgerError> {
    if event_type.is_empty()
        || event_type.len() > MAX_EVENT_TYPE_BYTES
        || event_type.as_bytes().contains(&0)
    {
        return Err(LedgerError::InvalidEventType);
    }
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(LedgerError::OversizedRecord);
    }
    Ok(())
}

fn encode_record(event: &EvidenceEvent) -> Result<Vec<u8>, LedgerError> {
    validate_event(&event.event_type, &event.payload)?;
    let body_len = 8usize
        .checked_add(2)
        .and_then(|n| n.checked_add(event.event_type.len()))
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(event.payload.len()))
        .and_then(|n| n.checked_add(32 + 32))
        .ok_or(LedgerError::LengthOverflow)?;
    let body_len_u32 = u32::try_from(body_len).map_err(|_| LedgerError::LengthOverflow)?;

    let mut output = Vec::with_capacity(4 + body_len);
    output.extend_from_slice(&body_len_u32.to_be_bytes());
    output.extend_from_slice(&event.sequence.to_be_bytes());
    output.extend_from_slice(
        &u16::try_from(event.event_type.len())
            .map_err(|_| LedgerError::LengthOverflow)?
            .to_be_bytes(),
    );
    output.extend_from_slice(event.event_type.as_bytes());
    output.extend_from_slice(
        &u32::try_from(event.payload.len())
            .map_err(|_| LedgerError::LengthOverflow)?
            .to_be_bytes(),
    );
    output.extend_from_slice(&event.payload);
    output.extend_from_slice(event.previous_hash.as_bytes());
    output.extend_from_slice(event.event_hash.as_bytes());
    Ok(output)
}

fn decode_record_body(body: &[u8]) -> Result<EvidenceEvent, LedgerError> {
    let mut cursor = 0usize;
    let sequence = u64::from_be_bytes(
        take(body, &mut cursor, 8)?
            .try_into()
            .map_err(|_| LedgerError::InvalidRecordLength)?,
    );
    let event_type_len = u16::from_be_bytes(
        take(body, &mut cursor, 2)?
            .try_into()
            .map_err(|_| LedgerError::InvalidRecordLength)?,
    ) as usize;
    let event_type = String::from_utf8(take(body, &mut cursor, event_type_len)?.to_vec())
        .map_err(|_| LedgerError::InvalidUtf8EventType)?;
    let payload_len = u32::from_be_bytes(
        take(body, &mut cursor, 4)?
            .try_into()
            .map_err(|_| LedgerError::InvalidRecordLength)?,
    ) as usize;
    if payload_len > MAX_PAYLOAD_BYTES {
        return Err(LedgerError::OversizedRecord);
    }
    let payload = take(body, &mut cursor, payload_len)?.to_vec();
    let previous_hash = Digest::from_bytes(
        take(body, &mut cursor, 32)?
            .try_into()
            .map_err(|_| LedgerError::InvalidRecordLength)?,
    );
    let event_hash = Digest::from_bytes(
        take(body, &mut cursor, 32)?
            .try_into()
            .map_err(|_| LedgerError::InvalidRecordLength)?,
    );
    if cursor != body.len() {
        return Err(LedgerError::InvalidRecordLength);
    }
    validate_event(&event_type, &payload)?;
    Ok(EvidenceEvent {
        sequence,
        event_type,
        payload,
        previous_hash,
        event_hash,
    })
}

fn take<'a>(bytes: &'a [u8], cursor: &mut usize, length: usize) -> Result<&'a [u8], LedgerError> {
    let end = cursor.checked_add(length).ok_or(LedgerError::LengthOverflow)?;
    if end > bytes.len() {
        return Err(LedgerError::InvalidRecordLength);
    }
    let value = &bytes[*cursor..end];
    *cursor = end;
    Ok(value)
}

fn truncated_if_eof(error: io::Error, offset: u64) -> LedgerError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        LedgerError::TruncatedRecord { offset }
    } else {
        LedgerError::Io(error)
    }
}

fn validate_path_shape(path: &Path) -> Result<(), LedgerError> {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return Err(LedgerError::InvalidPath);
    }
    Ok(())
}

fn validate_existing_file(path: &Path) -> Result<(), LedgerError> {
    validate_path_shape(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(LedgerError::InvalidPath);
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(LedgerError::InsecurePermissions);
    }
    Ok(())
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn sync_parent(path: &Path) -> Result<(), LedgerError> {
    #[cfg(unix)]
    File::open(parent_dir(path))?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(*byte >> 4) as usize] as char);
        output.push(HEX[(*byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
        thread,
    };

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    fn temp_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "sovereignty-evidence-{label}-{}-{}.ledger",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn cleanup(path: &Path) {
        let _ = fs::remove_file(path);
        let mut lock = path.as_os_str().to_os_string();
        lock.push(".lock");
        let _ = fs::remove_file(PathBuf::from(lock));
    }

    #[test]
    fn blake3_known_answer_vector_is_256_bit() {
        assert_eq!(
            blake3::hash(b"abc").to_hex().to_string(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        assert_eq!(Digest::ZERO.as_bytes().len(), 32);
    }

    #[test]
    fn append_reopen_and_verify_preserves_sequence_and_head() {
        let path = temp_path("roundtrip");
        let ledger = FileLedger::create(&path).unwrap();
        let first = ledger.append("SESSION_STARTED", b"session-1").unwrap();
        let second = ledger.append("SESSION_COMPLETED", b"session-1").unwrap();
        let report = ledger.verify().unwrap();
        assert_eq!(report.event_count, 3);
        assert_eq!(report.head_hash, second.event_hash);
        assert_eq!(second.previous_hash, first.event_hash);

        drop(ledger);
        let reopened = FileLedger::open(&path).unwrap();
        let events = reopened.read_all().unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].event_type, "GENESIS");
        assert_eq!(events[1].sequence, 1);
        assert_eq!(events[2].sequence, 2);
        cleanup(&path);
    }

    #[test]
    fn tampering_with_a_record_is_detected() {
        let path = temp_path("tamper");
        let ledger = FileLedger::create(&path).unwrap();
        ledger.append("OBSERVATION", b"original").unwrap();
        drop(ledger);

        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(&path, bytes).unwrap();

        assert!(matches!(
            FileLedger::open(&path),
            Err(LedgerError::HashMismatch { .. })
        ));
        cleanup(&path);
    }

    #[test]
    fn truncated_tail_fails_closed_without_repair() {
        let path = temp_path("truncated");
        let ledger = FileLedger::create(&path).unwrap();
        ledger.append("OBSERVATION", b"complete").unwrap();
        drop(ledger);

        let mut bytes = fs::read(&path).unwrap();
        bytes.pop();
        fs::write(&path, bytes).unwrap();

        assert!(matches!(
            FileLedger::open(&path),
            Err(LedgerError::TruncatedRecord { .. })
        ));
        cleanup(&path);
    }

    #[test]
    fn concurrent_appends_are_serialized_by_the_file_lock() {
        let path = temp_path("concurrent");
        let ledger = FileLedger::create(&path).unwrap();
        drop(ledger);

        let mut workers = Vec::new();
        for worker in 0..4u8 {
            let path = path.clone();
            workers.push(thread::spawn(move || {
                let ledger = FileLedger::open(&path).unwrap();
                for item in 0..10u8 {
                    ledger.append("CONCURRENT_TEST", [worker, item]).unwrap();
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }

        let ledger = FileLedger::open(&path).unwrap();
        assert_eq!(ledger.verify().unwrap().event_count, 41);
        cleanup(&path);
    }
}
