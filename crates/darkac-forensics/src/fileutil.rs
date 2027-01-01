use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HashError {
    #[error("file is larger than the configured limit of {limit_mb} MB")]
    TooLarge { limit_mb: u64 },
    #[error("could not read file: {0}")]
    Io(String),
}

/// Compute the SHA-256 of a file without loading it fully into memory.
/// Files larger than `max_bytes` are refused (never partially hashed).
pub fn hash_file_sha256(path: &Path, max_bytes: u64) -> Result<String, HashError> {
    let mut file = File::open(path).map_err(|e| HashError::Io(e.to_string()))?;
    let len = file
        .metadata()
        .map_err(|e| HashError::Io(e.to_string()))?
        .len();
    if max_bytes > 0 && len > max_bytes {
        return Err(HashError::TooLarge {
            limit_mb: (max_bytes / (1024 * 1024)).max(1),
        });
    }
    // Rewind so this also works if the caller passed a file positioned mid-stream.
    let _ = file.seek(SeekFrom::Start(0));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| HashError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn sha256_of_known_bytes_matches_reference() {
        let dir = std::env::temp_dir().join(format!("darkac-hash-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("abc.txt");
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(b"abc").unwrap();
        drop(f);
        // SHA-256("abc") from FIPS 180-4 test vectors.
        let h = hash_file_sha256(&p, 1024).unwrap();
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_files_over_limit() {
        let dir = std::env::temp_dir().join(format!("darkac-hash-limit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("big.bin");
        std::fs::write(&p, vec![0u8; 2048]).unwrap();
        let err = hash_file_sha256(&p, 1024).unwrap_err();
        assert!(matches!(err, HashError::TooLarge { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_file_is_an_error() {
        let p = std::env::temp_dir().join("darkac-definitely-missing-file.bin");
        assert!(matches!(hash_file_sha256(&p, 1024), Err(HashError::Io(_))));
    }
}
