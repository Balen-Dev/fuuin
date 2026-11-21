use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Size of each read when hashing a file. Files are never read whole.
const CHUNK_SIZE: usize = 64 * 1024;

/// Returns the lowercase hex SHA-256 digest of the file at `path`.
///
/// The file is streamed in fixed 64 KiB chunks, so memory use is constant
/// regardless of file size.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    sha256_reader(File::open(path)?)
}

/// [`sha256_file`] over any reader, such as an already-open file.
pub fn sha256_reader(mut file: impl Read) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::sha256_file;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::path::{Path, PathBuf};

    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    /// Writes `contents` to a uniquely named file in the OS temp directory and
    /// returns its path. The caller is responsible for removing it.
    fn write_temp(name: &str, contents: &[u8]) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("fuuin-hash-test-{}-{}", std::process::id(), name));
        fs::write(&path, contents).expect("write temp file");
        path
    }

    struct TempFile(PathBuf);

    impl TempFile {
        fn new(name: &str, contents: &[u8]) -> Self {
            Self(write_temp(name, contents))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn empty_file_matches_known_vector() {
        let file = TempFile::new("empty", b"");
        let digest = sha256_file(file.path()).expect("hash empty file");
        assert_eq!(digest, EMPTY_SHA256);
    }

    #[test]
    fn abc_matches_known_vector() {
        let file = TempFile::new("abc", b"abc");
        let digest = sha256_file(file.path()).expect("hash abc file");
        assert_eq!(digest, ABC_SHA256);
    }

    #[test]
    fn file_larger_than_one_chunk_matches_single_shot_digest() {
        // 200,000 bytes is well above the 64 KiB read chunk, so the streaming
        // path must feed multiple chunks into the hasher.
        let contents: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let expected = format!("{:x}", Sha256::digest(&contents));

        let file = TempFile::new("large", &contents);
        let digest = sha256_file(file.path()).expect("hash large file");
        assert_eq!(digest, expected);
    }

    #[test]
    fn missing_file_returns_error() {
        let path = std::env::temp_dir().join(format!(
            "fuuin-hash-test-{}-does-not-exist",
            std::process::id()
        ));
        assert!(sha256_file(&path).is_err());
    }
}
