//! Random bytes from the kernel. aws-lc's generator measures timing noise for a tenth of a
//! second before its first byte, so only TLS pays for that.

pub fn fill(bytes: &mut [u8]) {
    // Linux gives up to 256 bytes at once and without interruption, once the pool is ready.
    assert!(bytes.len() <= 256);
    loop {
        // SAFETY: the pointer and the length describe `bytes`, which the call only writes.
        let count = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) };
        if usize::try_from(count) == Ok(bytes.len()) {
            return;
        }
        let error = std::io::Error::last_os_error();
        assert!(
            count < 0 && error.kind() == std::io::ErrorKind::Interrupted,
            "the operating system provides random numbers: {error}"
        );
    }
}

pub fn hex() -> String {
    let mut bytes = [0; 4];
    fill(&mut bytes);
    format!("{:08x}", u32::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_call_gives_other_bytes() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..100 {
            let mut bytes = [0; 32];
            fill(&mut bytes);
            assert!(seen.insert(bytes));
        }
        assert_eq!(hex().len(), 8);
        fill(&mut []);
    }
}
