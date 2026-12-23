//! Strict decoding of redirected Windows console tools, which write the OEM code page.

/// Decode OEM code-page bytes, or `None` when they are not valid in it.
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn decode(bytes: &[u8]) -> Option<String> {
    const MB_ERR_INVALID_CHARS: u32 = 8;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetOEMCP() -> u32;
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            source: *const u8,
            source_length: i32,
            target: *mut u16,
            target_length: i32,
        ) -> i32;
    }

    if bytes.is_empty() {
        return Some(String::new());
    }
    let length = i32::try_from(bytes.len()).ok()?;
    // Every OEM code page yields at most one UTF-16 unit per input byte.
    let mut units = vec![0_u16; bytes.len()];
    // SAFETY: both buffers are live and their exact lengths are passed.
    let written = unsafe {
        MultiByteToWideChar(
            GetOEMCP(),
            MB_ERR_INVALID_CHARS,
            bytes.as_ptr(),
            length,
            units.as_mut_ptr(),
            length,
        )
    };
    let written = usize::try_from(written).ok().filter(|count| *count > 0)?;
    String::from_utf16(units.get(..written)?).ok()
}

/// Hosts without a Windows code page accept only UTF-8, which covers portable fixtures.
#[cfg(not(windows))]
pub(crate) fn decode(bytes: &[u8]) -> Option<String> {
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}
