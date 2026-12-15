use core::slice;

/// Allocate `len` bytes in WASM linear memory for host/JS writes.
#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return core::ptr::null_mut();
    }
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    core::mem::forget(buf);
    ptr
}

/// Free `len` bytes previously allocated with `alloc`.
///
/// # Safety
/// `ptr` must originate from `alloc(len)` or be null when `len == 0`.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    unsafe {
        let _ = Vec::from_raw_parts(ptr, 0, len);
    }
}

/// Strip ANSI CSI and OSC escape sequences from `in_ptr[..in_len]`, writing clean bytes
/// into `out_ptr[..out_cap]`, and return the written byte count.
///
/// # Safety
/// Pointers must be valid for their respective byte lengths, or empty when length is zero.
#[no_mangle]
pub unsafe extern "C" fn strip_ansi(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> usize {
    if in_ptr.is_null() || in_len == 0 || out_ptr.is_null() || out_cap == 0 {
        return 0;
    }
    let input = unsafe { slice::from_raw_parts(in_ptr, in_len) };
    let out = unsafe { slice::from_raw_parts_mut(out_ptr, out_cap) };
    strip_ansi_slice(input, out)
}

pub fn strip_ansi_slice(input: &[u8], out: &mut [u8]) -> usize {
    let mut i = 0usize;
    let mut written = 0usize;
    while i < input.len() && written < out.len() {
        if input[i] == 0x1b && i + 1 < input.len() {
            let next = input[i + 1];
            if next == b'[' {
                // CSI sequence: ESC [ ... byte in 0x40..=0x7E
                i += 2;
                while i < input.len() {
                    let b = input[i];
                    i += 1;
                    if (0x40..=0x7e).contains(&b) {
                        break;
                    }
                }
                continue;
            } else if next == b']' {
                // OSC sequence: ESC ] ... (BEL or ESC \)
                i += 2;
                while i < input.len() {
                    if input[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if input[i] == 0x1b && i + 1 < input.len() && input[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
        }
        out[written] = input[i];
        written += 1;
        i += 1;
    }
    written
}

/// Classify each newline-delimited unified diff line into one ASCII tag byte:
/// `H` (diff/file header), `@` (hunk), `+` (addition), `-` (deletion), or ` ` (context).
///
/// # Safety
/// Pointers must be valid for their respective byte lengths, or empty when length is zero.
#[no_mangle]
pub unsafe extern "C" fn classify_diff_lines(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> usize {
    if in_ptr.is_null() || in_len == 0 || out_ptr.is_null() || out_cap == 0 {
        return 0;
    }
    let input = unsafe { slice::from_raw_parts(in_ptr, in_len) };
    let out = unsafe { slice::from_raw_parts_mut(out_ptr, out_cap) };
    classify_diff_slice(input, out)
}

pub fn classify_diff_slice(input: &[u8], out: &mut [u8]) -> usize {
    if input.is_empty() || out.is_empty() {
        return 0;
    }
    let mut count = 0usize;
    for line in input.split(|&b| b == b'\n') {
        if count >= out.len() {
            break;
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let tag = if line.starts_with(b"diff --git ")
            || line.starts_with(b"--- ")
            || line.starts_with(b"+++ ")
            || line.starts_with(b"index ")
            || line.starts_with(b"new file ")
            || line.starts_with(b"deleted file ")
            || line.starts_with(b"rename ")
        {
            b'H'
        } else if line.starts_with(b"@@") {
            b'@'
        } else if line.starts_with(b"+") {
            b'+'
        } else if line.starts_with(b"-") {
            b'-'
        } else {
            b' '
        };
        out[count] = tag;
        count += 1;
    }
    count
}

/// Count non-overlapping ASCII case-insensitive occurrences of `needle` inside `haystack`.
///
/// # Safety
/// Pointers must be valid for their respective byte lengths.
#[no_mangle]
pub unsafe extern "C" fn count_substring_matches(
    hay_ptr: *const u8,
    hay_len: usize,
    needle_ptr: *const u8,
    needle_len: usize,
) -> usize {
    if hay_ptr.is_null() || needle_ptr.is_null() || hay_len == 0 || needle_len == 0 || needle_len > hay_len {
        return 0;
    }
    let hay = unsafe { slice::from_raw_parts(hay_ptr, hay_len) };
    let needle = unsafe { slice::from_raw_parts(needle_ptr, needle_len) };
    count_substring_slice(hay, needle)
}

pub fn count_substring_slice(hay: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || needle.len() > hay.len() {
        return 0;
    }
    let mut matches = 0usize;
    let mut i = 0usize;
    while i + needle.len() <= hay.len() {
        let mut eq = true;
        for j in 0..needle.len() {
            if !hay[i + j].eq_ignore_ascii_case(&needle[j]) {
                eq = false;
                break;
            }
        }
        if eq {
            matches += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    matches
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_csi_and_osc() {
        let raw = b"\x1b[32mhello\x1b[0m \x1b]0;title\x07world\x1b[1;31m!\x1b[m";
        let mut out = vec![0u8; raw.len()];
        let n = strip_ansi_slice(raw, &mut out);
        assert_eq!(&out[..n], b"hello world!");
    }

    #[test]
    fn classify_diff_tags() {
        let diff = b"diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1,2 +1,2 @@\n-old\n+new\n ctx";
        let mut out = vec![0u8; 16];
        let n = classify_diff_slice(diff, &mut out);
        assert_eq!(&out[..n], b"HHH@-+ ");
    }

    #[test]
    fn count_case_insensitive_matches() {
        assert_eq!(count_substring_slice(b"Alpha beta ALPHA alpha", b"alpha"), 3);
        assert_eq!(count_substring_slice(b"aaaa", b"aa"), 2);
        assert_eq!(count_substring_slice(b"abc", b""), 0);
    }

    #[test]
    fn alloc_and_dealloc_roundtrip() {
        let ptr = alloc(64);
        assert!(!ptr.is_null());
        unsafe { dealloc(ptr, 64) };
    }
}
