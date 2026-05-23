#[macro_export]
macro_rules! hash {
    ($str:expr) => {{
        const H: u32 = $crate::hash::hash_str($str);
        H
    }};
}

pub const fn hash_str(s: &str) -> u32 {
    let mut hash: u32 = 0x811c9dc5;
    let mut i = 0;
    let bytes = s.as_bytes();
    while i < bytes.len() {
        hash ^= bytes[i] as u32;
        hash = hash.wrapping_mul(0x01000193);
        i += 1;
    }
    hash
}
