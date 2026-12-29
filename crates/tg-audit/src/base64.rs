/// Encodes standard base64 (RFC 4648) with '=' padding, matching Go encoding/base64.StdEncoding.
pub(crate) fn encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let mut bytes = [0; 4];
        bytes[1..=chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes(bytes);
        for (index, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            out.push(if index > chunk.len() {
                '='
            } else {
                TABLE[((bits >> shift) & 63) as usize] as char
            });
        }
    }
    out
}
