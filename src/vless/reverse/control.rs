//! Reverse portal control protobuf (`xray.app.reverse.Control`).

use rand::RngCore;

pub const REVERSE_INTERNAL_DOMAIN: &str = "reverse";

/// Encode `Control { state = ACTIVE, random = .. }` for portal heartbeats.
pub fn encode_reverse_control_active() -> Vec<u8> {
    let mut random_len = rand::thread_rng().next_u32() as usize % 64 + 1;
    random_len = random_len.clamp(1, 64);
    let mut random = vec![0u8; random_len];
    rand::thread_rng().fill_bytes(&mut random);

    let mut out = Vec::with_capacity(2 + random.len());
    // field 1: state = ACTIVE (0), wire type varint, value 0 -> single 0x00 byte omitted for 0?
    // proto3 omits default (0) for scalar fields when encoding in Go - but when marshaling
    // Control with only random set, state may still be omitted. Heartbeats include random always.
    // field 99: length-delimited bytes
    out.push((99 << 3) | 2);
    encode_varint(&mut out, random.len() as u64);
    out.extend_from_slice(&random);
    out
}

fn encode_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        if value < 0x80 {
            out.push(value as u8);
            break;
        }
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_active_random_is_non_empty_protobuf() {
        let msg = encode_reverse_control_active();
        assert!(!msg.is_empty());
        assert_eq!(msg[0], (99 << 3) | 2);
    }
}
