use std::env;

use rust_xray::vless::reverse::{
    decode_reverse_control, encode_reverse_control, ControlState, ReverseControl,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [operation, random_hex] if operation == "active" || operation == "drain" => {
            let random = decode_hex(random_hex)?;
            let state = if operation == "active" {
                ControlState::Active
            } else {
                ControlState::Drain
            };
            let wire = encode_reverse_control(&ReverseControl { state, random })?;
            println!("{}", encode_hex(&wire));
        }
        [operation, wire_hex] if operation == "decode" => {
            let wire = decode_hex(wire_hex)?;
            let control = decode_reverse_control(&wire)?;
            let state = match control.state {
                ControlState::Active => "0".to_string(),
                ControlState::Drain => "1".to_string(),
                ControlState::Unknown(value) => value.to_string(),
            };
            println!("state={state} random={}", encode_hex(&control.random));
        }
        _ => {
            return Err(
                "usage: reverse_control_codec active|drain <random-hex> | decode <wire-hex>".into(),
            )
        }
    }
    Ok(())
}

fn decode_hex(input: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !input.len().is_multiple_of(2) {
        return Err("hex input has odd length".into());
    }
    input
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair)?;
            Ok(u8::from_str_radix(text, 16)?)
        })
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}
