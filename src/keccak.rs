//! Minimal Keccak-256 as used by Ethereum tooling.
//!
//! The permutation is implemented from the specification and padding follows
//! the original Keccak submission (0x01 domain byte) rather than SHA3-256.

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const ROTATION: [u32; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

const RATE: usize = 136;

fn permute(state: &mut [u64; 25]) {
    for round in 0..24 {
        let mut columns = [0u64; 5];
        for x in 0..5 {
            columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let delta = columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= delta;
            }
        }

        let mut lanes = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let source = x + 5 * y;
                let target = y + 5 * ((2 * x + 3 * y) % 5);
                lanes[target] = state[source].rotate_left(ROTATION[source]);
            }
        }

        for y in 0..5 {
            for x in 0..5 {
                let current = lanes[x + 5 * y];
                let next = lanes[(x + 1) % 5 + 5 * y];
                let next_next = lanes[(x + 2) % 5 + 5 * y];
                state[x + 5 * y] = current ^ (!next & next_next);
            }
        }

        state[0] ^= ROUND_CONSTANTS[round];
    }
}

fn absorb(state: &mut [u64; 25], block: &[u8]) {
    for (index, lane) in block.chunks(8).enumerate() {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(lane);
        state[index] ^= u64::from_le_bytes(buf);
    }
    permute(state);
}

/// Hash arbitrary bytes with Keccak-256 and return the 32-byte digest.
pub fn keccak256(input: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut offset = 0;

    while offset + RATE <= input.len() {
        absorb(&mut state, &input[offset..offset + RATE]);
        offset += RATE;
    }

    let tail = &input[offset..];
    let mut block = [0u8; RATE];
    block[..tail.len()].copy_from_slice(tail);
    block[tail.len()] ^= 0x01;
    block[RATE - 1] ^= 0x80;
    absorb(&mut state, &block);

    let mut digest = [0u8; 32];
    for (index, chunk) in digest.chunks_mut(8).enumerate() {
        chunk.copy_from_slice(&state[index].to_le_bytes());
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::keccak256;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn hashes_the_empty_string() {
        assert_eq!(
            hex(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn hashes_short_ascii() {
        assert_eq!(
            hex(&keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    #[test]
    fn splits_input_across_blocks() {
        let payload = vec![0x61u8; 200];
        let digest = keccak256(&payload);
        assert_eq!(digest.len(), 32);
        assert_ne!(digest, [0u8; 32]);
    }

    #[test]
    fn padding_boundary_changes_the_digest() {
        let short = keccak256(&[0u8; 135]);
        let full = keccak256(&[0u8; 136]);
        assert_ne!(short, full);
    }
}
