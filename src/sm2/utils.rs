use i256::U256;
use unroll::unroll_for_loops;

#[unroll_for_loops]
pub const fn u256_from_u32_be(input: [u32; 8]) -> U256 {
    let mut output = [0; 4];
    for i in 0..4 {
        output[i] = input[7 - 2 * i] as u64 + ((input[7 - 1 - 2 * i] as u64) << 32);
    }
    // U256(output)
    U256::from_le_limbs(output)
}

#[unroll_for_loops]
pub fn u256_to_u32_be(input: U256) -> [u32; 8] {
    let mut output = [0; 8];
    for i in 0..4 {
        output[7 - 2 * i] = (input.get_limb(i) & 0xffff_ffff) as u32;
        output[7 - 1 - 2 * i] = (input.get_limb(i) >> 32) as u32;
    }
    output
}

#[unroll_for_loops]
#[inline(always)]
pub fn u256_to_u32_le_upscale(input: U256) -> [u64; 8] {
    let mut output = [0; 8];
    for i in 0..4 {
        output[2 * i] = (input.get_limb(i) & 0xffff_ffff) as u64;
        output[1 + 2 * i] = (input.get_limb(i) >> 32) as u64;
    }
    output
}
