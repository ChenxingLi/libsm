// Copyright 2018 Cryptape Technology LLC.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Implementation of the prime field(SCA-256) used by SM2

use crate::sm2::error::Sm2Error;
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use ethereum_types::U256;
use num_bigint::BigUint;
use num_traits::Num;
use unroll::unroll_for_loops;
use std::io::Cursor;

use super::utils::{u256_from_u32_be, u256_to_u32_be};

pub struct FieldCtx;

const MODULE: FieldElem = FieldElem(u256_from_u32_be([
    0xffff_fffe,
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0x0000_0000,
    0xffff_ffff,
    0xffff_ffff,
]));

const NEG_MODULE: FieldElem = FieldElem(u256_from_u32_be([
    0x0000_0001,
    0x0000_0000,
    0x0000_0000,
    0x0000_0000,
    0x0000_0000,
    0xffff_ffff,
    0x0000_0000,
    0x0000_0001,
]));

impl FieldCtx {
    pub fn new() -> FieldCtx {
        FieldCtx
    }

    pub fn add(&self, a: &FieldElem, b: &FieldElem) -> FieldElem {
        let (raw_sum, carry) = raw_add(a, b);
        if carry == 1 || raw_sum >= MODULE {
            let (sum, _borrow) = raw_sub(&raw_sum, &MODULE);
            sum
        } else {
            raw_sum
        }
    }

    pub fn sub(&self, a: &FieldElem, b: &FieldElem) -> FieldElem {
        let (raw_diff, borrow) = raw_sub(a, b);
        if borrow == 1 {
            let (diff, _borrow) = raw_sub(&raw_diff, &NEG_MODULE);
            diff
        } else {
            raw_diff
        }
    }

    // a quick algorithm to reduce elements on SCA-256 field
    // Reference:
    // http://ieeexplore.ieee.org/document/7285166/ for details
    #[inline]
    fn fast_reduction(&self, (lo, hi): &(U256, U256)) -> FieldElem {
        let mut rs: [FieldElem; 10] = [FieldElem::zero(); 10];
        // let mut rx: [u32; 16] = [0; 16];

        let x = u256_to_u32_be(*hi);

        rs[0] = FieldElem(*lo);
        rs[1] = FieldElem::new([x[0], 0, 0, 0, 0, 0, x[0], x[1]]);
        rs[2] = FieldElem::new([x[1], 0, 0, 0, 0, 0, x[1], x[2]]);
        rs[3] = FieldElem::new([x[2], 0, 0, 0, 0, 0, 0, 0]);
        rs[4] = FieldElem::new([x[3], 0, x[0], x[1], x[2], 0, 0, x[0]]);
        rs[5] = FieldElem::new([x[0], x[0], x[1], x[2], x[3], 0, x[4], x[5]]);
        rs[6] = FieldElem::new([x[4], x[1], x[2], x[3], x[4], 0, x[5], x[6]]);
        rs[7] = FieldElem::new([x[5], x[4], x[5], x[6], x[7], 0, x[2], x[3]]);
        rs[8] = FieldElem::new([x[6], 0, 0, x[0], x[1], 0, x[6], x[7]]);
        rs[9] = FieldElem::new([x[7], 0, 0, 0, x[0], 0, x[3], x[4]]);

        // rs[0] = FieldElem::new([rx[7], rx[6], rx[5], rx[4], rx[3], rx[2], rx[1], rx[0]]);
        // rs[1] = FieldElem::new([rx[15], 0, 0, 0, 0, 0, rx[15], rx[14]]);
        // rs[2] = FieldElem::new([rx[14], 0, 0, 0, 0, 0, rx[14], rx[13]]);
        // rs[3] = FieldElem::new([rx[13], 0, 0, 0, 0, 0, 0, 0]);
        // rs[4] = FieldElem::new([rx[12], 0, rx[15], rx[14], rx[13], 0, 0, rx[15]]);
        // rs[5] = FieldElem::new([rx[15], rx[15], rx[14], rx[13], rx[12], 0, rx[11], rx[10]]);
        // rs[6] = FieldElem::new([rx[11], rx[14], rx[13], rx[12], rx[11], 0, rx[10], rx[9]]);
        // rs[7] = FieldElem::new([rx[10], rx[11], rx[10], rx[9], rx[8], 0, rx[13], rx[12]]);
        // rs[8] = FieldElem::new([rx[9], 0, 0, rx[15], rx[14], 0, rx[9], rx[8]]);
        // rs[9] = FieldElem::new([rx[8], 0, 0, 0, rx[15], 0, rx[12], rx[11]]);

        let mut carry: i32 = 0;
        let mut sum = FieldElem::zero();

        let (rt, rc) = raw_add(&sum, &rs[1]);
        sum = rt;
        carry += rc as i32;
        let (rt, rc) = raw_add(&sum, &rs[2]);
        sum = rt;
        carry += rc as i32;
        let (rt, rc) = raw_add(&sum, &rs[3]);
        sum = rt;
        carry += rc as i32;
        let (rt, rc) = raw_add(&sum, &rs[4]);
        sum = rt;
        carry += rc as i32;

        let (rt, rc) = raw_add(&sum, &sum);
        sum = rt;
        carry = carry * 2 + rc as i32;

        let (rt, rc) = raw_add(&sum, &rs[5]);
        sum = rt;
        carry += rc as i32;
        let (rt, rc) = raw_add(&sum, &rs[6]);
        sum = rt;
        carry += rc as i32;
        let (rt, rc) = raw_add(&sum, &rs[7]);
        sum = rt;
        carry += rc as i32;
        let (rt, rc) = raw_add(&sum, &rs[8]);
        sum = rt;
        carry += rc as i32;
        let (rt, rc) = raw_add(&sum, &rs[9]);
        sum = rt;
        carry += rc as i32;

        // let mut part3 = FieldElem::zero();
        let rt: u64 = u64::from(x[7]) + u64::from(x[6]) + u64::from(x[2]) + u64::from(x[1]);
        // part3.value[5] = (rt & 0xffff_ffff) as u32;
        // part3.value[4] = (rt >> 32) as u32;
        let part3 = FieldElem(U256::from(rt) << 64);

        let (rt, rc) = raw_add(&sum, &rs[0]);
        sum = rt;
        carry += rc as i32;

        let (rt, rc) = raw_sub(&sum, &part3);
        sum = rt;
        carry -= rc as i32;

        while carry > 0 || sum >= MODULE {
            let (rs, rb) = raw_sub(&sum, &MODULE);
            sum = rs;
            carry -= rb as i32;
        }
        sum
    }

    pub fn mul(&self, a: &FieldElem, b: &FieldElem) -> FieldElem {
        let raw_prod = raw_mul(a, b);
        self.fast_reduction(&raw_prod)
    }

    #[inline(always)]
    pub fn square(&self, a: &FieldElem) -> FieldElem {
        self.mul(a, a)
    }

    #[inline(always)]
    pub fn cubic(&self, a: &FieldElem) -> FieldElem {
        self.mul(a, &self.mul(a, a))
    }

    // Extended Eulidean Algorithm(EEA) to calculate x^(-1) mod p
    // Reference:
    // http://delta.cs.cinvestav.mx/~francisco/arith/julio.pdf
    pub fn inv(&self, x: &FieldElem) -> FieldElem {
        if x.is_zero() {
            panic!("zero has no inversion in filed");
        }

        let mut ru = *x;
        let mut rv = MODULE;
        let mut ra = FieldElem::from_num(1);
        let mut rc = FieldElem::zero();

        while !ru.is_zero() {
            if ru.is_even() {
                ru = ru.div2(0);
                if ra.is_even() {
                    ra = ra.div2(0);
                } else {
                    let (sum, car) = raw_add(&ra, &MODULE);
                    ra = sum.div2(car);
                }
            }

            if rv.is_even() {
                rv = rv.div2(0);
                if rc.is_even() {
                    rc = rc.div2(0);
                } else {
                    let (sum, car) = raw_add(&rc, &MODULE);
                    rc = sum.div2(car);
                }
            }

            if ru >= rv {
                ru = self.sub(&ru, &rv);
                ra = self.sub(&ra, &rc);
            } else {
                rv = self.sub(&rv, &ru);
                rc = self.sub(&rc, &ra);
            }
        }
        rc
    }

    pub fn neg(&self, x: &FieldElem) -> FieldElem {
        self.sub(&MODULE, x)
    }

    #[unroll_for_loops]
    fn exp(&self, x: &FieldElem, n: &BigUint) -> FieldElem {
        let u = FieldElem::from_biguint(n);

        let mut q0 = FieldElem::from_num(1);
        let mut q1 = *x;

        let u_value = u.value();

        for i in 0..256 {
            const index: usize = i as usize / 32;
            const bit: usize = 31 - i as usize % 32;

            let sum = self.mul(&q0, &q1);
            if (u_value[index] >> bit) & 0x01 == 0 {
                q1 = sum;
                q0 = self.square(&q0);
            } else {
                q0 = sum;
                q1 = self.square(&q1);
            }
        }
        q0
    }

    // Square root of a field element
    pub fn sqrt(&self, g: &FieldElem) -> Result<FieldElem, Sm2Error> {
        // p = 4 * u + 3
        // u = u + 1
        let u = BigUint::from_str_radix(
            "28948022302589062189105086303505223191562588497981047863605298483322421248000",
            10,
        )
        .unwrap();

        let y = self.exp(g, &u);
        if self.square(&y) == *g {
            Ok(y)
        } else {
            Err(Sm2Error::FieldSqrtError)
        }
    }
}

impl Default for FieldCtx {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FieldElem(pub U256);

fn raw_add(a: &FieldElem, b: &FieldElem) -> (FieldElem, u32) {
    let (sum, carry) = a.0.overflowing_add(b.0);
    (FieldElem(sum), u32::from(carry))
}

fn raw_sub(a: &FieldElem, b: &FieldElem) -> (FieldElem, u32) {
    let (diff, borrow) = a.0.overflowing_sub(b.0);
    (FieldElem(diff), u32::from(borrow))
}

#[inline(always)]
fn u32_mul(a: u32, b: u32) -> (u64, u64) {
    let uv = u64::from(a) * u64::from(b);
    let u = uv >> 32;
    let v = uv & 0xffff_ffff;
    (u, v)
}

fn raw_mul(a: &FieldElem, b: &FieldElem) -> (U256, U256) {
    let prod = U256::full_mul(a.0, b.0);
    let [lo, hi]: [[u64; 4]; 2] = unsafe { std::mem::transmute(prod.0) };
    (U256(lo), U256(hi))
}

impl FieldElem {
    pub const fn new(x: [u32; 8]) -> FieldElem {
        FieldElem(u256_from_u32_be(x))
    }

    pub fn from_slice(x: &[u32]) -> FieldElem {
        let mut arr: [u32; 8] = [0; 8];
        arr.copy_from_slice(&x[0..8]);
        FieldElem::new(arr)
    }

    pub fn zero() -> FieldElem {
        FieldElem::new([0; 8])
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        self.0.is_zero()
    }

    pub fn div2(&self, carry: u32) -> FieldElem {
        let mut ans = self.0 >> 1;
        ans.0[3] += (carry as u64) << 63;

        FieldElem(ans)
    }

    pub fn is_even(&self) -> bool {
        self.0 .0[0] & 0x1 == 0
    }

    // Conversions
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_big_endian().to_vec()
    }
    pub fn from_bytes(x: &[u8]) -> FieldElem {
        if x.len() != 32 {
            panic!("a SCA-256 field element must be 32-byte long");
        }
        FieldElem(U256::from_big_endian(x))
    }

    pub fn to_biguint(&self) -> BigUint {
        let v = self.to_bytes();
        BigUint::from_bytes_be(&v[..])
    }

    pub fn from_biguint(bi: &BigUint) -> FieldElem {
        let v = bi.to_bytes_be();
        let mut num_v = [0u8; 32];
        num_v[32 - v.len()..32].copy_from_slice(&v[..]);
        FieldElem::from_bytes(&num_v[..])
    }

    pub fn from_num(x: u64) -> FieldElem {
        FieldElem(U256::from(x))
    }

    pub fn to_str(&self, radix: u32) -> String {
        let b = self.to_biguint();
        b.to_str_radix(radix)
    }

    pub fn get_value(&self, i: usize) -> u32 {
        let offset = 7 - i;
        let (idx, lo) = (offset >> 1, offset == 0);

        let limb = self.0 .0[idx];
        if lo {
            (limb & 0xffff_ffff) as u32
        } else {
            (limb >> 32) as u32
        }
    }

    pub fn value(&self) -> [u32; 8] {
        u256_to_u32_be(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use rand::RngCore;

    #[test]
    fn test_add() {
        let ctx = FieldCtx::new();

        let a = FieldElem::from_num(1);
        let b = FieldElem::from_num(0xffff_ffff);
        let c = ctx.add(&a, &b);
        let c1 = FieldElem::from_num(0x1_0000_0000);
        assert!(c == c1);

        let b1 = ctx.add(&MODULE, &b);
        assert!(b1 == b);
    }

    #[test]
    fn test_sub() {
        let ctx = FieldCtx::new();

        let a = FieldElem::from_num(0xffff_ffff);
        let a1 = ctx.sub(&a, &MODULE);
        assert!(a == a1);
    }

    fn rand_elem() -> FieldElem {
        let mut rng = rand::thread_rng();
        let mut buf: [u32; 8] = [0; 8];
        for v in buf.iter_mut().take(8) {
            *v = rng.next_u32();
        }

        let ret = FieldElem::new(buf);
        let ctx = FieldCtx::new();
        if ret >= MODULE {
            let (ret, _borrow) = raw_sub(&ret, &MODULE);
            return ret;
        }
        ret
    }

    #[test]
    fn add_sub_rand_test() {
        let ctx = FieldCtx::new();

        for _i in 0..20 {
            let a = rand_elem();
            let b = rand_elem();
            let c = ctx.add(&a, &b);
            let a1 = ctx.sub(&c, &b);
            assert!(a1 == a);
        }
    }

    // test multiplilcations
    #[test]
    fn test_mul() {
        let ctx = FieldCtx::new();
        let x = raw_mul(&MODULE, &MODULE);
        let y = ctx.fast_reduction(&x);
        assert!(y.is_zero());
    }

    #[test]
    fn test_div2() {
        let x = FieldElem::new([
            0xffff_ffff,
            0xffff_ffff,
            0xffff_ffff,
            0xffff_ffff,
            0xffff_ffff,
            0xffff_ffff,
            0xffff_ffff,
            0xffff_ffff,
        ]);
        let y = FieldElem::new([
            0x7fff_ffff,
            0xffff_ffff,
            0xffff_ffff,
            0xffff_ffff,
            0xffff_ffff,
            0xffff_ffff,
            0xffff_ffff,
            0xffff_ffff,
        ]);
        assert!(y == x.div2(0));
        assert!(x == x.div2(1));
        assert!(!x.is_even());
        assert!(FieldElem::from_num(10).is_even());
    }

    #[test]
    fn test_inv() {
        let ctx = FieldCtx::new();
        let one = FieldElem::from_num(1);

        for _x in 1..100 {
            let x = rand_elem();
            let xinv = ctx.inv(&x);

            let y = ctx.mul(&x, &xinv);
            assert!(y == one);
        }
    }

    #[test]
    fn test_byte_conversion() {
        for _x in 1..100 {
            let x = rand_elem();
            let y = x.to_bytes();
            let newx = FieldElem::from_bytes(&y[..]);

            assert!(x == newx);
        }
    }

    #[test]
    fn test_bigint_conversion() {
        for _x in 1..100 {
            let x = rand_elem();
            let y = x.to_biguint();
            let newx = FieldElem::from_biguint(&y);

            assert!(x == newx);
        }
    }

    #[test]
    fn test_neg() {
        let ctx = FieldCtx::new();
        for _ in 0..100 {
            let x = rand_elem();
            let neg_x = ctx.neg(&x);
            let zero = ctx.add(&x, &neg_x);
            assert!(zero.is_zero());
        }
    }

    #[test]
    fn test_sqrt() {
        let ctx = FieldCtx::new();

        for _ in 0..10 {
            let x = rand_elem();
            let x_2 = ctx.square(&x);
            let new_x = ctx.sqrt(&x_2).unwrap();

            assert!(x == new_x || ctx.add(&x, &new_x).is_zero());
        }
    }
}
