use crate::params::Q;
use generic_array::{ArrayLength, GenericArray};
use std::ops::{Add, Mul, Sub};

/// Represents an element in the VLWE polynomial ring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingElement<N: ArrayLength<u16>>(pub GenericArray<u16, N>);

impl<N: ArrayLength<u16>> Default for RingElement<N> {
    fn default() -> Self {
        Self(GenericArray::default())
    }
}

impl<N: ArrayLength<u16>> RingElement<N> {
    pub fn new(coeffs: GenericArray<u16, N>) -> Self {
        Self(coeffs)
    }
}

impl<N: ArrayLength<u16>> Add for &RingElement<N> {
    type Output = RingElement<N>;
    fn add(self, rhs: Self) -> Self::Output {
        let mut result_coeffs = GenericArray::default();
        for i in 0..N::to_usize() {
            result_coeffs[i] = (self.0[i] + rhs.0[i]) % Q;
        }
        RingElement(result_coeffs)
    }
}

impl<N: ArrayLength<u16>> Sub for &RingElement<N> {
    type Output = RingElement<N>;
    fn sub(self, rhs: Self) -> Self::Output {
        let mut result_coeffs = GenericArray::default();
        for i in 0..N::to_usize() {
            result_coeffs[i] = (self.0[i] + Q - rhs.0[i]) % Q;
        }
        RingElement(result_coeffs)
    }
}

impl<N: ArrayLength<u16>> Mul for &RingElement<N> {
    type Output = RingElement<N>;
    fn mul(self, rhs: Self) -> Self::Output {
        let mut result_coeffs = GenericArray::default();
        for i in 0..N::to_usize() {
            let product = (self.0[i] as u32 * rhs.0[i] as u32) % (Q as u32);
            result_coeffs[i] = product as u16;
        }
        RingElement(result_coeffs)
    }
}