use generic_array::typenum::{Unsigned, U1024, U128, U192, U256, U32, U512, U768};
use generic_array::ArrayLength;

pub const Q: u16 = 3329;
pub const ETA: usize = 2; // CBD 샘플링을 위한 파라미터

/// A trait defining cryptographic parameters for each security level.
pub trait SecurityParams : Clone {
    type SecurityLevel: Unsigned;
    type K: Unsigned; // 행렬의 차원 (k x k)
    type N: ArrayLength<u16>;
    type SeedSize: ArrayLength<u8>;
    type SharedSecretSize: ArrayLength<u8>;
}

/// 128-bit security level parameters.
#[derive(Clone)]
pub struct Level128;
impl SecurityParams for Level128 {
    type SecurityLevel = U128;
    type K = typenum::U2;
    type N = U512;
    type SeedSize = U32;
    type SharedSecretSize = U32;
}

/// 192-bit security level parameters.
#[derive(Clone)]
pub struct Level192;
impl SecurityParams for Level192 {
    type SecurityLevel = U192;
    type K = typenum::U3;
    type N = U768;
    type SeedSize = U32;
    type SharedSecretSize = U32;
}

/// 256-bit security level parameters.
#[derive(Clone)]
pub struct Level256;
impl SecurityParams for Level256 {
    type SecurityLevel = U256;
    type K = typenum::U4;
    type N = U1024;
    type SeedSize = U32;
    type SharedSecretSize = U32;
}