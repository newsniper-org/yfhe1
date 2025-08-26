pub mod kem;
pub mod params;
pub mod ring;
pub mod error;
pub mod sampling;
pub mod ecc;

use crate::kem::Kem;
use crate::params::{Level128, Level192, Level256};

// --- Type aliases for different security levels ---
pub type YFHE1_128 = Kem<Level128>;
pub type YFHE1_192 = Kem<Level192>;
pub type YFHE1_256 = Kem<Level256>;

// --- Publicly export key traits and structs ---
pub use crate::kem::{PublicKey, SecretKey};


// --- Tests ---
#[cfg(test)]
mod tests {
    #[test]
    fn test_primitive() {

    }
}