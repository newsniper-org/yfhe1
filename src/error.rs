use thiserror::Error;

#[derive(Debug, Error)]
pub enum Yfhe1Error {
    #[error("암호문 검증에 실패했습니다. (Decapsulation failed)")]
    DecapsulationError,
    #[error("잘못된 길이의 키가 제공되었습니다.")]
    InvalidKeyLength,
    #[error("대칭키 암호 복호화에 실패했습니다.")]
    SymmetricDecryptionError,
    // ... other potential errors ...
}