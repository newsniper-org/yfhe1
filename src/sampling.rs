use crate::params::{ETA, Q};
use crate::ring::RingElement;
use generic_array::{ArrayLength, GenericArray};
use sha3::digest::XofReader;

/// SHAKE 출력으로부터 중심 이항 분포(Centered Binomial Distribution)를 따르는
/// 다항식의 계수들을 상수 시간으로 샘플링합니다.
pub fn sample_cbd<N: ArrayLength<u16>>(xof: &mut dyn XofReader) -> RingElement<N> {
    let n_coeffs = N::to_usize();
    let mut coeffs = GenericArray::default();
    let buf_len = ETA * n_coeffs / 4;
    let mut buf = vec![0u8; buf_len];
    xof.read(&mut buf);

    for i in 0..n_coeffs / 2 {
        let byte_chunk = u32::from_le_bytes(buf[i * 4..(i + 1) * 4].try_into().unwrap());
        let mut a = 0;
        let mut b = 0;

        for j in 0..ETA {
            a += (byte_chunk >> (2 * j)) & 1;
            b += (byte_chunk >> (2 * j + 1)) & 1;
        }
        coeffs[2 * i] = (a + Q as u32 - b) as u16 % Q;

        a = 0;
        b = 0;
        for j in 0..ETA {
            a += (byte_chunk >> (2 * ETA + 2 * j)) & 1;
            b += (byte_chunk >> (2 * ETA + 2 * j + 1)) & 1;
        }
        coeffs[2 * i + 1] = (a + Q as u32 - b) as u16 % Q;
    }
    RingElement::new(coeffs)
}

/// SHAKE 출력으로부터 거부 샘플링(rejection sampling)을 사용하여
/// 균등 분포를 따르는 다항식의 계수들을 샘플링합니다.
pub fn sample_uniform<N: ArrayLength<u16>>(xof: &mut dyn XofReader) -> RingElement<N> {
    let mut coeffs = GenericArray::default();
    let mut count = 0;
    while count < N::to_usize() {
        let mut buf = [0u8; 3];
        xof.read(&mut buf);

        // 3 bytes -> 2 * 12 bits
        let val1 = u16::from(buf[0]) | ((u16::from(buf[1]) & 0x0F) << 8);
        let val2 = (u16::from(buf[1]) >> 4) | (u16::from(buf[2]) << 4);

        if val1 < Q {
            coeffs[count] = val1;
            count += 1;
        }
        if count < N::to_usize() && val2 < Q {
            coeffs[count] = val2;
            count += 1;
        }
    }
    RingElement::new(coeffs)
}