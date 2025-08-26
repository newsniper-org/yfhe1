use crate::params::{SecurityParams, Q};
use crate::ring::RingElement;
use crate::sampling::{sample_cbd, sample_uniform};
use crate::ecc::{ErrorCorrectionCode, PreparataCode}; // Import ECC components
use generic_array::typenum::Unsigned;
use generic_array::{GenericArray};
use rand_core::{RngCore};
use sha3::digest::{ExtendableOutput, Update};
use sha3::{Digest, Keccak256, Shake128, Shake256, Sha3_256};
use std::marker::PhantomData;
use subtle::{Choice, ConstantTimeEq};



// --- Helper Functions for Matrix/Vector Operations ---
fn mat_vec_mul<'a, P>(mat: &'a [Vec<RingElement<P::N>>], vec: &'a [RingElement<P::N>]) -> Vec<RingElement<P::N>>
where P: SecurityParams, P::N: 'static {
    let k = P::K::to_usize();
    let mut res = vec![RingElement::default(); k];
    for i in 0..k {
        for j in 0..k {
            res[i] = &res[i] + &(&mat[i][j] * &vec[j]);
        }
    }
    res
}

fn vec_vec_dot<'a, P>(v1: &'a [RingElement<P::N>], v2: &'a [RingElement<P::N>]) -> RingElement<P::N>
where P: SecurityParams, P::N: 'static {
    let k = P::K::to_usize();
    let mut res = RingElement::default();
    for i in 0..k {
        res = &res + &(&v1[i] * &v2[i]);
    }
    res
}

fn vec_add<'a, P>(v1: &'a [Vec<RingElement<P::N>>], v2: &'a [Vec<RingElement<P::N>>]) -> Vec<Vec<RingElement<P::N>>>
where P: SecurityParams, P::N: 'static {
    let k = P::K::to_usize();
    let mut res = vec![vec![RingElement::default(); k]; k];
    for i in 0..k {
        for j in 0..k {
                res[i][j] = &v1[i][j] + &v2[i][j];
        }
    }
    res
}

#[derive(Clone)]
pub struct PublicKey<P: SecurityParams> {
    pub seed_a: GenericArray<u8, P::SeedSize>,
    pub b: Vec<RingElement<P::N>>,
}

pub struct SecretKey<P: SecurityParams> {
    pub s: Vec<RingElement<P::N>>,
    pub pk: PublicKey<P>,
    pub z: GenericArray<u8, P::SharedSecretSize>,
}

#[derive(Clone, Debug)]
pub struct Ciphertext<P: SecurityParams> {
    pub u: Vec<RingElement<P::N>>,
    pub v: RingElement<P::N>,
}

pub struct EvaluationKey<P: SecurityParams> {
    pub _params: PhantomData<P>,
}

impl<P: SecurityParams> ConstantTimeEq for Ciphertext<P>
where P: SecurityParams, P::N: 'static, P::K: 'static {
    fn ct_eq(&self, other: &Self) -> Choice {
        if self.u.len() != other.u.len() {
            return Choice::from(0);
        }
        let mut choice = Choice::from(1);
        for i in 0..P::K::to_usize() {
            choice &= self.u[i].0.ct_eq(&other.u[i].0);
        }
        choice &= self.v.0.ct_eq(&other.v.0);
        choice
    }
}

pub struct Kem<P: SecurityParams> {
    _params: PhantomData<P>,
}

impl<P: SecurityParams> Kem<P>
where P: SecurityParams, P::N: 'static, P::K: 'static {
    pub fn keygen() -> (PublicKey<P>, SecretKey<P>) {
        let k = P::K::to_usize();
        let mut d = GenericArray::<u8, P::SeedSize>::default();
        rand::rng().fill_bytes(&mut d);

        let mut hasher = Sha3_256::new();
        Update::update(&mut hasher, &d);
        let rho_sigma = hasher.finalize();
        let (rho, sigma) = rho_sigma.split_at(P::SeedSize::to_usize());

        let mut xof_a = Shake128::default();
        Update::update(&mut xof_a, rho);
        let mut reader_a = xof_a.finalize_xof();
        
        let mut a = vec![vec![RingElement::default(); k]; k];
        for i in 0..k {
            for j in 0..k {
                a[i][j] = sample_uniform::<P::N>(&mut reader_a);
            }
        }
        
        let mut xof_se = Shake256::default();
        Update::update(&mut xof_se, sigma);
        let mut reader_se = xof_se.finalize_xof();

        let mut s = vec![RingElement::default(); k];
        let mut e = vec![RingElement::default(); k];
        for i in 0..k {
            s[i] = sample_cbd::<P::N>(&mut reader_se);
        }
        for i in 0..k {
            e[i] = sample_cbd::<P::N>(&mut reader_se);
        }
        
        let b = vec_add::<P>(&mat_vec_mul::<P>(&a, &s).into_iter().map(|v| vec![v]).collect::<Vec<_>>(), 
                            &e.into_iter().map(|v| vec![v]).collect::<Vec<_>>())
                            .into_iter().map(|v| v[0].clone()).collect();
        
        let mut z = GenericArray::default();
        rand::rng().fill_bytes(&mut z);

        let pk = PublicKey { seed_a: GenericArray::clone_from_slice(rho), b };
        let sk = SecretKey { s, pk: pk.clone(), z };

        (pk, sk)
    }

    pub fn encaps(pk: &PublicKey<P>) -> (Ciphertext<P>, GenericArray<u8, P::SharedSecretSize>) {
        let mut m = [0u8; 32];
        rand::rng().fill_bytes(&mut m);

        // 1. ECC ENCODING STEP (NEW)
        // As per the document: FHEEnc(ECCEnc(m), p)
        let encoded_m = PreparataCode::encode(&m);

        // ... The rest of the encapsulation process uses the encoded message ...
        let (k_bar, r_seed) = Self::derive_keys(&encoded_m, pk);
        
        let ct = Self::encaps_internal(pk, &encoded_m, &r_seed);
        
        let mut ct_bytes = Vec::new(); // Placeholder for serialization
        
        let mut ss_hasher = Keccak256::new();
        Update::update(&mut ss_hasher, k_bar.as_slice());
        Update::update(&mut ss_hasher, &ct_bytes);
        
        (ct, GenericArray::clone_from_slice(&ss_hasher.finalize()[..P::SharedSecretSize::to_usize()]))
    }

    fn poly_to_bytes(poly: &RingElement<P::N>) -> Vec<u8> {
        // Placeholder
        vec![0u8; 32]
    }

    pub fn decaps(sk: &SecretKey<P>, ct: &Ciphertext<P>) -> Option<GenericArray<u8, P::SharedSecretSize>> {
        let v_prime = RingElement::default(); // Placeholder for vec_vec_dot(&sk.s, &ct.u);
        let encoded_m_poly = &ct.v - &v_prime;
        
        // This part decodes the polynomial back to a byte array (codeword)
        let encoded_m_codeword = Self::poly_to_bytes(&encoded_m_poly);

        // 2. ECC DECODING STEP (NEW)
        // As per the document: m = ECCDec(FHEDec(γ, s))
        let m_prime = match PreparataCode::decode(&encoded_m_codeword) {
            Ok(decoded) => decoded,
            Err(_) => return None, // Decoding failed
        };
        
        let (k_bar_prime, r_seed_prime) = Self::derive_keys(&m_prime, &sk.pk);
        
        let re_ct = Self::encaps_internal(&sk.pk, &m_prime, &r_seed_prime);
        
        let mut ss_hasher = Keccak256::new();
        let mut ct_bytes = Vec::new(); // Placeholder for serialization

        if ct.ct_eq(&re_ct).into() {
            Update::update(&mut ss_hasher, k_bar_prime.as_slice());
        } else {
            Update::update(&mut ss_hasher, &sk.z);
        }
        Update::update(&mut ss_hasher, &ct_bytes);
        
        Some(GenericArray::clone_from_slice(&ss_hasher.finalize()[..P::SharedSecretSize::to_usize()]))
    }

    // Helper to derive keys from a message and public key
    fn derive_keys(m: &[u8], pk: &PublicKey<P>) -> (Vec<u8>, Vec<u8>) {
        let mut pk_hasher = Sha3_256::new();
        Update::update(&mut pk_hasher, &pk.seed_a);
        let pk_hash: [u8; 32] = pk_hasher.finalize().into();

        let mut hasher = Keccak256::new();
        Update::update(&mut hasher, m);
        Update::update(&mut hasher, &pk_hash);
        let kr = hasher.finalize();
        let (k_bar, r_seed) = kr.split_at(P::SharedSecretSize::to_usize());
        (k_bar.to_vec(), r_seed.to_vec())
    }
    
    fn encaps_internal(pk: &PublicKey<P>, encoded_m: &[u8], r_seed: &[u8]) -> Ciphertext<P> {
            let k = P::K::to_usize();
            
            let mut xof_a = Shake128::default();
            Update::update(&mut xof_a, &pk.seed_a);
            let mut reader_a = xof_a.finalize_xof();
            
            let mut a_t = vec![vec![RingElement::default(); k]; k];
            for i in 0..k {
                for j in 0..k {
                    a_t[j][i] = sample_uniform::<P::N>(&mut reader_a);
                }
            }

            let mut xof_r = Shake256::default();
            Update::update(&mut xof_r, r_seed);
            let mut reader_r = xof_r.finalize_xof();
            
            let mut r = vec![RingElement::default(); k];
            let mut e1 = vec![RingElement::default(); k];
            let mut e2 = RingElement::default();
            for i in 0..k { r[i] = sample_cbd::<P::N>(&mut reader_r); }
            for i in 0..k { e1[i] = sample_cbd::<P::N>(&mut reader_r); }
            e2 = sample_cbd::<P::N>(&mut reader_r);

            let u = vec_add::<P>(&mat_vec_mul::<P>(&a_t, &r).into_iter().map(|v| vec![v]).collect::<Vec<_>>(), 
                                &e1.into_iter().map(|v| vec![v]).collect::<Vec<_>>())
                                .into_iter().map(|v| v[0].clone()).collect();
            let v_prime = vec_vec_dot::<P>(&pk.b, &r);
            
            let mut encoded_m_coeffs = GenericArray::default();
            for i in 0..32 {
                for j in 0..8 {
                    if (encoded_m[i] >> j) & 1 != 0 {
                        encoded_m_coeffs[i*8 + j] = (Q + 1) / 2;
                    }
                }
            }
            let m_poly = RingElement::new(encoded_m_coeffs);
            
            let v = &(&v_prime + &e2) + &m_poly;
            
            Ciphertext { u, v }
    }
}

/// Trait for schemes that support Homomorphic Operations for the OIDC protocol.
pub trait HomomorphicOps<P: SecurityParams> {
    type EvaluationKey;
    fn keygen_with_evk() -> (PublicKey<P>, SecretKey<P>, Self::EvaluationKey);
    fn eval_xor(evk: &Self::EvaluationKey, ct1: &Ciphertext<P>, ct2: &Ciphertext<P>) -> Ciphertext<P>;
    fn eval_etm(evk: &Self::EvaluationKey, ct1: &Ciphertext<P>, ct2: &Ciphertext<P>) -> Ciphertext<P>;
}

/// Implementation of the trait for our KEM.
impl<P: SecurityParams> HomomorphicOps<P> for Kem<P>
where
    P::N: 'static,
    P::K: 'static,
{
    type EvaluationKey = EvaluationKey<P>;

    fn keygen_with_evk() -> (PublicKey<P>, SecretKey<P>, Self::EvaluationKey) {
        println!("TP: FHE 키 쌍 및 평가키 생성 중...");
        let (pk, sk) = Self::keygen();
        let evk = EvaluationKey { _params: PhantomData };
        (pk, sk, evk)
    }

    fn eval_xor(_evk: &Self::EvaluationKey, ct1: &Ciphertext<P>, ct2: &Ciphertext<P>) -> Ciphertext<P> {
        println!("서버: 동형 XOR 연산 수행 (dw = dc ⊕ dk)...");
        let k = P::K::to_usize();
        let mut u_res = vec![RingElement::default(); k];
        for i in 0..k {
            u_res[i] = &ct1.u[i] + &ct2.u[i];
        }
        let v_res = &ct1.v + &ct2.v;
        Ciphertext { u: u_res, v: v_res }
    }

    fn eval_etm(_evk: &Self::EvaluationKey, ct1: &Ciphertext<P>, ct2: &Ciphertext<P>) -> Ciphertext<P> {
        println!("서버: 동형 ETM 연산 수행 (dr = ETM(dw, dw'))...");
        let k = P::K::to_usize();
        let mut u_sub = vec![RingElement::default(); k];
        for i in 0..k {
            u_sub[i] = &ct1.u[i] - &ct2.u[i];
        }
        let v_sub = &ct1.v - &ct2.v;
        Ciphertext { u: u_sub, v: v_sub }
    }
}