use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use ark_r1cs_std::{R1CSVar, alloc::AllocVar, boolean::Boolean, eq::EqGadget, fields::fp::FpVar};
use ark_relations::r1cs::SynthesisError;

/// Note amounts are `u128` everywhere outside the circuit.
pub const AMOUNT_BITS: usize = 128;

/// Enforce `0 <= amount < 2^128`.
///
/// Balance is checked in the field, so without this an output can be "negative" (`r - x`) and
/// pay for another output worth `x` more than the inputs.
///
/// # Constraints
/// - 128 booleans + 1 recomposition
pub fn enforce_amount_range(amount: &FpVar<Fr>) -> Result<(), SynthesisError> {
    let cs = amount.cs();
    let bits = (0..AMOUNT_BITS)
        .map(|i| {
            Boolean::new_witness(cs.clone(), || Ok(amount.value()?.into_bigint().get_bit(i)))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Boolean::le_bits_to_fp(&bits)?.enforce_equal(amount)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::ConstraintSystem;

    fn in_range(v: Fr) -> bool {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let var = FpVar::new_witness(cs.clone(), || Ok(v)).unwrap();
        enforce_amount_range(&var).unwrap();
        cs.is_satisfied().unwrap()
    }

    #[test]
    fn test_amount_range_boundaries() {
        assert!(in_range(Fr::from(0u64)));
        assert!(in_range(Fr::from(u128::MAX)));
        assert!(!in_range(Fr::from(u128::MAX) + Fr::from(1u64)));
        assert!(!in_range(-Fr::from(1u64)));
    }
}
