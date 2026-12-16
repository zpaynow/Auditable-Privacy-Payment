use crate::{
    AzError, Keypair, MTProof, OpenCommitment, PublicKey, audit_gadget::audit_encrypt_gadget,
    commitment::commitment_gadget, ext::memos_hash, keys::keypair_gadget,
    merkle_tree::merkle_proof_gadget, nullifier::nullifier_gadget, range::enforce_amount_range,
};
use ark_bn254::Fr;
use ark_r1cs_std::{
    alloc::AllocVar,
    boolean::Boolean,
    eq::EqGadget,
    fields::{FieldVar, fp::FpVar},
};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_serialize::CanonicalDeserialize;

/// UTXO transaction circuit
/// Proves correct spending of inputs and creation of outputs with privacy
#[derive(Clone)]
pub struct UtxoCircuit {
    pub keypair: Keypair,
    pub inputs: Vec<UtxoInput>,
    pub outputs: Vec<UtxoOutput>,
    pub audit: Option<AuditCircuit>,
}

/// Audit memo encryption circuit
#[derive(Clone)]
pub struct AuditCircuit {
    pub auditor: PublicKey,
    pub memos: Vec<Vec<u8>>,
    pub shares: Vec<Fr>,
}

/// UTXO public inputs
#[derive(Clone, Debug)]
pub struct Utxo {
    pub nullifiers: Vec<Fr>,
    pub freezers: Vec<Fr>,
    pub commitments: Vec<Fr>,
    /// owner memos, one per output (calldata, hashed into the last public input)
    pub memos: Vec<Vec<u8>>,
    pub merkle_version: u32,
    pub merkle_root: Fr,
    pub audit: Option<Audit>,
}

impl Utxo {
    /// keccak256(ownerMemo_0 || auditMemo_0 || ownerMemo_1 || …) mod r — the last public input.
    pub fn memos_hash(&self) -> Fr {
        memos_hash(&self.memos, self.audit.as_ref().map(|a| a.memos.as_slice()))
    }

    /// Public inputs in the exact order the circuit allocates them:
    /// `[nullifiers…, freezers…, commitments…, root, (auditorX, auditorY, ct×3 per output), memosHash]`.
    pub fn public_inputs(&self) -> crate::Result<Vec<Fr>> {
        let mut v = self.nullifiers.clone();
        v.extend(&self.freezers);
        v.extend(&self.commitments);
        v.push(self.merkle_root);
        if let Some(audit) = &self.audit {
            v.push(audit.auditor.x);
            v.push(audit.auditor.y);
            for memo in &audit.memos {
                for bytes in memo[64..].chunks(32) {
                    v.push(Fr::deserialize_compressed(bytes).map_err(|_| AzError::Groth16Verify)?);
                }
            }
        }
        v.push(self.memos_hash());
        Ok(v)
    }
}

/// UTXO public inputs
#[derive(Clone, Debug)]
pub struct Audit {
    pub auditor: PublicKey,
    pub memos: Vec<Vec<u8>>,
}

impl UtxoCircuit {
    /// Public part of this transfer (everything the contract call needs).
    pub fn utxo(&self) -> Utxo {
        self.publics()
    }

    /// generate public inputs
    pub(crate) fn publics(&self) -> Utxo {
        assert!(!self.inputs.is_empty());

        let nullifiers = self
            .inputs
            .iter()
            .map(|input| input.commitment.nullify(&self.keypair))
            .collect();
        let freezers = self
            .inputs
            .iter()
            .map(|input| input.commitment.freeze())
            .collect();
        let commitments = self
            .outputs
            .iter()
            .map(|output| output.commitment.commit())
            .collect();

        let merkle_version = self.inputs[0].merkle_proof.version;
        let merkle_root = self.inputs[0].merkle_proof.root;

        let audit = if let Some(audit) = &self.audit {
            Some(Audit {
                auditor: audit.auditor,
                memos: audit.memos.clone(),
            })
        } else {
            None
        };

        Utxo {
            nullifiers,
            freezers,
            commitments,
            merkle_root,
            merkle_version,
            audit,
            memos: self.outputs.iter().map(|o| o.memo.clone()).collect(),
        }
    }
}

/// Input UTXO being spent
#[derive(Clone)]
pub struct UtxoInput {
    pub commitment: OpenCommitment,
    pub merkle_proof: MTProof,
}

/// Output UTXO being created
#[derive(Clone)]
pub struct UtxoOutput {
    pub commitment: OpenCommitment,
    /// owner memo (`OpenCommitment::memo_encrypt`), bound into the proof via `memos_hash`
    pub memo: Vec<u8>,
}

impl ConstraintSynthesizer<Fr> for UtxoCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let utxo = self.publics();
        let sk = self.keypair.secret_to_fq();
        let output_amounts: Vec<Fr> = self
            .outputs
            .iter()
            .map(|o| Fr::from(o.commitment.amount))
            .collect();
        self.synthesize(cs, utxo, sk, &output_amounts)
    }
}

impl UtxoCircuit {
    /// Constraint generation with the prover-controlled field elements passed explicitly.
    /// A malicious prover is not limited to the Rust types (`u128`, `EdFr`), so tests use this
    /// to feed arbitrary field elements for the secret key and the output amounts.
    fn synthesize(
        self,
        cs: ConstraintSystemRef<Fr>,
        utxo: Utxo,
        sk_fr: Fr,
        output_amounts: &[Fr],
    ) -> Result<(), SynthesisError> {
        assert!(!self.inputs.is_empty());

        // Allocate public inputs
        let nullifiers_vars: Vec<FpVar<Fr>> = utxo
            .nullifiers
            .iter()
            .map(|n| FpVar::new_input(cs.clone(), || Ok(*n)))
            .collect::<Result<_, _>>()?;

        let freezers_vars: Vec<FpVar<Fr>> = utxo
            .freezers
            .iter()
            .map(|n| FpVar::new_input(cs.clone(), || Ok(*n)))
            .collect::<Result<_, _>>()?;

        let commitments_vars: Vec<FpVar<Fr>> = utxo
            .commitments
            .iter()
            .map(|c| FpVar::new_input(cs.clone(), || Ok(*c)))
            .collect::<Result<_, _>>()?;

        let merkle_root_var = FpVar::new_input(cs.clone(), || Ok(utxo.merkle_root))?;

        // Allocate private witness data
        let sk_var = FpVar::<Fr>::new_witness(cs.clone(), || Ok(sk_fr))?;

        // Public key coordinates in their native Fq field for keypair proof
        let pk_x_var = FpVar::<Fr>::new_witness(cs.clone(), || Ok(self.keypair.public.x))?;
        let pk_y_var = FpVar::<Fr>::new_witness(cs.clone(), || Ok(self.keypair.public.y))?;

        // Prove keypair relationship: pk = sk * G
        keypair_gadget(&sk_var, &pk_x_var, &pk_y_var)?;

        // Track asset balances
        let asset = self.inputs[0].commitment.asset;
        let asset_var = FpVar::new_witness(cs.clone(), || Ok(Fr::from(asset)))?;
        let mut input_amount = FpVar::constant(Fr::from(0u64));
        let mut output_amount = FpVar::constant(Fr::from(0u64));

        // Process inputs
        for (i, input) in self.inputs.iter().enumerate() {
            let comm = &input.commitment;
            let proof = &input.merkle_proof;

            // 1. Allocate input commitment fields
            let amount_var = FpVar::new_witness(cs.clone(), || Ok(Fr::from(comm.amount)))?;
            let blind_var = FpVar::new_witness(cs.clone(), || Ok(comm.blind))?;

            // 2. Verify commitment correctness
            let computed_commitment =
                commitment_gadget(&asset_var, &amount_var, &blind_var, &pk_x_var, &pk_y_var)?;

            // 3.1 Compute and verify nullifier
            let computed_nullifier = nullifier_gadget(&computed_commitment, &sk_var)?;

            // 3.2 Compute and verify freezer
            let computed_freezer = nullifier_gadget(&computed_commitment, &pk_x_var)?;

            // Verify nullifier/freezer matches public input
            computed_nullifier.enforce_equal(&nullifiers_vars[i])?;
            computed_freezer.enforce_equal(&freezers_vars[i])?;

            // Verify Merkle tree membership
            let commitment_hash = comm.commit();
            let leaf_var = FpVar::new_witness(cs.clone(), || Ok(commitment_hash))?;

            // The leaf should match the computed commitment
            leaf_var.enforce_equal(&computed_commitment)?;

            let mut left_nodes = vec![];
            let mut right_nodes = vec![];
            for node in &proof.nodes {
                left_nodes.push(FpVar::new_witness(cs.clone(), || Ok(node.left))?);
                right_nodes.push(FpVar::new_witness(cs.clone(), || Ok(node.right))?);
            }

            let merkle_valid =
                merkle_proof_gadget(&leaf_var, &left_nodes, &right_nodes, &merkle_root_var)?;
            merkle_valid.enforce_equal(&Boolean::TRUE)?;

            // 6. Track input amounts by asset
            input_amount += &amount_var;
        }

        // Process outputs
        let mut audit_used = Vec::new();
        for (i, output) in self.outputs.iter().enumerate() {
            let comm = &output.commitment;

            // 1. Allocate output commitment fields
            let amount_var = FpVar::new_witness(cs.clone(), || Ok(output_amounts[i]))?;
            enforce_amount_range(&amount_var)?;
            let blind_var = FpVar::new_witness(cs.clone(), || Ok(comm.blind))?;
            let owner_x_var = FpVar::new_witness(cs.clone(), || Ok(comm.owner.x))?;
            let owner_y_var = FpVar::new_witness(cs.clone(), || Ok(comm.owner.y))?;

            // 2. Compute commitment
            let computed_commitment = commitment_gadget(
                &asset_var,
                &amount_var,
                &blind_var,
                &owner_x_var,
                &owner_y_var,
            )?;

            // 3. Verify commitment matches public output
            computed_commitment.enforce_equal(&commitments_vars[i])?;

            // 4. Track output amounts by asset
            output_amount += &amount_var;

            audit_used.push((
                amount_var,
                owner_x_var,
                owner_y_var,
                computed_commitment,
            ));
        }

        // 7. Verify balance: for each asset, inputs == outputs. Output amounts are range-checked
        // above; input amounts come from notes already in the tree (a uint128 deposit or a
        // range-checked output), so neither sum can wrap the field.
        input_amount.enforce_equal(&output_amount)?;

        // 8. Prove audit encryption correctness (if audit is enabled)
        if let Some(audit) = &self.audit {
            // Allocate auditor public key as witness
            let auditor_pk_x_var = FpVar::new_input(cs.clone(), || Ok(audit.auditor.x))?;
            let auditor_pk_y_var = FpVar::new_input(cs.clone(), || Ok(audit.auditor.y))?;

            // Prove encryption for each output
            for i in 0..self.outputs.len() {
                let memo_bytes = &audit.memos[i];
                let (amount_var, owner_x_var, owner_y_var, _comm_var) = &audit_used[i];

                // Get the ephemeral secret for this output
                let ephemeral_secret = audit.shares[i];
                let ephemeral_sk_var = FpVar::new_witness(cs.clone(), || Ok(ephemeral_secret))?;

                // Public key coordinates in their native Fq field for keypair proof
                let ephemeral_pk_x = Fr::deserialize_compressed(&memo_bytes[..32])
                    .map_err(|_| SynthesisError::Unsatisfiable)?;
                let ephemeral_pk_y = Fr::deserialize_compressed(&memo_bytes[32..64])
                    .map_err(|_| SynthesisError::Unsatisfiable)?;
                let ephemeral_pk_x_var =
                    FpVar::<Fr>::new_witness(cs.clone(), || Ok(ephemeral_pk_x))?;
                let ephemeral_pk_y_var =
                    FpVar::<Fr>::new_witness(cs.clone(), || Ok(ephemeral_pk_y))?;

                // Prove keypair relationship: pk = sk * G
                keypair_gadget(&ephemeral_sk_var, &ephemeral_pk_x_var, &ephemeral_pk_y_var)?;

                // Extract ciphertexts from memo bytes
                // Format: ephemeral_pk (64 bytes) || ciphertexts (3 × 32 bytes)
                // 3 field elements: [asset_amount_packed, owner_x, owner_y]
                let mut expected_ciphertexts = Vec::new();
                for bytes in memo_bytes[64..].chunks(32) {
                    // skip pk
                    let ct = Fr::deserialize_compressed(bytes)
                        .map_err(|_| SynthesisError::Unsatisfiable)?;
                    let ct_var = FpVar::new_input(cs.clone(), || Ok(ct))?;
                    expected_ciphertexts.push(ct_var);
                }

                // Prove encryption correctness
                audit_encrypt_gadget(
                    &ephemeral_sk_var,
                    &auditor_pk_x_var,
                    &auditor_pk_y_var,
                    &asset_var,
                    &amount_var,
                    &owner_x_var,
                    &owner_y_var,
                    &expected_ciphertexts,
                )?;
            }
        }

        // Bind the calldata hash (owner memo || audit memo per output). A public input that
        // appears in no constraint is not bound by Groth16, so tie it to a witness copy.
        let memos_hash = utxo.memos_hash();
        let ext_var = FpVar::new_input(cs.clone(), || Ok(memos_hash))?;
        let ext_w = FpVar::new_witness(cs.clone(), || Ok(memos_hash))?;
        ext_var.enforce_equal(&ext_w)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MemoryStorage, MerkleTree};
    use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
    use ark_std::rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_utxo_circuit() {
        let rng = &mut ChaCha20Rng::from_seed([42u8; 32]);

        // Create keypair
        let keypair = Keypair::generate(rng);
        let asset = 1;
        let amount = 100;

        // Create a merkle tree
        let storage = MemoryStorage::default();
        let mut merkle = MerkleTree::new(0, storage).unwrap();

        // Create input UTXO
        let input_comm = OpenCommitment::generate(rng, asset, amount, keypair.public);

        // Add to merkle tree
        let commitment_hash = input_comm.commit();
        let index = merkle.add_leaf(commitment_hash).unwrap();
        merkle.commit().unwrap();
        let merkle_proof = merkle.generate_proof(index).unwrap();

        // Create output UTXO (same amount, different blind)
        let output_comm = OpenCommitment::generate(rng, asset, amount, keypair.public);
        let memo = output_comm.memo_encrypt(rng).unwrap();

        // Create circuit
        let circuit = UtxoCircuit {
            keypair: keypair,
            inputs: vec![UtxoInput {
                commitment: input_comm,
                merkle_proof,
            }],
            outputs: vec![UtxoOutput {
                commitment: output_comm,
                memo,
            }],
            audit: None,
        };

        // Test constraint satisfaction
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.clone().generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap());
        println!("Circuit has {} constraints", cs.num_constraints());
    }

    /// One input note of 100 and two zero-value outputs owned by the same key.
    fn one_in_two_out() -> UtxoCircuit {
        let rng = &mut ChaCha20Rng::from_seed([7u8; 32]);
        let keypair = Keypair::generate(rng);
        let mut merkle = MerkleTree::new(0, MemoryStorage::default()).unwrap();
        let input = OpenCommitment::generate(rng, 1, 100, keypair.public);
        let index = merkle.add_leaf(input.commit()).unwrap();
        merkle.commit().unwrap();
        let merkle_proof = merkle.generate_proof(index).unwrap();
        let outputs = (0..2)
            .map(|_| {
                let commitment = OpenCommitment::generate(rng, 1, 0, keypair.public);
                let memo = commitment.memo_encrypt(rng).unwrap();
                UtxoOutput { commitment, memo }
            })
            .collect();
        UtxoCircuit {
            keypair,
            inputs: vec![UtxoInput { commitment: input, merkle_proof }],
            outputs,
            audit: None,
        }
    }

    /// Synthesize with chosen output amounts, recomputing the public commitments to match.
    fn satisfied_with_amounts(amounts: [Fr; 2]) -> bool {
        let circuit = one_in_two_out();
        let mut utxo = circuit.publics();
        for (i, o) in circuit.outputs.iter().enumerate() {
            let c = &o.commitment;
            utxo.commitments[i] = crate::poseidon::poseidon_hash(&[
                Fr::from(c.asset),
                amounts[i],
                c.blind,
                c.owner.x,
                c.owner.y,
            ]);
        }
        let sk = circuit.keypair.secret_to_fq();
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.synthesize(cs.clone(), utxo, sk, &amounts).unwrap();
        cs.is_satisfied().unwrap()
    }

    #[test]
    fn test_output_amounts_cannot_wrap_the_field() {
        let total = Fr::from(100u64);
        assert!(satisfied_with_amounts([Fr::from(70u64), Fr::from(30u64)]));
        assert!(satisfied_with_amounts([total, Fr::from(0u64)]));
        assert!(!satisfied_with_amounts([Fr::from(70u64), Fr::from(31u64)]));
        // huge + "negative" still sums to 100 in the field: must be rejected
        for huge in [Fr::from(101u64), Fr::from(1u128 << 100), Fr::from(u128::MAX)] {
            assert!(!satisfied_with_amounts([huge, total - huge]));
            assert!(!satisfied_with_amounts([total - huge, huge]));
        }
    }

    #[test]
    fn test_equivalent_secret_key_cannot_make_a_second_nullifier() {
        let circuit = one_in_two_out();
        let mut utxo = circuit.publics();
        let sk = circuit.keypair.secret_to_fq() + crate::keys::subgroup_order();
        // same public key, different nullifier for the same note
        let nullifier =
            crate::poseidon::poseidon_hash(&[circuit.inputs[0].commitment.commit(), sk]);
        assert_ne!(nullifier, utxo.nullifiers[0]);
        utxo.nullifiers[0] = nullifier;
        // value-preserving outputs, so only the key is wrong
        let amounts = [Fr::from(100u64), Fr::from(0u64)];
        let c = &circuit.outputs[0].commitment;
        utxo.commitments[0] = crate::poseidon::poseidon_hash(&[
            Fr::from(c.asset),
            amounts[0],
            c.blind,
            c.owner.x,
            c.owner.y,
        ]);
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.synthesize(cs.clone(), utxo, sk, &amounts).unwrap();
        assert!(!cs.is_satisfied().unwrap());
    }
}
