-- Not imported by VvpFoundations.lean. `lake build` does not compile this file.
-- The host runs it with fixed arguments: lake env lean audit/PrintAxioms.lean
import VvpFoundations

#print axioms VvpFoundations.Phase.legal_iff
#print axioms VvpFoundations.Phase.draft_only_registration
#print axioms VvpFoundations.Phase.published_has_no_successor
#print axioms VvpFoundations.Phase.no_direct_draft_to_casting
#print axioms VvpFoundations.Phase.registration_follows_draft
#print axioms VvpFoundations.Phase.successor_is_unique
#print axioms VvpFoundations.Encoding.length_prefix_injective
#print axioms VvpFoundations.Encoding.different_lists_differ
#print axioms VvpFoundations.Encoding.prefix_bound_is_two_to_32
#print axioms VvpFoundations.Merkle.g_is_left_pair
#print axioms VvpFoundations.Merkle.proof_3
#print axioms VvpFoundations.Merkle.proof_4
#print axioms VvpFoundations.Merkle.proof_6
#print axioms VvpFoundations.Merkle.same_size_accepts
#print axioms VvpFoundations.Merkle.same_size_rejects_a_different_root
#print axioms VvpFoundations.Merkle.smaller_new_size_is_rejected
#print axioms VvpFoundations.Merkle.rfc_example_verifies
#print axioms VvpFoundations.Merkle.mutated_proof_fails
#print axioms VvpFoundations.Nullifier.duplicate_rejected
#print axioms VvpFoundations.Nullifier.fresh_inserted
#print axioms VvpFoundations.Nullifier.inserted_contains
#print axioms VvpFoundations.Nullifier.insert_preserves_uniqueness
#print axioms VvpFoundations.Threshold.lambda_values
#print axioms VvpFoundations.Threshold.reconstruct_points_1_and_2
#print axioms VvpFoundations.Threshold.one_share_is_not_the_secret
#print axioms VvpFoundations.Homomorphic.homomorphic
