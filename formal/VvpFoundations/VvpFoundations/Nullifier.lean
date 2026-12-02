/-
Inserting a nullifier fails when that value is already in the set, and a
fresh insert keeps every previous member. This is the spent-set rule.
It does not prove that the SQLite or PostgreSQL unique constraint is this function.
-/
namespace VvpFoundations.Nullifier

def insert (seen : List Nat) (n : Nat) : Option (List Nat) :=
  if n ∈ seen then none else some (n :: seen)

theorem duplicate_rejected (seen : List Nat) (n : Nat) (h : n ∈ seen) :
    insert seen n = none := by
  simp [insert, h]

theorem fresh_inserted (seen : List Nat) (n : Nat) (h : n ∉ seen) :
    insert seen n = some (n :: seen) := by
  simp [insert, h]

theorem inserted_contains (seen : List Nat) (n : Nat) (r : List Nat)
    (h : insert seen n = some r) : n ∈ r ∧ ∀ m, m ∈ seen → m ∈ r := by
  simp [insert] at h
  cases h with
  | intro hn hr =>
    subst hr
    constructor
    · simp
    · intro m hm
      simp [hm]

theorem insert_preserves_uniqueness (seen : List Nat) (n : Nat) (hseen : seen.Nodup)
    (r : List Nat) (h : insert seen n = some r) : r.Nodup := by
  simp [insert] at h
  cases h with
  | intro hn hr =>
    subst hr
    exact List.nodup_cons.mpr ⟨hn, hseen⟩

end VvpFoundations.Nullifier
