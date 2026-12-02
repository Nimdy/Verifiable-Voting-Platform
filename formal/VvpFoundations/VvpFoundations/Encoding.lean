/-
A length-prefixed list is injective: equal encodings are equal lists.
The hash frame in `reference/src/group.ts` uses a 4-byte big-endian length.
This theorem uses a natural-number length, which does not wrap at 2^32.
It does not prove that the byte encoder in TypeScript or Rust is injective.
-/
namespace VvpFoundations.Encoding

def lengthPrefixed (xs : List Nat) : List Nat :=
  xs.length :: xs

theorem length_prefix_injective (xs ys : List Nat)
    (h : lengthPrefixed xs = lengthPrefixed ys) : xs = ys := by
  simp [lengthPrefixed] at h
  exact h.2

theorem different_lists_differ (xs ys : List Nat) (h : xs ≠ ys) :
    lengthPrefixed xs ≠ lengthPrefixed ys := by
  intro same
  exact h (length_prefix_injective xs ys same)

/-- The 4-byte width used by the implementation. Values at or above this bound collide in a 4-byte prefix. -/
def prefixBound : Nat := 4294967296

theorem prefix_bound_is_two_to_32 : prefixBound = 2 ^ 32 := by
  decide

end VvpFoundations.Encoding
