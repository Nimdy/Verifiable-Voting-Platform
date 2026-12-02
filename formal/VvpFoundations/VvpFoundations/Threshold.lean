/-
Degree-1 Lagrange interpolation at 0 for evaluation points 1 and 2.
`lagrange0` in `reference/src/threshold.ts` computes
  λ_j(0) = Π_{m ≠ j} (0 - m) / (j - m)  (mod the group order).
For S = {1, 2} that is λ_1 = 2 and λ_2 = -1, over the integers, before reduction.
P(x) = a + b·x, so P(1) = a + b and P(2) = a + 2b.
This identity is not a proof for every subset, and it is not a proof about ristretto scalars.
-/
namespace VvpFoundations.Threshold

def share (secret coeff index : Int) : Int :=
  secret + coeff * index

def lambda1 : Int := (0 - 2) / (1 - 2)

def lambda2 : Int := (0 - 1) / (2 - 1)

theorem lambda_values : lambda1 = 2 ∧ lambda2 = -1 := by
  constructor <;> decide

theorem reconstruct_points_1_and_2 (secret coeff : Int) :
    lambda1 * share secret coeff 1 + lambda2 * share secret coeff 2 = secret := by
  simp [lambda1, lambda2, share]
  omega

/-- One share is not the secret for a nonzero coefficient. -/
theorem one_share_is_not_the_secret (secret coeff : Int) (h : coeff ≠ 0) :
    share secret coeff 1 ≠ secret := by
  simp [share] at *
  omega

end VvpFoundations.Threshold
