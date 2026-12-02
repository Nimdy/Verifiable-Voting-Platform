/-
Exponent form of exponential ElGamal addition.
Enc(m, r) = (r, m + r) stands for (g^r, g^m · h^r) when h = g, which is the
special case used only to show the exponent arithmetic. The voting profile uses
an independent Pedersen h, so the second exponent is m·log(g) + r·log(h).
The general addition is the pair of sums below. Neither statement proves that
the ristretto implementation multiplies points correctly.
-/
namespace VvpFoundations.Homomorphic

@[ext] structure Exp where
  a : Int
  b : Int

def enc (message randomness : Int) : Exp :=
  { a := randomness, b := message + randomness }

def combine (x y : Exp) : Exp :=
  { a := x.a + y.a, b := x.b + y.b }

theorem homomorphic (m r m' r' : Int) :
    combine (enc m r) (enc m' r') = enc (m + m') (r + r') := by
  apply Exp.ext
  · simp [combine, enc]
  · simp [combine, enc]
    omega

end VvpFoundations.Homomorphic
