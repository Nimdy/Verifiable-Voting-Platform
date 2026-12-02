/-
Abstract RFC 6962 tree. `HNode.node` is a collision-free constructor, not SHA-256.
The split is the largest power of two strictly below the length.
`verify` follows the RFC 9162 §2.1.4.2 walk used by `packages/host/src/board.ts`.
A proof here does not show that the TypeScript byte functions refine this model.
-/
namespace VvpFoundations.Merkle

inductive HNode
  | empty
  | leaf (d : Nat)
  | node (left right : HNode)
  deriving DecidableEq, Repr

def largest (n : Nat) : Nat :=
  let rec go (k fuel : Nat) : Nat :=
    match fuel with
    | 0 => k
    | fuel + 1 => if k * 2 < n then go (k * 2) fuel else k
  go 1 n

/-- `fuel` bounds the recursion. Sixteen covers the seven-leaf example; a short fuel collapses the node and the example theorems fail. -/
def mthFuel : Nat → List Nat → HNode
  | 0, _ => .empty
  | _, [] => .empty
  | _, [d] => .leaf d
  | fuel + 1, ds =>
    let k := largest ds.length
    .node (mthFuel fuel (ds.take k)) (mthFuel fuel (ds.drop k))

def subproof (fuel : Nat) (slice : List Nat) (m : Nat) (top : Bool) : List HNode :=
  match fuel with
  | 0 => []
  | fuel + 1 =>
    let n := slice.length
    if m = n then
      if top then [] else [mthFuel 16 slice]
    else
      let k := largest n
      if m ≤ k then
        subproof fuel (slice.take k) m top ++ [mthFuel 16 (slice.drop k)]
      else
        subproof fuel (slice.drop k) (m - k) false ++ [mthFuel 16 (slice.take k)]

def leaves : List Nat := [0, 1, 2, 3, 4, 5, 6]

def cNode : HNode := mthFuel 16 [2]
def dNode : HNode := mthFuel 16 [3]
def gNode : HNode := mthFuel 16 [0, 1]
def lNode : HNode := mthFuel 16 [4, 5, 6]
def iNode : HNode := mthFuel 16 [4, 5]
def jNode : HNode := mthFuel 16 [6]
def kNode : HNode := mthFuel 16 [0, 1, 2, 3]

theorem g_is_left_pair : gNode = .node (mthFuel 16 [0]) (mthFuel 16 [1]) := by native_decide

theorem proof_3 : subproof 16 leaves 3 true = [cNode, dNode, gNode, lNode] := by native_decide

theorem proof_4 : subproof 16 leaves 4 true = [lNode] := by native_decide

theorem proof_6 : subproof 16 leaves 6 true = [iNode, jNode, kNode] := by native_decide

def isPow2 (n : Nat) : Bool := n != 0 && n &&& (n - 1) == 0

def shiftWhileOdd (fn sn fuel : Nat) : Nat × Nat :=
  match fuel with
  | 0 => (fn, sn)
  | fuel + 1 => if fn % 2 == 1 then shiftWhileOdd (fn / 2) (sn / 2) fuel else (fn, sn)

def shiftWhileEven (fn sn fuel : Nat) : Nat × Nat :=
  match fuel with
  | 0 => (fn, sn)
  | fuel + 1 => if fn % 2 == 0 && fn != 0 then shiftWhileEven (fn / 2) (sn / 2) fuel else (fn, sn)

def verifyLoop (fn sn : Nat) (fr sr oldRoot newRoot : HNode) (proof : List HNode) : Bool :=
  match proof with
  | [] => decide (sn = 0) && decide (fr = oldRoot) && decide (sr = newRoot)
  | node :: rest =>
    if sn = 0 then false
    else if fn % 2 == 1 || fn == sn then
      let (fn1, sn1) := shiftWhileEven fn sn 64
      verifyLoop (fn1 / 2) (sn1 / 2) (.node node fr) (.node node sr) oldRoot newRoot rest
    else
      verifyLoop (fn / 2) (sn / 2) fr (.node sr node) oldRoot newRoot rest

def verify (oldSize newSize : Nat) (oldRoot newRoot : HNode) (proof : List HNode) : Bool :=
  if oldSize < 1 || newSize < oldSize then false
  else if oldSize = newSize then proof.isEmpty && decide (oldRoot = newRoot)
  else if proof.isEmpty then false
  else
    let nodes := if isPow2 oldSize then oldRoot :: proof else proof
    match nodes with
    | [] => false
    | head :: rest =>
      let (fn, sn) := shiftWhileOdd (oldSize - 1) (newSize - 1) 64
      verifyLoop fn sn head head oldRoot newRoot rest

theorem same_size_accepts (n : Nat) (root : HNode) (hn : n ≠ 0) :
    verify n n root root [] = true := by
  have hlt : ¬ n < 1 := by omega
  simp [verify, hlt]

theorem same_size_rejects_a_different_root (n : Nat) (hn : n ≠ 0)
    (a b : HNode) (h : a ≠ b) : verify n n a b [] = false := by
  have hlt : ¬ n < 1 := by omega
  simp [verify, hlt, h]

theorem smaller_new_size_is_rejected (old new : Nat) (h : new < old) (a b : HNode) (p : List HNode) :
    verify old new a b p = false := by
  simp [verify, h]

theorem rfc_example_verifies :
    verify 3 7 (mthFuel 16 [0, 1, 2]) (mthFuel 16 leaves) (subproof 16 leaves 3 true) = true ∧
    verify 4 7 (mthFuel 16 [0, 1, 2, 3]) (mthFuel 16 leaves) (subproof 16 leaves 4 true) = true ∧
    verify 6 7 (mthFuel 16 [0, 1, 2, 3, 4, 5]) (mthFuel 16 leaves) (subproof 16 leaves 6 true) = true := by
  native_decide

theorem mutated_proof_fails :
    verify 3 7 (mthFuel 16 [0, 1, 2]) (mthFuel 16 leaves) [.leaf 99, dNode, gNode, lNode] = false := by
  native_decide

end VvpFoundations.Merkle
