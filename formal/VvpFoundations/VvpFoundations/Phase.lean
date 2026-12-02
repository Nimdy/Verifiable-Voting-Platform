/-
The host phase kernel allows exactly one successor. This file proves that
property of the same successor table. It does not prove that `lifecycle.ts`
implements this function.
-/
namespace VvpFoundations.Phase

inductive Phase
  | draft
  | registration
  | opening
  | casting
  | closed
  | tallying
  | published
  deriving DecidableEq, Repr

def next : Phase → Option Phase
  | .draft => some .registration
  | .registration => some .opening
  | .opening => some .casting
  | .casting => some .closed
  | .closed => some .tallying
  | .tallying => some .published
  | .published => none

def legal (fr to : Phase) : Bool :=
  match next fr with
  | some n => decide (n = to)
  | none => false

theorem legal_iff (p q : Phase) : legal p q = true ↔ next p = some q := by
  cases p <;> cases q <;> simp [legal, next]

theorem draft_only_registration (q : Phase) (h : legal .draft q = true) : q = .registration := by
  have : Phase.registration = q := by simpa [next] using ((legal_iff .draft q).mp h)
  exact this.symm

theorem published_has_no_successor (q : Phase) : legal .published q = false := by
  cases q <;> simp [legal, next]

theorem no_direct_draft_to_casting : legal .draft .casting = false := by
  simp [legal, next]

theorem registration_follows_draft : legal .draft .registration = true := by
  simp [legal, next]

theorem successor_is_unique (p q r : Phase) (hq : legal p q = true) (hr : legal p r = true) : q = r := by
  have hq' : next p = some q := (legal_iff p q).mp hq
  have hr' : next p = some r := (legal_iff p r).mp hr
  rw [hq'] at hr'
  injection hr'

end VvpFoundations.Phase
