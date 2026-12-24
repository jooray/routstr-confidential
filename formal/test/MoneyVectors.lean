/-
  Runs crypto/conformance/request-outcome-vectors.json against the Lean model of §12.10's ceiling table
  (`Routstr.Money.rule`, `disclosureCeiling`, `ceilingFor`) and a port of the remaining checks of
  crypto/client/src/request-outcome.ts `requestOutcomeProblems`.

  It also runs the `usage` and `reservation` cases of crypto/conformance/price-tier-vectors.json against
  `usageCost` and `usageBound` (§12.1 `tiers`, §12.10).

  Check: cd formal && lake build Routstr.Money && lake env lean test/MoneyVectors.lean
-/
import Lean
import Routstr.Money

open Lean Routstr.Money

def vectorsPath : System.FilePath := "../crypto/conformance/request-outcome-vectors.json"

def reasonOf : String → Option Reason
  | "request_received" => some .requestReceived
  | "settlement_failed" => some .settlementFailed
  | "settled_without_receipt" => some .settledWithoutReceipt
  | "unattested" => some .unattested
  | "provider_refused" => some .providerRefused
  | "provider_unreachable" => some .providerUnreachable
  | "sidecar_failure" => some .sidecarFailure
  | "evicted" => some .evicted
  | "request_abandoned" => some .requestAbandoned
  | "not_started" => some .notStarted
  | "node_stopping" => some .nodeStopping
  | _ => none

def ceilName : Option Ceil → String
  | none => "null"
  | some .zero => "zero" | some .sessionFee => "session_fee" | some .abandonFee => "abandon_fee"
  | some .reservation => "reservation" | some .disclosure => "disclosure"

def allReasons : List (String × Reason) :=
  ["request_received", "settlement_failed", "settled_without_receipt", "unattested", "provider_refused",
   "provider_unreachable", "sidecar_failure", "evicted", "request_abandoned", "not_started", "node_stopping"].filterMap
    fun s => (reasonOf s).map (s, ·)

def str? (j : Json) (k : String) : Option String := (j.getObjVal? k).toOption >>= fun v => v.getStr?.toOption
def int? (j : Json) (k : String) : Option Int := (j.getObjVal? k).toOption >>= fun v => v.getInt?.toOption
def bool? (j : Json) (k : String) : Option Bool := (j.getObjVal? k).toOption >>= fun v => v.getBool?.toOption
def obj? (j : Json) (k : String) : Option Json :=
  match (j.getObjVal? k).toOption with
  | some Json.null => none
  | some v => some v
  | none => none

def toNat? (i : Option Int) : Option Nat := i >>= fun i => if i ≥ 0 then some i.toNat else none

def discOf (d : Json) : Option CDisc :=
  match str? d "kind" with
  | some "refusal" => some .refusal
  | some "error_head" => (toNat? (int? d "status")).map fun s => .errorHead s (toNat? (int? d "imagesMsat"))
  | some "usage" => (toNat? (int? d "usageMsat")).map .usage
  | some "images" => (toNat? (int? d "imagesMsat")).map .images
  | _ => none

/-- The port of `requestOutcomeProblems`; the cost ceiling is the Lean model's `ceilingFor`. -/
def problems (o : Json) (signed : Bool) (c : Json) : List String := Id.run do
  let mut p : List String := []
  let open_ := obj? c "open"
  let sid := (str? c "sid").getD ""
  let framing := (str? c "framing").getD ""
  if !signed then p := p ++ ["without a valid signature of the node"]
  if str? o "sid" != some sid then p := p ++ ["it names connection"]
  if str? o "http" != some framing then p := p ++ ["it names framing"]
  let on := open_.bind (int? · "n")
  match open_ with
  | none => p := p ++ ["though no request was open"]
  | some _ => if int? o "n" != on then
      p := p ++ [s!"it names request {(int? o "n").getD 0}, the open one is {on.getD 0}"]
  let outc := str? o "outcome"
  if outc != some "charged" && outc != some "released" then p := p ++ ["an outcome"]
  let rsnStr := (str? o "reason").getD "?"
  let rsn := reasonOf rsnStr
  if rsn.isNone then p := p ++ [s!"a reason \"{rsnStr}\""]
  let costI := int? o "cost_msats"
  match costI with
  | none => return p ++ ["a cost of null"]
  | some ci =>
    if ci < 0 then return p ++ [s!"a cost of {ci}"]
    let cost := ci.toNat
    if (outc == some "charged") != decide (cost > 0) then
      p := p ++ [s!"outcome \"{outc.getD ""}\" with a cost of {cost}"]
    let openReserved := open_.bind (fun x => toNat? (int? x "reservedMsats"))
    let mut reserved : Option Nat := none
    match openReserved with
    | some r =>
      reserved := some r
      if toNat? (int? o "reserved_msats") != some r then p := p ++ [s!"request_ok announced {r}"]
      if cost > r then p := p ++ ["above the announced reservation"]
    | none =>
      match toNat? (int? o "reserved_msats") with
      | some r => reserved := some r; if cost > r then p := p ++ ["above its own reservation"]
      | none => pure ()
    let sessionDue := (toNat? (int? c "sessionFeeMsat")).getD 0
    let abandon := (toNat? (int? c "abandonFeeMsat")).getD 0
    match open_, rsn with
    | some op, some r =>
      let released := (bool? op "bodyReleased").getD false
      let disc := (obj? op "disclosure").bind discOf
      let ctx : OCtx := ⟨released, reserved, openReserved, sessionDue, abandon, disc⟩
      match ceilingFor r ctx with
      | none => p := p ++ [if released then "after body_released" else "though no body_released arrived"]
      | some none => pure ()
      | some (some m) => if cost > m then p := p ++ [s!"at most {m} msat"]
      if (rule r released) == some .disclosure && bool? op "disclosed" == some false then
        p := p ++ ["the client disclosed nothing"]
    | _, _ => pure ()
    let dep := obj? c "deposit"
    if cost > 0 && (dep.bind (str? · "outcome")) == some "charged" then
      p := p ++ ["same frame as a charged deposit"]
    match obj? c "frame" with
    | none => pure ()
    | some f =>
      let fault := str? f "fault"
      if cost > 0 && rsn == some .requestAbandoned && str? f "type" == some "error" then
        if fault == some "node" then p := p ++ ["the abandon fee after a fault of the node"]
        if fault == some "upstream" then p := p ++ ["the abandon fee after a fault of the provider"]
      let evictedFrame := str? f "type" == some "closed" && str? f "reason" == some "evicted"
      if evictedFrame && rsn != some .evicted then p := p ++ ["on an eviction"]
      if !evictedFrame && rsn == some .evicted then p := p ++ ["is not `closed` `evicted`"]
    return p

def tiersPath : System.FilePath := "../crypto/conformance/price-tier-vectors.json"

def nat? (j : Json) (k : String) : Option Nat := toNat? (int? j k)

def ratesOf (j : Json) : Option Rates := do
  pure ⟨← nat? j "in", ← nat? j "cache_write", ← nat? j "cached_in", ← nat? j "out"⟩

/-- A `price_list` entry of the vectors as the model's terms (`minReq` 0: the vectors give the ceil term). -/
def termsOf (e : Json) (L maxTokens margin : Nat) : Option ChatTerms := do
  let R ← ratesOf e
  let tiers ← match (e.getObjVal? "tiers").toOption with
    | none => pure []
    | some ts => do
      let arr ← ts.getArr?.toOption
      arr.toList.mapM fun t => do pure (Tier.mk (← nat? t "above") (← ratesOf t))
  pure ⟨L, R.rin, R.rcw, R.rcached, R.rout, maxTokens, margin, 0, tiers⟩

/-- The `usage` and `reservation` cases of the price-tier vectors. Returns (checked, bad). -/
def tierCases : IO (Nat × Nat) := do
  let j ← IO.ofExcept (Json.parse (← IO.FS.readFile tiersPath))
  let entries ← IO.ofExcept (j.getObjVal? "entries")
  let mut ok := 0
  let mut bad := 0
  for c in (← IO.ofExcept (j.getObjVal? "usage" >>= Json.getArr?)) do
    let name := (str? c "name").getD "?"
    let ename := (str? c "entry").getD "?"
    let e ← IO.ofExcept (entries.getObjVal? ename)
    let u := (obj? c "usage").getD Json.null
    let det := obj? u "prompt_tokens_details"
    let usage : Usage := ⟨(nat? u "prompt_tokens").getD 0, (nat? u "completion_tokens").getD 0,
      (det.bind (nat? · "cached_tokens")).getD 0, (det.bind (nat? · "cache_creation_input_tokens")).getD 0⟩
    match termsOf e 0 0 0 with
    | none => IO.println s!"BAD ENTRY {name}"; bad := bad + 1
    | some t =>
      let want := nat? c "cost_msats"
      -- the tier that applies: the rates the model selects are the tier's with that `above`, else the entry's
      let wantRates : Option Rates := match toNat? (int? c "tier_above") with
        | none => some t.own
        | some a => (t.tiers.find? (·.above == a)).map (·.rates)
      if some (usageCost t usage) == want && some (t.ratesFor usage.prompt) == wantRates then ok := ok + 1
      else
        bad := bad + 1
        IO.println s!"USAGE MISMATCH {name}: want {want}, lean {usageCost t usage}"
  for c in (← IO.ofExcept (j.getObjVal? "reservation" >>= Json.getArr?)) do
    let name := (str? c "name").getD "?"
    let e ← IO.ofExcept (entries.getObjVal? ((str? c "entry").getD "?"))
    match termsOf e ((nat? c "context_length").getD 0) ((nat? c "max_tokens").getD 0) ((nat? c "margin").getD 0) with
    | none => IO.println s!"BAD ENTRY {name}"; bad := bad + 1
    | some t =>
      if some (usageBound t) == nat? c "usage_msats" && decide (TiersOK t) then ok := ok + 1
      else
        bad := bad + 1
        IO.println s!"RESERVATION MISMATCH {name}: want {nat? c "usage_msats"}, lean {usageBound t}"
  return (ok, bad)

def main : IO UInt32 := do
  let (tierOk, tierBad) ← tierCases
  IO.println s!"price tiers: {tierOk} usage and reservation cases agree, {tierBad} do not"
  let txt ← IO.FS.readFile vectorsPath
  let j ← IO.ofExcept (Json.parse txt)
  let mut bad : Nat := tierBad
  -- 1. The rules table of the vectors = `Routstr.Money.rule`.
  let rules ← IO.ofExcept (j.getObjVal? "rules")
  for (name, r) in allReasons do
    let e ← IO.ofExcept (rules.getObjVal? name)
    for (side, rel) in [("before", false), ("after", true)] do
      let want := match (e.getObjVal? side).toOption with
        | some (Json.str s) => s | _ => "null"
      if want != ceilName (rule r rel) then
        IO.println s!"RULE MISMATCH {name}.{side}: json {want}, lean {ceilName (rule r rel)}"
        bad := bad + 1
  -- 2. Every case.
  let cases ← IO.ofExcept (j.getObjVal? "cases" >>= Json.getArr?)
  let mut okCount := 0
  for cse in cases do
    let name := (str? cse "name").getD "?"
    let o := (obj? cse "outcome").getD Json.null
    let signed := (bool? cse "signed").getD false
    let ctx := (obj? cse "ctx").getD Json.null
    let wantOk := (bool? cse "ok").getD false
    let ps := problems o signed ctx
    let gotOk := ps.isEmpty
    let matchOk := match str? cse "match" with
      | none => true
      | some m => ps.any fun s => (s.splitOn m).length > 1 || (m.splitOn s).length > 1
    if gotOk == wantOk && (wantOk || matchOk) then okCount := okCount + 1
    else
      bad := bad + 1
      IO.println s!"CASE MISMATCH {name}: want ok={wantOk} match={(str? cse "match").getD ""}; lean {ps}"
  IO.println s!"rules: {allReasons.length * 2} entries checked; cases: {okCount}/{cases.size} agree"
  return if bad == 0 then 0 else 1

-- A mismatch must fail the `lean` run (non-zero exit status), not only print: `#eval` of an `IO` action
-- that throws is an error of the file.
#eval show IO Unit from do
  let c ← main
  if c != 0 then throw <| IO.userError "request-outcome vectors: mismatch"
