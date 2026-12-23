import Routstr.Disclosure
import Lean.Data.Json

/-! Run the Lean model of the disclosure grammars on the shared conformance vectors.
Run from `formal/`: `lake build Routstr.Disclosure && lake env lean test/DisclosureVectors.lean`. -/

open Lean Routstr.Disclosure

def utf8 (s : String) : Bytes := s.toUTF8.toList.map (·.toNat)

def usageCompletion (v : JV) : Option Nat :=
  match v with
  | .obj ms => match lookup (strB "usage") ms with
    | some (.obj us) => match lookup (strB "completion_tokens") us with
      | some (.num false ip none none) => some (digitsVal ip)
      | _ => none
    | _ => none
  | _ => none

def runWindows : IO (Nat × Nat) := do
  let txt ← IO.FS.readFile "../crypto/conformance/usage-window-vectors.json"
  let j ← IO.ofExcept (Json.parse txt)
  let cases ← IO.ofExcept ((j.getObjValD "cases").getArr?)
  let mut pass := 0
  let mut fail := 0
  for c in cases do
    let name := (c.getObjValD "name").getStr?.toOption.getD "?"
    let resp := utf8 ((c.getObjValD "response").getStr?.toOption.getD "")
    let want : Option Bytes := (c.getObjValD "r").getStr?.toOption.map utf8
    let got := extractR resp
    -- the client's choice matches the vector, and the sidecar's grammar accepts every non-null r
    let clientOk := got == want
    let sideOk := match want with
      | none => true
      | some r => resp.drop (resp.length - r.length) == r &&
          (match validateR11 r with | some v => usageCompletion v == some 5 | none => false)
    if clientOk && sideOk then
      pass := pass + 1
      IO.println s!"PASS window  {name}"
    else
      fail := fail + 1
      IO.println s!"FAIL window  {name} (client {clientOk}, sidecar {sideOk})"
  return (pass, fail)

def runEvents : IO (Nat × Nat) := do
  let txt ← IO.FS.readFile "../crypto/relay/usage-event-vectors.json"
  let j ← IO.ofExcept (Json.parse txt)
  let vs ← IO.ofExcept ((j.getObjValD "vectors").getArr?)
  let mut pass := 0
  let mut fail := 0
  for t in vs do
    let name := (t.getObjValD "name").getStr?.toOption.getD "?"
    let ok := (t.getObjValD "ok").getBool?.toOption.getD false
    let text := match (t.getObjValD "raw").getStr?.toOption with
      | some raw => raw
      | none => (t.getObjValD "event").compress
    let got := usageAccept (utf8 text)
    if got == ok then
      pass := pass + 1
      IO.println s!"PASS event   {name}"
    else
      fail := fail + 1
      IO.println s!"FAIL event   {name} (model {got}, vector {ok})"
  return (pass, fail)

/-- h2.rs tests reproduced on the framing "2" grammar. -/
def usageOf (r : Bytes) (s : Nat) : Option Bytes :=
  (parseUsageTail r s).bind (usageEvent usageAccept)

def USAGE : Bytes := utf8 "{\"id\":\"x\",\"choices\":[],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3},\"model\":\"m\"}"
def veniceTail (s : Nat) : Bytes :=
  encAll [dataF s 0 (dataSp ++ USAGE ++ [10, 10]), dataF s 0 doneLine, dataF s 1 []]

def runH2 : IO (Nat × Nat) := do
  let mut pass := 0
  let mut fail := 0
  let check := fun (name : String) (b : Bool) => (name, b)
  -- model_output_cannot_fake_a_tail: the fake tail JSON-escaped inside a content event
  let fake := "data: {\"id\":\"x\",\"choices\":[],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3},\"model\":\"m\"}\n\ndata: [DONE]\n\n"
  let escaped := (Json.str fake).compress
  let event := utf8 ("data: {\"choices\":[{\"delta\":{\"content\":" ++ escaped ++ "}}]}\n\n")
  let stream := encAll [dataF 3 0 event, dataF 3 0 doneLine, dataF 3 1 []]
  let noStart := (List.range stream.length).all (fun i => (usageOf (stream.drop i) 3).isNone)
  let cases := [
    check "venice tail accepted" ((usageOf (veniceTail 3) 3) == some USAGE),
    check "another stream's tail refused (5 vs 3)" ((usageOf (veniceTail 3) 5).isNone),
    check "tail on stream 5 refused for 3" ((usageOf (veniceTail 5) 3).isNone),
    check "LF start inside a frame" ((usageOf ((10 :: dataSp ++ USAGE ++ [10,10]) ++ encAll [dataF 3 0 doneLine, dataF 3 1 []]) 3) == some USAGE),
    check "no LF: data: at R start refused" ((usageOf (dataSp ++ USAGE ++ doneTail ++ encAll [dataF 3 1 []]) 3).isNone),
    check "no END_STREAM refused" ((usageOf (encAll [dataF 3 0 (dataSp ++ USAGE ++ [10,10]), dataF 3 0 doneLine]) 3).isNone),
    check "DATA after END_STREAM refused" ((usageOf (veniceTail 3 ++ encAll [dataF 3 0 (strB "x")]) 3).isNone),
    check "model output cannot fake a tail (every start)" noStart,
    check "usageAccept on the non-vacuity event" (usageAccept Jusage)
  ]
  for (n, b) in cases do
    if b then pass := pass + 1; IO.println s!"PASS h2     {n}"
    else fail := fail + 1; IO.println s!"FAIL h2     {n}"
  return (pass, fail)

#eval show IO Unit from do
  let (p1, f1) ← runWindows
  let (p2, f2) ← runEvents
  let (p3, f3) ← runH2
  IO.println s!"usage-window-vectors: {p1} pass, {f1} fail"
  IO.println s!"usage-event-vectors:  {p2} pass, {f2} fail"
  IO.println s!"h2 grammar checks:    {p3} pass, {f3} fail"
  -- A failed vector must fail the `lean` run (non-zero exit status), not only print.
  if f1 + f2 + f3 != 0 then throw <| IO.userError "disclosure vectors: a vector failed"

#print axioms Routstr.Disclosure.sse_tail
#print axioms Routstr.Disclosure.usage_tail_sound_at_frame
#print axioms Routstr.Disclosure.usage_tail_sound_lf
#print axioms Routstr.Disclosure.other_stream_refused
#print axioms Routstr.Disclosure.cross_request
#print axioms Routstr.Disclosure.lf_start_counterexample
#print axioms Routstr.Disclosure.error_head_sound
#print axioms Routstr.Disclosure.refusal_sound
#print axioms Routstr.Disclosure.fabricated_error_head
#print axioms Routstr.Disclosure.no_walk_from_text
#print axioms Routstr.Disclosure.header_zero_bytes
#print axioms Routstr.Disclosure.epoch_sound
#print axioms Routstr.Disclosure.claims_count
#print axioms Routstr.Disclosure.choice_no_text
#print axioms Routstr.Disclosure.event_no_text
#print axioms Routstr.Disclosure.honest_example_accepts
