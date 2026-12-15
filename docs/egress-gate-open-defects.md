# Egress gate — measured state and open defects (2026-10-30)

## Fixed and verified
`net.connect` is gated on BOTH planes. Interpreter and compiled plane both emit:
    net.connect(1.1.1.1:443): scope:not-listed — refused: 1.1.1.1 is not in the authorization register (deny-by-default)
Compiled plane opens **0 sockets** (strace) on that path. Committed in cf41072.

## Defect 1 — unused calls are eliminated (blocks testing)
`let s = net.connect(...)` with `s` never observed emits **no call at all**.
    fn main() { let s = net.connect("1.1.1.1:443"); let n = 5; print(n) }
    -> prints 5, 0 connect() syscalls, exit 0
So a program can "pass" a gate test by never reaching the gate. Any egress test
must consume the result (`print(s)`).

## Defect 2 — a refused result is a value, not a failure
The compiled plane returns the refusal string and continues. Program exits 0
around a refusal unless it inspects the result. Interpreter errors and exits
non-zero. This is a plane split on failure semantics, and it is why the
regression test asserts on exit status and cannot pass.
DECIDED (2026-12-14, Aamir Manisa): a failed connection returns an inspectable
`Err` value on BOTH planes, and the program must handle it. Implemented in
fix/native-parity (PAR-3):

- `http.get/post/put/delete/patch/head` on a **transport** failure (connection
  refused, reset, DNS, timeout) yields `Err("http.<method>: <refusal>")` on both
  planes, with the same text. The compiled plane builds it in
  `tallow_http_request` (src/runtime/fetch.rs) instead of aborting.
- `match r { Ok(resp) -> .., Err(e) -> .. }` takes the same arm on both planes
  (the interpreter's `Ok` pattern now also matches the bare `Response` a
  successful call returns).
- An unhandled Err never passes silently: `print(r)` shows `Err("…")`, and
  reading it as a response (`r.status`, `r.text()`) is a runtime error with
  exit 1 on both planes.
- Authorization-class refusals (scope register, proxy, a refused redirect hop)
  are unchanged: a fatal runtime error on both planes, never a value.

Pinned by tests/http_status_as_data_parity.rs
(`connection_refused_planes_agree`, now un-ignored, and
`connection_refused_print_planes_agree`) and conformance case
`54-connection-refused`.

## Defect 3 — http.* on the compiled plane still renders `(null)`
`print(http.post("https://1.1.1.1/x","body"))` -> `(null)`, 0 connects.
Same class as the net.connect defect fixed in cf41072; httprs never got the
null->last_error treatment.

## Defect 4 — the test fixture's effect row does not parse
`with Net(connect), Budget(bytes: 1048576), Plane(egress)` is a parse error
(`expected ')', found ':'`). Per docs/plans/2026-10-tallow-2.0-feature-backlog.md
only `Net` is enforced; Budget/Plane are unlanded. Correct row here is
`with Net(post)` for http.post.
