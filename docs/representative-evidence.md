# Where the list of representatives comes from: evidence in layers

Design for SPEC section 24 (D-48). The objection it answers: sections 21 and 22 accept a company
mandate against the verifier's own list of representatives, and no public Brazilian source proves,
on its own, who represents a company and with what powers. The answer is not a better single
source. It is to stop treating representation as a boolean and treat it as evidence with an
origin, a date and an assurance level, with the verifier stating the level it requires for the
value at stake.

## The layers

| Level | Source | What it proves | What it does not prove |
|---|---|---|---|
| `declared` | The verifier's own list (sections 21–22), from its customer registry or another source it trusts | That the verifier already knows this company | Anything to a verifier meeting the company for the first time |
| `qsa-public` | Receita Federal open data (QSA) | Name, qualification (administrator, director, president, managing partner) and masked CPF of candidates; entry date | Powers, value limits, joint signature; the mask matches 1,000 valid CPFs, so the name does the matching; MEI/EI have no partners listed; a change takes one to two months to appear |
| `serpro` | Serpro Consulta CNPJ (paid, contract) | Unmasked identifiers, so the match with the e-CPF is exact; fresher, fed by REDESIM/juntas | Still no powers clause, no joint signature |
| `registered-act` | Constitutive act, simplified/full certificate from the junta comercial (RCPJ for associations and foundations) | Who administers, sole or joint signature, value limits, attorneys-in-fact | Uniformity: 27 juntas, different procedures, costs and APIs; the certificate ages |

Two reinforcements compose with any layer:

- **Double signature.** The e-CPF of the administrator (the person) plus the company's e-CNPJ
  while it exists (the link), matched against the layer above. It does not replace the layer:
  the person responsible named in the e-CNPJ may have left, and there may be an attorney-in-fact.
- **Discovery manifest.** A company meeting verifiers for the first time may publish
  `/.well-known/kya-representatives.json` (or a DNS pointer), signed with the e-CNPJ and by the
  administrators, carrying CNPJ, representatives, declared powers, validity, revocation and the
  hashes of the Receita/junta evidence. It solves discovery and revocation, never initial
  authority: authority still comes from the layers.

## Policy by value

The verifier states, per action or value band, the weakest level it accepts, the oldest evidence
it accepts, and what unknown authority (sole vs joint, which QSA and Serpro cannot state) means:

| Value at stake | Suggested minimum | Unknown authority |
|---|---|---|
| Low (screening, small ceilings in the mandate) | `qsa-public` | accept, stated in code |
| Medium | `serpro` | accept, stated in code |
| High, or first contact with no registry | `registered-act` | refuse; joint signature needs the stated number of distinct representatives co-signing (section 21) |

These are suggestions for the verifier's policy, not library defaults: the library carries no
level, age or threshold of its own (D-32), and `evaluateRepresentativeEvidence` refuses an invalid
or incomplete policy or options (`now`, `expected_cnpj`) with `KyaError("INVALID_INPUT")`. The
verdict echoes the level reached (`null` when evidence is null or its level is invalid), the
normalized numeric or alphanumeric `cnpj`, `source`, validated `evidence_sha256`, `age_seconds`
(`>= 0`, or `null`), and every refusal reason in `problems`, so a verifier can log *why* a mandate
was accepted or refused, not only that it was.

## What is implemented, what is not

Implemented in core (`representative-evidence.ts`): the level type and ranking, the evidence and
policy shapes, and the pure evaluation — `evaluateRepresentativeEvidence(evidence, policy, { now, expected_cnpj })`
is called **separately** by the verifier (there is no automatic integration inside
`verifyCompanyWill`): the verifier calls `verifyCompanyWill` first and passes its
`representatives_counted` as `signers_counted`.

Null or malformed evidence, invalid `level`, invalid or mismatched CNPJ (normalized via `cnpj.ts`,
supporting numeric and alphanumeric CNPJs), invalid `evidence_sha256` (must match `^[0-9a-f]{64}$`
when present), signer mismatch, `observed_at` without an ISO 8601 timezone, stale or future evidence
(compared at millisecond resolution), level below minimum, invalid authority, unknown authority
under `"refuse"`, `sole` authority at `qsa-public` or `serpro` (under `"accept"` too: those sources
never state sole vs joint, so a `sole` from them is an integration error, not an upgrade), and joint
signature with invalid or too few signers all fail closed in `problems`.
No CPF or name travels in the evidence object; the caller does the matching and may attach the
SHA-256 of the evidence package it holds for audit.

Not implemented, deliberately: fetching. The core never calls the Receita, Serpro or a junta.
Adapters belong to whoever has the contract and the cache: a QSA open-data adapter is the Pareto
first step (free, monthly), Serpro second (paid, exact), junta certificates for high value
(manual or per-junta integration). The SINREM/DREI standardisation may one day make the
registered-act layer an API; today its access is mainly for public bodies, so it is not a public
source of representatives and the design does not wait for it.

## Measurement owed before claiming more

On a sample of companies: QSA coverage by legal form, identity ambiguity (name + mask collisions),
divergence against a junta certificate, delay between act and QSA appearance, and how often
signature is joint. Until that is measured, the article claims the design and the QSA screening
numbers it already has, not the accuracy of the layers.
