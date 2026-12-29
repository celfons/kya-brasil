/**
 * Layered evidence of representation (SPEC section 24, D-48).
 *
 * No public Brazilian source proves, on its own, who represents a company and with what powers:
 * the Receita's open QSA masks the CPF and lists no powers, Serpro's Consulta CNPJ is fresher and
 * unmasked but still shows no clause, and only the constitutive act in the commercial registry
 * (junta comercial, or RCPJ for associations and foundations) states joint signature and limits.
 * Representation is therefore not a boolean read from one source. It is evidence with an origin,
 * a date and an assurance level, and the verifier states the level it requires for the value at
 * stake. This module is pure: it evaluates evidence the caller fetched; the core never calls the
 * Receita, Serpro or a junta, and it carries no default level, age or value threshold (D-32).
 */

/** Assurance level of a piece of representation evidence, weakest first. */
export type RepresentativeAssurance =
  /** The verifier's own list, from a source it trusts but does not name here (sections 21-22). */
  | "declared"
  /** Receita open data (QSA): name, qualification and masked CPF; screening, not proof of powers. */
  | "qsa-public"
  /** Serpro Consulta CNPJ: unmasked identifiers, fresher; still no powers clause. */
  | "serpro"
  /** Constitutive act / certificate from the registry: powers, joint signature and limits. */
  | "registered-act";

export const REPRESENTATIVE_ASSURANCE_RANK: Record<RepresentativeAssurance, number> = {
  declared: 0,
  "qsa-public": 1,
  serpro: 2,
  "registered-act": 3,
};

/** How the evidence says the company is bound. `unknown` is what QSA and Serpro can state. */
export type SigningAuthority = "sole" | "joint" | "unknown";

export interface RepresentativeEvidence {
  level: RepresentativeAssurance;
  /** CNPJ the evidence is about, digits only. */
  cnpj: string;
  /**
   * Whether the signer of the mandate matches a representative in the evidence. The match itself
   * (name + visible CPF digits against the e-CPF, or exact CPF) is the caller's; no CPF or name
   * travels in this object.
   */
  signer_matches: boolean;
  /** How many distinct representatives the evidence counts as having signed, signer included. */
  signers_counted: number;
  authority: SigningAuthority;
  /** When the source state was observed (ISO 8601): QSA extraction date, Serpro answer, act issue. */
  observed_at: string;
  /** Free text for the verdict, e.g. "QSA open data 2026-11", "junta certificate 123/2026". */
  source?: string;
  /** Hash of the evidence package the caller holds (act, certificate), for audit. Never its content. */
  evidence_sha256?: string;
}

export interface RepresentativeEvidencePolicy {
  /** Weakest level the verifier accepts for this action. Required: no default (D-32). */
  min_level: RepresentativeAssurance;
  /** Oldest evidence, in seconds, the verifier accepts. Required: no default. */
  max_age_seconds: number;
  /** Tolerance, in seconds, for evidence dated after the verifier's clock. Required. */
  max_clock_skew_seconds: number;
  /**
   * What to do when the evidence cannot state sole vs joint signature (QSA, Serpro):
   * "refuse" fails closed; "accept" takes the residual risk explicitly, in the verifier's code.
   */
  unknown_authority: "refuse" | "accept";
  /** Distinct representatives required when the act says joint signature. Required, integer >= 2. */
  joint_min_signers: number;
}

export interface RepresentativeEvidenceVerdict {
  ok: boolean;
  /** Level the evidence reached, whatever the verdict. */
  level: RepresentativeAssurance;
  /** Age of the evidence in seconds at the verifier's clock; null when the date is unreadable. */
  age_seconds: number | null;
  /** Every reason for refusal, empty when ok. */
  problems: string[];
}

function isLevel(v: unknown): v is RepresentativeAssurance {
  return typeof v === "string" && v in REPRESENTATIVE_ASSURANCE_RANK;
}

/**
 * Evaluate one piece of representation evidence against the verifier's policy. Fails closed:
 * unreadable dates, a signer who does not match, evidence older than the policy, a level below
 * the minimum, unknown authority under "refuse", and joint signature with too few signers are
 * all refusals, each named in `problems`.
 */
export function evaluateRepresentativeEvidence(
  evidence: RepresentativeEvidence,
  policy: RepresentativeEvidencePolicy,
  opts: { now: Date },
): RepresentativeEvidenceVerdict {
  if (!evidence || !isLevel(evidence.level)) throw new Error("evidence.level must be a representative assurance level");
  if (!policy || !isLevel(policy.min_level)) throw new Error("policy.min_level is required: the library has no default level");
  for (const [name, value] of [["max_age_seconds", policy.max_age_seconds], ["max_clock_skew_seconds", policy.max_clock_skew_seconds]] as const) {
    if (!Number.isFinite(value) || value < 0) throw new Error(`policy.${name} must be a finite number >= 0`);
  }
  if (policy.unknown_authority !== "refuse" && policy.unknown_authority !== "accept") {
    throw new Error('policy.unknown_authority must be "refuse" or "accept": state the choice, there is no default');
  }
  if (!Number.isInteger(policy.joint_min_signers) || policy.joint_min_signers < 2) {
    throw new Error("policy.joint_min_signers must be an integer >= 2");
  }
  if (!(opts?.now instanceof Date) || Number.isNaN(opts.now.getTime())) throw new Error("opts.now must be a valid Date");

  const problems: string[] = [];
  if (REPRESENTATIVE_ASSURANCE_RANK[evidence.level] < REPRESENTATIVE_ASSURANCE_RANK[policy.min_level]) {
    problems.push(`level ${evidence.level} is below the required ${policy.min_level}`);
  }
  if (evidence.signer_matches !== true) problems.push("the signer does not match a representative in the evidence");
  if (!Number.isInteger(evidence.signers_counted) || evidence.signers_counted < 1) {
    problems.push("signers_counted must count at least the signer");
  }
  if (evidence.authority === "joint" && evidence.signers_counted < policy.joint_min_signers) {
    problems.push(`joint signature requires ${policy.joint_min_signers} representatives, ${evidence.signers_counted} counted`);
  }
  if (evidence.authority === "unknown" && policy.unknown_authority === "refuse") {
    problems.push("the evidence does not state sole or joint signature, and the policy refuses unknown authority");
  }
  if (evidence.authority !== "sole" && evidence.authority !== "joint" && evidence.authority !== "unknown") {
    problems.push("authority must be sole, joint or unknown");
  }

  const observed = Date.parse(evidence.observed_at);
  const age = Number.isNaN(observed) ? null : Math.floor((opts.now.getTime() - observed) / 1000);
  if (age === null) problems.push("observed_at is not a readable date");
  else if (age < -policy.max_clock_skew_seconds) problems.push("the evidence is dated after the verifier's clock");
  else if (age > policy.max_age_seconds) problems.push(`the evidence is ${age}s old, over the ${policy.max_age_seconds}s the policy accepts`);

  return { ok: problems.length === 0, level: evidence.level, age_seconds: age, problems };
}
