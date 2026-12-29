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
import { isValidCnpj, normalizeCnpj } from "./cnpj.js";
import { KyaError } from "./types.js";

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

/**
 * How the evidence says the company is bound. `unknown` is what QSA and Serpro can state: evidence
 * at level `qsa-public` or `serpro` with `sole` is refused whatever the policy, since those sources
 * never state signing authority. Only `declared` and `registered-act` may state `sole`.
 */
export type SigningAuthority = "sole" | "joint" | "unknown";

/** Levels whose source cannot state sole signature: `sole` from them is refused, never upgraded. */
const LEVELS_WITHOUT_SOLE_AUTHORITY: ReadonlySet<RepresentativeAssurance> = new Set(["qsa-public", "serpro"]);

export interface RepresentativeEvidence {
  level: RepresentativeAssurance;
  /** CNPJ the evidence is about (numeric or alphanumeric, normalized to 14 uppercase characters with normalizeCnpj). */
  cnpj: string;
  /**
   * Whether the signer of the mandate matches a representative in the evidence. The match itself
   * (name + visible CPF digits against the e-CPF, or exact CPF) is the caller's; no CPF or name
   * travels in this object.
   */
  signer_matches: boolean;
  /** How many distinct representatives the evidence counts as having signed, signer included. */
  signers_counted: number;
  /**
   * Signing authority as the source states it. Must be `unknown` for `qsa-public` and `serpro`:
   * `sole` at those levels is refused regardless of `policy.unknown_authority`.
   */
  authority: SigningAuthority;
  /** When the source state was observed (ISO 8601 with timezone): QSA extraction date, Serpro answer, act issue. */
  observed_at: string;
  /** Free text for the verdict, e.g. "QSA open data 2026-11", "junta certificate 123/2026". */
  source?: string;
  /** Lowercase hex SHA-256 (64 chars) of the evidence package the caller holds (act, certificate), for audit. Never its content. */
  evidence_sha256?: string;
}

export interface RepresentativeEvidencePolicy {
  /** Weakest level the verifier accepts for this action. Required: no default (D-32). */
  min_level: RepresentativeAssurance;
  /** Oldest evidence, in seconds, the verifier accepts. Required: safe integer >= 0, no default. */
  max_age_seconds: number;
  /** Tolerance, in seconds, for evidence dated after the verifier's clock. Required: safe integer >= 0. */
  max_clock_skew_seconds: number;
  /**
   * What to do when the evidence cannot state sole vs joint signature (QSA, Serpro):
   * "refuse" fails closed; "accept" takes the residual risk explicitly, in the verifier's code.
   * "accept" applies to `unknown` only: it never admits `sole` from QSA or Serpro, which is refused.
   */
  unknown_authority: "refuse" | "accept";
  /** Distinct representatives required when the act says joint signature. Required, safe integer >= 2. */
  joint_min_signers: number;
}

export interface RepresentativeEvidenceVerdict {
  ok: boolean;
  /** Level the evidence reached, or null when the evidence is missing or its level is invalid. */
  level: RepresentativeAssurance | null;
  /** Normalized 14-character CNPJ from the evidence (numeric or alphanumeric), or null when missing or invalid. */
  cnpj: string | null;
  /** Evidence source echoed for audit, or null when absent. */
  source: string | null;
  /** Validated lowercase SHA-256 hex digest of the evidence package, or null when absent or invalid. */
  evidence_sha256: string | null;
  /** Age of the evidence in whole seconds (>= 0) at the verifier's clock; null when observed_at is invalid. */
  age_seconds: number | null;
  /** Every reason for refusal, empty when ok. */
  problems: string[];
}

const HEX64 = /^[0-9a-f]{64}$/;
const ISO_WITH_TZ = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:[Zz]|([+-])(\d{2}):?(\d{2}))$/;

function isLevel(v: unknown): v is RepresentativeAssurance {
  return typeof v === "string" && Object.hasOwn(REPRESENTATIVE_ASSURANCE_RANK, v);
}

function bad(message: string): never {
  throw new KyaError("INVALID_INPUT", message);
}

/** Parses an ISO 8601 date-time with explicit timezone (Z or ±HH:MM / ±HHMM) into UTC ms, or null. */
function parseIsoWithTimezone(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const m = ISO_WITH_TZ.exec(value);
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return null;
  const cal = new Date(Date.UTC(year, month - 1, day));
  if (cal.getUTCFullYear() !== year || cal.getUTCMonth() !== month - 1 || cal.getUTCDate() !== day) return null;
  let offsetMs = 0;
  if (m[8]) {
    const offH = Number(m[9]);
    const offM = Number(m[10]);
    if (offH > 23 || offM > 59) return null;
    const sign = m[8] === "-" ? -1 : 1;
    offsetMs = sign * (offH * 60 + offM) * 60_000;
  }
  const ms = m[7] ? Number(m[7].padEnd(3, "0").slice(0, 3)) : 0;
  const utcMs = Date.UTC(year, month - 1, day, hour, minute, second, ms) - offsetMs;
  return Number.isFinite(utcMs) ? utcMs : null;
}

/**
 * Evaluate one piece of representation evidence against the verifier's policy and expected company CNPJ.
 * Invalid policy or opts throw `KyaError("INVALID_INPUT")`. Invalid or null evidence fails closed in
 * `problems`: invalid/missing level (returns `level: null`), invalid or mismatched CNPJ, unreadable or
 * timezone-less `observed_at`, invalid `evidence_sha256`, a signer who does not match, evidence older
 * than the policy or beyond clock skew, a level below the minimum, unknown authority under `"refuse"`,
 * sole authority at `qsa-public` or `serpro` (under any policy: those sources cannot state it),
 * invalid authority, and joint signature with invalid or too few signers are all refusals, each named
 * in `problems`.
 */
export function evaluateRepresentativeEvidence(
  evidence: RepresentativeEvidence,
  policy: RepresentativeEvidencePolicy,
  opts: { now: Date; expected_cnpj: string },
): RepresentativeEvidenceVerdict {
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) bad("policy must be an object");
  if (!isLevel(policy.min_level)) bad("policy.min_level is required: the library has no default level");
  for (const [name, value] of [
    ["max_age_seconds", policy.max_age_seconds],
    ["max_clock_skew_seconds", policy.max_clock_skew_seconds],
  ] as const) {
    if (!Number.isSafeInteger(value) || value < 0) bad(`policy.${name} must be a safe integer >= 0`);
  }
  if (policy.unknown_authority !== "refuse" && policy.unknown_authority !== "accept") {
    bad('policy.unknown_authority must be "refuse" or "accept": state the choice, there is no default');
  }
  if (!Number.isSafeInteger(policy.joint_min_signers) || policy.joint_min_signers < 2) {
    bad("policy.joint_min_signers must be a safe integer >= 2");
  }
  if (!opts || typeof opts !== "object" || Array.isArray(opts)) bad("opts must be an object");
  if (!(opts.now instanceof Date) || Number.isNaN(opts.now.getTime())) bad("opts.now must be a valid Date");
  if (typeof opts.expected_cnpj !== "string" || !isValidCnpj(opts.expected_cnpj)) {
    bad("opts.expected_cnpj must be a valid CNPJ");
  }
  const expectedCnpj = normalizeCnpj(opts.expected_cnpj);

  if (!evidence || typeof evidence !== "object" || Array.isArray(evidence)) {
    return {
      ok: false,
      level: null,
      cnpj: null,
      source: null,
      evidence_sha256: null,
      age_seconds: null,
      problems: ["evidence must be an object"],
    };
  }

  const problems: string[] = [];
  const level = isLevel(evidence.level) ? evidence.level : null;
  if (level === null) {
    problems.push("evidence.level must be a representative assurance level");
  } else if (REPRESENTATIVE_ASSURANCE_RANK[level] < REPRESENTATIVE_ASSURANCE_RANK[policy.min_level]) {
    problems.push(`level ${level} is below the required ${policy.min_level}`);
  }

  const cnpj = typeof evidence.cnpj === "string" && isValidCnpj(evidence.cnpj) ? normalizeCnpj(evidence.cnpj) : null;
  if (cnpj === null) {
    problems.push("evidence.cnpj is not a valid CNPJ");
  } else if (cnpj !== expectedCnpj) {
    problems.push(`evidence.cnpj ${cnpj} does not match expected CNPJ ${expectedCnpj}`);
  }

  if (evidence.signer_matches !== true) {
    problems.push("the signer does not match a representative in the evidence");
  }

  const validSigners = Number.isSafeInteger(evidence.signers_counted) && evidence.signers_counted >= 1;
  if (!validSigners) {
    problems.push("signers_counted must be a safe integer >= 1 (counting at least the signer)");
  }

  if (evidence.authority === "joint") {
    if (!validSigners || evidence.signers_counted < policy.joint_min_signers) {
      const counted = validSigners ? String(evidence.signers_counted) : "invalid";
      problems.push(`joint signature requires ${policy.joint_min_signers} representatives, ${counted} counted`);
    }
  } else if (evidence.authority === "unknown") {
    if (policy.unknown_authority === "refuse") {
      problems.push("the evidence does not state sole or joint signature, and the policy refuses unknown authority");
    }
  } else if (evidence.authority === "sole") {
    if (level !== null && LEVELS_WITHOUT_SOLE_AUTHORITY.has(level)) {
      problems.push(`${level} evidence cannot state sole signature authority; authority must be "unknown" for this level`);
    }
  } else {
    problems.push("authority must be sole, joint or unknown");
  }

  const observedMs = parseIsoWithTimezone(evidence.observed_at);
  let ageSeconds: number | null = null;
  if (observedMs === null) {
    problems.push("observed_at must be a valid ISO 8601 date-time with timezone");
  } else {
    const ageMs = opts.now.getTime() - observedMs;
    ageSeconds = Math.max(0, Math.floor(ageMs / 1000));
    if (observedMs - opts.now.getTime() > policy.max_clock_skew_seconds * 1000) {
      problems.push("the evidence is dated after the verifier's clock");
    } else if (ageMs > policy.max_age_seconds * 1000) {
      const ageLabel = ageMs % 1000 === 0 ? `${ageSeconds}s` : `${(ageMs / 1000).toFixed(3)}s`;
      problems.push(`the evidence is ${ageLabel} old, over the ${policy.max_age_seconds}s the policy accepts`);
    }
  }

  const source = typeof evidence.source === "string" && evidence.source.trim().length > 0 ? evidence.source.trim() : null;
  let evidenceSha256: string | null = null;
  if (evidence.evidence_sha256 !== undefined) {
    if (typeof evidence.evidence_sha256 === "string" && HEX64.test(evidence.evidence_sha256)) {
      evidenceSha256 = evidence.evidence_sha256;
    } else {
      problems.push("evidence_sha256 must be 64 lowercase hex characters");
    }
  }

  return {
    ok: problems.length === 0,
    level,
    cnpj,
    source,
    evidence_sha256: evidenceSha256,
    age_seconds: ageSeconds,
    problems,
  };
}
