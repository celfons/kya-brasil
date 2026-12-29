import { describe, expect, it } from "vitest";
import {
  type RepresentativeEvidence,
  type RepresentativeEvidencePolicy,
  evaluateRepresentativeEvidence,
} from "./representative-evidence.js";

const NOW = new Date("2026-12-29T12:00:00Z");
const policy = (p: Partial<RepresentativeEvidencePolicy> = {}): RepresentativeEvidencePolicy => ({
  min_level: "qsa-public",
  max_age_seconds: 90 * 24 * 3600,
  max_clock_skew_seconds: 300,
  unknown_authority: "accept",
  joint_min_signers: 2,
  ...p,
});
const evidence = (e: Partial<RepresentativeEvidence> = {}): RepresentativeEvidence => ({
  level: "qsa-public",
  cnpj: "11222333000181",
  signer_matches: true,
  signers_counted: 1,
  authority: "unknown",
  observed_at: "2026-11-15T00:00:00Z",
  source: "QSA open data 2026-11",
  ...e,
});

describe("layered representation evidence (section 24)", () => {
  it("accepts QSA screening when the policy states that level and accepts unknown authority", () => {
    const v = evaluateRepresentativeEvidence(evidence(), policy(), { now: NOW });
    expect(v).toMatchObject({ ok: true, level: "qsa-public", problems: [] });
    expect(v.age_seconds).toBeGreaterThan(0);
  });

  it("refuses a level below the minimum: QSA does not satisfy a registered-act policy", () => {
    const v = evaluateRepresentativeEvidence(evidence(), policy({ min_level: "registered-act" }), { now: NOW });
    expect(v.ok).toBe(false);
    expect(v.problems.join(" ")).toMatch(/below the required registered-act/);
  });

  it("refuses unknown authority when the policy refuses it (fail closed)", () => {
    const v = evaluateRepresentativeEvidence(evidence(), policy({ unknown_authority: "refuse" }), { now: NOW });
    expect(v.ok).toBe(false);
    expect(v.problems.join(" ")).toMatch(/does not state sole or joint/);
  });

  it("joint signature in the act needs the stated number of distinct representatives", () => {
    const act = evidence({ level: "registered-act", authority: "joint", observed_at: "2026-12-20T00:00:00Z" });
    expect(evaluateRepresentativeEvidence(act, policy({ min_level: "registered-act" }), { now: NOW }).ok).toBe(false);
    expect(
      evaluateRepresentativeEvidence({ ...act, signers_counted: 2 }, policy({ min_level: "registered-act" }), { now: NOW }).ok,
    ).toBe(true);
  });

  it("refuses a signer who does not match, stale evidence and future evidence", () => {
    expect(evaluateRepresentativeEvidence(evidence({ signer_matches: false }), policy(), { now: NOW }).ok).toBe(false);
    expect(evaluateRepresentativeEvidence(evidence({ observed_at: "2026-01-01T00:00:00Z" }), policy(), { now: NOW }).problems.join(" ")).toMatch(/old/);
    expect(evaluateRepresentativeEvidence(evidence({ observed_at: "2027-01-01T00:00:00Z" }), policy(), { now: NOW }).problems.join(" ")).toMatch(/after the verifier/);
    expect(evaluateRepresentativeEvidence(evidence({ observed_at: "not a date" }), policy(), { now: NOW }).age_seconds).toBeNull();
  });

  it("has no defaults: missing level, age or authority choice is an error, not a silent value", () => {
    expect(() => evaluateRepresentativeEvidence(evidence(), { ...policy(), min_level: undefined as never }, { now: NOW })).toThrow(/no default/);
    expect(() => evaluateRepresentativeEvidence(evidence(), { ...policy(), unknown_authority: undefined as never }, { now: NOW })).toThrow(/no default/);
    expect(() => evaluateRepresentativeEvidence(evidence(), policy({ joint_min_signers: 1 }), { now: NOW })).toThrow(/>= 2/);
  });
});
