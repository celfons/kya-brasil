import { describe, expect, it } from "vitest";
import {
  REPRESENTATIVE_ASSURANCE_RANK,
  type RepresentativeAssurance,
  type RepresentativeEvidence,
  type RepresentativeEvidencePolicy,
  evaluateRepresentativeEvidence,
} from "./representative-evidence.js";
import { KyaError } from "./types.js";

const NOW = new Date("2026-12-29T12:00:00.000Z");
const CNPJ = "11222333000181";
const OTHER_CNPJ = "00000007000103";
const ALPHA_CNPJ = "12ABC34501DE35";
const VALID_SHA = "a".repeat(64);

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
  cnpj: CNPJ,
  signer_matches: true,
  signers_counted: 1,
  authority: "unknown",
  observed_at: "2026-11-15T00:00:00Z",
  source: "QSA open data 2026-11",
  ...e,
});

const opts = (o: Partial<{ now: Date; expected_cnpj: string }> = {}) => ({
  now: NOW,
  expected_cnpj: CNPJ,
  ...o,
});

function expectInvalidInput(fn: () => unknown, messagePattern?: RegExp): void {
  let caught: unknown;
  try {
    fn();
  } catch (e) {
    caught = e;
  }
  expect(caught).toBeInstanceOf(KyaError);
  expect((caught as KyaError).code).toBe("INVALID_INPUT");
  if (messagePattern) expect((caught as KyaError).message).toMatch(messagePattern);
}

describe("layered representation evidence (section 24)", () => {
  it("accepts QSA screening and echoes audit fields in the verdict", () => {
    const v = evaluateRepresentativeEvidence(
      evidence({ evidence_sha256: VALID_SHA }),
      policy(),
      opts(),
    );
    expect(v).toMatchObject({
      ok: true,
      level: "qsa-public",
      cnpj: CNPJ,
      source: "QSA open data 2026-11",
      evidence_sha256: VALID_SHA,
      problems: [],
    });
    expect(v.age_seconds).toBeGreaterThan(0);
  });

  it("orders assurance levels strictly: declared < qsa-public < serpro < registered-act", () => {
    const levels: RepresentativeAssurance[] = ["declared", "qsa-public", "serpro", "registered-act"];
    expect(levels.map((l) => REPRESENTATIVE_ASSURANCE_RANK[l])).toEqual([0, 1, 2, 3]);

    for (let i = 0; i < levels.length; i++) {
      for (let j = 0; j < levels.length; j++) {
        const evLevel = levels[i]!;
        const minLevel = levels[j]!;
        // "unknown" is valid at every level (qsa-public/serpro cannot state "sole"), so only the rank decides.
        const v = evaluateRepresentativeEvidence(
          evidence({ level: evLevel, authority: "unknown" }),
          policy({ min_level: minLevel, unknown_authority: "accept" }),
          opts(),
        );
        if (i >= j) {
          expect(v.ok, `${evLevel} >= ${minLevel}`).toBe(true);
          expect(v.level).toBe(evLevel);
          expect(v.problems).toEqual([]);
        } else {
          expect(v.ok, `${evLevel} < ${minLevel}`).toBe(false);
          expect(v.level).toBe(evLevel);
          expect(v.problems).toEqual([`level ${evLevel} is below the required ${minLevel}`]);
        }
      }
    }
  });

  it("accepts sole authority even when unknown_authority is refuse", () => {
    const v = evaluateRepresentativeEvidence(
      evidence({ level: "registered-act", authority: "sole", signers_counted: 1 }),
      policy({ min_level: "registered-act", unknown_authority: "refuse" }),
      opts(),
    );
    expect(v).toMatchObject({ ok: true, level: "registered-act", problems: [] });
  });

  it("accepts sole authority from the verifier's declared list under either unknown_authority", () => {
    for (const unknown_authority of ["refuse", "accept"] as const) {
      const v = evaluateRepresentativeEvidence(
        evidence({ level: "declared", authority: "sole", signers_counted: 1 }),
        policy({ min_level: "declared", unknown_authority }),
        opts(),
      );
      expect(v, unknown_authority).toMatchObject({ ok: true, level: "declared", problems: [] });
    }
  });

  it("refuses sole authority from qsa-public and serpro under any unknown_authority policy", () => {
    for (const level of ["qsa-public", "serpro"] as const) {
      for (const unknown_authority of ["refuse", "accept"] as const) {
        const v = evaluateRepresentativeEvidence(
          evidence({ level, authority: "sole", signers_counted: 1 }),
          policy({ min_level: "qsa-public", unknown_authority }),
          opts(),
        );
        expect(v.ok, `${level} / ${unknown_authority}`).toBe(false);
        expect(v.level).toBe(level);
        expect(v.problems).toEqual([
          `${level} evidence cannot state sole signature authority; authority must be "unknown" for this level`,
        ]);
      }
    }
  });

  it("refuses unknown authority when policy refuses it and accepts when policy accepts it", () => {
    const refused = evaluateRepresentativeEvidence(
      evidence({ authority: "unknown" }),
      policy({ unknown_authority: "refuse" }),
      opts(),
    );
    expect(refused.ok).toBe(false);
    expect(refused.problems.join(" ")).toMatch(/does not state sole or joint/);

    const accepted = evaluateRepresentativeEvidence(
      evidence({ authority: "unknown" }),
      policy({ unknown_authority: "accept" }),
      opts(),
    );
    expect(accepted.ok).toBe(true);
  });

  it("fails closed on invalid authority values", () => {
    for (const badAuth of ["admin", "", undefined, null, "toString", 42]) {
      const v = evaluateRepresentativeEvidence(
        evidence({ authority: badAuth as never }),
        policy(),
        opts(),
      );
      expect(v.ok, String(badAuth)).toBe(false);
      expect(v.problems).toContain("authority must be sole, joint or unknown");
    }
  });

  it("enforces joint signature signer counts and reports both reasons when signers_counted is invalid/NaN", () => {
    const act = evidence({ level: "registered-act", authority: "joint", observed_at: "2026-12-20T00:00:00Z" });
    expect(evaluateRepresentativeEvidence(act, policy({ min_level: "registered-act" }), opts()).ok).toBe(false);
    expect(
      evaluateRepresentativeEvidence(
        { ...act, signers_counted: 2 },
        policy({ min_level: "registered-act" }),
        opts(),
      ).ok,
    ).toBe(true);
    expect(
      evaluateRepresentativeEvidence(
        { ...act, signers_counted: 2 },
        policy({ min_level: "registered-act", joint_min_signers: 3 }),
        opts(),
      ).ok,
    ).toBe(false);
    expect(
      evaluateRepresentativeEvidence(
        { ...act, signers_counted: 3 },
        policy({ min_level: "registered-act", joint_min_signers: 3 }),
        opts(),
      ).ok,
    ).toBe(true);

    for (const badCount of [0, -1, 1.5, Number.NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, "2", undefined, null]) {
      const v = evaluateRepresentativeEvidence(
        { ...act, signers_counted: badCount as never },
        policy({ min_level: "registered-act" }),
        opts(),
      );
      expect(v.ok, String(badCount)).toBe(false);
      const joined = v.problems.join(" | ");
      expect(joined).toMatch(/signers_counted/);
      expect(joined).toMatch(/joint signature requires 2 representatives/);
    }
  });

  it("compares age and clock skew in milliseconds without truncation and keeps age_seconds >= 0", () => {
    const p = policy({ max_age_seconds: 10, max_clock_skew_seconds: 5 });

    // Exact max_age boundary (10_000ms) passes
    const atMax = new Date(NOW.getTime() - 10_000).toISOString();
    expect(evaluateRepresentativeEvidence(evidence({ observed_at: atMax }), p, opts())).toMatchObject({
      ok: true,
      age_seconds: 10,
    });

    // +1ms past max_age (10_001ms): Math.floor(10.001) would be 10, must NOT pass!
    const pastMaxBy1Ms = new Date(NOW.getTime() - 10_001).toISOString();
    const expired = evaluateRepresentativeEvidence(evidence({ observed_at: pastMaxBy1Ms }), p, opts());
    expect(expired.ok).toBe(false);
    expect(expired.age_seconds).toBe(10);
    expect(expired.problems.join(" ")).toMatch(/old/);

    // max_age_seconds = 0 boundary
    const zeroAgePolicy = policy({ max_age_seconds: 0, max_clock_skew_seconds: 0 });
    expect(evaluateRepresentativeEvidence(evidence({ observed_at: NOW.toISOString() }), zeroAgePolicy, opts())).toMatchObject({
      ok: true,
      age_seconds: 0,
    });
    expect(
      evaluateRepresentativeEvidence(
        evidence({ observed_at: new Date(NOW.getTime() - 1).toISOString() }),
        zeroAgePolicy,
        opts(),
      ).ok,
    ).toBe(false);
    expect(
      evaluateRepresentativeEvidence(
        evidence({ observed_at: new Date(NOW.getTime() + 1).toISOString() }),
        zeroAgePolicy,
        opts(),
      ),
    ).toMatchObject({ ok: false, age_seconds: 0 });

    // Exact skew boundary (+5_000ms) passes with age_seconds = 0 (never negative)
    const atSkew = new Date(NOW.getTime() + 5_000).toISOString();
    expect(evaluateRepresentativeEvidence(evidence({ observed_at: atSkew }), p, opts())).toMatchObject({
      ok: true,
      age_seconds: 0,
      problems: [],
    });

    // +1ms past skew (+5_001ms) refuses with age_seconds = 0 (never negative)
    const pastSkewBy1Ms = new Date(NOW.getTime() + 5_001).toISOString();
    const future = evaluateRepresentativeEvidence(evidence({ observed_at: pastSkewBy1Ms }), p, opts());
    expect(future.ok).toBe(false);
    expect(future.age_seconds).toBe(0);
    expect(future.problems.join(" ")).toMatch(/after the verifier/);
  });

  it("requires observed_at to be an ISO 8601 date-time with timezone", () => {
    // Valid timezone variants (at exact NOW in different offsets)
    for (const ts of [
      "2026-12-29T12:00:00Z",
      "2026-12-29T12:00:00.000Z",
      "2026-12-29T09:00:00-03:00",
      "2026-12-29T09:00:00-0300",
      "2026-12-29T17:30:00.500+05:30",
    ]) {
      const v = evaluateRepresentativeEvidence(evidence({ observed_at: ts }), policy({ max_age_seconds: 60 }), opts());
      expect(v.ok, ts).toBe(true);
      expect(v.age_seconds).toBe(0);
    }

    // Missing timezone, date-only, rollover calendar dates, non-strings
    for (const badTs of [
      "2026-12-29",
      "2026-12-29T12:00:00",
      "Dec 29, 2026",
      "2026-02-30T12:00:00Z",
      "2026-12-29T24:00:00Z",
      "2026-12-29T12:00:00+24:00",
      "not a date",
      "",
      12345,
      null,
      undefined,
    ]) {
      const v = evaluateRepresentativeEvidence(evidence({ observed_at: badTs as never }), policy(), opts());
      expect(v.ok, String(badTs)).toBe(false);
      expect(v.age_seconds).toBeNull();
      expect(v.problems.join(" ")).toMatch(/ISO 8601/);
    }
  });

  it("binds evidence to expected_cnpj, normalizes numeric/alphanumeric CNPJs, and fails closed on invalid or mismatched CNPJ", () => {
    // Formatted numeric CNPJ matches normalized expected_cnpj
    expect(
      evaluateRepresentativeEvidence(evidence({ cnpj: "11.222.333/0001-81" }), policy(), opts()),
    ).toMatchObject({ ok: true, cnpj: CNPJ, problems: [] });

    // Formatted lowercase alphanumeric CNPJ matches normalized uppercase expected_cnpj
    expect(
      evaluateRepresentativeEvidence(
        evidence({ cnpj: "12.abc.345/01de-35" }),
        policy(),
        opts({ expected_cnpj: ALPHA_CNPJ }),
      ),
    ).toMatchObject({ ok: true, cnpj: ALPHA_CNPJ, problems: [] });

    // Divergent valid CNPJ fails closed and echoes the evidence's normalized CNPJ
    const mismatched = evaluateRepresentativeEvidence(evidence({ cnpj: OTHER_CNPJ }), policy(), opts());
    expect(mismatched.ok).toBe(false);
    expect(mismatched.cnpj).toBe(OTHER_CNPJ);
    expect(mismatched.problems.join(" ")).toMatch(/does not match expected/);

    // Invalid CNPJ fails closed with verdict.cnpj = null
    for (const badCnpj of ["11222333000182", "00000000000000", "123", "", null, undefined, 11222333000181]) {
      const v = evaluateRepresentativeEvidence(evidence({ cnpj: badCnpj as never }), policy(), opts());
      expect(v.ok, String(badCnpj)).toBe(false);
      expect(v.cnpj).toBeNull();
      expect(v.problems.join(" ")).toMatch(/not a valid CNPJ/);
    }
  });

  it("validates evidence_sha256 when present and echoes audit fields", () => {
    expect(
      evaluateRepresentativeEvidence(evidence({ evidence_sha256: undefined, source: undefined }), policy(), opts()),
    ).toMatchObject({ ok: true, source: null, evidence_sha256: null });

    expect(
      evaluateRepresentativeEvidence(evidence({ evidence_sha256: VALID_SHA }), policy(), opts()),
    ).toMatchObject({ ok: true, evidence_sha256: VALID_SHA });

    for (const badSha of ["", "A".repeat(64), "a".repeat(63), "a".repeat(65), "g".repeat(64), null, 123]) {
      const v = evaluateRepresentativeEvidence(evidence({ evidence_sha256: badSha as never }), policy(), opts());
      expect(v.ok, String(badSha)).toBe(false);
      expect(v.evidence_sha256).toBeNull();
      expect(v.problems.join(" ")).toMatch(/64 lowercase hex/);
    }
  });

  it("fails closed with verdict.level null on null evidence or invalid evidence.level", () => {
    for (const nullEv of [null, undefined, "evidence", 42, []]) {
      const v = evaluateRepresentativeEvidence(nullEv as never, policy(), opts());
      expect(v).toEqual({
        ok: false,
        level: null,
        cnpj: null,
        source: null,
        evidence_sha256: null,
        age_seconds: null,
        problems: ["evidence must be an object"],
      });
    }

    for (const badLevel of ["magic", "", undefined, null, 1, "toString", "constructor"]) {
      const v = evaluateRepresentativeEvidence(evidence({ level: badLevel as never }), policy(), opts());
      expect(v.ok, String(badLevel)).toBe(false);
      expect(v.level).toBeNull();
      expect(v.cnpj).toBe(CNPJ);
      expect(v.problems).toContain("evidence.level must be a representative assurance level");
    }
  });

  it("accumulates multiple problems in one pass", () => {
    const v = evaluateRepresentativeEvidence(
      {
        level: "bogus" as never,
        cnpj: OTHER_CNPJ,
        signer_matches: false,
        signers_counted: Number.NaN,
        authority: "joint",
        observed_at: "2026-11-15",
        source: "  QSA  ",
        evidence_sha256: "BAD",
      },
      policy(),
      opts(),
    );
    expect(v.ok).toBe(false);
    expect(v.level).toBeNull();
    expect(v.cnpj).toBe(OTHER_CNPJ);
    expect(v.source).toBe("QSA");
    expect(v.evidence_sha256).toBeNull();
    expect(v.age_seconds).toBeNull();
    expect(v.problems.length).toBe(7);
  });

  it("throws KyaError INVALID_INPUT for invalid policy or opts (no defaults)", () => {
    expectInvalidInput(() => evaluateRepresentativeEvidence(evidence(), null as never, opts()));
    expectInvalidInput(() => evaluateRepresentativeEvidence(evidence(), [] as never, opts()));
    expectInvalidInput(() => evaluateRepresentativeEvidence(evidence(), { ...policy(), min_level: undefined as never }, opts()), /no default/);
    expectInvalidInput(() => evaluateRepresentativeEvidence(evidence(), { ...policy(), min_level: "toString" as never }, opts()), /no default/);
    expectInvalidInput(() => evaluateRepresentativeEvidence(evidence(), { ...policy(), unknown_authority: undefined as never }, opts()), /no default/);
    expectInvalidInput(() => evaluateRepresentativeEvidence(evidence(), { ...policy(), unknown_authority: "ignore" as never }, opts()), /no default/);

    for (const badInt of [undefined, -1, 1.5, Number.NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, "60"]) {
      expectInvalidInput(() => evaluateRepresentativeEvidence(evidence(), policy({ max_age_seconds: badInt as never }), opts()), /safe integer >= 0/);
      expectInvalidInput(() => evaluateRepresentativeEvidence(evidence(), policy({ max_clock_skew_seconds: badInt as never }), opts()), /safe integer >= 0/);
    }
    expect(
      evaluateRepresentativeEvidence(
        evidence({ observed_at: NOW.toISOString() }),
        policy({ max_age_seconds: 0, max_clock_skew_seconds: 0 }),
        opts(),
      ).ok,
    ).toBe(true);

    for (const badJoint of [undefined, 1, 0, -2, 2.5, Number.NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, "2"]) {
      expectInvalidInput(() => evaluateRepresentativeEvidence(evidence(), policy({ joint_min_signers: badJoint as never }), opts()), />= 2/);
    }

    expectInvalidInput(() => evaluateRepresentativeEvidence(evidence(), policy(), null as never));
    expectInvalidInput(() => evaluateRepresentativeEvidence(evidence(), policy(), { now: new Date("invalid"), expected_cnpj: CNPJ }));
    expectInvalidInput(() => evaluateRepresentativeEvidence(evidence(), policy(), { now: "2026-12-29T12:00:00Z" as never, expected_cnpj: CNPJ }));
    for (const badExpected of [undefined, "", "11222333000182", "00000000000000", 123]) {
      expectInvalidInput(() => evaluateRepresentativeEvidence(evidence(), policy(), { now: NOW, expected_cnpj: badExpected as never }), /expected_cnpj/);
    }
  });
});
