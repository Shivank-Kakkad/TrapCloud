import { describe, expect, it } from "vitest";
import { evaluateObservation } from "./detection";

describe("evaluateObservation", () => {
  it("scores one decoy page view as low risk", () => {
    const result = evaluateObservation({
      category: "decoy_login_page_view",
      clientCategory: "browser_or_other_client",
      tooLarge: false,
    });

    expect(result.riskScore).toBe(5);
    expect(result.severity).toBe("low");
    expect(result.signals.map((signal) => signal.ruleId)).toEqual([
      "TC-OBS-001",
    ]);
    expect(result.attackTechniqueCandidates).toEqual([]);
  });

  it("scores a decoy login submission as medium risk", () => {
    const result = evaluateObservation({
      category: "decoy_login_submission",
      clientCategory: "browser_or_other_client",
      tooLarge: false,
    });

    expect(result.riskScore).toBe(20);
    expect(result.severity).toBe("medium");
    expect(result.signals[0]?.ruleId).toBe("TC-AUTH-001");
  });

  it("scores synthetic configuration-file discovery as medium risk", () => {
    const result = evaluateObservation({
      category: "configuration_file_discovery",
      clientCategory: "browser_or_other_client",
      tooLarge: false,
    });

    expect(result.riskScore).toBe(25);
    expect(result.severity).toBe("medium");
    expect(result.signals[0]?.ruleId).toBe("TC-REC-001");
  });

  it("adds a small signal for an automation/tool user-agent heuristic", () => {
    const result = evaluateObservation({
      category: "decoy_login_page_view",
      clientCategory: "automation_or_tool",
      tooLarge: false,
    });

    expect(result.riskScore).toBe(10);
    expect(result.severity).toBe("low");
    expect(result.signals.map((signal) => signal.ruleId)).toEqual([
      "TC-OBS-001",
      "TC-CLIENT-001",
    ]);
  });

  it("adds a size-limit signal without retaining the request body", () => {
    const result = evaluateObservation({
      category: "decoy_login_submission",
      clientCategory: "browser_or_other_client",
      tooLarge: true,
    });

    expect(result.riskScore).toBe(30);
    expect(result.severity).toBe("medium");
    expect(result.signals.map((signal) => signal.ruleId)).toContain(
      "TC-INPUT-001",
    );
  });

  it("combines independent signals using transparent points", () => {
    const result = evaluateObservation({
      category: "configuration_file_discovery",
      clientCategory: "automation_or_tool",
      tooLarge: true,
    });

    // Baseline 25 + automation 5 + size 10 = 40.
    expect(result.riskScore).toBe(40);
    expect(result.severity).toBe("high");
  });

  it("leaves unsupported event categories unclassified", () => {
    const result = evaluateObservation({
      category: "unrecognized_event",
      clientCategory: "unknown",
      tooLarge: false,
    });

    expect(result.riskScore).toBe(0);
    expect(result.severity).toBe("unclassified");
    expect(result.signals).toEqual([]);
  });
});
