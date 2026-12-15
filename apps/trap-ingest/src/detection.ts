/**
 * TrapCloud event-level detection rules.
 *
 * These are explainable baseline scores, not proof of malicious intent.
 * Correlation across multiple events will be implemented separately.
 */

export type DetectionInput = {
  category: string;
  clientCategory: string;
  tooLarge: boolean;
};

export type DetectionSignal = {
  ruleId: string;
  description: string;
  points: number;
};

export type DetectionResult = {
  riskScore: number;
  severity: "unclassified" | "low" | "medium" | "high" | "critical";
  signals: DetectionSignal[];
  attackTechniqueCandidates: string[];
};

const BASE_RULES: Record<
  string,
  { ruleId: string; description: string; points: number }
> = {
  decoy_login_page_view: {
    ruleId: "TC-OBS-001",
    description:
      "A decoy administrative login page was viewed. A single view is a low-confidence signal.",
    points: 5,
  },
  decoy_login_submission: {
    ruleId: "TC-AUTH-001",
    description:
      "A submission was made to a non-functional decoy login form. Submitted values are not retained.",
    points: 20,
  },
  configuration_file_discovery: {
    ruleId: "TC-REC-001",
    description:
      "A request targeted a synthetic environment-configuration decoy.",
    points: 25,
  },
};

export function evaluateObservation(
  input: DetectionInput,
): DetectionResult {
  const signals: DetectionSignal[] = [];
  const baseRule = BASE_RULES[input.category];

  if (baseRule) {
    signals.push(baseRule);
  }

  if (input.clientCategory === "automation_or_tool") {
    signals.push({
      ruleId: "TC-CLIENT-001",
      description:
        "The user-agent matched a broad automation/tool heuristic; this signal alone is not proof of malicious activity.",
      points: 5,
    });
  }

  if (input.tooLarge) {
    signals.push({
      ruleId: "TC-INPUT-001",
      description:
        "The request exceeded the configured decoy form-body size limit.",
      points: 10,
    });
  }

  const riskScore = Math.min(
    100,
    signals.reduce((total, signal) => total + signal.points, 0),
  );

  let severity: DetectionResult["severity"] = "unclassified";
  if (riskScore >= 70) {
    severity = "critical";
  } else if (riskScore >= 40) {
    severity = "high";
  } else if (riskScore >= 20) {
    severity = "medium";
  } else if (riskScore > 0) {
    severity = "low";
  }

  // ATT&CK associations require multi-event evidence. A single page view,
  // login submission, or path request is not enough to claim a technique.
  return {
    riskScore,
    severity,
    signals,
    attackTechniqueCandidates: [],
  };
}
