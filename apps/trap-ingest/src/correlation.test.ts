import { describe, expect, it } from "vitest";
import {
  evaluateCorrelationWindow,
  type CorrelationEvent,
} from "./correlation";

const NOW = Date.parse("2026-12-15T12:00:00.000Z");

function event(
  id: string,
  route: string,
  category: string,
  minutesAgo: number,
): CorrelationEvent {
  return {
    event_id: id,
    occurred_at: new Date(NOW - minutesAgo * 60_000).toISOString(),
    route,
    category,
  };
}

describe("evaluateCorrelationWindow", () => {
  it("identifies three distinct decoy endpoints within fifteen minutes", () => {
    const result = evaluateCorrelationWindow(
      [
        event("e1", "/admin/login", "decoy_login_page_view", 3),
        event("e2", "/wp-admin", "decoy_login_page_view", 2),
        event("e3", "/.env", "configuration_file_discovery", 1),
      ],
      NOW,
    );

    expect(result).toHaveLength(1);
    expect(result[0]?.incidentType).toBe("reconnaissance_pattern");
    expect(result[0]?.attackTechniques).toEqual(["T1595"]);
    expect(result[0]?.eventIds).toHaveLength(3);
  });

  it("does not create a reconnaissance finding for only two endpoints", () => {
    const result = evaluateCorrelationWindow(
      [
        event("e1", "/admin/login", "decoy_login_page_view", 2),
        event("e2", "/wp-admin", "decoy_login_page_view", 1),
      ],
      NOW,
    );

    expect(result).toEqual([]);
  });

  it("identifies five decoy login submissions within ten minutes", () => {
    const result = evaluateCorrelationWindow(
      Array.from({ length: 5 }, (_, index) =>
        event(
          `e${index + 1}`,
          "/admin/login",
          "decoy_login_submission",
          index,
        ),
      ),
      NOW,
    );

    const finding = result.find(
      (item) => item.incidentType === "brute_force_pattern",
    );
    expect(finding).toBeDefined();
    expect(finding?.riskScore).toBe(60);
    expect(finding?.attackTechniques).toEqual(["T1110"]);
    expect(finding?.eventIds).toHaveLength(5);
  });

  it("does not create a brute-force finding for four submissions", () => {
    const result = evaluateCorrelationWindow(
      Array.from({ length: 4 }, (_, index) =>
        event(
          `e${index + 1}`,
          "/admin/login",
          "decoy_login_submission",
          index,
        ),
      ),
      NOW,
    );

    expect(
      result.some((item) => item.incidentType === "brute_force_pattern"),
    ).toBe(false);
  });

  it("excludes events outside the correlation time window", () => {
    const result = evaluateCorrelationWindow(
      [
        event("e1", "/admin/login", "decoy_login_page_view", 20),
        event("e2", "/wp-admin", "decoy_login_page_view", 2),
        event("e3", "/.env", "configuration_file_discovery", 1),
      ],
      NOW,
    );

    expect(
      result.some((item) => item.incidentType === "reconnaissance_pattern"),
    ).toBe(false);
  });

  it("can report both reconnaissance and repeated login patterns", () => {
    const events = [
      event("r1", "/admin/login", "decoy_login_submission", 5),
      event("r2", "/wp-admin", "decoy_login_submission", 4),
      event("r3", "/phpmyadmin", "decoy_login_submission", 3),
      event("r4", "/admin/login", "decoy_login_submission", 2),
      event("r5", "/admin/login", "decoy_login_submission", 1),
    ];

    const result = evaluateCorrelationWindow(events, NOW);

    expect(result.map((item) => item.incidentType).sort()).toEqual([
      "brute_force_pattern",
      "reconnaissance_pattern",
    ]);
  });

  it("does not create a finding from future-dated events", () => {
    const result = evaluateCorrelationWindow(
      [
        {
          event_id: "future",
          occurred_at: new Date(NOW + 60_000).toISOString(),
          route: "/admin/login",
          category: "decoy_login_page_view",
        },
        event("e2", "/wp-admin", "decoy_login_page_view", 2),
        event("e3", "/.env", "configuration_file_discovery", 1),
      ],
      NOW,
    );

    expect(result).toEqual([]);
  });
});
