import { describe, expect, it } from "vitest";
import { allowlistCandidates, countBySeverity, DEFAULT_QUERY, filterFindings, filterProcesses, sortFindings } from "./filters";
import type { Finding } from "./types";

function finding(partial: Partial<Finding>): Finding {
  return {
    id: Math.random().toString(36).slice(2),
    ruleId: "W-SUSPICIOUS-FILENAME",
    name: "Suspicious File Name: aimbot.exe",
    severity: "warning",
    category: "suspicious_files",
    description: "",
    whyFlagged: "name contains aimbot",
    explanation: "",
    evidence: [],
    evidenceSource: "",
    filePath: "C:\\Users\\x\\Downloads\\aimbot.exe",
    processId: null,
    processName: null,
    sha256: null,
    firstSeen: null,
    lastSeen: null,
    confidence: "medium",
    relatedFindings: [],
    recommendation: "",
    limitations: "",
    game: null,
    tags: [],
    ...partial,
  };
}

const FIXTURES: Finding[] = [
  finding({ name: "Suspicious File Name: aimbot.exe", severity: "warning", confidence: "medium", category: "suspicious_files" }),
  finding({ name: "Known Cheat Hash: Fixture", severity: "detection", confidence: "confirmed", category: "cheat_loader", ruleId: "T-HASH-IOC-MATCH", sha256: "c".repeat(64), filePath: "C:\\x\\loader.bin", processName: null }),
  finding({ name: "Windows Version", severity: "information", confidence: "high", category: "system_integrity", ruleId: "INFO-SYSTEM", filePath: null, processName: null, whyFlagged: "OS info" }),
  finding({ name: "Suspicious Driver: test.sys", severity: "warning", confidence: "low", category: "driver_analysis", ruleId: "W-DRIVER-KNOWN-VULNERABLE", filePath: "C:\\Windows\\System32\\drivers\\test.sys", whyFlagged: "known vulnerable driver" }),
];

describe("filterFindings", () => {
  it("returns everything sorted by severity by default", () => {
    const out = filterFindings(FIXTURES, DEFAULT_QUERY);
    expect(out.map((f) => f.severity)).toEqual(["detection", "warning", "warning", "information"]);
  });

  it("filters by severity", () => {
    expect(filterFindings(FIXTURES, { ...DEFAULT_QUERY, severity: "warning" })).toHaveLength(2);
    expect(filterFindings(FIXTURES, { ...DEFAULT_QUERY, severity: "detection" })).toHaveLength(1);
    expect(filterFindings(FIXTURES, { ...DEFAULT_QUERY, severity: "information" })).toHaveLength(1);
  });

  it("searches multiple terms across fields", () => {
    expect(filterFindings(FIXTURES, { ...DEFAULT_QUERY, text: "driver vulnerable" }).map((f) => f.ruleId)).toEqual(["W-DRIVER-KNOWN-VULNERABLE"]);
    expect(filterFindings(FIXTURES, { ...DEFAULT_QUERY, text: "cccccc" })).toHaveLength(1);
    expect(filterFindings(FIXTURES, { ...DEFAULT_QUERY, text: "no such text" })).toHaveLength(0);
    expect(filterFindings(FIXTURES, { ...DEFAULT_QUERY, text: "  " })).toHaveLength(4);
  });

  it("filters by category", () => {
    expect(filterFindings(FIXTURES, { ...DEFAULT_QUERY, category: "driver_analysis" })).toHaveLength(1);
  });

  it("sorts by confidence and name", () => {
    const out = sortFindings(FIXTURES, "confidence");
    expect(out[0].confidence).toBe("confirmed");
    expect(out[3].confidence).toBe("low");
    const byName = sortFindings(FIXTURES, "name");
    expect(byName[0].name.startsWith("Known Cheat")).toBe(true);
  });

  it("counts by severity", () => {
    expect(countBySeverity(FIXTURES)).toEqual({ detection: 1, warning: 2, information: 1, total: 4 });
  });
});

describe("allowlistCandidates", () => {
  it("offers hash, path and name entries when present", () => {
    const c = allowlistCandidates(finding({ sha256: "a".repeat(64), processName: "aimbot.exe" }));
    expect(c.map((x) => x.kind)).toEqual(["sha256", "path", "name"]);
    const d = allowlistCandidates(finding({ filePath: null, processName: null, sha256: null }));
    expect(d).toHaveLength(0);
  });
});

describe("filterProcesses", () => {
  const procs = [
    { name: "svchost.exe", path: "C:\\Windows\\System32\\svchost.exe", signature: { status: "valid" }, inUserWritableLocation: false, pid: 100 },
    { name: "helper.exe", path: "C:\\Users\\x\\AppData\\Local\\Temp\\helper.exe", signature: { status: "unsigned" }, inUserWritableLocation: true, pid: 200 },
    { name: "broken.exe", path: "C:\\Program Files\\x\\broken.exe", signature: { status: "invalid" }, inUserWritableLocation: false, pid: 300 },
  ];
  it("filters by risk class and text", () => {
    expect(filterProcesses(procs, "all", "")).toHaveLength(3);
    expect(filterProcesses(procs, "user_writable", "").map((p) => p.name)).toEqual(["helper.exe"]);
    expect(filterProcesses(procs, "unsigned", "").map((p) => p.name)).toEqual(["helper.exe"]);
    expect(filterProcesses(procs, "invalid_sig", "").map((p) => p.name)).toEqual(["broken.exe"]);
    expect(filterProcesses(procs, "all", "200").map((p) => p.name)).toEqual(["helper.exe"]);
    expect(filterProcesses(procs, "all", "SVCHOST").map((p) => p.name)).toEqual(["svchost.exe"]);
  });
});
