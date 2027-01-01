import { describe, expect, it } from "vitest";
import { categoryLabel, clampPercent, confidenceLabel, formatBytes, formatDuration, formatUptime, integrityTone, modeLabel, pluralize, shortenHash, supportLabel } from "./format";

describe("format helpers", () => {
  it("formats byte sizes", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(999)).toBe("999 B");
    expect(formatBytes(1024)).toBe("1.00 KB");
    expect(formatBytes(1536)).toBe("1.50 KB");
    expect(formatBytes(10 * 1024 * 1024)).toBe("10.0 MB");
    expect(formatBytes(250 * 1024 * 1024)).toBe("250 MB");
    expect(formatBytes(null)).toBe("—");
  });

  it("formats durations", () => {
    expect(formatDuration(12)).toBe("12 ms");
    expect(formatDuration(1500)).toBe("1.5 s");
    expect(formatDuration(42000)).toBe("42 s");
    expect(formatDuration(125000)).toBe("2m 5s");
    expect(formatDuration(3_900_000)).toBe("1h 5m");
    expect(formatDuration(null)).toBe("—");
  });

  it("formats uptime", () => {
    expect(formatUptime(59)).toBe("0m");
    expect(formatUptime(3600 + 120)).toBe("1h 2m");
    expect(formatUptime(86400 * 2 + 3600 * 3 + 60)).toBe("2d 3h 1m");
  });

  it("clamps percentages", () => {
    expect(clampPercent(-4)).toBe(0);
    expect(clampPercent(140)).toBe(100);
    expect(clampPercent(Number.NaN)).toBe(0);
    expect(clampPercent(37.5)).toBe(37.5);
  });

  it("maps integrity score to restrained tone buckets", () => {
    expect(integrityTone(100).label).toBe("Excellent");
    expect(integrityTone(90).color).toBe("#5BD68A");
    expect(integrityTone(80).label).toBe("Good");
    expect(integrityTone(60).label).toBe("Fair");
    expect(integrityTone(40).label).toBe("Poor");
    expect(integrityTone(0).label).toBe("Critical");
  });

  it("shortens hashes in the middle", () => {
    const h = "a".repeat(64);
    expect(shortenHash(h)).toBe("aaaaaaaaaaaa…aaaaaaaa");
    expect(shortenHash("abcd")).toBe("abcd");
    expect(shortenHash(null)).toBe("—");
  });

  it("maps labels", () => {
    expect(supportLabel("supported")).toBe("Supported");
    expect(supportLabel("partial")).toBe("Partial");
    expect(supportLabel("limited")).toBe("Limited");
    expect(confidenceLabel("high")).toBe("High");
    expect(modeLabel("quick")).toBe("Quick Scan");
    expect(modeLabel("deep")).toBe("Deep Scan");
    expect(modeLabel("custom")).toBe("Custom Scan");
    expect(pluralize(1, "warning")).toBe("1 warning");
    expect(pluralize(3, "warning")).toBe("3 warnings");
    expect(categoryLabel("prefetch")).toBe("Prefetch Analysis");
    expect(categoryLabel("custom_made_up")).toBe("custom made up");
  });
});
