import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { DetectionOverview } from "../findings/DetectionOverview";
import { ExposureOverview, groupExposures } from "../findings/ExposureOverview";
import { feedState } from "../shared/FeedStatus";
import type { AttackFinding, Incident, SourceInfo } from "@/lib/api";

it("counts one finding per affected host and drills into the selected severity and category", async () => {
  const open = vi.fn();
  const findings: AttackFinding[] = [{
    rule_id: "r1", title: "", name: "Test finding", description: "", category: "dhcp", severity: "high",
    tools: [], evidence: [], affected_devices: [{ mac: "AA:01" }, { mac: "aa:01" }, { mac: "" }],
  }];
  expect(groupExposures(findings).hosts).toEqual([expect.objectContaining({ key: "aa:01", count: 1 })]);
  render(<ExposureOverview findings={findings} labels={{ dhcp: "DHCP" }} chainCount={0} chains={vi.fn()} open={open} />);
  await userEvent.click(screen.getByRole("button", { name: "DHCP, High, 1" }));
  expect(open).toHaveBeenCalledWith({ category: "dhcp", severity: "high" });
  await userEvent.click(screen.getByText("Test finding"));
  expect(open).toHaveBeenCalledWith({ rule: "r1" });
});

it("keeps the daily raw finding totals separate from the active incident count", async () => {
  const client = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity } } });
  client.setQueryData(["incident-timeline"], { timeline: [
    { date: "2026-01-01", threat: 5, suspicious: 1, informational: 2 },
    { date: "2026-01-02", threat: 0, suspicious: 0, informational: 0 },
  ] });
  const open = vi.fn();
  const incidents: Incident[] = [{
    id: "first", severity: "threat", subtype: "ip_conflict", summary: "Conflict", device_mac: "aa",
    device_ip: null, manufacturer: null, alert_count: 5, first_seen: null, last_seen: null, alert_ids: [],
    is_randomized_mac: false, correlated_mac: null,
  }];
  render(<QueryClientProvider client={client}>
    <DetectionOverview incidents={incidents} labels={{ ip_conflict: "IP Conflict" }} open={open} age={() => ""} />
  </QueryClientProvider>);
  const day = screen.getByRole("button", { name: "2026-01-01, 8 findings" });
  await userEvent.click(day);
  expect(day).toHaveAttribute("aria-pressed", "true");
  await userEvent.click(screen.getByRole("button", { name: "Threat 1" }));
  expect(open).toHaveBeenCalledWith({ severity: "threat" });
});

it("does not treat a filesystem date as a successful sync", () => {
  const base: SourceInfo = { name: "test", description: "", display_name: "", source_type: "csv", url: "", refresh_days: 7 };
  const now = Date.parse("2026-03-10T10:00Z");
  const f = { last_synced_at: "2026-03-03T10:00Z", entry_count: 1, upstream_etag: null };
  expect(feedState(base, now)).toBe("missing");
  expect(feedState({ ...base, freshness: f }, now - 1)).toBe("recent");
  expect(feedState({ ...base, freshness: f }, now)).toBe("due");
  expect(feedState({ ...base, freshness: { ...f, date_basis: "file" } }, now)).toBe("unknown");
  expect(feedState({ ...base, freshness: { ...f, last_synced_at: "invalid" } }, now)).toBe("unknown");
});
