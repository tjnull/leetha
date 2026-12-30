import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import CaptureHealth from "@/pages/CaptureHealth";

afterEach(() => vi.unstubAllGlobals());

it("shows queue pressure separately from a failed write and a disconnected worker", async () => {
  const sample = {
    worker_alive: false, queue_depth: 4096, queue_capacity: 4096, dropped_packets: 8,
    totals: { recorded: 105, write_errors: 1, storage_drops: 3 },
    sources: { "remote:lab:eth0": { processed: 100 } }, processing_ms: { p99: 42 },
    write_ms: {}, process_rss_bytes: 1048576, free_bytes: 500, swap_used_bytes: 0,
    database_bytes: 1024, wal_bytes: 0,
  };
  vi.stubGlobal("fetch", vi.fn(async (url: string) =>
    Response.json(url.endsWith("history") ? [] : sample)));
  render(<QueryClientProvider client={new QueryClient()}><CaptureHealth /></QueryClientProvider>);
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("worker is offline");
  expect(alert).toHaveTextContent("queue is approaching capacity");
  expect(alert).toHaveTextContent("storage failures");
  expect(screen.getByRole("meter")).toHaveAttribute("aria-valuenow", "100");
  expect(screen.getByText("remote:lab:eth0")).toBeInTheDocument();
  expect(screen.getByText("105 committed")).toBeInTheDocument();
});
