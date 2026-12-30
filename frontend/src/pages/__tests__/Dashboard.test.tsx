import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import { ActivityChart } from "@/components/dashboard/ActivityChart";
import { ProtocolChart } from "@/components/dashboard/ProtocolChart";
import { Shell } from "@/components/layout/Shell";
import { ThemeProvider } from "@/providers/theme-provider";

afterEach(() => {
  localStorage.clear();
  vi.unstubAllGlobals();
});

it("distinguishes empty, unavailable and pending hourly data", async () => {
  const user = userEvent.setup();
  render(<ActivityChart series={[
    { counts: Array(24).fill(0), error: false },
    { error: true },
    { error: false },
  ]} />);
  expect(screen.getByRole("status")).toHaveTextContent("No observations in the last 24 hours");
  await user.click(screen.getByRole("button", { name: "New hosts" }));
  expect(screen.getByRole("status")).toHaveTextContent("Activity unavailable");
  await user.click(screen.getByRole("button", { name: "Findings" }));
  expect(screen.getByRole("status")).toHaveTextContent("Loading activity");
});

it("accounts for the full protocol distribution and exposes grouped rows", async () => {
  const user = userEvent.setup();
  const data = ["arp", "dns", "tcp_syn", "tls", "mdns", "icmp", "ssdp"].map(
    (protocol, i) => ({ protocol, count: [30, 25, 20, 10, 8, 5, 2][i]! }),
  );
  render(<ProtocolChart data={data} error={false} />);
  const items = screen.getAllByRole("listitem");
  expect(items).toHaveLength(6);
  const grouped = within(items[5]!);
  expect(grouped.getByText("Other")).toBeInTheDocument();
  expect(grouped.getByText("7")).toBeInTheDocument();
  expect(grouped.getByText("7%")).toBeInTheDocument();
  await user.click(screen.getByTitle("View protocol details"));
  const dialog = within(screen.getByRole("dialog"));
  expect(dialog.getByText("ICMP")).toBeInTheDocument();
  expect(dialog.getByText("SSDP")).toBeInTheDocument();
  expect(dialog.getByText("2%")).toBeInTheDocument();
});

it("shows idle capture independently of a connected live feed", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => Response.json(
    url === "/api/version" ? { version: "1.2.3" } : { capturing_count: 0, alert_count: 0, device_count: 0 },
  )));
  const client = new QueryClient();
  render(
    <MemoryRouter>
      <ThemeProvider>
        <QueryClientProvider client={client}>
          <Shell title="Network overview" wsStatus="connected">Overview content</Shell>
        </QueryClientProvider>
      </ThemeProvider>
    </MemoryRouter>,
  );
  expect(await screen.findByText("Capture idle")).toBeInTheDocument();
  expect(screen.getByText("Live")).toBeInTheDocument();
  expect(await screen.findByText("v1.2.3")).toBeInTheDocument();
});
