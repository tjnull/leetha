import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import Subnets from "@/pages/Subnets";

afterEach(() => vi.unstubAllGlobals());

function mount(data: unknown) {
  const fetch = vi.fn(async () => Response.json(data));
  vi.stubGlobal("fetch", fetch);
  render(<MemoryRouter><QueryClientProvider client={new QueryClient()}>
    <Subnets />
  </QueryClientProvider></MemoryRouter>);
  return fetch;
}

it("distinguishes idle capture from empty address space and inspects cells locally", async () => {
  const fetch = mount({
    networks: [{ interface: "lan0", local: ["192.0.2.1"], network: "192.0.2.0/30", capturing: false }],
    selected: 0,
    map: { counts: { local: 1, identified: 0, discovered: 0, unseen: "1" }, capacity: "2",
      previous: null, next: null, blocks: [], focus: null,
      cells: ["reserved", "local", "unseen", "reserved"].map((state, i) => ({
        state, ip: "192.0.2." + i, suffix: String(i), hosts: [],
        reserved: i === 0 ? "Network" : i === 3 ? "Broadcast" : null,
      })),
    },
  });
  expect(await screen.findByText("Capture idle")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: /192.0.2.2 · Not observed/ }));
  const details = within(screen.getByRole("region", { name: "Address details" }));
  expect(details.getByText(/quiet host/)).toBeInTheDocument();
  expect(details.queryByText("View host")).toBeNull();
  expect(fetch).toHaveBeenCalledTimes(1);
  await userEvent.type(screen.getByLabelText("IP address"), "192.0.2.1{Enter}");
  expect(fetch).toHaveBeenLastCalledWith(expect.stringContaining("interface=lan0&network=192.0.2.0%2F30&address=192.0.2.1"), expect.anything());
});

it("does not invent a subnet when no adapters are connected", async () => {
  mount({networks: []});
  expect(await screen.findByText("No connected subnets")).toBeInTheDocument();
  expect(screen.getByRole("link", {name: "View adapters"})).toHaveAttribute("href", "/adapters");
});
