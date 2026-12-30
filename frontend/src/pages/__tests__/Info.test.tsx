import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import Info from "../Info";

const guides = [
  { slug: "home", title: "Overview", html: '<h1>Documentation</h1><a href="/docs/example#example">Read more</a>' },
  { slug: "example", title: "Sample guide", html: '<h1>Example guide</h1><h2 id="example">Example</h2><img src="../images/login.png" alt="Login">' },
];

function setup(slug = "home") {
  const client = new QueryClient();
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    if (url === "/api/wiki") return Response.json({ pages: guides });
    const guide = guides.find(page => url === `/api/wiki/${page.slug}`);
    return guide ? Response.json(guide) : new Response(null, { status: 404 });
  }));
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[`/docs/${slug}`]}>
        <Routes><Route path="/docs/:slug" element={<Info />} /></Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return userEvent.setup();
}

afterEach(() => vi.unstubAllGlobals());

it("uses the server index for filtering and reading order", async () => {
  const user = setup();
  const list = within(screen.getByRole("navigation", { name: "Guides" }));
  expect(await list.findByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");
  await user.type(screen.getByRole("searchbox"), "unknown");
  expect(list.getByText("No matching guides")).toBeInTheDocument();
  await user.clear(screen.getByRole("searchbox"));
  await user.type(screen.getByRole("searchbox"), "SAMPLE");
  expect(list.getAllByRole("link")).toHaveLength(1);
  await user.click(list.getByRole("link"));
  expect(await screen.findByRole("link", { name: "Previous guide, Overview" })).toHaveAttribute("href", "/docs/home");
  expect(screen.getByRole("searchbox")).toHaveValue("");
});

it("follows a section link and opens the bundled screenshot at full size", async () => {
  const user = setup();
  await user.click(await screen.findByText("Read more"));
  expect(await screen.findByLabelText("Jump to section")).toHaveValue("example");
  expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
  const image = screen.getByAltText("Login");
  expect(image.getAttribute("src")).not.toBe("../images/login.png");
  expect(image.closest("a")).toHaveAttribute("href", image.getAttribute("src"));
  expect(image).toHaveAttribute("loading", "lazy");
});

it("offers a route home for an unknown guide without showing a false page number", async () => {
  setup("missing");
  expect(await screen.findByRole("alert")).toHaveTextContent("Guide not found");
  expect(screen.getByRole("link", { name: "Open the guide index" })).toHaveAttribute("href", "/docs/home");
  expect(screen.queryByText("0 / 2")).toBeNull();
});
