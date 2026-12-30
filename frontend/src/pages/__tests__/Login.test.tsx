import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@/providers/theme-provider";
import { getRole, getToken } from "@/lib/auth";
import Login from "../Login";

afterEach(() => {
  localStorage.clear();
  vi.unstubAllGlobals();
});

function setup() {
  const user = userEvent.setup();
  const request = vi.fn();
  vi.stubGlobal("fetch", request);
  render(
    <ThemeProvider>
      <MemoryRouter initialEntries={["/login"]}>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/" element={<h1>Overview</h1>} />
        </Routes>
      </MemoryRouter>
    </ThemeProvider>
  );
  return { user, request, token: screen.getByLabelText("Access token"), submit: screen.getByRole("button", { name: "Sign in" }) };
}

it("keeps the token hidden by default and signs in with the trimmed value", async () => {
  const { user, token, request, submit } = setup();
  expect(token).toHaveAttribute("type", "password");
  await user.type(token, "   ");
  expect(submit).toBeDisabled();
  expect(request).not.toHaveBeenCalled();
  await user.type(token, "example-token  ");
  await user.click(screen.getByRole("button", { name: "Show access token" }));
  expect(token).toHaveAttribute("type", "text");
  let respond!: (value: Response) => void;
  request.mockReturnValueOnce(new Promise<Response>(resolve => { respond = resolve; }));
  await user.click(submit);
  expect(token).toHaveAttribute("type", "password");
  expect(submit).toBeDisabled();
  expect(getToken()).toBeNull();
  expect(request).toHaveBeenCalledWith("/api/auth/login", expect.objectContaining({
    body: JSON.stringify({ token: "example-token" }), method: "POST",
  }));
  respond(Response.json({ valid: true, role: "analyst" }));
  expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();
  expect(getToken()).toBe("example-token");
  expect(getRole()).toBe("analyst");
});

it.each([
  [401, "Invalid or revoked token"],
  [503, "starting up"],
  [500, "sign-in service"],
])("gives actionable feedback for a %i response without persisting the token", async (status, message) => {
  const { user, request, token } = setup();
  request.mockResolvedValueOnce(new Response(null, { status }));
  await user.type(token, "example-token{Enter}");
  expect(await screen.findByRole("alert")).toHaveTextContent(message);
  expect(token).toHaveAttribute("aria-invalid", String(status === 401));
  expect(getToken()).toBeNull();
  await user.clear(token);
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});
