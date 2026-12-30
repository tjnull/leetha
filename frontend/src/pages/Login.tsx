import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { loginWithToken } from "@/lib/api";
import { setAuth } from "@/lib/auth";
import { Brand } from "@/components/layout/Brand";
import { Moon, Sun } from "@/components/layout/TopbarIcons";
import { NetworkIllustration } from "@/components/login/NetworkIllustration";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useTheme } from "@/providers/theme-provider";

const messages = {
  invalid: "Invalid or revoked token. Check the token and try again.",
  starting: "Leetha is starting up. Try again in a moment.",
  unavailable: "Couldn’t reach the sign-in service. Try again.",
};

export default function Login() {
  const [token, setToken] = useState("");
  const [visible, setVisible] = useState(false);
  const [error, setError] = useState<keyof typeof messages | null>(null);
  const [loading, setLoading] = useState(false);
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const value = token.trim();
    if (loading || !value) return;
    setVisible(false);
    setError(null);
    setLoading(true);
    try {
      const result = await loginWithToken(value);
      if (result.valid) {
        setAuth(value, result.role);
        navigate("/", { replace: true });
      } else {
        setError(result.reason ?? "invalid");
      }
    } catch {
      setError("unavailable");
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="grid min-h-dvh place-items-center bg-background px-4 py-6 text-foreground sm:p-8">
      <div className="grid w-full max-w-[480px] border bg-card min-[880px]:max-w-[1024px] min-[880px]:grid-cols-2">
        <NetworkIllustration />
        <section className="flex min-w-0 flex-col justify-center px-6 py-7 sm:p-12 min-[880px]:min-h-[510px] lg:p-14 xl:min-h-[544px] xl:p-16"
          aria-labelledby="sign-in-title">
          <div className="flex items-center justify-between">
            <Brand />
            <Button type="button" variant="ghost" size="icon" className="size-10 text-muted-foreground"
              onClick={toggleTheme} aria-label={theme === "dark" ? "Use light theme" : "Use dark theme"}>
              {theme === "dark" ? <Sun className="size-5" /> : <Moon className="size-5" />}
            </Button>
          </div>
          <h1 id="sign-in-title" className="mt-8 text-3xl font-semibold tracking-tight sm:mt-11 sm:text-[34px]">Sign in</h1>
          <p className="mt-2 text-[15px] leading-relaxed text-muted-foreground">
            Enter your access token to open the network console.
          </p>
          <form onSubmit={handleSubmit} className="mt-7" aria-busy={loading}>
            <label htmlFor="token" className="mb-2 block text-sm font-medium">Access token</label>
            <div className="relative">
              <Input id="token" type={visible ? "text" : "password"} autoComplete="off" spellCheck={false} autoCapitalize="none"
                autoFocus={window.matchMedia?.("(pointer: fine)").matches}
                className="h-13 bg-background pr-18 font-mono text-base focus-visible:ring-0 dark:bg-background"
                placeholder="ltk_…" value={token} disabled={loading}
                aria-invalid={error === "invalid"} aria-describedby={error ? "login-error" : undefined}
                onChange={e => { setToken(e.target.value); setError(null); }} />
              <button type="button" className="absolute inset-y-1 right-1 w-15 text-[13px] font-medium text-muted-foreground hover:bg-secondary hover:text-foreground focus-visible:outline-primary"
                aria-label={visible ? "Hide access token" : "Show access token"} disabled={loading}
                onClick={() => setVisible(!visible)}>
                {visible ? "Hide" : "Show"}
              </button>
            </div>
            {error && (
              <p id="login-error" role="alert" className="mt-3 border-l-2 border-destructive bg-destructive/10 px-3 py-2 text-sm text-destructive">
                {messages[error]}
              </p>
            )}
            <Button type="submit" className="mt-5 h-12 w-full gap-3 text-[15px] font-semibold disabled:opacity-75"
              disabled={loading || !token.trim()}>
              {loading ? "Signing in…" : <>Sign in
                <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" className="size-5">
                  <path d="M2 10h15m-6-6 6 6-6 6" />
                </svg>
              </>}
            </Button>
          </form>
          <details className="group mt-7 border-t pt-3 text-sm">
            <summary className="flex cursor-pointer list-none items-center justify-between gap-2 py-2 font-medium text-muted-foreground hover:text-foreground focus-visible:outline-primary">
              Where do I get an access token?
              <svg aria-hidden="true" viewBox="0 0 16 16" stroke="currentColor" strokeWidth="1.5" className="size-4 shrink-0">
                <path d="M2 8h12" /><path d="M8 2v12" className="group-open:hidden" />
              </svg>
            </summary>
            <p className="mt-1 text-sm leading-relaxed text-muted-foreground">
              Ask your Leetha administrator to issue or replace your token. If you run Leetha yourself, use the admin token created during setup.
            </p>
          </details>
        </section>
      </div>
    </main>
  );
}
