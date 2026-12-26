"use client";

import { FormEvent, useState } from "react";
import { ArrowRight } from "lucide-react";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

function safeRedirectUrl(raw: string): string | null {
  try {
    const url = new URL(raw);
    if (url.username || url.password) return null;
    if (url.protocol === "https:") return url.toString();
    if (url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname.toLowerCase())) {
      return url.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export type AuthorizeFormProps = {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  scope: string;
  resource: string;
  state: string | null;
  prompt: string | null;
};

/**
 * Consent form submitted via fetch rather than a native navigation POST so the
 * dashboard's `form-action 'self'` CSP does not block the cross-origin OAuth
 * redirect back to the client's callback URL.
 */
export function AuthorizeForm({
  clientId,
  redirectUri,
  codeChallenge,
  scope,
  resource,
  state,
  prompt,
}: AuthorizeFormProps) {
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (submitting) return;
    setError(null);
    setSubmitting(true);

    const submitter = (event.nativeEvent as SubmitEvent).submitter as HTMLButtonElement | null;
    const decision = submitter?.value === "allow" ? "allow" : "deny";
    const formData = new FormData(event.currentTarget);
    formData.set("decision", decision);

    try {
      const response = await fetch("/api/oauth/authorize", {
        method: "POST",
        body: formData,
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      });
      const body = (await response.json().catch(() => null)) as
        | { redirectTo?: unknown; error_description?: unknown; error?: unknown }
        | null;

      if (!response.ok) {
        const message =
          typeof body?.error_description === "string"
            ? body.error_description
            : typeof body?.error === "string"
              ? body.error
              : "Could not complete the authorization request.";
        setError(message);
        setSubmitting(false);
        return;
      }

      const target = typeof body?.redirectTo === "string" ? safeRedirectUrl(body.redirectTo) : null;
      if (!target) {
        setError("Received an invalid redirect target from the server.");
        setSubmitting(false);
        return;
      }

      window.location.assign(target);
    } catch {
      setError("Network error while completing the authorization request.");
      setSubmitting(false);
    }
  };

  return (
    <form method="POST" action="/api/oauth/authorize" onSubmit={handleSubmit} className="mt-6 space-y-3">
      <input type="hidden" name="client_id" value={clientId} />
      <input type="hidden" name="redirect_uri" value={redirectUri} />
      <input type="hidden" name="response_type" value="code" />
      <input type="hidden" name="code_challenge" value={codeChallenge} />
      <input type="hidden" name="code_challenge_method" value="S256" />
      <input type="hidden" name="scope" value={scope} />
      <input type="hidden" name="resource" value={resource} />
      {state !== null && <input type="hidden" name="state" value={state} />}
      {prompt !== null && <input type="hidden" name="prompt" value={prompt} />}
      {error && (
        <p role="alert" className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
          {error}
        </p>
      )}
      <div className="flex flex-col gap-2 sm:flex-row">
        <button
          type="submit"
          name="decision"
          value="allow"
          disabled={submitting}
          className="inline-flex h-9 flex-1 items-center justify-center gap-2 rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground shadow-xs transition-colors hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
        >
          Authorize
          <ArrowRight className="size-4" aria-hidden="true" />
        </button>
        <button
          type="submit"
          name="decision"
          value="deny"
          disabled={submitting}
          className="inline-flex h-9 flex-1 items-center justify-center rounded-md border bg-background px-4 text-sm font-medium shadow-xs transition-colors hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
        >
          Cancel
        </button>
      </div>
    </form>
  );
}
