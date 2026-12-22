import { describe, expect, it } from "vitest";
import {
  ConfigVariableResolutionError,
  extractJsonVariableReferences,
  extractVariableReferences,
  hasSecretReferences,
  resolveJsonVariables,
  resolveStringVariables,
} from "@/src/lib/config-variables-resolve";

describe("config-variables-resolve", () => {
  const store = {
    vars: new Map([
      ["ENV", "prod"],
      ["SNEAKY", "{{secret.API_TOKEN}}"],
      ["SPECIAL", 'quote"and\\slash\nnewline'],
    ]),
    secrets: new Map([
      ["API_TOKEN", 'tok"en\\123'],
    ]),
  };

  it("extracts unique variable and secret references", () => {
    expect(
      extractVariableReferences("{{var.ENV}}-{{secret.API_TOKEN}}-{{var.ENV}}-{http.request.host}")
    ).toEqual([
      { kind: "var", name: "ENV" },
      { kind: "secret", name: "API_TOKEN" },
    ]);
    expect(hasSecretReferences("{{var.ENV}}")).toBe(false);
    expect(hasSecretReferences("prefix {{secret.API_TOKEN}}")).toBe(true);
    expect(
      extractJsonVariableReferences({ a: ["{{var.ENV}}", { b: "{{secret.API_TOKEN}}" }], n: 42 })
    ).toEqual([
      { kind: "var", name: "ENV" },
      { kind: "secret", name: "API_TOKEN" },
    ]);
  });

  it("performs strictly single-pass non-recursive substitution", () => {
    expect(
      resolveStringVariables("{{var.SNEAKY}}", store, { allowSecrets: true })
    ).toBe("{{secret.API_TOKEN}}");
    expect(
      resolveStringVariables("{{var.SNEAKY}}", store, { allowSecrets: false })
    ).toBe("{{secret.API_TOKEN}}");
  });

  it("resolves parsed JSON leaves safely without JSON injection", () => {
    const parsed = {
      handler: "headers",
      request: {
        set: {
          Authorization: ["Bearer {{secret.API_TOKEN}}"],
          "X-Special": ["{{var.SPECIAL}}"],
        },
      },
      count: 3,
      enabled: true,
    };
    const resolved = resolveJsonVariables(parsed, store, { allowSecrets: true }) as typeof parsed;
    expect(resolved.request.set.Authorization).toEqual(['Bearer tok"en\\123']);
    expect(resolved.request.set["X-Special"]).toEqual(['quote"and\\slash\nnewline']);
    expect(resolved.count).toBe(3);
    expect(resolved.enabled).toBe(true);
  });

  it("preserves Error.name and never leaks secret values in errors", () => {
    let caught: unknown;
    try {
      resolveStringVariables("{{secret.API_TOKEN}}", store, { allowSecrets: false, context: "response header" });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(ConfigVariableResolutionError);
    const err = caught as ConfigVariableResolutionError;
    expect(err.name).toBe("ConfigVariableResolutionError");
    expect(err.kind).toBe("secret");
    expect(err.variableName).toBe("API_TOKEN");
    expect(err.message).not.toContain('tok"en');

    expect(() =>
      resolveStringVariables("{{var.API_TOKEN}}", store, { allowSecrets: true })
    ).toThrow(/is a secret, use \{\{secret\.API_TOKEN\}\}/);
    expect(() =>
      resolveStringVariables("{{secret.ENV}}", store, { allowSecrets: true })
    ).toThrow(/is a variable, use \{\{var\.ENV\}\}/);
  });
});
