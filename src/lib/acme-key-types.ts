/**
 * Key types Caddy can generate for the certificates it obtains over ACME
 * (an automation policy's `key_type`). Unset means Caddy's own default,
 * ECDSA P-256. Ed25519 and RSA 8192 are left out: public CAs such as
 * Let's Encrypt do not issue certificates for them.
 *
 * No server imports: the certificate settings page uses these too.
 */
export const ACME_KEY_TYPES = ["p256", "p384", "rsa2048", "rsa4096"] as const;

export type AcmeKeyType = (typeof ACME_KEY_TYPES)[number];

/** Caddy's default when a policy sets no key type. */
export const DEFAULT_ACME_KEY_TYPE: AcmeKeyType = "p256";

/** As the certificates page names a certificate's key. */
export const ACME_KEY_TYPE_LABELS: Readonly<Record<AcmeKeyType, string>> = {
  p256: "ECDSA P-256",
  p384: "ECDSA P-384",
  rsa2048: "RSA 2048",
  rsa4096: "RSA 4096",
};

export function isAcmeKeyType(value: unknown): value is AcmeKeyType {
  return typeof value === "string" && (ACME_KEY_TYPES as readonly string[]).includes(value);
}

/** The key type a stored value means: Caddy's default when unset or unknown. */
export function effectiveAcmeKeyType(value: unknown): AcmeKeyType {
  return isAcmeKeyType(value) ? value : DEFAULT_ACME_KEY_TYPE;
}
