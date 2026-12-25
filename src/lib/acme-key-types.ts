/**
 * Key types Caddy can generate for the certificates it obtains over ACME
 * (an automation policy's `key_type`). Unset means ECDSA P-384, which Ingressi
 * always sends: Caddy's own default, P-256, is not offered. Chrome stops
 * trusting P-256 CA keys from March 2027 and asks sites to move their own keys
 * to P-384 or RSA of at least 3072 bits (CNSA 1.0), so RSA 2048 is left out too.
 * Ed25519 and RSA 8192 are left out because public CAs such as Let's Encrypt do
 * not issue certificates for them.
 *
 * No server imports: the certificate settings page uses these too.
 */
export const ACME_KEY_TYPES = ["p384", "rsa4096"] as const;

export type AcmeKeyType = (typeof ACME_KEY_TYPES)[number];

/** The key type Ingressi sends when none is chosen. */
export const DEFAULT_ACME_KEY_TYPE: AcmeKeyType = "p384";

/** As the certificates page names a certificate's key. */
export const ACME_KEY_TYPE_LABELS: Readonly<Record<AcmeKeyType, string>> = {
  p384: "ECDSA P-384",
  rsa4096: "RSA 4096",
};

export function isAcmeKeyType(value: unknown): value is AcmeKeyType {
  return typeof value === "string" && (ACME_KEY_TYPES as readonly string[]).includes(value);
}

/** The key type a stored value means: the default when unset or no longer offered (p256, rsa2048). */
export function effectiveAcmeKeyType(value: unknown): AcmeKeyType {
  return isAcmeKeyType(value) ? value : DEFAULT_ACME_KEY_TYPE;
}
