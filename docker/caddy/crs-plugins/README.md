# Bundled OWASP CRS Rule Exclusion Plugins

These rule exclusion plugins are vendored verbatim from the official OWASP Core Rule Set repositories and distributed under the **Apache License 2.0**.

They are baked into the Caddy image at `/etc/caddy/crs-plugins/` and enabled per proxy host via the allowlisted `waf.crs_plugins` IDs (requires `load_owasp_crs: true`). Arbitrary plugin folders and custom `.conf` uploads are intentionally not supported.

| ID | Upstream repository | Pinned release | Files |
| :--- | :--- | :--- | :--- |
| `nextcloud` | https://github.com/coreruleset/nextcloud-rule-exclusions-plugin | `v1.8.1` | `config`, `before` |
| `wordpress` | https://github.com/coreruleset/wordpress-rule-exclusions-plugin | `v1.2.0` | `config`, `before` |
| `drupal` | https://github.com/coreruleset/drupal-rule-exclusions-plugin | `v1.0.0` | `config`, `before` |
| `phpmyadmin` | https://github.com/coreruleset/phpmyadmin-rule-exclusions-plugin | `v1.1.0` | `config`, `before`, `after` |
| `dokuwiki` | https://github.com/coreruleset/dokuwiki-rule-exclusions-plugin | `v1.0.0` | `config`, `before` |
| `phpbb` | https://github.com/coreruleset/phpbb-rule-exclusions-plugin | `v1.0.0` | `config`, `before` |

`docker/caddy/crs_plugins_test.go` verifies every bundled plugin loads cleanly against the pinned `coraza/v3` and `coraza-coreruleset/crs/v4` versions in `docker/caddy/go.mod`.
