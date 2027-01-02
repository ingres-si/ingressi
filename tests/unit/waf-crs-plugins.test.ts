/**
 * Bundled OWASP CRS rule-exclusion plugins (issue #149): allowlist validation,
 * canonical ordering, directive placement around @owasp_crs/*.conf, file presence
 * under docker/caddy/crs-plugins/, and WAF mode summary integration.
 */
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  crsPluginDirectives,
  normalizeCrsPlugins,
  validateCrsPlugins,
  WAF_CRS_PLUGINS,
  WAF_CRS_PLUGINS_DIR,
} from '@/src/lib/waf-crs-plugins';
import { buildWafHandler, resolveEffectiveWaf } from '@/src/lib/caddy-waf';
import { hostSettingsKind, hostWafDifferences } from '@/src/lib/waf-host-mode';

describe('waf-crs-plugins', () => {
  it('ships every allowlisted plugin file under docker/caddy/crs-plugins/', () => {
    for (const plugin of WAF_CRS_PLUGINS) {
      const dir = join(process.cwd(), 'docker/caddy/crs-plugins', plugin.id);
      expect(existsSync(join(dir, `${plugin.id}-rule-exclusions-config.conf`)), `${plugin.id} config`).toBe(true);
      expect(existsSync(join(dir, `${plugin.id}-rule-exclusions-before.conf`)), `${plugin.id} before`).toBe(true);
      expect(existsSync(join(dir, `${plugin.id}-rule-exclusions-after.conf`)), `${plugin.id} after`).toBe(plugin.hasAfter);
    }
  });

  it('normalizes duplicates and unknown entries into canonical order', () => {
    expect(normalizeCrsPlugins(['phpmyadmin', 'nextcloud', 'nextcloud', '../evil', 42])).toEqual([
      'nextcloud',
      'phpmyadmin',
    ]);
    expect(normalizeCrsPlugins(undefined)).toEqual([]);
    expect(normalizeCrsPlugins('nextcloud')).toEqual([]);
  });

  it('validates plugin lists strictly against the allowlist', () => {
    expect(validateCrsPlugins(undefined)).toBeNull();
    expect(validateCrsPlugins(null)).toBeNull();
    expect(validateCrsPlugins([])).toBeNull();
    expect(validateCrsPlugins(['nextcloud', 'wordpress'])).toBeNull();
    expect(validateCrsPlugins('nextcloud')).toMatch(/must be an array/);
    expect(validateCrsPlugins(['../etc/passwd'])).toMatch(/unknown plugin/);
    expect(validateCrsPlugins(['custom'])).toMatch(/Allowed plugins:/);
  });

  it('builds config, before, and after Include directives only from allowlisted IDs', () => {
    const out = crsPluginDirectives(['phpmyadmin', 'nextcloud']);
    expect(out.config).toEqual([
      `Include ${WAF_CRS_PLUGINS_DIR}/nextcloud/nextcloud-rule-exclusions-config.conf`,
      `Include ${WAF_CRS_PLUGINS_DIR}/phpmyadmin/phpmyadmin-rule-exclusions-config.conf`,
    ]);
    expect(out.before).toEqual([
      `Include ${WAF_CRS_PLUGINS_DIR}/nextcloud/nextcloud-rule-exclusions-before.conf`,
      `Include ${WAF_CRS_PLUGINS_DIR}/phpmyadmin/phpmyadmin-rule-exclusions-before.conf`,
    ]);
    expect(out.after).toEqual([
      `Include ${WAF_CRS_PLUGINS_DIR}/phpmyadmin/phpmyadmin-rule-exclusions-after.conf`,
    ]);
  });

  it('places plugin includes around @owasp_crs/*.conf and before SecRuleRemoveById', () => {
    const handler = buildWafHandler({
      enabled: true,
      mode: 'On',
      load_owasp_crs: true,
      custom_directives: '',
      excluded_rule_ids: [920350],
      crs_plugins: ['phpmyadmin', 'nextcloud'],
    });
    const directives = String(handler.directives);
    const configIdx = directives.indexOf('nextcloud-rule-exclusions-config.conf');
    const beforeIdx = directives.indexOf('nextcloud-rule-exclusions-before.conf');
    const crsIdx = directives.indexOf('Include @owasp_crs/*.conf');
    const afterIdx = directives.indexOf('phpmyadmin-rule-exclusions-after.conf');
    const removeIdx = directives.indexOf('SecRuleRemoveById 920350');

    expect(configIdx).toBeGreaterThan(-1);
    expect(beforeIdx).toBeGreaterThan(configIdx);
    expect(crsIdx).toBeGreaterThan(beforeIdx);
    expect(afterIdx).toBeGreaterThan(crsIdx);
    expect(removeIdx).toBeGreaterThan(afterIdx);
  });

  it('emits no plugin includes when load_owasp_crs is false', () => {
    const handler = buildWafHandler({
      enabled: true,
      mode: 'On',
      load_owasp_crs: false,
      custom_directives: '',
      crs_plugins: ['nextcloud', 'phpmyadmin'],
    });
    expect(String(handler.directives)).not.toContain('crs-plugins');
  });

  it('preserves crs_plugins through resolveEffectiveWaf in merge and override modes', () => {
    const global = { enabled: true, mode: 'On' as const, load_owasp_crs: true, custom_directives: '' };
    expect(
      resolveEffectiveWaf(global, { enabled: true, waf_mode: 'merge', crs_plugins: ['nextcloud'] })?.crs_plugins
    ).toEqual(['nextcloud']);
    expect(
      resolveEffectiveWaf(global, { enabled: true, waf_mode: 'override', load_owasp_crs: true, crs_plugins: ['wordpress'] })?.crs_plugins
    ).toEqual(['wordpress']);
    expect(
      resolveEffectiveWaf(null, { enabled: true, load_owasp_crs: true, crs_plugins: ['drupal'] })?.crs_plugins
    ).toEqual(['drupal']);
  });

  it('surfaces selected plugins in hostWafDifferences and hostSettingsKind', () => {
    const global = { load_owasp_crs: true };
    expect(hostWafDifferences(global, { enabled: true, crs_plugins: ['nextcloud'] })).toEqual(['Nextcloud plugin']);
    expect(hostWafDifferences(global, { enabled: true, crs_plugins: ['nextcloud', 'wordpress'] })).toEqual(['2 CRS plugins']);
    expect(hostSettingsKind(global, { enabled: true, crs_plugins: ['nextcloud'] })).toBe('merges');
  });

  it('rejects prototype keys, over-length arrays, and truncates/escapes unknown values', () => {
    expect(normalizeCrsPlugins(['__proto__', 'constructor', 'toString'])).toEqual([]);
    expect(validateCrsPlugins(['__proto__'])).toMatch(/unknown plugin/);
    expect(validateCrsPlugins(['constructor'])).toMatch(/unknown plugin/);
    expect(validateCrsPlugins(['toString'])).toMatch(/unknown plugin/);

    expect(validateCrsPlugins(Array(33).fill('nextcloud'))).toMatch(/at most 32/);

    const longEvil = `${'a'.repeat(100)}\nInjected`;
    const err = validateCrsPlugins([longEvil]);
    expect(err).toMatch(/unknown plugin/);
    expect(err).not.toContain('\n');
    expect(err).not.toContain('Injected');
    expect(err).toContain(`"${'a'.repeat(64)}"`);
  });

  it('handles malformed non-array stored crs_plugins safely in resolveEffectiveWaf and hostWafDifferences', () => {
    const global = { enabled: true, mode: 'On' as const, load_owasp_crs: true, custom_directives: '' };
    for (const bad of [123, {}, 'nextcloud', ['../evil']]) {
      expect(() =>
        resolveEffectiveWaf(
          { ...global, crs_plugins: bad as never },
          { enabled: true, waf_mode: 'merge', crs_plugins: bad as never }
        )
      ).not.toThrow();
      expect(
        resolveEffectiveWaf(
          { ...global, crs_plugins: bad as never },
          { enabled: true, waf_mode: 'merge', crs_plugins: bad as never }
        )?.crs_plugins
      ).toBeUndefined();
      expect(hostWafDifferences(global, { enabled: true, crs_plugins: bad as never })).toEqual([]);
    }
  });
});
