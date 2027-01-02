package tools

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/jcchavezs/mergefs"
	mergefsio "github.com/jcchavezs/mergefs/io"
)

var bundledCRSPlugins = []string{
	"nextcloud",
	"wordpress",
	"drupal",
	"phpmyadmin",
	"dokuwiki",
	"phpbb",
}

func buildCRSPluginWAF(t *testing.T, selected []string) coraza.WAF {
	t.Helper()
	rootFS := mergefs.Merge(coreruleset.FS, corazaconf.FS, mergefsio.OSFS)
	var parts []string
	parts = append(parts, "Include @coraza.conf-recommended", "Include @crs-setup.conf.example")
	for _, name := range selected {
		dir := filepath.Join("crs-plugins", name)
		parts = append(parts, fmt.Sprintf("Include %s/%s-rule-exclusions-config.conf", dir, name))
		parts = append(parts, fmt.Sprintf("Include %s/%s-rule-exclusions-before.conf", dir, name))
	}
	parts = append(parts, "Include @owasp_crs/*.conf")
	for _, name := range selected {
		after := filepath.Join("crs-plugins", name, name+"-rule-exclusions-after.conf")
		if _, err := os.Stat(after); err == nil {
			parts = append(parts, "Include "+after)
		}
	}
	parts = append(parts, "SecRuleEngine On")

	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(rootFS).WithDirectives(strings.Join(parts, "\n")))
	if err != nil {
		t.Fatalf("failed to load WAF with plugins %v: %v", selected, err)
	}
	return waf
}

func TestBundledCRSPluginsLoad(t *testing.T) {
	for _, name := range bundledCRSPlugins {
		t.Run(name, func(t *testing.T) {
			buildCRSPluginWAF(t, []string{name})
		})
	}
	t.Run("all_together", func(t *testing.T) {
		buildCRSPluginWAF(t, bundledCRSPlugins)
	})
}

func runProbeTransaction(t *testing.T, waf coraza.WAF, method, uri string) bool {
	t.Helper()
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("192.0.2.10", 12345, "198.51.100.1", 443)
	tx.ProcessURI(uri, method, "HTTP/1.1")
	tx.AddRequestHeader("Host", "cloud.example.com")
	tx.AddRequestHeader("User-Agent", "TestClient/1.0")
	if it := tx.ProcessRequestHeaders(); it != nil {
		return true
	}
	if it, err := tx.ProcessRequestBody(); err != nil {
		t.Fatalf("ProcessRequestBody error: %v", err)
	} else if it != nil {
		return true
	}
	return false
}

func TestNextcloudCRSPluginBehavior(t *testing.T) {
	without := buildCRSPluginWAF(t, nil)
	if !runProbeTransaction(t, without, "PROPFIND", "/remote.php/dav/files/alice/") {
		t.Fatal("expected PROPFIND to be interrupted by CRS without nextcloud plugin")
	}

	withNextcloud := buildCRSPluginWAF(t, []string{"nextcloud"})
	if runProbeTransaction(t, withNextcloud, "PROPFIND", "/remote.php/dav/files/alice/") {
		t.Fatal("expected PROPFIND to be allowed with nextcloud plugin loaded")
	}
	if !runProbeTransaction(t, withNextcloud, "GET", "/?id=1'%20UNION%20SELECT%201,2,3--") {
		t.Fatal("expected SQL injection to remain interrupted with nextcloud plugin loaded")
	}
}

func TestBundledCRSPluginsSecurityInvariants(t *testing.T) {
	forbidden := []struct {
		name string
		re   *regexp.Regexp
	}{
		{"include", regexp.MustCompile(`(?i)^\s*Include\b`)},
		{"sec_rule_engine", regexp.MustCompile(`(?i)^\s*SecRuleEngine\b`)},
		{"sec_audit_engine", regexp.MustCompile(`(?i)^\s*SecAuditEngine\b`)},
		{"sec_rule_remove", regexp.MustCompile(`(?i)^\s*SecRuleRemoveBy(?:Id|Tag|Msg)\b`)},
		{"ctl_engine_or_body", regexp.MustCompile(`(?i)ctl\s*:\s*['"]?(?:ruleEngine|auditEngine|requestBodyAccess)\b`)},
		{"setenv", regexp.MustCompile(`(?i)\bsetenv\s*:`)},
		{"file_or_net_operator", regexp.MustCompile(`(?i)@(?:inspectFile|pmFromFile|pmf|ipMatchFromFile|ipMatchF|geoLookup|rbl|validateSchema)\b`)},
	}

	var checked int
	err := filepath.WalkDir("crs-plugins", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Ext(path) != ".conf" {
			return nil
		}
		checked++
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			for _, rule := range forbidden {
				if rule.re.MatchString(line) {
					t.Errorf("%s:%d matched forbidden %s: %s", path, i+1, rule.name, trimmed)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("failed walking crs-plugins: %v", err)
	}
	if checked == 0 {
		t.Fatal("expected to check bundled .conf files under crs-plugins")
	}
}

func TestPhpmyadminAfterConfWithExcludedRulesAndLogAction(t *testing.T) {
	rootFS := mergefs.Merge(coreruleset.FS, corazaconf.FS, mergefsio.OSFS)
	parts := []string{
		"Include @coraza.conf-recommended",
		"Include @crs-setup.conf.example",
		"Include crs-plugins/phpmyadmin/phpmyadmin-rule-exclusions-config.conf",
		"Include crs-plugins/phpmyadmin/phpmyadmin-rule-exclusions-before.conf",
		"Include @owasp_crs/*.conf",
		"Include crs-plugins/phpmyadmin/phpmyadmin-rule-exclusions-after.conf",
		`SecRuleUpdateActionById 949110 "pass,log"`,
		"SecRuleRemoveById 942200 942340 942100",
		"SecRuleEngine On",
	}
	if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(rootFS).WithDirectives(strings.Join(parts, "\n"))); err != nil {
		t.Fatalf("failed to load WAF with phpmyadmin after.conf, log action, and excluded rules: %v", err)
	}
}
