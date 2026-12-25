package wafaudit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/corazawaf/coraza/v3"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func TestCaddyModuleStrictUnmarshal(t *testing.T) {
	info, err := caddy.GetModule("waf_audit_redaction")
	if err != nil {
		t.Fatalf("module not registered: %v", err)
	}
	cfg := `{"headers":["X-Custom-Token"],"query_params":["secret"]}`
	if err := caddy.StrictUnmarshalJSON([]byte(cfg), info.New()); err != nil {
		t.Fatalf("strict unmarshal failed: %v", err)
	}
}

func TestCorazaAuditLogRedaction(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "waf-audit.log")

	app := &App{
		Headers:     []string{"Private-Token", "X-Api-Key", "X-Custom-Secret"},
		QueryParams: []string{"token", "api_key"},
	}
	if err := app.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision: %v", err)
	}
	t.Cleanup(func() {
		activeRules.Store(buildRules(defaultHeaders, defaultQueryParams))
	})

	directives := strings.Join([]string{
		"SecRuleEngine On",
		"SecAuditEngine On",
		"SecAuditLog " + logPath,
		"SecAuditLogFileMode 0640",
		"SecAuditLogFormat JSON",
		"SecAuditLogParts ABHZ",
		`SecRule REQUEST_HEADERS:X-Custom-Secret "@contains secret-header-value" "id:1001,phase:1,pass,log,auditlog,msg:'Header hit',logdata:'Matched Data: %{MATCHED_VAR} found within %{MATCHED_VAR_NAME}: %{MATCHED_VAR}',severity:'WARNING'"`,
		`SecRule REQUEST_COOKIES:session "@contains secret-cookie-value" "id:1002,phase:1,pass,log,auditlog,msg:'Cookie hit',logdata:'Matched Data: %{MATCHED_VAR} found within %{MATCHED_VAR_NAME}: %{MATCHED_VAR}',severity:'WARNING'"`,
		`SecRule ARGS_GET:token "@contains secret-query-token" "id:1003,phase:1,pass,log,auditlog,msg:'Query hit',logdata:'Matched Data: %{MATCHED_VAR} found within %{MATCHED_VAR_NAME}: %{MATCHED_VAR}',severity:'WARNING'"`,
	}, "\n")

	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		t.Fatalf("NewWAF: %v", err)
	}

	tx := waf.NewTransaction()
	tx.ProcessConnection("1.2.3.4", 12345, "127.0.0.1", 8080)
	tx.ProcessURI("/api/items?token=secret-query-token&api_key=my-api-key&page=2", "GET", "HTTP/1.1")
	tx.AddRequestHeader("Host", "example.com")
	tx.AddRequestHeader("User-Agent", "ingressi-test/1.0")
	tx.AddRequestHeader("Authorization", "Bearer super-secret-jwt")
	tx.AddRequestHeader("Cookie", "session=secret-cookie-value")
	tx.AddRequestHeader("Private-Token", "glpat-secret")
	tx.AddRequestHeader("X-Api-Key", "ak-secret")
	tx.AddRequestHeader("X-Custom-Secret", "secret-header-value")
	tx.ProcessRequestHeaders()
	tx.ProcessLogging()
	if err := tx.Close(); err != nil {
		t.Fatalf("tx.Close: %v", err)
	}

	stat, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat audit log: %v", err)
	}
	if stat.Mode().Perm()&0o007 != 0 {
		t.Errorf("expected no world permissions on audit log, got %#o", stat.Mode().Perm())
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	line := strings.TrimSpace(string(raw))

	for _, secret := range []string{
		"super-secret-jwt",
		"secret-cookie-value",
		"glpat-secret",
		"ak-secret",
		"secret-header-value",
		"secret-query-token",
		"my-api-key",
	} {
		if strings.Contains(line, secret) {
			t.Errorf("audit log leaked secret %q in line:\n%s", secret, line)
		}
	}

	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	var parsed map[string]any
	if err := dec.Decode(&parsed); err != nil {
		t.Fatalf("decode audit log JSON: %v\nline: %s", err, line)
	}

	txObj := parsed["transaction"].(map[string]any)
	tsNum, ok := txObj["unix_timestamp"].(json.Number)
	if !ok || strings.ContainsAny(tsNum.String(), ".eE") {
		t.Errorf("expected exact integer unix_timestamp, got %#v", txObj["unix_timestamp"])
	}

	req := txObj["request"].(map[string]any)
	if got := req["uri"].(string); got != "/api/items?token=REDACTED&api_key=REDACTED&page=2" {
		t.Errorf("unexpected redacted uri: %q", got)
	}
	headers := req["headers"].(map[string]any)
	for _, redacted := range []string{"authorization", "cookie", "private-token", "x-api-key", "x-custom-secret"} {
		vals, ok := headers[redacted].([]any)
		if !ok || len(vals) != 1 || vals[0] != "REDACTED" {
			t.Errorf("expected header %q to be [\"REDACTED\"], got %#v", redacted, headers[redacted])
		}
	}
	if vals := headers["host"].([]any); vals[0] != "example.com" {
		t.Errorf("expected host header preserved, got %#v", vals)
	}
	if vals := headers["user-agent"].([]any); vals[0] != "ingressi-test/1.0" {
		t.Errorf("expected user-agent preserved, got %#v", vals)
	}

	msgs := parsed["messages"].([]any)
	if len(msgs) != 3 {
		t.Fatalf("expected 3 matched rule messages, got %d", len(msgs))
	}
	for _, m := range msgs {
		errMsg := m.(map[string]any)["error_message"].(string)
		if !strings.Contains(errMsg, `[uri "/api/items?token=REDACTED&api_key=REDACTED&page=2"]`) {
			t.Errorf("expected redacted [uri ...] in error_message, got: %s", errMsg)
		}
		if !strings.Contains(errMsg, `Matched Data: REDACTED found within `) {
			t.Errorf("expected redacted Matched Data in error_message, got: %s", errMsg)
		}
		if !strings.Contains(errMsg, `[severity "warning"]`) {
			t.Errorf("expected severity preserved in error_message, got: %s", errMsg)
		}
	}
}

func TestExplicitOptOutKeepsBuiltInHeadersRedacted(t *testing.T) {
	app := &App{
		Headers:     []string{},
		QueryParams: []string{},
	}
	if err := app.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision: %v", err)
	}
	t.Cleanup(func() {
		activeRules.Store(buildRules(defaultHeaders, defaultQueryParams))
	})

	rules := activeRules.Load()
	entry := map[string]any{
		"transaction": map[string]any{
			"request": map[string]any{
				"uri": "/search?token=keep-me",
				"headers": map[string]any{
					"authorization":       []any{"Bearer a"},
					"proxy-authorization": []any{"Basic b"},
					"cookie":              []any{"sid=c"},
					"set-cookie":          []any{"sid=d"},
					"payment-signature":   []any{"sig-e"},
					"x-payment":           []any{"pay-f"},
					"x-custom-token":      []any{"visible"},
				},
			},
		},
	}

	redactAuditEntry(entry, rules)
	req := entry["transaction"].(map[string]any)["request"].(map[string]any)
	if got := req["uri"].(string); got != "/search?token=keep-me" {
		t.Errorf("expected uri preserved when query_params is empty, got %q", got)
	}
	headers := req["headers"].(map[string]any)
	for _, name := range []string{"authorization", "proxy-authorization", "cookie", "set-cookie", "payment-signature", "x-payment"} {
		vals := headers[name].([]any)
		if vals[0] != "REDACTED" {
			t.Errorf("expected built-in header %q redacted, got %#v", name, vals)
		}
	}
	if vals := headers["x-custom-token"].([]any); vals[0] != "visible" {
		t.Errorf("expected custom header preserved on opt-out, got %#v", vals)
	}
}

func TestHardeningEdgeCases(t *testing.T) {
	rules := buildRules([]string{"Authorization", "X-Api-Key"}, []string{"token", "api_key"})

	// 1. Raw '#' in URI must not bypass query-parameter redaction.
	if got := redactURI("/path?a=1#frag&token=secret", rules); got != "/path?a=1#frag&token=REDACTED" {
		t.Errorf("raw # bypassed query redaction: %q", got)
	}

	// 2. Matched substring on REQUEST_URI / QUERY_STRING hits must be redacted too.
	uriMsg := `[data "Matched Data: token=mysecret found within REQUEST_URI: /api?token=mysecret&ok=1"]`
	gotURI := redactRuleMessage(uriMsg, rules, true)
	wantURI := `[data "Matched Data: REDACTED found within REQUEST_URI: /api?token=REDACTED&ok=1"]`
	if gotURI != wantURI {
		t.Errorf("URI matched substring leaked:\n got: %s\nwant: %s", gotURI, wantURI)
	}

	// Non-redacted query param hit on REQUEST_URI stays untouched.
	safeMsg := `[data "Matched Data: q=hello found within REQUEST_URI: /api?q=hello"]`
	if got := redactRuleMessage(safeMsg, rules, true); got != safeMsg {
		t.Errorf("safe URI message was unexpectedly altered: %s", got)
	}

	// 3. 280-byte capped excerpt with no " found within " on a credentialed transaction.
	longSecret := "Matched Data: " + strings.Repeat("S", corazaLogDataCap)
	if got := redactRuleMessage(`[data "`+longSecret+`"]`, rules, true); got != `[data "Matched Data: REDACTED"]` {
		t.Errorf("capped excerpt on credentialed tx leaked: %s", got)
	}

	// Same capped excerpt on a non-credentialed transaction is left alone.
	if got := redactRuleMessage(`[data "`+longSecret+`"]`, rules, false); got != `[data "`+longSecret+`"]` {
		t.Errorf("capped excerpt on non-credentialed tx unexpectedly altered: %s", got)
	}

	// 4. Cut-off variable prefixes when capped/credentialed.
	for _, tc := range []struct {
		name         string
		msg          string
		credentialed bool
		want         string
	}{
		{
			name:         "cookie prefix",
			msg:          `[data "Matched Data: ` + strings.Repeat("c", 260) + ` found within REQUEST_COOK"]`,
			credentialed: true,
			want:         `[data "Matched Data: REDACTED found within REQUEST_COOK"]`,
		},
		{
			name:         "header prefix",
			msg:          `[data "Matched Data: ` + strings.Repeat("h", 250) + ` found within REQUEST_HEADERS:Authoriz"]`,
			credentialed: true,
			want:         `[data "Matched Data: REDACTED found within REQUEST_HEADERS:Authoriz"]`,
		},
		{
			name:         "args prefix",
			msg:          `[data "Matched Data: ` + strings.Repeat("a", 265) + ` found within ARGS:tok"]`,
			credentialed: false,
			want:         `[data "Matched Data: REDACTED found within ARGS:tok"]`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := redactRuleMessage(tc.msg, rules, tc.credentialed); got != tc.want {
				t.Errorf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestWafRulesEncoderStrictUnmarshal(t *testing.T) {
	info, err := caddy.GetModule("caddy.logging.encoders.waf_rules_redacted")
	if err != nil {
		t.Fatalf("module not registered: %v", err)
	}
	if err := caddy.StrictUnmarshalJSON([]byte(`{}`), info.New()); err != nil {
		t.Fatalf("strict unmarshal failed: %v", err)
	}
}

func TestWafRulesEncoderRedactsMsgAndUri(t *testing.T) {
	app := &App{
		Headers:     []string{"X-Api-Key"},
		QueryParams: []string{"token"},
	}
	if err := app.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision: %v", err)
	}
	t.Cleanup(func() {
		activeRules.Store(buildRules(defaultHeaders, defaultQueryParams))
	})

	enc := &WafRulesEncoder{}
	if err := enc.Provision(caddy.Context{}); err != nil {
		t.Fatalf("encoder provision: %v", err)
	}

	// 1. "WAF rule violation detected" with structured uri field.
	buf1, err := enc.EncodeEntry(
		zapcore.Entry{Message: "WAF rule violation detected"},
		[]zapcore.Field{zap.String("uri", "/path?token=sec1&ok=2")},
	)
	if err != nil {
		t.Fatalf("EncodeEntry violation: %v", err)
	}
	defer buf1.Free()
	var line1 map[string]any
	if err := json.Unmarshal(buf1.Bytes(), &line1); err != nil {
		t.Fatalf("unmarshal line1: %v", err)
	}
	if got := line1["uri"].(string); got != "/path?token=REDACTED&ok=2" {
		t.Errorf("expected redacted uri, got %q", got)
	}

	// 2. Coraza mr.ErrorLog() line in ent.Message.
	rawMsg := `[client "1.2.3.4"] Coraza: Warning. Header attack [file "_inline_"] [line "7"] [id "941100"] [msg "XSS Attack Detected"] [data "Matched Data: secHdr found within REQUEST_HEADERS:X-Api-Key: secHdr"] [severity "CRITICAL"] [uri "/path?token=sec1&ok=2"] [unique_id "tx-123"]`
	buf2, err := enc.EncodeEntry(zapcore.Entry{Message: rawMsg}, nil)
	if err != nil {
		t.Fatalf("EncodeEntry error_log: %v", err)
	}
	defer buf2.Free()
	var line2 map[string]any
	if err := json.Unmarshal(buf2.Bytes(), &line2); err != nil {
		t.Fatalf("unmarshal line2: %v", err)
	}
	gotMsg := line2["msg"].(string)
	for _, secret := range []string{"secHdr", "sec1"} {
		if strings.Contains(gotMsg, secret) {
			t.Errorf("waf_rules_redacted leaked %q in msg: %s", secret, gotMsg)
		}
	}
	for _, keep := range []string{`[id "941100"]`, `[msg "XSS Attack Detected"]`, `[severity "CRITICAL"]`, `[unique_id "tx-123"]`, `token=REDACTED&ok=2`, `Matched Data: REDACTED found within REQUEST_HEADERS:X-Api-Key: REDACTED`} {
		if !strings.Contains(gotMsg, keep) {
			t.Errorf("expected %q preserved in msg: %s", keep, gotMsg)
		}
	}
}
