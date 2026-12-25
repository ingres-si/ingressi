// Package wafaudit registers a Caddy app module (waf_audit_redaction) and
// overrides Coraza's built-in "json" audit log formatter so sensitive headers,
// query parameters, and matched rule values are redacted before hitting disk.
package wafaudit

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/logging"
	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"go.uber.org/zap/buffer"
	"go.uber.org/zap/zapcore"
)

const redactedValue = "REDACTED"

// corazaLogDataCap matches Coraza's 280-byte truncation limit on rule msg and logdata.
const corazaLogDataCap = 280

// builtInHeaders are always redacted regardless of user configuration.
var builtInHeaders = []string{
	"authorization",
	"proxy-authorization",
	"cookie",
	"set-cookie",
	"payment-signature",
	"x-payment",
}

// defaultHeaders and defaultQueryParams match src/lib/log-redaction.ts and are
// active until Caddy provisions apps.waf_audit_redaction.
var defaultHeaders = []string{
	"private-token",
	"job-token",
	"runner-token",
	"x-api-key",
	"x-csrf-token",
	"x-xsrf-token",
}

var defaultQueryParams = []string{
	"token",
	"access_token",
	"private_token",
	"api_key",
	"password",
}

type redactionRules struct {
	headers     map[string]struct{}
	queryParams map[string]struct{}
}

func buildRules(headers, queryParams []string) *redactionRules {
	h := make(map[string]struct{}, len(builtInHeaders)+len(headers))
	for _, name := range builtInHeaders {
		h[name] = struct{}{}
	}
	for _, name := range headers {
		trimmed := strings.ToLower(strings.TrimSpace(name))
		if trimmed != "" {
			h[trimmed] = struct{}{}
		}
	}
	q := make(map[string]struct{}, len(queryParams))
	for _, name := range queryParams {
		trimmed := strings.ToLower(strings.TrimSpace(name))
		if trimmed != "" {
			q[trimmed] = struct{}{}
		}
	}
	return &redactionRules{headers: h, queryParams: q}
}

var activeRules atomic.Pointer[redactionRules]

func init() {
	activeRules.Store(buildRules(defaultHeaders, defaultQueryParams))
	caddy.RegisterModule(App{})
	caddy.RegisterModule(WafRulesEncoder{})
	// Importing experimental/plugins ensures Coraza's internal/auditlog init()
	// has already registered the default "json" formatter before we replace it.
	plugins.RegisterAuditLogFormatter("json", redactingJSONFormatter{})
}

// App configures which HTTP headers and query parameters are redacted in
// Coraza JSON audit logs.
type App struct {
	Headers     []string `json:"headers,omitempty"`
	QueryParams []string `json:"query_params,omitempty"`
}

// CaddyModule returns the Caddy module information.
func (App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "waf_audit_redaction",
		New: func() caddy.Module { return new(App) },
	}
}

// Provision swaps the active redaction rules atomically for all WAF handlers.
func (a *App) Provision(_ caddy.Context) error {
	activeRules.Store(buildRules(a.Headers, a.QueryParams))
	return nil
}

// Start implements caddy.App.
func (*App) Start() error { return nil }

// Stop implements caddy.App.
func (*App) Stop() error { return nil }

// redactingJSONFormatter wraps Coraza's JSON marshaling so every field Coraza
// emits (including error_message, which plugintypes.AuditLogMessage does not
// expose via an interface method) is preserved while credential values are
// redacted before the line is written to disk.
type redactingJSONFormatter struct{}

func (redactingJSONFormatter) MIME() string {
	return "application/json; charset=utf-8"
}

func (redactingJSONFormatter) Format(al plugintypes.AuditLog) ([]byte, error) {
	raw, err := json.Marshal(al)
	if err != nil {
		return nil, err
	}

	rules := activeRules.Load()
	if rules == nil {
		return raw, nil
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // preserve exact 19-digit nanosecond unix_timestamp
	var entry map[string]any
	if err := dec.Decode(&entry); err != nil {
		return nil, err
	}

	redactAuditEntry(entry, rules)

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(entry); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func carriesCredentials(entry map[string]any, rules *redactionRules) bool {
	tx, ok := entry["transaction"].(map[string]any)
	if !ok {
		return false
	}
	for _, part := range []string{"request", "response"} {
		section, ok := tx[part].(map[string]any)
		if !ok {
			continue
		}
		headers, ok := section["headers"].(map[string]any)
		if !ok {
			continue
		}
		for name, val := range headers {
			if _, ok := rules.headers[strings.ToLower(name)]; !ok {
				continue
			}
			switch v := val.(type) {
			case []any:
				for _, item := range v {
					if s, ok := item.(string); ok && s != "" {
						return true
					}
				}
			case string:
				if v != "" {
					return true
				}
			}
		}
	}
	return false
}

func redactAuditEntry(entry map[string]any, rules *redactionRules) {
	if entry == nil {
		return
	}
	credentialed := carriesCredentials(entry, rules)
	if tx, ok := entry["transaction"].(map[string]any); ok {
		if req, ok := tx["request"].(map[string]any); ok {
			if uri, ok := req["uri"].(string); ok {
				req["uri"] = redactURI(uri, rules)
			}
			if headers, ok := req["headers"].(map[string]any); ok {
				redactHeaderMap(headers, rules)
			}
		}
		if resp, ok := tx["response"].(map[string]any); ok {
			if headers, ok := resp["headers"].(map[string]any); ok {
				redactHeaderMap(headers, rules)
			}
		}
	}
	if messages, ok := entry["messages"].([]any); ok {
		for _, item := range messages {
			msg, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if s, ok := msg["error_message"].(string); ok {
				msg["error_message"] = redactRuleMessage(s, rules, credentialed)
			}
			if s, ok := msg["message"].(string); ok {
				msg["message"] = redactRuleMessage(s, rules, credentialed)
			}
			if data, ok := msg["data"].(map[string]any); ok {
				if s, ok := data["msg"].(string); ok {
					data["msg"] = redactMatchedData(s, rules, credentialed, len(s) >= corazaLogDataCap)
				}
				if s, ok := data["data"].(string); ok {
					data["data"] = redactMatchedData(s, rules, credentialed, len(s) >= corazaLogDataCap)
				}
			}
		}
	}
}

func redactHeaderMap(headers map[string]any, rules *redactionRules) {
	for name, val := range headers {
		if _, ok := rules.headers[strings.ToLower(name)]; !ok {
			continue
		}
		switch v := val.(type) {
		case []any:
			redacted := make([]any, len(v))
			for i := range v {
				redacted[i] = redactedValue
			}
			headers[name] = redacted
		default:
			headers[name] = redactedValue
		}
	}
}

func redactRawQuery(rawQuery string, rules *redactionRules) string {
	if len(rules.queryParams) == 0 || rawQuery == "" {
		return rawQuery
	}
	parts := strings.Split(rawQuery, "&")
	changed := false
	for i, part := range parts {
		eq := strings.IndexByte(part, '=')
		if eq == -1 {
			continue
		}
		rawName := part[:eq]
		name := rawName
		if decoded, err := url.QueryUnescape(rawName); err == nil {
			name = decoded
		}
		if _, ok := rules.queryParams[strings.ToLower(name)]; ok {
			parts[i] = rawName + "=" + redactedValue
			changed = true
		}
	}
	if !changed {
		return rawQuery
	}
	return strings.Join(parts, "&")
}

func redactURI(uri string, rules *redactionRules) string {
	if len(rules.queryParams) == 0 {
		return uri
	}
	q := strings.IndexByte(uri, '?')
	if q == -1 {
		return uri
	}
	// Do not split on '#': raw '#' in an HTTP request-target stays part of the
	// query string on the wire (matching Caddy's QueryFilter and waf-log-parser.ts).
	return uri[:q+1] + redactRawQuery(uri[q+1:], rules)
}

func redactURIVariable(name, value string, rules *redactionRules) (string, bool) {
	switch strings.ToLower(name) {
	case "query_string":
		return redactRawQuery(value, rules), true
	case "request_uri", "request_uri_raw":
		return redactURI(value, rules), true
	case "request_line":
		q := strings.IndexByte(value, '?')
		if q == -1 {
			return value, true
		}
		rest := value[q+1:]
		if sp := strings.IndexByte(rest, ' '); sp != -1 {
			return value[:q+1] + redactRawQuery(rest[:sp], rules) + rest[sp:], true
		}
		return redactURI(value, rules), true
	default:
		return "", false
	}
}

func isCredentialVariable(name string, rules *redactionRules) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "request_cookies:") {
		return true
	}
	for _, prefix := range []string{"request_headers:", "response_headers:"} {
		if strings.HasPrefix(lower, prefix) {
			_, ok := rules.headers[strings.TrimPrefix(lower, prefix)]
			return ok
		}
	}
	for _, prefix := range []string{"args:", "args_get:", "args_post:"} {
		if strings.HasPrefix(lower, prefix) {
			_, ok := rules.queryParams[strings.TrimPrefix(lower, prefix)]
			return ok
		}
	}
	return false
}

func isCredentialVariablePrefix(text string, rules *redactionRules) bool {
	lower := strings.ToLower(text)
	if len("request_cookies:") > len(lower) && strings.HasPrefix("request_cookies:", lower) {
		return true
	}
	for _, prefix := range []string{"request_headers:", "response_headers:"} {
		for name := range rules.headers {
			full := prefix + name
			if len(full) > len(lower) && strings.HasPrefix(full, lower) {
				return true
			}
		}
	}
	return false
}

func isArgsVariablePrefix(text string) bool {
	lower := strings.ToLower(text)
	for _, prefix := range []string{"args:", "args_get:", "args_post:"} {
		if strings.HasPrefix(lower, prefix) || strings.HasPrefix(prefix, lower) {
			return true
		}
	}
	return false
}

func goQuotedByteLength(quoted string) int {
	bytes := 0
	for i := 0; i < len(quoted); {
		if quoted[i] == '\\' && i+1 < len(quoted) {
			kind := quoted[i+1]
			switch {
			case kind == 'x':
				bytes += 1
				i += 4
			case kind == 'u':
				if i+6 <= len(quoted) {
					if v, err := strconv.ParseInt(quoted[i+2:i+6], 16, 32); err == nil {
						bytes += utf8.RuneLen(rune(v))
					} else {
						bytes += 1
					}
				} else {
					bytes += 1
				}
				i += 6
			case kind == 'U':
				if i+10 <= len(quoted) {
					if v, err := strconv.ParseInt(quoted[i+2:i+10], 16, 32); err == nil {
						if l := utf8.RuneLen(rune(v)); l > 0 {
							bytes += l
						} else {
							bytes += 1
						}
					} else {
						bytes += 1
					}
				} else {
					bytes += 1
				}
				i += 10
			case kind >= '0' && kind <= '7':
				bytes += 1
				i += 4
			default:
				bytes += 1
				i += 2
			}
			continue
		}
		_, size := utf8.DecodeRuneInString(quoted[i:])
		bytes += size
		i += size
	}
	return bytes
}

const (
	matchedDataPrefix   = "Matched Data: "
	matchedHeaderPrefix = "Matched Data: Header "
	foundWithinToken    = " found within "
)

var (
	ruleMessageFieldRe = regexp.MustCompile(`\[([A-Za-z0-9_]+) "((?:[^"\\]|\\.)*)"\]`)
	msgOrDataFieldRe   = regexp.MustCompile(`^(?:msg|data)(?:_match_\d+)?$`)
	errorLogActionRe   = regexp.MustCompile(`^\s*Coraza: (?:Warning|[A-Za-z ]+ \(phase \d+\))\. `)
)

func redactMatchedData(text string, rules *redactionRules, credentialed, capped bool) string {
	if !strings.HasPrefix(text, matchedDataPrefix) {
		eq := strings.IndexByte(text, '=')
		colon := strings.Index(text, ": ")
		sep := -1
		sepLen := 0
		if eq > 0 && (colon <= 0 || eq < colon) {
			sep, sepLen = eq, 1
		} else if colon > 0 {
			sep, sepLen = colon, 2
		}
		if sep == -1 {
			return text
		}
		name := text[:sep]
		valStart := sep + sepLen
		if redacted, isURI := redactURIVariable(name, text[valStart:], rules); isURI {
			return text[:valStart] + redacted
		}
		if !isCredentialVariable(name, rules) {
			return text
		}
		if sepLen == 1 {
			return name + "=" + redactedValue
		}
		return name + ": " + redactedValue
	}

	within := strings.Index(text[len(matchedDataPrefix):], foundWithinToken)
	if within == -1 {
		if strings.HasPrefix(text, matchedHeaderPrefix) {
			colon := strings.Index(text[len(matchedHeaderPrefix):], ": ")
			if colon != -1 {
				name := text[len(matchedHeaderPrefix) : len(matchedHeaderPrefix)+colon]
				if isCredentialVariable(name, rules) {
					return text[:len(matchedHeaderPrefix)+colon] + ": " + redactedValue
				}
			}
		}
		if credentialed && capped {
			return matchedDataPrefix + redactedValue
		}
		return text
	}

	within += len(matchedDataPrefix)
	after := text[within+len(foundWithinToken):]
	// Avoid mis-parsing if request data itself contained " found within ".
	if strings.Contains(after, foundWithinToken) {
		return text
	}
	colon := strings.Index(after, ": ")
	if colon != -1 {
		name := after[:colon]
		if redacted, isURI := redactURIVariable(name, after[colon+2:], rules); isURI {
			if redacted != after[colon+2:] {
				return matchedDataPrefix + redactedValue + foundWithinToken + name + ": " + redacted
			}
			return text
		}
		if !isCredentialVariable(name, rules) {
			return text
		}
		return matchedDataPrefix + redactedValue + foundWithinToken + name + ": " + redactedValue
	}

	credential := isCredentialVariable(after, rules) ||
		isCredentialVariable(strings.TrimSuffix(after, ":"), rules) ||
		(credentialed && isCredentialVariablePrefix(after, rules)) ||
		(capped && isArgsVariablePrefix(after))
	if !credential {
		return text
	}
	return matchedDataPrefix + redactedValue + foundWithinToken + after
}

func goQuoteInner(s string) string {
	q := strconv.Quote(s)
	return q[1 : len(q)-1]
}

func redactRuleMessage(message string, rules *redactionRules, credentialed bool) string {
	matches := ruleMessageFieldRe.FindAllStringSubmatchIndex(message, -1)
	if len(matches) == 0 {
		return redactBetweenSegment(message, rules, credentialed)
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		wholeStart, wholeEnd := m[0], m[1]
		name := message[m[2]:m[3]]
		value := message[m[4]:m[5]]

		out.WriteString(redactBetweenSegment(message[last:wholeStart], rules, credentialed))
		switch {
		case name == "uri":
			unquoted := value
			if u, err := strconv.Unquote(`"` + value + `"`); err == nil {
				unquoted = u
			}
			redacted := redactURI(unquoted, rules)
			if redacted == unquoted {
				out.WriteString(message[wholeStart:wholeEnd])
			} else {
				out.WriteString(`[uri "`)
				out.WriteString(goQuoteInner(redacted))
				out.WriteString(`"]`)
			}
		case msgOrDataFieldRe.MatchString(name):
			out.WriteString(`[`)
			out.WriteString(name)
			out.WriteString(` "`)
			out.WriteString(redactMatchedData(value, rules, credentialed, goQuotedByteLength(value) >= corazaLogDataCap))
			out.WriteString(`"]`)
		default:
			out.WriteString(message[wholeStart:wholeEnd])
		}
		last = wholeEnd
	}
	out.WriteString(redactBetweenSegment(message[last:], rules, credentialed))
	return out.String()
}

func redactBetweenSegment(segment string, rules *redactionRules, credentialed bool) string {
	action := errorLogActionRe.FindString(segment)
	rest := segment[len(action):]
	trimmed := strings.TrimRight(rest, " \t\r\n")
	trailing := rest[len(trimmed):]
	return action + redactMatchedData(trimmed, rules, credentialed, len(trimmed) >= corazaLogDataCap) + trailing
}

// WafRulesEncoder encodes http.handlers.waf logs as JSON while redacting both
// structured "uri" fields and matched credential values / URIs embedded inside
// Coraza's top-level Zap msg field (which Caddy's filter encoder cannot touch).
type WafRulesEncoder struct {
	zapcore.Encoder `json:"-"`
	logging.LogEncoderConfig
}

// CaddyModule returns the Caddy module information.
func (WafRulesEncoder) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "caddy.logging.encoders.waf_rules_redacted",
		New: func() caddy.Module { return new(WafRulesEncoder) },
	}
}

// Provision initializes the underlying JSON encoder.
func (e *WafRulesEncoder) Provision(_ caddy.Context) error {
	e.Encoder = zapcore.NewJSONEncoder(e.ZapcoreEncoderConfig())
	return nil
}

// Clone implements zapcore.Encoder.
func (e *WafRulesEncoder) Clone() zapcore.Encoder {
	return &WafRulesEncoder{
		Encoder:          e.Encoder.Clone(),
		LogEncoderConfig: e.LogEncoderConfig,
	}
}

// AddString redacts "uri" fields added via logger.With(...) or fields.
func (e *WafRulesEncoder) AddString(key, val string) {
	if key == "uri" {
		if rules := activeRules.Load(); rules != nil {
			val = redactURI(val, rules)
		}
	}
	e.Encoder.AddString(key, val)
}

// EncodeEntry redacts Coraza's error_log msg text and any top-level uri field.
func (e *WafRulesEncoder) EncodeEntry(ent zapcore.Entry, fields []zapcore.Field) (*buffer.Buffer, error) {
	if rules := activeRules.Load(); rules != nil {
		ent.Message = redactRuleMessage(ent.Message, rules, true)
		if len(fields) > 0 {
			copied := make([]zapcore.Field, len(fields))
			copy(copied, fields)
			for i := range copied {
				if copied[i].Key == "uri" && copied[i].Type == zapcore.StringType {
					copied[i].String = redactURI(copied[i].String, rules)
				}
			}
			fields = copied
		}
	}
	return e.Encoder.EncodeEntry(ent, fields)
}

var (
	_ caddy.Provisioner = (*App)(nil)
	_ caddy.App         = (*App)(nil)
	_ caddy.Provisioner = (*WafRulesEncoder)(nil)
	_ zapcore.Encoder   = (*WafRulesEncoder)(nil)
)
