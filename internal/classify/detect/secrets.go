package detect

import (
	"encoding/base64"
	"encoding/json"
	"hash/crc32"
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/classify"
)

func secretDetectors() []*detector {
	return []*detector{tokenRefDetector(), privateKeyDetector(), providerTokenDetector(), jwtDetector(), connectionStringDetector(), passwordHashDetector(), assignedSecretDetector(), commandSecretDetector(), gcpDetector(), azureDetector()}
}

func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	var cnt [256]int
	for i := 0; i < len(s); i++ {
		cnt[s[i]]++
	}
	h := 0.0
	n := float64(len(s))
	for _, c := range cnt {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// placeholderValue recognises values that stand for a secret rather than being
// one: template syntax, angle-bracket names, runs of x or *, and the usual
// documentation words.
func placeholderValue(v string) bool {
	l := strings.ToLower(strings.Trim(v, "\"'` .,;:"))
	if l == "" {
		return true
	}
	switch {
	case strings.HasPrefix(l, "${"), strings.HasPrefix(l, "{{"), strings.HasPrefix(l, "<"), strings.HasPrefix(l, "$("), strings.HasPrefix(l, "%("), strings.HasPrefix(l, "%s"), strings.HasPrefix(l, "[["), strings.HasPrefix(l, "$"+"{"):
		return true
	}
	if strings.Contains(l, "process.env") || strings.Contains(l, "os.environ") || strings.Contains(l, "getenv") || strings.Contains(l, "env(") || strings.Contains(l, "secrets.") {
		return true
	}
	switch l {
	case "changeme", "change_me", "change-me", "password", "passwd", "pass", "secret", "your_password", "yourpassword", "your-password", "your_secret", "your_api_key", "your-api-key", "none", "null", "nil", "true", "false", "empty", "undefined", "redacted", "hidden", "example", "sample", "test", "testing", "dummy", "placeholder", "todo", "tbd", "n/a", "na", "admin", "root", "default", "12345", "123456", "1234567", "12345678", "123456789", "password1", "qwerty", "letmein", "foobar", "foo", "bar", "token", "apikey", "api_key", "xxxx", "xxxxxx", "********", "******", "unknown", "secret123", "mypassword", "my_password", "mysecret", "yoursecrethere":
		return true
	}
	trimmed := strings.Trim(l, "x*#.-_ ")
	if trimmed == "" {
		return true
	}
	for _, w := range []string{"your_", "your-", "<your", "example", "placeholder", "insert", "xxxx", "replace", "redacted", "changeme", "dummy", "fake"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

type provider struct {
	prefix  string
	class   string
	name    string
	min     int // body length after the prefix
	max     int
	exact   int
	charset func(b byte) bool
	live    bool // false marks test-mode keys
	cksum   func(body string) bool
}

func isB62(b byte) bool { return isAlnum(b) }
func isB64URL(b byte) bool {
	return isAlnum(b) || b == '_' || b == '-'
}
func isSlackChar(b byte) bool  { return isAlnum(b) || b == '-' }
func isUpperAlnum(b byte) bool { return b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' }

const base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// githubChecksum verifies the CRC32 that GitHub appends (six base62
// characters) to the 30 random characters of its current token format.
func githubChecksum(body string) bool {
	if len(body) != 36 {
		return false
	}
	crc := crc32.ChecksumIEEE([]byte(body[:30]))
	var out [6]byte
	for i := 5; i >= 0; i-- {
		out[i] = base62Alphabet[crc%62]
		crc /= 62
	}
	return string(out[:]) == body[30:]
}

var providers = []provider{
	{prefix: "AKIA", class: "credential.aws_access_key", name: "AWS access key ID", exact: 16, charset: isUpperAlnum, live: true},
	{prefix: "ASIA", class: "credential.aws_access_key", name: "AWS temporary access key ID", exact: 16, charset: isUpperAlnum, live: true},
	{prefix: "ghp_", class: "credential.github_token", name: "GitHub personal access token", exact: 36, charset: isB62, live: true, cksum: githubChecksum},
	{prefix: "gho_", class: "credential.github_token", name: "GitHub OAuth token", exact: 36, charset: isB62, live: true, cksum: githubChecksum},
	{prefix: "ghu_", class: "credential.github_token", name: "GitHub user-to-server token", exact: 36, charset: isB62, live: true, cksum: githubChecksum},
	{prefix: "ghs_", class: "credential.github_token", name: "GitHub server-to-server token", exact: 36, charset: isB62, live: true, cksum: githubChecksum},
	{prefix: "ghr_", class: "credential.github_token", name: "GitHub refresh token", exact: 36, charset: isB62, live: true, cksum: githubChecksum},
	{prefix: "github_pat_", class: "credential.github_token", name: "GitHub fine-grained token", exact: 82, charset: isB64URL, live: true},
	{prefix: "glpat-", class: "credential.gitlab_token", name: "GitLab personal access token", min: 20, max: 60, charset: isB64URL, live: true},
	{prefix: "glptt-", class: "credential.gitlab_token", name: "GitLab pipeline trigger token", min: 20, max: 60, charset: isB64URL, live: true},
	{prefix: "glrt-", class: "credential.gitlab_token", name: "GitLab runner token", min: 20, max: 60, charset: isB64URL, live: true},
	{prefix: "gldt-", class: "credential.gitlab_token", name: "GitLab deploy token", min: 20, max: 60, charset: isB64URL, live: true},
	{prefix: "glsoat-", class: "credential.gitlab_token", name: "GitLab SCIM token", min: 20, max: 60, charset: isB64URL, live: true},
	{prefix: "xoxb-", class: "credential.slack_token", name: "Slack bot token", min: 24, max: 120, charset: isSlackChar, live: true},
	{prefix: "xoxp-", class: "credential.slack_token", name: "Slack user token", min: 24, max: 120, charset: isSlackChar, live: true},
	{prefix: "xoxa-", class: "credential.slack_token", name: "Slack app token", min: 24, max: 120, charset: isSlackChar, live: true},
	{prefix: "xoxr-", class: "credential.slack_token", name: "Slack refresh token", min: 24, max: 120, charset: isSlackChar, live: true},
	{prefix: "xoxs-", class: "credential.slack_token", name: "Slack session token", min: 24, max: 120, charset: isSlackChar, live: true},
	{prefix: "xoxe-", class: "credential.slack_token", name: "Slack configuration token", min: 24, max: 200, charset: isSlackChar, live: true},
	{prefix: "xapp-", class: "credential.slack_token", name: "Slack app-level token", min: 24, max: 200, charset: isSlackChar, live: true},
	{prefix: "sk_live_", class: "credential.stripe_key", name: "Stripe live secret key", min: 24, max: 99, charset: isB62, live: true},
	{prefix: "rk_live_", class: "credential.stripe_key", name: "Stripe live restricted key", min: 24, max: 99, charset: isB62, live: true},
	{prefix: "sk_test_", class: "credential.stripe_key", name: "Stripe test secret key", min: 24, max: 99, charset: isB62},
	{prefix: "rk_test_", class: "credential.stripe_key", name: "Stripe test restricted key", min: 24, max: 99, charset: isB62},
	{prefix: "whsec_", class: "credential.stripe_key", name: "Stripe webhook signing secret", min: 32, max: 80, charset: isB62, live: true},
	{prefix: "sk-ant-", class: "credential.ai_api_key", name: "Anthropic API key", min: 80, max: 200, charset: isB64URL, live: true},
	{prefix: "sk-proj-", class: "credential.ai_api_key", name: "OpenAI project API key", min: 48, max: 220, charset: isB64URL, live: true},
	{prefix: "sk-", class: "credential.ai_api_key", name: "OpenAI-style API key", min: 32, max: 80, charset: isB62, live: true},
	{prefix: "gsk_", class: "credential.ai_api_key", name: "Groq API key", exact: 52, charset: isB62, live: true},
	{prefix: "hf_", class: "credential.ai_api_key", name: "Hugging Face token", min: 34, max: 40, charset: isB62, live: true},
	{prefix: "r8_", class: "credential.ai_api_key", name: "Replicate API token", min: 37, max: 40, charset: isB62, live: true},
	{prefix: "pplx-", class: "credential.ai_api_key", name: "Perplexity API key", min: 40, max: 64, charset: isB62, live: true},
	{prefix: "xai-", class: "credential.ai_api_key", name: "xAI API key", min: 70, max: 100, charset: isB62, live: true},
	{prefix: "nvapi-", class: "credential.ai_api_key", name: "NVIDIA API key", min: 60, max: 90, charset: isB64URL, live: true},
	{prefix: "AIza", class: "credential.generic_secret", name: "Google API key", exact: 35, charset: isB64URL, live: true},
	{prefix: "SG.", class: "credential.generic_secret", name: "SendGrid API key", min: 60, max: 80, charset: func(b byte) bool { return isB64URL(b) || b == '.' }, live: true},
}

func providerTokenDetector() *detector {
	classes := []string{"credential.aws_access_key", "credential.github_token", "credential.gitlab_token", "credential.slack_token", "credential.stripe_key", "credential.ai_api_key", "credential.generic_secret"}
	byPrefix := map[string][]provider{}
	for _, p := range providers {
		byPrefix[p.prefix] = append(byPrefix[p.prefix], p)
	}
	return newDetector("credential.tokens/prefix", "pattern", "Provider access tokens", "Tokens with a provider's fixed prefix, length and character set, such as AWS, GitHub, GitLab, Slack, Stripe and AI provider keys.", 420, classes, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		done := map[int]bool{}
		type found struct {
			p          provider
			start, end int
		}
		var best = map[int]found{}
		for _, setName := range []string{"pfx.akia", "pfx.ghp", "pfx.glpat", "pfx.slack", "pfx.stripe", "pfx.ai", "pfx.sendgrid"} {
			for _, h := range c.hitsOf(setName) {
				for _, p := range byPrefix[t[h.Start:h.End]] {
					bs := h.End
					be := bs
					limit := p.max
					if p.exact > 0 {
						limit = p.exact
					}
					for be < len(t) && be-bs < limit+1 && p.charset(t[be]) {
						be++
					}
					n := be - bs
					if p.exact > 0 && n != p.exact || p.exact == 0 && (n < p.min || n > p.max) {
						continue
					}
					if be < len(t) && (isAlnum(t[be]) || t[be] == '_' || t[be] == '-' && p.exact > 0) {
						continue
					}
					if old, ok := best[h.Start]; !ok || len(p.prefix) > len(old.p.prefix) {
						best[h.Start] = found{p, h.Start, be}
					}
				}
			}
		}
		for _, f := range orderedFound(best) {
			if done[f.start] {
				continue
			}
			done[f.start] = true
			p := f.p
			body := t[f.start+len(p.prefix) : f.end]
			e := newEv(priorHighEntropyFormat - 0.5)
			e.tokenFormat = true
			e.pos("format", p.name+" prefix, length and character set match", 3.5)
			h := shannon(body)
			switch {
			case h >= 4.0 || p.exact > 0 && h >= 3.6:
				e.pos("entropy", "the body is random-looking", 1.0)
			case h < 2.8 && len(body) >= 20:
				e.neg("entropy", "the body repeats characters, which suggests a placeholder", 3.0)
				e.setState(classify.StateTest)
			}
			if p.cksum != nil && p.cksum(body) {
				e.pos("checksum", "the embedded CRC32 checksum verifies", 4.0)
				e.checked = true
			}
			class := p.class
			if !p.live {
				// A test-mode key opens a sandbox account; it is not the live
				// payment processor key the class describes.
				continue
			}
			if strings.HasSuffix(body, "EXAMPLE") || placeholderValue(body) {
				e.test("test_value", "the value is a documented example or placeholder")
				e.setState(classify.StateTest)
			}
			c.fieldEv(e, class, false)
			c.ctxEv(e, class, f.start, f.end)
			c.testFieldEv(e)
			c.report(emit, class, f.start, f.end, e, 0)
		}
		// Slack incoming webhooks.
		for _, h := range c.hitsOf("pfx.slack") {
			if t[h.Start:h.End] != "https://hooks.slack.com/" {
				continue
			}
			end := h.End
			for end < len(t) && end-h.End < 120 && (isAlnum(t[end]) || t[end] == '/') {
				end++
			}
			path := t[h.End:end]
			parts := strings.Split(path, "/")
			if len(parts) != 4 || parts[0] != "services" || len(parts[1]) < 8 || len(parts[2]) < 8 || len(parts[3]) < 20 {
				continue
			}
			e := newEv(priorHighEntropyFormat)
			e.tokenFormat = true
			e.pos("format", "Slack incoming webhook URL with team, channel and secret segments", 4.0)
			if placeholderValue(parts[3]) || strings.Contains(strings.ToLower(path), "xxxx") {
				e.test("test_value", "the segments look like placeholders")
				e.setState(classify.StateTest)
			}
			c.testFieldEv(e)
			c.report(emit, "credential.slack_token", h.Start, end, e, 0)
		}
		// AWS secret access keys next to a label.
		for _, h := range c.hitsOf("ctx:credential.aws_access_key") {
			p := h.End
			for p < len(t) && p-h.End < 6 && (t[p] == ' ' || t[p] == ':' || t[p] == '=' || t[p] == '"' || t[p] == '\'') {
				p++
			}
			q := p
			for q < len(t) && q-p < 41 && (isAlnum(t[q]) || t[q] == '/' || t[q] == '+') {
				q++
			}
			if q-p != 40 || q < len(t) && (isAlnum(t[q]) || t[q] == '/' || t[q] == '+' || t[q] == '=') {
				continue
			}
			lbl := c.s.Lower[max(0, h.Start-2):h.End]
			if !strings.Contains(lbl, "secret") && !strings.Contains(c.s.Lower[max(0, h.Start-14):h.End], "secret") {
				continue
			}
			e := newEv(-1.0)
			e.tokenFormat = true
			e.pos("format", "40 characters from the base64 alphabet after an AWS secret key label", 2.0)
			c.ctxEv(e, "credential.aws_access_key", p, q)
			if shannon(t[p:q]) < 3.5 {
				e.neg("entropy", "the value is not random-looking", 2.0)
			}
			if strings.HasSuffix(t[p:q], "EXAMPLEKEY") {
				e.test("test_value", "documented example secret key")
				e.setState(classify.StateTest)
			}
			c.report(emit, "credential.aws_access_key", p, q, e, 0)
		}
	})
}

func orderedFound[T any](m map[int]T) []T {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	out := make([]T, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

func privateKeyDetector() *detector {
	class := "credential.private_key"
	return newDetector(class+"/armor", "structure", "Private key", "PEM, OpenSSH, PGP and PuTTY private key blocks.", 0, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		for _, h := range c.hitsOf("pfx.pem") {
			if t[h.Start:h.End] != "-----BEGIN " {
				continue
			}
			ls := h.Start
			if pre := t[max(0, h.Start-24):h.Start]; strings.Contains(pre, "private_key") {
				continue // part of a service account key file, reported as such
			}
			le := strings.Index(t[h.End:], "-----")
			if le < 0 || le > 60 {
				continue
			}
			label := t[h.End : h.End+le]
			if !strings.HasSuffix(label, "PRIVATE KEY") && label != "PGP PRIVATE KEY BLOCK" {
				continue
			}
			hdrEnd := h.End + le + 5
			end := len(t)
			endMarker := "-----END " + label + "-----"
			bodyEnd := len(t)
			if k := strings.Index(t[hdrEnd:], endMarker); k >= 0 {
				bodyEnd = hdrEnd + k
				end = bodyEnd + len(endMarker)
			}
			body := t[hdrEnd:bodyEnd]
			e := newEv(-1.0)
			e.tokenFormat = true
			e.pos("format", "armored private key header", 4.0)
			compact := 0
			for i := 0; i < len(body); i++ {
				if isAlnum(body[i]) || body[i] == '+' || body[i] == '/' || body[i] == '=' {
					compact++
				}
			}
			switch {
			case compact >= 64:
				e.pos("structure", "the block holds a long base64 body", 2.0)
			case compact < 16:
				e.neg("structure", "the block has little or no key material, which suggests documentation", 3.0)
				e.setState(classify.StateTest)
			}
			if strings.Contains(body, "...") || strings.Contains(strings.ToLower(body), "xxxx") || strings.Contains(strings.ToLower(body), "example") {
				e.test("test_value", "the body contains placeholder text")
				e.setState(classify.StateTest)
			}
			if bodyEnd == len(t) {
				e.neg("structure", "no matching END line (truncated block)", 0.5)
			}
			if strings.Contains(strings.ToUpper(label), "ENCRYPTED") || strings.Contains(body, "ENCRYPTED") {
				e.pos("structure", "the key is passphrase-protected", 0.0)
			}
			c.testFieldEv(e)
			c.report(emit, class, ls, end, e, 0)
		}
		for _, h := range c.hitsOf("pfx.putty") {
			rest := t[h.Start:min(len(t), h.Start+4096)]
			if !strings.Contains(rest, "Private-Lines:") {
				continue
			}
			end := h.Start + len(rest)
			if k := strings.Index(rest, "Private-MAC:"); k >= 0 {
				end = h.Start + k + 12
				for end < len(t) && t[end] != '\n' {
					end++
				}
			}
			e := newEv(-1.0)
			e.tokenFormat = true
			e.pos("format", "PuTTY private key file header with private lines", 5.0)
			c.testFieldEv(e)
			c.report(emit, class, h.Start, end, e, 0)
		}
		for _, h := range c.hitsOf("pfx.ssh") {
			// openssh-key-v1 appears inside the base64 body only after decoding; the
			// armored form is covered above, so this prefix marks a raw binary key
			// pasted as text.
			_ = h
		}
	})
}

var jwtRe = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`)

func b64urlJSON(s string) (map[string]any, bool) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return nil, false
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

func jwtDetector() *detector {
	class := "credential.jwt"
	return newDetector(class+"/structure", "structure", "JSON Web Token", "Three dot-separated base64url parts whose header and payload decode to JSON objects.", 0, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		for _, h := range c.hitsOf("pfx.jwt") {
			if h.Start > 0 && (isB64URL(t[h.Start-1]) || t[h.Start-1] == '.') {
				continue
			}
			loc := jwtRe.FindStringIndex(t[h.Start:])
			if loc == nil {
				continue
			}
			end := h.Start + loc[1]
			if end < len(t) && (isB64URL(t[end]) || t[end] == '.') {
				continue
			}
			parts := strings.Split(t[h.Start:end], ".")
			if len(parts) != 3 {
				continue
			}
			hdr, ok := b64urlJSON(parts[0])
			if !ok {
				continue
			}
			alg, _ := hdr["alg"].(string)
			if alg == "" {
				continue
			}
			e := newEv(-1.5)
			e.tokenFormat = true
			e.pos("structure", "header decodes to a JSON object with an algorithm", 3.0)
			payload, pok := b64urlJSON(parts[1])
			if pok {
				e.pos("structure", "payload decodes to a JSON object", 2.0)
			} else {
				e.neg("structure", "payload does not decode to a JSON object", 2.0)
			}
			switch {
			case len(parts[2]) >= 20:
				e.pos("structure", "a signature part is present", 1.5)
			case strings.EqualFold(alg, "none") || parts[2] == "":
				e.neg("structure", "the token is unsigned", 2.0)
			}
			if payload != nil {
				if n, _ := payload["name"].(string); n == "John Doe" || payload["sub"] == "1234567890" {
					e.test("test_value", "the claims match the public jwt.io sample token")
					e.setState(classify.StateTest)
				}
			}
			c.fieldEv(e, class, false)
			c.testFieldEv(e)
			c.report(emit, class, h.Start, end, e, 0)
		}
	})
}

var connSchemes = toSet("postgres", "postgresql", "mysql", "mariadb", "mongodb", "mongodb+srv", "redis", "rediss", "amqp", "amqps", "mssql", "sqlserver", "oracle", "cockroachdb", "clickhouse", "ftp", "ftps", "sftp", "smtp", "smtps", "ldap", "ldaps", "http", "https", "ssh", "git", "kafka", "nats", "mqtt", "mqtts", "couchdb", "cassandra", "neo4j", "bolt", "memcached", "s3", "jdbc")

var adoRe = regexp.MustCompile(`(?i)\b(?:password|pwd)\s*=\s*([^;"'\s][^;"'\n]{0,127}|"[^"\n]{1,128}"|'[^'\n]{1,128}')`)

func connectionStringDetector() *detector {
	class := "credential.connection_string"
	return newDetector(class+"/userinfo", "pattern", "Connection string with a password", "A URL with user and password in its authority, or a key=value connection string with a Password or Pwd entry.", 1100, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		for _, h := range c.hitsOf("pfx.conn") {
			// scheme before "://"
			s := h.Start
			for s > 0 && h.Start-s < 32 && (isAlnum(t[s-1]) || t[s-1] == '+' || t[s-1] == '.' || t[s-1] == '-' || t[s-1] == ':') {
				s--
			}
			scheme := strings.ToLower(t[s:h.Start])
			if k := strings.LastIndexByte(scheme, ':'); k >= 0 {
				scheme = scheme[k+1:]
			}
			if !connSchemes[scheme] && !strings.HasPrefix(strings.ToLower(t[s:h.Start]), "jdbc:") {
				continue
			}
			auth := h.End
			e := auth
			for e < len(t) && e-auth < 1024 && t[e] > ' ' && t[e] != '"' && t[e] != '\'' && t[e] != '<' && t[e] != '>' && t[e] != '`' && t[e] != ')' && t[e] != ']' {
				e++
			}
			rest := t[auth:e]
			at := strings.LastIndexByte(rest[:indexOr(rest, '/', len(rest))], '@')
			if at < 0 {
				continue
			}
			userinfo := rest[:at]
			user, pass, ok := strings.Cut(userinfo, ":")
			if !ok || pass == "" || user == "" {
				continue
			}
			ev := newEv(-0.5)
			ev.tokenFormat = true
			ev.pos("structure", "URL authority carries a user and a password", 3.5)
			if placeholderValue(pass) || strings.ContainsAny(pass, "{}<>$") && (strings.HasPrefix(pass, "{") || strings.HasPrefix(pass, "$") || strings.HasPrefix(pass, "<")) {
				ev.test("test_value", "the password is a placeholder or template reference")
				ev.setState(classify.StateTest)
			}
			c.fieldEv(ev, class, false)
			c.testFieldEv(ev)
			c.report(emit, class, s, e, ev, 0)
		}
		if c.hasHits() && (c.near(ctxSet(class), 0, 0) || len(t) < 4096 || strings.Contains(c.s.Lower, "password=") || strings.Contains(c.s.Lower, "pwd=")) {
			if !strings.Contains(c.s.Lower, "password") && !strings.Contains(c.s.Lower, "pwd") {
				return
			}
			for _, m := range adoRe.FindAllStringSubmatchIndex(t, 16) {
				pass := strings.Trim(t[m[2]:m[3]], "\"'")
				ls, le := c.lineOf(m[0])
				seg := t[ls:le]
				if !strings.Contains(strings.ToLower(seg), "server=") && !strings.Contains(strings.ToLower(seg), "data source=") && !strings.Contains(strings.ToLower(seg), "host=") && !strings.Contains(strings.ToLower(seg), "user id=") && !strings.Contains(strings.ToLower(seg), "uid=") && !strings.Contains(strings.ToLower(seg), "user=") {
					continue
				}
				ev := newEv(-0.8)
				ev.tokenFormat = true
				ev.pos("structure", "key=value connection string with a Password entry beside server and user entries", 3.2)
				if placeholderValue(pass) {
					ev.test("test_value", "the password is a placeholder or template reference")
					ev.setState(classify.StateTest)
				}
				c.testFieldEv(ev)
				a, b := ls, le
				if b-a > 1024 {
					a, b = max(ls, m[0]-512), min(le, m[1]+512)
				}
				c.report(emit, class, a, b, ev, 0)
			}
		}
	})
}

func indexOr(s string, b byte, def int) int {
	if i := strings.IndexByte(s, b); i >= 0 {
		return i
	}
	return def
}

var hashRes = []struct {
	prefix string
	name   string
	re     *regexp.Regexp
}{
	{"$2", "bcrypt hash", regexp.MustCompile(`^\$2[abxy]\$[0-9]{2}\$[./A-Za-z0-9]{53}`)},
	{"$argon2", "Argon2 hash", regexp.MustCompile(`^\$argon2(?:id|i|d)\$v=[0-9]+\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/]{8,}\$[A-Za-z0-9+/]{16,}`)},
	{"$6$", "SHA-512 crypt hash", regexp.MustCompile(`^\$6\$(?:rounds=[0-9]+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}`)},
	{"$5$", "SHA-256 crypt hash", regexp.MustCompile(`^\$5\$(?:rounds=[0-9]+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}`)},
	{"$1$", "MD5 crypt hash", regexp.MustCompile(`^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}`)},
	{"$apr1$", "Apache MD5 hash", regexp.MustCompile(`^\$apr1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}`)},
	{"$y$", "yescrypt hash", regexp.MustCompile(`^\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{1,64}\$[./A-Za-z0-9]{43}`)},
	{"$7$", "scrypt crypt hash", regexp.MustCompile(`^\$7\$[./A-Za-z0-9]{8,}\$[./A-Za-z0-9]{43}`)},
	{"$scrypt$", "scrypt hash", regexp.MustCompile(`^\$scrypt\$[^$\s]+\$[A-Za-z0-9+/=]{8,}\$[A-Za-z0-9+/=]{16,}`)},
	{"$pbkdf2", "PBKDF2 hash", regexp.MustCompile(`^\$pbkdf2-?[a-z0-9]*\$[0-9]+\$[./A-Za-z0-9+=]{8,}\$[./A-Za-z0-9+=]{16,}`)},
	{"pbkdf2_sha256$", "Django PBKDF2 hash", regexp.MustCompile(`^pbkdf2_sha(?:256|1)\$[0-9]+\$[A-Za-z0-9+/=_-]{4,}\$[A-Za-z0-9+/=]{20,}`)},
	{"{SSHA}", "salted SHA-1 hash", regexp.MustCompile(`^\{SSHA\}[A-Za-z0-9+/=]{28,}`)},
	{"{SHA}", "SHA-1 hash", regexp.MustCompile(`^\{SHA\}[A-Za-z0-9+/=]{28}`)},
}

func passwordHashDetector() *detector {
	class := "credential.password"
	return newDetector(class+"/hash", "pattern", "Password hash", "Password hashes in modular crypt, Argon2, bcrypt and similar formats.", 400, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		seen := map[int]bool{}
		for _, setName := range []string{"pfx.bcrypt", "pfx.hash"} {
			for _, h := range c.hitsOf(setName) {
				if seen[h.Start] || h.Start > 0 && isB64URL(t[h.Start-1]) {
					continue
				}
				win := t[h.Start:min(len(t), h.Start+400)]
				for _, hr := range hashRes {
					if !strings.HasPrefix(win, hr.prefix) {
						continue
					}
					loc := hr.re.FindStringIndex(win)
					if loc == nil {
						continue
					}
					end := h.Start + loc[1]
					if end < len(t) && (isB64URL(t[end]) || t[end] == '$') {
						continue
					}
					seen[h.Start] = true
					e := newEv(-0.5)
					e.tokenFormat = true
					e.pos("format", hr.name+" layout with salt and digest of the expected length", 4.0)
					c.fieldEv(e, class, true)
					c.testFieldEv(e)
					c.report(emit, class, h.Start, end, e, 0)
					break
				}
			}
		}
	})
}

// valueAfter reads a value that follows a label: separators and filler words
// ("is", "est", "=", a full-width colon), an optional quote, then the value up
// to the closing quote or the next delimiter.
func valueAfter(t string, p int) (vs, ve int, explicit, ok bool) {
	start := p
	for p < len(t) && p-start < 40 {
		ch := t[p]
		switch {
		case ch == ' ' || ch == '\t' || ch == ':' || ch == '=' || ch == '>':
			if ch != ' ' && ch != '\t' {
				explicit = true
			}
			p++
			continue
		case ch == '"' || ch == '\'':
			// A quote that closes the key ("password": ...) is skipped; one that
			// opens the value ends the skipping.
			q := p + 1
			for q < len(t) && t[q] == ' ' {
				q++
			}
			if q < len(t) && (t[q] == ':' || t[q] == '=') && p > start-1 && p == start {
				p++
				continue
			}
		case ch >= 0x80:
			r, w := utf8.DecodeRuneInString(t[p:])
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) || r == 'は' || r == 'が' || r == '为' || r == '是' {
				if r != '「' && r != '『' && r != '“' {
					p += w
					continue
				}
			}
		}
		if w := fillerWordAt(strings.ToLower(t[p:min(len(t), p+8)]), 0); w > 0 {
			p += w
			explicit = true
			continue
		}
		break
	}
	if p >= len(t) {
		return 0, 0, false, false
	}
	opener := t[p]
	closer := byte(0)
	switch {
	case opener == '"' || opener == '\'' || opener == '`':
		closer = opener
	case strings.HasPrefix(t[p:], "「"):
		a, b, ok := quotedUntil(t, p+3, "」")
		return a, b, true, ok
	case strings.HasPrefix(t[p:], "“"):
		a, b, ok := quotedUntil(t, p+3, "”")
		return a, b, true, ok
	}
	if closer != 0 {
		vs = p + 1
		ve = vs
		for ve < len(t) && ve-vs < 256 && t[ve] != closer && t[ve] != '\n' {
			ve++
		}
		if ve >= len(t) || t[ve] != closer {
			return 0, 0, false, false
		}
		explicit = true
	} else {
		vs = p
		ve = vs
		for ve < len(t) && ve-vs < 256 && t[ve] > ' ' && t[ve] != ',' && t[ve] != ';' && t[ve] != '"' && t[ve] != '\'' && t[ve] != ')' && t[ve] != '}' && t[ve] != ']' && !strings.HasPrefix(t[ve:], "、") && !strings.HasPrefix(t[ve:], "，") && !strings.HasPrefix(t[ve:], "。") && !strings.HasPrefix(t[ve:], "」") {
			ve++
		}
		for ve > vs && (t[ve-1] == '.' || t[ve-1] == '!') && ve-vs > 1 {
			ve--
		}
	}
	if ve <= vs {
		return 0, 0, false, false
	}
	return vs, ve, explicit, true
}

func quotedUntil(t string, vs int, closer string) (int, int, bool) {
	k := strings.Index(t[vs:min(len(t), vs+256)], closer)
	if k <= 0 {
		return 0, 0, false
	}
	return vs, vs + k, true
}

func charClasses(v string) int {
	var lo, up, dg, sy bool
	for i := 0; i < len(v); i++ {
		switch b := v[i]; {
		case b >= 'a' && b <= 'z':
			lo = true
		case b >= 'A' && b <= 'Z':
			up = true
		case b >= '0' && b <= '9':
			dg = true
		default:
			sy = true
		}
	}
	n := 0
	for _, x := range []bool{lo, up, dg, sy} {
		if x {
			n++
		}
	}
	return n
}

func looksLikeCall(v string) bool {
	return strings.ContainsAny(v, "()") && !strings.ContainsAny(v, " ") && strings.Contains(v, "(") && strings.HasSuffix(v, ")") || strings.HasPrefix(v, "get") && strings.Contains(v, "(")
}

func assignedSecretDetector() *detector {
	return newDetector("credential.assigned/entropy", "context", "Assigned passwords and secrets", "Values assigned to password-like or secret-like keys, judged by key name, value shape and entropy; placeholders are marked as test.", 256, []string{"credential.password", "credential.generic_secret"}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		handle := func(class string, vs, ve int, explicit bool) {
			v := t[vs:ve]
			if len(v) < 3 || len(v) > 256 || looksLikeCall(v) || hasProviderPrefix(v) || strings.HasPrefix(v, "http") {
				return
			}
			out := class
			if class == "credential.generic_secret" && len(v) == 40 && strings.ContainsAny(v, "/+") && shannon(v) >= 4.0 && isBase64Std(v) {
				// Forty characters of the standard base64 alphabet after a secret
				// label are an AWS secret access key.
				out = "credential.aws_access_key"
			}
			switch {
			case len(v) == 88 && strings.HasSuffix(v, "==") && isBase64Std(v):
				out = "credential.azure_secret" // a storage account key
			case len(v) >= 38 && len(v) <= 44 && strings.Contains(v, "Q~") && !strings.ContainsAny(v, " /+"):
				out = "credential.azure_secret" // an Entra client secret
			}
			e := newEv(-2.4)
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, vs, ve)
			if !e.labelled {
				return
			}
			// A machine secret is long and uniform. A value of up to nineteen
			// characters that mixes letters, digits and symbols, under a key that
			// only says "secret", is a password somebody chose.
			asPassword := class == "credential.password"
			if class == "credential.generic_secret" && out == class && len(v) >= 8 && len(v) < 20 && charClasses(v) >= 3 && !strings.ContainsAny(v, " ") && !placeholderValue(v) {
				asPassword, out = true, "credential.password" //nolint:gosec // a class name, not a credential
			}
			if !explicit && !bareSecretShape(class, v, charClasses(v), shannon(v)) {
				return // a bare word after a label needs a secret-looking shape
			}
			if placeholderValue(v) {
				e.test("test_value", "the value is a placeholder, template reference or common default")
				e.setState(classify.StateTest)
				c.report(emit, out, vs, ve, e, 0)
				return
			}
			h := shannon(v)
			cls := charClasses(v)
			if !explicit && !bareSecretShape(class, v, cls, h) {
				return // a bare word after a label needs a secret-looking shape
			}
			if class == "credential.password" && inConnectionString(t, vs) {
				return // Password= inside a connection string belongs to the string
			}
			if asPassword {
				switch {
				case len(v) >= 8 && cls >= 3:
					e.pos("value_shape", "mixes letters, digits and symbols", 1.5)
				case len(v) >= 6 && cls >= 2:
					e.pos("value_shape", "mixes character classes", 0.8)
				case len(v) < 6:
					e.neg("value_shape", "very short value", 1.0)
				}
				if strings.ContainsAny(v, " ") && len(strings.Fields(v)) > 4 {
					e.neg("value_shape", "reads like prose rather than a password", 2.0)
				}
				if strings.HasPrefix(v, "http") || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") {
					e.neg("value_shape", "looks like a URL or path", 2.0)
				}
			} else {
				switch {
				case len(v) >= 20 && h >= 4.0:
					e.pos("entropy", "high-entropy value", 2.2)
				case len(v) >= 16 && h >= 3.5:
					e.pos("entropy", "random-looking value", 1.4)
				case len(v) >= 12 && h >= 3.2 && cls >= 2:
					e.pos("entropy", "mixed random-looking value", 0.6)
				default:
					e.neg("entropy", "value is short or low in entropy for a secret", 2.0)
				}
				if len(v) >= 32 {
					e.pos("value_shape", "long value", 0.4)
				}
				if cls == 1 && strings.ToLower(v) == v && !isDigits(v) {
					e.neg("value_shape", "only lower-case letters, which suggests a word", 1.5)
				}
				if strings.Contains(v, " ") || strings.HasPrefix(v, "http") || strings.HasPrefix(v, "/") {
					e.neg("value_shape", "contains spaces or looks like a URL or path", 2.0)
				}
			}
			c.testFieldEv(e)
			c.report(emit, out, vs, ve, e, 0)
		}
		for _, class := range []string{"credential.password", "credential.generic_secret", "credential.aws_access_key", "credential.azure_secret"} {
			for _, v := range c.valueSpans(class) {
				if h, ok := v.f.get(class); ok && h.strong {
					handle(class, v.a, v.b, true)
				}
			}
		}
		if !c.hasHits() {
			return
		}
		for _, class := range []string{"credential.password", "credential.generic_secret"} {
			for _, h := range c.hitsOf(ctxSet(class)) {
				p := h.End
				// Key names may continue: password_hash, api_key_value.
				for p < len(t) && (isAlnum(t[p]) || t[p] == '_' || t[p] == '-') && p-h.End < 24 {
					p++
				}
				if p > h.End && h.Start > 0 && (isAlnum(t[h.Start-1])) {
					continue
				}
				if class == "credential.password" && strings.HasSuffix(strings.TrimRight(t[max(0, h.Start-3):h.Start], " "), ";") {
					continue // Password= inside a connection string belongs to the string
				}
				if vs, ve, explicit, ok := valueAfter(t, p); ok {
					handle(class, vs, ve, explicit)
				} else if class == "credential.generic_secret" && c.s.Lower[h.Start:h.End] == "bearer" {
					// "Authorization: Bearer <token>" has no assignment sign.
					q := h.End
					for q < len(t) && q-h.End < 3 && t[q] == ' ' {
						q++
					}
					e := q
					for e < len(t) && e-q < 256 && (isB64URL(t[e]) || t[e] == '.' || t[e] == '+' || t[e] == '/' || t[e] == '=') {
						e++
					}
					if e-q >= 16 && q > h.End {
						handle(class, q, e, true)
					}
				}
			}
		}
	})
}

func gcpDetector() *detector {
	class := "credential.gcp_service_account"
	return newDetector(class+"/json", "structure", "Google service account key", "A JSON key file with type service_account, a private key id and a PEM private key.", 0, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		for _, h := range c.hitsOf("pfx.gcp") {
			if !strings.Contains(t[h.Start:h.End], "service_account") {
				continue
			}
			lo, hi := max(0, h.Start-8192), min(len(t), h.End+8192)
			win := t[lo:hi]
			// The members appear quoted in the file itself and as "name: value"
			// lines when a parser took the file apart.
			if !strings.Contains(win, "\"private_key\"") && !strings.Contains(win, "private_key: ") || !strings.Contains(win, "client_email") {
				continue
			}
			start := h.Start
			if k := strings.LastIndexByte(t[lo:h.Start], '{'); k >= 0 {
				start = lo + k
			}
			end := hi
			if k := strings.Index(t[h.End:hi], "}"); k >= 0 {
				end = h.End + k + 1
			}
			e := newEv(-1.0)
			e.tokenFormat = true
			e.pos("structure", "service_account type with client_email and private_key members", 4.5)
			if strings.Contains(win, "BEGIN PRIVATE KEY") {
				e.pos("structure", "a PEM private key is embedded", 1.5)
			}
			if strings.Contains(win, "...") || strings.Contains(strings.ToLower(win), "your-project") || strings.Contains(strings.ToLower(win), "xxxx") {
				e.test("test_value", "placeholder text in the key file")
				e.setState(classify.StateTest)
			}
			c.testFieldEv(e)
			c.report(emit, class, start, end, e, 0)
			return
		}
	})
}

var sasSigRe = regexp.MustCompile(`sig=[A-Za-z0-9%+/]{43,100}`)

func azureDetector() *detector {
	class := "credential.azure_secret"
	return newDetector(class+"/format", "pattern", "Azure secret", "A storage AccountKey, a SAS token signature next to its parameters, or an Entra client secret.", 200, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		for _, h := range c.hitsOf("pfx.azure") {
			pat := t[h.Start:h.End]
			switch pat {
			case "AccountKey=":
				e := h.End
				for e < len(t) && e-h.End < 100 && (isAlnum(t[e]) || t[e] == '+' || t[e] == '/' || t[e] == '=') {
					e++
				}
				if e-h.End < 86 || e-h.End > 90 {
					continue
				}
				ev := newEv(-0.5)
				ev.tokenFormat = true
				ev.pos("format", "storage account key of the expected base64 length after AccountKey=", 4.0)
				if shannon(t[h.End:e]) < 3.8 {
					ev.neg("entropy", "the value is not random-looking", 3.0)
					ev.setState(classify.StateTest)
				}
				c.report(emit, class, h.Start, e, ev, 0)
			case "sig=":
				m := sasSigRe.FindStringIndex(t[h.Start:min(len(t), h.Start+130)])
				if m == nil || m[0] != 0 {
					continue
				}
				ls, le := c.lineOf(h.Start)
				line := t[ls:le]
				hasParam := strings.Contains(line, "se=") || strings.Contains(line, "sp=") || strings.Contains(line, "sr=")
				if !strings.Contains(line, "sv=") || !hasParam {
					continue
				}
				ev := newEv(-0.5)
				ev.tokenFormat = true
				ev.pos("format", "SAS signature next to version, expiry and permission parameters", 4.0)
				c.report(emit, class, h.Start, h.Start+m[1], ev, 0)
			}
		}
		// Storage account keys: 86 base64 characters and "==".
		for from := 0; from < len(t); {
			k := strings.Index(t[from:], "==")
			if k < 0 {
				break
			}
			p := from + k
			from = p + 2
			s := p - 86
			if s < 0 || s > 0 && (isAlnum(t[s-1]) || t[s-1] == '+' || t[s-1] == '/') || p+2 < len(t) && (isAlnum(t[p+2]) || t[p+2] == '=') {
				continue
			}
			if !isBase64Std(t[s:p]) || shannon(t[s:p]) < 4.5 {
				continue
			}
			ev := newEv(-1.5)
			ev.tokenFormat = true
			ev.pos("format", "88 base64 characters ending in ==, the layout of a storage account key", 3.2)
			c.ctxEv(ev, class, s, p+2)
			c.report(emit, class, s, p+2, ev, 0)
		}
		// Entra client secrets: three characters, a digit, "Q~" and 34 more.
		if strings.Contains(t, "Q~") {
			from := 0
			for {
				k := strings.Index(t[from:], "Q~")
				if k < 0 {
					break
				}
				p := from + k
				from = p + 2
				s := p - 4
				if s < 0 || !isDigit(t[p-1]) {
					continue
				}
				e := p + 2
				for e < len(t) && e-p < 40 && (isAlnum(t[e]) || t[e] == '_' || t[e] == '~' || t[e] == '.' || t[e] == '-') {
					e++
				}
				if e-s < 38 || e-s > 44 || s > 0 && isAlnum(t[s-1]) {
					continue
				}
				ev := newEv(-1.5)
				ev.tokenFormat = true
				ev.pos("format", "Entra client secret layout with the Q~ marker", 3.5)
				c.ctxEv(ev, class, s, e)
				if shannon(t[s:e]) < 3.3 {
					ev.neg("entropy", "the value is not random-looking", 3.0)
				}
				c.report(emit, class, s, e, ev, 0)
			}
		}
	})
}

func hasProviderPrefix(v string) bool {
	if strings.HasPrefix(v, "eyJ") && strings.Count(v, ".") == 2 || strings.HasPrefix(v, "sv=") || strings.Contains(v, "&sig=") {
		return true // an Azure SAS token, reported by its own detector
	}
	for _, p := range providers {
		if strings.HasPrefix(v, p.prefix) && len(v) >= len(p.prefix)+16 {
			return true
		}
	}
	return false
}

func isBase64Std(v string) bool {
	for i := 0; i < len(v); i++ {
		if !isAlnum(v[i]) && v[i] != '+' && v[i] != '/' && v[i] != '=' {
			return false
		}
	}
	return true
}

// bareSecretShape decides whether a value that follows a label with nothing
// but a space between them looks like a secret rather than a word.
func bareSecretShape(class, v string, classes int, entropy float64) bool {
	if strings.ContainsAny(v, " \t") {
		return false
	}
	inner := false
	for i := 1; i < len(v); i++ {
		if v[i] >= 'A' && v[i] <= 'Z' || v[i] >= '0' && v[i] <= '9' {
			inner = true
		}
	}
	if class == "credential.password" {
		return len(v) >= 8 && classes >= 3 || len(v) >= 10 && classes >= 2 && inner && entropy >= 3.0
	}
	return len(v) >= 24 && entropy >= 3.3 || len(v) >= 16 && entropy >= 3.8
}

// inConnectionString reports whether the value at vs follows "Password=" or
// "Pwd=" in a key=value;key=value connection string.
func inConnectionString(t string, vs int) bool {
	pre := strings.ToLower(t[max(0, vs-14):vs])
	for _, k := range []string{"password=", "pwd="} {
		if i := strings.LastIndex(pre, k); i >= 0 {
			before := strings.TrimRight(pre[:i], " ")
			return strings.HasSuffix(before, ";")
		}
	}
	return false
}

// commandSecretDetector finds secrets that are given as arguments on a command
// line, in a service command, in a URL or in an HTTP basic-auth pair, none of
// which has a "key = value" shape for the label detectors to read:
// "redis-server --requirepass VALUE", "mysql -p'VALUE'", "curl -u user:VALUE",
// "https://user:VALUE@host" and "https://TOKEN@host/1". The structure names the
// kind of argument; the value must still look like a secret.
func commandSecretDetector() *detector {
	return newDetector("credential.command/argument", "pattern", "Secret in a command line or URL", "A value passed to a password, secret or token option of a command, or carried in the user information of a URL.", 300, []string{"credential.password", "credential.generic_secret"}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		if len(t) < 8 {
			return
		}
		report := func(class string, vs, ve int, why string, w float64) {
			v := t[vs:ve]
			if len(v) < 6 || len(v) > 200 || looksLikeCall(v) || hasProviderPrefix(v) || strings.HasPrefix(v, "http") || strings.HasPrefix(v, "/") || strings.ContainsAny(v, " \t") {
				return
			}
			cls, h := charClasses(v), shannon(v)
			e := newEv(-2.6)
			e.labelled = true
			e.pos("structure", why, w)
			switch {
			case class == "credential.password" && len(v) >= 8 && cls >= 3, class != "credential.password" && len(v) >= 20 && h >= 3.8:
				e.pos("value_shape", "the value looks random", 1.6)
			case len(v) >= 8 && cls >= 2 && h >= 3.0:
				e.pos("value_shape", "the value mixes character classes", 0.8)
			case len(v) < 8 || cls < 2:
				e.neg("value_shape", "the value is short or plain", 1.5)
			}
			if placeholderValue(v) {
				e.test("test_value", "the value is a placeholder, template reference or common default")
				e.setState(classify.StateTest)
			}
			c.testFieldEv(e)
			c.report(emit, class, vs, ve, e, 0)
		}
		// Options.
		for i := 0; i+2 < len(t); i++ {
			if t[i] != '-' || i > 0 && t[i-1] != ' ' && t[i-1] != '\t' && t[i-1] != '"' && t[i-1] != '\'' && t[i-1] != '[' && t[i-1] != ',' {
				continue
			}
			j := i + 1
			dashes := 1
			if t[j] == '-' {
				j++
				dashes = 2
			}
			ns := j
			for j < len(t) && (isAlnum(t[j]) || t[j] == '-' || t[j] == '_') {
				j++
			}
			name := strings.ToLower(t[ns:j])
			if name == "" {
				continue
			}
			var class, why string
			switch {
			case dashes == 2 && optionIsSecret(name, "pass", "pwd"):
				class, why = "credential.password", "the option \"--"+name+"\" takes a password"
			case dashes == 2 && optionIsSecret(name, "secret", "token", "apikey", "api-key", "api_key", "auth-key", "access-key", "private-key"):
				class, why = "credential.generic_secret", "the option \"--"+name+"\" takes a secret"
			case dashes == 1 && name == "p" && j < len(t) && (t[j] == '\'' || t[j] == '"'):
				class, why = "credential.password", "the password is attached to the option -p in quotes"
			case dashes == 1 && (name == "u" || name == "user") && strings.Contains(c.s.Lower, "curl"):
				class, why = "credential.generic_secret", "the user:secret pair of a curl user option"
			default:
				continue
			}
			var vs, ve int
			if class == "credential.password" && dashes == 1 {
				q := t[j]
				vs = j + 1
				ve = strings.IndexByte(t[vs:], q)
				if ve < 0 {
					continue
				}
				ve += vs
			} else {
				p := j
				for p < len(t) && (t[p] == ' ' || t[p] == '=' || t[p] == '\t') && p-j < 3 {
					p++
				}
				if p == j || p >= len(t) {
					continue
				}
				if t[p] == '"' || t[p] == '\'' {
					q := t[p]
					vs = p + 1
					ve = strings.IndexByte(t[vs:], q)
					if ve < 0 {
						continue
					}
					ve += vs
				} else {
					vs, ve = p, p
					for ve < len(t) && t[ve] > ' ' && t[ve] != '"' && t[ve] != '\'' && t[ve] != ';' {
						ve++
					}
				}
				if strings.HasPrefix(t[vs:ve], "-") {
					continue // the next option, not a value
				}
			}
			if name == "u" || name == "user" {
				user, rest, ok := strings.Cut(t[vs:ve], ":")
				if !ok || user == "" {
					continue
				}
				vs += len(user) + 1
				_ = rest
			}
			report(class, vs, ve, why, 3.4)
			i = max(i, ve-1)
		}
		// User information of a URL.
		for from := 0; from < len(t); {
			k := strings.Index(t[from:], "://")
			if k < 0 {
				break
			}
			a := from + k + 3
			from = a
			e := a
			for e < len(t) && e-a < 300 && t[e] > ' ' && t[e] != '/' && t[e] != '"' && t[e] != '\'' && t[e] != '<' && t[e] != '>' && t[e] != '?' && t[e] != '#' {
				e++
			}
			at := strings.LastIndexByte(t[a:e], '@')
			if at <= 0 {
				continue
			}
			user, pass, hasPass := strings.Cut(t[a:a+at], ":")
			switch {
			case hasPass && user != "":
				sa := a + len(user) + 1
				if scheme := urlSchemeBefore(t, a-3); connSchemes[scheme] {
					continue // the connection string detector owns database URLs
				}
				report("credential.password", sa, a+at, "the user information of a URL carries a password", 3.2)
			case !hasPass && len(user) >= 20:
				report("credential.generic_secret", a, a+at, "a long random key stands alone in the user information of a URL", 3.0)
			}
			_ = pass
		}
	})
}

// optionIsSecret reports whether a long option name says that its value is
// secret: it contains one of the words and is not a switch that merely refers
// to a file, a prompt or an environment variable that holds the secret.
func optionIsSecret(name string, words ...string) bool {
	hit := false
	for _, w := range words {
		if strings.Contains(name, w) {
			hit = true
			break
		}
	}
	if !hit {
		return false
	}
	for _, suffix := range []string{"-file", "-stdin", "-prompt", "-env", "-from", "-path", "-length", "-policy", "-expiry", "-ttl", "-type", "-name", "-store", "-id", "-url", "-less", "less"} {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	return !strings.HasPrefix(name, "no-") && !strings.HasPrefix(name, "ask-") && !strings.HasPrefix(name, "use-")
}

// urlSchemeBefore returns the lower-case scheme that ends at end.
func urlSchemeBefore(t string, end int) string {
	s := end
	for s > 0 && end-s < 24 && (isAlnum(t[s-1]) || t[s-1] == '+' || t[s-1] == '.' || t[s-1] == '-') {
		s--
	}
	return strings.ToLower(t[s:end])
}
