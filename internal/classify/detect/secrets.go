package detect

import (
	"encoding/base64"
	"encoding/json"
	"hash/crc32"
	"math"
	"regexp"
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
)

func secretDetectors() []*detector {
	return []*detector{privateKeyDetector(), providerTokenDetector(), jwtDetector(), connectionStringDetector(), passwordHashDetector(), assignedSecretDetector(), gcpDetector(), azureDetector()}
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
	l := strings.ToLower(strings.Trim(v, "\"'` "))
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
func isSlackChar(b byte) bool { return isAlnum(b) || b == '-' }
func isUpperDigit(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= '2' && b <= '7'
}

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
	{prefix: "AKIA", class: "credential.aws_access_key", name: "AWS access key ID", exact: 16, charset: isUpperDigit, live: true},
	{prefix: "ASIA", class: "credential.aws_access_key", name: "AWS temporary access key ID", exact: 16, charset: isUpperDigit, live: true},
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
			if !p.live {
				e.neg("test_value", "test-mode key rather than a live key", wTestValue)
				e.setState(classify.StateTest)
			}
			if strings.HasSuffix(body, "EXAMPLE") || placeholderValue(body) {
				e.neg("test_value", "the value is a documented example or placeholder", wTestValue)
				e.setState(classify.StateTest)
			}
			c.fieldEv(e, p.class, false)
			c.ctxEv(e, p.class, f.start, f.end)
			c.testFieldEv(e)
			c.report(emit, p.class, f.start, f.end, e, 0)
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
				e.neg("test_value", "the segments look like placeholders", wTestValue)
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
				e.neg("test_value", "documented example secret key", wTestValue)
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
				e.neg("test_value", "the body contains placeholder text", wTestValue)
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
					e.neg("test_value", "the claims match the public jwt.io sample token", wTestValue)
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
				ev.neg("test_value", "the password is a placeholder or template reference", wTestValue)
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
					ev.neg("test_value", "the password is a placeholder or template reference", wTestValue)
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

// valueAfter reads an assigned value after a label: separators, an optional
// quote, then the value up to the closing quote or the next space.
func valueAfter(t string, p int) (int, int, bool) {
	start := p
	for p < len(t) && p-start < 16 && (t[p] == ' ' || t[p] == '\t') {
		p++
	}
	if p >= len(t) || t[p] != ':' && t[p] != '=' {
		// "password is x", "password: x" and JSON style "password": "x"
		if p+1 < len(t) && t[p] == '"' && (t[p+1] == ':' || t[p+1] == '=') {
			p++
		} else if strings.HasPrefix(t[p:], "is ") || strings.HasPrefix(t[p:], "ist ") {
			p += strings.IndexByte(t[p:], ' ')
		} else if p+2 < len(t) && t[p] == '\'' && t[p+1] == ':' {
			p++
		} else {
			return 0, 0, false
		}
	}
	if p < len(t) && t[p] == ':' || p < len(t) && t[p] == '=' {
		p++
		if p < len(t) && (t[p] == '=' || t[p] == '>') {
			p++
		}
	}
	for p < len(t) && (t[p] == ' ' || t[p] == '\t') {
		p++
	}
	if p >= len(t) {
		return 0, 0, false
	}
	var vs, ve int
	if t[p] == '"' || t[p] == '\'' || t[p] == '`' {
		q := t[p]
		vs = p + 1
		ve = vs
		for ve < len(t) && ve-vs < 256 && t[ve] != q && t[ve] != '\n' {
			ve++
		}
		if ve >= len(t) || t[ve] != q {
			return 0, 0, false
		}
	} else {
		vs = p
		ve = vs
		for ve < len(t) && ve-vs < 256 && t[ve] > ' ' && t[ve] != ',' && t[ve] != ';' && t[ve] != '"' && t[ve] != '\'' && t[ve] != ')' && t[ve] != '}' && t[ve] != ']' {
			ve++
		}
	}
	if ve <= vs {
		return 0, 0, false
	}
	return vs, ve, true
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
		handle := func(class string, vs, ve int, adjacent bool) {
			v := t[vs:ve]
			if len(v) < 3 || len(v) > 256 || looksLikeCall(v) {
				return
			}
			e := newEv(-2.4)
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, vs, ve)
			if !e.labelled {
				return
			}
			if adjacent {
				e.pos("context_term", "the key name directly precedes the value", wLabelAdjacent)
			}
			if placeholderValue(v) {
				e.neg("test_value", "the value is a placeholder, template reference or common default", wTestValue)
				e.setState(classify.StateTest)
				c.report(emit, class, vs, ve, e, 0)
				return
			}
			h := shannon(v)
			cls := charClasses(v)
			if class == "credential.password" {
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
			c.report(emit, class, vs, ve, e, 0)
		}
		if c.isRecordValue() {
			for _, class := range []string{"credential.password", "credential.generic_secret"} {
				if h, ok := c.field.get(class); ok && h.strong {
					a, b := c.trimmed()
					if a < b {
						handle(class, a, b, false)
					}
					return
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
				if vs, ve, ok := valueAfter(t, p); ok {
					handle(class, vs, ve, true)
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
			lo, hi := max(0, h.Start-2048), min(len(t), h.End+8192)
			win := t[lo:hi]
			if !strings.Contains(win, "\"private_key\"") || !strings.Contains(win, "client_email") {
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
				e.neg("test_value", "placeholder text in the key file", wTestValue)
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
		if strings.Contains(t, "8Q~") {
			from := 0
			for {
				k := strings.Index(t[from:], "8Q~")
				if k < 0 {
					break
				}
				p := from + k
				from = p + 3
				s := p - 3
				if s < 0 {
					continue
				}
				e := p + 3
				for e < len(t) && e-p < 40 && (isAlnum(t[e]) || t[e] == '_' || t[e] == '~' || t[e] == '.' || t[e] == '-') {
					e++
				}
				if e-s < 37 || e-s > 44 || s > 0 && isAlnum(t[s-1]) {
					continue
				}
				ev := newEv(-1.5)
				ev.tokenFormat = true
				ev.pos("format", "Entra client secret layout with the 8Q~ marker", 3.5)
				c.ctxEv(ev, class, s, e)
				if shannon(t[s:e]) < 3.3 {
					ev.neg("entropy", "the value is not random-looking", 3.0)
				}
				c.report(emit, class, s, e, ev, 0)
			}
		}
	})
}
