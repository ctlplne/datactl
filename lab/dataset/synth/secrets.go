package synth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"net/url"
	"strings"
)

// Every value here is assembled at run time from random characters. No
// secret-shaped literal exists in the repository, so repository secret
// scanners stay meaningful, and none of these values authenticates anywhere.

// PrivateKeyPEM returns a PEM block of random bytes. kind is for example
// "RSA PRIVATE" or "OPENSSH PRIVATE".
func PrivateKeyPEM(r *Rand, kind string) string {
	body := base64.StdEncoding.EncodeToString(r.Bytes(1190))
	var sb strings.Builder
	sb.WriteString("-----BEGIN " + kind + " KEY-----\n")
	for len(body) > 64 {
		sb.WriteString(body[:64] + "\n")
		body = body[64:]
	}
	sb.WriteString(body + "\n-----END " + kind + " KEY-----\n")
	return sb.String()
}

// AWSAccessKeyID returns a 20 character access key ID.
func AWSAccessKeyID(r *Rand) string { return "AK" + "IA" + r.Chars(16, UpperNum) }

// AWSSecretKey returns a 40 character secret access key.
func AWSSecretKey(r *Rand) string { return r.Chars(40, Base62+"/+") }

func base62(n uint32) string {
	out := make([]byte, 6)
	for i := 5; i >= 0; i-- {
		out[i] = Base62[n%62]
		n /= 62
	}
	return string(out)
}

// GitHubToken returns a token whose last six characters are the CRC32 of the
// first thirty random characters, as the real scheme does.
func GitHubToken(r *Rand, prefix string) string {
	body := r.Chars(30, Base62)
	return prefix + "_" + body + base62(crc32.ChecksumIEEE([]byte(body)))
}

// GitLabToken returns a personal access token.
func GitLabToken(r *Rand) string { return "glpat" + "-" + r.Chars(20, Base62+"_-") }

// SlackBotToken returns a bot token.
func SlackBotToken(r *Rand) string {
	return "xoxb-" + r.Digits(12) + "-" + r.Digits(13) + "-" + r.Chars(24, Base62)
}

// SlackWebhook returns an incoming webhook URL.
func SlackWebhook(r *Rand) string {
	return "https://hooks.slack.com/services/T" + r.Chars(10, UpperNum) + "/B" + r.Chars(10, UpperNum) + "/" + r.Chars(24, Base62)
}

// StripeKey returns a payment processor secret key; live selects the live form.
func StripeKey(r *Rand, live bool) string {
	mode := "test"
	if live {
		mode = "live"
	}
	return "sk_" + mode + "_" + r.Chars(24, Base62)
}

// AIKey returns an AI provider style API key.
func AIKey(r *Rand) string {
	if r.Chance(1, 2) {
		return "sk-ant-api03-" + r.Chars(93, Base62+"_-") + "AA"
	}
	return "sk-proj-" + r.Chars(48, Base62+"_-")
}

// AzureClientSecret returns an Entra application secret.
func AzureClientSecret(r *Rand) string {
	return r.Chars(3, Base62) + r.Digits(1) + "Q~" + r.Chars(34, Base62+"._~-")
}

// AzureStorageKey returns an 88 character storage account key.
func AzureStorageKey(r *Rand) string {
	return base64.StdEncoding.EncodeToString(r.Bytes(64))
}

// AzureSAS returns a shared access signature query string.
func AzureSAS(r *Rand) string {
	sig := base64.StdEncoding.EncodeToString(r.Bytes(32))
	return "sv=2022-11-02&ss=b&srt=co&sp=rl&se=2027-01-01T00%3A00%3A00Z&spr=https&sig=" + url.QueryEscape(sig)
}

// JWT returns an HS256 signed token with invented claims.
func JWT(r *Rand) string {
	enc := base64.RawURLEncoding
	h := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]any{"sub": "user-" + r.Digits(6), "iat": 1700000000 + r.Intn(50000000), "scope": "read"})
	p := enc.EncodeToString(claims)
	m := hmac.New(sha256.New, r.Bytes(32))
	m.Write([]byte(h + "." + p))
	return h + "." + p + "." + enc.EncodeToString(m.Sum(nil))
}

// GCPServiceAccount returns a service account key file as JSON.
func GCPServiceAccount(r *Rand, project string) string {
	acct := "svc-" + r.Chars(6, Lower)
	b, _ := json.MarshalIndent(map[string]string{ //nolint:gosec // every value is random and generated at run time
		"type":           "service_account",
		"project_id":     project,
		"private_key_id": r.Chars(40, Hex),
		"private_key":    PrivateKeyPEM(r, "PRIVATE"),
		"client_email":   fmt.Sprintf("%s@%s.iam.gserviceaccount.com", acct, project),
		"client_id":      r.Digits(21),
		"token_uri":      "https://oauth2.example/token",
	}, "", "  ")
	return string(b)
}

// Password returns a random password of n characters.
func Password(r *Rand, n int) string { return r.Chars(n, Base62+"!#%*+=?") }

// BcryptHash returns a string shaped like a bcrypt hash (not derived from any password).
func BcryptHash(r *Rand) string { return "$2b$12$" + r.Chars(53, "./"+Upper+Lower+Num) }

// ConnectionString returns a PostgreSQL URL that embeds a password.
func ConnectionString(r *Rand, host string) string {
	return "postgres://svc_" + r.Chars(5, Lower) + ":" + r.Chars(24, Base62) + "@" + host + ":5432/app?sslmode=require"
}

// GenericSecret returns a high entropy value for a secret-like variable.
func GenericSecret(r *Rand) string { return r.Chars(40, Base62) }
