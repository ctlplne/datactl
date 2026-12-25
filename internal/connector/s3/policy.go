package s3

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// level says which kind of resource an S3 action applies to.
type level int

const (
	levelBucket level = iota
	levelObject
	levelService
)

type actionInfo struct {
	lvl   level
	class string // read, list, write, delete or admin
}

// catalog lists the S3 actions the normaliser knows. Wildcards expand against
// it; an exact action that is not listed is classified by its verb with a
// note, and is never silently dropped.
//
// Metadata reads (ACLs, tags, configuration) map to "list": they reveal that
// and how data is stored but not its content. Changes to protection settings
// and permissions map to "admin".
var catalog = buildCatalog()

func buildCatalog() map[string]actionInfo {
	m := map[string]actionInfo{}
	add := func(l level, class string, names ...string) {
		for _, n := range names {
			m[strings.ToLower("s3:"+n)] = actionInfo{l, class}
		}
	}
	add(levelObject, "read", "GetObject", "GetObjectVersion", "GetObjectTorrent", "GetObjectVersionTorrent", "GetObjectVersionForReplication")
	add(levelObject, "list", "GetObjectAcl", "GetObjectVersionAcl", "GetObjectAttributes", "GetObjectVersionAttributes", "GetObjectTagging",
		"GetObjectVersionTagging", "GetObjectLegalHold", "GetObjectRetention", "ListMultipartUploadParts")
	add(levelObject, "write", "PutObject", "PutObjectTagging", "PutObjectVersionTagging", "AbortMultipartUpload", "RestoreObject",
		"ReplicateObject", "ReplicateTags", "InitiateReplication", "DeleteObjectTagging", "DeleteObjectVersionTagging")
	add(levelObject, "admin", "PutObjectAcl", "PutObjectVersionAcl", "PutObjectRetention", "PutObjectLegalHold", "BypassGovernanceRetention")
	add(levelObject, "delete", "DeleteObject", "DeleteObjectVersion", "ReplicateDelete")
	add(levelBucket, "list", "ListBucket", "ListBucketVersions", "ListBucketMultipartUploads", "GetBucketLocation", "GetBucketPolicy",
		"GetBucketAcl", "GetBucketVersioning", "GetBucketTagging", "GetBucketLogging", "GetBucketWebsite", "GetBucketCORS",
		"GetLifecycleConfiguration", "GetReplicationConfiguration", "GetEncryptionConfiguration", "GetBucketObjectLockConfiguration",
		"GetBucketPublicAccessBlock", "GetBucketPolicyStatus", "GetBucketOwnershipControls", "GetBucketNotification",
		"GetAccelerateConfiguration", "GetBucketRequestPayment", "GetAnalyticsConfiguration", "GetInventoryConfiguration",
		"GetMetricsConfiguration", "GetIntelligentTieringConfiguration")
	add(levelBucket, "admin", "PutBucketPolicy", "DeleteBucketPolicy", "PutBucketAcl", "PutBucketVersioning", "PutBucketTagging",
		"PutBucketLogging", "PutBucketWebsite", "DeleteBucketWebsite", "PutBucketCORS", "PutLifecycleConfiguration",
		"PutReplicationConfiguration", "PutEncryptionConfiguration", "PutBucketObjectLockConfiguration", "PutBucketPublicAccessBlock",
		"PutBucketOwnershipControls", "DeleteBucketOwnershipControls", "PutBucketNotification", "PutAccelerateConfiguration",
		"PutAnalyticsConfiguration", "PutInventoryConfiguration", "PutMetricsConfiguration", "PutIntelligentTieringConfiguration",
		"CreateBucket", "PutBucketRequestPayment")
	add(levelBucket, "delete", "DeleteBucket")
	add(levelService, "list", "ListAllMyBuckets")
	return m
}

// expandActions returns the normalised classes, the actions that matched and
// notes about actions that were classified by verb only. negate selects the
// complement, for NotAction.
func expandActions(patterns []string, negate bool, lvl level) (classes, notes []string) {
	set := map[string]bool{}
	seen := map[string]bool{}
	names := make([]string, 0, len(catalog))
	for n := range catalog {
		names = append(names, n)
	}
	sort.Strings(names)
	hit := func(n string) {
		if info := catalog[n]; info.lvl == lvl {
			set[info.class] = true
			seen[n] = true
		}
	}
	for _, p := range patterns {
		lp := strings.ToLower(p)
		if lp != "*" && !strings.HasPrefix(lp, "s3:") && !strings.HasPrefix(lp, "s3-object-lambda:") {
			continue // another service
		}
		if strings.HasPrefix(lp, "s3-object-lambda:") {
			continue
		}
		if !strings.ContainsAny(lp, "*?") {
			if _, ok := catalog[lp]; ok {
				hit(lp)
				continue
			}
			// Unknown exact action: classify by verb and say so.
			c := verbClass(strings.TrimPrefix(lp, "s3:"))
			set[c] = true
			notes = append(notes, "unlisted action "+p+" classified as "+c+" by its verb")
			continue
		}
		for _, n := range names {
			if globMatch(lp, n) {
				hit(n)
			}
		}
	}
	if negate {
		set = map[string]bool{}
		for _, n := range names {
			if !seen[n] && catalog[n].lvl == lvl {
				set[catalog[n].class] = true
			}
		}
	}
	for c := range set {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	return classes, notes
}

func verbClass(a string) string {
	switch {
	case strings.HasPrefix(a, "delete"):
		return "delete"
	case strings.HasPrefix(a, "get"), strings.HasPrefix(a, "list"), strings.HasPrefix(a, "describe"), strings.HasPrefix(a, "head"):
		return "list"
	case strings.HasPrefix(a, "put"), strings.HasPrefix(a, "create"), strings.HasPrefix(a, "update"), strings.HasPrefix(a, "replicate"):
		return "admin"
	}
	return "admin"
}

// globMatch matches * and ? against s, case-insensitively callers lower both.
func globMatch(pat, s string) bool {
	for len(pat) > 0 {
		switch pat[0] {
		case '*':
			for len(pat) > 0 && pat[0] == '*' {
				pat = pat[1:]
			}
			if pat == "" {
				return true
			}
			for i := 0; i <= len(s); i++ {
				if globMatch(pat, s[i:]) {
					return true
				}
			}
			return false
		case '?':
			if s == "" {
				return false
			}
		default:
			if s == "" || s[0] != pat[0] {
				return false
			}
		}
		pat, s = pat[1:], s[1:]
	}
	return s == ""
}

// policyDoc is the subset of the policy language that carries access facts.
type policyDoc struct {
	Version   string          `json:"Version"`
	Statement json.RawMessage `json:"Statement"`
}

type statement struct {
	Sid          string                                `json:"Sid"`
	Effect       string                                `json:"Effect"`
	Principal    json.RawMessage                       `json:"Principal"`
	NotPrincipal json.RawMessage                       `json:"NotPrincipal"`
	Action       json.RawMessage                       `json:"Action"`
	NotAction    json.RawMessage                       `json:"NotAction"`
	Resource     json.RawMessage                       `json:"Resource"`
	NotResource  json.RawMessage                       `json:"NotResource"`
	Condition    map[string]map[string]json.RawMessage `json:"Condition"`
}

func parsePolicy(text string) ([]statement, error) {
	var d policyDoc
	if err := json.Unmarshal([]byte(text), &d); err != nil {
		return nil, fmt.Errorf("policy is not valid JSON: %w", err)
	}
	if len(d.Statement) == 0 {
		return nil, errors.New("policy has no Statement")
	}
	var list []statement
	if d.Statement[0] == '[' {
		if err := json.Unmarshal(d.Statement, &list); err != nil {
			return nil, fmt.Errorf("policy Statement: %w", err)
		}
	} else {
		var one statement
		if err := json.Unmarshal(d.Statement, &one); err != nil {
			return nil, fmt.Errorf("policy Statement: %w", err)
		}
		list = []statement{one}
	}
	return list, nil
}

// strList reads a JSON string or array of strings.
func strList(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, err
		}
		return []string{s}, nil
	}
	var l []string
	if err := json.Unmarshal(raw, &l); err != nil {
		return nil, fmt.Errorf("expected a string or list of strings")
	}
	return l, nil
}

// principalRef is one principal named in a policy.
type principalRef struct {
	id, kind, name string
	attrs          map[string]string
}

func isDigits(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// policyPrincipals resolves the Principal element. "*" and {"AWS":"*"} both
// mean everyone including anonymous callers.
func policyPrincipals(raw json.RawMessage) ([]principalRef, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, err
		}
		if s != "*" {
			return nil, fmt.Errorf("unexpected principal %q", s)
		}
		return []principalRef{anonymousRef()}, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("principal: %w", err)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []principalRef
	for _, k := range keys {
		vals, err := strList(m[k])
		if err != nil {
			return nil, fmt.Errorf("principal %s: %w", k, err)
		}
		for _, v := range vals {
			switch k {
			case "AWS":
				out = append(out, awsPrincipal(v))
			case "Service":
				out = append(out, principalRef{id: "s3:service:" + v, kind: "service", name: v})
			case "Federated":
				out = append(out, principalRef{id: "s3:federated:" + v, kind: "external", name: v, attrs: map[string]string{"principal_type": "federated"}})
			case "CanonicalUser":
				out = append(out, principalRef{id: "s3:canonical:" + v, kind: "user", name: v, attrs: map[string]string{"canonical_id": v}})
			default:
				return nil, fmt.Errorf("principal type %q is not understood", k)
			}
		}
	}
	return out, nil
}

// withoutAccount lists the users and roles of an exception whose account is
// not in it. AWS evaluates the account of a caller as a principal of its own.
func withoutAccount(list []principalRef) []string {
	accounts := map[string]bool{}
	for _, p := range list {
		if p.attrs["principal_type"] == "aws_account" {
			accounts[p.attrs["account"]] = true
		}
	}
	var out []string
	for _, p := range list {
		if a := p.attrs["account"]; a != "" && !accounts[a] {
			out = append(out, p.name)
		}
	}
	return out
}

func anonymousRef() principalRef {
	return principalRef{id: "s3:anonymous", kind: "anonymous", name: "Anyone, including unauthenticated callers"}
}

func awsPrincipal(v string) principalRef {
	switch {
	case v == "*":
		return anonymousRef()
	case isDigits(v, 12):
		return principalRef{id: "s3:account:" + v, kind: "group", name: "AWS account " + v,
			attrs: map[string]string{"principal_type": "aws_account", "account": v}}
	case strings.HasPrefix(v, "arn:"):
		parts := strings.SplitN(v, ":", 6)
		attrs := map[string]string{"arn": v}
		kind, typ := "user", "principal"
		if len(parts) == 6 {
			attrs["account"] = parts[4]
			res := parts[5]
			switch {
			case res == "root":
				return principalRef{id: "s3:account:" + parts[4], kind: "group", name: "AWS account " + parts[4],
					attrs: map[string]string{"principal_type": "aws_account", "account": parts[4], "arn": v}}
			case strings.HasPrefix(res, "role/"):
				kind, typ = "role", "iam_role"
			case strings.HasPrefix(res, "assumed-role/"):
				kind, typ = "role", "assumed_role_session"
			case strings.HasPrefix(res, "user/"):
				typ = "iam_user"
			case strings.HasPrefix(res, "federated-user/"):
				kind, typ = "external", "federated_user"
			}
		}
		attrs["principal_type"] = typ
		return principalRef{id: "s3:arn:" + v, kind: kind, name: v, attrs: attrs}
	}
	// A unique ID such as AIDA… remains after the principal was deleted.
	return principalRef{id: "s3:unresolved:" + v, kind: "external", name: v, attrs: map[string]string{"principal_type": "unresolved_id"}}
}

// resourceTarget is a resource of a statement narrowed to one bucket.
type resourceTarget struct {
	arn     string
	scope   string // bucket or objects
	pattern string // key pattern for objects, empty for the bucket
}

// targetsFor returns the resources of a statement that name the bucket. A
// resource that names another bucket has no effect here and is dropped.
func targetsFor(resources []string, bucket string) []resourceTarget {
	var out []resourceTarget
	for _, r := range resources {
		rest, ok := strings.CutPrefix(r, "arn:aws:s3:::")
		if !ok {
			if r == "*" {
				out = append(out, resourceTarget{arn: r, scope: "bucket"}, resourceTarget{arn: r, scope: "objects", pattern: "*"})
			}
			continue
		}
		name, key, hasKey := strings.Cut(rest, "/")
		if !globMatch(name, bucket) {
			continue
		}
		if hasKey {
			out = append(out, resourceTarget{arn: r, scope: "objects", pattern: key})
		} else {
			out = append(out, resourceTarget{arn: r, scope: "bucket"})
			// A bare "*" also covers every object ARN.
			if name == "*" {
				out = append(out, resourceTarget{arn: r, scope: "objects", pattern: "*"})
			}
		}
	}
	return out
}

// conditionText keeps the condition exactly as written, in a stable order,
// and also returns flattened attributes so that an evaluator can match on keys
// without parsing the text.
func conditionText(c map[string]map[string]json.RawMessage) (string, map[string]string) {
	if len(c) == 0 {
		return "", nil
	}
	b, _ := json.Marshal(c)
	attrs := map[string]string{}
	for op, kv := range c {
		for k, raw := range kv {
			vals, err := strList(raw)
			if err != nil {
				vals = []string{strings.Trim(string(raw), `"`)}
			}
			slices.Sort(vals)
			attrs["cond."+op+"."+k] = strings.Join(vals, "|")
		}
	}
	return string(b), attrs
}
