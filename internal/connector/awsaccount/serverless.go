package awsaccount

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/opensearchserverless"
	aosstypes "github.com/aws/aws-sdk-go-v2/service/opensearchserverless/types"
	"github.com/aws/aws-sdk-go-v2/service/redshiftserverless"

	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

// listRedshiftServerless reads namespaces, which hold the data, with the
// addresses of their workgroups, and the snapshots.
func listRedshiftServerless(ctx context.Context, l *lister) error {
	c := redshiftserverless.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *redshiftserverless.Options) { o.BaseEndpoint = host("redshift-serverless", l.region) })
	var stores []*cloudstore.Store
	byName := map[string]*cloudstore.Store{}
	aliases := map[string][]string{}
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListNamespaces(ctx, &redshiftserverless.ListNamespacesInput{NextToken: token, MaxResults: aws.Int32(100)})
		if err != nil {
			return nil, err
		}
		for _, x := range r.Namespaces {
			st := &cloudstore.Store{ID: aws.ToString(x.NamespaceArn), Type: "redshift_serverless", Category: "analytics", Name: aws.ToString(x.NamespaceName),
				Engine: "redshift", Encrypted: cloudstore.Unknown, Key: aws.ToString(x.KmsKeyId), Backup: cloudstore.Unknown, Public: cloudstore.No,
				Created: aws.ToTime(x.CreationDate)}
			if st.Key != "" {
				st.Encrypted = cloudstore.Yes
			}
			byName[st.Name] = st
			if stores = append(stores, st); len(stores) > cloudstore.MaxStores {
				return nil, cloudstore.ErrTooMany
			}
		}
		return r.NextToken, nil
	})
	if err != nil {
		return l.s.failed("redshift-serverless:ListNamespaces", err)
	}
	err = pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListWorkgroups(ctx, &redshiftserverless.ListWorkgroupsInput{NextToken: token, MaxResults: aws.Int32(100)})
		if err != nil {
			return nil, err
		}
		for _, x := range r.Workgroups {
			st := byName[aws.ToString(x.NamespaceName)]
			if st == nil {
				continue
			}
			aliases[st.ID] = append(aliases[st.ID], aws.ToString(x.WorkgroupArn))
			port := int32(0)
			if e := x.Endpoint; e != nil {
				port = aws.ToInt32(e.Port)
				addEndpoint(st, aws.ToString(e.Address), port)
			}
			public := aws.ToBool(x.PubliclyAccessible)
			l.network(ctx, st, x.SecurityGroupIds, int(port), &public)
		}
		return r.NextToken, nil
	})
	workgroupErr := l.s.failed("redshift-serverless:ListWorkgroups", err)
	err = pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListSnapshots(ctx, &redshiftserverless.ListSnapshotsInput{NextToken: token, MaxResults: aws.Int32(100)})
		if err != nil {
			return nil, err
		}
		for _, x := range r.Snapshots {
			st := &cloudstore.Store{ID: aws.ToString(x.SnapshotArn), Type: "redshift_serverless_snapshot", Category: "copy", Name: aws.ToString(x.SnapshotName),
				Engine: "redshift", Encrypted: cloudstore.Unknown, Key: aws.ToString(x.KmsKeyId), Public: cloudstore.No, Backup: cloudstore.Yes, Created: aws.ToTime(x.SnapshotCreateTime)}
			if st.Key != "" {
				st.Encrypted = cloudstore.Yes
			}
			for _, a := range x.AccountsWithRestoreAccess {
				st.Share(a)
			}
			for _, o := range stores {
				if o.ID == aws.ToString(x.NamespaceArn) {
					st.CopyOf = o.ID
					o.Backup = cloudstore.Yes
					for _, a := range st.SharedWith {
						o.Share(a)
					}
				}
			}
			if stores = append(stores, st); len(stores) > cloudstore.MaxStores {
				return nil, cloudstore.ErrTooMany
			}
		}
		return r.NextToken, nil
	})
	snapshotErr := l.s.failed("redshift-serverless:ListSnapshots", err)
	for _, st := range stores {
		if workgroupErr != nil && st.Category != "copy" {
			st.Doubt("its workgroups could not be listed")
			st.Miss(reason(workgroupErr))
		}
		if err := l.storeAs(ctx, *st, aliases[st.ID]); err != nil {
			return err
		}
	}
	return firstError(workgroupErr, snapshotErr)
}

// aossNetworkRule is one entry of a network policy of OpenSearch Serverless.
type aossNetworkRule struct {
	Rules []struct {
		ResourceType string   `json:"ResourceType"`
		Resource     []string `json:"Resource"`
	} `json:"Rules"`
	AllowFromPublic bool `json:"AllowFromPublic"`
}

// aossDataRule is one entry of a data access policy.
type aossDataRule struct {
	Rules []struct {
		ResourceType string   `json:"ResourceType"`
		Resource     []string `json:"Resource"`
		Permission   []string `json:"Permission"`
	} `json:"Rules"`
	Principal []string `json:"Principal"`
}

// aossDocument reads a policy, which the reference types as a JSON value and
// the guide shows as a string.
func aossDocument(raw any, into any) error {
	var text []byte
	switch v := raw.(type) {
	case string:
		text = []byte(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		text = b
	}
	return json.Unmarshal(text, into)
}

func documentOf(d interface{ UnmarshalSmithyDocument(any) error }) (any, error) {
	var v any
	err := d.UnmarshalSmithyDocument(&v)
	return v, err
}

// aossNames reports whether a rule names the collection: "collection/name",
// with * at the end for every name that begins like that.
func aossNames(resources []string, name string) bool {
	return slices.ContainsFunc(resources, func(r string) bool {
		rest, ok := strings.CutPrefix(r, "collection/")
		if !ok {
			rest, ok = strings.CutPrefix(r, "index/")
			rest, _, _ = strings.Cut(rest, "/")
		}
		if prefix, star := strings.CutSuffix(rest, "*"); star {
			return ok && strings.HasPrefix(name, prefix)
		}
		return ok && rest == name
	})
}

func listOpenSearchServerless(ctx context.Context, l *lister) error {
	c := opensearchserverless.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *opensearchserverless.Options) { o.BaseEndpoint = host("aoss", l.region) })
	var ids []string
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListCollections(ctx, &opensearchserverless.ListCollectionsInput{NextToken: token, MaxResults: aws.Int32(100)})
		if err != nil {
			return nil, err
		}
		for _, x := range r.CollectionSummaries {
			ids = append(ids, aws.ToString(x.Id))
		}
		if len(ids) > cloudstore.MaxStores {
			return nil, cloudstore.ErrTooMany
		}
		return r.NextToken, nil
	})
	if err != nil {
		return l.s.failed("aoss:ListCollections", err)
	}
	if len(ids) == 0 {
		return nil
	}
	var network []aossNetworkRule
	err = pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListSecurityPolicies(ctx, &opensearchserverless.ListSecurityPoliciesInput{Type: aosstypes.SecurityPolicyTypeNetwork, NextToken: token, MaxResults: aws.Int32(100)})
		if err != nil {
			return nil, l.s.failed("aoss:ListSecurityPolicies", err)
		}
		for _, p := range r.SecurityPolicySummaries {
			g, err := c.GetSecurityPolicy(ctx, &opensearchserverless.GetSecurityPolicyInput{Type: aosstypes.SecurityPolicyTypeNetwork, Name: p.Name})
			if err != nil {
				return nil, l.s.failed("aoss:GetSecurityPolicy", err)
			}
			raw, err := documentOf(g.SecurityPolicyDetail.Policy)
			var rules []aossNetworkRule
			if err == nil {
				err = aossDocument(raw, &rules)
			}
			if err != nil {
				return nil, &opError{action: "aoss:GetSecurityPolicy", code: "a network policy could not be read", state: "unreadable"}
			}
			network = append(network, rules...)
		}
		return r.NextToken, nil
	})
	networkErr := err
	var data []aossDataRule
	err = pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListAccessPolicies(ctx, &opensearchserverless.ListAccessPoliciesInput{Type: aosstypes.AccessPolicyTypeData, NextToken: token, MaxResults: aws.Int32(100)})
		if err != nil {
			return nil, l.s.failed("aoss:ListAccessPolicies", err)
		}
		for _, p := range r.AccessPolicySummaries {
			g, err := c.GetAccessPolicy(ctx, &opensearchserverless.GetAccessPolicyInput{Type: aosstypes.AccessPolicyTypeData, Name: p.Name})
			if err != nil {
				return nil, l.s.failed("aoss:GetAccessPolicy", err)
			}
			raw, err := documentOf(g.AccessPolicyDetail.Policy)
			var rules []aossDataRule
			if err == nil {
				err = aossDocument(raw, &rules)
			}
			if err != nil {
				return nil, &opError{action: "aoss:GetAccessPolicy", code: "a data access policy could not be read", state: "unreadable"}
			}
			data = append(data, rules...)
		}
		return r.NextToken, nil
	})
	dataErr := err
	for chunk := range slices.Chunk(limit(ctx, ids), 100) {
		r, err := c.BatchGetCollection(ctx, &opensearchserverless.BatchGetCollectionInput{Ids: chunk})
		if err != nil {
			return l.s.failed("aoss:BatchGetCollection", err)
		}
		for _, x := range r.CollectionDetails {
			name := aws.ToString(x.Name)
			st := cloudstore.Store{ID: aws.ToString(x.Arn), Type: "opensearch_collection", Category: "search", Name: name, Engine: "opensearch",
				Encrypted: cloudstore.Unknown, Key: aws.ToString(x.KmsKeyArn), Backup: cloudstore.Unknown, Public: cloudstore.No}
			if st.Key != "" {
				st.Encrypted = cloudstore.Yes
			}
			addEndpoint(&st, strings.TrimPrefix(aws.ToString(x.CollectionEndpoint), "https://"), 443)
			if networkErr != nil {
				st.Doubt("its network policies could not be read")
				st.Miss(reason(networkErr))
			}
			for _, p := range network {
				for _, rule := range p.Rules {
					if p.AllowFromPublic && rule.ResourceType == "collection" && aossNames(rule.Resource, name) {
						st.Expose("a network policy lets everyone on the internet reach it; signing in is still needed")
					}
				}
			}
			var mine []dataGrant
			for _, p := range data {
				for _, rule := range p.Rules {
					if (rule.ResourceType == "collection" || rule.ResourceType == "index") && aossNames(rule.Resource, name) {
						mine = append(mine, dataGrant{principals: p.Principal, permissions: rule.Permission, scope: strings.Join(rule.Resource, ",")})
					}
				}
			}
			if dataErr != nil {
				st.Miss("its data access Policy could not be read")
			}
			if err := l.withData(ctx, st, mine); err != nil {
				return err
			}
		}
		if len(r.CollectionErrorDetails) > 0 {
			return &opError{action: "aoss:BatchGetCollection", code: "some collections were not returned", state: "unreadable"}
		}
	}
	return nil
}

// dataGrant is what a data access policy gives on one collection.
type dataGrant struct {
	principals, permissions []string
	scope                   string
}
