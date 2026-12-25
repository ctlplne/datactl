package azureblob

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	apiStorage = "2023-05-01"
	apiAuthz   = "2022-04-01"
)

func (s *session) managed() bool { return s.set.mgmt != nil }

func (s *session) accountScope() string {
	return "/subscriptions/" + url.PathEscape(s.set.sub) + "/resourceGroups/" + url.PathEscape(s.set.rg) +
		"/providers/Microsoft.Storage/storageAccounts/" + url.PathEscape(s.set.account)
}

// armGet reads one Resource Manager document. path is already escaped.
func (s *session) armGet(ctx context.Context, op, path, version string, into any) error {
	q := url.Values{"api-version": {version}}
	return s.getJSON(ctx, op, call{method: http.MethodGet, base: s.set.mgmt, path: path, query: q, aud: audManagement}, into)
}

// unknownReason words why a setting could not be read, without claiming it is off.
func unknownReason(err error) string {
	switch {
	case errors.Is(err, connector.ErrDenied):
		return "unknown: access denied"
	case errors.Is(err, ErrThrottled):
		return "unknown: throttled"
	case errors.Is(err, connector.ErrNotFound):
		return "unknown: not found"
	case errors.Is(err, ErrCredential):
		return "unknown: credential rejected"
	}
	return "unknown: could not be read"
}

const noMgmt = "unknown: management plane not configured (subscription_id and resource_group)"

// accountProtection collects the account level facts once per session. Every
// value is either what the service said or an "unknown:" reason; nothing is
// guessed to be off.
func (s *session) accountProtection(ctx context.Context, info accountInfo, infoErr error) map[string]string {
	s.mu.Lock()
	if s.prot != nil {
		defer s.mu.Unlock()
		return s.prot
	}
	s.mu.Unlock()
	p := map[string]string{}
	if infoErr != nil {
		p["hierarchical_namespace"] = unknownReason(infoErr)
	} else {
		p["hierarchical_namespace"] = strconv.FormatBool(info.HNS)
		if info.SKU != "" {
			p["sku"] = info.SKU
		}
		if info.Kind != "" {
			p["account_kind"] = info.Kind
		}
	}
	// Data plane: soft delete.
	var sp serviceProperties
	if err := s.getXML(ctx, "GetServiceProperties", call{method: http.MethodGet, base: s.set.blob, path: "/", query: url.Values{"restype": {"service"}, "comp": {"properties"}}}, &sp); err != nil {
		p["soft_delete"] = unknownReason(err)
	} else if strings.EqualFold(sp.DeleteRetention.Enabled, "true") {
		p["soft_delete"] = "enabled, " + sp.DeleteRetention.Days + " days"
	} else {
		p["soft_delete"] = "disabled"
	}
	if !s.managed() {
		for _, k := range []string{"encryption", "infrastructure_encryption", "versioning", "container_soft_delete", "change_feed", "lifecycle_policy", "replication",
			"public_network_access", "network_default_action", "allow_blob_public_access", "allow_shared_key_access", "minimum_tls_version"} {
			p[k] = noMgmt
		}
		return s.remember(p)
	}
	base := s.accountScope()
	var acc struct {
		Properties struct {
			AllowBlobPublicAccess *bool  `json:"allowBlobPublicAccess"`
			AllowSharedKeyAccess  *bool  `json:"allowSharedKeyAccess"`
			PublicNetworkAccess   string `json:"publicNetworkAccess"`
			MinimumTLSVersion     string `json:"minimumTlsVersion"`
			DefaultToOAuth        *bool  `json:"defaultToOAuthAuthentication"`
			SupportsHTTPSOnly     *bool  `json:"supportsHttpsTrafficOnly"`
			IsHNS                 *bool  `json:"isHnsEnabled"`
			NetworkACLs           struct {
				DefaultAction string `json:"defaultAction"`
			} `json:"networkAcls"`
			Encryption struct {
				KeySource string `json:"keySource"`
				Infra     *bool  `json:"requireInfrastructureEncryption"`
				KeyVault  struct {
					KeyName string `json:"keyname"`
					URI     string `json:"keyvaulturi"`
					Version string `json:"keyversion"`
				} `json:"keyvaultproperties"`
			} `json:"encryption"`
		} `json:"properties"`
	}
	if err := s.armGet(ctx, "GetStorageAccount", base, apiStorage, &acc); err != nil {
		r := unknownReason(err)
		for _, k := range []string{"encryption", "infrastructure_encryption", "public_network_access", "network_default_action", "allow_blob_public_access", "allow_shared_key_access", "minimum_tls_version"} {
			p[k] = r
		}
	} else {
		a := acc.Properties
		switch {
		case a.Encryption.KeySource == "Microsoft.Keyvault":
			ref := a.Encryption.KeyVault.URI + "keys/" + a.Encryption.KeyVault.KeyName
			p["encryption"] = "customer-managed key " + ref
		case a.Encryption.KeySource != "":
			p["encryption"] = "platform-managed key"
		default:
			p["encryption"] = "unknown: not reported"
		}
		p["infrastructure_encryption"] = boolText(a.Encryption.Infra)
		p["public_network_access"] = orUnknown(a.PublicNetworkAccess)
		p["network_default_action"] = orUnknown(a.NetworkACLs.DefaultAction)
		p["allow_blob_public_access"] = allowedByDefault(a.AllowBlobPublicAccess)
		p["allow_shared_key_access"] = allowedByDefault(a.AllowSharedKeyAccess)
		p["minimum_tls_version"] = orUnknown(a.MinimumTLSVersion)
	}
	var bs struct {
		Properties struct {
			Versioning *bool `json:"isVersioningEnabled"`
			Delete     struct {
				Enabled *bool `json:"enabled"`
				Days    int   `json:"days"`
			} `json:"deleteRetentionPolicy"`
			Container struct {
				Enabled *bool `json:"enabled"`
				Days    int   `json:"days"`
			} `json:"containerDeleteRetentionPolicy"`
			ChangeFeed struct {
				Enabled *bool `json:"enabled"`
			} `json:"changeFeed"`
		} `json:"properties"`
	}
	if err := s.armGet(ctx, "GetBlobServiceProperties", base+"/blobServices/default", apiStorage, &bs); err != nil {
		r := unknownReason(err)
		p["versioning"], p["container_soft_delete"], p["change_feed"] = r, r, r
	} else {
		b := bs.Properties
		p["versioning"] = boolText(b.Versioning)
		p["container_soft_delete"] = retention(b.Container.Enabled, b.Container.Days)
		p["change_feed"] = boolText(b.ChangeFeed.Enabled)
		if b.Delete.Enabled != nil {
			p["soft_delete"] = retention(b.Delete.Enabled, b.Delete.Days)
		}
	}
	var mp struct {
		Properties struct {
			Policy struct {
				Rules []struct {
					Enabled *bool `json:"enabled"`
				} `json:"rules"`
			} `json:"policy"`
		} `json:"properties"`
	}
	if err := s.armGet(ctx, "GetManagementPolicy", base+"/managementPolicies/default", apiStorage, &mp); err != nil {
		if errors.Is(err, connector.ErrNotFound) {
			p["lifecycle_policy"] = "none"
		} else {
			p["lifecycle_policy"] = unknownReason(err)
		}
	} else {
		on := 0
		for _, r := range mp.Properties.Policy.Rules {
			if r.Enabled == nil || *r.Enabled {
				on++
			}
		}
		p["lifecycle_policy"] = fmt.Sprintf("%d rules, %d enabled", len(mp.Properties.Policy.Rules), on)
	}
	var rp struct {
		Value []struct {
			Properties struct {
				Source string `json:"sourceAccount"`
				Dest   string `json:"destinationAccount"`
			} `json:"properties"`
		} `json:"value"`
	}
	if err := s.armGet(ctx, "ListObjectReplicationPolicies", base+"/objectReplicationPolicies", apiStorage, &rp); err != nil {
		p["replication"] = unknownReason(err)
	} else if len(rp.Value) == 0 {
		p["replication"] = "none"
	} else {
		var d []string
		for _, v := range rp.Value {
			if strings.EqualFold(v.Properties.Source, s.set.account) || v.Properties.Source == "" {
				d = append(d, "to "+v.Properties.Dest)
			} else {
				d = append(d, "from "+v.Properties.Source)
			}
		}
		p["replication"] = strings.Join(d, ", ")
	}
	return s.remember(p)
}

func (s *session) remember(p map[string]string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prot = p
	return p
}

func boolText(b *bool) string {
	if b == nil {
		return "unknown: not reported"
	}
	return strconv.FormatBool(*b)
}

// allowedByDefault reads a switch of the account that Azure treats as on while
// it has never been set.
func allowedByDefault(b *bool) string {
	return strconv.FormatBool(b == nil || *b)
}

func orUnknown(v string) string {
	if v == "" {
		return "unknown: not reported"
	}
	return v
}

func retention(enabled *bool, days int) string {
	switch {
	case enabled == nil:
		return "unknown: not reported"
	case *enabled:
		return fmt.Sprintf("enabled, %d days", days)
	}
	return "disabled"
}
