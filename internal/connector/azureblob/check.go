package azureblob

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const maxCheckContainers = 20

// Check proves the authorised read without changing anything. It names the
// identity, lists what is missing by operation and what exceeds the manifest.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{Product: "Azure Blob Storage", Properties: map[string]string{"account": s.set.account, "credential_mode": s.set.mode}}
	s.identity(ctx, &rep)
	info, infoErr := s.account(ctx)
	switch {
	case infoErr == nil:
		rep.Properties["hierarchical_namespace"] = fmt.Sprint(info.HNS)
		rep.Properties["sku"] = info.SKU
		rep.Properties["account_kind"] = info.Kind
	case errors.Is(infoErr, ErrCredential):
		rep.Missing = append(rep.Missing, "every operation: the credential was rejected")
		return rep, infoErr
	case errors.Is(infoErr, ErrThrottled):
		return rep, infoErr
	case !errors.Is(infoErr, connector.ErrDenied):
		perr := infoErr
		if errors.Is(perr, connector.ErrNotFound) {
			perr = fmt.Errorf("the account or endpoint was not found: %w", perr)
		}
		return rep, perr
	}
	rep.Reachable = true
	if s.hc.Plaintext() {
		rep.Warnings = append(rep.Warnings, "the connection uses plain http to an endpoint declared as an emulator or private store")
	} else if v := s.hc.TLSVersion(); v != "" {
		rep.Properties["tls"] = v
	}
	// The read proof: list a container, then read one byte of a blob.
	proofs, err := s.proveRead(ctx, &rep)
	if err != nil {
		return rep, err
	}
	rep.ReadProof = strings.Join(proofs, "; ")
	s.excess(ctx, &rep)
	return rep, nil
}

func (s *session) identity(ctx context.Context, rep *connector.CheckReport) {
	switch s.set.mode {
	case ModeAccountKey:
		rep.Identity = "shared key of account " + s.set.account
		rep.Excess = append(rep.Excess, "the account key grants full control (read, write, delete and administration) over every container and bypasses role assignments, deny assignments and ACLs; use a token credential or a read-only SAS")
	case ModeSAS:
		sas, err := s.secret(ctx, "sas_token")
		if err != nil {
			return
		}
		info, err := parseSAS(sas)
		if err != nil {
			rep.Missing = append(rep.Missing, "every operation: the SAS token is not a valid SAS query string")
			return
		}
		kind := "service SAS"
		switch {
		case info.Services != "":
			kind = "account SAS"
		case info.Delegate:
			kind = "user delegation SAS"
		}
		rep.Identity = fmt.Sprintf("%s with permissions %q", kind, info.Perms)
		if !info.Expiry.IsZero() {
			rep.Identity += ", expires " + info.Expiry.Format(time.RFC3339)
			switch left := time.Until(info.Expiry); {
			case left <= 0:
				rep.Missing = append(rep.Missing, "every operation: the SAS token has expired")
			case left < 7*24*time.Hour:
				rep.Warnings = append(rep.Warnings, "the SAS token expires in less than seven days")
			}
		} else if info.Policy != "" {
			rep.Warnings = append(rep.Warnings, "the SAS token takes its expiry from stored access policy "+info.Policy+"; revoke it by deleting the policy")
		} else {
			rep.Warnings = append(rep.Warnings, "the SAS token states no expiry")
		}
		if info.Start.After(time.Now()) {
			rep.Missing = append(rep.Missing, "every operation: the SAS token is not valid yet")
		}
		if strings.Contains(strings.ToLower(info.Protocol), "http") && !strings.EqualFold(info.Protocol, "https") {
			rep.Warnings = append(rep.Warnings, "the SAS token also allows plain http")
		}
		if info.IPRange != "" {
			rep.Warnings = append(rep.Warnings, "the SAS token is limited to the address range "+info.IPRange+"; the worker must connect from it")
		}
		for _, l := range sasExcess(info) {
			rep.Excess = append(rep.Excess, "SAS permission "+l)
		}
		if !strings.ContainsRune(info.Perms, 'l') && info.Policy == "" {
			rep.Missing = append(rep.Missing, "discover: the SAS token lacks list (l)")
		}
		if !strings.ContainsRune(info.Perms, 'r') && info.Policy == "" {
			rep.Missing = append(rep.Missing, "sample: the SAS token lacks read (r)")
		}
	default:
		tok, err := s.tokens(audStorage).Token(ctx)
		if err != nil {
			rep.Missing = append(rep.Missing, "every operation: no token could be obtained")
			return
		}
		claims := tokenIdentity(tok)
		who := claims["appid"]
		if who == "" {
			who = claims["azp"]
		}
		kind := "service principal"
		if s.set.mode == ModeManagedID {
			kind = "managed identity"
		}
		rep.Identity = kind + " " + who
		if claims["oid"] != "" {
			rep.Identity += " (object " + claims["oid"] + ")"
		}
		if claims["tid"] != "" {
			rep.Properties["tenant"] = claims["tid"]
		}
		if claims["oid"] != "" {
			rep.Properties["object_id"] = claims["oid"]
		}
	}
}

// sasExcess lists permission letters beyond what a read-only scan needs.
func sasExcess(i sasInfo) []string {
	names := map[rune]string{'w': "write (w)", 'a': "add (a)", 'c': "create (c)", 'd': "delete (d)", 'x': "permanent delete (x)", 'y': "permanent delete (y)",
		'u': "update (u)", 'p': "process (p)", 'f': "filter (f)", 'm': "move (m)", 'e': "execute (e)", 'o': "ownership (o)", 'i': "set immutability policy (i)"}
	var out []string
	for _, r := range i.Perms {
		if n, ok := names[r]; ok && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// proveRead lists what the credential can list and reads one byte of the first
// readable blob of each container, up to a few containers.
func (s *session) proveRead(ctx context.Context, rep *connector.CheckReport) ([]string, error) {
	var proofs []string
	var cs []containerInfo
	if len(s.set.containers) > 0 {
		for _, n := range s.set.containers[:min(len(s.set.containers), maxCheckContainers)] {
			cs = append(cs, containerInfo{name: n})
		}
	} else {
		all, err := s.containers(ctx, connector.Scope{})
		switch {
		case errors.Is(err, connector.ErrDenied):
			rep.Missing = append(rep.Missing, "discover: the credential cannot list containers; name them in the containers setting")
			return []string{"list containers refused"}, nil
		case err != nil:
			return nil, err
		}
		proofs = append(proofs, fmt.Sprintf("List Containers returned %d", len(all)))
		cs = append(cs, all[:min(len(all), maxCheckContainers)]...)
	}
	readable := 0
	for _, c := range cs {
		page, err := s.listBlobs1(ctx, c.name)
		switch {
		case errors.Is(err, connector.ErrDenied):
			rep.Missing = append(rep.Missing, "discover: cannot list blobs in container "+c.name)
			continue
		case errors.Is(err, connector.ErrNotFound):
			rep.Missing = append(rep.Missing, "discover: container "+c.name+" was not found")
			continue
		case err != nil:
			return nil, err
		}
		proofs = append(proofs, "List Blobs in "+c.name)
		for _, b := range page.Blobs {
			o := b.Name.String()
			if strings.EqualFold(b.Properties.AccessTier, "Archive") || b.Properties.CPKSHA256 != "" || strings.HasSuffix(o, "/") || b.Deleted {
				continue
			}
			r, _, err := s.OpenObject(ctx, connector.Ref{Namespace: c.name, Path: o}, connector.ReadPlan{Mode: "sample", MaxBytes: 1})
			switch {
			case err == nil:
				_ = r.Close()
				readable++
				proofs = append(proofs, "1 byte read from "+c.name)
			case errors.Is(err, connector.ErrDenied):
				rep.Missing = append(rep.Missing, "sample: cannot read blobs in container "+c.name)
			case errors.Is(err, ErrArchived), errors.Is(err, connector.ErrNotFound):
			default:
				return nil, err
			}
			break
		}
	}
	if readable == 0 && !slices.ContainsFunc(rep.Missing, func(m string) bool { return strings.HasPrefix(m, "sample") }) {
		rep.Warnings = append(rep.Warnings, "no readable blob was found to prove a content read")
	}
	return proofs, nil
}

func (s *session) listBlobs1(ctx context.Context, container string) (blobList, error) {
	var page blobList
	err := s.getXML(ctx, "ListBlobs", call{method: http.MethodGet, base: s.set.blob, path: blobPath(container, ""),
		query: url.Values{"restype": {"container"}, "comp": {"list"}, "maxresults": {"20"}}}, &page)
	return page, err
}

// excess asks the management plane what the caller may do, without trying it.
func (s *session) excess(ctx context.Context, rep *connector.CheckReport) {
	if s.set.mode == ModeAccountKey || s.set.mode == ModeSAS {
		return
	}
	if !s.managed() {
		rep.Warnings = append(rep.Warnings, "excess privileges of the identity are unknown: set subscription_id and resource_group to read its effective permissions")
		return
	}
	perms, err := s.callerPermissions(ctx)
	if err != nil {
		rep.Warnings = append(rep.Warnings, "excess privileges of the identity are unknown: "+unknownReason(err))
		return
	}
	rep.Excess = append(rep.Excess, excessActions(perms)...)
}

// permissionSet is one entry of the permissions API.
type permissionSet struct {
	Actions        []string `json:"actions"`
	NotActions     []string `json:"notActions"`
	DataActions    []string `json:"dataActions"`
	NotDataActions []string `json:"notDataActions"`
}

func (s *session) callerPermissions(ctx context.Context) ([]permissionSet, error) {
	var out struct {
		Value []permissionSet `json:"value"`
	}
	if err := s.armGet(ctx, "ListPermissions", s.accountScope()+"/providers/Microsoft.Authorization/permissions", apiAuthz, &out); err != nil {
		return nil, err
	}
	return out.Value, nil
}

// dataAction patterns that mean more than reading.
var excessData = []struct{ action, text string }{
	{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write", "write blobs"},
	{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete", "delete blobs"},
	{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/deleteBlobVersion/action", "delete blob versions"},
	{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action", "append to blobs"},
	{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/move/action", "move blobs"},
	{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/modifyPermissions/action", "change ACLs and permissions"},
	{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/manageOwnership/action", "change ownership"},
	{"Microsoft.Storage/storageAccounts/blobServices/containers/write", "write containers"},
	{"Microsoft.Storage/storageAccounts/blobServices/containers/delete", "delete containers"},
	{"Microsoft.Storage/storageAccounts/blobServices/containers/immutableStorage/runAsSuperUser/action", "override immutability"},
}

var excessControl = []struct{ action, text string }{
	{"Microsoft.Storage/storageAccounts/listKeys/action", "list the account keys, which bypass every role and ACL"},
	{"Microsoft.Storage/storageAccounts/write", "change the storage account"},
	{"Microsoft.Storage/storageAccounts/delete", "delete the storage account"},
	{"Microsoft.Authorization/roleAssignments/write", "assign roles"},
}

// excessActions reports what the permission sets allow beyond reading.
func excessActions(sets []permissionSet) []string {
	var out []string
	for _, e := range excessData {
		if allowed(sets, e.action, true) {
			out = append(out, "data action "+e.text)
		}
	}
	for _, e := range excessControl {
		if allowed(sets, e.action, false) {
			out = append(out, "can "+e.text)
		}
	}
	return out
}

// allowed applies the way Azure combines a permission: some entry allows the
// action by pattern and no notActions of that same entry removes it. Entries
// are independent and add up.
func allowed(sets []permissionSet, action string, data bool) bool {
	for _, p := range sets {
		allow, deny := p.Actions, p.NotActions
		if data {
			allow, deny = p.DataActions, p.NotDataActions
		}
		if slices.ContainsFunc(allow, func(a string) bool { return actionMatch(a, action) }) &&
			!slices.ContainsFunc(deny, func(a string) bool { return actionMatch(a, action) }) {
			return true
		}
	}
	return false
}

// actionMatch matches an Azure action pattern, where * stands for any text.
func actionMatch(pattern, action string) bool {
	pattern, action = strings.ToLower(pattern), strings.ToLower(action)
	return globMatch(pattern, action)
}

func globMatch(p, s string) bool {
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case pi < len(p) && p[pi] == s[si]:
			pi++
			si++
		case star >= 0:
			mark++
			pi, si = star+1, mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
