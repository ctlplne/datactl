package bigquery

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// Permissions that datactl never needs for scanning. testIamPermissions of the
// project says which of them the account holds there; rights given on single
// datasets or tables do not show in it.
var excessPermissions = []string{
	"bigquery.datasets.create", "bigquery.datasets.delete", "bigquery.datasets.update", "bigquery.datasets.setIamPolicy",
	"bigquery.tables.create", "bigquery.tables.delete", "bigquery.tables.update", "bigquery.tables.updateData", "bigquery.tables.setIamPolicy", "bigquery.tables.export",
	"resourcemanager.projects.setIamPolicy", "resourcemanager.projects.delete", "iam.serviceAccountKeys.create", "iam.serviceAccounts.actAs",
}

const maxCheckDatasets = 20

// Check proves each right with a harmless read and names what is missing.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{Product: "Google BigQuery", Properties: map[string]string{"credential_mode": s.set.mode, "project": s.set.project}}
	if _, err := s.tok.Token(ctx); err != nil {
		rep.Missing = append(rep.Missing, "every operation: no access token could be obtained")
		return rep, errors.Join(ErrCredential, err)
	}
	rep.Identity = s.auth.Who(ctx)
	var proofs []string
	// try runs one read. A refusal is named with the operation; true means it
	// worked.
	try := func(missing string, err error, proof string) (bool, error) {
		switch {
		case errors.Is(err, connector.ErrDenied):
			rep.Missing = append(rep.Missing, missing)
			return false, nil
		case err != nil:
			return false, err
		}
		if proof != "" {
			proofs = append(proofs, proof)
		}
		return true, nil
	}
	datasets, err := s.datasets(ctx, connector.Scope{})
	ok, err := try("discover: cannot list datasets (bigquery.datasets.get)", err, "datasets.list")
	if err != nil {
		return rep, err
	}
	rep.Reachable = true
	sampled := false
	for _, d := range datasets[:min(len(datasets), maxCheckDatasets)] {
		j, err := s.dataset(ctx, d)
		if _, err := try("discover: cannot read dataset "+d+" (bigquery.datasets.get)", err, "datasets.get"); err != nil {
			return rep, err
		}
		if err == nil && len(j.Access) == 0 {
			rep.Missing = append(rep.Missing, "permissions: the access list of dataset "+d+" is not shown (bigquery.datasets.getIamPolicy)")
		}
		names, _, err := s.listTables(ctx, d, "")
		listed, err := try("discover: cannot list tables of dataset "+d+" (bigquery.tables.list)", err, "tables.list")
		if err != nil {
			return rep, err
		}
		if !listed || len(names) == 0 {
			continue
		}
		t, err := s.table(ctx, d, names[0])
		if ok, err := try("discover: cannot read tables of dataset "+d+" (bigquery.tables.get)", err, "tables.get"); err != nil {
			return rep, err
		} else if !ok {
			continue
		}
		_, err = s.tablePolicy(ctx, d, names[0])
		if _, err := try("permissions: cannot read the IAM policies of tables of dataset "+d+" (bigquery.tables.getIamPolicy)", err, "tables.getIamPolicy"); err != nil {
			return rep, err
		}
		_, err = s.rowPolicies(ctx, d, names[0])
		if _, err := try("permissions: cannot list row access policies of dataset "+d+" (bigquery.rowAccessPolicies.list)", err, "rowAccessPolicies.list"); err != nil {
			return rep, err
		}
		if !sampled && t.Type == "TABLE" {
			err = s.get(ctx, s.tablePath(d, names[0])+"/data", url.Values{"maxResults": {"1"}}, nil)
			ok, err := try("sample: cannot read rows of dataset "+d+" (bigquery.tables.getData)", err, "tabledata.list of one row")
			if err != nil {
				return rep, err
			}
			sampled = sampled || ok
		}
	}
	if ok && len(datasets) == 0 {
		rep.Warnings = append(rep.Warnings, "no dataset is visible, which can also mean that the account may not see any")
	}
	_, err = s.resourcePolicy(ctx, "projects/"+s.set.project)
	if _, err := try("permissions: cannot read the IAM policy of the project (resourcemanager.projects.getIamPolicy)", err, "projects.getIamPolicy"); err != nil {
		return rep, err
	}
	err = s.do(ctx, call{method: http.MethodGet, base: s.set.iam, path: "/v1/roles/bigquery.dataViewer", scope: scopeRoles}, nil)
	if _, err := try("permissions: cannot read what roles allow (iam.roles.get)", err, "roles.get"); err != nil {
		return rep, err
	}
	if s.set.hubLocation != "" {
		_, err = s.listings(ctx)
		if _, err := try("permissions: cannot read Analytics Hub listings (analyticshub.listings.list)", err, "listings.list"); err != nil {
			return rep, err
		}
	}
	if s.set.queryViews {
		err = s.query(ctx, "SELECT 1", "", nil, true, nil)
		if _, err := try("sample: cannot run queries for views (bigquery.jobs.create)", err, "a dry run query"); err != nil {
			return rep, err
		}
	}
	if s.set.region != "" {
		err = s.query(ctx, activityQuery(s.set.project, s.set.region), strings.TrimPrefix(s.set.region, "region-"), []string{"0", "0"}, true, nil)
		if _, err := try("activity: cannot query the job history (bigquery.jobs.create and bigquery.jobs.listAll)", err, "a dry run of the job history query"); err != nil {
			return rep, err
		}
	}
	var held struct {
		Permissions []string `json:"permissions"`
	}
	ask := excessPermissions
	if !s.set.queryViews && s.set.region == "" {
		ask = append(slices.Clone(ask), "bigquery.jobs.create")
	}
	err = s.do(ctx, call{method: http.MethodPost, base: s.set.crm, path: resourcePath("projects/"+s.set.project) + ":testIamPermissions", body: map[string]any{"permissions": ask}}, &held)
	switch {
	case errors.Is(err, connector.ErrDenied):
		rep.Warnings = append(rep.Warnings, "permissions beyond the manifest are unknown: testIamPermissions was refused")
	case err != nil:
		return rep, err
	default:
		for _, p := range held.Permissions {
			rep.Excess = append(rep.Excess, p+" on project "+s.set.project)
		}
	}
	slices.Sort(proofs)
	rep.ReadProof = strings.Join(slices.Compact(proofs), ", ")
	return rep, nil
}
