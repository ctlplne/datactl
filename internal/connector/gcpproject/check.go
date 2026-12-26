package gcpproject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

const checkProjects = 5

// excessProbes are permissions that change something or read content. Google
// cannot list what an identity holds, so these are asked about.
var excessProbes = []string{
	"resourcemanager.projects.setIamPolicy", "iam.serviceAccountKeys.create", "iam.serviceAccounts.actAs",
	"storage.objects.get", "storage.objects.create", "storage.objects.delete", "storage.buckets.setIamPolicy",
	"cloudsql.instances.connect", "cloudsql.instances.export", "cloudsql.instances.update", "cloudsql.instances.delete",
	"bigquery.tables.getData", "bigquery.tables.updateData", "bigquery.datasets.delete",
	"spanner.databases.select", "spanner.databases.write", "datastore.entities.get", "datastore.entities.create",
	"bigtable.tables.readRows", "pubsub.subscriptions.consume", "pubsub.topics.publish", "compute.disks.delete",
	"compute.disks.createSnapshot", "compute.snapshots.useReadOnly", "secretmanager.versions.access",
}

// testable reports a permission that can be asked about on a project.
func testable(p string) bool {
	return !strings.HasPrefix(p, "resourcemanager.folders.") && !strings.HasPrefix(p, "resourcemanager.organizations.")
}

// Check asks Google which permissions of the manifest, and which that change
// or read content, the identity holds on the projects, and tries each list.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{Product: "Google Cloud", Properties: map[string]string{}}
	if _, err := s.signIn(ctx); err != nil {
		rep.Identity, rep.Missing = "unknown", []string{"the credential was not accepted: " + reason(err)}
		return rep, fmt.Errorf("gcp_project check: %w", err)
	}
	rep.Reachable, rep.Identity = true, "the service account of the credential"
	projects, err := s.projectList(ctx)
	if err != nil {
		if !errors.Is(err, connector.ErrDenied) {
			return rep, err
		}
		rep.Missing = []string{"the projects could not be listed: " + reason(err)}
		return rep, nil
	}
	rep.Properties["projects"] = fmt.Sprint(len(projects))
	if len(projects) > checkProjects {
		rep.Properties["projects_not_tried"] = fmt.Sprint(len(projects) - checkProjects)
		projects = projects[:checkProjects]
	}
	probe := context.WithValue(ctx, probeKey{}, true)
	var wanted []string
	for _, p := range allPermissions() {
		if testable(p) {
			wanted = append(wanted, p)
		}
	}
	missing, excess, disabled := map[string][]string{}, map[string]bool{}, map[string]bool{}
	for _, p := range projects {
		held := map[string]bool{}
		// At most 100 permissions per call.
		for chunk := range slices.Chunk(append(slices.Clone(wanted), excessProbes...), 100) {
			body, _ := json.Marshal(map[string]any{"permissions": chunk})
			var res struct {
				Permissions []string `json:"permissions"`
			}
			if err := s.read(ctx, "testIamPermissions", http.MethodPost, hostResources, "/v3/projects/"+p.id+":testIamPermissions", nil, body, &res); err != nil {
				rep.Warnings = append(rep.Warnings, "project "+p.id+": its permissions could not be asked about ("+reason(err)+")")
				held = nil
				break
			}
			for _, x := range res.Permissions {
				held[x] = true
			}
		}
		if held != nil {
			for _, x := range wanted {
				if !held[x] {
					missing[x] = append(missing[x], p.id)
				}
			}
			for _, x := range excessProbes {
				if held[x] && !inManifest(x) {
					excess[x+" on project "+p.id] = true
				}
			}
		}
		for _, svc := range services {
			err := svc.list(probe, &lister{s: s, project: p.id, add: func(cloudstore.Store) error { return nil }})
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return rep, err
			}
			var e *apiError
			if errors.As(err, &e) && e.state == connector.StateOff {
				disabled[svc.name+" in "+p.id] = true
			}
		}
	}
	names := make([]string, 0, len(missing))
	for k := range missing {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		rep.Missing = append(rep.Missing, k+": not held on "+strings.Join(missing[k], ", "))
	}
	for k := range excess {
		rep.Excess = append(rep.Excess, k)
	}
	slices.Sort(rep.Excess)
	for k := range disabled {
		rep.Warnings = append(rep.Warnings, "the API of "+k+" is turned off; stores left behind there cannot be seen")
	}
	slices.Sort(rep.Warnings)
	rep.ReadProof = "projects.testIamPermissions and the first page of each list in each project tried"
	rep.Properties["excess_permissions"] = "a chosen list of permissions that change or read content was asked about on each project tried; Google cannot list all that an identity holds"
	return rep, nil
}
