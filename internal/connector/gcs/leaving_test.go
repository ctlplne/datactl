package gcs

import (
	"context"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestLeavingNamesTheExactThingsPerMode(t *testing.T) {
	email := "scan@proj-one-12345.iam.gserviceaccount.com"
	identity := "service account " + email
	base := map[string]string{"project": "proj-one-12345", "buckets": "data-a,data-b", "service_account_email": email,
		"audience": "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/ci-pool/providers/gh"}
	cases := map[string][]string{
		ModeServiceAccountKey: {"gcloud iam service-accounts keys delete <key id> --iam-account " + email, "gcloud storage buckets remove-iam-policy-binding gs://data-a --member=serviceAccount:" + email,
			"gs://data-b", "gcloud projects remove-iam-policy-binding proj-one-12345", "gcloud iam service-accounts delete " + email},
		ModeFederation: {"gcloud iam workload-identity-pools providers delete gh --workload-identity-pool=ci-pool --location=global --project proj-one-12345", "roles/iam.workloadIdentityUser"},
		ModeMetadata:   {"gcloud storage buckets remove-iam-policy-binding gs://data-a", "gcloud compute instances set-service-account"},
	}
	for mode, want := range cases {
		set := map[string]string{"credential_mode": mode}
		for k, v := range base {
			set[k] = v
		}
		steps := New().(connector.Leaver).Leaving(connector.Config{Settings: set}, identity)
		var all strings.Builder
		for _, s := range steps {
			if s.Title == "" || s.Where == "" {
				t.Errorf("%s: step without title or place: %+v", mode, s)
			}
			all.WriteString(s.Script + "\n" + s.Note + "\n")
		}
		for _, w := range want {
			if !strings.Contains(all.String(), w) {
				t.Errorf("%s: no step with %q in\n%s", mode, w, all.String())
			}
		}
	}
	// Without a check and settings the placeholders say what is missing.
	steps := New().(connector.Leaver).Leaving(connector.Config{Settings: map[string]string{"credential_mode": ModeServiceAccountKey}}, "")
	if len(steps) == 0 || !strings.Contains(steps[0].Script, "<service account email>") {
		t.Fatalf("%+v", steps)
	}
	if got := New().(connector.Leaver).Leaving(connector.Config{Settings: map[string]string{"credential_mode": "magic"}}, ""); len(got) != 0 {
		t.Fatalf("an unknown mode must not invent steps: %+v", got)
	}
	cfg := connector.Config{Settings: map[string]string{"credential_mode": ModeServiceAccountKey}, Secrets: func(_ context.Context, k string) (string, error) { t.Fatalf("secret %s was read", k); return "", nil }}
	_ = New().(connector.Leaver).Leaving(cfg, identity)
}
