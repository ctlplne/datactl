package estate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// iamModel is tenant-X/iam.json of the dataset.
type iamModel struct {
	Tenant string `json:"tenant"`
	Bucket string `json:"bucket"`
	Users  []struct {
		Name   string   `json:"name"`
		Kind   string   `json:"kind"`
		Groups []string `json:"groups"`
	} `json:"users"`
	Groups []struct {
		Name         string   `json:"name"`
		ReadPrefixes []string `json:"read_prefixes"`
	} `json:"groups"`
}

type manifest struct {
	Bucket  string `json:"bucket"`
	Objects []struct {
		Key         string            `json:"key"`
		ContentType string            `json:"content_type"`
		Metadata    map[string]string `json:"metadata"`
	} `json:"objects"`
}

type dayOp struct {
	Op          string `json:"op"`
	Key         string `json:"key"`
	ContentType string `json:"content_type"`
	Owner       string `json:"owner"`
	From        string `json:"from"`
	To          string `json:"to"`
	File        string `json:"file"`
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// MinioUser is one identity created in the object store.
type MinioUser struct {
	Tenant    string   `json:"tenant"`
	Principal string   `json:"principal"`
	Kind      string   `json:"kind"`
	AccessKey string   `json:"access_key"`
	SecretKey string   `json:"secret_key"`
	Groups    []string `json:"groups"`
}

func identity(tenant, name string) string { return tenant + "." + name }

type minioEstate struct {
	mc       string // empty when mc is not installed
	endpoint string
	root     string
	rootPass string
	cfgDir   string
	s3       *s3Client
}

func (m *minioEstate) mcRun(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, m.mc, args...) //nolint:gosec // mc is a fixed binary from PATH; arguments are generated identities
	cmd.Env = append(cleanEnv(), "MC_CONFIG_DIR="+m.cfgDir, "MC_NO_COLOR=1")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func (m *minioEstate) ready(ctx context.Context, d time.Duration) error {
	status := func(path string) int {
		resp, err := http.Get(m.endpoint + path)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		// MinIO calls itself ready a moment before it takes requests and answers
		// 503 in between.
		if status("/minio/health/ready") == http.StatusOK {
			if s := status("/"); s != 0 && s != http.StatusServiceUnavailable {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("minio did not become ready")
}

func policyDoc(bucket string, prefixes []string) []byte {
	var objRes, listPfx []string
	for _, p := range prefixes {
		objRes = append(objRes, "arn:aws:s3:::"+bucket+"/"+p+"*")
		listPfx = append(listPfx, p+"*")
	}
	list := map[string]any{"Effect": "Allow", "Action": []string{"s3:ListBucket"}, "Resource": []string{"arn:aws:s3:::" + bucket},
		"Condition": map[string]any{"StringLike": map[string]any{"s3:prefix": listPfx}}}
	if slices.Contains(prefixes, "") {
		// Whoever reads everything also lists the whole bucket and reads its
		// settings. A condition on the prefix would refuse a request that names
		// no prefix.
		list = map[string]any{"Effect": "Allow", "Action": []string{"s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketVersioning", "s3:GetBucketPolicy", "s3:GetLifecycleConfiguration",
			"s3:GetEncryptionConfiguration", "s3:GetBucketObjectLockConfiguration"}, "Resource": []string{"arn:aws:s3:::" + bucket}}
	}
	doc := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{"Effect": "Allow", "Action": []string{"s3:GetObject", "s3:GetObjectVersion"}, "Resource": objRes},
			map[string]any{"Effect": "Allow", "Action": []string{"s3:GetBucketLocation"}, "Resource": []string{"arn:aws:s3:::" + bucket}},
			list,
		},
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return b
}

// applyIAM makes the object store identities match iam.json: one policy per
// group (read prefixes), groups with exactly the listed members, users with
// generated secrets. previous is the model applied before (nil on first run).
func (m *minioEstate) applyIAM(ctx context.Context, iam, previous *iamModel, secrets map[string]string, tenant string) error {
	if m.mc == "" {
		return fmt.Errorf("mc is not installed")
	}
	polDir := filepath.Join(m.cfgDir, "policies")
	if err := os.MkdirAll(polDir, 0o700); err != nil {
		return err
	}
	members := map[string][]string{}
	for _, u := range iam.Users {
		id := identity(tenant, u.Name)
		sec := secrets[id]
		if _, err := m.mcRun(ctx, "admin", "user", "add", "lab", id, sec); err != nil {
			return fmt.Errorf("add user: %w", err)
		}
		for _, g := range u.Groups {
			gid := identity(tenant, g)
			members[gid] = append(members[gid], id)
		}
	}
	for _, g := range iam.Groups {
		gid := identity(tenant, g.Name)
		pol := gid + ".read"
		file := filepath.Join(polDir, pol+".json")
		if err := os.WriteFile(file, policyDoc(iam.Bucket, g.ReadPrefixes), 0o600); err != nil {
			return err
		}
		if out, err := m.mcRun(ctx, "admin", "policy", "create", "lab", pol, file); err != nil {
			if out2, err2 := m.mcRun(ctx, "admin", "policy", "add", "lab", pol, file); err2 != nil {
				return fmt.Errorf("create policy: %s %s", lastLines(out, 2), lastLines(out2, 2))
			}
		}
		ms := members[gid]
		sort.Strings(ms)
		if len(ms) > 0 {
			args := append([]string{"admin", "group", "add", "lab", gid}, ms...)
			if out, err := m.mcRun(ctx, args...); err != nil {
				return fmt.Errorf("add group members: %s", lastLines(out, 2))
			}
		}
		if out, err := m.mcRun(ctx, "admin", "policy", "attach", "lab", pol, "--group", gid); err != nil && !strings.Contains(strings.ToLower(out), "already") {
			if out2, err2 := m.mcRun(ctx, "admin", "policy", "set", "lab", pol, "group="+gid); err2 != nil && !strings.Contains(strings.ToLower(out2), "already") {
				return fmt.Errorf("attach policy: %s %s", lastLines(out, 2), lastLines(out2, 2))
			}
		}
	}
	// remove members that the new model no longer lists
	if previous != nil {
		old := map[string]map[string]bool{}
		for _, u := range previous.Users {
			for _, g := range u.Groups {
				gid := identity(tenant, g)
				if old[gid] == nil {
					old[gid] = map[string]bool{}
				}
				old[gid][identity(tenant, u.Name)] = true
			}
		}
		for gid, set := range old {
			var drop []string
			for member := range set {
				keep := false
				for _, now := range members[gid] {
					if now == member {
						keep = true
					}
				}
				if !keep {
					drop = append(drop, member)
				}
			}
			if len(drop) > 0 {
				sort.Strings(drop)
				_, _ = m.mcRun(ctx, append([]string{"admin", "group", "remove", "lab", gid}, drop...)...)
			}
		}
	}
	return nil
}

func (m *minioEstate) uploadAll(ctx context.Context, outDir, tenant string) (string, int, error) {
	var mf manifest
	if err := readJSON(filepath.Join(outDir, tenant, "manifest.json"), &mf); err != nil {
		return "", 0, err
	}
	if err := m.s3.makeBucket(ctx, mf.Bucket); err != nil {
		return "", 0, err
	}
	for _, o := range mf.Objects {
		b, err := os.ReadFile(filepath.Join(outDir, tenant, "objects", filepath.FromSlash(o.Key)))
		if err != nil {
			return "", 0, err
		}
		if err := m.s3.put(ctx, mf.Bucket, o.Key, o.ContentType, o.Metadata["owner"], b); err != nil {
			return "", 0, fmt.Errorf("%s: %w", tenant, err)
		}
	}
	return mf.Bucket, len(mf.Objects), nil
}

// applyDay2 applies ops.json of one tenant in order.
func (m *minioEstate) applyDay2(ctx context.Context, outDir, tenant, bucket string, iamSecrets map[string]string, prev *iamModel) (*iamModel, error) {
	dir := filepath.Join(outDir, "day2", tenant)
	var ops []dayOp
	if err := readJSON(filepath.Join(dir, "ops.json"), &ops); err != nil {
		return nil, err
	}
	newIAM := prev
	for _, op := range ops {
		switch op.Op {
		case "put":
			b, err := os.ReadFile(filepath.Join(dir, "put", filepath.FromSlash(op.Key)))
			if err != nil {
				return nil, err
			}
			if err := m.s3.put(ctx, bucket, op.Key, op.ContentType, op.Owner, b); err != nil {
				return nil, err
			}
		case "rename":
			ok, err := m.s3.exists(ctx, bucket, op.From)
			if err != nil {
				return nil, err
			}
			if !ok { // already applied
				continue
			}
			if err := m.s3.copyObject(ctx, bucket, op.From, op.To); err != nil {
				return nil, err
			}
			if err := m.s3.remove(ctx, bucket, op.From); err != nil {
				return nil, err
			}
		case "delete":
			if err := m.s3.remove(ctx, bucket, op.Key); err != nil {
				return nil, err
			}
		case "set_iam":
			var iam iamModel
			if err := readJSON(filepath.Join(dir, op.File), &iam); err != nil {
				return nil, err
			}
			if err := m.applyIAM(ctx, &iam, prev, iamSecrets, tenant); err != nil {
				return nil, err
			}
			newIAM = &iam
		default:
			return nil, fmt.Errorf("unknown day 2 operation %q", op.Op)
		}
	}
	return newIAM, nil
}
