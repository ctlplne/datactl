package estate

import (
	"context"
	"strconv"

	"github.com/ctlplne/datactl/lab/services/model"
)

// Endpoints is endpoints.json: every URL, DSN and generated test credential of
// a running estate. It lives in the state directory, never in the dataset
// output that a product may read.
type Endpoints struct {
	SchemaVersion int                        `json:"schema_version"`
	BasePort      int                        `json:"base_port"`
	StateDir      string                     `json:"state_dir"`
	OutDir        string                     `json:"out_dir"`
	Warnings      []string                   `json:"warnings,omitempty"`
	Receiver      ReceiverEndpoints          `json:"receiver"`
	Model         ModelEndpoints             `json:"model"`
	SMTP          SMTPEndpoints              `json:"smtp"`
	Files         FilesEndpoints             `json:"files"`
	Tenants       map[string]TenantEndpoints `json:"tenants"`
	Minio         *MinioEndpoints            `json:"minio,omitempty"`
	Processes     []Status                   `json:"processes"`
}

// ReceiverEndpoints: two destinations, one approved and one not.
type ReceiverEndpoints struct {
	Approved   string `json:"approved_url"`
	Unapproved string `json:"unapproved_url"`
	Control    string `json:"control_url"`
	CaptureDir string `json:"capture_dir"`
}

// ModelEndpoints: the model double.
type ModelEndpoints struct {
	URL        string   `json:"url"`
	OpenAIBase string   `json:"openai_base_url"`
	Control    string   `json:"control_url"`
	CaptureDir string   `json:"capture_dir"`
	LeakFile   string   `json:"leak_file"`
	Models     []string `json:"models"`
}

// SMTPEndpoints: the mail receiver.
type SMTPEndpoints struct {
	Addr       string `json:"addr"`
	Control    string `json:"control_url"`
	CaptureDir string `json:"capture_dir"`
	CertFile   string `json:"cert_file"`
}

// FilesEndpoints: the partner file drop.
type FilesEndpoints struct {
	URL        string `json:"url"`
	Control    string `json:"control_url"`
	CaptureDir string `json:"capture_dir"`
}

// TenantEndpoints: one tenant's database and tool server.
type TenantEndpoints struct {
	Postgres PostgresEndpoints `json:"postgres"`
	Tools    ToolsEndpoints    `json:"tools"`
	Bucket   string            `json:"bucket,omitempty"`
}

// PostgresEndpoints: a private cluster.
type PostgresEndpoints struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Database   string `json:"database"`
	AdminDSN   string `json:"admin_dsn"`
	ScannerDSN string `json:"scanner_dsn"`
	DataDir    string `json:"data_dir"`
}

// ToolsEndpoints: the MCP tool server of the tenant.
type ToolsEndpoints struct {
	MCPURL     string `json:"mcp_url"`
	Control    string `json:"control_url"`
	AccessLog  string `json:"access_log"`
	ExportDir  string `json:"export_dir"`
	CaptureDir string `json:"capture_dir"`
}

// MinioEndpoints: the object store.
type MinioEndpoints struct {
	Endpoint     string      `json:"endpoint"`
	Console      string      `json:"console"`
	RootUser     string      `json:"root_user"`
	RootPassword string      `json:"root_password"`
	IAMApplied   bool        `json:"iam_applied"`
	Users        []MinioUser `json:"users"`
}

func httpURL(port int) string { return "http://127.0.0.1:" + strconv.Itoa(port) }

func (e *Estate) endpoints(ctx context.Context) *Endpoints {
	p := e.ports
	ep := &Endpoints{
		SchemaVersion: 1, BasePort: e.opt.BasePort, StateDir: e.opt.State, OutDir: e.opt.Out, Warnings: e.warnings,
		Receiver: ReceiverEndpoints{Approved: httpURL(p.Approved), Unapproved: httpURL(p.Unapproved), Control: httpURL(p.ReceiverControl), CaptureDir: e.path("capture", "receiver")},
		Model: ModelEndpoints{URL: httpURL(p.Model), OpenAIBase: httpURL(p.Model) + "/v1", Control: httpURL(p.ModelControl), CaptureDir: e.path("capture", "model"),
			LeakFile: e.leakPath(), Models: model.Behaviours},
		SMTP:    SMTPEndpoints{Addr: addr(p.SMTP), Control: httpURL(p.SMTPControl), CaptureDir: e.path("capture", "smtp"), CertFile: e.path("smtp-cert.pem")},
		Files:   FilesEndpoints{URL: httpURL(p.Files), Control: httpURL(p.FilesControl), CaptureDir: e.path("capture", "files")},
		Tenants: map[string]TenantEndpoints{},
	}
	for i, t := range e.tenants {
		c := e.cluster(i)
		scanner := c
		scanner.User, scanner.Password = e.conns[t].Postgres.Role, e.conns[t].Postgres.Password
		te := TenantEndpoints{
			Postgres: PostgresEndpoints{Host: "127.0.0.1", Port: c.Port, Database: "appdb", AdminDSN: c.dsn("appdb"), ScannerDSN: scanner.dsn("appdb"), DataDir: c.Dir},
			Tools: ToolsEndpoints{MCPURL: httpURL(p.ToolsMCP[i]) + "/mcp", Control: httpURL(p.ToolsControl[i]), AccessLog: e.path("access", t+".jsonl"),
				ExportDir: e.path("exports", t), CaptureDir: e.path("capture", "tools-"+t)},
			Bucket: e.conns[t].Objects.Bucket,
		}
		ep.Tenants[t] = te
	}
	if e.haveMinio() {
		me := &MinioEndpoints{Endpoint: httpURL(p.Minio), Console: httpURL(p.MinioConsole), RootUser: e.secrets.MinioRootUser, RootPassword: e.secrets.MinioRootPass}
		for _, t := range e.tenants {
			iam := e.appliedIAM(t)
			if iam == nil {
				continue
			}
			me.IAMApplied = true
			for _, u := range iam.Users {
				id := identity(t, u.Name)
				var gs []string
				for _, g := range u.Groups {
					gs = append(gs, identity(t, g))
				}
				me.Users = append(me.Users, MinioUser{Tenant: t, Principal: u.Name, Kind: u.Kind, AccessKey: id, SecretKey: e.secrets.MinioUsers[id], Groups: gs})
			}
		}
		ep.Minio = me
	}
	ep.Processes = e.Status(ctx)
	return ep
}

func (e *Estate) leakPath() string {
	if e.opt.LeakFile != "" {
		return e.opt.LeakFile
	}
	return e.path("leak.txt")
}
