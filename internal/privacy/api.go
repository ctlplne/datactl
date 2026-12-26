package privacy

import (
	"context"
	"net/http"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/ids"
)

type RequestPath struct {
	ID string `path:"id" maxLength:"40"`
}

type RecordPath struct {
	ID     string `path:"id" maxLength:"40"`
	Record string `path:"record" maxLength:"40"`
}

type one struct{ Body *Request }

type items[T any] struct {
	Body struct {
		Items []T `json:"items" nullable:"false"`
	}
}

func listOf[T any](v []T) *items[T] {
	out := &items[T]{}
	out.Body.Items = v
	if v == nil {
		out.Body.Items = []T{}
	}
	return out
}

func request(id string) (ids.UUID, error) { return ids.Parse("prq", id) }

// Register adds the operations of the privacy workspace. Every answer that can
// say who asked is marked secret, so that it is never kept for a retry.
func (s *Service) Register(a *api.API) {
	const tag = "Privacy"
	const base = "/api/v1/privacy"

	api.Register(a, api.Op{ID: "privacy-settings", Method: http.MethodGet, Path: base + "/settings", Tag: tag, Summary: "Time zone, holidays, retention and the public form", Permission: authz.PrivacyRead},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*struct{ Body *Settings }, error) {
			out, err := s.Settings(ctx, p)
			return &struct{ Body *Settings }{out}, err
		})
	api.Register(a, api.Op{ID: "privacy-settings-set", Method: http.MethodPut, Path: base + "/settings", Tag: tag, Summary: "Change the settings", Permission: authz.PrivacyManage, StepUp: true},
		func(ctx context.Context, p *authn.Principal, in *struct{ Body Settings }) (*struct{ Body *Settings }, error) {
			out, err := s.SetSettings(ctx, p, in.Body)
			return &struct{ Body *Settings }{out}, err
		})
	api.Register(a, api.Op{ID: "privacy-rules", Method: http.MethodGet, Path: base + "/rules", Tag: tag, Summary: "Deadline rules", Permission: authz.PrivacyRead},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*items[Rule], error) {
			out, err := s.Rules(ctx, p)
			return listOf(out), err
		})
	api.Register(a, api.Op{ID: "privacy-rule-set", Method: http.MethodPut, Path: base + "/rules", Tag: tag, Summary: "Set the term of one kind of request", Permission: authz.PrivacyManage},
		func(ctx context.Context, p *authn.Principal, in *struct{ Body Rule }) (*items[Rule], error) {
			out, err := s.SetRule(ctx, p, in.Body)
			return listOf(out), err
		})

	api.Register(a, api.Op{ID: "privacy-requests", Method: http.MethodGet, Path: base + "/requests", Tag: tag, Summary: "Requests of individuals, without who asked", Permission: authz.PrivacyRead},
		func(ctx context.Context, p *authn.Principal, in *struct {
			State   string `query:"state" enum:"unfinished,received,open,awaiting_approval,fulfilling,verifying,completed,refused,withdrawn,"`
			Kind    string `query:"kind" enum:"access,correction,export,objection,restriction,deletion,appeal,"`
			Overdue bool   `query:"overdue"`
			After   string `query:"after" maxLength:"40"`
			api.Limit
		}) (*struct{ Body api.Page[Request] }, error) {
			f := Filter{State: in.State, Kind: in.Kind, Overdue: in.Overdue, Limit: in.Limit.Limit + 1}
			if in.After != "" {
				var err error
				if f.After, err = request(in.After); err != nil {
					return nil, err
				}
			}
			out, err := s.List(ctx, p, f)
			if err != nil {
				return nil, err
			}
			return &struct{ Body api.Page[Request] }{api.PageOf(out, in.Limit.Limit, func(r Request) string { return r.ID })}, nil
		})
	api.Register(a, api.Op{ID: "privacy-request-create", Method: http.MethodPost, Path: base + "/requests", Tag: tag, Summary: "Take in a request", Permission: authz.PrivacyWork, Status: http.StatusCreated, Secret: true},
		func(ctx context.Context, p *authn.Principal, in *struct{ Body NewRequest }) (*one, error) {
			out, err := s.Create(ctx, p, in.Body)
			return &one{out}, err
		})

	// Operations on one request.
	on := func(o api.Op, fn func(ctx context.Context, p *authn.Principal, id ids.UUID) (*Request, error)) {
		api.Register(a, o, func(ctx context.Context, p *authn.Principal, in *RequestPath) (*one, error) {
			id, err := request(in.ID)
			if err != nil {
				return nil, err
			}
			out, err := fn(ctx, p, id)
			return &one{out}, err
		})
	}
	op := func(name, method, path, summary string, perm authz.Permission) api.Op {
		return api.Op{ID: name, Method: method, Path: base + "/requests/{id}" + path, Tag: tag, Summary: summary, Permission: perm, Secret: true}
	}
	on(op("privacy-request", http.MethodGet, "", "One request with its history", authz.PrivacyRead), s.Get)
	on(op("privacy-request-open", http.MethodPost, "/open", "Accept a request from the public form", authz.PrivacyWork), s.Open)
	on(op("privacy-request-resume", http.MethodPost, "/resume", "Start the deadline again", authz.PrivacyWork), s.Resume)
	on(op("privacy-request-search", http.MethodPost, "/search", "Ask every source for the person", authz.PrivacyWork), s.Search)

	type reason struct {
		RequestPath
		Body struct {
			Reason string `json:"reason" minLength:"3" maxLength:"1000"`
		}
	}
	why := func(o api.Op, fn func(ctx context.Context, p *authn.Principal, id ids.UUID, reason string) (*Request, error)) {
		api.Register(a, o, func(ctx context.Context, p *authn.Principal, in *reason) (*one, error) {
			id, err := request(in.ID)
			if err != nil {
				return nil, err
			}
			out, err := fn(ctx, p, id, in.Body.Reason)
			return &one{out}, err
		})
	}
	why(op("privacy-request-pause", http.MethodPost, "/pause", "Wait for the person", authz.PrivacyWork), s.Pause)
	why(op("privacy-request-extend", http.MethodPost, "/extend", "Extend the deadline once, with a reason", authz.PrivacyWork), s.Extend)
	why(op("privacy-request-return", http.MethodPost, "/return", "Send a submitted request back", authz.PrivacyApprove), s.Return)

	api.Register(a, op("privacy-request-end", http.MethodPost, "/end", "Refuse a request, or record that it was withdrawn", authz.PrivacyWork),
		func(ctx context.Context, p *authn.Principal, in *struct {
			RequestPath
			Body struct {
				Outcome string `json:"outcome" enum:"refused,withdrawn" doc:"Refusing needs privacy.approve as well"`
				Reason  string `json:"reason" minLength:"3" maxLength:"2000"`
			}
		}) (*one, error) {
			id, err := request(in.ID)
			if err != nil {
				return nil, err
			}
			out, err := s.Finish(ctx, p, id, in.Body.Outcome, in.Body.Reason)
			return &one{out}, err
		})
	api.Register(a, op("privacy-identifier-add", http.MethodPost, "/identifiers", "Add something by which the person can be found", authz.PrivacyWork),
		func(ctx context.Context, p *authn.Principal, in *struct {
			RequestPath
			Body Identifier
		}) (*one, error) {
			id, err := request(in.ID)
			if err != nil {
				return nil, err
			}
			out, err := s.AddIdentifier(ctx, p, id, in.Body)
			return &one{out}, err
		})
	api.Register(a, op("privacy-identifier-remove", http.MethodDelete, "/identifiers/{identifier}", "Remove an identifier", authz.PrivacyWork),
		func(ctx context.Context, p *authn.Principal, in *struct {
			ID         string `path:"id" maxLength:"40"`
			Identifier string `path:"identifier" maxLength:"40"`
		}) (*one, error) {
			id, err := request(in.ID)
			if err != nil {
				return nil, err
			}
			identifier, err := ids.Parse("pid", in.Identifier)
			if err != nil {
				return nil, err
			}
			out, err := s.RemoveIdentifier(ctx, p, id, identifier)
			return &one{out}, err
		})

	checkOp := op("privacy-check-add", http.MethodPost, "/checks", "Record an identity check, or send a code", authz.PrivacyWork)
	checkOp.StepUp = true
	api.Register(a, checkOp, func(ctx context.Context, p *authn.Principal, in *struct {
		RequestPath
		Body NewCheck
	}) (*struct{ Body *Checked }, error) {
		id, err := request(in.ID)
		if err != nil {
			return nil, err
		}
		out, err := s.AddCheck(ctx, p, id, in.Body)
		return &struct{ Body *Checked }{out}, err
	})
	api.Register(a, op("privacy-check-confirm", http.MethodPost, "/checks/{check}/confirm", "Enter the code that the person quoted", authz.PrivacyWork),
		func(ctx context.Context, p *authn.Principal, in *struct {
			ID    string `path:"id" maxLength:"40"`
			Check string `path:"check" maxLength:"40"`
			Body  struct {
				Code string `json:"code" minLength:"4" maxLength:"40"`
			}
		}) (*one, error) {
			id, err := request(in.ID)
			if err != nil {
				return nil, err
			}
			check, err := ids.Parse("pvk", in.Check)
			if err != nil {
				return nil, err
			}
			out, err := s.ConfirmCheck(ctx, p, id, check, in.Body.Code)
			return &one{out}, err
		})

	both := func(request_, record string) (ids.UUID, ids.UUID, error) {
		id, err := request(request_)
		if err != nil {
			return id, ids.Nil, err
		}
		r, err := ids.Parse("prr", record)
		return id, r, err
	}
	api.Register(a, op("privacy-records", http.MethodGet, "/records", "What was found, with the evidence for and against", authz.PrivacyRead),
		func(ctx context.Context, p *authn.Principal, in *RequestPath) (*items[Record], error) {
			id, err := request(in.ID)
			if err != nil {
				return nil, err
			}
			out, err := s.Records(ctx, p, id)
			if err == nil && !seesPerson(p) && !p.Access.Can(authz.PrivacyFulfil) {
				// Paths of files can name people.
				for i := range out {
					out[i].Path = ""
				}
			}
			return listOf(out), err
		})
	view := op("privacy-record", http.MethodGet, "/records/{record}", "Read one record from its source now", authz.PrivacyRead)
	api.Register(a, view, func(ctx context.Context, p *authn.Principal, in *RecordPath) (*struct{ Body *RecordView }, error) {
		id, record, err := both(in.ID, in.Record)
		if err != nil {
			return nil, err
		}
		out, err := s.View(ctx, p, id, record)
		return &struct{ Body *RecordView }{out}, err
	})
	api.Register(a, op("privacy-record-decide", http.MethodPost, "/records/{record}/decide", "Say whether a record is the person's", authz.PrivacyWork),
		func(ctx context.Context, p *authn.Principal, in *struct {
			RecordPath
			Body struct {
				Decision string `json:"decision" enum:"confirm,reject"`
				Reason   string `json:"reason,omitempty" maxLength:"1000"`
			}
		}) (*items[Record], error) {
			id, record, err := both(in.ID, in.Record)
			if err != nil {
				return nil, err
			}
			out, err := s.Decide(ctx, p, id, record, in.Body.Decision, in.Body.Reason)
			return listOf(out), err
		})
	api.Register(a, op("privacy-record-redact", http.MethodPut, "/records/{record}/redactions", "Change what is blacked out", authz.PrivacyWork),
		func(ctx context.Context, p *authn.Principal, in *struct {
			RecordPath
			Body struct {
				Marks []Mark `json:"marks" maxItems:"200" nullable:"false"`
			}
		}) (*struct{ Body *RecordView }, error) {
			id, record, err := both(in.ID, in.Record)
			if err != nil {
				return nil, err
			}
			out, err := s.Redact(ctx, p, id, record, in.Body.Marks)
			return &struct{ Body *RecordView }{out}, err
		})
	api.Register(a, op("privacy-request-review", http.MethodGet, "/review", "What there is to approve, with its digest", authz.PrivacyApprove),
		func(ctx context.Context, p *authn.Principal, in *RequestPath) (*struct{ Body *Review }, error) {
			id, err := request(in.ID)
			if err != nil {
				return nil, err
			}
			out, err := s.Review(ctx, p, id)
			return &struct{ Body *Review }{out}, err
		})
	api.Register(a, op("privacy-request-submit", http.MethodPost, "/submit", "Hand the request to an approver", authz.PrivacyWork),
		func(ctx context.Context, p *authn.Principal, in *struct {
			RequestPath
			Body struct {
				AcceptIncomplete bool `json:"accept_incomplete,omitempty" doc:"Submit although a source was not searched completely"`
			}
		}) (*one, error) {
			id, err := request(in.ID)
			if err != nil {
				return nil, err
			}
			out, err := s.Submit(ctx, p, id, in.Body.AcceptIncomplete)
			return &one{out}, err
		})
	approve := op("privacy-request-approve", http.MethodPost, "/approve", "Approve exactly what was reviewed", authz.PrivacyApprove)
	approve.StepUp = true
	api.Register(a, approve, func(ctx context.Context, p *authn.Principal, in *struct {
		RequestPath
		Body struct {
			Digest string `json:"digest" minLength:"10" maxLength:"100"`
		}
	}) (*one, error) {
		id, err := request(in.ID)
		if err != nil {
			return nil, err
		}
		out, err := s.Approve(ctx, p, id, in.Body.Digest)
		return &one{out}, err
	})
	pkg := op("privacy-package", http.MethodPost, "/package", "Build the package and get its one-time link and code", authz.PrivacyFulfil)
	pkg.StepUp = true
	api.Register(a, pkg, func(ctx context.Context, p *authn.Principal, in *RequestPath) (*struct{ Body *Handover }, error) {
		id, err := request(in.ID)
		if err != nil {
			return nil, err
		}
		out, err := s.Package(ctx, p, id)
		return &struct{ Body *Handover }{out}, err
	})

	api.Register(a, api.Op{ID: "privacy-tasks", Method: http.MethodGet, Path: base + "/tasks", Tag: tag, Summary: "Work for each system", Permission: authz.PrivacyRead, Secret: true},
		func(ctx context.Context, p *authn.Principal, in *struct {
			State   string `query:"state" enum:"open,done,blocked,cancelled,"`
			Request string `query:"request_id" maxLength:"40"`
			After   string `query:"after" maxLength:"40"`
			api.Limit
		}) (*struct{ Body api.Page[Task] }, error) {
			f := TaskFilter{State: in.State, Limit: in.Limit.Limit + 1}
			var err error
			if in.Request != "" {
				if f.Request, err = request(in.Request); err != nil {
					return nil, err
				}
			}
			if in.After != "" {
				if f.After, err = ids.Parse("ptk", in.After); err != nil {
					return nil, err
				}
			}
			out, err := s.Tasks(ctx, p, f)
			if err != nil {
				return nil, err
			}
			if !seesPerson(p) && !p.Access.Can(authz.PrivacyFulfil) {
				for i := range out {
					out[i].Proof = ""
				}
			}
			return &struct{ Body api.Page[Task] }{api.PageOf(out, in.Limit.Limit, func(t Task) string { return t.ID })}, nil
		})
	api.Register(a, api.Op{ID: "privacy-task-complete", Method: http.MethodPost, Path: base + "/tasks/{id}/complete", Tag: tag, Summary: "Report the work of a task with its proof", Permission: authz.PrivacyFulfil},
		func(ctx context.Context, p *authn.Principal, in *struct {
			RequestPath
			Body Completion
		}) (*struct{}, error) {
			id, err := ids.Parse("ptk", in.ID)
			if err != nil {
				return nil, err
			}
			return nil, s.Complete(ctx, p, id, in.Body)
		})

	api.Register(a, api.Op{ID: "privacy-holds", Method: http.MethodGet, Path: base + "/holds", Tag: tag, Summary: "Legal holds", Permission: authz.PrivacyRead, Secret: true},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*items[Hold], error) {
			out, err := s.Holds(ctx, p)
			return listOf(out), err
		})
	api.Register(a, api.Op{ID: "privacy-hold-propose", Method: http.MethodPost, Path: base + "/holds", Tag: tag, Summary: "Propose a legal hold", Permission: authz.PrivacyWork, Status: http.StatusCreated, Secret: true},
		func(ctx context.Context, p *authn.Principal, in *struct{ Body NewHold }) (*struct{ Body *Hold }, error) {
			out, err := s.ProposeHold(ctx, p, in.Body)
			return &struct{ Body *Hold }{out}, err
		})
	for _, action := range []string{"approve", "end"} {
		api.Register(a, api.Op{ID: "privacy-hold-" + action, Method: http.MethodPost, Path: base + "/holds/{id}/" + action, Tag: tag,
			Summary: map[string]string{"approve": "Approve a hold that somebody else proposed", "end": "End a hold"}[action], Permission: authz.PrivacyApprove, StepUp: true, Secret: true},
			func(ctx context.Context, p *authn.Principal, in *RequestPath) (*struct{ Body *Hold }, error) {
				id, err := ids.Parse("phd", in.ID)
				if err != nil {
					return nil, err
				}
				out, err := s.DecideHold(ctx, p, id, action)
				return &struct{ Body *Hold }{out}, err
			})
	}
}
