package notify

import (
	"context"
	"net/http"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

type body[T any] struct{ Body T }

// TestChannel sends a test message through a channel. A shared channel gets
// it as it is; a personal channel sends it to the person who asked, at their
// verified addresses.
func (s *Service) TestChannel(ctx context.Context, p *authn.Principal, id ids.UUID) (*Delivery, error) {
	var out Delivery
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		ch, err := s.loadChannel(ctx, tx, id)
		if err != nil {
			return err
		}
		m := Message{Channel: id, Key: "test:" + ids.New().String(), Subject: "datactl test message", Severity: "info",
			Text: "This is a test of the notification channel " + ch.Name + ". Nothing needs to be done.", Ref: Ref{Type: "notify_channel", ID: ids.Format("ntc", id)}}
		if ch.Scope == "personal" {
			m.Recipient = p.ID
		}
		did, err := s.Enqueue(ctx, tx, p.Tenant, m)
		if err != nil {
			return err
		}
		out, err = s.loadDelivery(ctx, tx, did)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ChannelDeliveries lists the latest deliveries on a channel, newest first.
func (s *Service) ChannelDeliveries(ctx context.Context, p *authn.Principal, channel, after ids.UUID, limit int) ([]Delivery, error) {
	out := []Delivery{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var a *string
		if !after.IsNil() {
			t := after.String()
			a = &t
		}
		rows, err := tx.Query(ctx, "SELECT "+deliveryColumns+deliveryFrom+"WHERE d.channel_id = $1 AND ($2::uuid IS NULL OR d.id < $2) ORDER BY d.id DESC LIMIT $3", channel.String(), a, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanDelivery(rows)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// Overview is the health of notifications for the console.
type Overview struct {
	Channels  []ChannelHealth `json:"channels"`
	Problems  []string        `json:"problems" doc:"One sentence for each channel that needs attention"`
	Uncovered []Uncovered     `json:"uncovered" doc:"People whom only the inbox can reach, because they have no verified address on a personal channel"`
}

// Register adds the notification operations to the API.
func (s *Service) Register(a *api.API) {
	const tag = "Notifications"
	chanID := func(in string) (ids.UUID, error) { return ids.Parse("ntc", in) }
	api.Register(a, api.Op{ID: "list-notify-channels", Method: http.MethodGet, Path: "/api/v1/notify/channels", Tag: tag, Permission: authz.SettingsManage, Summary: "List notification channels"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[[]Channel], error) {
			l, err := s.ListChannels(ctx, p)
			return &body[[]Channel]{l}, err
		})
	type createIn struct{ Body ChannelInput }
	api.Register(a, api.Op{ID: "create-notify-channel", Method: http.MethodPost, Path: "/api/v1/notify/channels", Tag: tag, Permission: authz.SettingsManage, StepUp: true, Status: http.StatusCreated, Secret: true,
		Summary:     "Add a notification channel",
		Description: "Mail, signed webhook, Slack, Microsoft Teams or PagerDuty. Secrets are sealed or referenced and are never returned. A new webhook channel without a signing secret gets one that is shown once."},
		func(ctx context.Context, p *authn.Principal, in *createIn) (*body[Created], error) {
			c, err := s.CreateChannel(ctx, p, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Created]{*c}, nil
		})
	api.Register(a, api.Op{ID: "get-notify-channel", Method: http.MethodGet, Path: "/api/v1/notify/channels/{id}", Tag: tag, Permission: authz.SettingsManage, Summary: "Show a channel with its status"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Channel], error) {
			id, err := chanID(in.ID)
			if err != nil {
				return nil, err
			}
			c, err := s.GetChannel(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[Channel]{*c}, nil
		})
	type patchIn struct {
		api.PathID
		Body ChannelPatch
	}
	api.Register(a, api.Op{ID: "update-notify-channel", Method: http.MethodPatch, Path: "/api/v1/notify/channels/{id}", Tag: tag, Permission: authz.SettingsManage, Summary: "Rename, enable or disable a channel"},
		func(ctx context.Context, p *authn.Principal, in *patchIn) (*body[Channel], error) {
			id, err := chanID(in.ID)
			if err != nil {
				return nil, err
			}
			c, err := s.UpdateChannel(ctx, p, id, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Channel]{*c}, nil
		})
	type retargetIn struct {
		api.PathID
		Body Retarget
	}
	api.Register(a, api.Op{ID: "retarget-notify-channel", Method: http.MethodPost, Path: "/api/v1/notify/channels/{id}/target", Tag: tag, Permission: authz.SettingsManage, StepUp: true,
		Summary:     "Change where a channel connects to or its credentials",
		Description: "Replaces the settings. Secrets that are not named stay; an empty value removes one. A signing secret changes only through rotation."},
		func(ctx context.Context, p *authn.Principal, in *retargetIn) (*body[Channel], error) {
			id, err := chanID(in.ID)
			if err != nil {
				return nil, err
			}
			c, err := s.RetargetChannel(ctx, p, id, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Channel]{*c}, nil
		})
	type rotateIn struct {
		api.PathID
		Body struct {
			Secret string `json:"secret,omitempty" maxLength:"4096" doc:"The new signing secret. Leave out to have datactl make one"`
		}
	}
	api.Register(a, api.Op{ID: "rotate-notify-secret", Method: http.MethodPost, Path: "/api/v1/notify/channels/{id}/rotate", Tag: tag, Permission: authz.SettingsManage, StepUp: true, Secret: true,
		Summary:     "Rotate the signing secret of a webhook channel",
		Description: "Messages carry signatures for both the new and the old secret until the overlap ends, 24 hours by default, so that the receiver can switch without losing a message."},
		func(ctx context.Context, p *authn.Principal, in *rotateIn) (*body[Rotated], error) {
			id, err := chanID(in.ID)
			if err != nil {
				return nil, err
			}
			r, err := s.RotateSecret(ctx, p, id, in.Body.Secret)
			if err != nil {
				return nil, err
			}
			return &body[Rotated]{*r}, nil
		})
	api.Register(a, api.Op{ID: "delete-notify-channel", Method: http.MethodDelete, Path: "/api/v1/notify/channels/{id}", Tag: tag, Permission: authz.SettingsManage, StepUp: true, Status: http.StatusNoContent,
		Summary: "Delete a channel", Description: "Messages that still wait for this channel fail with a clear reason. History stays."},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*struct{}, error) {
			id, err := chanID(in.ID)
			if err != nil {
				return nil, err
			}
			return nil, s.DeleteChannel(ctx, p, id)
		})
	api.Register(a, api.Op{ID: "test-notify-channel", Method: http.MethodPost, Path: "/api/v1/notify/channels/{id}/test", Tag: tag, Permission: authz.SettingsManage, Status: http.StatusAccepted,
		Summary:     "Send a test message through a channel",
		Description: "Returns the delivery, which starts as queued. Read the channel's deliveries to see what became of it."},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Delivery], error) {
			id, err := chanID(in.ID)
			if err != nil {
				return nil, err
			}
			d, err := s.TestChannel(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[Delivery]{*d}, nil
		})
	type delIn struct {
		api.PathID
		api.Limit
		After string `query:"after" maxLength:"40"`
	}
	api.Register(a, api.Op{ID: "list-notify-deliveries", Method: http.MethodGet, Path: "/api/v1/notify/channels/{id}/deliveries", Tag: tag, Permission: authz.SettingsManage, Summary: "List what was sent through a channel"},
		func(ctx context.Context, p *authn.Principal, in *delIn) (*body[api.Page[Delivery]], error) {
			id, err := chanID(in.ID)
			if err != nil {
				return nil, err
			}
			var after ids.UUID
			if in.After != "" {
				if after, err = ids.Parse("ntf", in.After); err != nil {
					return nil, err
				}
			}
			l, err := s.ChannelDeliveries(ctx, p, id, after, in.Limit.Limit+1)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Delivery]]{api.PageOf(l, in.Limit.Limit, func(d Delivery) string { return d.ID })}, nil
		})
	api.Register(a, api.Op{ID: "get-notify-overview", Method: http.MethodGet, Path: "/api/v1/notify/overview", Tag: tag, Permission: authz.SettingsManage,
		Summary: "Show the health of channels and the people who have no verified address"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[Overview], error) {
			o := Overview{}
			err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
				if o.Channels, err = s.Health(ctx, tx); err != nil {
					return err
				}
				o.Problems = []string{}
				for _, h := range o.Channels {
					if h.Summary != "" {
						o.Problems = append(o.Problems, h.Summary)
					}
				}
				o.Uncovered, err = s.Uncovered(ctx, tx)
				return err
			})
			return &body[Overview]{o}, err
		})

	// The inbox and the own addresses belong to every signed-in person.
	type inboxIn struct {
		api.Limit
		After  string `query:"after" maxLength:"40"`
		Unread bool   `query:"unread" doc:"Only messages that were not opened"`
	}
	type inboxOut struct {
		Page   api.Page[InboxItem] `json:"page"`
		Unread int                 `json:"unread" doc:"Messages that were stored and not opened, all pages together"`
	}
	api.Register(a, api.Op{ID: "list-inbox", Method: http.MethodGet, Path: "/api/v1/notify/inbox", Tag: tag, SignedIn: true, Summary: "List your messages"},
		func(ctx context.Context, p *authn.Principal, in *inboxIn) (*body[inboxOut], error) {
			f := InboxFilter{Unread: in.Unread, Limit: in.Limit.Limit + 1}
			var err error
			if in.After != "" {
				if f.After, err = ids.Parse("ntf", in.After); err != nil {
					return nil, err
				}
			}
			items, n, err := s.Inbox(ctx, p, f)
			if err != nil {
				return nil, err
			}
			return &body[inboxOut]{inboxOut{Page: api.PageOf(items, in.Limit.Limit, func(i InboxItem) string { return i.ID }), Unread: n}}, nil
		})
	api.Register(a, api.Op{ID: "read-inbox-message", Method: http.MethodPost, Path: "/api/v1/notify/inbox/{id}/read", Tag: tag, SignedIn: true, Summary: "Mark one of your messages as read"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[InboxItem], error) {
			id, err := ids.Parse("ntf", in.ID)
			if err != nil {
				return nil, err
			}
			it, err := s.MarkRead(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[InboxItem]{*it}, nil
		})
	type readAll struct {
		Marked int `json:"marked"`
	}
	api.Register(a, api.Op{ID: "read-all-inbox", Method: http.MethodPost, Path: "/api/v1/notify/inbox/read-all", Tag: tag, SignedIn: true, Summary: "Mark all of your messages as read"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[readAll], error) {
			n, err := s.MarkAllRead(ctx, p)
			return &body[readAll]{readAll{n}}, err
		})
	api.Register(a, api.Op{ID: "list-personal-notify-channels", Method: http.MethodGet, Path: "/api/v1/notify/personal-channels", Tag: tag, SignedIn: true, Summary: "List channels that take your own addresses"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[[]PersonalChannel], error) {
			l, err := s.PersonalChannels(ctx, p)
			return &body[[]PersonalChannel]{l}, err
		})
	api.Register(a, api.Op{ID: "list-contacts", Method: http.MethodGet, Path: "/api/v1/notify/contacts", Tag: tag, SignedIn: true, Summary: "List your addresses and whether they are verified"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[[]Contact], error) {
			l, err := s.Contacts(ctx, p)
			return &body[[]Contact]{l}, err
		})
	type addIn struct {
		Body struct {
			Channel string `json:"channel_id" maxLength:"40"`
			Address string `json:"address" minLength:"3" maxLength:"320"`
		}
	}
	api.Register(a, api.Op{ID: "add-contact", Method: http.MethodPost, Path: "/api/v1/notify/contacts", Tag: tag, SignedIn: true, Status: http.StatusCreated,
		Summary:     "Add an address and have a code sent to it",
		Description: "Until the code is confirmed, the address receives nothing else. Codes work for 15 minutes; at most five an hour."},
		func(ctx context.Context, p *authn.Principal, in *addIn) (*body[Contact], error) {
			ch, err := ids.Parse("ntc", in.Body.Channel)
			if err != nil {
				return nil, err
			}
			c, err := s.AddContact(ctx, p, ch, in.Body.Address)
			if err != nil {
				return nil, err
			}
			return &body[Contact]{*c}, nil
		})
	type verifyIn struct {
		api.PathID
		Body struct {
			Code string `json:"code" minLength:"4" maxLength:"12"`
		}
	}
	api.Register(a, api.Op{ID: "verify-contact", Method: http.MethodPost, Path: "/api/v1/notify/contacts/{id}/verify", Tag: tag, SignedIn: true, Summary: "Confirm an address with the code that arrived there"},
		func(ctx context.Context, p *authn.Principal, in *verifyIn) (*body[Contact], error) {
			id, err := ids.Parse("nct", in.ID)
			if err != nil {
				return nil, err
			}
			c, err := s.VerifyContact(ctx, p, id, in.Body.Code)
			if err != nil {
				return nil, err
			}
			return &body[Contact]{*c}, nil
		})
	api.Register(a, api.Op{ID: "resend-contact-code", Method: http.MethodPost, Path: "/api/v1/notify/contacts/{id}/code", Tag: tag, SignedIn: true, Summary: "Send a new code to an address that is not verified"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Contact], error) {
			id, err := ids.Parse("nct", in.ID)
			if err != nil {
				return nil, err
			}
			c, err := s.ResendCode(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[Contact]{*c}, nil
		})
	api.Register(a, api.Op{ID: "delete-contact", Method: http.MethodDelete, Path: "/api/v1/notify/contacts/{id}", Tag: tag, SignedIn: true, Status: http.StatusNoContent, Summary: "Remove one of your addresses"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*struct{}, error) {
			id, err := ids.Parse("nct", in.ID)
			if err != nil {
				return nil, err
			}
			return nil, s.DeleteContact(ctx, p, id)
		})

	type receiptIn struct {
		Tenant  string `path:"tenant" maxLength:"40"`
		ID      string `path:"id" maxLength:"40"`
		Receipt string `header:"Datactl-Receipt" maxLength:"300" doc:"t=<unix>,v1=<hmac> over receipt:<message id> with the channel's secret"`
	}
	api.Register(a, api.Op{ID: "confirm-notify-receipt", Method: http.MethodPost, Path: "/api/v1/notify/receipts/{tenant}/{id}", Tag: tag, Public: true, Status: http.StatusNoContent,
		Summary:     "Confirm that a webhook receiver has a message",
		Description: "For webhook receivers that cannot answer with the receipt at once. The signature uses the channel's shared secret, so the operation needs no sign-in. A wrong signature is refused in the same way as an unknown message."},
		func(ctx context.Context, _ *authn.Principal, in *receiptIn) (*struct{}, error) {
			tenant, err := ids.Parse("ten", in.Tenant)
			if err != nil {
				return nil, ErrReceipt
			}
			id, err := ids.Parse("ntf", in.ID)
			if err != nil {
				return nil, ErrReceipt
			}
			return nil, s.AcceptReceipt(ctx, tenant, id, in.Receipt)
		})
}
