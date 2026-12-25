package messenger_test

import (
	"context"
	"testing"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/messenger"
	"github.com/ctlplne/datactl/internal/notify"
	"github.com/ctlplne/datactl/internal/reviews"
)

// A reminder reaches the inbox and every channel on which the person confirmed
// an address, and no other channel.
func TestAReviewerIsRemindedOnTheirChannels(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "halden")
	root, _ := crypto.GenerateKey()
	km, err := keys.New(root)
	if err != nil {
		t.Fatal(err)
	}
	post := messenger.New(&notify.Service{DB: e.DB, Keys: km, PublicURL: "https://datactl.example"})
	user, mail, unconfirmed := ids.New(), ids.New(), ids.New()
	note := reviews.Note{Key: "review/x/opened/u", Subject: "Access review: 3 decisions wait for you", Text: "Decide until Friday.", Link: "/reviews/x"}
	var channels []string
	err = e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		exec := func(sql string, args ...any) error { _, err := tx.Exec(ctx, sql, args...); return err }
		if err := exec("INSERT INTO users (tenant_id, id, email, display_name) VALUES ($1,$2,'olga@halden.example','Olga')", tenant.String(), user.String()); err != nil {
			return err
		}
		for i, c := range []ids.UUID{mail, unconfirmed} {
			if err := exec("INSERT INTO notify_channels (tenant_id, id, kind, name, scope) VALUES ($1,$2,'smtp',$3,'personal')", tenant.String(), c.String(), []string{"Mail", "Other"}[i]); err != nil {
				return err
			}
		}
		if err := exec("INSERT INTO notify_contacts (tenant_id, id, user_id, channel_id, address, verified_at) VALUES ($1,$2,$3,$4,'olga@halden.example', now())",
			tenant.String(), ids.New().String(), user.String(), mail.String()); err != nil {
			return err
		}
		// Twice: the same note is stored once.
		for range 2 {
			if err := post.Review(ctx, tx, tenant, user, note); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, "SELECT COALESCE(channel_id::text, 'inbox') FROM notify_deliveries WHERE recipient_id = $1 ORDER BY 1", user.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c string
			if err := rows.Scan(&c); err != nil {
				return err
			}
			channels = append(channels, c)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(channels) != 2 || channels[0] != mail.String() || channels[1] != "inbox" {
		t.Fatalf("delivered to %v", channels)
	}
}
