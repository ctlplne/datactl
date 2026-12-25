package awsaccount

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/backup"

	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

// maxRecoveryPoints bounds the recovery points that are read of one region.
const maxRecoveryPoints = 200_000

// vault is one vault of AWS Backup.
type vault struct {
	arn, name, key, policy string
	points                 int
	unread                 []string
}

// backupSet is what AWS Backup keeps in one region of one account. It is read
// once per listing: the vaults are stores, and the resources that have a
// recovery point are backed up.
type backupSet struct {
	once      sync.Once
	vaults    []vault
	protected map[string]time.Time // resource ARN to the newest recovery point
	err       error                // the list of vaults or of a vault's points is not complete
}

func (l *lister) backups(ctx context.Context) *backupSet {
	key := l.a.id + "/" + l.region
	l.s.mu.Lock()
	b := l.s.backups[key]
	if b == nil {
		b = &backupSet{}
		l.s.backups[key] = b
	}
	l.s.mu.Unlock()
	b.once.Do(func() { b.err = l.readBackups(ctx, b) })
	return b
}

func (l *lister) readBackups(ctx context.Context, b *backupSet) error {
	c := backup.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *backup.Options) { o.BaseEndpoint = host("backup", l.region) })
	b.protected = map[string]time.Time{}
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListBackupVaults(ctx, &backup.ListBackupVaultsInput{NextToken: token, MaxResults: aws.Int32(100)})
		if err != nil {
			return nil, err
		}
		for _, x := range r.BackupVaultList {
			b.vaults = append(b.vaults, vault{arn: aws.ToString(x.BackupVaultArn), name: aws.ToString(x.BackupVaultName), key: aws.ToString(x.EncryptionKeyArn)})
		}
		if len(b.vaults) > 1000 {
			return nil, cloudstore.ErrTooMany
		}
		return r.NextToken, nil
	})
	if err != nil {
		return l.s.failed("backup:ListBackupVaults", err)
	}
	var later error
	total := 0
	for i := range limit(ctx, b.vaults) {
		v := &b.vaults[i]
		err := pages(ctx, func(token *string) (*string, error) {
			r, err := c.ListRecoveryPointsByBackupVault(ctx, &backup.ListRecoveryPointsByBackupVaultInput{BackupVaultName: &v.name, NextToken: token, MaxResults: aws.Int32(1000)})
			if err != nil {
				return nil, err
			}
			for _, p := range r.RecoveryPoints {
				v.points++
				// A recovery point that failed or is gone protects nothing.
				if s := string(p.Status); s != "COMPLETED" {
					continue
				}
				arn, at := aws.ToString(p.ResourceArn), aws.ToTime(p.CreationDate)
				if at.After(b.protected[arn]) || b.protected[arn].IsZero() {
					b.protected[arn] = at
				}
			}
			if total += len(r.RecoveryPoints); total > maxRecoveryPoints {
				return nil, cloudstore.ErrTooMany
			}
			return r.NextToken, nil
		})
		if err != nil {
			later = l.s.failed("backup:ListRecoveryPointsByBackupVault", err)
			v.unread = append(v.unread, reason(later))
		}
		p, err := c.GetBackupVaultAccessPolicy(ctx, &backup.GetBackupVaultAccessPolicyInput{BackupVaultName: &v.name})
		switch {
		case hasCode(err, "ResourceNotFoundException"):
		case err != nil:
			v.unread = append(v.unread, reason(l.s.failed("backup:GetBackupVaultAccessPolicy", err)))
		default:
			v.policy = aws.ToString(p.Policy)
		}
	}
	return later
}

// addBackup records that AWS Backup holds a copy of a store.
func (l *lister) addBackup(ctx context.Context, st *cloudstore.Store) {
	if st.Category == "copy" {
		return
	}
	b := l.backups(ctx)
	if _, ok := b.protected[st.ID]; ok {
		st.Backup, st.BackupNote = cloudstore.Yes, "AWS Backup holds a recovery point"
		return
	}
	if b.err != nil && st.Backup != cloudstore.Yes {
		// Whether a vault holds a copy is not known.
		st.Backup, st.BackupNote = cloudstore.Unknown, "the vaults of AWS Backup could not be read"
		st.Miss(reason(b.err))
	}
}

// listBackupVaults emits the vaults of AWS Backup as stores of copies.
func listBackupVaults(ctx context.Context, l *lister) error {
	b := l.backups(ctx)
	for _, v := range b.vaults {
		st := cloudstore.Store{ID: v.arn, Type: "backup_vault", Category: "copy", Name: v.name, Key: v.key, Encrypted: cloudstore.Yes,
			Public: cloudstore.No, Backup: cloudstore.Yes, Unread: v.unread, Extra: map[string]string{"recovery_points": itoa(v.points)}}
		if v.name == "" || strings.Contains(v.name, "/") {
			continue
		}
		resourcePolicy(&st, v.policy)
		if err := l.store(ctx, st, v.policy); err != nil {
			return err
		}
	}
	return b.err
}
