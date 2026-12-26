package cloudstore

import (
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/ctlplne/datactl/internal/connector"
)

// Object kinds of a cloud account.
const (
	KindAccount = "cloud_account"
	KindRegion  = "cloud_region"
	KindService = "cloud_service"
	KindStore   = "data_store"
)

// ContainerKinds are the kinds that only hold other objects.
var ContainerKinds = []string{KindAccount, KindRegion, KindService}

// Answer is a fact that may be unknown. Unknown is never taken as the safe
// answer.
type Answer string

// The answers.
const (
	Yes     Answer = "yes"
	No      Answer = "no"
	Unknown Answer = "unknown"
)

// Attribute names of a data store. The coverage report reads them.
const (
	AttrProvider      = "provider"       // aws, azure or gcp
	AttrType          = "store_type"     // for example rds_instance
	AttrCategory      = "category"       // object, relational, nosql, search, cache, file, block, stream, queue, secret, analytics, ai or copy
	AttrEngine        = "engine"         //
	AttrVersion       = "engine_version" //
	AttrEndpoints     = "endpoints"      // host:port, separated by spaces
	AttrPublic        = "public"         // an Answer: configured to be reachable or readable by anyone
	AttrPublicReasons = "public_reasons" //
	AttrEncrypted     = "encrypted"      // an Answer: encrypted at rest
	AttrKey           = "encryption_key" //
	AttrBackup        = "backup"         // an Answer: a backup or copy by the provider exists or is scheduled
	AttrBackupNote    = "backup_note"    //
	AttrCopyOf        = "copy_of"        // ID of the store that this is a snapshot or copy of
	AttrSharedWith    = "shared_with"    // accounts that received access to the store or a copy of it
	AttrLastUsed      = "last_used"      // RFC 3339, only where the provider says it
	AttrUnread        = "unread"         // what could not be read about this store
	AttrName          = "store_name"     // the provider's name, without region or account
	AttrAccount       = "account"        //
	TagPrefix         = "tag."
)

// Endpoint is one address at which a store takes connections.
type Endpoint struct {
	Host string
	Port int
}

// Store is one data store of a cloud account.
type Store struct {
	ID, Type, Category, Name string
	Account, Region          string
	Engine, Version          string
	Endpoints                []Endpoint
	Public                   Answer
	PublicReasons            []string
	Encrypted                Answer
	Key                      string
	Backup                   Answer
	BackupNote               string
	CopyOf                   string
	SharedWith               []string
	Size                     int64
	Created, LastUsed        time.Time
	Tags                     map[string]string
	Unread                   []string
	Extra                    map[string]string
}

// Bounds of what is kept of one store.
const (
	maxTags = 50
	maxText = 512
)

// Miss notes something that could not be read about the store.
func (s *Store) Miss(what string) {
	if !slices.Contains(s.Unread, what) && len(s.Unread) < 20 {
		s.Unread = append(s.Unread, what)
	}
}

// Expose records a way in which anyone can reach the store.
func (s *Store) Expose(reason string) {
	s.Public = Yes
	if !slices.Contains(s.PublicReasons, reason) && len(s.PublicReasons) < 10 {
		s.PublicReasons = append(s.PublicReasons, reason)
	}
}

// Doubt records that reachability by anyone is not settled. A store that is
// already known to be exposed stays so.
func (s *Store) Doubt(reason string) {
	if s.Public != Yes {
		s.Public = Unknown
		if !slices.Contains(s.PublicReasons, reason) && len(s.PublicReasons) < 10 {
			s.PublicReasons = append(s.PublicReasons, reason)
		}
	}
}

// Share records another account that received access.
func (s *Store) Share(account string) {
	if account != "" && account != s.Account && !slices.Contains(s.SharedWith, account) && len(s.SharedWith) < 50 {
		s.SharedWith = append(s.SharedWith, account)
	}
}

func clip(v string) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, v)
	if len(v) <= maxText {
		return v
	}
	return strings.ToValidUTF8(v[:maxText], "")
}

// Object is the store as the inventory keeps it, below the given service node.
func (s Store) Object(provider, parent, path string) connector.Object {
	a := map[string]string{}
	set := func(k, v string) {
		if v != "" {
			a[k] = clip(v)
		}
	}
	answer := func(k string, v Answer) {
		if v == "" {
			v = Unknown
		}
		a[k] = string(v)
	}
	// What the provider knows of the store, first, so that it cannot replace a
	// fact of the list below.
	keys := make([]string, 0, len(s.Tags))
	for k := range s.Tags {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys[:min(len(keys), maxTags)] {
		a[TagPrefix+clip(k)] = clip(s.Tags[k])
	}
	for k, v := range s.Extra {
		set(k, v)
	}
	set(AttrProvider, provider)
	set(AttrType, s.Type)
	set(AttrCategory, s.Category)
	set(AttrName, s.Name)
	set(AttrAccount, s.Account)
	set(AttrEngine, s.Engine)
	set(AttrVersion, s.Version)
	eps := make([]string, 0, len(s.Endpoints))
	for _, e := range s.Endpoints {
		if e.Host == "" {
			continue
		}
		v := strings.ToLower(e.Host)
		if e.Port != 0 {
			v += ":" + strconv.Itoa(e.Port)
		}
		eps = append(eps, v)
	}
	set(AttrEndpoints, strings.Join(eps, " "))
	answer(AttrPublic, s.Public)
	set(AttrPublicReasons, strings.Join(s.PublicReasons, "; "))
	answer(AttrEncrypted, s.Encrypted)
	set(AttrKey, s.Key)
	answer(AttrBackup, s.Backup)
	set(AttrBackupNote, s.BackupNote)
	set(AttrCopyOf, s.CopyOf)
	shared := slices.Clone(s.SharedWith)
	slices.Sort(shared)
	set(AttrSharedWith, strings.Join(shared, " "))
	if !s.LastUsed.IsZero() {
		set(AttrLastUsed, s.LastUsed.UTC().Format(time.RFC3339))
	}
	set(AttrUnread, strings.Join(s.Unread, "; "))
	return connector.Object{
		Ref:    connector.Ref{Account: s.Account, Region: s.Region, Namespace: s.Type, ID: s.ID, Path: path},
		Parent: parent, Kind: KindStore, Name: clip(s.Name), Size: s.Size, Created: s.Created,
		State: connector.StatePresent, Attributes: a,
	}
}
