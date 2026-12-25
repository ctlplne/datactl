package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/backup"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/evalpg"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/server"
)

var backupCommands = []command{
	{name: "new-key", summary: "Create the recovery key that opens backups", run: backupNewKey},
	{name: "create", summary: "Write a backup now, or again and again with --every", run: backupCreate},
	{name: "list", summary: "Show the backups in a directory", run: backupList},
	{name: "check", summary: "Open a backup completely and verify it, without a database", run: backupCheck},
	{name: "drill", summary: "Restore a backup into a throwaway database and start datactl on it", run: backupDrill},
}

func backupCommand(ctx context.Context, args []string) error {
	if len(args) > 0 {
		for _, c := range backupCommands {
			if c.name == args[0] {
				return c.run(ctx, args[1:])
			}
		}
	}
	fmt.Print("A backup is one encrypted file. The host that writes it has only the public part of\na recovery key, so it cannot read its own backups. Keep the secret part elsewhere.\n\nUsage: datactl backup <command> [flags]\n\n")
	for _, c := range backupCommands {
		fmt.Printf("  %-10s %s\n", c.name, c.summary)
	}
	fmt.Print("\nTo restore, run \"datactl restore --help\".\n")
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		return nil
	}
	return errUsage
}

// many collects a flag that may be given more than once.
type many []string

func (m *many) String() string     { return strings.Join(*m, ",") }
func (m *many) Set(s string) error { *m = append(*m, s); return nil }

// place finds the database and the root key of an installation.
type place struct {
	config, data, database, rootKey *string
}

func placeFlags(fs *flag.FlagSet) place {
	return place{
		config:   fs.String("config", "", "YAML configuration file of the server"),
		data:     fs.String("data", dataHome(), "data directory of a \"datactl start\" installation, used without --config and --database"),
		database: fs.String("database", os.Getenv("DATACTL_BACKUP_DATABASE_URL"), "PostgreSQL address of the role datactl_backup or of the schema owner"),
		rootKey:  fs.String("root-key-file", "", "file with the root key (default: from the configuration or the data directory)"),
	}
}

func (p place) find() (dsn, keyFile, configFile string, err error) {
	dsn, keyFile, configFile = *p.database, *p.rootKey, *p.config
	if configFile != "" {
		cfg, err := server.Load(configFile)
		if err != nil {
			return "", "", "", err
		}
		if keyFile == "" {
			keyFile = cfg.RootKeyFile
		}
		if dsn == "" {
			dsn = cfg.Database.OwnerURL
		}
	}
	if dsn == "" {
		if configFile != "" {
			return "", "", "", errors.New("give --database: the address of the role datactl_backup, which can read everything and change nothing")
		}
		if dsn, err = evalpg.RunningOwnerDSN(filepath.Join(*p.data, "postgres")); err != nil {
			return "", "", "", fmt.Errorf("start datactl first, or give --database: %w", err)
		}
	}
	if keyFile == "" {
		keyFile = filepath.Join(*p.data, "root.key")
	}
	return dsn, keyFile, configFile, nil
}

func backupNewKey(_ context.Context, args []string) error {
	fs := flags("backup new-key", "Creates a recovery key: recovery.key opens every backup made for it, recovery.pub is for the host that writes backups.\nMove recovery.key off this host, for example into a safe or another password manager. Nobody can replace a lost one.\nWith --shares the key is split, so that several people have to come together to use it.")
	dir := fs.String("out", ".", "directory for the files")
	shares := fs.Int("shares", 0, "split the secret into this many shares instead of one file")
	need := fs.Int("need", 0, "how many shares are needed to restore")
	root := fs.String("root-key-file", "", "also write signer.pub, which tells real backups of this installation from forged ones")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	k := crypto.NewRecoveryKey()
	write := func(name, text string, mode os.FileMode) error {
		f, err := os.OpenFile(filepath.Join(*dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return err
		}
		_, werr := f.WriteString(text + "\n")
		return errors.Join(werr, f.Sync(), f.Close())
	}
	if *shares > 0 {
		parts, err := k.Split(*shares, *need)
		if err != nil {
			return err
		}
		for i, p := range parts {
			if err := write(fmt.Sprintf("recovery-share-%d-of-%d", i+1, *shares), p, 0o600); err != nil {
				return err
			}
		}
		fmt.Printf("Wrote %d shares. Any %d of them open the backups. Give each to another person, and keep none on this host.\n", *shares, *need)
	} else {
		if err := write("recovery.key", k.Text(), 0o600); err != nil {
			return err
		}
		fmt.Println("Wrote recovery.key. Move it off this host now: with it and a backup anybody has everything that datactl has.")
	}
	if err := write("recovery.pub", k.Recipient().Text(), 0o644); err != nil {
		return err
	}
	fmt.Printf("Wrote recovery.pub (key %s) for \"datactl backup create --recovery-key recovery.pub\".\n", k.Recipient().ID())
	if *root != "" {
		key, _, err := server.RootKey(*root, false)
		if err != nil {
			return err
		}
		s, err := backup.SignerOf(key)
		if err != nil {
			return err
		}
		if err := write("signer.pub", s.Public().Text(), 0o644); err != nil {
			return err
		}
		fmt.Println("Wrote signer.pub. Keep it with the recovery key: a restore uses it to refuse forged backups.")
	}
	return nil
}

func backupCreate(ctx context.Context, args []string) error {
	fs := flags("backup create", "Writes a backup while datactl works. It holds the database, the root key and the configuration file, sealed for the recovery key.")
	p := placeFlags(fs)
	to := fs.String("to", "", "where backups go, ideally on another system: "+placeHelp)
	at := addStoreFlags(fs)
	var recipients many
	fs.Var(&recipients, "recovery-key", "file with a public recovery key; give it again for more keys, any of which opens the backup")
	keep := fs.Duration("keep", 30*24*time.Hour, "delete older backups of this installation, but never the last three; 0 keeps all")
	every := fs.Duration("every", 0, "keep running and write a backup this often, for example 15m")
	level := fs.String("log-level", "info", "debug, info, warn or error")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *to == "" || len(recipients) == 0 {
		return errors.New("give --to and --recovery-key; create a recovery key with \"datactl backup new-key\"")
	}
	keys, err := recipientKeys(recipients)
	if err != nil {
		return err
	}
	store, err := at.open(*to)
	if err != nil {
		return err
	}
	cfg := server.Defaults()
	cfg.Log.Level = *level
	w := writer{to: store, keys: keys, keep: *keep, log: cfg.Logger()}
	once := func() error {
		dsn, keyFile, configFile, err := p.find()
		if err != nil {
			return err
		}
		return w.write(ctx, dsn, keyFile, configFile)
	}
	if *every <= 0 {
		return once()
	}
	return repeat(ctx, *every, w.log, once)
}

func recipientKeys(files []string) ([]crypto.RecipientKey, error) {
	var keys []crypto.RecipientKey
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		k, err := crypto.ParseRecipientKey(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// writer writes backups of one installation to one place.
type writer struct {
	to   backup.Store
	keys []crypto.RecipientKey
	keep time.Duration
	log  *slog.Logger
}

func (w writer) write(ctx context.Context, dsn, keyFile, configFile string) error {
	text, err := os.ReadFile(keyFile)
	if err != nil {
		return fmt.Errorf("root key: %w", err)
	}
	root, err := crypto.ParseKey(string(text))
	if err != nil {
		return err
	}
	files := map[string]string{}
	if configFile != "" {
		files["datactl.yaml"] = configFile
	}
	r, err := backup.Create(ctx, backup.Options{Database: dsn, Root: root, RootText: string(text), Recipients: w.keys, Files: files, Store: w.to, Log: w.log})
	if err != nil {
		return err
	}
	w.log.Info("backup written", "file", r.Name, "place", r.Place, "rows", r.Manifest.Rows(), "bytes", r.Bytes, "up_to", r.Manifest.SnapshotAt.UTC().Format(time.RFC3339), "took", r.Took.Round(time.Millisecond))
	gone, err := backup.Prune(ctx, w.to, r.Manifest.Instance, w.keep, time.Now())
	if err != nil {
		return fmt.Errorf("the backup is written, but old ones could not be deleted: %w", err)
	}
	if len(gone) > 0 {
		w.log.Info("deleted old backups", "count", len(gone))
	}
	return nil
}

// soon is how long after a failed backup the next try comes. It doubles with
// every failure in a row, up to the regular distance.
var soon = time.Minute

// repeat writes a backup now and then in regular steps until ctx ends. A disk
// that is not mounted yet or a store that restarts must not cost a whole step.
func repeat(ctx context.Context, every time.Duration, log *slog.Logger, once func() error) error {
	if every < time.Minute {
		return errors.New("a backup every minute is the most often")
	}
	failed := 0
	for due := time.Now(); ; {
		err := once()
		if ctx.Err() != nil {
			return nil //nolint:nilerr // it was told to stop, and that is why this one failed
		}
		for now := time.Now(); !due.After(now); {
			due = due.Add(every)
		}
		wait := time.Until(due)
		if err != nil {
			wait = min(wait, soon<<min(failed, 10))
			failed++
			log.Error("the backup failed", "error", err, "failed_in_a_row", failed, "next_try_in", wait.Round(time.Second).String())
		} else {
			failed = 0
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

func backupList(ctx context.Context, args []string) error {
	fs := flags("backup list", "Shows the complete backups in one place, newest first.")
	dir := fs.String("to", "", "where the backups are: "+placeHelp)
	at := addStoreFlags(fs)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("give --to")
	}
	store, err := at.open(*dir)
	if err != nil {
		return err
	}
	all, err := store.List(ctx)
	if err != nil {
		return err
	}
	for _, b := range all {
		f, err := store.Open(ctx, b.Name)
		if err != nil {
			return err
		}
		h, err := backup.ReadHeader(f)
		_ = f.Close()
		if err != nil {
			fmt.Printf("%s  not readable: %v\n", b.Name, err)
			continue
		}
		var ids []string
		for _, k := range h.Keys {
			ids = append(ids, k.KeyID)
		}
		fmt.Printf("%s  %s  %8.1f MB  datactl %s, schema step %d, opens with %s\n", h.CreatedAt.Local().Format("2006-01-02 15:04"), b.Name, float64(b.Bytes)/1e6, h.Version, h.Step, strings.Join(ids, " or "))
	}
	if len(all) == 0 {
		fmt.Printf("There is no backup in %s.\n", store.Place())
	}
	return nil
}

// secrets are the flags that open a backup.
type secrets struct {
	key, signer *string
	shares      *many
	any         *bool
}

func secretFlags(fs *flag.FlagSet) secrets {
	s := secrets{key: fs.String("key", "", "file with the recovery key"), shares: &many{},
		signer: fs.String("signer", "", "file with the public key that signs backups of this installation (signer.pub)"),
		any:    fs.Bool("any-signer", false, "accept a backup although nobody can say which installation signed it")}
	fs.Var(s.shares, "share", "file with a share of the recovery key; give it once for each share")
	return s
}

func (s secrets) read() (crypto.RecoveryKey, []crypto.PublicKey, error) {
	var k crypto.RecoveryKey
	var signers []crypto.PublicKey
	switch {
	case *s.key != "" && len(*s.shares) > 0:
		return k, nil, errors.New("give either --key or --share")
	case *s.key != "":
		b, err := os.ReadFile(*s.key)
		if err != nil {
			return k, nil, err
		}
		if k, err = crypto.ParseRecoveryKey(string(b)); err != nil {
			return k, nil, fmt.Errorf("%s: %w", *s.key, err)
		}
	case len(*s.shares) > 0:
		var texts []string
		for _, f := range *s.shares {
			b, err := os.ReadFile(f)
			if err != nil {
				return k, nil, err
			}
			texts = append(texts, string(b))
		}
		var err error
		if k, err = crypto.Combine(texts); err != nil {
			return k, nil, err
		}
	default:
		return k, nil, errors.New("give the recovery key with --key, or its shares with --share")
	}
	if *s.signer != "" {
		b, err := os.ReadFile(*s.signer)
		if err != nil {
			return k, nil, err
		}
		for l := range strings.Lines(string(b)) {
			if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			pub, err := crypto.ParsePublicKey(l)
			if err != nil || pub.Purpose != crypto.PurposeBackup {
				return k, nil, fmt.Errorf("%s does not hold a key that signs backups", *s.signer)
			}
			signers = append(signers, pub)
		}
	}
	return k, signers, nil
}

// oneFile takes the file argument from anywhere among the flags.
func oneFile(fs *flag.FlagSet, args []string) (string, error) {
	var file string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return "", parseError(err)
		}
		if args = fs.Args(); len(args) > 0 {
			if file != "" {
				fmt.Fprintf(os.Stderr, "unexpected argument %q\n", args[0])
				return "", errUsage
			}
			file, args = args[0], args[1:]
		}
	}
	if file == "" {
		fs.Usage()
		return "", errUsage
	}
	return file, nil
}

func backupCheck(ctx context.Context, args []string) error {
	fs := flagsFor("backup check", "FILE [flags]", "Opens a backup completely, compares every table with the signed manifest, follows the audit trails and tries the root key.\nIt needs no database. It does not prove that a restore works on your systems; \"datactl backup drill\" does.")
	sec, into, at := secretFlags(fs), resultFlags(fs), addStoreFlags(fs)
	file, err := oneFile(fs, args)
	if err != nil {
		return err
	}
	db, err := into()
	if err != nil {
		return err
	}
	key, signers, err := sec.read()
	if err != nil {
		return err
	}
	open, err := at.opener(ctx, file)
	if err != nil {
		return err
	}
	f, err := open()
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	started := time.Now()
	c, err := backup.Check(ctx, f, key, signers)
	if c != nil || db != "" {
		if nerr := noteRun(ctx, db, "check", file, started, c, err, nil); nerr != nil {
			return errors.Join(err, nerr)
		}
	}
	if err != nil {
		return err
	}
	describe(c, len(signers) > 0)
	return nil
}

// resultFlags name the installation whose console shows the result of a check
// or a drill. The returned function answers before the work starts.
func resultFlags(fs *flag.FlagSet) func() (string, error) {
	dsn := fs.String("database", "", "also record the result in this installation, so that the console shows it")
	data := fs.String("data", "", "the same for a \"datactl start\" installation that runs on this host: its data directory")
	return func() (string, error) {
		if *dsn != "" || *data == "" {
			return *dsn, nil
		}
		found, err := evalpg.RunningOwnerDSN(filepath.Join(*data, "postgres"))
		if err != nil {
			return "", fmt.Errorf("the result cannot be recorded in %s; start datactl there first, or leave --data out: %w", *data, err)
		}
		return found, nil
	}
}

func describe(c *backup.Checked, named bool) {
	m := c.Manifest
	fmt.Printf("The backup is complete and unchanged.\n\n  Installation     %s\n  Holds everything up to %s\n  Written by       datactl %s on PostgreSQL %s, schema step %d\n  Rows             %d in %d tables\n  Audit records    %d, every trail unbroken\n", m.Instance, m.SnapshotAt.Local().Format(time.RFC1123Z), m.Version, m.Postgres, m.Steps[len(m.Steps)-1].Version, m.Rows(), len(m.Tables), c.Events)
	switch {
	case c.SignerKnown:
		fmt.Println("  Signed by        the key that you named")
	case named:
		fmt.Printf("  Signed by        ANOTHER KEY than the one you named: %s\n", m.Signer)
	default:
		fmt.Printf("  Signed by        %s\n                   Compare this with signer.pub. Without that, it could be a backup that somebody forged.\n", m.Signer)
	}
	for _, l := range m.LeftOut {
		fmt.Printf("  Not included     %s: %s\n", l.Table, l.Why)
	}
}

func noteRun(ctx context.Context, dsn, kind, file string, started time.Time, c *backup.Checked, cause error, detail map[string]any) error {
	if dsn == "" {
		return nil
	}
	now := time.Now().UTC()
	place, name := splitPlace(file)
	r := backup.Run{ID: ids.New(), Kind: kind, Backup: ids.New(), State: "done", StartedAt: started.UTC(), FinishedAt: &now, Place: place, Name: name, Detail: detail}
	if c != nil {
		if id, err := ids.Parse("bkp", c.Manifest.ID); err == nil {
			r.Backup = id
		}
		r.SnapshotAt, r.Rows = &c.Manifest.SnapshotAt, c.Manifest.Rows()
	}
	if cause != nil {
		r.State, r.Problem = "failed", cause.Error()
	}
	if err := backup.Note(ctx, dsn, r); err != nil {
		return fmt.Errorf("the result could not be recorded: %w", err)
	}
	return nil
}

// checkpointsIn reads how far the audit trails had gone according to the
// checkpoints that the server wrote outside the database.
func checkpointsIn(dir string) (map[string]int64, error) {
	out := map[string]int64{}
	if dir == "" {
		return out, nil
	}
	names, err := filepath.Glob(filepath.Join(dir, "*.checkpoint"))
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			return nil, err
		}
		cp, err := audit.ReadCheckpoint(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		out[cp.Tenant] = max(out[cp.Tenant], cp.Seq)
	}
	return out, nil
}

type restoreFlags struct {
	secrets
	at          storeFlags
	tokens      *bool
	checkpoints *string
}

func restoreCommand(ctx context.Context, args []string) error {
	fs := flagsFor("restore", "FILE [flags]", "Restores a backup into an empty database. The whole backup is checked before anything is written.\n\nThe installation comes back held: gateways keep their last policy, and no change or message leaves datactl until a\nplatform administrator has looked at what the backup cannot know and released it in the console.\nSessions, API tokens, task grants and approvals that were open end with the restore.")
	f := restoreFlags{secrets: secretFlags(fs), at: addStoreFlags(fs), tokens: fs.Bool("keep-tokens", false, "leave personal API tokens valid, also those that were revoked after the backup"),
		checkpoints: fs.String("checkpoints", "", "directory with the audit checkpoints that the server wrote; shows how many audit records are missing")}
	dir := fs.String("data", "", "restore into a new data directory for \"datactl start\"")
	owner := fs.String("database", "", "restore into this empty PostgreSQL database, as the owner of the schema")
	app := fs.String("app-password-file", "", "with --database: set the password of the runtime role from this file")
	keyOut := fs.String("root-key-file", "", "with --database: where to write the root key")
	filesOut := fs.String("files", "", "with --database: directory for the configuration file from the backup")
	bin := fs.String("postgres-bin", "", "with --data: use initdb and postgres from this directory")
	archive := fs.String("postgres-archive", "", "with --data: bundled PostgreSQL archive")
	file, err := oneFile(fs, args)
	if err != nil {
		return err
	}
	if (*dir == "") == (*owner == "") {
		return errors.New("give either --data for \"datactl start\" or --database for your own PostgreSQL")
	}
	say := func(s string) { fmt.Println(s) }
	if *owner != "" {
		if *keyOut == "" {
			return errors.New("give --root-key-file: the server needs the root key from the backup")
		}
		if _, err := os.Stat(*keyOut); err == nil {
			return fmt.Errorf("%s exists; a restore never overwrites a root key", *keyOut)
		}
		r, err := runRestore(ctx, f, file, *owner, say)
		if err != nil {
			return err
		}
		if err := writeNew(*keyOut, r.Files[backup.RootKeyFile]); err != nil {
			return fmt.Errorf("the database is restored, but the root key could not be written: %w", err)
		}
		if *filesOut != "" {
			for name, b := range r.Files {
				if name == backup.RootKeyFile {
					continue
				}
				if err := writeNew(filepath.Join(*filesOut, name), b); err != nil {
					return err
				}
			}
		}
		if *app != "" {
			b, err := os.ReadFile(*app)
			if err != nil {
				return err
			}
			if err := db.SetAppPassword(ctx, *owner, strings.TrimSpace(string(b))); err != nil {
				return err
			}
		}
		report(r, "Start the server with this database and root key")
		return nil
	}
	in, r, err := restoreInto(ctx, f, file, *dir, *bin, *archive, say)
	if err != nil {
		return err
	}
	in.Stop()
	report(r, fmt.Sprintf("Run \"datactl start --data %s\"", *dir))
	return nil
}

func writeNew(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	return errors.Join(werr, f.Sync(), f.Close())
}

func runRestore(ctx context.Context, f restoreFlags, file, owner string, say func(string)) (*backup.Restored, error) {
	key, signers, err := f.read()
	if err != nil {
		return nil, err
	}
	known, err := checkpointsIn(*f.checkpoints)
	if err != nil {
		return nil, err
	}
	open, err := f.at.opener(ctx, file)
	if err != nil {
		return nil, err
	}
	r, err := backup.Restore(ctx, backup.RestoreOptions{Database: owner, Open: open, Key: key, Signers: signers, AnySigner: *f.any, KeepTokens: *f.tokens, Known: known, Progress: say})
	if errors.Is(err, backup.ErrUnknownSigner) {
		return nil, fmt.Errorf("%w. Give --signer signer.pub, or --any-signer when you are sure where this file comes from", err)
	}
	return r, err
}

// restoreInto creates a private database in a new directory and restores into
// it. A failed attempt leaves nothing behind, so that it can be repeated.
func restoreInto(ctx context.Context, f restoreFlags, file, dir, bin, archive string, say func(string)) (_ *evalpg.Instance, _ *backup.Restored, err error) {
	if dir, err = filepath.Abs(dir); err != nil {
		return nil, nil, err
	}
	for _, name := range []string{"postgres", "root.key"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return nil, nil, fmt.Errorf("%s already holds an installation; a restore never overwrites, so give a new directory", dir)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	pg := filepath.Join(dir, "postgres")
	in, err := evalpg.Start(ctx, evalpg.Options{Dir: pg, Bin: bin, Archive: archive, Empty: true, Scratch: true, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	defer func() {
		if err != nil {
			if in != nil {
				in.Stop()
			}
			_ = os.RemoveAll(pg) // this run created it
		}
	}()
	if err != nil {
		return nil, nil, err
	}
	r, err := runRestore(ctx, f, file, in.OwnerDSN, say)
	if err != nil {
		return nil, nil, err
	}
	if err = in.OpenForServer(ctx); err != nil {
		return nil, nil, err
	}
	if err = writeNew(filepath.Join(dir, "root.key"), r.Files[backup.RootKeyFile]); err != nil {
		return nil, nil, err
	}
	return in, r, nil
}

func report(r *backup.Restored, next string) {
	m, e := r.Manifest, r.Ended
	fmt.Printf("\nRestored %s in %s: %d rows, %d audit records.\n\n", m.Instance, r.Took.Round(time.Second), m.Rows(), r.Events)
	fmt.Printf("Everything after %s is missing.\n", m.SnapshotAt.Local().Format(time.RFC1123Z))
	for _, l := range r.Lost {
		if l.Known > l.Last {
			fmt.Printf("  %s: at least %d audit records are lost (%d to %d), according to a checkpoint outside the database.\n", l.Slug, l.Known-l.Last, l.Last+1, l.Known)
		}
	}
	fmt.Printf("\nEnded, because nobody can say whether they were still valid: %d API tokens, %d invitations, %d task grants,\n%d approved changes, %d messages. %d changes that were under way are paused.\n", e.Tokens, e.Invites, e.Grants, e.Approvals, e.Deliveries, e.Paused)
	fmt.Printf("\nNext: %s and sign in as a platform administrator. The installation is held until you release it there.\n", next)
}

func backupDrill(ctx context.Context, args []string) error {
	fs := flagsFor("backup drill", "FILE [flags]", "Restores a backup into a throwaway database on this host, starts datactl on it without any connection to the outside,\nand checks that it works. Then it removes the copy. Run it on a host that may hold a copy of the data for a moment.")
	f, into := restoreFlags{secrets: secretFlags(fs), at: addStoreFlags(fs), tokens: ptrTo(false), checkpoints: ptrTo("")}, resultFlags(fs)
	bin := fs.String("postgres-bin", "", "use initdb and postgres from this directory")
	archive := fs.String("postgres-archive", "", "bundled PostgreSQL archive")
	file, err := oneFile(fs, args)
	if err != nil {
		return err
	}
	dsn, err := into()
	if err != nil {
		return err
	}
	started := time.Now()
	r, steps, err := drill(ctx, f, file, *bin, *archive)
	detail := map[string]any{"seconds": time.Since(started).Round(100 * time.Millisecond).Seconds(), "steps": steps}
	var c *backup.Checked
	if r != nil {
		c = &backup.Checked{Manifest: r.Manifest}
		detail["restore_seconds"] = r.Took.Round(100 * time.Millisecond).Seconds()
		detail["data_age_seconds"] = started.Sub(r.Manifest.SnapshotAt).Round(time.Second).Seconds()
	}
	if nerr := noteRun(ctx, dsn, "drill", file, started, c, err, detail); nerr != nil {
		return errors.Join(err, nerr)
	}
	if err != nil {
		return err
	}
	fmt.Printf("\nThe drill succeeded in %s. A restore on a host like this one takes %s, and loses what happened in the %s since the backup.\n",
		time.Since(started).Round(time.Second), r.Took.Round(time.Second), started.Sub(r.Manifest.SnapshotAt).Round(time.Second))
	return nil
}

func ptrTo[T any](v T) *T { return &v }

func drill(ctx context.Context, f restoreFlags, file, bin, archive string) (_ *backup.Restored, steps []string, err error) {
	say := func(s string) { fmt.Println(s); steps = append(steps, s) }
	dir, err := os.MkdirTemp("", "datactl-drill-")
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }() // created above
	in, r, err := restoreInto(ctx, f, file, filepath.Join(dir, "data"), bin, archive, say)
	if err != nil {
		return nil, steps, err
	}
	defer in.Stop()
	cfg := server.Defaults()
	cfg.DataDir, cfg.Database.URL, cfg.Gateway.Listen, cfg.Worker.Enabled = filepath.Join(dir, "data"), in.AppDSN, "", false
	if _, err := cfg.Check(); err != nil {
		return r, steps, err
	}
	key, _, err := server.RootKey(filepath.Join(cfg.DataDir, "root.key"), false)
	if err != nil {
		return r, steps, err
	}
	found, err := server.Rehearse(ctx, cfg, key)
	steps = append(steps, found...)
	for _, s := range found {
		fmt.Println(s)
	}
	return r, steps, err
}
