package activity

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Kinds of feeds.
const (
	FeedPostgresCSV   = "postgres_csvlog"
	FeedPostgresJSON  = "postgres_jsonlog"
	FeedStatements    = "postgres_statements"
	FeedMySQLJSON     = "mysql_json"
	FeedMariaDB       = "mariadb_audit"
	FeedS3Access      = "s3_access_log"
	FeedCloudTrail    = "cloudtrail"
	FeedImportDatactl = "import_datactl"
	FeedImportOCSF    = "import_ocsf"
	FeedPushDatactl   = "push_datactl"
	FeedPushOCSF      = "push_ocsf"
	FeedSnowflake     = "snowflake_access_history"
	FeedBigQuery      = "bigquery_jobs"
	FeedRedshift      = "redshift_queries"
	FeedDatabricks    = "databricks_audit"
)

// origin says how a feed gets its records.
type origin int

const (
	fromFolder origin = iota
	fromBucket
	fromConnector
	fromPush
	// fromEvents: a connector reports the events of a history that the provider
	// keeps, each with an identity of its own.
	fromEvents
)

type feedKind struct {
	source  string // kind of source it belongs to; empty for any
	origin  origin
	framing framing
	pattern string        // default file name pattern
	quiet   time.Duration // silence after which the feed counts as broken
	// overlap is how far behind the last reading a connector's events are asked
	// again, for rows that appear later than the provider says.
	overlap time.Duration
	// limits is told with every answer about a time window that relies on it.
	limits string
}

var kinds = map[string]feedKind{
	FeedPostgresCSV:   {source: "postgres", origin: fromFolder, framing: frameCSV, pattern: "*.csv*", quiet: 24 * time.Hour, limits: "Only the statement classes that pgaudit.log names are seen, and only on the servers whose log folder is read."},
	FeedPostgresJSON:  {source: "postgres", origin: fromFolder, framing: frameLines, pattern: "*.json*", quiet: 24 * time.Hour, limits: "Only the statement classes that pgaudit.log names are seen, and only on the servers whose log folder is read."},
	FeedSnowflake:     {source: "snowflake", origin: fromEvents, quiet: 24 * time.Hour, overlap: 3 * time.Hour, limits: "ACCESS_HISTORY needs Enterprise Edition and is up to 3 hours late. Reads are seen, writes are not, and no address or client is known."},
	FeedBigQuery:      {source: "bigquery", origin: fromEvents, quiet: 24 * time.Hour, overlap: 2 * time.Hour, limits: "The job history of one project and region. Queries of other projects, reads without a query and answers from the cache are not seen."},
	FeedRedshift:      {source: "redshift", origin: fromEvents, quiet: 24 * time.Hour, overlap: time.Hour, limits: "Table scans of one database as SYS_QUERY_DETAIL keeps them, for as long as the warehouse keeps them. Writes are not seen. The user that reads needs unrestricted access to see the queries of others."},
	FeedDatabricks:    {source: "databricks", origin: fromEvents, quiet: 24 * time.Hour, overlap: 6 * time.Hour, limits: "Reads of tables as system.access.table_lineage records them, which is only part of what reads, and downloads of volume files from system.access.audit. Writes are not seen, and how late a row appears is not documented."},
	FeedStatements:    {source: "postgres", origin: fromConnector, quiet: 24 * time.Hour, limits: "Counters per role and database: no time of a statement, no table, no address. They are no evidence of who read an object."},
	FeedMySQLJSON:     {source: "mysql", origin: fromFolder, framing: frameJSON, pattern: "*.log*", quiet: 24 * time.Hour, limits: "Only what the audit filter of the server records is seen."},
	FeedMariaDB:       {source: "mysql", origin: fromFolder, framing: frameLines, pattern: "*.log*", quiet: 24 * time.Hour, limits: "Only the events that server_audit_events names are seen; long statements are cut by the plugin."},
	FeedS3Access:      {source: "s3", origin: fromBucket, framing: frameLines, quiet: 48 * time.Hour, limits: "Server access logs are delivered late and on a best effort basis: a request can be missing."},
	FeedCloudTrail:    {source: "s3", origin: fromBucket, framing: frameJSON, quiet: 48 * time.Hour, limits: "Only the data events that the trail selects are seen. DeleteObjects does not name the deleted keys."},
	FeedImportDatactl: {origin: fromFolder, framing: frameJSON, pattern: "*.json*", quiet: 24 * time.Hour, limits: "Only what the sender exported."},
	FeedImportOCSF:    {origin: fromFolder, framing: frameJSON, pattern: "*.json*", quiet: 24 * time.Hour, limits: "Only what the sender exported."},
	FeedPushDatactl:   {origin: fromPush, quiet: 24 * time.Hour, limits: "Only what the sender sent."},
	FeedPushOCSF:      {origin: fromPush, quiet: 24 * time.Hour, limits: "Only what the sender sent."},
}

// FeedSettings say where a feed reads.
type FeedSettings struct {
	Folder     string `json:"folder,omitempty" maxLength:"1024" doc:"Folder on the server that runs datactl, for log and import files"`
	Pattern    string `json:"pattern,omitempty" maxLength:"100" doc:"File names to read, such as postgresql-*.csv"`
	Bucket     string `json:"bucket,omitempty" maxLength:"63" doc:"Bucket that receives access logs or CloudTrail files"`
	Prefix     string `json:"prefix,omitempty" maxLength:"900"`
	TimeZone   string `json:"time_zone,omitempty" maxLength:"60" doc:"Zone of the times in MySQL and MariaDB logs; UTC when empty"`
	QuietHours int    `json:"quiet_after_hours,omitempty" minimum:"0" maximum:"720" doc:"Hours without any record after which the feed counts as broken"`
}

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

func (f FeedSettings) check(k feedKind) error {
	switch k.origin {
	case fromFolder:
		if !filepath.IsAbs(f.Folder) {
			return fmt.Errorf("%w: the folder needs an absolute path", ErrInvalid)
		}
		if f.Pattern != "" {
			if _, err := filepath.Match(f.Pattern, "x"); err != nil || strings.ContainsRune(f.Pattern, filepath.Separator) {
				return fmt.Errorf("%w: the pattern names files in the folder, such as *.csv", ErrInvalid)
			}
		}
	case fromBucket:
		if !bucketName.MatchString(f.Bucket) {
			return fmt.Errorf("%w: name the bucket that receives the logs", ErrInvalid)
		}
	}
	if f.TimeZone != "" {
		if _, err := time.LoadLocation(f.TimeZone); err != nil {
			return fmt.Errorf("%w: unknown time zone", ErrInvalid)
		}
	}
	return nil
}

func (f FeedSettings) quiet(k feedKind) time.Duration {
	if f.QuietHours > 0 {
		return time.Duration(f.QuietHours) * time.Hour
	}
	return k.quiet
}

func (f FeedSettings) parser(kind string) func([]byte) (Parsed, error) {
	zone := time.UTC
	if f.TimeZone != "" {
		if z, err := time.LoadLocation(f.TimeZone); err == nil {
			zone = z
		}
	}
	switch kind {
	case FeedPostgresCSV:
		return parsePgCSV
	case FeedPostgresJSON:
		return parsePgJSON
	case FeedMySQLJSON:
		return parseMySQLJSON(zone)
	case FeedMariaDB:
		return parseMariaDB(zone)
	case FeedS3Access:
		return parseS3Access
	case FeedCloudTrail:
		return parseCloudTrail
	case FeedImportDatactl, FeedPushDatactl:
		return parseImport
	case FeedImportOCSF, FeedPushOCSF:
		return parseOCSF
	}
	return nil
}
