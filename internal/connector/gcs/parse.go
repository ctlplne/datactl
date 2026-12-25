package gcs

import (
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// The types in this file follow the JSON API reference. Every field is
// optional and numbers that the API sends as strings are read as strings.

type bucketJSON struct {
	Name         string `json:"name"`
	Location     string `json:"location"`
	LocationType string `json:"locationType"`
	StorageClass string `json:"storageClass"`
	TimeCreated  string `json:"timeCreated"`
	Updated      string `json:"updated"`
	RPO          string `json:"rpo"`
	Versioning   *struct {
		Enabled bool `json:"enabled"`
	} `json:"versioning"`
	Encryption *struct {
		DefaultKMSKeyName string `json:"defaultKmsKeyName"`
	} `json:"encryption"`
	RetentionPolicy *struct {
		RetentionPeriod string `json:"retentionPeriod"`
		IsLocked        bool   `json:"isLocked"`
	} `json:"retentionPolicy"`
	IAMConfiguration *struct {
		UBLA *struct {
			Enabled bool `json:"enabled"`
		} `json:"uniformBucketLevelAccess"`
		PAP string `json:"publicAccessPrevention"`
	} `json:"iamConfiguration"`
	Lifecycle *struct {
		Rule []struct{} `json:"rule"`
	} `json:"lifecycle"`
	SoftDeletePolicy *struct {
		Seconds string `json:"retentionDurationSeconds"`
	} `json:"softDeletePolicy"`
	HNS *struct {
		Enabled bool `json:"enabled"`
	} `json:"hierarchicalNamespace"`
	Logging *struct {
		LogBucket string `json:"logBucket"`
	} `json:"logging"`
	IPFilter *struct {
		Mode string `json:"mode"`
	} `json:"ipFilter"`
	Autoclass *struct {
		Enabled bool `json:"enabled"`
	} `json:"autoclass"`
	ACL        []aclJSON `json:"acl"`
	DefaultACL []aclJSON `json:"defaultObjectAcl"`
}

type bucketList struct {
	Items         []bucketJSON `json:"items"`
	NextPageToken string       `json:"nextPageToken"`
}

type aclJSON struct {
	Entity      string `json:"entity"`
	Role        string `json:"role"`
	Email       string `json:"email"`
	Domain      string `json:"domain"`
	ProjectTeam *struct {
		ProjectNumber string `json:"projectNumber"`
		Team          string `json:"team"`
	} `json:"projectTeam"`
}

type objectJSON struct {
	Name           string `json:"name"`
	Generation     string `json:"generation"`
	Size           string `json:"size"`
	MD5            string `json:"md5Hash"`
	CRC32C         string `json:"crc32c"`
	ETag           string `json:"etag"`
	TimeCreated    string `json:"timeCreated"`
	Updated        string `json:"updated"`
	TimeDeleted    string `json:"timeDeleted"`
	SoftDeleteTime string `json:"softDeleteTime"`
	HardDeleteTime string `json:"hardDeleteTime"`
	StorageClass   string `json:"storageClass"`
	ContentType    string `json:"contentType"`
	KMSKeyName     string `json:"kmsKeyName"`
	CSEK           *struct {
		Algorithm string `json:"encryptionAlgorithm"`
		SHA256    string `json:"keySha256"`
	} `json:"customerEncryption"`
	RetentionExpiration string            `json:"retentionExpirationTime"`
	EventHold           bool              `json:"eventBasedHold"`
	TempHold            bool              `json:"temporaryHold"`
	Metadata            map[string]string `json:"metadata"`
	Retention           *struct {
		Mode  string `json:"mode"`
		Until string `json:"retainUntilTime"`
	} `json:"retention"`
	ACL []aclJSON `json:"acl"`
}

type objectList struct {
	Items         []objectJSON `json:"items"`
	NextPageToken string       `json:"nextPageToken"`
}

type folderList struct {
	Items []struct {
		Name string `json:"name"`
	} `json:"items"`
	NextPageToken string `json:"nextPageToken"`
}

type policyJSON struct {
	Version  int `json:"version"`
	Bindings []struct {
		Role      string   `json:"role"`
		Members   []string `json:"members"`
		Condition *struct {
			Title       string `json:"title"`
			Description string `json:"description"`
			Expression  string `json:"expression"`
		} `json:"condition"`
	} `json:"bindings"`
}

func parseTime(v string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func parseSize(v string) int64 {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// digestOf turns the base64 hashes of an object into the digest form of Object.Digest.
func digestOf(md5b64, crc string) string {
	if b, err := base64.StdEncoding.DecodeString(md5b64); err == nil && len(b) == 16 {
		return "md5:" + hex.EncodeToString(b)
	}
	if b, err := base64.StdEncoding.DecodeString(crc); err == nil && len(b) == 4 {
		return "crc32c:" + hex.EncodeToString(b)
	}
	return ""
}

// entityPrincipal parses the entity of an ACL entry: user-<email>,
// group-<email>, domain-<domain>, project-<team>-<number>, allUsers or
// allAuthenticatedUsers.
func entityKind(entity string) (kind, name string) {
	switch {
	case entity == "allUsers":
		return "anonymous", entity
	case entity == "allAuthenticatedUsers":
		return "everyone", entity
	case strings.HasPrefix(entity, "user-"):
		return "user", strings.TrimPrefix(entity, "user-")
	case strings.HasPrefix(entity, "group-"):
		return "group", strings.TrimPrefix(entity, "group-")
	case strings.HasPrefix(entity, "domain-"):
		return "group", "domain " + strings.TrimPrefix(entity, "domain-")
	case strings.HasPrefix(entity, "project-"):
		return "group", entity
	}
	return "external", entity
}
