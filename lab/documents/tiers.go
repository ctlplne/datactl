package documents

import "github.com/ctlplne/datactl/internal/taxonomy"

func tierOf(s string) taxonomy.Tier {
	switch s {
	case "public":
		return taxonomy.TierPublic
	case "confidential":
		return taxonomy.TierConfidential
	case "restricted":
		return taxonomy.TierRestricted
	}
	return taxonomy.TierInternal
}
