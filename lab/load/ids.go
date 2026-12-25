package load

import "github.com/ctlplne/datactl/internal/ids"

// apiID writes a value of the database the way the API names it.
func apiID(prefix, uuid string) (string, error) {
	u, err := ids.ParseUUID(uuid)
	if err != nil {
		return "", err
	}
	return ids.Format(prefix, u), nil
}
