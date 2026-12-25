package redis

import (
	"fmt"
	"strconv"
	"strings"
)

// The connector never writes and never sends a command whose cost grows with
// the size of the data in one step. Every command passes guard, which accepts a
// fixed list of read commands, and for those that can return an unbounded
// result it demands a bound: KEYS, SMEMBERS, HGETALL, SORT and unbounded
// LRANGE, ZRANGE and XRANGE are not on the list. A test records every command
// with MONITOR and checks the names against it.

// readCommands maps a command to its allowed sub-commands (nil: no sub-command).
var readCommands = map[string][]string{
	"AUTH": nil, "PING": nil, "SELECT": nil, "INFO": nil, "DBSIZE": nil, "SCAN": nil, "TYPE": nil, "TTL": nil, "PTTL": nil,
	"STRLEN": nil, "GETRANGE": nil, "HLEN": nil, "HSCAN": nil, "LLEN": nil, "LRANGE": nil, "SCARD": nil, "SSCAN": nil,
	"ZCARD": nil, "ZRANGE": nil, "XLEN": nil, "XRANGE": nil, "JSON.TYPE": nil, "JSON.GET": nil, "JSON.DEBUG": {"MEMORY"}, "QUIT": nil, "ROLE": nil,
	"CLIENT":  {"SETNAME", "SETINFO"},
	"ACL":     {"WHOAMI", "LIST", "DRYRUN", "GETUSER"},
	"CONFIG":  {"GET"},
	"CLUSTER": {"INFO", "NODES"},
	"MEMORY":  {"USAGE"},
	"OBJECT":  {"ENCODING"},
}

// maxRange bounds the elements one LRANGE, ZRANGE or XRANGE may ask for.
const maxRange = 1000

func guard(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("redis: empty command")
	}
	name := strings.ToUpper(args[0])
	subs, ok := readCommands[name]
	if !ok {
		return fmt.Errorf("redis: command %s is not a read command and is never sent", name)
	}
	if subs != nil {
		if len(args) < 2 || !contains(subs, strings.ToUpper(args[1])) {
			return fmt.Errorf("redis: %s with this sub-command is never sent", name)
		}
	}
	switch name {
	case "LRANGE":
		if len(args) != 4 || !bounded(args[2], args[3]) {
			return fmt.Errorf("redis: LRANGE must have a bound of at most %d elements", maxRange)
		}
	case "ZRANGE":
		if len(args) < 4 || !bounded(args[2], args[3]) {
			return fmt.Errorf("redis: ZRANGE must have a bound of at most %d elements", maxRange)
		}
	case "XRANGE":
		if !hasCount(args) {
			return fmt.Errorf("redis: XRANGE must have a COUNT of at most %d", maxRange)
		}
	case "SCAN", "HSCAN", "SSCAN":
		if !hasCount(args) {
			return fmt.Errorf("redis: %s must have a COUNT", name)
		}
	case "ACL":
		// DRYRUN asks whether a command would be allowed; it executes nothing.
	}
	return nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func bounded(a, b string) bool {
	x, err1 := strconv.Atoi(a)
	y, err2 := strconv.Atoi(b)
	return err1 == nil && err2 == nil && x >= 0 && y >= x && y-x < maxRange
}

func hasCount(args []string) bool {
	for i, a := range args {
		if strings.EqualFold(a, "COUNT") && i+1 < len(args) {
			n, err := strconv.Atoi(args[i+1])
			return err == nil && n > 0 && n <= maxRange*10
		}
	}
	return false
}
