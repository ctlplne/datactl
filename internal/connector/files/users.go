package files

import (
	"bufio"
	"os"
	"os/user"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const directoryCacheLimit = 100_000

// The local user database; tests point these at fixtures.
var (
	groupFile  = "/etc/group"
	passwdFile = "/etc/passwd"
)

// directory resolves numeric identities to names and group memberships. It
// uses the operating system's user database through os/user, which asks the
// same sources the system does (files, directory services).
type directory struct {
	mu         sync.Mutex
	users      map[uint32]string
	groups     map[uint32]string
	userGroups map[uint32]groupsResult

	lookupUser  func(uid string) (*user.User, error)
	lookupGroup func(gid string) (*user.Group, error)
	listGroups  func(u *user.User) ([]string, error)
}

type groupsResult struct {
	gids  []uint32
	known bool
}

func newDirectory() *directory {
	return &directory{users: map[uint32]string{}, groups: map[uint32]string{}, userGroups: map[uint32]groupsResult{},
		lookupUser: user.LookupId, lookupGroup: user.LookupGroupId, listGroups: func(u *user.User) ([]string, error) { return u.GroupIds() }}
}

func (d *directory) userName(uid uint32) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if n, ok := d.users[uid]; ok {
		return n
	}
	name := ""
	if u, err := d.lookupUser(strconv.FormatUint(uint64(uid), 10)); err == nil {
		name = u.Username
	}
	if len(d.users) < directoryCacheLimit {
		d.users[uid] = name
	}
	return name
}

func (d *directory) groupName(gid uint32) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if n, ok := d.groups[gid]; ok {
		return n
	}
	name := ""
	if g, err := d.lookupGroup(strconv.FormatUint(uint64(gid), 10)); err == nil {
		name = g.Name
	}
	if len(d.groups) < directoryCacheLimit {
		d.groups[gid] = name
	}
	return name
}

// groupsOf lists the groups of a user. known is false when the system cannot
// say, in which case the primary group is still returned.
func (d *directory) groupsOf(uid uint32) ([]uint32, bool) {
	d.mu.Lock()
	if r, ok := d.userGroups[uid]; ok {
		d.mu.Unlock()
		return r.gids, r.known
	}
	d.mu.Unlock()
	var res groupsResult
	if u, err := d.lookupUser(strconv.FormatUint(uint64(uid), 10)); err == nil {
		if primary, err := strconv.ParseUint(u.Gid, 10, 32); err == nil {
			res.gids = append(res.gids, uint32(primary))
		}
		if ids, err := d.listGroups(u); err == nil {
			res.known = true
			for _, s := range ids {
				if n, err := strconv.ParseUint(s, 10, 32); err == nil && !containsU32(res.gids, uint32(n)) {
					res.gids = append(res.gids, uint32(n))
				}
			}
		}
	}
	d.mu.Lock()
	if len(d.userGroups) < directoryCacheLimit {
		d.userGroups[uid] = res
	}
	d.mu.Unlock()
	return res.gids, res.known
}

func containsU32(l []uint32, v uint32) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// membersOf lists the users that belong to a group: those that /etc/group
// names, and those whose primary group it is in /etc/passwd. That is everybody
// for a local group on Linux. A group of a directory service is not in the
// file, and on macOS the files hold only what the system itself needs; then
// complete is false, and more people can be in the group.
func membersOf(gid uint32) (members []string, complete bool) {
	want := strconv.FormatUint(uint64(gid), 10)
	found := false
	eachEntry(groupFile, 4, func(f []string) {
		if f[2] == want {
			found = true
			for m := range strings.SplitSeq(f[3], ",") {
				if m = strings.TrimSpace(m); m != "" {
					members = append(members, m)
				}
			}
		}
	})
	eachEntry(passwdFile, 4, func(f []string) {
		if f[3] == want && !slices.Contains(members, f[0]) {
			members = append(members, f[0])
		}
	})
	return members, found && runtime.GOOS == "linux"
}

// eachEntry reads a file of the user database with fields between colons.
func eachEntry(file string, fields int, use func([]string)) {
	f, err := os.Open(file)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if parts := strings.Split(sc.Text(), ":"); !strings.HasPrefix(sc.Text(), "#") && len(parts) >= fields {
			use(parts)
		}
	}
}

func lookupName(name string) (uint32, bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	return uint32(n), err == nil
}
