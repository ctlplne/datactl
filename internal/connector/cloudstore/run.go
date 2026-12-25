package cloudstore

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/ctlplne/datactl/internal/connector"
)

// MaxStores bounds what one list of one service in one region may return.
const MaxStores = 20_000

// ErrTooMany means that a list is longer than MaxStores. What was read is
// kept, and the rest is unknown.
var ErrTooMany = errors.New("cloudstore: the list is longer than the limit; the rest was not read")

// Unit is one list: one service in one region of one account.
type Unit struct {
	Account, Region, Service string
	// List reports the stores of the unit through add. A store that add was
	// given is kept also when List returns an error afterwards.
	List func(ctx context.Context, add func(Store) error) error
}

// Key orders units and marks how far a listing came.
func (u Unit) Key() string { return u.Account + "/" + u.Region + "/" + u.Service }

// Outcome says how the node of a list is stored.
type Outcome struct {
	State connector.ObjectState
	Note  string // safe text: the operation and the provider's error code
}

// Result is what one list returned.
type Result struct {
	Unit   Unit
	Stores []Store
	Err    error
}

func list(ctx context.Context, u Unit) Result {
	r := Result{Unit: u}
	seen := map[string]int{}
	r.Err = u.List(ctx, func(s Store) error {
		if i, ok := seen[s.ID]; ok {
			r.Stores[i] = s
			return nil
		}
		if len(r.Stores) >= MaxStores {
			return ErrTooMany
		}
		seen[s.ID] = len(r.Stores)
		r.Stores = append(r.Stores, s)
		return nil
	})
	slices.SortFunc(r.Stores, func(a, b Store) int { return strings.Compare(a.ID, b.ID) })
	return r
}

// Run reads the units after the cursor, at most parallel at a time, and hands
// the results to done in the order of their keys. Only the results that wait
// for an earlier one are held, so that memory is bounded by parallel. done is
// never called twice at the same time.
func Run(ctx context.Context, units []Unit, parallel int, cursor string, done func(Result) error) error {
	units = slices.Clone(units)
	slices.SortFunc(units, func(a, b Unit) int { return strings.Compare(a.Key(), b.Key()) })
	units = slices.DeleteFunc(units, func(u Unit) bool { return cursor != "" && u.Key() <= cursor })
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	var queue []chan Result
	next := 0
	for next < len(units) || len(queue) > 0 {
		for next < len(units) && len(queue) < max(parallel, 1) {
			c := make(chan Result, 1)
			u := units[next]
			wg.Add(1)
			go func() {
				defer wg.Done()
				c <- list(ctx, u)
			}()
			queue = append(queue, c)
			next++
		}
		r := <-queue[0]
		queue = queue[1:]
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := done(r); err != nil {
			return err
		}
	}
	return nil
}
