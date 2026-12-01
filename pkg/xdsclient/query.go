// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package xdsclient

import (
	"context"
	"errors"
	"time"

	"google.golang.org/protobuf/proto"
)

// Query reads an exact resource outside ADS. Read returns an immutable body and
// its reuse TTL, or an error (including absence). Compile receives the same key
// and runs only when the body changes. The TTL is separate from the body.
type Query interface {
	Read(ctx context.Context, key string) (proto.Message, time.Duration, error)
	Compile(key string, body proto.Message) (any, error)
}

type queryEntry struct {
	body     proto.Message
	expires  time.Time
	flight   *queryFlight
	rejected bool
}

type queryFlight struct {
	done  chan struct{}
	value *Resource
	err   error
}

// queryLocked consumes the client lock. Lease owners share the read but keep independent deadlines.
func (c *Client) queryLocked(
	ctx context.Context,
	st *typeState,
	name string,
	sub *subscription,
	owner *Subscription,
) (*Resource, error) {
	if sub.err != nil || (owner != nil && owner.released) {
		c.mu.Unlock()
		return nil, ErrReleased
	}
	if sub.query == nil {
		sub.query = new(queryEntry)
	}
	entry := sub.query
	if time.Now().Before(entry.expires) {
		v := st.resources[name]
		c.mu.Unlock()
		return v, nil
	}
	f := entry.flight
	if f == nil {
		f = &queryFlight{done: make(chan struct{})}
		entry.flight = f
		go c.fetch(context.WithoutCancel(ctx), st, name, sub, f)
	}
	for {
		if sub.changed == nil {
			sub.changed = make(chan struct{})
		}
		changed := sub.changed
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		case <-f.done:
		}
		c.mu.Lock()
		if sub.err != nil || (owner != nil && owner.released) {
			c.mu.Unlock()
			return nil, ErrReleased
		}
		select {
		case <-f.done:
			c.mu.Unlock()
			return f.value, f.err
		default:
		}
	}
}

func (c *Client) fetch(ctx context.Context, st *typeState, name string, sub *subscription, f *queryFlight) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	body, ttl, err := st.watch.Query.Read(ctx, name)
	if err == nil && (body == nil || ttl < 0) {
		err = errors.New("invalid resource query response")
	}
	// Only this flight can refresh the subscription. Keep comparison and
	// compilation off the client lock so other keys can progress independently.
	entry := sub.query
	changed := err == nil && !proto.Equal(entry.body, body)
	var compiled any
	var compileErr error
	if changed {
		compiled, compileErr = st.watch.Query.Compile(name, body)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(f.done)
	entry.flight = nil
	if st.names[name] != sub {
		f.err = ErrReleased
		return
	}
	if err != nil {
		f.err = err
		return
	}
	if compileErr != nil {
		entry.rejected = true
		st.changed(name, compileErr)
		f.err = compileErr
		return
	}
	if changed {
		entry.body = body
		st.resources[name] = &Resource{Value: compiled}
	}
	if changed || entry.rejected {
		entry.rejected = false
		st.changed(name, nil)
		c.notifyLocked()
	}
	f.value = st.resources[name]
	entry.expires = time.Now().Add(ttl)
}
