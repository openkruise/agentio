// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package profilestore

import (
	"time"

	"github.com/openkruise/agentio/extensions/epe/pkg/policy/securityprofile"
	"github.com/openkruise/agentio/pkg/krt"
)

func (c *Collection) registerPublication(publish func([]krt.Event[securityprofile.Profile])) krt.HandlerRegistration {
	if c.debounceAfter <= 0 {
		return c.RegisterBatch(publish, true)
	}

	updates := make(chan []krt.Event[securityprofile.Profile])
	stop, done, synced := make(chan struct{}), make(chan struct{}), make(chan struct{})
	reg := c.RegisterBatch(func(events []krt.Event[securityprofile.Profile]) {
		select {
		case updates <- events:
		case <-done:
		}
	}, true)

	initial := make(chan struct{})
	go func() {
		if reg.WaitUntilSynced(done) {
			close(initial)
		}
	}()
	go func() {
		defer close(done)
		var initialSync <-chan struct{} = initial
		var quiet, maximum *time.Timer
		var quietC, maximumC <-chan time.Time
		var pending []krt.Event[securityprofile.Profile]
		stopTimers := func() {
			if quietC != nil {
				quiet.Stop()
			}
			if maximumC != nil {
				maximum.Stop()
			}
			quietC, maximumC = nil, nil
		}
		defer stopTimers()
		flush := func() {
			stopTimers()
			if len(pending) > 0 {
				publish(pending)
				pending = nil
			}
		}
		for {
			select {
			case events := <-updates:
				// The store needs every version in order to retain the last valid one.
				pending = append(pending, events...)
				if quiet == nil {
					quiet = time.NewTimer(c.debounceAfter)
				} else {
					quiet.Reset(c.debounceAfter)
				}
				quietC = quiet.C
				if maximumC == nil && c.debounceMax > 0 {
					if maximum == nil {
						maximum = time.NewTimer(c.debounceMax)
					} else {
						maximum.Reset(c.debounceMax)
					}
					maximumC = maximum.C
				}
			case <-initialSync:
				// The unbuffered handoff ensures initial events have reached pending.
				flush()
				close(synced)
				initialSync = nil
			case <-quietC:
				flush()
			case <-maximumC:
				flush()
			case <-c.stop:
				return
			case <-stop:
				return
			}
		}
	}()

	return debouncedProfileRegistration{HandlerRegistration: reg, stop: stop, done: done, synced: synced}
}

type debouncedProfileRegistration struct {
	krt.HandlerRegistration
	stop   chan struct{}
	done   <-chan struct{}
	synced <-chan struct{}
}

func (r debouncedProfileRegistration) HasSynced() bool {
	select {
	case <-r.synced:
		return true
	default:
		return false
	}
}

func (r debouncedProfileRegistration) WaitUntilSynced(stop <-chan struct{}) bool {
	select {
	case <-r.synced:
		return true
	case <-r.done:
		return r.HasSynced()
	case <-stop:
		return false
	}
}

func (r debouncedProfileRegistration) UnregisterHandler() {
	close(r.stop)
	<-r.done
	r.HandlerRegistration.UnregisterHandler()
}
