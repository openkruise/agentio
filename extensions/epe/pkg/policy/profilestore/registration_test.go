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

package profilestore

import (
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/openkruise/agentio/extensions/epe/pkg/policy/securityprofile"
	"github.com/openkruise/agentio/pkg/krt"
)

func TestProfilePublicationDebounce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stop := t.Context().Done()
		initial := inlineProfile("sandbox", "ns", "1")
		source := krt.NewMutableCollection(nil, []securityprofile.Profile{*initial}, krt.WithStop(stop))
		profiles := NewSourceCollection(source.AsCollection(), nil, krt.WithStop(stop))
		profiles.stop = stop
		profiles.debounceAfter = 10 * time.Millisecond
		profiles.debounceMax = 25 * time.Millisecond
		store := NewStore(0)
		reg := store.RegisterCollection(profiles)
		defer reg.UnregisterHandler()

		expectVersion := func(want string) {
			t.Helper()
			installed, found := store.snapshot.Load().installed.get(keyFor(initial.Meta))
			if !found || installed.Meta.Version != want {
				t.Fatalf("want installed version %s, got %v", want, installed)
			}
		}
		update := func(version string, compileError string) {
			next := *initial
			next.Meta.Version = version
			next.CompileError = compileError
			source.UpdateObject(next)
			synctest.Wait()
		}
		start := time.Now()
		if !reg.WaitUntilSynced(stop) {
			t.Fatal("profile registration did not sync")
		}
		expectVersion("1")
		if elapsed := time.Since(start); elapsed >= profiles.debounceAfter {
			t.Fatalf("initial publication waited for debounce: %v", elapsed)
		}

		update("2", "")
		time.Sleep(8 * time.Millisecond)
		update("3", "invalid")
		time.Sleep(9 * time.Millisecond)
		expectVersion("1")
		time.Sleep(time.Millisecond)
		synctest.Wait()
		expectVersion("2")

		for version := 4; version <= 6; version++ {
			update(strconv.Itoa(version), "")
			time.Sleep(8 * time.Millisecond)
		}
		expectVersion("2")
		time.Sleep(time.Millisecond)
		synctest.Wait()
		expectVersion("6")
	})
}

func TestProfileRegistrationUnregistersPublicationsAndDeletes(t *testing.T) {
	for _, backend := range []string{"informer", "debounced", "xds"} {
		t.Run(backend, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				profile := inlineProfile("sandbox", "ns", "1")
				source := krt.NewMutableCollection(
					nil,
					[]securityprofile.Profile{*profile},
					krt.WithStop(t.Context().Done()),
				)
				profiles := NewSourceCollection(source.AsCollection(), nil, krt.WithStop(t.Context().Done()))
				if backend == "debounced" {
					profiles.stop = t.Context().Done()
					profiles.debounceAfter = time.Second
					profiles.debounceMax = time.Second
				}
				var reg krt.HandlerRegistration
				var snapshot func() any
				var installed func() *securityprofile.Profile
				if backend != "xds" {
					s := NewStore(0)
					reg = s.RegisterCollection(profiles)
					snapshot = func() any { return s.snapshot.Load() }
					installed = func() *securityprofile.Profile {
						p, _ := s.snapshot.Load().installed.get(keyFor(profile.Meta))
						return p
					}
				} else {
					s := NewXDSStore()
					reg = s.RegisterCollection(profiles, nil)
					snapshot = func() any { return s.snapshot.Load() }
					installed = func() *securityprofile.Profile { return s.snapshot.Load().get(profile.Meta) }
				}
				if !reg.WaitUntilSynced(t.Context().Done()) || !reg.HasSynced() {
					t.Fatal("registration did not sync")
				}
				synctest.Wait()
				if installed() == nil || installed().Meta.Version != "1" {
					t.Fatal("initial profile was not published")
				}
				before := snapshot()
				if backend == "debounced" {
					next := *profile
					next.Meta.Version = "pending"
					source.UpdateObject(next)
					synctest.Wait()
					if snapshot() != before {
						t.Fatal("debounced update published before its quiet period")
					}
				}
				reg.UnregisterHandler()
				next := *profile
				next.Meta.Version = "2"
				source.UpdateObject(next)
				time.Sleep(profiles.debounceAfter)
				synctest.Wait()
				if snapshot() != before {
					t.Fatal("unregistered store received a publication")
				}
				source.DeleteObject(profile.ResourceName())
				synctest.Wait()
				if snapshot() != before {
					t.Fatal("unregistered store received a source deletion")
				}
			})
		})
	}
}
