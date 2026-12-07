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

// Package krt provides typed, incrementally maintained collections used by Agentio.
//
// It is adapted from Istio's KRT implementation for the Agentio control plane
// while preserving the required collection and event semantics.
//
// Collection exposes Fetch, FetchOne, FetchOrList, FetchSorted, ListFiltered and
// ListSorted methods. ListSortedBy is a generic function for Go 1.26 compatibility.
// NewStaticCollection returns a read-only collection; use NewMutableCollection
// and its AsCollection method when the source must be updated directly.
// PartialFetch projects dependencies so unrelated field updates do not recompute
// consumers. ResourceExists tracks existence, and Index.Fetch tracks a bucket.
// NewPointerCollection retains immutable output pointers without copying values.
//
// The implementation follows Istio KRT through aa3b3439c451, while retaining
// Agentio's Kubernetes clients, logging and instrumentation.
package krt
