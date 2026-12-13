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

package clienttrust

import (
	"errors"
	"fmt"
	"io"
	"path"
	"reflect"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"istio.io/istio/pkg/util/sets"
)

// Apply augments selected original business containers after enablement is resolved.
// It never changes the original Pod or the configuration snapshot.
func Apply(original, pod *corev1.Pod, s Settings, excluded func(string) bool) ([]string, error) {
	systemMounts, err := s.Client.systemBundleMounts(original.Annotations)
	if err != nil {
		return nil, err
	}
	selected, warnings, err := selectContainers(original, s.Client.Containers, excluded)
	if err != nil || len(selected) == 0 {
		return warnings, err
	}
	mounts, managed, err := installVolumes(pod, s)
	if err != nil {
		return nil, err
	}
	defaultVariables := s.Client.variables(s.Client.Files.CABundle)
	for _, containers := range [][]corev1.Container{pod.Spec.Containers, pod.Spec.InitContainers} {
		for i := range containers {
			container := &containers[i]
			if !selected.Contains(container.Name) {
				continue
			}
			containerMounts, variables := mounts, defaultVariables
			if system, ok := systemMounts[container.Name]; ok {
				containerMounts = append(mounts, system)
				variables = s.Client.variables(system.MountPath)
			}
			if err := installMounts(container, containerMounts); err != nil {
				return nil, err
			}
			warnings = append(warnings, installEnv(container, variables, s.Client.EnvConflictPolicy)...)
		}
	}
	if managed {
		markManaged(pod, s.Bundle.Target.ConfigMapName)
	}
	// Admission warnings are diagnostics, not a copy of all application configuration.
	if len(warnings) > 20 {
		warnings = append(warnings[:20], "client trust: additional environment conflicts omitted")
	}
	return warnings, nil
}

func selectContainers(pod *corev1.Pod, c Containers, excluded func(string) bool) (sets.Set[string], []string, error) {
	include, err := Patterns(pod.Annotations, IncludeAnnotation, c.Include)
	if err != nil {
		return nil, nil, err
	}
	exclude, err := Patterns(pod.Annotations, ExcludeAnnotation, c.Exclude)
	if err != nil {
		return nil, nil, err
	}
	candidates := slices.Clone(pod.Spec.Containers)
	if c.IncludeInitContainers {
		candidates = append(candidates, pod.Spec.InitContainers...)
	}
	selected := sets.New[string]()
	matched := 0
	for _, container := range candidates {
		if excluded(container.Name) {
			continue
		}
		if len(include) > 0 && !Matches(include, container.Name) {
			continue
		}
		matched++
		if !Matches(exclude, container.Name) {
			selected.Insert(container.Name)
		}
	}
	if len(include) > 0 && matched == 0 {
		return nil, []string{"client trust: include patterns matched no business containers; no CA configuration injected"}, nil
	}
	return selected, nil, nil
}

func (c Config) systemBundleMounts(annotations map[string]string) (map[string]corev1.VolumeMount, error) {
	raw, ok := annotations[SystemBundleAnnotation]
	if !ok {
		return nil, nil
	}
	// Decode both formats without coercing numbers or booleans into preset names.
	decoder := yaml.NewDecoder(strings.NewReader(raw))
	var document any
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("%s: %w", SystemBundleAnnotation, err)
	}
	presets, ok := document.(map[string]any)
	if !ok || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return nil, fmt.Errorf("%s must contain one JSON or YAML object", SystemBundleAnnotation)
	}

	// Validation guarantees that exactly one directory mount contains files.caBundle.
	var file corev1.VolumeMount
	for _, mount := range c.Mounts {
		if subPath, found := strings.CutPrefix(c.Files.CABundle, mount.MountPath+"/"); found {
			file = mount.volumeMount()
			file.SubPath = subPath
			break
		}
	}
	result := make(map[string]corev1.VolumeMount, len(presets))
	for container, value := range presets {
		if len(validation.IsDNS1123Label(container)) > 0 {
			return nil, fmt.Errorf("%s: invalid container name %q", SystemBundleAnnotation, container)
		}
		preset, ok := value.(string)
		if !ok {
			return nil, fmt.Errorf("%s: preset for container %q must be a string", SystemBundleAnnotation, container)
		}
		target, ok := c.SystemBundlePaths[preset]
		if !ok {
			return nil, fmt.Errorf("%s: unknown preset %q for container %q", SystemBundleAnnotation, preset, container)
		}
		file.MountPath = target
		result[container] = file
	}
	return result, nil
}

func (c Config) variables(bundlePath string) []corev1.EnvVar {
	result := make([]corev1.EnvVar, 0, len(c.Env)+1)
	result = append(result, corev1.EnvVar{Name: BundleEnvName, Value: bundlePath})
	for _, name := range c.Env {
		if name == BundleEnvName {
			continue
		}
		result = append(result, corev1.EnvVar{Name: name, Value: bundlePath})
	}
	return result
}

func (m Mount) volumeMount() corev1.VolumeMount {
	return corev1.VolumeMount{Name: "agentio-client-ca-" + m.Name, MountPath: m.MountPath, ReadOnly: true}
}

func installVolumes(pod *corev1.Pod, s Settings) ([]corev1.VolumeMount, bool, error) {
	mounts := make([]corev1.VolumeMount, 0, len(s.Client.Mounts))
	managed := false
	for _, m := range s.Client.Mounts {
		mount := m.volumeMount()
		desired := corev1.Volume{
			Name:         mount.Name,
			VolumeSource: corev1.VolumeSource{ConfigMap: m.ConfigMap, Secret: m.Secret},
		}
		index := slices.IndexFunc(pod.Spec.Volumes, func(v corev1.Volume) bool { return v.Name == mount.Name })
		if index < 0 {
			pod.Spec.Volumes = append(pod.Spec.Volumes, *desired.DeepCopy())
		} else if !equivalentVolume(pod.Spec.Volumes[index], desired) {
			return nil, false, fmt.Errorf("client trust volume %s conflicts with existing volume", mount.Name)
		}
		mounts = append(mounts, mount)
		if m.ConfigMap != nil && m.ConfigMap.Name == s.Bundle.Target.ConfigMapName {
			for _, item := range m.ConfigMap.Items {
				if item.Key == s.Bundle.Target.Key {
					managed = true
				}
			}
		}
	}
	return mounts, managed, nil
}

func installMounts(container *corev1.Container, mounts []corev1.VolumeMount) error {
	for _, mount := range mounts {
		found := false
		for _, existing := range container.VolumeMounts {
			// Linux kubelets resolve relative mount paths from the container root.
			existingPath := path.Clean("/" + existing.MountPath)
			// Only the planned directory and single-file mounts may share a volume.
			unexpected := existing.Name == mount.Name && !slices.ContainsFunc(mounts, func(m corev1.VolumeMount) bool {
				return m.MountPath == existingPath
			})
			if existingPath == mount.MountPath || unexpected {
				if !reflect.DeepEqual(existing, mount) {
					return fmt.Errorf("client trust mount %s conflicts in container %s", mount.MountPath, container.Name)
				}
				found = true
			} else if overlaps(existingPath, mount.MountPath) {
				return fmt.Errorf("client trust mount %s overlaps %s in container %s", mount.MountPath, existing.MountPath, container.Name)
			}
		}
		if !found {
			container.VolumeMounts = append(container.VolumeMounts, mount)
		}
	}
	return nil
}

func installEnv(container *corev1.Container, variables []corev1.EnvVar, policy string) []string {
	var warnings []string
	for _, desired := range variables {
		index := slices.IndexFunc(container.Env, func(e corev1.EnvVar) bool { return e.Name == desired.Name })
		switch {
		case index < 0:
			container.Env = append(container.Env, *desired.DeepCopy())
		case reflect.DeepEqual(container.Env[index], desired):
		case policy == "Overwrite":
			container.Env[index] = *desired.DeepCopy()
		default:
			warnings = append(warnings, fmt.Sprintf("client trust: preserved existing %s in container %s", desired.Name, container.Name))
		}
	}
	return warnings
}

func markManaged(pod *corev1.Pod, name string) {
	if pod.Labels == nil {
		pod.Labels = map[string]string{}
	}
	pod.Labels[ManagedLabel] = "true"
	if pod.Annotations == nil {
		pod.Annotations = map[string]string{}
	}
	pod.Annotations[BundleAnnotation] = name
}
func overlaps(a, b string) bool {
	a = path.Clean(a)
	b = path.Clean(b)
	return a == "/" || b == "/" || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// API defaulting must not turn an equivalent previously injected volume into a conflict.
func equivalentVolume(a, b corev1.Volume) bool {
	normalize := func(v corev1.Volume) corev1.Volume {
		copy := v.DeepCopy()
		mode := int32(0644)
		optional := false
		if copy.ConfigMap != nil {
			if copy.ConfigMap.DefaultMode == nil {
				copy.ConfigMap.DefaultMode = &mode
			}
			if copy.ConfigMap.Optional == nil {
				copy.ConfigMap.Optional = &optional
			}
		}
		if copy.Secret != nil {
			if copy.Secret.DefaultMode == nil {
				copy.Secret.DefaultMode = &mode
			}
			if copy.Secret.Optional == nil {
				copy.Secret.Optional = &optional
			}
		}
		return *copy
	}
	return reflect.DeepEqual(normalize(a), normalize(b))
}
