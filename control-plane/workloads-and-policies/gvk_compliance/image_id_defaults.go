/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package gvk_compliance

import (
	"reflect"
	"slices"
	"unsafe"

	policyApi "github.com/dsx-ai-factory/run-ai/runai-clients/policy-service-client/generated"
)

type podIDField struct {
	pod   unsafe.Pointer
	field string
}

type containerImageIDDefault struct {
	target manifestObjectLocation
	field  string
}

type imageIDDefaults struct {
	podDefaults map[podIDField]struct{}
	containers  []containerImageIDDefault
}

func (d *imageIDDefaults) enable() {
	if d.podDefaults == nil {
		d.podDefaults = make(map[podIDField]struct{})
	}
}

func (d *imageIDDefaults) recordWrites(index *manifestObjectIndex, target any, changes map[string]any, overwrite bool) {
	object, ok := target.(map[string]any)
	if d == nil || d.podDefaults == nil || !ok {
		return
	}

	// Custom selectors can write directly into a pod's securityContext map.
	if changes[runAsUserKey] != nil || changes[runAsGroupKey] != nil {
		if location, err := index.find(object); err == nil {
			owner := index.locations[location.parent].object
			if reflect.ValueOf(securityContextOf(owner)).UnsafePointer() == reflect.ValueOf(object).UnsafePointer() {
				d.recordIDs(owner, changes, overwrite)
			}
		}
	}
	d.recordNestedWrites(object, changes, overwrite)
}

func (d *imageIDDefaults) recordNestedWrites(target, changes map[string]any, overwrite bool) {
	for name, value := range changes {
		patch, ok := value.(map[string]any)
		if !ok {
			continue
		}
		if name == securityContextKey {
			d.recordIDs(target, patch, overwrite)
		} else if child, ok := target[name].(map[string]any); ok && child != nil {
			d.recordNestedWrites(child, patch, overwrite)
		}
	}
}

func (d *imageIDDefaults) recordIDs(target, changes map[string]any, overwrite bool) {
	security := securityContextOf(target)
	for _, field := range [...]string{runAsUserKey, runAsGroupKey} {
		if changes[field] == nil {
			continue
		}
		key := podIDField{pod: reflect.ValueOf(target).UnsafePointer(), field: field}
		if overwrite {
			delete(d.podDefaults, key)
		} else if security[field] == nil {
			d.podDefaults[key] = struct{}{}
		}
	}
}

// Check after SET and DEFAULT so a later SET can resolve a conflicting pair of defaults.
func (d *imageIDDefaults) conflict() *policyApi.Error {
	for _, entry := range d.containers {
		target, field := entry.target, entry.field
		pod := target.parentPodSpec
		key := podIDField{pod: reflect.ValueOf(pod).UnsafePointer(), field: field}
		if _, defaulted := d.podDefaults[key]; !defaulted || securityContextOf(pod)[field] == nil || securityContextOf(target.object)[field] != nil {
			continue
		}
		container := reflect.ValueOf(target.object).UnsafePointer()
		if !slices.ContainsFunc(podSpecContainers(pod), func(candidate map[string]any) bool {
			return reflect.ValueOf(candidate).UnsafePointer() == container
		}) {
			continue
		}
		return invalidValueSourceTarget(field, SetSourceImage, "default for a container conflicts with a pod default")
	}
	return nil
}
