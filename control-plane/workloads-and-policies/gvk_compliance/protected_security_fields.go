/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package gvk_compliance

import (
	"maps"
	"reflect"
	"unsafe"
)

const (
	runAsUserKey                = "runAsUser"
	runAsGroupKey               = "runAsGroup"
	fsGroupKey                  = "fsGroup"
	supplementalGroupsPolicyKey = "supplementalGroupsPolicy"
)

type protectedFieldTarget struct {
	object map[string]any
	fields map[string]struct{}
}

// Track concrete objects because different selectors can match the same pod
// or container. Two identical specs can still belong to different pods.
type protectedSecurityFields map[unsafe.Pointer]protectedFieldTarget

func (protected protectedSecurityFields) protect(object map[string]any, fields ...string) {
	if protected == nil || object == nil {
		return
	}
	key := reflect.ValueOf(object).UnsafePointer()
	entry, exists := protected[key]
	if !exists {
		entry = protectedFieldTarget{object: object, fields: make(map[string]struct{})}
		protected[key] = entry
	}
	for _, field := range fields {
		entry.fields[field] = struct{}{}
	}
}

// An earlier formatter may have assigned the same context to several objects.
func copySecurityContext(object map[string]any) map[string]any {
	security := maps.Clone(securityContextOf(object))
	if security != nil {
		object[securityContextKey] = security
	}
	return security
}

func (protected protectedSecurityFields) clearOverrides(object map[string]any, fields ...string) {
	if len(securityContextOf(object)) > 0 {
		security := copySecurityContext(object)
		for _, field := range fields {
			delete(security, field)
		}
	}
	protected.protect(object, fields...)
}

func (protected protectedSecurityFields) filterDefault(target any, source map[string]any, onlyOmitted bool) map[string]any {
	object, ok := target.(map[string]any)
	if !ok || (len(protected) == 0 && !onlyOmitted) {
		return source
	}

	// A custom selector can point directly to the security context. Resolve
	// its current map so this also works if a later action created the context.
	if len(protected) > 0 {
		for name := range source {
			switch name {
			case runAsUserKey, runAsGroupKey, supplementalGroupsKey, fsGroupKey, supplementalGroupsPolicyKey:
				denied := protected.fieldsInSecurityContext(object)
				return protected.filterDefaultMap(object, source, denied, onlyOmitted)
			}
		}
	}
	return protected.filterDefaultMap(object, source, nil, onlyOmitted)
}

func (protected protectedSecurityFields) fieldsInSecurityContext(context map[string]any) map[string]struct{} {
	key := reflect.ValueOf(context).UnsafePointer()
	for _, entry := range protected {
		security := securityContextOf(entry.object)
		if security != nil && reflect.ValueOf(security).UnsafePointer() == key {
			return entry.fields
		}
	}
	return nil
}

func (protected protectedSecurityFields) filterDefaultMap(target, source map[string]any, denied map[string]struct{}, onlyOmitted bool) map[string]any {
	// gojq may share input objects with the formatter arguments. Copy the
	// maps we filter so later selector matches still get the original default.
	result := make(map[string]any, len(source))
	fields := protected[reflect.ValueOf(target).UnsafePointer()].fields
	for name, value := range source {
		if _, skip := denied[name]; skip {
			continue
		}
		existing, present := target[name]
		targetChild, targetIsMap := existing.(map[string]any)
		sourceChild, sourceIsMap := value.(map[string]any)
		if onlyOmitted && present && (!targetIsMap || !sourceIsMap) {
			continue
		}
		if sourceIsMap {
			var deniedChild map[string]struct{}
			if name == securityContextKey {
				deniedChild = fields
			}
			filterProtected := len(sourceChild) > 0 && (targetChild != nil || len(deniedChild) > 0)
			if filterProtected || (onlyOmitted && present) {
				filtered := protected.filterDefaultMap(targetChild, sourceChild, deniedChild, onlyOmitted)
				if len(filtered) == 0 {
					continue
				}
				value = filtered
			}
		}
		result[name] = value
	}
	return result
}
