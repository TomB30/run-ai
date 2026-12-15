/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package gvk_compliance

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"unsafe"

	policyApi "github.com/dsx-ai-factory/run-ai/runai-clients/policy-service-client/generated"
)

const (
	securityContextKey        = "securityContext"
	supplementalGroupsKey     = "supplementalGroups"
	dynamoMainContainerKey    = "mainContainer"
	dynamoFrontendSidecarName = "sidecar-frontend"
	containersKey             = "containers"
	dynamoGraphDeploymentKind = "DynamoGraphDeployment"
	dynamoV1alpha1APIVersion  = "nvidia.com/v1alpha1"
	dynamoV1beta1APIVersion   = "nvidia.com/v1beta1"
)

// ResolveImageSecurityField returns the key a SET can clear or a DEFAULT can
// reserve for the image. A direct mapping limits the rule to that key.
func ResolveImageSecurityField(attribute UserGroupAttribute, builtin, specRef string) (string, error) {
	field := userGroupAttributes[attribute].securityField
	fieldPath := attribute.securityFieldPath()
	if field == "" || builtin != KeyValueBuiltin || specRef != fieldPath {
		return "", fmt.Errorf("fromTheImage %q requires a KeyValue mapping to %s", attribute, fieldPath)
	}
	return field, nil
}

type imageSetEnforcement struct {
	manifestObjects manifestObjectIndex
	securityField   string
	overwrite       bool
	targets         []manifestObjectLocation
	protectedFields protectedSecurityFields
	imageDefaults   *imageIDDefaults
}

func newImageSetEnforcement(manifest map[string]any, rule *ResolvedRule, attribute UserGroupAttribute, overwrite bool) (Enforcement, *policyApi.Error) {
	formatter := rule.variation.GetFormatter()
	field, err := ResolveImageSecurityField(attribute, formatter.GetBuiltin(), rule.variation.GetSpecRef())
	if err != nil {
		return nil, policyApi.NewError(http.StatusBadRequest, fmt.Sprintf("field %s: %v", rule.rule.Field, err))
	}
	return &imageSetEnforcement{
		manifestObjects: manifestObjectIndex{manifest: manifest},
		securityField:   field,
		overwrite:       overwrite,
	}, nil
}

func (ac *imageSetEnforcement) Exec(fieldName string, _ *ResolvedRule, _ []any, value any) *policyApi.Error {
	if value == nil {
		return nil // A selector for an optional pod template can yield null.
	}
	location, err := ac.manifestObjects.find(value)
	if err != nil {
		return invalidValueSourceTarget(fieldName, SetSourceImage, err.Error())
	}
	if ac.securityField == supplementalGroupsKey && ac.manifestObjects.isContainerTarget(location) {
		return invalidValueSourceTarget(fieldName, SetSourceImage, "requires a pod selector for supplementalGroups")
	}
	ac.targets = append(ac.targets, location)
	return nil
}

// Finalize applies the image source after matching because selectors can filter by existing IDs.
func (ac *imageSetEnforcement) Finalize(fieldName string, _ *ResolvedRule) *policyApi.Error {
	if ac.overwrite {
		if err := ac.prepareDynamoPodOverrides(fieldName); err != nil {
			return err
		}
	}
	field := ac.securityField
	fields := []string{field}
	if field == supplementalGroupsKey {
		// fsGroup adds a group and Strict blocks memberships from the image.
		fields = append(fields, fsGroupKey, supplementalGroupsPolicyKey)
	}
	for _, target := range ac.targets {
		if ac.overwrite {
			ac.clearSelectedOverrides(target, fields)
		} else {
			ac.protectImageDefaults(target, fields)
		}
		if field == supplementalGroupsKey && target.object[securityContextKey] == nil && ac.isDynamoPodSpec(target) {
			// Dynamo injects an fsGroup when the pod has no security context.
			target.object[securityContextKey] = map[string]any{}
		}
	}
	return nil
}

func (ac *imageSetEnforcement) clearSelectedOverrides(target manifestObjectLocation, fields []string) {
	field := ac.securityField
	if target.parentPodSpec != nil {
		ac.manifestObjects.detachSharedContainers(target.parentPodSpec)
		copyPodOverrideToContainers(target.parentPodSpec, field)
		ac.protectedFields.clearOverrides(target.parentPodSpec, field)
	} else if field != supplementalGroupsKey {
		// Explicit container IDs take precedence over pod IDs.
		ac.manifestObjects.detachSharedContainers(target.object)
		for _, container := range podSpecContainers(target.object) {
			ac.protectedFields.clearOverrides(container, field)
		}
	}
	ac.protectedFields.clearOverrides(target.object, fields...)
}

func (ac *imageSetEnforcement) protectImageDefaults(target manifestObjectLocation, fields []string) {
	field := ac.securityField
	if field == supplementalGroupsKey && securityContextOf(target.object)[field] == nil {
		ac.protectedFields.protect(target.object, fields...)
	} else {
		ac.protectedFields.protect(target.object, field)
	}
	if target.parentPodSpec != nil {
		if ac.imageDefaults != nil && securityContextOf(target.object)[field] == nil {
			ac.imageDefaults.containers = append(ac.imageDefaults.containers, containerImageIDDefault{target: target, field: field})
		}
		return
	}
	if field == supplementalGroupsKey {
		return
	}
	// A pod default covers containers that inherit its ID or use the image fallback.
	ac.manifestObjects.detachSharedContainers(target.object)
	for _, container := range podSpecContainers(target.object) {
		if securityContextOf(container)[field] == nil {
			ac.protectedFields.protect(container, field)
		}
	}
}

func (ac *imageSetEnforcement) isDynamoPodSpec(target manifestObjectLocation) bool {
	index := &ac.manifestObjects
	if index.manifest["kind"] != dynamoGraphDeploymentKind {
		return false
	}
	parent := index.locations[target.parent]
	var podSpec map[string]any
	switch index.manifest["apiVersion"] {
	case dynamoV1alpha1APIVersion:
		podSpec, _ = parent.object["extraPodSpec"].(map[string]any)
	case dynamoV1beta1APIVersion:
		owner := index.locations[parent.parent].object
		template, _ := owner["podTemplate"].(map[string]any)
		if reflect.ValueOf(template).UnsafePointer() == target.parent {
			podSpec, _ = template["spec"].(map[string]any)
		}
	}
	return podSpec != nil && reflect.ValueOf(podSpec).UnsafePointer() == reflect.ValueOf(target.object).UnsafePointer()
}

// Dynamo can generate containers outside the submitted pod spec. Preserve
// their inherited IDs when a rule targets only the submitted containers.
func (ac *imageSetEnforcement) prepareDynamoPodOverrides(fieldName string) *policyApi.Error {
	manifest := ac.manifestObjects.manifest
	if manifest["apiVersion"] != dynamoV1alpha1APIVersion || manifest["kind"] != dynamoGraphDeploymentKind {
		return nil
	}

	podMatches := make(map[unsafe.Pointer]bool)
	for _, target := range ac.targets {
		pod := target.parentPodSpec
		if pod == nil {
			podMatches[reflect.ValueOf(target.object).UnsafePointer()] = true
		} else if securityContextOf(pod)[ac.securityField] != nil {
			key := reflect.ValueOf(pod).UnsafePointer()
			if _, matched := podMatches[key]; !matched {
				podMatches[key] = false
			}
		}
	}

	spec, _ := manifest["spec"].(map[string]any)
	services, _ := spec["services"].(map[string]any)
	var podsWithoutMainOverride []map[string]any
	for _, entry := range services {
		service, _ := entry.(map[string]any)
		pod, _ := service["extraPodSpec"].(map[string]any)
		entirePod, matched := podMatches[reflect.ValueOf(pod).UnsafePointer()]
		if !matched || entirePod {
			continue
		}
		sidecar, _ := service["frontendSidecar"].(map[string]any)
		if sidecar != nil && !hasDynamoFrontendSidecarOverride(pod) {
			reason := fmt.Sprintf("requires a pod selector or an explicit %s container to preserve inherited %s", dynamoFrontendSidecarName, ac.securityField)
			return invalidValueSourceTarget(fieldName, SetSourceImage, reason)
		}
		if pod[dynamoMainContainerKey] == nil {
			podsWithoutMainOverride = append(podsWithoutMainOverride, pod)
		}
	}
	// The inherited-ID copy will fill these overrides. Dynamo can still
	// generate every other field of the main container.
	for _, pod := range podsWithoutMainOverride {
		pod[dynamoMainContainerKey] = map[string]any{}
	}
	return nil
}

func hasDynamoFrontendSidecarOverride(pod map[string]any) bool {
	containers, _ := pod[containersKey].([]any)
	for _, entry := range containers {
		container, _ := entry.(map[string]any)
		if container["name"] == dynamoFrontendSidecarName {
			return true
		}
	}
	return false
}

// Copy the pod override to containers before clearing it so unselected
// containers keep the UID or GID they inherit.
func copyPodOverrideToContainers(pod map[string]any, field string) {
	if inherited := securityContextOf(pod)[field]; inherited != nil {
		for _, container := range podSpecContainers(pod) {
			containerSecurity := securityContextOf(container)
			if containerSecurity == nil {
				container[securityContextKey] = map[string]any{field: inherited}
			} else if containerSecurity[field] == nil {
				copySecurityContext(container)[field] = inherited
			}
		}
	}
}

func securityContextOf(object map[string]any) map[string]any {
	security, _ := object[securityContextKey].(map[string]any)
	return security
}

var podContainerLists = []string{containersKey, "initContainers", "ephemeralContainers"}

func podSpecContainers(pod map[string]any) []map[string]any {
	var containers []map[string]any
	for _, list := range podContainerLists {
		items, _ := pod[list].([]any)
		for _, item := range items {
			if container, ok := item.(map[string]any); ok && container != nil {
				containers = append(containers, container)
			}
		}
	}
	if main, ok := pod[dynamoMainContainerKey].(map[string]any); ok && main != nil {
		containers = append(containers, main)
	}
	return containers
}

type manifestObjectIndex struct {
	manifest  map[string]any
	locations manifestObjectLocations
}

func (index *manifestObjectIndex) find(value any) (manifestObjectLocation, error) {
	object, ok := value.(map[string]any)
	if !ok || object == nil {
		return manifestObjectLocation{}, errors.New("must select a pod spec or container in the manifest")
	}
	if index.locations == nil {
		index.locations = make(manifestObjectLocations)
		index.locations.index(index.manifest, nil)
	}
	location, found := index.locations[reflect.ValueOf(object).UnsafePointer()]
	if !found {
		return manifestObjectLocation{}, errors.New("must select a pod spec or container in the manifest")
	}
	if index.locations.isShared(location) {
		return manifestObjectLocation{}, errors.New("selected an object with multiple manifest locations")
	}
	return location, nil
}

func (index *manifestObjectIndex) isContainerTarget(location manifestObjectLocation) bool {
	for location.parentPodSpec == nil && location.parent != nil {
		location = index.locations[location.parent]
	}
	return location.parentPodSpec != nil
}

// A literal policy can assign one container list to several pods. Copy only
// the shared entries before changing the selected pod's containers.
func (index *manifestObjectIndex) detachSharedContainers(pod map[string]any) {
	for _, list := range podContainerLists {
		containers, _ := pod[list].([]any)
		var detached []any
		for i, entry := range containers {
			container, ok := entry.(map[string]any)
			if !ok || !index.sharedObject(container) {
				continue
			}
			if detached == nil {
				detached = slices.Clone(containers)
			}
			detached[i] = maps.Clone(container)
		}
		if detached != nil {
			pod[list] = detached
		}
	}
	if main, ok := pod[dynamoMainContainerKey].(map[string]any); ok && index.sharedObject(main) {
		pod[dynamoMainContainerKey] = maps.Clone(main)
	}
}

func (index *manifestObjectIndex) sharedObject(object map[string]any) bool {
	return index.locations.isShared(index.locations[reflect.ValueOf(object).UnsafePointer()])
}

type manifestObjectLocation struct {
	object        map[string]any
	parent        unsafe.Pointer
	parentPodSpec map[string]any
	shared        bool
}

type manifestObjectLocations map[unsafe.Pointer]manifestObjectLocation

// Identify matches by their map reference because selectors can produce copies.
func (locations manifestObjectLocations) index(value any, parent unsafe.Pointer) {
	switch object := value.(type) {
	case map[string]any:
		if object == nil {
			return
		}
		key := reflect.ValueOf(object).UnsafePointer()
		if location, found := locations[key]; found {
			location.shared = true
			locations[key] = location
			return
		}
		locations[key] = manifestObjectLocation{object: object, parent: parent}
		for _, child := range object {
			locations.index(child, key)
		}
		for _, container := range podSpecContainers(object) {
			key := reflect.ValueOf(container).UnsafePointer()
			location := locations[key]
			location.parentPodSpec = object
			locations[key] = location
		}
	case []any:
		for _, child := range object {
			locations.index(child, parent)
		}
	}
}

// An object also has multiple locations when one of its ancestors is shared.
func (locations manifestObjectLocations) isShared(location manifestObjectLocation) bool {
	for !location.shared && location.parent != nil {
		location = locations[location.parent]
	}
	return location.shared
}
