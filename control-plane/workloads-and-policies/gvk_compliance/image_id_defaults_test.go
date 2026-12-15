/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package gvk_compliance

import (
	"context"
	"fmt"
	"net/http"
	"slices"

	"github.com/ghodss/yaml"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = DescribeTable("container image and pod ID defaults",
	func(attribute UserGroupAttribute, podSelector, podSpecRefPrefix, podEnforcement string, podFirst, expectConflict bool) {
		field := userGroupAttributes[attribute].securityField
		var input policyApplyTestInput
		Expect(yaml.Unmarshal([]byte(fmt.Sprintf(`
policy:
  effectiveRules:
    - field: %[1]s
      specSelector: selectedContainer
      enforcements: [{default: {fromTheImage: %[2]s}}]
    - field: %[1]s
      specSelector: %[3]s
      enforcements: [{%[5]s: {value: 2001}}]
  breakdown:
    specSelectors:
      selectedContainer:
        query: .spec.template.spec.containers[] | select(.name == "selected")
      podSpec:
        query: .spec.template.spec
      podSecurityContext:
        query: .spec.template.spec.securityContext
      workloadSpec:
        query: .spec.template
    fields:
      %[1]s:
        - specSelectors: [selectedContainer]
          specRef: securityContext.%[1]s
          formatter: {builtin: KeyValue}
        - specSelectors: [%[3]s]
          specRef: %[4]s%[1]s
          formatter: {builtin: KeyValue}
workload:
  apiVersion: apps/v1
  kind: Deployment
  spec:
    template:
      spec:
        securityContext: {}
        containers:
          - name: selected
          - name: sibling
`, field, attribute, podSelector, podSpecRefPrefix, podEnforcement)), &input)).To(Succeed())
		if podFirst {
			slices.Reverse(input.Policy.EffectiveRules)
		}

		errs := RunRules(context.Background(), input.Workload, ResolveRules(input.Policy), testMaxErrors, AllCycles)
		if expectConflict {
			Expect(errs).To(ConsistOf(And(
				HaveField("Code", BeEquivalentTo(http.StatusBadRequest)),
				HaveField("Message", Equal(fmt.Sprintf("field %s: fromTheImage default for a container conflicts with a pod default", field))),
			)))
			return
		}
		Expect(errs).To(BeEmpty())
	},
	Entry("rejects a UID image default followed by a pod default", UIDAttribute, "podSpec", "securityContext.", "default", false, true),
	Entry("rejects a GID pod default followed by an image default", GIDAttribute, "podSpec", "securityContext.", "default", true, true),
	Entry("rejects defaults written directly into the pod security context",
		UIDAttribute, "podSecurityContext", "", "default", true, true),
	Entry("rejects defaults written to a nested pod spec",
		GIDAttribute, "workloadSpec", "spec.securityContext.", "default", false, true),
	Entry("allows a pod SET with a container image default", UIDAttribute, "podSpec", "securityContext.", "set", false, false),
)
