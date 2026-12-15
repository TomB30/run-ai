/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package gvk_compliance

import (
	"context"
	"fmt"
	"net/http"

	"github.com/dsx-ai-factory/run-ai/control-plane/workloads-and-policies/workloadutils/idpclaims"
	"github.com/dsx-ai-factory/run-ai/runai-application-packages/jsonutils/gojsonq"
	policyApi "github.com/dsx-ai-factory/run-ai/runai-clients/policy-service-client/generated"
	"github.com/dsx-ai-factory/run-ai/runai-common-packages/runaictx"
)

// SetValueSource is empty when SET or DEFAULT supplies its own formatter arguments.
type SetValueSource string

const (
	SetSourceLiteral  SetValueSource = ""
	SetSourceIdPToken SetValueSource = "fromIdpToken"
	SetSourceImage    SetValueSource = "fromTheImage"
)

type UserGroupAttribute string

const (
	UIDAttribute                UserGroupAttribute = "uid"
	GIDAttribute                UserGroupAttribute = "gid"
	SupplementalGroupsAttribute UserGroupAttribute = supplementalGroupsKey
)

const setValueArgument = "value"

var userGroupAttributes = map[UserGroupAttribute]struct {
	idpClaim      runaictx.ContextField
	securityField string
}{
	UIDAttribute:                {idpClaim: runaictx.CfUId, securityField: runAsUserKey},
	GIDAttribute:                {idpClaim: runaictx.CfGId, securityField: runAsGroupKey},
	SupplementalGroupsAttribute: {securityField: supplementalGroupsKey},
}

func (attribute UserGroupAttribute) securityFieldPath() string {
	return securityContextKey + "." + userGroupAttributes[attribute].securityField
}

// ValidateTokenSetMapping allows custom formatters to omit specRef if their
// set expression writes the security context field directly.
func ValidateTokenSetMapping(attribute UserGroupAttribute, builtin, specRef string) error {
	fieldPath := attribute.securityFieldPath()
	if specRef != fieldPath && (builtin != "" || specRef != "") {
		return fmt.Errorf("fromIdpToken %q requires a mapping to %s", attribute, fieldPath)
	}
	return nil
}

// ParseEnforcementValueSource leaves literal arguments for the formatter to validate.
func ParseEnforcementValueSource(args map[string]any, enforcementName, builtin string) (SetValueSource, UserGroupAttribute, error) {
	tokenAttribute, fromToken := args[string(SetSourceIdPToken)]
	imageAttribute, fromImage := args[string(SetSourceImage)]
	// Custom DEFAULT formatters can already use fromTheImage as a named argument.
	canSourceImage := enforcementName == "set" || builtin != ""
	fromImage = fromImage && canSourceImage
	if !fromToken && !fromImage {
		return SetSourceLiteral, "", nil
	}

	source, rawAttribute := SetSourceIdPToken, tokenAttribute
	if fromImage {
		source, rawAttribute = SetSourceImage, imageAttribute
	}
	if len(args) > 1 {
		if _, hasValue := args[setValueArgument]; hasValue || (fromToken && fromImage) {
			sources := "value, fromIdpToken or fromTheImage"
			if !canSourceImage {
				sources = "value or fromIdpToken"
			}
			return "", "", fmt.Errorf("%s must specify exactly one of %s", enforcementName, sources)
		}
		return "", "", fmt.Errorf("%s.%s cannot be combined with other formatter arguments", enforcementName, source)
	}
	attributeName, _ := rawAttribute.(string)
	attribute := UserGroupAttribute(attributeName)
	if _, supported := userGroupAttributes[attribute]; !supported {
		return "", "", fmt.Errorf("%s.%s must be uid, gid or supplementalGroups", enforcementName, source)
	}
	return source, attribute, nil
}

func resolveValueEnforcement(ctx context.Context, manifest map[string]any, rule *ResolvedRule, args map[string]any, enforcementName string) (Enforcement, *policyApi.Error) {
	formatter := rule.variation.GetFormatter()
	source, attribute, err := ParseEnforcementValueSource(args, enforcementName, formatter.GetBuiltin())
	if err != nil {
		return nil, policyApi.NewError(http.StatusBadRequest, fmt.Sprintf("field %s: %v", rule.rule.Field, err))
	}

	overwrite := enforcementName == "set"
	if source == SetSourceImage {
		return newImageSetEnforcement(manifest, rule, attribute, overwrite)
	}

	if source == SetSourceIdPToken {
		value, found := readIdPClaimValue(ctx, attribute, overwrite)
		if !found {
			return nil, nil
		}
		args = map[string]any{setValueArgument: gojsonq.NormalizeNumbers(value)}
	}
	return &SetEnforcement{
		value:           args,
		overwrite:       overwrite,
		tokenAttribute:  attribute,
		manifestObjects: manifestObjectIndex{manifest: manifest},
	}, nil
}

func invalidValueSourceTarget(field string, source SetValueSource, reason string) *policyApi.Error {
	return policyApi.NewError(http.StatusBadRequest, fmt.Sprintf("field %s: %s %s", field, source, reason))
}

// readIdPClaimValue returns group IDs as []any for the policy formatter.
func readIdPClaimValue(ctx context.Context, attribute UserGroupAttribute, includeEmptyGroups bool) (any, bool) {
	if attribute != SupplementalGroupsAttribute {
		return idpclaims.ReadNumericIDClaim(ctx, userGroupAttributes[attribute].idpClaim)
	}
	groups := idpclaims.ReadSupplementalGroupClaims(ctx)
	if groups == nil || (!includeEmptyGroups && len(groups) == 0) {
		return nil, false
	}

	ids := make([]any, len(groups))
	for i, group := range groups {
		ids[i] = group.ID
	}
	return ids, true
}
