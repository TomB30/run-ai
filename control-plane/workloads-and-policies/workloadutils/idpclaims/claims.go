/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package idpclaims

import (
	"context"
	"strconv"
	"strings"

	"github.com/dsx-ai-factory/run-ai/runai-common-packages/logging"
	"github.com/dsx-ai-factory/run-ai/runai-common-packages/runaictx"
)

// SupplementalGroupClaim keeps both forms because V1 keeps "02003" in its
// group string and V2 writes the integer 2003 in supplementalGroups.
type SupplementalGroupClaim struct {
	Text string
	ID   int64
}

// ReadNumericIDClaim reads a numeric UID or GID from the authenticated request context.
func ReadNumericIDClaim(ctx context.Context, claimField runaictx.ContextField) (int64, bool) {
	claim := runaictx.GetString(ctx, claimField)
	if claim == nil {
		return 0, false
	}
	return parseIDClaimValue(*claim, claimField)
}

// ReadSupplementalGroupClaims returns valid groups in token order. An explicit
// empty claim returns an empty slice so policy can distinguish it from a missing claim.
func ReadSupplementalGroupClaims(ctx context.Context) []SupplementalGroupClaim {
	claim := runaictx.GetString(ctx, runaictx.CfSupplementalGroups)
	if claim == nil || *claim == "" {
		return nil
	}
	if *claim == "[]" {
		return []SupplementalGroupClaim{}
	}
	var groups []SupplementalGroupClaim
	for value := range strings.SplitSeq(*claim, ",") {
		value = strings.TrimSpace(value)
		if id, valid := parseIDClaimValue(value, runaictx.CfSupplementalGroups); valid {
			groups = append(groups, SupplementalGroupClaim{Text: value, ID: id})
		}
	}
	return groups
}

func parseIDClaimValue(value string, claimField runaictx.ContextField) (int64, bool) {
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		// strconv.NumError includes the original claim value.
		logging.Errorf("failed to parse %s claim", claimField)
		return 0, false
	}
	return id, true
}
