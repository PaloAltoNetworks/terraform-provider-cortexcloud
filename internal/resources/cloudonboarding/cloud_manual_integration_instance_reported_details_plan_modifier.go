// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package cloudonboarding

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ planmodifier.Object = reportedDetailsHoldUnlessManualDetailsChange{}

// reportedDetailsUnknownWhenManualDetailsChange returns the plan modifier for
// reported_manual_details.
//
// It replaces a plain UseStateForUnknown, which was wrong for this attribute.
// reported_manual_details is what the platform reports back about the
// connector's identities, and it is overwritten from a read after every create
// and update. When manual_details changes -- a new role ARN or external ID, for
// instance, because the CloudFormation stack behind them was updated in the
// same apply -- the platform reports the new values. A plan that had already
// promised the old ones failed with "Provider produced inconsistent result
// after apply: .reported_manual_details: inconsistent values for sensitive
// attribute".
//
// So the prior state is only reused while manual_details is exactly what it
// was. Any difference, including a member that is not yet known at plan time,
// leaves reported_manual_details unknown, which lets the read after the write
// settle it to whatever the platform reports. Unrelated edits still keep the
// state value, so there is no perpetual diff.
func reportedDetailsUnknownWhenManualDetailsChange() planmodifier.Object {
	return reportedDetailsHoldUnlessManualDetailsChange{}
}

// reportedDetailsHoldUnlessManualDetailsChange is the modifier's implementation.
type reportedDetailsHoldUnlessManualDetailsChange struct{}

// Description describes the modifier in plain text.
func (reportedDetailsHoldUnlessManualDetailsChange) Description(_ context.Context) string {
	return "Keeps the prior state value unless manual_details changes, in which case " +
		"the value is left unknown until the platform reports it after apply."
}

// MarkdownDescription describes the modifier in Markdown.
func (m reportedDetailsHoldUnlessManualDetailsChange) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

// PlanModifyObject keeps the prior state value, unless manual_details differs
// between state and plan, in which case the planned value is left as it is.
func (reportedDetailsHoldUnlessManualDetailsChange) PlanModifyObject(
	ctx context.Context,
	req planmodifier.ObjectRequest,
	resp *planmodifier.ObjectResponse,
) {
	// Create: there is no prior value to reuse.
	if req.State.Raw.IsNull() {
		return
	}

	// Destroy: nothing to plan.
	if req.Plan.Raw.IsNull() {
		return
	}

	// The configuration set a value. Computed-only here, so this should not
	// happen, but a configured value always wins.
	if !req.ConfigValue.IsNull() {
		return
	}

	// Only fill in a value that is unknown, and only from a value that exists.
	if !req.PlanValue.IsUnknown() || req.StateValue.IsNull() || req.StateValue.IsUnknown() {
		return
	}

	var plannedDetails, priorDetails types.Object
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("manual_details"), &plannedDetails)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("manual_details"), &priorDetails)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Import leaves manual_details null in state, so the first plan moves it
	// from null to a value. Equal reports false for that, and for any object
	// holding an unknown member, so both stay unknown.
	if plannedDetails.IsNull() || priorDetails.IsNull() || !plannedDetails.Equal(priorDetails) {
		return
	}

	resp.PlanValue = req.StateValue
}
