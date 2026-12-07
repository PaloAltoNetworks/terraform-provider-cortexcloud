// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package cloudonboarding

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// The modifier only looks at manual_details and the attribute it is attached
// to, so a two-attribute schema is enough to drive it.
func reportedDetailsTestSchema() schema.Schema {
	return schema.Schema{
		Attributes: map[string]schema.Attribute{
			"manual_details": schema.SingleNestedAttribute{
				Required: true,
				Attributes: map[string]schema.Attribute{
					"role_arn":    schema.StringAttribute{Optional: true},
					"external_id": schema.StringAttribute{Optional: true, Sensitive: true},
				},
			},
			"reported_manual_details": schema.SingleNestedAttribute{
				Computed: true,
				Attributes: map[string]schema.Attribute{
					"role_arn":    schema.StringAttribute{Computed: true},
					"external_id": schema.StringAttribute{Computed: true, Sensitive: true},
				},
			},
		},
	}
}

var (
	detailsTfType = tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"role_arn":    tftypes.String,
		"external_id": tftypes.String,
	}}
	rootTfType = tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"manual_details":          detailsTfType,
		"reported_manual_details": detailsTfType,
	}}
	detailsAttrTypes = map[string]attr.Type{
		"role_arn":    types.StringType,
		"external_id": types.StringType,
	}
)

func detailsValue(roleARN, externalID any) tftypes.Value {
	return tftypes.NewValue(detailsTfType, map[string]tftypes.Value{
		"role_arn":    tftypes.NewValue(tftypes.String, roleARN),
		"external_id": tftypes.NewValue(tftypes.String, externalID),
	})
}

func rootValue(manual, reported tftypes.Value) tftypes.Value {
	return tftypes.NewValue(rootTfType, map[string]tftypes.Value{
		"manual_details":          manual,
		"reported_manual_details": reported,
	})
}

func reportedObject(roleARN, externalID string) types.Object {
	return types.ObjectValueMust(detailsAttrTypes, map[string]attr.Value{
		"role_arn":    types.StringValue(roleARN),
		"external_id": types.StringValue(externalID),
	})
}

// TestReportedDetailsPlanModifier proves reported_manual_details keeps its
// state value only while manual_details is unchanged.
//
// A live apply that replaced the CloudFormation stack behind a connector
// changed the connector's role ARN, external ID and scanner role. The plan had
// promised the old reported_manual_details and the apply failed with
// "Provider produced inconsistent result after apply: .reported_manual_details:
// inconsistent values for sensitive attribute".
func TestReportedDetailsPlanModifier(t *testing.T) {
	t.Parallel()

	unknown := tftypes.UnknownValue
	prior := reportedObject("arn:old", "ext-old")
	priorRaw := detailsValue("arn:old", "ext-old")

	tests := map[string]struct {
		stateRaw  tftypes.Value
		planRaw   tftypes.Value
		stateVal  types.Object
		wantKeep  bool
		wantUnkwn bool
	}{
		"create has no prior value to reuse": {
			stateRaw:  tftypes.NewValue(rootTfType, nil),
			planRaw:   rootValue(detailsValue("arn:new", "ext-new"), tftypes.NewValue(detailsTfType, unknown)),
			stateVal:  types.ObjectNull(detailsAttrTypes),
			wantUnkwn: true,
		},
		"manual_details unchanged keeps the state value": {
			stateRaw: rootValue(priorRaw, priorRaw),
			planRaw:  rootValue(priorRaw, tftypes.NewValue(detailsTfType, unknown)),
			stateVal: prior,
			wantKeep: true,
		},
		"manual_details role changed stays unknown": {
			stateRaw:  rootValue(priorRaw, priorRaw),
			planRaw:   rootValue(detailsValue("arn:new", "ext-old"), tftypes.NewValue(detailsTfType, unknown)),
			stateVal:  prior,
			wantUnkwn: true,
		},
		"manual_details sensitive external_id changed stays unknown": {
			stateRaw:  rootValue(priorRaw, priorRaw),
			planRaw:   rootValue(detailsValue("arn:old", "ext-new"), tftypes.NewValue(detailsTfType, unknown)),
			stateVal:  prior,
			wantUnkwn: true,
		},
		"manual_details member unknown at plan time stays unknown": {
			stateRaw:  rootValue(priorRaw, priorRaw),
			planRaw:   rootValue(detailsValue(unknown, unknown), tftypes.NewValue(detailsTfType, unknown)),
			stateVal:  prior,
			wantUnkwn: true,
		},
		"null state value is not reused": {
			stateRaw:  rootValue(priorRaw, tftypes.NewValue(detailsTfType, nil)),
			planRaw:   rootValue(priorRaw, tftypes.NewValue(detailsTfType, unknown)),
			stateVal:  types.ObjectNull(detailsAttrTypes),
			wantUnkwn: true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s := reportedDetailsTestSchema()
			req := planmodifier.ObjectRequest{
				Path:        path.Root("reported_manual_details"),
				State:       tfsdk.State{Schema: s, Raw: test.stateRaw},
				Plan:        tfsdk.Plan{Schema: s, Raw: test.planRaw},
				PlanValue:   types.ObjectUnknown(detailsAttrTypes),
				StateValue:  test.stateVal,
				ConfigValue: types.ObjectNull(detailsAttrTypes),
			}
			resp := &planmodifier.ObjectResponse{PlanValue: req.PlanValue}

			reportedDetailsUnknownWhenManualDetailsChange().PlanModifyObject(context.Background(), req, resp)

			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics.Errors())
			}
			if test.wantUnkwn && !resp.PlanValue.IsUnknown() {
				t.Errorf("plan value = %v, want unknown", resp.PlanValue)
			}
			if test.wantKeep && !resp.PlanValue.Equal(test.stateVal) {
				t.Errorf("plan value = %v, want state value %v", resp.PlanValue, test.stateVal)
			}
		})
	}
}

// TestManualInstanceReportedDetailsDoesNotUseBlindStateReuse proves
// reported_manual_details does not carry the stock UseStateForUnknown, which
// reuses the state value even when the platform is about to report a new one.
func TestManualInstanceReportedDetailsDoesNotUseBlindStateReuse(t *testing.T) {
	t.Parallel()

	resp := manualInstanceSchema(t)

	nested, ok := resp.Schema.Attributes["reported_manual_details"].(schema.SingleNestedAttribute)
	if !ok {
		t.Fatalf("reported_manual_details is %T, want a single nested attribute",
			resp.Schema.Attributes["reported_manual_details"])
	}

	if len(nested.PlanModifiers) != 1 {
		t.Fatalf("reported_manual_details has %d plan modifiers, want exactly 1", len(nested.PlanModifiers))
	}

	if _, ok := nested.PlanModifiers[0].(reportedDetailsHoldUnlessManualDetailsChange); !ok {
		t.Errorf("reported_manual_details plan modifier is %T, want %T",
			nested.PlanModifiers[0], reportedDetailsHoldUnlessManualDetailsChange{})
	}
}
