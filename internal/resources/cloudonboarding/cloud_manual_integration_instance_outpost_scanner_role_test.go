// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package cloudonboarding

import (
	"context"
	"strings"
	"testing"

	models "github.com/PaloAltoNetworks/terraform-provider-cortexcloud/internal/models/cloud_onboarding"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	fwresource "github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// The Cortex Cloud manual onboarding contract (Cloud Onboarding Overview,
// "Step 3 -- Populate the manual_details section") lists
// outpost_scanner_role_arn as required for AWS whenever registry scanning,
// serverless scanning or data security posture management is enabled. The
// tests below run the resource's real ValidateConfig over a real config built
// on the real schema, for the same reason given at the top of
// cloud_manual_integration_instance_capability_validation_test.go: a check that
// is declared but never fires would pass an inspection test and still let the
// configuration through to the platform.

// outpostScannerRolePath is where the diagnostic must point, so that the
// practitioner is sent to the attribute that is actually missing.
var outpostScannerRolePath = path.Root("manual_details").AtName("outpost_scanner_role_arn")

// manualDetailsWithScannerRole builds a manual_details object in which every
// member is null except outpost_scanner_role_arn, which is set to role.
func manualDetailsWithScannerRole(t *testing.T, role types.String) types.Object {
	t.Helper()

	attrTypes := models.ManualDetailsWriteAttributeTypes()

	values := make(map[string]attr.Value, len(attrTypes))
	for name, attrType := range attrTypes {
		values[name] = nullAttrValue(t, attrType)
	}

	values["outpost_scanner_role_arn"] = role

	return types.ObjectValueMust(attrTypes, values)
}

// manualConfigForScannerRole builds a whole-resource config carrying the three
// attributes the rule reads. Every other attribute is null.
func manualConfigForScannerRole(
	t *testing.T,
	cloudProvider types.String,
	manualDetails, capabilities types.Object,
) tfsdk.Config {
	t.Helper()

	ctx := context.Background()
	resourceSchema := manualInstanceSchema(t).Schema

	objectType, ok := resourceSchema.Type().TerraformType(ctx).(tftypes.Object)
	if ok == false {
		t.Fatal("the resource type is not an object")
	}

	values := make(map[string]tftypes.Value, len(objectType.AttributeTypes))
	for name, attrType := range objectType.AttributeTypes {
		values[name] = tftypes.NewValue(attrType, nil)
	}

	for name, value := range map[string]attr.Value{
		"cloud_provider":          cloudProvider,
		"manual_details":          manualDetails,
		"additional_capabilities": capabilities,
	} {
		terraformValue, err := value.ToTerraformValue(ctx)
		if err != nil {
			t.Fatalf("converting %s: %v", name, err)
		}

		values[name] = terraformValue
	}

	return tfsdk.Config{Raw: tftypes.NewValue(objectType, values), Schema: resourceSchema}
}

// runManualValidateConfig runs the resource's ValidateConfig over config.
func runManualValidateConfig(t *testing.T, config tfsdk.Config) diag.Diagnostics {
	t.Helper()

	validating, ok := NewCloudManualIntegrationInstanceResource().(fwresource.ResourceWithValidateConfig)
	if ok == false {
		t.Fatal("the resource does not implement resource.ResourceWithValidateConfig, " +
			"so no cross-attribute rule can be enforced at plan time")
	}

	resp := &fwresource.ValidateConfigResponse{}
	validating.ValidateConfig(context.Background(), fwresource.ValidateConfigRequest{Config: config}, resp)

	return resp.Diagnostics
}

// diagnosticsAtPath returns the error diagnostics attached to target.
func diagnosticsAtPath(diagnostics diag.Diagnostics, target path.Path) diag.Diagnostics {
	matched := diag.Diagnostics{}

	for _, d := range diagnostics.Errors() {
		withPath, ok := d.(diag.DiagnosticWithPath)
		if ok && withPath.Path().Equal(target) {
			matched.Append(d)
		}
	}

	return matched
}

// TestManualInstanceImplementsValidateConfig proves the resource can take part
// in config validation at all. Without the interface the framework never calls
// ValidateConfig, and the rule below would be dead code.
func TestManualInstanceImplementsValidateConfig(t *testing.T) {
	t.Parallel()

	if _, ok := NewCloudManualIntegrationInstanceResource().(fwresource.ResourceWithValidateConfig); ok == false {
		t.Fatal("the resource does not implement resource.ResourceWithValidateConfig")
	}
}

// TestManualInstanceRequiresOutpostScannerRoleForScannerCapabilities proves
// that each of the three capabilities on its own makes the scanner role
// required on AWS, and that the error names the capability that triggered it.
func TestManualInstanceRequiresOutpostScannerRoleForScannerCapabilities(t *testing.T) {
	t.Parallel()

	for _, capability := range []string{"registry_scanning", "serverless_scanning", "data_security_posture_management"} {
		t.Run(capability, func(t *testing.T) {
			t.Parallel()

			for name, role := range map[string]types.String{
				"omitted":      types.StringNull(),
				"empty string": types.StringValue(""),
			} {
				t.Run(name, func(t *testing.T) {
					t.Parallel()

					config := manualConfigForScannerRole(t,
						types.StringValue("AWS"),
						manualDetailsWithScannerRole(t, role),
						capabilitiesObject(t, map[string]attr.Value{capability: types.BoolValue(true)}),
					)

					diagnostics := runManualValidateConfig(t, config)

					atRole := diagnosticsAtPath(diagnostics, outpostScannerRolePath)
					if len(atRole) != 1 {
						t.Fatalf("got %d errors at %s, want exactly 1; all diagnostics: %v",
							len(atRole), outpostScannerRolePath, diagnostics)
					}

					if strings.Contains(atRole[0].Detail(), capability) == false {
						t.Errorf("the error does not name the capability that triggered it (%s): %q", capability, atRole[0].Detail())
					}
				})
			}
		})
	}
}

// TestManualInstanceReportsEveryEnabledScannerCapabilityOnce proves that
// enabling all three capabilities produces one error, not three, and that the
// error lists all of them so a practitioner can see the whole cause at once.
func TestManualInstanceReportsEveryEnabledScannerCapabilityOnce(t *testing.T) {
	t.Parallel()

	config := manualConfigForScannerRole(t,
		types.StringValue("AWS"),
		manualDetailsWithScannerRole(t, types.StringNull()),
		capabilitiesObject(t, map[string]attr.Value{
			"registry_scanning":                types.BoolValue(true),
			"serverless_scanning":              types.BoolValue(true),
			"data_security_posture_management": types.BoolValue(true),
		}),
	)

	diagnostics := runManualValidateConfig(t, config)

	atRole := diagnosticsAtPath(diagnostics, outpostScannerRolePath)
	if len(atRole) != 1 {
		t.Fatalf("got %d errors at %s, want exactly 1; all diagnostics: %v", len(atRole), outpostScannerRolePath, diagnostics)
	}

	for _, capability := range []string{"registry_scanning", "serverless_scanning", "data_security_posture_management"} {
		if strings.Contains(atRole[0].Detail(), capability) == false {
			t.Errorf("the error does not name %s: %q", capability, atRole[0].Detail())
		}
	}
}

// TestManualInstanceAcceptsConfigurationsTheScannerRuleAllows covers every
// configuration the rule must let through: the role supplied, no triggering
// capability, a non-AWS provider, and every shape in which a value the rule
// depends on is not yet known. An unknown value is re-validated once it is
// known, so failing on it would reject configurations that are perfectly
// legal, such as a role ARN taken from an aws_iam_role created in the same
// apply.
func TestManualInstanceAcceptsConfigurationsTheScannerRuleAllows(t *testing.T) {
	t.Parallel()

	// The objects are built here, in the parent test, rather than inside each
	// sub-test: the builders only use t to fail on a malformed fixture, which
	// is a bug in this file and belongs to the parent anyway.
	allTriggers := capabilitiesObject(t, map[string]attr.Value{
		"registry_scanning":                types.BoolValue(true),
		"serverless_scanning":              types.BoolValue(true),
		"data_security_posture_management": types.BoolValue(true),
	})
	noRole := manualDetailsWithScannerRole(t, types.StringNull())

	cases := map[string]struct {
		cloudProvider types.String
		manualDetails types.Object
		capabilities  types.Object
	}{
		"AWS with the role supplied": {
			cloudProvider: types.StringValue("AWS"),
			manualDetails: manualDetailsWithScannerRole(t,
				types.StringValue("arn:aws:iam::123456789012:role/CortexCloudScanner")),
			capabilities: allTriggers,
		},
		"AWS with every triggering capability false": {
			cloudProvider: types.StringValue("AWS"),
			manualDetails: noRole,
			capabilities: capabilitiesObject(t, map[string]attr.Value{
				"registry_scanning":                types.BoolValue(false),
				"serverless_scanning":              types.BoolValue(false),
				"data_security_posture_management": types.BoolValue(false),
			}),
		},
		"AWS with every triggering capability omitted": {
			cloudProvider: types.StringValue("AWS"),
			manualDetails: noRole,
			capabilities:  capabilitiesObject(t, nil),
		},
		"AWS with only capabilities that do not use the scanner role": {
			cloudProvider: types.StringValue("AWS"),
			manualDetails: noRole,
			capabilities: capabilitiesObject(t, map[string]attr.Value{
				"registry_scanning":        types.BoolValue(false),
				"kubernetes_security":      types.BoolValue(true),
				"agentless_disk_scanning":  types.BoolValue(true),
				"xsiam_analytics":          types.BoolValue(true),
				"upload_files_to_wildfire": types.BoolValue(true),
			}),
		},
		"AZURE, where the scanner role does not apply": {
			cloudProvider: types.StringValue("AZURE"),
			manualDetails: noRole,
			capabilities:  allTriggers,
		},
		"unknown cloud_provider": {
			cloudProvider: types.StringUnknown(),
			manualDetails: noRole,
			capabilities:  allTriggers,
		},
		"unknown triggering capability": {
			cloudProvider: types.StringValue("AWS"),
			manualDetails: noRole,
			capabilities: capabilitiesObject(t, map[string]attr.Value{
				"registry_scanning":   types.BoolValue(false),
				"serverless_scanning": types.BoolUnknown(),
			}),
		},
		"unknown outpost_scanner_role_arn": {
			cloudProvider: types.StringValue("AWS"),
			manualDetails: manualDetailsWithScannerRole(t, types.StringUnknown()),
			capabilities:  allTriggers,
		},
		"unknown manual_details": {
			cloudProvider: types.StringValue("AWS"),
			manualDetails: types.ObjectUnknown(models.ManualDetailsWriteAttributeTypes()),
			capabilities:  allTriggers,
		},
		"unknown additional_capabilities": {
			cloudProvider: types.StringValue("AWS"),
			manualDetails: noRole,
			capabilities:  types.ObjectUnknown(models.ManualAdditionalCapabilitiesAttributeTypes()),
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			config := manualConfigForScannerRole(t, tc.cloudProvider, tc.manualDetails, tc.capabilities)

			diagnostics := runManualValidateConfig(t, config)

			if diagnostics.HasError() {
				t.Errorf("want no errors, got %v", diagnostics.Errors())
			}
		})
	}
}

// writeManualDetailsAttribute returns one member of manual_details.
func writeManualDetailsAttribute(t *testing.T, name string) schema.StringAttribute {
	t.Helper()

	nested, isNested := manualInstanceSchema(t).Schema.Attributes["manual_details"].(schema.SingleNestedAttribute)
	if isNested == false {
		t.Fatal("manual_details is not a single nested attribute")
	}

	attribute, isString := nested.Attributes[name].(schema.StringAttribute)
	if isString == false {
		t.Fatalf("manual_details.%s is not a string attribute", name)
	}

	return attribute
}

// TestManualInstanceDocumentsTheOutpostScannerRoleRequirement proves that the
// rule appears in the generated documentation on both sides of it: on the role
// itself, and on each capability that makes it required. A practitioner reads
// whichever of the two they are editing, so both have to say it.
func TestManualInstanceDocumentsTheOutpostScannerRoleRequirement(t *testing.T) {
	t.Parallel()

	triggers := []string{"registry_scanning", "serverless_scanning", "data_security_posture_management"}

	role := writeManualDetailsAttribute(t, "outpost_scanner_role_arn")
	for _, description := range []string{role.Description, role.MarkdownDescription} {
		for _, trigger := range triggers {
			if strings.Contains(description, trigger) == false {
				t.Errorf("manual_details.outpost_scanner_role_arn does not document that %s requires it: %q", trigger, description)
			}
		}
	}

	for _, trigger := range triggers {
		attribute, ok := manualCapabilityAttribute(t, trigger).(schema.BoolAttribute)
		if ok == false {
			t.Fatalf("additional_capabilities.%s is not a bool attribute", trigger)
		}

		for _, description := range []string{attribute.Description, attribute.MarkdownDescription} {
			if strings.Contains(description, "outpost_scanner_role_arn") == false {
				t.Errorf("additional_capabilities.%s does not document that it requires "+
					"outpost_scanner_role_arn on AWS: %q", trigger, description)
			}
		}
	}
}
