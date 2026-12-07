## Release Notes

### v1.0.17

#### Enhancements
* `cortexcloud_cloud_manual_integration_instance` now requires `manual_details.outpost_scanner_role_arn` for AWS when `additional_capabilities.registry_scanning`, `additional_capabilities.serverless_scanning` or `additional_capabilities.data_security_posture_management` is `true`, as the Cortex Cloud manual onboarding API documents. A configuration that omits it, or sets it to an empty string, now fails at `terraform plan` instead of being sent to Cortex Cloud. Azure connectors are not affected. If an existing AWS configuration enables one of these capabilities without the scanner role, add the ARN of the scanner role you created for it

#### Bug Fixes
* Fixed `cortexcloud_cloud_manual_integration_instance` failing an apply with "Provider produced inconsistent result after apply: .reported_manual_details: inconsistent values for sensitive attribute" when `manual_details` changes in the same apply, for example when its role ARN or external ID come from a CloudFormation stack that is updated or replaced. `reported_manual_details` is now planned as unknown whenever `manual_details` changes, and still keeps its prior value otherwise

### v1.0.16

#### Enhancements
* `category` and `subcategory` on `cortexcloud_compliance_control` accept any free-text value, so you are no longer limited to the values returned by `get_control_categories_and_subcategories`. Cortex Cloud stores them in Title Case (leading and trailing whitespace is stripped, each word is capitalized and its remaining letters are lowercased), for example `my custom category` is stored as `My Custom Category`. The provider keeps the casing from your configuration, so applying a lowercase value does not fail or show a perpetual diff. The plan shows a warning when a value is not already in Title Case. The recommendation is that the values for category and subcategory should be specified as Title Case (leading and trailing whitespace is stripped and each word is capitalized with the remaining letters lowercased).

#### Bug Fixes
* Removing `description` or `subcategory` from a `cortexcloud_compliance_control` configuration now clears the value in Cortex Cloud. Previously the old value stayed on the control and the apply failed with "Provider produced inconsistent result after apply"

#### Known Issues
* **After `terraform import`, a `cortexcloud_compliance_control` whose `category` or `subcategory` is not written in Title Case shows a one-time in-place update.** Import reads the Title Case value stored by Cortex Cloud, so the first plan shows it changing to the casing in your configuration. Applying it leaves the control unchanged in Cortex Cloud, and later plans show no changes. Writing the values in Title Case avoids the update
* **After upgrading, controls that do not set `subcategory` show a one-time in-place update.** The plan shows `subcategory = "" -> null` because earlier versions stored an omitted subcategory as an empty string. Applying it leaves the control's configured values unchanged, and later plans show no changes

### v1.0.15

#### Bug Fixes
* Fixed `terraform apply` failing with "Provider produced inconsistent result after apply" on `cortexcloud_cloudsec_rule` resources that have two or more `compliance_metadata` entries. The Cortex API can return the same compliance controls in a different order from the one configured, and the provider stored them in the API's order. The provider now keeps the configured order. A control added or removed outside Terraform is still reported as drift. If you reordered `compliance_metadata` in your configuration to work around this, you can keep or undo that change

### v1.0.14

#### Enhancements
* Added import support to the `cortexcloud_authentication_settings` resource, so existing SSO integrations can be adopted into Terraform with `terraform import`. The import identifier is the integration's name and email domain separated by a comma, for example `"corporate-sso,example.com"`. The default SSO integration has an empty domain, so keep the trailing comma (`"default-sso,"`). Names may contain commas; only the last comma is treated as the separator
* Added a new `cortexcloud_container_registry` resource that onboards a third-party container registry for image scanning. Supported vendors are `DOCKER`, `DOCKER_HUB`, `JFROG`, `SONATYPE`, `HARBOR`, `GITLAB_CONTAINER_REGISTRY` and `OPENSHIFT`. Scanning can run in a Cortex-managed cloud environment (`CLOUD`), through an Outpost (`OUTPOST`) or through a Broker VM (`BROKER`). You can narrow which assets are scanned with `asset_scope_filters` and `filter_type`. Existing connectors can be brought under Terraform with `terraform import`, using the connector ID
* Added a new `cortexcloud_container_registry` data source that looks up a registry connector by its ID

### v1.0.13

#### Enhancements
* Added a new `cortexcloud_cloud_manual_integration_instance` resource that onboards an AWS or Azure account whose roles, external IDs and service accounts were created outside Cortex Cloud. Existing connectors are adopted with `terraform import`. GCP is not supported, and manual onboarding is behind a feature flag: contact Palo Alto Networks support to enable it on your tenant
* `additional_capabilities`, `collection_configuration` and `scope_modifications` are now required on `cortexcloud_cloud_manual_integration_instance`, matching the onboarding API contract

#### Known Issues

* **Importing a `cortexcloud_cloud_manual_integration_instance` does not recover `manual_details`.** Re-declare it after importing; the first plan is an in-place update that converges in a single apply
* **`managed_by` is reserved as a `custom_resources_tags` key.** Cortex Cloud stamps its own value on every connector it manages. Use another key, such as `provisioned_by`
* **Clearing an attribute inside `manual_details` is reported during apply rather than at plan time.** The platform applies a partial update, so a removed attribute keeps its previous value. Set it to its new value instead of removing it

### v1.0.12

#### Bug Fixes
* Fixed issues in `cortexcloud_compliance_standard`, `cortexcloud_compliance_assessment_profile` and `cortexcloud_compliance_control` resources.
* Fixed JSON encoding for `search_value` in filter predicates (`cortexcloud_asset_group` membership predicates and `cortexcloud_notification_forwarding_config_agent_audit_logs`, `cortexcloud_notification_forwarding_config_cases`, `cortexcloud_notification_forwarding_config_issues` and `cortexcloud_notification_forwarding_config_mgmt_audit_logs` scope configurations). When configuring JSON-valued search types (`JSON_WILDCARD`, `JSON_WILDCARD_NOT`), `search_value` supplied with `jsonencode(...)` was previously sent as an escaped JSON string rather than a native JSON object or array, causing API requests to fail with HTTP 500 errors. The provider now transmits JSON-valued predicates as native JSON, compares JSON-valued search values semantically to avoid spurious drift on plan/refresh, and validates `search_type` values at plan time.

### v1.0.11

#### Bug Fixes
* Fixed an AppSec policy's `scope` not taking effect when `asset_group_ids` is removed from the configuration in the same change. The policy kept its original asset group targeting, so the new scope appeared to be ignored even though the apply reported success. Removing `asset_group_ids` while `scope` is configured now clears the asset group association. A policy already left targeting both can be corrected by setting `asset_group_ids = []` explicitly

#### Maintenance
* The Cortex Cloud Go SDK now lives in this repository under `sdk/` instead of being consumed as a separate module. This removes the release-ordering dependency between the two projects; there is no change to provider configuration or resource behavior
* The `User-Agent` sent with each API request now reports the provider and its released version, as `terraform-provider-cortexcloud/<version> (terraform/<cli-version>; <os>/<arch>)`. It previously led with the SDK's name and a hand-maintained version that no longer tracked anything

### v1.0.10

#### Enhancements
* Added a new `cortexcloud_cloud_integration_instance` resource that manages an existing connected cloud integration instance. Changes to its configuration, such as toggling `additional_capabilities`, are now applied in place via the platform's edit API instead of forcing the integration to be destroyed and recreated. The instance is adopted into Terraform with `terraform import`.

#### Bug Fixes
* Fixed cloud integration instance updates silently disabling capabilities that were not declared in the configuration. Because the platform's edit API replaces the full capability set, changing one capability could clear the others that were active on the instance. Capabilities are now merged individually against the instance's current state, so any capability left unset in the configuration retains its existing value
* Setting `custom_resources_tags` to an empty list on a `cortexcloud_cloud_integration_instance` is now reported during `terraform plan` instead of failing part-way through the apply. The platform rejects an empty tag list, so the attribute now requires at least one tag when it is declared. Omit the attribute entirely to leave the instance's existing tags unchanged
* Fixed `cortexcloud_scope` failing on tenants where scope-based access control is not enabled. The `datasets_rows` attribute is now optional and is omitted from the request when it is not configured, instead of being sent as an empty value that the platform rejects
* Corrected the `cortexcloud_scope` documentation and examples so they plan and apply successfully out of the box

#### Known Issues

The following issues are present in this release. Those attributed to the Cortex Cloud platform APIs are being tracked by the respective service teams and are resolved server-side, in most cases without requiring a provider upgrade.

* **Updating `custom_resources_tags` on a `cortexcloud_cloud_integration_instance` removes any tag that is not declared in the configuration.** The platform's edit API replaces the whole tag list with the one it receives, so tags that were applied to the instance outside Terraform are dropped when an update declares a different set. Review the instance's existing tags before setting this attribute, and declare every tag the instance should keep.
* **Reading a `cortexcloud_compliance_standard` can fail with a "Duplicate Set Element" error.** The platform's compliance API may return the standard's `controls_ids` as a list of empty strings rather than control identifiers, which Terraform rejects because a set cannot contain duplicates. Configurations that declare a `cortexcloud_compliance_standard` as a prerequisite, including the documentation examples for `cortexcloud_cloudsec_rule` and `cortexcloud_compliance_assessment_profile`, are affected indirectly. This is a platform API issue and is not new in this release.
* **Listing compliance controls can fail with a type error mentioning the `SUPPORTED` field.** The platform's compliance API returns this field as a string when listing controls but as a boolean when fetching a single control, and a single mismatched value causes the entire page of results to fail. Retrieving individual controls is unaffected. This is a platform API issue and is not new in this release.
* **A `cortexcloud_cloud_integration_template_aws`, `_azure`, or `_gcp` resource created with `additional_capabilities.registry_scanning` set to `false` is reported as needing replacement on every subsequent plan.** The template resource is create-only and its deletion is not propagated to Cortex Cloud, so allowing the replacement to proceed creates a second template and leaves the original in the console. Setting `registry_scanning` to `true` is unaffected.
* **Destroying a `cortexcloud_cloud_integration_template_aws`, `_azure`, or `_gcp` resource removes it from Terraform state only.** The integration template continues to exist in Cortex Cloud and must be removed from the console. The same applies to `cortexcloud_cloud_integration_instance`, which emits a warning during destroy to make this explicit; the connected integration keeps collecting data and scanning until it is deleted under `Settings > Data Sources`.

### v1.0.9

#### Bug Fixes
* Fixed AWS cloud integration template creation failing with an HTTP 422 error when registry scanning is disabled; `registry_scanning_options` is now omitted from the request when registry scanning is turned off
* Fixed spurious drift on CloudSec and Compliance resources, and improved handling of opaque HTTP 400 responses to surface clearer error messages

#### Maintenance
* Consolidated the underlying Cortex Cloud Go SDK into a single unified module

### v1.0.8

#### Enhancements
* Added `cspm_rule_id` attribute to AppSec rule `frameworks` blocks, enabling custom Application Security rules to be mapped to a Cloud Security (CSPM) rule
* Exposed additional read-only AppSec rule attributes: `short_description`, and framework-level `remediation_ids` and `resource_types`

#### Bug Fixes
* Fixed a provider crash when creating a `cortexcloud_cloud_integration_template_aws` resource caused by large millisecond timestamps returned by the API
* Fixed a provider crash when reading the `cortexcloud_user` data source
* Fixed `cortexcloud_iam_role` creation failing when a role was configured without dataset permissions
* Fixed `cortexcloud_cloudsec_rules` data source values not being accepted as `rules` in a `cortexcloud_cloudsec_policy` `rule_matching` block at plan time
* Corrected `cortexcloud_iam_role` and `cortexcloud_scope` documentation and examples, including the `datasets_rows` attribute assignment syntax
* Corrected `cortexcloud_cloudsec_policy`, `cortexcloud_scope`, and `cortexcloud_user` documentation examples so they plan and apply successfully out of the box

### v1.0.7

#### Enhancements
* Updated provider documentation and schema reference for all resources and data sources
* Fixed version reference in provider usage example

### v1.0.6

#### Enhancements
* Enriched User-Agent header with Terraform provider and CLI version information
* Added auto-pagination for compliance and AppSec data sources
* Added input validation for various resource attributes
* Updated Azure cloud integration template documentation with onboarding instructions
* Improved resource examples across multiple domains

#### Bug Fixes
* Fixed compliance data sources not honoring practitioner-configured pagination controls

### v1.0.5

#### Enhancements
* Removed Cortex API credentials from debug log messages

### v1.0.4

#### Features
* **New Resource**: `cortexcloud_appsec_rule`
* **New Resource**: `cortexcloud_appsec_policy`
* **New Resource**: `cortexcloud_cloudsec_rule`
* **New Resource**: `cortexcloud_cloudsec_policy`
* **New Resource**: `cortexcloud_compliance_assessment_profile`
* **New Resource**: `cortexcloud_compliance_control`
* **New Resource**: `cortexcloud_compliance_standard`
* **New Resource**: `cortexcloud_cwp_policy`
* **New Resource**: `cortexcloud_notification_forwarding_config_agent_audit_logs`
* **New Resource**: `cortexcloud_notification_forwarding_config_mgmt_audit_logs`
* **New Resource**: `cortexcloud_notification_forwarding_config_cases`
* **New Resource**: `cortexcloud_notification_forwarding_config_issues`
* **New Resource**: `cortexcloud_vulnerability_policy`
* **New Data Source**: `cortexcloud_appsec_rule`
* **New Data Source**: `cortexcloud_appsec_rules`
* **New Data Source**: `cortexcloud_appsec_rule_labels`
* **New Data Source**: `cortexcloud_appsec_policy`
* **New Data Source**: `cortexcloud_appsec_policies`
* **New Data Source**: `cortexcloud_cloudsec_policy`
* **New Data Source**: `cortexcloud_cloudsec_rule`
* **New Data Source**: `cortexcloud_cloudsec_rules`
* **New Data Source**: `cortexcloud_compliance_assessment_profile`
* **New Data Source**: `cortexcloud_compliance_control`
* **New Data Source**: `cortexcloud_compliance_controls`
* **New Data Source**: `cortexcloud_compliance_standard`
* **New Data Source**: `cortexcloud_compliance_standards`
* **New Data Source**: `cortexcloud_cwp_policy`
* **New Data Source**: `cortexcloud_cwp_policies`
* **New Data Source**: `cortexcloud_vulnerability_policy`
* **New Data Source**: `cortexcloud_vulnerability_policies`

#### Enhancements
* Addressed missing attribute descriptions in various resource and data sources across all domains
* Added validation check against the `api_key_type` attribute in the provider configuration block.

#### Bug Fixes
* Fixed `cortexcloud_user_group` resource not accounting for users with effective membership via SSO/JIT authentication against one or more of the configured SAML groups. The `users` attribute now reflects only users that have been directly added to the group in the Terraform resource. See resource documentation page for more information.
* Changed attribute types for the `cortexcloud_user_group` resource's `idp_groups`, `nested_groups` and `users` attributes from List to Set to preserve ordering from the upstream API response.
* Fixed `outpost_id` not being honored on create or update for the `cortexcloud_cloud_integration_template_aws`, `cortexcloud_cloud_integration_template_azure`, and `cortexcloud_cloud_integration_template_gcp` resources. The configured outpost (or the platform-managed outpost used when the `scan_mode` attribute is set to `"MANAGED"`) is now correctly applied and refreshed on read.
* Fixed an incorrect attribute description on the `collector` field of the `cortexcloud_cloud_integration_instance` data source, which previously mirrored the `cloud_provider` description.

### v1.0.3

#### Breaking Changes
* The provider's `fqdn` configuration attribute and the `CORTEXCLOUD_FQDN` environment variable have been removed. Use `api_url` (or `CORTEXCLOUD_API_URL`) instead.

#### Enhancements
* Updated documentation for outpost resources and data sources with additional details and improved clarity.
* Correct reference to unreleased version in usage example in README
* Updated examples for asset group resource with working implementation and an additional example for static scope filters.
* Various minor updates to project documentation.

#### Bug Fixes
* Fixed sprawling attribute schema in asset group resource documentation and added patch step to prevent overwriting in future doc updates.


### v1.0.2

#### Features
* Initial GA release
