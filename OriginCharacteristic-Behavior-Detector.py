import csv
import os
from urllib.parse import urljoin
import requests
from akamai.edgegrid import EdgeGridAuth, EdgeRc

# --- Configuration ---
EDGERC_PATH = os.path.expanduser("~/.edgerc")
SECTION = "default"


def init_session(edgerc_path, section):
  edgerc = EdgeRc(edgerc_path)
  baseurl = f"https://{edgerc.get(section, 'host')}"
  session = requests.Session()
  session.auth = EdgeGridAuth.from_edgerc(edgerc, section)
  return session, baseurl


def extract_origin_characteristics(rule, parent_path="", findings=None):
  """Recursively traverses all rules in the PAPI rule tree and extracts details

    only where the 'originCharacteristics' behavior is present.
    """
  if findings is None:
    findings = []

  rule_name = rule.get("name", "Default Rule")
  current_path = f"{parent_path} > {rule_name}" if parent_path else rule_name

  for behavior in rule.get("behaviors", []):
    if behavior.get("name") == "originCharacteristics":
      opts = behavior.get("options", {})

      # Check Encrypted Storage toggle (True = Enabled, False/None = Disabled)
      is_encrypted = bool(opts.get("accessKeyEncryptedStorage", False))
      encrypted_status = "Enabled" if is_encrypted else "Disabled"

      # Extract Access Key ID and Secret Access Key (present when Encrypted Storage is Disabled)
      access_key_id = (
          opts.get("awsAccessKeyId")
          or opts.get("gcsHmacKeyAccessId")
          or opts.get("aosHmacKeyAccessId")
          or opts.get("accessKeyId")
          or ""
      )
      secret_access_key = (
          opts.get("awsSecretAccessKey")
          or opts.get("gcsHmacKeySecret")
          or opts.get("aosHmacKeySecret")
          or opts.get("secretKey")
          or ""
      )

      # Extract Cloud Access Manager GUID (present when Encrypted Storage is Enabled)
      cam_key_guid = (
          opts.get("awsAccessKeyVersionGuid")
          or opts.get("gcsAccessKeyVersionGuid")
          or opts.get("aosAccessKeyVersionGuid")
          or opts.get("accessKeyVersionGuid")
          or ""
      )

      findings.append({
          "rule_name": rule_name,
          "full_rule_path": current_path,
          "auth_method": opts.get("authenticationMethod", "AUTOMATIC"),
          "encrypted_storage": encrypted_status,
          "access_key_id": access_key_id if access_key_id else "N/A",
          "secret_access_key": (
              secret_access_key if secret_access_key else "N/A"
          ),
          "cam_key_guid": cam_key_guid if cam_key_guid else "N/A",
      })

  # Recursively check all child rules
  for child_rule in rule.get("children", []):
    extract_origin_characteristics(child_rule, current_path, findings)

  return findings


def main():
  account_switch_key = input(
      "Enter the Akamai Account Switch Key (leave blank for default account): "
  ).strip()

  # Base query params applied to every API call to scope to the target account
  base_params = {}
  if account_switch_key:
    base_params["accountSwitchKey"] = account_switch_key
    safe_key_label = account_switch_key.replace(":", "_")
    output_csv = f"akamai_prod_origin_audit_{safe_key_label}.csv"
  else:
    output_csv = "akamai_prod_origin_audit_default.csv"

  session, baseurl = init_session(EDGERC_PATH, SECTION)

  print(
      "\nFetching groups and contracts for"
      f" {account_switch_key or 'default account'}..."
  )
  groups_resp = session.get(
      urljoin(baseurl, "/papi/v1/groups"), params=base_params
  )
  groups_resp.raise_for_status()

  groups_data = groups_resp.json()
  account_name = groups_data.get("accountName", "Unknown Account")
  account_id = groups_data.get("accountId", "Unknown ID")
  groups = groups_data.get("groups", {}).get("items", [])

  print(f"Target Account Verified: {account_name} ({account_id})\n")

  seen_properties = set()
  skipped_no_prod = 0
  audit_rows = []

  for group in groups:
    group_id = group["groupId"]
    group_name = group["groupName"]
    contract_ids = group.get("contractIds", [])

    for contract_id in contract_ids:
      prop_params = {
          **base_params,
          "contractId": contract_id,
          "groupId": group_id,
      }
      props_resp = session.get(
          urljoin(baseurl, "/papi/v1/properties"), params=prop_params
      )
      if props_resp.status_code != 200:
        continue

      properties = props_resp.json().get("properties", {}).get("items", [])

      for prop in properties:
        prop_id = prop["propertyId"]
        if prop_id in seen_properties:
          continue
        seen_properties.add(prop_id)

        config_name = prop["propertyName"]
        prod_version = prop.get("productionVersion")
        staging_version = prop.get("stagingVersion")

        # Skip properties that have no active Production version
        if not prod_version:
          skipped_no_prod += 1
          continue

        print(
            f"Checking {config_name} (Prod: v{prod_version} | Staging:"
            f" {f'v{staging_version}' if staging_version else 'None'})..."
        )

        rules_resp = session.get(
            urljoin(
                baseurl,
                f"/papi/v1/properties/{prop_id}/versions/{prod_version}/rules",
            ),
            params=prop_params,
        )
        if rules_resp.status_code != 200:
          print(
              f"  [!] Could not fetch rules for {config_name} v{prod_version}"
              f" (HTTP {rules_resp.status_code})"
          )
          continue

        root_rule = rules_resp.json().get("rules", {})
        matches = extract_origin_characteristics(root_rule)

        # Only include properties where 'originCharacteristics' behavior is present
        for match in matches:
          audit_rows.append({
              "Account Name": account_name,
              "Account Switch Key": account_switch_key or "Default",
              "Config Name": config_name,
              "Prod Version": prod_version,
              "Staging Version": (
                  staging_version if staging_version else "Not Active"
              ),
              "Rule Name": match["rule_name"],
              "Full Rule Path": match["full_rule_path"],
              "Origin Characteristics - Encrypted Storage": match[
                  "encrypted_storage"
              ],
              "Access Key ID": match["access_key_id"],
              "Secret Access Key": match["secret_access_key"],
              "CAM Key Version GUID (If Encrypted)": match["cam_key_guid"],
              "Auth Method": match["auth_method"],
              "Group": group_name,
              "Contract ID": contract_id,
          })

  if audit_rows:
    fieldnames = list(audit_rows[0].keys())
    with open(output_csv, "w", newline="", encoding="utf-8") as csvfile:
      writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
      writer.writeheader()
      writer.writerows(audit_rows)

    disabled_count = sum(
        1
        for r in audit_rows
        if r["Origin Characteristics - Encrypted Storage"] == "Disabled"
    )
    enabled_count = sum(
        1
        for r in audit_rows
        if r["Origin Characteristics - Encrypted Storage"] == "Enabled"
    )

    print("\n=== Production-Only Audit Summary ===")
    print(f"Account Audited:                          {account_name} ({account_id})")
    print(f"Total Properties in Account:              {len(seen_properties)}")
    print(
        "Properties Audited (Active in Prod):     "
        f" {len(seen_properties) - skipped_no_prod}"
    )
    print(f"Properties Skipped (No Prod Version):     {skipped_no_prod}")
    print(f"Total 'Origin Characteristics' Rules:     {len(audit_rows)}")
    print(f"  - Encrypted Storage DISABLED (Exposed): {disabled_count}")
    print(f"  - Encrypted Storage ENABLED (Secure):   {enabled_count}")
    print(f"CSV Report exported to:                   {output_csv}")
  else:
    print(
        f"\nNo active Production properties with 'Origin Characteristics' found"
        f" under {account_name}."
    )


if __name__ == "__main__":
  main()
