import csv
import os
import sys
from urllib.parse import urljoin
import requests
from akamai.edgegrid import EdgeGridAuth, EdgeRc

# Load credentials from default ~/.edgerc
EDGERC_PATH = os.path.expanduser("~/.edgerc")
SECTION = "default"


def init_session():
    if not os.path.exists(EDGERC_PATH):
        print(f"Error: {EDGERC_PATH} not found.")
        sys.exit(1)

    edgerc = EdgeRc(EDGERC_PATH)
    base_url = f"https://{edgerc.get(SECTION, 'host')}"
    session = requests.Session()
    session.auth = EdgeGridAuth.from_edgerc(edgerc, SECTION)
    session.headers.update({"PAPI-Use-Prefixes": "true"})
    return session, base_url


def papi_get(session, base_url, path, switch_key, params=None):
    params = params.copy() if params else {}
    if switch_key:
        params["accountSwitchKey"] = switch_key

    url = urljoin(base_url, path)
    resp = session.get(url, params=params)
    if resp.status_code != 200:
        raise RuntimeError(f"GET {path} failed ({resp.status_code}): {resp.text}")
    return resp.json()


def inspect_rule_tree(rule_node, results):
    """
    Recursively traverses the PAPI rule tree to locate pqcClientToEdge
    and pqcOrigin behaviors in default or child rules.
    """
    for behavior in rule_node.get("behaviors", []):
        b_name = behavior.get("name")
        enabled = behavior.get("options", {}).get("enabled")

        if b_name == "pqcClientToEdge":
            status = "Enabled" if enabled else "Disabled"
            results["c2e"].append(f"{status} (Rule: {rule_node.get('name', 'Default')})")

        elif b_name == "pqcOrigin":
            status = "Enabled" if enabled else "Disabled"
            results["e2o"].append(f"{status} (Rule: {rule_node.get('name', 'Default')})")

    for child_rule in rule_node.get("children", []):
        inspect_rule_tree(child_rule, results)


def evaluate_pqc_status(session, base_url, property_id, contract_id, group_id, version, switch_key):
    if not version:
        return "N/A (Not Active)", "N/A (Not Active)"

    path = f"/papi/v1/properties/{property_id}/versions/{version}/rules"
    params = {"contractId": contract_id, "groupId": group_id}
    data = papi_get(session, base_url, path, switch_key, params=params)

    findings = {"c2e": [], "e2o": []}
    inspect_rule_tree(data.get("rules", {}), findings)

    # Note: If behavior is absent from rule tree:
    # - PQC Client-to-Edge defaults to Enabled on Enhanced TLS (as of Q1 2026) unless explicitly disabled
    # - PQC to Origin defaults to Disabled unless explicitly added & enabled
    c2e_status = "; ".join(findings["c2e"]) if findings["c2e"] else "Not Explicitly Set (Platform Default)"
    e2o_status = "; ".join(findings["e2o"]) if findings["e2o"] else "Disabled (Not Configured)"

    return c2e_status, e2o_status


def main():
    switch_key = input("Enter Account Switch Key: ").strip()
    if not switch_key:
        print("Account Switch Key is required.")
        sys.exit(1)

    session, base_url = init_session()

    print("\nFetching groups and contracts...")
    groups_data = papi_get(session, base_url, "/papi/v1/groups", switch_key)
    groups = groups_data.get("groups", {}).get("items", [])

    seen_properties = set()
    audit_rows = []

    for group in groups:
        group_id = group["groupId"]
        group_name = group["groupName"]
        contract_ids = group.get("contractIds", [])

        for contract_id in contract_ids:
            try:
                props_data = papi_get(
                    session,
                    base_url,
                    "/papi/v1/properties",
                    switch_key,
                    params={"contractId": contract_id, "groupId": group_id},
                )
            except RuntimeError as err:
                print(f"Skipping {group_name} ({contract_id}): {err}")
                continue

            for prop in props_data.get("properties", {}).get("items", []):
                prop_id = prop["propertyId"]
                if prop_id in seen_properties:
                    continue
                seen_properties.add(prop_id)

                prop_name = prop["propertyName"]
                stg_ver = prop.get("stagingVersion")
                prd_ver = prop.get("productionVersion")

                print(f"Auditing: {prop_name} (Staging: v{stg_ver or '-'}, Prod: v{prd_ver or '-'})...")

                stg_c2e, stg_e2o = evaluate_pqc_status(
                    session, base_url, prop_id, contract_id, group_id, stg_ver, switch_key
                )
                prd_c2e, prd_e2o = evaluate_pqc_status(
                    session, base_url, prop_id, contract_id, group_id, prd_ver, switch_key
                )

                audit_rows.append({
                    "Property Name": prop_name,
                    "Property ID": prop_id,
                    "Group": group_name,
                    "Staging Version": stg_ver if stg_ver else "None",
                    "Staging PQC C2E": stg_c2e,
                    "Staging PQC E2O": stg_e2o,
                    "Production Version": prd_ver if prd_ver else "None",
                    "Production PQC C2E": prd_c2e,
                    "Production PQC E2O": prd_e2o,
                })

    # Export results to CSV
    safe_key = switch_key.replace(":", "_")
    output_file = f"pqc_audit_{safe_key}.csv"

    if audit_rows:
        with open(output_file, mode="w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=audit_rows[0].keys())
            writer.writeheader()
            writer.writerows(audit_rows)

        print(f"\nAudit complete! Scanned {len(audit_rows)} unique properties.")
        print(f"Report saved to: {output_file}")
    else:
        print("\nNo properties found for this Account Switch Key.")


if __name__ == "__main__":
    main()
