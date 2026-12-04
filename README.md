######## Tool --1
# SAN Spectrum 🛡️
> High-Speed Akamai Edge Certificate & SAN Audit Utility

SAN Spectrum is an automated auditing utility designed to streamline peer reviews and eliminate human error during Akamai Edge certificate deployments and renewals. By interfacing directly with Akamai APIs, it instantly extracts enrollment metadata, tracks expiration timelines, and validates DNS resolution across dual networks to ensure zero-downtime cutovers.

## Key Highlights
* **Automated Peer Reviews:** Removes manual validation overhead and risk of human error during certificate changes.
* **Ultra-Fast Performance:** Generates a complete end-to-end certificate audit in **3–5 seconds**.
* **Dual-Network DNS Verification:** Automatically compares Subject Alternative Name (SAN) entries across both Akamai Staging and Production networks to verify edge routing before launch.
* **Partner & Cross-Account Ready:** Requires only an `accountSwitchKey` and `enrollment_id` at runtime to query customer environments securely without hardcoding credentials.

## Audited Data Points
* **Certificate Metadata:** Slot assignments, certificate types, and trust chains.
* **Lifecycle Tracking:** Expiry dates and renewal status.
* **SAN Verification:** Complete list of Subject Alternative Names.
* **Network Alignment:** Live DNS verification comparing Staging vs. Production behavior.


####### Tool --2
# Origin Pulse 📜
> Akamai Property Manager Origin Certificate & Trust Auditor

Origin Pulse is a specialized auditing utility designed to inspect, validate, and track origin certificate configurations across Akamai Property Manager rules. By scanning configurations across accounts, it identifies custom authority certificates, extracts trust settings, and maps certificate expiration timelines to help prevent origin validation failures and unexpected backend outages.

## Key Features
* **Trust Option Validation:** Automatically extracts and reports the exact configuration values set within the "Trust" option across all origin behaviors.
* **Custom CA Inventory:** Identifies, counts, and inventories custom certificates uploaded to the "Custom Authority Certificate" section.
* **Lifecycle & Expiry Tracking:** Provides a clear, detailed breakdown of all uploaded origin certificates alongside their exact expiration dates for proactive renewal management.
* **Account-Wide Auditing:** Scalable execution that sweeps through configurations and origin behaviors across any target Akamai account within a few minutes.

## Audited Data Points
* **Trust Settings:** Configured origin trust model (e.g., Akamai Certificate Store vs. Custom CAs).
* **Certificate Inventory:** Count and list of custom authority certificates per configuration.
* **Lifecycle Status:** Expiration timelines for uploaded origin certificates.
* **Origin Behaviors:** Targeted audit of origin server behaviors embedded across property versions.
########## Script---3
SYF-794BUlkFinal.py has script which helps to do bulk update for every origin server hostname with specific origin certificates upload, Also make sure to update Trust option as "Satisfy One of the below option" & enables both the options(Akamai Certificate Store
& Third Party Certificate Store) under "Akamai-managed Certificate Authority Sets".


########### Tool --3
AkaOriginMapper 

# AkaOriginMapper 🎯
> Automated Akamai Property Manager (PAPI) Hostname & Origin Exporter
OriginScope is a Python utility designed to audit Akamai Property Manager configurations across a specific Group and Contract. It recursively traverses rule trees to map all edge hostnames and their corresponding origin servers (including default behaviors and child-rule path overrides), then exports a formatted Excel report.
# Key Features
* **Interactive CLI:** Prompts for Group ID, Contract ID, and Account Switch Key at runtime—no hardcoded secrets or credentials.
* **Multi-Account & Partner Support:** Native support for Akamai `accountSwitchKey` to audit customer accounts seamlessly.
* **Deep Rule-Tree Traversal:** Recursively extracts origins defined in nested child rules (path overrides) and NetStorage, not just default behaviors.
* **Environment-Aware Logic:** Prioritizes active **Production** versions, gracefully falling back to **Staging** or draft configurations if inactive.
* **Excel Export:** Auto-formats output into an organized `.xlsx` spreadsheet with auto-adjusted column widths.
# Extracted Data Points
* Property Name
* Active Staging Version
* Active Production Version
* Assigned Hostnames
* Target Origin Servers
# Prerequisites
* Python 3.8+
* Active Akamai API credentials configured in `~/.edgerc` with Property Manager (PAPI) **Read-Only** or **Read-Write** scope.

## Script 4: SYF-794 Bulk Property Update

Uploads origin certificates in every origin behavior under **Custom Certificate Authority Set**. Sets the **Trust** option to *"Satisfy any of the options below"* and enables both options (**Akamai Certificate Store** & **Third Party Certificate Store**) in **Akamai-managed Certificate Authority Sets**.

---

## Script 5: audit_custom_origin_certs

Origin certificate upload audit for all properties under a specific group.

Automates the auditing of Akamai property configurations to ensure custom origin certificates are correctly applied. Given an Account Switch Key and Group ID, the script dynamically scans origin behaviors across all properties, verifies required custom certificates (by `subjectCN`), and exports a detailed CSV report showing active Staging/Prod versions and any missing certificates.

---

## Script 6: Audit_CustomCertOrigin_ForAccount

Origin certificate upload audit across the entire account. An extension of **Script 5** that sweeps across all groups in an account.

---

## Script 7: Edge Hostname Matrix

Cross-references Akamai HAPI (Edge Hostnames API) and PAPI (Property Manager API) to provide a complete infrastructure and routing audit for target Edge Hostnames.
Required inputs: Account siwtch key & List of Edge hostnames (either paste it or Enter path to your EHNs file

### Audited Data Points
- **DNS & Infrastructure Metrics:** Extracts configured DNS TTL, certificate/hardware Slot Number, and assigned Akamai deployment Map.
- **Security Profile:** Identifies network security levels (e.g., `ENHANCED-TLS`, `STANDARD-TLS`).
- **Account Hierarchy:** Discovers which Akamai Group (Name and Group ID) owns each Edge Hostname.
- **Property Manager Integration:** Identifies Property Manager configuration name, Property ID, and active Production/Staging version numbers.
- **Public Domain Mapping:** Resolves customer-facing public CNAMEs (`cnameFrom`) routing traffic to the target Edge Hostname (`cnameTo`).
- **Reporting & Export:** Formats results in a real-time terminal audit view and exports data directly to `edge_hostname_audit_report.csv`.


## Script 8: Origin Characteristics Behavior detector
This Python audit script connects to the Akamai Property Manager API (PAPI) to identify exposed origin credentials across your Production configurations:

Account-Scoped: Prompts for an Account Switch Key at runtime so the scan runs exclusively against your target customer account.

Production-Only Rule Scan: Iterates through all contracts and groups, inspecting only active Production versions and recursively searching their entire rule trees for the originCharacteristics behavior (skipping properties without it).

Encryption & Credential Audit: Checks whether Encrypted Storage is Enabled (Cloud Access Manager managed) or Disabled (plaintext credentials exposed in JSON).

Actionable CSV Export: Outputs a report listing the Config Name, Prod & Staging Versions, Rule Name & Path, Encryption Status, and any exposed Access Key ID and Secret Access Key values for immediate remediation.


####Script 9: Audit for C2E & E2O PQC 
This script would fetch details of each property, config version (prod & staging), Property ID, Group, C2E PQC, E2O PQC.

