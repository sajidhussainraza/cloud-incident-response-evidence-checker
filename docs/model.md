# Evidence model

The catalog follows the NIST SP 800-61 incident-response lifecycle
(preparation, detection, analysis, containment, eradication, recovery,
lessons learned). Detection evidence (cloud audit, identity sign-in, EDR,
Kubernetes audit, email gateway) tells you something happened; analysis
evidence (flow, DNS, storage, database, load-balancer logs) tells you what
it touched; containment evidence (forensic image inventory) preserves proof;
recovery evidence (backup/snapshot catalog) proves you can come back;
lessons-learned records prove the loop closes. Preparation is inferred from
verified, owned coverage and eradication from containment plus audit
evidence - the report says so rather than inventing a log type for them.
MITRE ATT&CK (Cloud) mappings name the attacker techniques each evidence
type helps detect or reconstruct; they are detection-coverage statements,
not claims that the technique occurred.
