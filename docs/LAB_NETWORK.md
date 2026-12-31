# Optional managed lab

Standalone workstations never open a listener by default. Run the development service only in an isolated managed network. The collector stores signed package summaries and assignment receipts. It does not receive archives, keys, passwords, evidence files or paths from standard reports. Reports identify packages, so restrict access to the registry and backups. The collector is a development service, pending load, revocation and independent security review.

## Provisioning

1. Initialize the registry from Lab administration. Enroll a distinct public signing key per station. Protect the administration key separately from the service. Retain the policy head outside the database.
2. Use an independent lab CA with a hostname-valid TLS server certificate and separate client certificates. Use restricted service accounts and filesystem permissions for the TLS keys and database. No discovery, automatic CA enrollment or OS account changes occur. Configure the optional Windows LabRoles policy on each host where group enforcement is needed.
3. In a protected directory on the central host place each uppercase station's signing public key as EXAM1.pem and the corresponding TLS client certificate as EXAM1.crt, one PEM certificate per file. Revoke an enrollment to block further contacts. Replace client pins when rotating TLS certificates. Use dedicated CAs and server names. Live OCSP and automatic TLS revocation lists are not configured.
4. Run the following commands on lab systems only after supplying your own credentials and approving access. Paths below are illustrative. Keep all trust material outside evidence and untrusted shares.

```sh
# Central host. Use a specific private interface. Localhost is for testing.
python forensicpack.py lab-serve --host 127.0.0.1 --port 9743 --ca lab-ca.pem --cert server.crt --tls-key server.key --keys trusted-stations

# Workstation. In this local example the server certificate covers localhost.
python forensicpack.py lab-sync --host localhost --port 9743 --station EXAM1 --ca lab-ca.pem --cert EXAM1.crt --tls-key station-tls.key --report signed-report.json
```

Generate the report with lab-export. A repeated report sequence is rejected. From Lab administration → Fleet select a reported package, queue a signed integrity job, and supply the current administrator pair. This console displays recorded contacts and the last 500 assignments. An ordinary contact cannot execute a job. For a single scrub, use lab-sync without --report and add --admin-public, --station-key and --station-public. The agent checks the separately provisioned administrator key, current local manifest, station identity and 24-hour validity. The only supported assignment runs a local readback.

Fleet distinguishes server policy changes since contact from the workstation's last declared administrator public key fingerprint. The legacy policy_drift field and server_policy_changed_since_contact refer only to changes on the server. A contact without a pin, including a legacy client, shows unknown. A mismatch blocks polling on updated servers. A matching declaration over mutual TLS does not prove workstation policy installation. The workstation verifies the assignment against its own independent administrator key before execution. The pin indicator is operational information outside the signed snapshot.

## Interrupted checks

Stop older runners before upgrading a workstation profile. All updated runners sharing a local history use one operating-system file lock while executing an assignment. Keep the lock file beside the history database. A busy lock blocks concurrent claims. A completed claim can resend its signed result after a lost response.

On the next authorized poll of an unexpired interrupted job, the workstation checks the recorded request, administrator signature and original station acceptance proof. Once it holds the lock, it records the incomplete claim in lab_interrupted_claims and signs a review result. This leaves the original evidence untouched, avoids repeating the interrupted scrub and lets the following poll process the next job. A review result pauses a scheduled check-in. Inspect the interruption, resume the schedule if appropriate and queue a fresh job to establish integrity. A conflicting or invalid claim requires manual review. An incomplete completion record at the server also requires review, including a completed job missing its receipt.

## Periodic check-in

Schedule → check-in accepts a protected JSON file with host, port (integer), station and absolute file paths for ca, cert and tls_key. For one signed scrub per poll also supply admin (independently pinned administrator public key), private and public (station signing pair) and explicitly select Allow scrub. The scheduler stores configuration and file digests. Changed keys, an unavailable server or a failed check pause the schedule. Register a fresh schedule after rotating trust material. Check-ins require a running scheduler. No private key bytes are sent. Do not store keys in JSON.

A server-reported policy head is informational. Distribute pins through an independently authenticated process. This release does not automatically replace trust roots, provide a directory server, or deploy a production service.

## Distribute policy checkpoints and export audits

Use lab-snapshot with --admin-key, --admin-public, --expected-head and a new --output. The default snapshot contains signed policy events, including station identifiers, reasons and public keys. Protect it as administrative data. Select Include reports or use Fleet → Export audit to include sensitive historical package summaries, latest contacts and assignment records. Store the returned file digest independently to distinguish exports signed at the same policy head.

Recipients run lab-verify-snapshot with --input, --initial-public, --admin-public and --expected-head. Supply both keys and the current head independently. The verifier checks the outer administrator signature and replays policy signatures, rotation and recovery proofs against an in-memory database. Audit counts are administrator-attested. This operation does not replace workstation trust, execute work or contact a directory.

Use --snapshot-sha256 with the independently retained digest to pin one exact export. Multiple exports may share the same policy head.

To verify workstation statements, add --station-keys with a folder or repeated PEM files named after the workstation, for example EXAM1.pem. This requires an audit containing signed reports. Every recorded workstation fingerprint must match an independently supplied key and a historical enrollment for that station. Supply rotated keys in separate folders. Legacy reports without managed enrollment can be reviewed under administrator attestation by omitting --station-keys.

The verifier checks every report signature, increasing report sequences, and each assignment's signed package reference. It derives intermediate administrator keys from verified rotation and recovery events, excludes reserve keys and requires overlapping administrator and station enrollment periods. The legacy assignments_without_administrator_key count is zero on success. Missing completion receipts fail validation. Unfinished jobs are counted in assignments_without_completion. The verifier checks signed results against the exact assignment bytes. A verified review receipt still requires attention. Contact times and server records remain administrator-attested. Offline replay cannot prove trusted timing, completeness of all historical records or the current state of stored evidence.

## Windows directory roles

Operations → lab-directory resolves explicit Windows domain groups using LookupAccountNameW. Provide one entry per line such as `View|LAB\Examiners`. The CLI equivalent is `lab-directory --group View "LAB\Examiners"`. Supply additional groups with repeated --group. Compare returned SIDs and active membership against an independent domain administration record. Windows can also resolve machine-local groups through this API. Use the intended domain's NetBIOS name and verify the SID prefix.

The output previews HKLM 64-bit REG_MULTI_SZ entries for the existing Windows group policy. It does not edit the registry, provision accounts, or grant domain access. Have the authorized administrator deploy approved mappings through normal group policy. Empty roles deny access once managed. Ensure a valid Administer group is provided before deployment. Membership is evaluated from the effective Windows access token. Existing logins may require renewal. Protect the underlying SQLite database and service credentials with OS access controls.
