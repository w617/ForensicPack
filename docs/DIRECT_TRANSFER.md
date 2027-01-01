# Direct transfer

Use two ForensicPack desktops on a routed private IPv4 network. Both computers need the development build with **Transfers → Direct transfer**. The published v2.6.0 build predates this feature.

## Receive

1. On the receiving computer, open **Transfers → Direct transfer → Receive**. Choose the local address reachable from the sender and an existing, private destination folder. Keep it separate from evidence, archives, application data and watched folders.
2. Select **Start receiver**. Share the one-time invitation privately with the intended sender over an authenticated channel. It expires after five minutes or one successful pairing. **Copy invitation** puts the secret on your clipboard. Keep it out of shared clipboard history, case notes and screenshots.
3. Review the sender address, item name, original run ID, size and file count with the sender. Select **Accept package** within two minutes, or decline. An IP address alone cannot identify a person.

## Send

1. Select the verified package under **Transfers → Packages**. Open **Direct transfer → Send**, paste the invitation and select **Send package**. Confirm the package and receiver address.
2. Leave both applications open. The sender checks the packaging result, latest recheck, retained manifest and archive hashes. After pairing, the receiver sees the proposed inventory before any files are written. The sender waits for approval.
3. Compare the transfer ID and manifest SHA-256 in **Direct transfer → Receipts** on both computers. The recipient gets a new `ForensicPack-<transfer ID>` folder with the archive or volumes, `manifest.json`, the detached manifest signature when recorded, and `receipt.json`. Original files stay on the sender.

| Sender | Recipient review |
| --- | --- |
| [![Send a verified package](images/direct-send.png)](images/direct-send.png) | [![Review a synthetic package before accepting it](images/direct-review.png)](images/direct-review.png) |

These desktop captures use synthetic evidence and the same-computer loopback address. For two computers, select the actual LAN or VPN interface.

## Verification and recovery

The receiver stages files privately, flushes them to disk, reads them back and compares their SHA-256 hashes with the offer and the manifest's archive hashes. It publishes a new folder without overwriting an existing one. The sender reports delivery only after the receiver confirms publication. Receipts document the copy check. For a separate check of archive contents and signer identity, use the [recipient verifier](OPERATOR_GUIDE.md) with independently trusted verification material. Follow your lab's custody procedure.

TLS 1.3 protects the connection. The invitation pins the receiver certificate and includes a random sender credential. The application opens a temporary TCP port on one selected address. It never changes firewall rules. No SFTP service, rclone profile, relay or internet connection is required. The interface must have a private, shared-address or link-local IPv4 address and permit inbound traffic from the sender. Use an authorized network path. If a firewall or network isolation blocks the connection, consult the network administrator.

The original manifest can contain paths, filenames and case metadata, including for encrypted archives. Protect the destination accordingly. Send passwords separately. Direct transfer never extracts members, supplies the archive password or imports the sender's job history.

- A failed or cancelled copy requires a new invitation and a fresh transfer. A crash may leave a sensitive `.fp-direct-*.partial` directory. Preserve it for review until the attempt is reconciled.
- If acknowledgement is lost, check the recipient's folder and receipt before resending. A verified copy may already exist.
- Limits include 1,024 files per delivery, a 64 MiB manifest, an 8 KiB signature, a 512 KiB offer and portable filenames. Direct transfer uses one package per invitation. For unattended jobs or checkpoint resume, use [saved destinations](TRANSFERS_AND_SCHEDULING.md).
- Before operational use, run a synthetic trial between your own computers. Compare independent hashes, verify all members, test refusal and interruption, and confirm access controls on the destination.
