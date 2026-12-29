# MAMINE – OPNsense Command Center

MAMINE is a Python desktop application for managing three independent SSH monitoring sessions to an OPNsense firewall and viewing security-related logs in a single interface.

![MAMINE Main Interface](mamine-main.png)

## Features

- Three independent SSH sessions for **Squid**, **C-ICAP**, and **ClamAV**.
- Live log monitoring with separate start, stop, connect, and disconnect controls.
- Log highlighting for malware detections, blocked requests (including HTTP 403), successful events, and errors.
- Command library management through the interface, with data stored in `commands.json`.
- SSH host-key verification using the user's `known_hosts` file. Unknown host keys are rejected.
- Credentials are requested when connecting and are not written to the project files.

![MAMINE SSH Sessions](mamine-ssh-sessions.png)

![MAMINE Malware Detection](mamine-malware-detection.png)

## Technology

- Python 3
- Tkinter / ttk
- Paramiko
- JSON

## Requirements

- Python 3.9 or later
- Tkinter (usually included with standard Python installations; on some Linux distributions it is a separate package)
- Network access to the OPNsense SSH service
- The OPNsense SSH host key already trusted in `~/.ssh/known_hosts`

## Run from source

1. Clone or download this repository.
2. Open a terminal in the project directory.
3. Install the Python dependency:

   ```bash
   python -m pip install -r requirements.txt
   ```

4. Ensure the OPNsense host key is present in `~/.ssh/known_hosts`. The application intentionally rejects unknown host keys.
5. Start the application:

   ```bash
   python main.py
   ```

The default host shown in the connection dialog is `192.168.215.2`, a private lab address. Change it to the address of your own OPNsense system when needed.

## Configuration

The `commands.json` file contains the saved command names and monitoring commands for Squid, C-ICAP, and ClamAV. The application can also add, edit, and remove command entries through its command manager.

## Security notes

- Never commit passwords, SSH private keys, or personal `known_hosts` files.
- Keep SSH host-key verification enabled; do not replace the strict host-key policy with automatic trust.
- Review custom commands before using them on a firewall.
- The default IP address is an example for a private lab and is not a public service endpoint.

## Project context

MAMINE was developed as a companion tool for an OPNsense network-security lab. It is separate from the MAMINE OPNsense Test Links utility.

---

**Author:** Mamine Mohammed Zakaria  
**Application:** MAMINE – OPNsense Command Center v3.12
