
# MAMINE – OPNsense Command Center


![MAMINE Main Interface](mamine-main.png)
## Project Overview

MAMINE is a desktop application developed using Python, pywebview, and HTML to simplify SSH session management and security event monitoring within an OPNsense network environment.

It provides a unified graphical interface for managing remote connections, executing commands, and monitoring network inspection logs.

The application is designed to make network security monitoring and operational tasks more accessible through an independent desktop interface.

## Core Features

- **SSH Session Management:** Manage remote SSH connections to network devices.
- ![MAMINE SSH Sessions](mamine-ssh-sessions.png)
- **Command Execution:** Execute commands and review their output through a graphical interface.
- **Log Monitoring:** Monitor Squid logs and web traffic inspection events.
- ![MAMINE Malware Detection](mamine-malware-detection.png)
- **Security Event Highlighting:** Visually emphasize important events, including malware detection and blocked requests.
- **Desktop Interface:** Provide an interface independent of the traditional OPNsense web interface.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Application logic and functionality |
| pywebview | Desktop application window |
| HTML | User interface |
| PyInstaller | Packaging the application as a Windows executable |

## Application Architecture

MAMINE combines Python-based application logic with an HTML graphical interface rendered through pywebview.

The application is packaged for Windows using PyInstaller, allowing it to run as a standalone desktop executable.

## Project Context

MAMINE was developed to support monitoring and operational tasks in a virtualized OPNsense security laboratory.

It is a separate application from OPNsense Test Links, which is an independent testing utility.

## Security Considerations

- Connection credentials and SSH private keys must not be published.
- Sensitive configuration files must be excluded from the public repository.
- Screenshots and examples should not expose passwords, private keys, or sensitive network information.

## Project Status

This repository documents the MAMINE desktop application. Screenshots, technical architecture, installation instructions, and additional implementation details will be added as the documentation progresses.

---

**Author:** Mamine Mohammed Zakaria

**Technologies:** Python, pywebview, HTML, PyInstaller

**Application:** MAMINE – OPNsense Command Center
