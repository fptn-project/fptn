<div align="center">

<H1>FPTN</H1>
<H6>Custom VPN technology</H6>

[\[English\]](README.md)
•
[\[Русский\]](README_RU.md)


[![Windows](https://img.shields.io/badge/Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/batchar2/fptn/releases/latest)
[![Build and Test](https://img.shields.io/github/actions/workflow/status/batchar2/fptn/main.yml?style=for-the-badge&logo=github-actions&logoColor=white&label=Build&labelColor=2088FF)](https://github.com/batchar2/fptn/actions/workflows/main.yml)
[![GitHub All Releases](https://img.shields.io/github/downloads/batchar2/fptn/total.svg?style=for-the-badge&logo=github&logoColor=white&label=Downloads&labelColor=181717)](https://github.com/batchar2/fptn/releases)
</div>

---

### Core Features of FPTN

FPTN is a VPN technology engineered from the ground up to provide secure, robust, and censorship-resistant connections capable of bypassing network filtering and deep packet inspection (DPI).

Project website: [https://storage.googleapis.com/fptn.org/index.html](https://storage.googleapis.com/fptn.org/index.html)

Key Technical Features:

1. **L3 Tunnel (Network Layer)**
  - **IP Packet Tunneling:** Encapsulates and transmits raw IP packets (IPv4/IPv6) over a secure tunnel to the VPN server.
  - **Split Tunneling:** Provides granular control over routing policies. Users can define rules (based on domains or IP networks) to specify which traffic is routed through the VPN tunnel; all other traffic uses the direct internet connection.
  - **Server-side NAT:** Implements Network Address Translation (NAT) on the server. Future roadmap includes support for user grouping into virtual LANs (VLANs) for peer-to-peer communication within the VPN.

2. **Traffic Obfuscation and Blocking Evasion**
  - **Resistance to active Deep Packet Inspection (DPI):** The server can identify FPTN clients during the TLS handshake by analyzing the session_id (which the FPTN client can set using a special time-based method). If the client is not recognized as an FPTN client, the server acts as a transparent proxy and returns legitimate content for the requested domain.
  - The VPN connection is masqueraded as regular HTTPS traffic (a mode for short-lived HTTPS connections is also under development).
  - Three implemented methods for bypassing blocks:
    - **SNI Spoofing:** A fake domain name is set in the TLS ClientHello packet that initiates the connection. Traffic analysis systems observe a legitimate TLS connection, while the traffic is actually routed to the VPN server.
    - **Obfuscation:** The traffic is disguised as an already established TLS session, hiding the initial TLS handshake and preventing detection by DPI systems.
    - **Reality Mode with SNI Spoofing:** The client initiates a connection to the VPN server using a spoofed Server Name Indication (SNI), receives a genuine TLS handshake response from the actual (spoofed) website, and then continues data exchange with the VPN server within the same connection.
  - The desktop client includes an integrated `SNI scanner utility`.

3. Transport Protocol
  - Uses a proprietary transport protocol based on Protocol Buffers (Protobuf) for data exchange between the client and server.
  - **Protocol-level padding:** Data packets are padded with random data to randomize traffic patterns and complicate analysis.
  - The server provides a **REST API** for client authentication and retrieving specific configuration settings.

4. **Advanced Functionality**
  - Built-in filtering of unwanted traffic (e.g., the BitTorrent protocol).
  - Per-user bandwidth and traffic control: The server employs a traffic shaper based on the **Leaky Bucket** algorithm, allowing for granular bandwidth policy configuration.
  - Support for a multi-server architecture with a single master server that stores all user data and configuration.
  - System monitoring via **Prometheus** and visualization dashboards in **Grafana**.
  - Ability for users to connect and manage their service via a **Telegram bot**.

5. **Windows Desktop Client**
  - A shared core library, **libfptn**, has been developed for use across various operating systems. It implements the FPTN network protocol, connection management, and data transmission mechanisms for the VPN tunnel.
  - **Desktop Client**: Windows

6. **Simple Token-Based Configuration**
  - A **Token** is a specially generated configuration file containing all necessary settings for the system.
  - Enables connection to the VPN without manual configuration: the user simply imports the token into the client application to begin using the service.

---

### Demonstration

Download the FPTN client from the [website](http://batchar2.github.io/fptn/) or [GitHub](https://github.com/batchar2/fptn/releases). After downloading, install and launch the client.

The client is a compact application whose icon resides in the system tray.

Simply click the icon to open the context menu.

<img style="max-height: 100px" class="img-center" src="docs/images/windows/en/5_tray.png" alt="Application"/>

Navigate to the "Settings" menu, where you need to add an access token.
Obtain a token by contacting our <a target="_blank" href="https://t.me/fptn_bot">Telegram bot</a>,

<img style="max-height: 200px" class="img-center" src="docs/images/telegram_token_en.png" alt="Settings"/>

Copy the token, click the "Add Token" button, paste it into the form, and save.

<img style="max-height: 250px" class="img-center" src="docs/images/windows/en/8_select_file.png" alt="Settings"/>

After this, available servers will appear in the list.

<img style="max-height: 250px" class="img-center" src="docs/images/windows/en/9_save.png" alt="Settings"/>

Ease of use:

<img style="max-height: 250px" class="img-center" src="docs/images/windows/en/11_running.png" alt="Settings"/>

---

### Installation, Building, and Configuration


<details>
  <summary><strong>Installing and Configuring the FPTN Server</strong></summary>

Setting up and running your own FPTN server is done via Docker.
This ensures easy deployment, convenient updates, and environment isolation.
Instructions are available on [DockerHub](https://hub.docker.com/r/fptnvpn/fptn-vpn-server).

You can also deploy your own management and monitoring tools:
- **Telegram bot** – issuing tokens to users [sysadmin-tools/telegram-bot/README.md](sysadmin-tools/telegram-bot/README.md).
- **Grafana + Prometheus** – monitoring server and user status [sysadmin-tools/grafana/README.md](sysadmin-tools/grafana/README.md)

</details>












<details>
  <summary><strong>Building for Windows</strong></summary>

Install the dependencies described in [the Windows setup guide](deploy/windows/README.md), then install Conan 2.24.0:

```powershell
python -m pip install conan==2.24.0
conan profile detect --force
conan install . --output-folder=build --build=missing -o with_gui_client=True -o qt/*:with_md4c=False --settings build_type=Release -s compiler.cppstd=20
cmake -S . -B build -G "Visual Studio 17 2022" -DCMAKE_TOOLCHAIN_FILE="build/conan_toolchain.cmake"
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
cmake --build build --config Release --target build-installer
```

</details>













<details>

<summary><strong>Using CLion IDE for Development</strong></summary>

Run the following command in the project's root folder:

```bash
conan install . --output-folder=cmake-build-debug --build=missing -s compiler.cppstd=20 -o with_gui_client=True --settings build_type=Debug
```

Open the project in CLion. After opening, the Open Project Wizard window will appear automatically. In it, you need to add the following CMake parameter:

```bash
-DCMAKE_TOOLCHAIN_FILE=conan_toolchain.cmake
```

</details>

---

### About the Project

FPTN is developed by a team of volunteers and independent developers.

If you wish to support the project, you can donate via [Boosty](https://boosty.to/fptn). Project sponsors have speed limits removed on our servers and (optionally) have their usernames published in FPTN clients.

Our Telegram chat for users and developers: [FPTN Project](https://t.me/fptn_project)

Join the community and the development team!

---

## Community Tools

The following tools are built and maintained by the community to extend or simplify working with FPTN.

### fptn-manager ⚠️ Unmaintained

> This tool has not been updated for a long time and may not work with the current version of FPTN.
> For server installation and management, use the official instructions on [DockerHub](https://hub.docker.com/r/fptnvpn/fptn-vpn-server).

A small external management tool built around FPTN, focused on simplifying deployment and common day-to-day administrative tasks.

It provides:
- A Docker-based installer
- An interactive CLI for user, password, and token management
- Easier initial setup and repeated operations

Project repository:  
https://github.com/FarazFe/fptn-manager
