# HelixTether

English | [日本語](README_ja.md)

**Let AI agents operate other Windows PCs over MCP.**

HelixTether connects your AI client to another Windows PC. The AI can look at the screen, press buttons, type text, transfer files and check settings on that PC. You can watch in Live View and take over the mouse and keyboard at any time. The screens are available in Japanese and English.

**Product page: <https://www.usarasoft.com/helixtether/en/>**

![Commander: the MCP gateway that AI clients connect to](docs/images/commander-mcp-en.png)
*Commander, the side that runs your AI. The screenshots show sample data.*

## How it works

| Part | Role |
|---|---|
| **HelixProbe** | Runs on the PC to be operated |
| **HelixCommander** | Runs on the PC with your AI client, and provides the MCP server |
| **HelixServer** | Server for connections across routers. It introduces direct connections or relays the encrypted data |

Probe and Commander are in the same app. You choose the role in the settings, and one PC can have both.

## Features

- **Made for AI:** buttons and fields are numbered, so the AI can press them by number instead of guessing coordinates. Text recognition (OCR) is also available.
- **Keeps working on protected screens:** UAC prompts, the lock screen and the sign-in screen can be viewed and operated.
- **Live View:** watch the remote screen with sound, and switch to manual control with one click.
- **Shown on screen:** an orange border appears on the operated PC when an operation starts, and a blue border is shown during Live View. The orange border goes away about 5 seconds after the last operation starts, even if a long command is still running. Actions that only read, such as screenshots, text recognition (OCR), and reading files or the clipboard, show no border.
- **You stay in control:** only paired PCs can connect, with the permission level you choose (Observe / Operate / Admin). While the app is running on the operated PC, you can use Pause and Emergency Stop at any time. Both stop operations. While paused, the Live View picture and sound also stop, and Emergency Stop ends Live View. Pause ends when the PC or the service restarts; Emergency Stop stays on until you resume. Neither stops reading: within the permission level, a peer can still take screenshots and read files, the clipboard and the PC's status. To end a peer's access, revoke its registration.
- **Works across routers:** no manual port forwarding is needed. This is off by default; turn on **Allow connections over the internet** in the Probe settings to use it. Probe then opens a port on the router with UPnP so that Commander can connect directly; if that is not possible, the relay server is used. You can turn UPnP off separately. Traffic is end-to-end encrypted either way, and the server cannot read it.

![Probe: issuing a one-time connection token](docs/images/probe-pairing-en.png)
*Probe, the side being operated. Pairing uses a one-time connection token that expires in 5 minutes. Shown with **Allow connections over the internet** turned on.*

## Download

Get the installer from [Releases](https://github.com/UsaRaSoft/HelixTether/releases/latest).

- Requires Windows 11 (x64) on both PCs.
- The installer is not code-signed, so Windows may show a SmartScreen warning. Check that the SHA-256 matches the one on the release page, then choose **More info** > **Run anyway**. On PCs where Smart App Control is on, the installer may be blocked even if you follow these steps. You can turn Smart App Control off temporarily while you install HelixTether, but be careful not to forget to turn it back on.
- After installation, the app checks `dl.usarasoft.net` for updates when it starts and about every 24 hours while it is running (you can turn this off). You download and apply an update with a button. Before applying it, the app verifies HelixTether's own digital signature (separate from Windows code signing) and the SHA-256.

## Getting started

1. Install HelixTether on both PCs.
2. On the PC to be operated, click **Enable Probe** in the **General** tab, and then **Enable** in the confirmation. This also installs the service. From then on, the PC accepts control from the moment it starts, even when the app is not open.
3. In the **Probe** tab, under **Issue a connection token**, choose the rights (**Admin**, the widest, is selected at first), click **Issue**, and then **Continue** in the confirmation. Then click **Copy the connection token (same network)**.
   - To connect over the internet, first turn on **Allow connections over the internet** under **Advanced settings** in the **Probe** tab. Then issue the token and click **Copy connection token (over the internet)**.
4. On the PC with your AI client, click **Enable Commander** in the **General** tab, and then **Enable** in the confirmation. In the **Commander** tab, paste the token into **Add with a connection token** and click **Pair**. The token expires 5 minutes after it is issued; if it has expired, issue a new one in step 3.
5. In the **MCP Gateway** section of the **Commander** tab (on by default), copy the endpoint and token, or the ready-made command for Claude Code, and register them in your AI client on the same PC.

The AI can connect only while HelixTether is running on the PC with your AI client. Closing the window keeps the app in the system tray, but by default it does not start with Windows. We recommend turning on **Start at Windows sign-in** in the **General** tab on both PCs.

Windows asks for administrator permission when you enable Probe or Commander, issue a token or change the Probe settings, for example. The prompt shows the program name `helixsetup.exe`.

The command for Claude Code also contains the token of the MCP Gateway. Do not give the token or the command to anyone or put them in a public repository.

Detailed instructions, the list of MCP tools, and what HelixTether can and cannot do are on the [product page](https://www.usarasoft.com/helixtether/en/).

> Always get permission from the owner and users of a PC before you operate it.

## Privacy

The operation history is stored on the operated PC, and logs are stored on each PC. They are never sent to the developer. A PC you have allowed to connect can read recent warnings and errors of the operated PC, and its operation history. With Observe or Operate rights, it can read only its own operations.

If you connect an AI, it receives the results of the tools it calls, such as screens, files and command output. If it runs in the cloud, that data is sent outside your PC.

The app connects to `dl.usarasoft.net` to check for and download updates. Only when you install the optional components for faster Live View, it downloads them from `dl.usarasoft.net`, and one of them, OpenH264, directly from Cisco.

When **Allow connections over the internet** is on, the operated PC also connects to the relay server. The PC with your AI client contacts the relay server when it pairs with or connects to a PC over the internet, regardless of its own setting. The server cannot read screens, input or files, but it receives connection information such as the IP addresses of both PCs, and the name of the operated PC. The default relay server keeps records of connections.

What is recorded, and what leaves the PC: [HelixTether product page](https://www.usarasoft.com/helixtether/en/#records) / What remains after you uninstall: [How to uninstall](https://www.usarasoft.com/helixtether/en/#uninstall)

## Source code

This repository contains the source code of **HelixServer** in [server/](server/), for people who want to run their own relay server. The default relay server is run with a fairly low limit on simultaneous connections. If you use HelixTether across routers regularly, please run your own.

The Windows app is provided as an installer only; its source code is not public.

## Acknowledgements

HelixTether was inspired by the open-source project helix-pilot and built from scratch. helix-pilot is an MCP server that lets AI see the Windows screen and use the mouse and keyboard. HelixTether learned from it both the idea of letting AI operate a PC and many of the basic features for doing so. The "Helix" in the name is there out of respect for helix-pilot. Thank you to its author for sharing it as open source.

## License

- Windows app: [LICENSE](LICENSE). Free of charge, including commercial use. Unmodified installers may be redistributed together with the license and `THIRD_PARTY_NOTICES.txt`. No warranty.
- HelixServer (`server/`): [Apache License 2.0](server/LICENSE)
- Third-party components: [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt)

## Contact

- Official website: <https://www.usarasoft.com/en/>
- Contact: <contact@usarasoft.com> (English or Japanese). HelixTether is developed by an individual, so not every message can be answered.
- To report a security problem, see [SECURITY.md](SECURITY.md).

Copyright (c) 2026 UsaRa
