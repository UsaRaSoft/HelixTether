# Changelog

All notable changes to this project are documented in this file.
Japanese: [CHANGELOG.ja.md](CHANGELOG.ja.md)

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.23.12] - 2026-12-31

First public release.

### Added
- Lets an AI operate another Windows PC over MCP. It can view the screen, use the mouse and keyboard, handle windows, run commands and transfer files, within the permissions you choose on that PC
- Numbers buttons and fields so that the AI can press them by number. Text recognition (OCR) is also available
- Views and operates UAC prompts, the lock screen and the sign-in screen
- Live View shows the screen and plays the sound of the operated PC, and you can take over the mouse and keyboard yourself
- PCs connect only within the same network by default. To connect from another network, turn on "Allow connections over the internet" on the operated PC
- Includes the source code of HelixServer 0.4.3, the relay server for connections across routers
- Checks for updates automatically. You can turn this off in the settings

### Known issues
- After you uninstall, a copy of the installer (`%LOCALAPPDATA%\helixtether-updater\installer.exe`, about 127 MB) remains. You can delete it by hand if you do not need it

### Notes
- While the microphone of the operated PC is being sent, Windows may not show its microphone icon on the taskbar. The small "HelixTether audio" window shows whether the microphone is on
- While the app is not running, Commander's MCP server and Live View, Pause and Emergency Stop from the system tray, and update checks are not available. A PC with Probe enabled keeps accepting control
