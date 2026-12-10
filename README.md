# FirewallRuleCreator

**FirewallRuleCreator** is a portable Windows app for creating firewall rules in bulk and cleaning up existing rules. Both tasks are available in a single dark interface.

## Features

- **Batch creation:** Add individual `.exe` files or scan a folder in the background. Search the list by executable or rule name, then choose which applications to process.
- **Rule management:** Browse and search inbound and outbound Windows Firewall rules. Edit, enable, disable, or delete multiple local rules at once.
- **Cleanup filters:** Find rules that point to missing programs, show disabled rules, or review duplicates grouped by matching actions and conditions. Select the entries you want to remove and delete them together.
- **Customizable columns:** Right-click a column header to choose which details to show. Icons flag missing programs and disabled rules. **Added date** shows when a local rule was added if its creation event is still available.

## Download & Installation

Download `FirewallRuleCreator.exe` from [GitHub Releases](https://github.com/b0rx/FirewallRuleCreator/releases). Run the EXE and approve the Windows administrator prompt. No installation is required.

## How to Use

1. Open **Create Rules** and click **Select Multiple EXEs** or **Select Folder**.
2. Select the applications and edit their rule names if needed. Choose **Allow** or **Block**, the direction, the network profiles, and the protocol. Click **Create Rules** to apply your settings.
3. To review existing rules, open **Windows Firewall Rules**. Use the search box or a filter such as **Show missing only**, select the rules you want to manage, and choose an action from the right-click menu or the buttons on the right.

## Run from Source

Open a terminal in the project folder on Windows and run:

```powershell
python -m pip install PySide6
python main.py
```
