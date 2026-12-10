# © 2026 B0rx. All rights reserved.
# Version: v1.0 Beta / 10.12.2026

import os
import sys
import base64
import ctypes
import json
import ntpath
import stat
import ipaddress
import queue
import threading
import tempfile
import time
import uuid
import traceback
import subprocess
from pathlib import Path
from typing import Dict, List
from datetime import datetime
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from PySide6.QtCore import (Qt, QThread, Signal, QAbstractTableModel, QModelIndex,
                            QSortFilterProxyModel, QSettings, QSize, QByteArray,
                            QItemSelection, QItemSelectionModel)
from PySide6.QtGui import QPalette, QColor, QFont, QPixmap, QPainter, QPen, QIcon, QKeySequence, QShortcut
from PySide6.QtWidgets import (
        QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
        QPushButton, QLabel, QFileDialog, QTableWidget, QTableWidgetItem,
        QCheckBox, QRadioButton, QGroupBox, QProgressBar, QMessageBox,
        QHeaderView, QLineEdit, QStyleFactory, QAbstractItemView, QTableView,
        QDialog, QComboBox, QMenu, QStyle, QDialogButtonBox, QFormLayout,
        QTabWidget, QPlainTextEdit, QSpinBox)

os.environ["QT_AUTO_SCREEN_SCALE_FACTOR"] = "1"
os.environ["QT_ENABLE_HIGHDPI_SCALING"] = "1"

CREATE_NO_WINDOW = 0x08000000

class FolderScannerThread(QThread):
    finished_signal = Signal(list)

    def __init__(self, folder_path: str):
        super().__init__()
        self.folder_path = folder_path

    def run(self):
        folder = Path(self.folder_path)
        exe_files = [str(p) for p in folder.rglob("*.exe")]
        self.finished_signal.emit(exe_files)

class RuleCreatorThread(QThread):
    progress_signal = Signal(int, int)
    log_signal = Signal(str)
    finished_signal = Signal(int, int)

    def __init__(self, tasks: List[dict], overwrite: bool):
        super().__init__()
        self.tasks = tasks
        self.overwrite = overwrite
        self.netsh = str(Path(os.environ["SystemRoot"]) / "System32" / "netsh.exe")

    def run(self):
        total = len(self.tasks)
        success_count = 0

        for i, task in enumerate(self.tasks):
            name = task["name"]
            program = task["program"]
            action = task["action"]
            directions = task["directions"]
            profiles = task["profiles"]

            try:
                for dir_ in directions:
                    base = [self.netsh, "advfirewall", "firewall"]
                    target = [f"name={name}", f"dir={dir_}"]
                    if self.overwrite:
                        if name.casefold() == "all":
                            raise ValueError("The name 'all' is reserved by netsh.")
                        subprocess.run(base + ["delete", "rule"] + target,
                                       creationflags=CREATE_NO_WINDOW,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    subprocess.run(base + ["add", "rule"] + target + [
                        f"action={action}", f"program={program}", f"profile={profiles}",
                        f"protocol={task.get('protocol', 'any')}"],
                        check=True, creationflags=CREATE_NO_WINDOW,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                success_count += 1
            except Exception as e:
                self.log_signal.emit(f"Error processing {name}: {str(e)}")

            self.progress_signal.emit(i + 1, total)

        self.finished_signal.emit(success_count, total)

PS_COMMON = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
Import-Module NetSecurity -ErrorAction Stop
"""

PS_READ = r"""
function Index-Filters($filters) {
    $index = @{}
    foreach ($filter in $filters) {
        $key = [string]$filter.InstanceID
        if ($index.ContainsKey($key)) { $index[$key] = $null }
        else { $index[$key] = $filter }
    }
    return $index
}
"""

PS_GET = r"""
function Get-StoreRules($store, $field, $values) {
    $params = @{PolicyStore = $store}
    if ($store -eq 'ActiveStore') { $params.TracePolicyStore = $true }
    if (!$field) { Get-NetFirewallRule @params; return }
    if (!$values.Count) { return }
    for ($i = 0; $i -lt $values.Count; $i += 64) {
        $wanted = @{}
        $end = [Math]::Min($i + 64, $values.Count)
        $params[$field] = [string[]]@(for ($j = $i; $j -lt $end; $j++) {
            $value = $values[$j]
            $wanted[$value] = $true
            [System.Management.Automation.WildcardPattern]::Escape($value)
        })
        $problems = @()
        $found = @(Get-NetFirewallRule @params -ErrorAction SilentlyContinue -ErrorVariable problems)
        foreach ($problem in $problems) {
            if ($problem.CategoryInfo.Category -ne 'ObjectNotFound') { throw $problem }
        }
        foreach ($rule in $found) {
            if ($wanted.ContainsKey([string]$rule.$field)) { $rule }
        }
    }
}
"""

PS_ROWS = r"""
function Read-Rows($rules, $store) {
    if (-not $rules.Count) { return }
    $bulk = $rules.Count -gt 20
    if ($bulk) {
        $apps = Index-Filters (Get-NetFirewallApplicationFilter -PolicyStore $store)
        $ports = Index-Filters (Get-NetFirewallPortFilter -PolicyStore $store)
        $addresses = Index-Filters (Get-NetFirewallAddressFilter -PolicyStore $store)
        $security = Index-Filters (Get-NetFirewallSecurityFilter -PolicyStore $store)
    }
    foreach ($rule in $rules) {
        $app = $port = $addr = $sec = $null
        if ($bulk) {
            $key = [string]$rule.InstanceID
            $app = $apps[$key]
            $port = $ports[$key]
            $addr = $addresses[$key]
            $sec = $security[$key]
        }
        if (!$app) { $app = $rule | Get-NetFirewallApplicationFilter }
        if (!$port) { $port = $rule | Get-NetFirewallPortFilter }
        if (!$addr) { $addr = $rule | Get-NetFirewallAddressFilter }
        if (!$sec) { $sec = $rule | Get-NetFirewallSecurityFilter }
        $appId = $app.PolicyAppId
        if (!$appId) { $appId = $rule.PolicyAppId }
        $source = [string]$rule.PolicyStoreSource
        if ($store -eq 'PersistentStore') { $source = $store }
        [PSCustomObject]@{
            Id = [string]$rule.Name
            Name = [string]$rule.DisplayName
            Direction = [string]$rule.Direction
            Profile = [string]$rule.Profile
            Enabled = [string]$rule.Enabled
            Action = [string]$rule.Action
            Program = [string]$app.Program
            Group = [string]$rule.DisplayGroup
            Description = [string]$rule.Description
            Override = [string]$sec.OverrideBlockRules
            LocalAddress = $addr.LocalAddress -join ', '
            RemoteAddress = $addr.RemoteAddress -join ', '
            Protocol = [string]$port.Protocol
            LocalPort = $port.LocalPort -join ', '
            RemotePort = $port.RemotePort -join ', '
            AuthorizedUsers = [string]$sec.RemoteUser
            AuthorizedComputers = [string]$sec.RemoteMachine
            LocalPrincipals = [string]$sec.LocalUser
            Owner = [string]$rule.Owner
            PolicyAppId = [string]$appId
            Package = [string]$app.Package
            Source = $source
            Editable = ($store -eq 'PersistentStore' -or
                ([string]$rule.PolicyStoreSourceType -eq 'Local' -and $locals.ContainsKey($rule.Name)))
        }
    }
}
function Read-Snapshot($field, $values, $preview) {
    $active = @(Get-StoreRules 'ActiveStore' $field $values)
    if ($preview) {
        $basic = @(foreach ($r in $active) {
            [PSCustomObject]@{ Id = $r.Name; Name = $r.DisplayName; Source = [string]$r.PolicyStoreSource
                Direction = [string]$r.Direction; Enabled = [string]$r.Enabled; Action = [string]$r.Action
                Profile = [string]$r.Profile; Editable = $false; Program = ''; PathStatus = 'Loading' }
        })
        Send-Reply @{ Preview = $basic }
    }
    $persistent = @(Get-StoreRules 'PersistentStore' $field $values)
    $locals = @{}
    foreach ($rule in $persistent) { $locals[$rule.Name] = $true }
    $activeLocal = @{}
    foreach ($rule in $active) {
        if ([string]$rule.PolicyStoreSourceType -eq 'Local') { $activeLocal[$rule.Name] = $true }
    }
    $localOnly = @($persistent | Where-Object { !$activeLocal.ContainsKey($_.Name) })
    Read-Rows $active 'ActiveStore'
    Read-Rows $localOnly 'PersistentStore'
}
"""

PS_SAVE = r"""
function Update-LocalRule($rule, $entry) {
    $parameters = @{}
    $ports = $null
    $addresses = $null
    foreach ($field in $entry.Changes.PSObject.Properties) {
        $key = $field.Name
        switch ($key) {
            'Name' { $current = $rule.DisplayName; $parameter = 'NewDisplayName' }
            'Program' { $current = ($rule | Get-NetFirewallApplicationFilter).Program; $parameter = 'Program' }
            { $_ -in 'Protocol','LocalPort','RemotePort' } {
                if (!$ports) { $ports = $rule | Get-NetFirewallPortFilter }
                $current = $ports.$key -join ', '
                $parameter = $key
            }
            { $_ -in 'LocalAddress','RemoteAddress' } {
                if (!$addresses) { $addresses = $rule | Get-NetFirewallAddressFilter }
                $current = $addresses.$key -join ', '
                $parameter = $key
            }
            { $_ -in 'Description','Action','Direction','Enabled','Profile' } {
                $current = $rule.$key
                $parameter = $key
            }
            default { throw 'Unsupported rule field.' }
        }
        if ([string]$current -cne [string]$entry.Original.$key) {
            throw 'This rule was changed elsewhere. Refresh it before editing again.'
        }
        if ($key -in 'LocalPort','RemotePort','LocalAddress','RemoteAddress') {
            $parameters[$parameter] = [string[]]($field.Value -split '\s*,\s*')
        } else {
            $parameters[$parameter] = [string]$field.Value
        }
    }
    if ($parameters.Count) { Set-NetFirewallRule -InputObject $rule @parameters -Confirm:$false }
}
function Invoke-Change($request) {
    $ids = @($request.Rules | ForEach-Object { $_.Id })
    $local = @{}
    foreach ($rule in (Get-StoreRules 'PersistentStore' 'Name' $ids)) {
        if ($local.ContainsKey($rule.Name)) { $local[$rule.Name] = $null }
        else { $local[$rule.Name] = $rule }
    }
    $syncIds = [System.Collections.Generic.List[string]]::new()
    $results = @(foreach ($entry in $request.Rules) {
        $message = ''
        $enabled = $null
        try {
            $rule = $local[[string]$entry.Id]
            if (!$rule) { throw 'Local rule no longer exists or is ambiguous.' }
            switch ($request.Operation) {
                'Edit' { Update-LocalRule $rule $entry }
                'Enable' { $enabled = [string]((Enable-NetFirewallRule -InputObject $rule -Confirm:$false -PassThru).Enabled) }
                'Disable' { $enabled = [string]((Disable-NetFirewallRule -InputObject $rule -Confirm:$false -PassThru).Enabled) }
                'Delete' {
                    if ($rule.DisplayName -cne $entry.Label -or [string]$rule.Direction -ne $entry.Direction) {
                        throw 'Rule changed since selection. Refresh and review it before deleting.'
                    }
                    Remove-NetFirewallRule -InputObject $rule -Confirm:$false
                }
            }
        } catch { $message = $_.Exception.Message }
        if ($message -or $enabled -notin 'True','False' -or
                ($request.Operation -eq 'Enable' -and $enabled -ne 'True') -or
                ($request.Operation -eq 'Disable' -and $enabled -ne 'False')) {
            $syncIds.Add($entry.Id)
        }
        [PSCustomObject]@{ Id = $entry.Id; Label = $entry.Label; Error = $message; Enabled = $enabled }
    })
    $rows = @(if ($syncIds.Count) { Read-Snapshot 'Name' ($syncIds.ToArray()) $false })
    return @{ Results = $results; Rows = $rows; SyncedIds = $syncIds.ToArray() }
}
"""

PS_HOST = r"""
function Send-Reply($data) {
    [Console]::WriteLine((ConvertTo-Json -InputObject $data -Depth 5 -Compress))
    [Console]::Out.Flush()
}
while ($null -ne ($line = [Console]::In.ReadLine())) {
    try {
        $request = ConvertFrom-Json -InputObject $line
        switch ($request.Operation) {
"""

PS_FULL_COMMANDS = r"""
            'List' { Send-Reply @{ Rows = @(Read-Snapshot $null @() $request.Preview) } }
            'SyncIds' { Send-Reply @{ Rows = @(Read-Snapshot 'Name' $request.Ids $false) } }
            'SyncNames' { Send-Reply @{ Rows = @(Read-Snapshot 'DisplayName' $request.Names $false) } }
            { $_ -in 'Edit','Enable','Disable','Delete' } { Send-Reply (Invoke-Change $request) }
"""

PS_EXTRA_COMMANDS = r"""
            'Patch' {
                $results = @(foreach ($group in $request.Groups) {
                    $argsMap = @{}
                    foreach ($f in $group.Changes.PSObject.Properties) {
                        switch ($f.Name) {
                            'Name' { $argsMap.NewDisplayName = $f.Value }
                            { $_ -in 'LocalPort','RemotePort','LocalAddress','RemoteAddress' } {
                                $argsMap[$f.Name] = [string[]]($f.Value -split '\s*,\s*')
                            }
                            { $_ -in 'Enabled','Action','Description','Direction','Profile','Program','Protocol' } {
                                $argsMap[$f.Name] = $f.Value
                            }
                            default { throw 'Unknown edit field.' }
                        }
                    }
                    $ids = [string[]]@($group.Rules | ForEach-Object { $_.Id })
                    $ok = @{}
                    $problems = @()
                    $reason = 'Windows did not confirm the requested change.'
                    try {
                        if ($group.LiteralLookup) {
                            $objects = @(Get-StoreRules 'PersistentStore' 'Name' $ids)
                            if (!$objects.Count) { throw 'Local rules no longer exist.' }
                            $target = @{InputObject = $objects}
                        } else {
                            $target = @{PolicyStore = 'PersistentStore'; Name = $ids}
                        }
                        Set-NetFirewallRule @target @argsMap -Confirm:$false -PassThru -ErrorAction SilentlyContinue -ErrorVariable problems |
                            ForEach-Object { $ok[$_.Name] = $true }
                        if ($problems.Count) { $reason = $problems[0].Exception.Message }
                    } catch { $reason = $_.Exception.Message }
                    foreach ($e in $group.Rules) {
                        $err = if ($ok.ContainsKey($e.Id)) { '' } else { $reason }
                        @{ Id = $e.Id; Label = $e.Label; Error = $err }
                    }
                })
                Send-Reply @{ Results = $results }
            }
            'Tags' {
                $tags = @(foreach ($store in 'ActiveStore','PersistentStore') {
                    $apps = @(Get-NetFirewallApplicationFilter -PolicyStore $store)
                    foreach ($app in $apps) {
                        if ($app.PolicyAppId) { @{ Id = $app.InstanceID; Store = $store; Tag = $app.PolicyAppId } }
                    }
                    if (!$apps.Count -or !$apps[0].PSObject.Properties['PolicyAppId']) {
                        foreach ($r in (Get-NetFirewallRule -PolicyStore $store)) {
                            if ($r.PolicyAppId) { @{ Id = $r.Name; Store = $store; Tag = $r.PolicyAppId } }
                        }
                    }
                })
                Send-Reply @{ Tags = $tags }
            }
"""

PS_COMPARE = r"""
            'Compare' {
                $ignore = @('InstanceID','Name','Caption','Description','DisplayName','ElementName',
                  'CommonName','RuleGroup','Group','DisplayGroup','PolicyRuleName','CreationClassName',
                  'SystemCreationClassName','SystemName','PolicyStoreSource','PolicyStoreSourceType',
                  'Status','StatusCode','PrimaryStatus','EnforcementStatus','HealthState',
                  'OperationalStatus','StatusDescriptions','InstallDate')
                function Conditions($object) {
                    $values = [ordered]@{}
                    foreach ($p in ($object.CimInstanceProperties | Sort-Object Name)) {
                        if ($ignore -contains $p.Name) { continue }
                        $v = $p.Value
                        if ($v -is [array]) {
                            $v = [string[]]@($v | ForEach-Object { [string]$_ })
                            [Array]::Sort($v, [StringComparer]::Ordinal)
                        } elseif ($v -is [string] -and $p.Name -in 'Program','Service') {
                            $v = $v.ToLowerInvariant()
                        }
                        $values[$p.Name] = $v
                    }
                    return $values
                }
                $signatures = @(foreach ($store in 'ActiveStore','PersistentStore') {
                    $targets = @($request.Rules | Where-Object { $_.Store -eq $store })
                    if (!$targets.Count) { continue }
                    $rules = @(Get-StoreRules $store 'Name' @($targets | ForEach-Object { $_.Id }))
                    $byId = @{}
                    foreach ($r in $rules) {
                        if ($byId.ContainsKey($r.Name)) { $byId[$r.Name] = $null }
                        else { $byId[$r.Name] = $r }
                    }
                    $kinds = 'Application','Address','Port','Service','Interface','InterfaceType','Security'
                    $indexes = @{}
                    if ($rules.Count -gt 12) {
                        foreach ($kind in $kinds) {
                            $cmd = "Get-NetFirewall${kind}Filter"
                            $indexes[$kind] = Index-Filters (& $cmd -PolicyStore $store)
                        }
                    }
                    foreach ($target in $targets) {
                        $r = $byId[$target.Id]
                        if (!$r) { continue }
                        $key = [ordered]@{ Rule = (Conditions $r) }
                        $complete = $true
                        foreach ($kind in $kinds) {
                            $filter = $null
                            if ($indexes.ContainsKey($kind)) { $filter = $indexes[$kind][$r.InstanceID] }
                            if (!$filter) {
                                $cmd = "Get-NetFirewall${kind}Filter"
                                $filters = @(& $cmd -AssociatedNetFirewallRule $r)
                                if ($filters.Count -ne 1) { $complete = $false; break }
                                $filter = $filters[0]
                            }
                            $key[$kind] = Conditions $filter
                        }
                        if ($complete) {
                            @{ Id = $target.Id; Source = $target.Source
                               Key = (ConvertTo-Json -InputObject $key -Depth 8 -Compress) }
                        }
                    }
                })
                Send-Reply @{ Signatures = $signatures }
            }
"""


PS_END = r"""
            default { throw 'Unknown operation.' }
        }
    } catch { Send-Reply @{ Error = $_.Exception.Message } }
}
"""


class PowerShellSession:
    """One local PowerShell process. The browser serializes requests through its worker."""
    def __init__(self):
        self.process = None

    def start(self, extra):
        windows = Path(os.environ["SystemRoot"])
        system = windows / ("Sysnative" if os.environ.get("PROCESSOR_ARCHITEW6432") else "System32")
        powershell = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        self.extra = extra
        if extra == "Compare":
            source = PS_COMMON + PS_GET + PS_READ + PS_HOST + PS_COMPARE + PS_END
        elif extra:
            source = PS_COMMON + PS_GET + PS_HOST + PS_EXTRA_COMMANDS + PS_END
        else:
            source = PS_COMMON + PS_GET + PS_READ + PS_ROWS + PS_SAVE + PS_HOST + PS_FULL_COMMANDS + PS_END
        encoded = base64.b64encode(source.encode("utf-16le")).decode("ascii")
        self.diagnostics = tempfile.TemporaryFile()
        try:
            self.process = subprocess.Popen(
                [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.diagnostics,
                creationflags=CREATE_NO_WINDOW,
            )
        except OSError:
            self.diagnostics.close()
            raise
        self.replies = queue.Queue()
        threading.Thread(target=self.read_lines, args=(self.process.stdout, self.replies),
                         daemon=True).start()

    @staticmethod
    def read_lines(stream, replies):
        try:
            for line in stream:
                replies.put(line)
        finally:
            replies.put(None)

    def request(self, request, on_preview=None):
        op = request["Operation"]
        extra = op if op == "Compare" else op in {"Patch", "Tags"}
        if self.process is None or self.process.poll() is not None or self.extra != extra:
            self.close()
            self.start(extra)
        deadline = time.monotonic() + 300
        try:
            self.process.stdin.write(json.dumps(request, ensure_ascii=True).encode("ascii") + b"\n")
            self.process.stdin.flush()
            while True:
                line = self.replies.get(timeout=max(0, deadline - time.monotonic()))
                if line is None:
                    self.diagnostics.seek(0)
                    error = self.diagnostics.read(1600).decode("utf-8", errors="replace").strip()
                    raise RuntimeError(error or "The Windows firewall session ended unexpectedly.")
                try:
                    reply = json.loads(line.decode("utf-8-sig"))
                except ValueError:
                    raise RuntimeError(line.decode("utf-8", errors="replace").strip()[:1000])
                if "Preview" not in reply:
                    break
                if on_preview:
                    on_preview(reply["Preview"])
        except queue.Empty:
            self.close()
            raise TimeoutError("Windows did not finish the firewall request in time.") from None
        except Exception:
            self.close()
            raise
        if "Error" in reply:
            raise RuntimeError(reply["Error"])
        return reply

    def close(self):
        process, self.process = self.process, None
        if process is not None:
            if process.poll() is None:
                process.kill()
            process.wait()
            try:
                process.stdin.close()
            except BrokenPipeError:
                pass
            process.stdout.close()
            self.diagnostics.close()

U16, U32 = ctypes.c_uint16, ctypes.c_uint32
Ptr, WStr = ctypes.c_void_p, ctypes.c_wchar_p

class PortRange(ctypes.Structure):
    _fields_ = [("first", U16), ("last", U16)]


class V4Subnet(ctypes.Structure):
    _fields_ = [("address", U32), ("mask", U32)]


class V4Range(ctypes.Structure):
    _fields_ = [("first", U32), ("last", U32)]

V6Bytes = ctypes.c_ubyte * 16

class V6Subnet(ctypes.Structure):
    _fields_ = [("address", V6Bytes), ("prefix", U32)]


class V6Range(ctypes.Structure):
    _fields_ = [("first", V6Bytes), ("last", V6Bytes)]

def native_list(item_type):
    class CountedList(ctypes.Structure):
        _fields_ = [("count", U32), ("items", ctypes.POINTER(item_type))]

        def __iter__(self):
            for i in range(self.count):
                yield self.items[i]
    return CountedList

class Ports(ctypes.Structure):
    _fields_ = [("keywords", U16), ("ranges", native_list(PortRange))]

class Addresses(ctypes.Structure):
    _fields_ = [("keywords4", U32), ("keywords6", U32),
                ("subnets4", native_list(V4Subnet)), ("ranges4", native_list(V4Range)),
                ("subnets6", native_list(V6Subnet)), ("ranges6", native_list(V6Range))]

class NativeRule(ctypes.Structure):
    pass

RulePtr = ctypes.POINTER(NativeRule)
OpaqueList = native_list(ctypes.c_ubyte)
NativeRule._fields_ = [
    ("next", RulePtr), ("schema", U16), ("id", WStr), ("name", WStr), ("description", WStr),
    ("profiles", U32), ("direction", U32), ("protocol", U16),
    ("local_ports", Ports), ("remote_ports", Ports),
    ("local_addresses", Addresses), ("remote_addresses", Addresses),
    ("interface_ids", OpaqueList), ("interface_types", U32), ("program", WStr), ("service", WStr),
    ("action", U32), ("flags", U16), ("remote_machines", WStr), ("remote_users", WStr),
    ("group", WStr), ("platforms", OpaqueList), ("status", U32), ("origin", U32),
    ("gpo", WStr), ("reserved", U32), ("metadata", Ptr), ("local_users", WStr),
    ("package", WStr), ("owner", WStr),
]

PORT_KEYWORDS = ("RPC", "RPC-EPMap", "Teredo", "IPHTTPSIn", "IPHTTPSOut", "DHCP",
                 "PlayToDiscovery", "mDNS", "CortanaOut", "ProximalTcpCdp")
ADDRESS_KEYWORDS = ("LocalSubnet", "DNS", "DHCP", "WINS", "DefaultGateway", "Intranet",
                    "Internet", "PlayToRenderers", "RemoteIntranet", "CaptivePortal", "LocalAddresses")
PROFILE_NAMES = ("Domain", "Private", "Public")
ORIGINS = {1: "Local", 2: "Group Policy", 3: "Dynamic", 4: "Autogenerated",
           5: "Windows", 6: "MDM"}
PROTOCOLS = {256: "Any", 0: "HOPOPT", 1: "ICMPv4", 2: "IGMP", 6: "TCP", 17: "UDP",
             41: "IPv6", 43: "IPv6-Route", 44: "IPv6-Frag", 47: "GRE", 58: "ICMPv6",
             59: "IPv6-NoNxt", 60: "IPv6-Opts", 112: "VRRP", 113: "PGM", 115: "L2TP"}

def protocol_number(value):
    if value.isascii() and value.isdecimal():
        return int(value)
    return next((n for n, label in PROTOCOLS.items() if label.casefold() == value.casefold()), None)

def keyword_names(mask, labels):
    names = [name for i, name in enumerate(labels) if mask & (1 << i)]
    unknown = mask & ~((1 << len(labels)) - 1)
    if unknown:
        names.append(hex(unknown))
    return names

def format_ports(ports):
    values = keyword_names(ports.keywords, PORT_KEYWORDS)
    for r in ports.ranges:
        values.append(str(r.first) if r.first == r.last else f"{r.first}-{r.last}")
    return ", ".join(values) or "Any"

def format_addresses(addr):
    values = []
    for mask, family in ((addr.keywords4 & addr.keywords6, ""),
                         (addr.keywords4 & ~addr.keywords6, "4"),
                         (addr.keywords6 & ~addr.keywords4, "6")):
        values.extend(k + family for k in keyword_names(mask, ADDRESS_KEYWORDS))
    for subnet in addr.subnets4:
        ip = str(ipaddress.IPv4Address(subnet.address))
        prefix = bin(subnet.mask).count("1")
        values.append(ip if prefix == 32 else f"{ip}/{prefix}")
    for r in addr.ranges4:
        values.append(f"{ipaddress.IPv4Address(r.first)}-{ipaddress.IPv4Address(r.last)}")
    for subnet in addr.subnets6:
        ip = str(ipaddress.IPv6Address(bytes(subnet.address)))
        values.append(ip if subnet.prefix == 128 else f"{ip}/{subnet.prefix}")
    for r in addr.ranges6:
        values.append(f"{ipaddress.IPv6Address(bytes(r.first))}-{ipaddress.IPv6Address(bytes(r.last))}")
    return ", ".join(values) or "Any"

class ProviderField(ValueError):
    """Use the installed provider's parser for system-specific names and protocols."""

def parse_ports(text):
    if text.casefold() == "any":
        return Ports()
    keywords = 0
    ranges = []
    bits = {name.casefold(): 1 << i for i, name in enumerate(PORT_KEYWORDS)}
    for item in map(str.strip, text.split(",")):
        if item.casefold() in bits:
            keywords |= bits[item.casefold()]
            continue
        first, sep, last = item.partition("-")
        if not first.isdecimal() or (sep and not last.isdecimal()):
            raise ProviderField(item)
        low, high = int(first), int(last if sep else first)
        if not 1 <= low <= high <= 65535:
            raise ValueError(f"Invalid port range: {item}")
        ranges.append(PortRange(low, high))
    buffer = (PortRange * len(ranges))(*ranges)
    ports = Ports()
    ports.keywords = keywords
    if ranges:
        ports.ranges.count, ports.ranges.items = len(ranges), buffer
    return ports

def parse_addresses(text):
    addr = Addresses()
    if text.casefold() == "any":
        return addr
    data = {"subnets4": [], "subnets6": [], "ranges4": [], "ranges6": []}
    for item in map(str.strip, text.split(",")):
        try:
            if "-" in item:
                first, last = map(ipaddress.ip_address, item.split("-", 1))
                if first.version != last.version or int(first) > int(last):
                    raise ValueError(item)
                if first.version == 4:
                    data["ranges4"].append(V4Range(int(first), int(last)))
                else:
                    data["ranges6"].append(V6Range(V6Bytes(*first.packed), V6Bytes(*last.packed)))
            else:
                net = ipaddress.ip_network(item, strict=True)
                if net.version == 4:
                    data["subnets4"].append(V4Subnet(int(net.network_address), int(net.netmask)))
                else:
                    data["subnets6"].append(V6Subnet(V6Bytes(*net.network_address.packed), net.prefixlen))
        except ValueError as exc:
            raise ProviderField(item) from exc
    for name, items in data.items():
        if items:
            value = getattr(addr, name)
            buffer = (type(items[0]) * len(items))(*items)
            value.count, value.items = len(items), buffer
    return addr


class MatchData(ctypes.Union):
    _fields_ = [("text", WStr), ("number", ctypes.c_uint64)]


class MatchValue(ctypes.Structure):
    _fields_ = [("type", U32), ("data", MatchData)]


class QueryCondition(ctypes.Structure):
    _fields_ = [("key", U32), ("comparison", U32), ("value", MatchValue)]

ConditionGroup = native_list(QueryCondition)

class RuleQuery(ctypes.Structure):
    _fields_ = [("schema", U16), ("count", U32), ("groups", ctypes.POINTER(ConditionGroup)), ("status", U32)]

class NativeFirewall:
    LOCAL, ACTIVE = 2, 5
    VERSIONS = (0x0222, 0x0221, 0x0220, 0x021F, 0x021E, 0x021C, 0x021B)
    PATCH_FIELDS = {"Name", "Description", "Enabled", "Action", "Direction", "Profile", "Program",
                    "Protocol", "LocalAddress", "RemoteAddress", "LocalPort", "RemotePort"}

    def __init__(self):
        self.dll = ctypes.WinDLL("FirewallAPI.dll", winmode=0x800)
        signatures = {
            "FWOpenPolicyStore": ([U16, WStr, U32, U32, U32, ctypes.POINTER(Ptr)], U32),
            "FWClosePolicyStore": ([Ptr], U32),
            "FWEnumFirewallRules": ([Ptr, U32, U32, U16, ctypes.POINTER(U32), ctypes.POINTER(RulePtr)], U32),
            "FWFreeFirewallRules": ([RulePtr], None),
            "FWSetFirewallRule": ([Ptr, RulePtr], U32),
            "FWDeleteFirewallRule": ([Ptr, WStr], U32),
        }
        for name, (args, ret) in signatures.items():
            fn = getattr(self.dll, name)
            fn.argtypes, fn.restype = args, ret
        self.query = getattr(self.dll, "FWQueryFirewallRules", None)
        if self.query is not None:
            self.query.argtypes = [Ptr, ctypes.POINTER(RuleQuery), U16, ctypes.POINTER(U32), ctypes.POINTER(RulePtr)]
            self.query.restype = U32
        self.no_queries = set()
        self.handles = {}
        self.strings = {}
        self.shload = ctypes.WinDLL("shlwapi.dll", winmode=0x800).SHLoadIndirectString
        self.shload.argtypes = [WStr, ctypes.POINTER(ctypes.c_wchar), U32, Ptr]
        self.shload.restype = ctypes.c_int32
        try:
            for version in self.VERSIONS:
                handle = Ptr()
                error = self.dll.FWOpenPolicyStore(version, None, self.LOCAL, 2, 0, ctypes.byref(handle))
                if not error:
                    self.version = version
                    self.handles[self.LOCAL] = handle
                    break
            else:
                raise ctypes.WinError(error)
            handle = Ptr()
            self.check(self.dll.FWOpenPolicyStore(self.version, None, self.ACTIVE, 1, 0, ctypes.byref(handle)))
            self.handles[self.ACTIVE] = handle
        except Exception:
            self.close()
            raise

    @staticmethod
    def check(code):
        if code:
            raise ctypes.WinError(code)

    def close(self):
        for handle in self.handles.values():
            self.dll.FWClosePolicyStore(handle)
        self.handles.clear()

    def localized(self, raw):
        if not raw or not raw.startswith("@"):
            return raw or ""
        if raw not in self.strings:
            buf = ctypes.create_unicode_buffer(8192)
            result = self.shload(raw, buf, len(buf), None)
            self.strings[raw] = buf.value if result == 0 else raw
        return self.strings[raw]

    @contextmanager
    def rules(self, store, ids=None):
        head, count = RulePtr(), U32()
        use_query = self.query is not None and store not in self.no_queries and ids and len(ids) <= 64
        if use_query:
            conditions = (QueryCondition * len(ids))()
            groups = (ConditionGroup * len(ids))()
            for i, rule_id in enumerate(ids):
                conditions[i] = QueryCondition(2, 1, MatchValue(5, MatchData(text=rule_id)))
                groups[i] = ConditionGroup(1, ctypes.pointer(conditions[i]))
            query = RuleQuery(self.version, len(ids), groups, 0x10000)
            code = self.query(self.handles[store], ctypes.byref(query), 0, ctypes.byref(count), ctypes.byref(head))
            if code:
                if head:
                    self.dll.FWFreeFirewallRules(head)
                    head = RulePtr()
                if code in (1, 50, 87, 1306):
                    self.no_queries.add(store)
                use_query = False
        if not use_query:
            self.check(self.dll.FWEnumFirewallRules(self.handles[store], 0xffff0000, 0x7fffffff, 0,
                                                    ctypes.byref(count), ctypes.byref(head)))

        def walk():
            ptr = head
            for _ in range(count.value):
                if not ptr:
                    raise RuntimeError("Windows returned an incomplete firewall rule list.")
                yield ptr
                ptr = ptr.contents.next

        try:
            yield walk()
        finally:
            if head:
                self.dll.FWFreeFirewallRules(head)

    def row(self, r, local):
        ports = r.protocol in (6, 17)
        return {
            "Id": r.id, "Name": self.localized(r.name), "Description": self.localized(r.description),
            "Enabled": str(bool(r.flags & 1)), "Action": {1: "Allow", 2: "Block", 3: "Allow"}.get(r.action, str(r.action)),
            "Direction": {1: "Inbound", 2: "Outbound"}.get(r.direction, str(r.direction)),
            "Profile": "Any" if r.profiles == 0x7fffffff else ", ".join(keyword_names(r.profiles, PROFILE_NAMES)),
            "Program": r.program or "Any", "Group": self.localized(r.group),
            "Override": str(r.action == 1), "Protocol": PROTOCOLS.get(r.protocol, str(r.protocol)),
            "LocalPort": format_ports(r.local_ports) if ports else "Any",
            "RemotePort": format_ports(r.remote_ports) if ports else "Any",
            "LocalAddress": format_addresses(r.local_addresses), "RemoteAddress": format_addresses(r.remote_addresses),
            "AuthorizedUsers": r.remote_users or "", "AuthorizedComputers": r.remote_machines or "",
            "LocalPrincipals": r.local_users or "", "Owner": r.owner or "", "Package": r.package or "",
            "Source": "PersistentStore" if local else (r.gpo or ORIGINS.get(r.origin, f"Origin {r.origin}")),
            "Editable": local, "PolicyAppId": "",
        }

    def snapshot(self, ids=None, names=None):
        rows, local_ids = [], set()
        wanted = {value.casefold() for value in ids} if ids is not None else None
        for store in (self.LOCAL, self.ACTIVE):
            with self.rules(store, ids) as rules:
                for ptr in rules:
                    r = ptr.contents
                    key = (r.id or "").casefold()
                    if wanted is not None and key not in wanted:
                        continue
                    if names is not None and self.localized(r.name).casefold() not in names:
                        continue
                    if store == self.LOCAL:
                        local_ids.add(key)
                    elif r.origin == 1 and key in local_ids:
                        continue
                    rows.append(self.row(r, store == self.LOCAL))
        return rows

    def request(self, request, provider):
        op = request["Operation"]
        if op == "List":
            return {"Rows": self.snapshot()}
        if op == "SyncNames":
            return {"Rows": self.snapshot(names={n.casefold() for n in request["Names"]})}
        if op == "SyncIds":
            return {"Rows": self.snapshot(ids=request["Ids"])}

        entries = {e["Id"].casefold(): e for e in request["Rules"]}
        results, reread, delegated = [], set(), []
        with self.rules(self.LOCAL, [e["Id"] for e in request["Rules"]]) as rules:
            for ptr in rules:
                r = ptr.contents
                key = (r.id or "").casefold()
                entry = entries.pop(key, None)
                if entry is None:
                    continue
                reply = {"Id": entry["Id"], "Label": entry["Label"], "Error": ""}
                try:
                    if op == "Delete":
                        if self.localized(r.name) != entry["Label"] or {1:"Inbound", 2:"Outbound"}.get(r.direction) != entry["Direction"]:
                            raise ValueError("This rule changed since selection. Refresh and review it.")
                        self.check(self.dll.FWDeleteFirewallRule(self.handles[self.LOCAL], r.id))
                    else:
                        patch = entry["Changes"] if op == "Edit" else {"Enabled": str(op == "Enable")}
                        if op == "Edit":
                            current = self.row(r, True)
                            if any(current[k] != v for k, v in entry["Original"].items()):
                                raise ValueError("This rule changed since selection. Refresh and review it.")
                        if not self.can_patch_record(r, patch):
                            delegated.append(dict(entry, Changes=patch))
                            continue
                        try:
                            self.update_record(ptr, patch)
                        except ProviderField:
                            delegated.append(dict(entry, Changes=patch))
                            continue
                        except OSError as exc:
                            if getattr(exc, "winerror", None) not in (50, 87, 1306):
                                raise
                            delegated.append(dict(entry, Changes=patch))
                            continue
                        if op in ("Enable", "Disable"):
                            reply["Enabled"] = patch["Enabled"]
                except (ValueError, OSError) as exc:
                    reply["Error"] = str(exc)
                results.append(reply)
                if not reply.get("Enabled"):
                    reread.add(entry["Id"])
        for key, entry in entries.items():
            results.append({"Id": entry["Id"], "Label": entry["Label"], "Error": "Local rule no longer exists."})
            reread.add(entry["Id"])
        if delegated:
            groups = {}
            for e in delegated:
                key = tuple(sorted(e["Changes"].items()))
                groups.setdefault(key, []).append({"Id": e["Id"], "Label": e["Label"]})
            batches = []
            for fields, members in groups.items():
                for offset in range(0, len(members), 64):
                    chunk = members[offset:offset + 64]
                    literal = any(any(c in e["Id"] for c in "*?[]`") for e in chunk)
                    batches.append({"Changes": dict(fields), "Rules": chunk, "LiteralLookup": literal})
            result = provider.request({"Operation": "Patch", "Groups": batches})
            results.extend(result["Results"])
            reread.update(e["Id"] for e in delegated)
        return {"Results": results, "SyncedIds": list(reread),
                "Backend": "FirewallAPI + NetSecurity" if delegated else "FirewallAPI",
                "Rows": self.snapshot(ids=reread) if reread else []}

    def can_patch_record(self, r, patch):
        if r.status != 0x10000 or r.schema > self.version or not patch.keys() <= self.PATCH_FIELDS:
            return False
        import winreg
        try:
            location = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, location) as key:
                value, _ = winreg.QueryValueEx(key, r.id)
            version = value.split("|", 1)[0].lower().removeprefix("v")
            major, minor = map(int, version.split("."))
            return major == 2 and (major << 8 | minor) <= r.schema <= self.version
        except (OSError, ValueError, AttributeError):
            return False

    def update_record(self, ptr, patch):
        r = ptr.contents
        saved = ctypes.string_at(ptr, ctypes.sizeof(NativeRule))
        try:
            r.next = RulePtr()
            if "Protocol" in patch:
                proto = patch["Protocol"].casefold()
                number = next((n for n, label in PROTOCOLS.items() if label.casefold() == proto), None)
                if number is None and proto.isdecimal():
                    number = int(proto)
                if r.protocol not in (6, 17) or number not in (6, 17):
                    raise ProviderField(proto)
                r.protocol = number
            for key, attr in (("LocalPort", "local_ports"), ("RemotePort", "remote_ports")):
                if key in patch:
                    if r.protocol not in (6, 17):
                        raise ProviderField(key)
                    setattr(r, attr, parse_ports(patch[key]))
            for key, attr in (("LocalAddress", "local_addresses"), ("RemoteAddress", "remote_addresses")):
                if key in patch:
                    setattr(r, attr, parse_addresses(patch[key]))
            if "Enabled" in patch:
                r.flags = r.flags | 1 if patch["Enabled"] == "True" else r.flags & ~1
            if "Action" in patch:
                r.action = {"Allow": 3, "Block": 2}[patch["Action"]]
            if "Direction" in patch:
                r.direction = {"Inbound": 1, "Outbound": 2}[patch["Direction"]]
            if "Profile" in patch:
                value = patch["Profile"]
                r.profiles = 0x7fffffff if value == "Any" else sum(
                    1 << PROFILE_NAMES.index(part.strip()) for part in value.split(","))
            for key, attr in (("Name", "name"), ("Description", "description"), ("Program", "program")):
                if key in patch:
                    value = patch[key]
                    setattr(r, attr, None if (not value or (key == "Program" and value.lower() == "any")) else value)
            self.check(self.dll.FWSetFirewallRule(self.handles[self.LOCAL], ptr))
        finally:
            ctypes.memmove(ptr, saved, len(saved))


class FirewallSession:
    def __init__(self):
        self.native = None
        self.provider = PowerShellSession()
        self.backend = ""

    def request(self, request, on_preview=None):
        if not self.backend:
            try:
                self.native = NativeFirewall()
                self.backend = "FirewallAPI"
            except (OSError, AttributeError):
                self.backend = "NetSecurity"
        if self.native is not None:
            try:
                return self.native.request(request, self.provider)
            except OSError as exc:
                if request["Operation"] != "List" or getattr(exc, "winerror", None) not in (50, 87, 1306):
                    raise
                self.native.close()
                self.native = None
                self.backend = "NetSecurity"
        return self.provider.request(request, on_preview)

    def close(self):
        if self.native is not None:
            self.native.close()
            self.native = None
        self.provider.close()
        self.backend = ""


def program_status(program):
    """Only mark definite missing files. Tokens and inaccessible paths stay distinct."""
    path = ntpath.expandvars(program.strip().strip('"')).replace("/", "\\")
    if path.lower() in ("", "*", "any", "system"):
        return "No file path required"
    root = os.environ.get("SystemRoot", r"C:\Windows")
    lower = path.lower()
    if lower.startswith("\\systemroot\\"):
        path = ntpath.join(root, path[len("\\systemroot\\"):])
    elif lower.startswith(("system32\\", "syswow64\\")):
        path = ntpath.join(root, path)
    if path.startswith("\\\\") or "%" in path or "*" in path or "?" in path:
        return "Path not checked"
    drive, tail = ntpath.splitdrive(path)
    if not drive or not tail.startswith("\\"):
        return "Path not checked"
    system32 = ntpath.join(root, "System32") + "\\"
    if os.environ.get("PROCESSOR_ARCHITEW6432") and path.lower().startswith(system32.lower()):
        path = ntpath.join(root, "Sysnative", path[len(system32):])
    try:
        return "Program found" if stat.S_ISREG(os.stat(path).st_mode) else "Program missing"
    except (FileNotFoundError, NotADirectoryError) as exc:
        if getattr(exc, "winerror", None) in (None, 2, 3, 267):
            return "Program missing"
        return "Path not checked"
    except (OSError, ValueError):
        return "Path not checked"


def update_search_text(row):
    row["_search"] = " ".join(str(row.get(key, "")) for key, _, _ in COLUMNS).casefold()


class FirewallWorker(QThread):
    preview = Signal(list)

    def __init__(self, parent, request):
        super().__init__(parent)
        self.session = parent.session
        self.request = request
        self.reply = {}
        self.error = ""

    def publish_preview(self, rows):
        for row in rows:
            update_search_text(row)
        self.preview.emit(rows)

    def run(self):
        try:
            self.reply = self.session.request(self.request, self.publish_preview)
            for row in self.reply["Rows"]:
                row["PathStatus"] = "Checking…"
                update_search_text(row)
        except Exception as exc:
            self.error = str(exc)


def event_rule_id(value):
    value = value.strip().casefold()
    if len(value) in (32, 36, 38):
        try:
            return str(uuid.UUID(value))
        except ValueError:
            pass
    return value


def collect_added_dates(stream, wanted, latest):
    events = ET.iterparse(stream, events=("start", "end"))
    _, root = next(events)
    for action, node in events:
        if action != "end" or node.tag.rsplit("}", 1)[-1] != "Event":
            continue
        clock = node.find("./{*}System/{*}TimeCreated")
        for field in node.findall("./{*}EventData/{*}Data"):
            if field.get("Name", "").casefold() != "ruleid":
                continue
            ident = event_rule_id(field.text or "")
            if ident in wanted and clock is not None:
                stamp = clock.get("SystemTime", "")
                try:
                    instant = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                except ValueError:
                    break
                if instant.tzinfo and (ident not in latest or instant > latest[ident]):
                    latest[ident] = instant
            break
        root.clear()


class DateWorker(QThread):
    def __init__(self, parent, ids, generation):
        super().__init__(parent)
        self.ids = {event_rule_id(value) for value in ids}
        self.generation = generation
        self.values = {}
        self.errors = []

    def run(self):
        channels = (
            ("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", (2004, 2071, 2097)),
            ("Security", (4946,)),
        )
        system = "Sysnative" if os.environ.get("PROCESSOR_ARCHITEW6432") else "System32"
        exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / system / "wevtutil.exe"
        latest = {}
        for channel, numbers in channels:
            query = " or ".join(f"EventID={n}" for n in numbers)
            args = [str(exe), "qe", channel, f"/q:*[System[({query})]]", "/f:xml", "/e:Events", "/uni:true"]
            try:
                with tempfile.TemporaryFile() as output:
                    result = subprocess.run(args, stdout=output, stderr=subprocess.PIPE,
                                            creationflags=CREATE_NO_WINDOW, timeout=60)
                    if result.returncode:
                        raise OSError(f"Windows error {result.returncode}")
                    output.seek(0)
                    collect_added_dates(output, self.ids, latest)
            except (OSError, ValueError, ET.ParseError, subprocess.TimeoutExpired) as exc:
                self.errors.append(f"{channel}: {exc}")
        self.values = {k: v.astimezone().strftime("%Y-%m-%d %H:%M:%S") for k, v in latest.items()}


class DetailWorker(QThread):
    def __init__(self, parent, paths=None):
        super().__init__(parent)
        self.paths = paths
        self.values = {}
        self.error = ""

    def run(self):
        if self.paths is not None:
            drives = {}
            for path in self.paths:
                if self.isInterruptionRequested():
                    return
                drive = ntpath.splitdrive(ntpath.expandvars(path.strip('"')))[0]
                if drive and os.name == "nt" and drive not in drives:
                    drives[drive] = ctypes.windll.kernel32.GetDriveTypeW(drive + "\\")
                self.values[path] = "Path not checked" if drives.get(drive) == 4 else program_status(path)
        else:
            provider = PowerShellSession()
            try:
                for t in provider.request({"Operation": "Tags"})["Tags"]:
                    self.values[(t["Id"].casefold(), t["Store"])] = t["Tag"]
            except Exception as exc:
                self.error = str(exc)
            finally:
                provider.close()

COLUMNS = [
    ("Name", "Name", 270), ("Direction", "Direction", 92), ("Enabled", "Enabled", 80),
    ("Action", "Action", 80), ("Profile", "Profile", 125), ("Program", "Program", 330),
    ("Group", "Group", 180), ("Description", "Description", 320), ("Override", "Override", 90),
    ("LocalAddress", "Local Address", 160), ("RemoteAddress", "Remote Address", 160),
    ("Protocol", "Protocol", 85), ("LocalPort", "Local Port", 110), ("RemotePort", "Remote Port", 110),
    ("AuthorizedUsers", "Authorized Users", 180), ("AuthorizedComputers", "Authorized Computers", 180),
    ("LocalPrincipals", "Authorized Local Principals", 210), ("Owner", "Local User Owner", 160),
    ("PolicyAppId", "PolicyAppId", 140), ("Package", "Application Package", 220),
    ("Source", "Policy Source", 170), ("Id", "Rule ID", 270), ("PathStatus", "Program Check", 155),
    ("AddedDate", "Added date", 155),
]
DEFAULT_COLUMNS = {"Name", "Direction", "Enabled", "Action", "Profile", "Protocol", "Program", "AddedDate"}

def rule_icon(action, missing, warning):
    canvas = QPixmap(36, 16)
    canvas.fill(Qt.transparent)
    painter = QPainter(canvas)
    painter.setRenderHint(QPainter.Antialiasing)
    if missing:
        warning.paint(painter, 0, 0, 16, 16)
    color = {"Allow": "#438b5b", "Block": "#b34e4c"}.get(action, "#777777")
    painter.setPen(Qt.NoPen)
    painter.setBrush(QColor(color))
    painter.drawEllipse(19, 1, 14, 14)
    painter.setPen(QPen(QColor("white"), 2))
    if action == "Allow":
        painter.drawLine(22, 8, 25, 11)
        painter.drawLine(25, 11, 30, 5)
    elif action == "Block":
        painter.drawLine(22, 8, 30, 8)
    elif action == "Disabled":
        painter.drawLine(24, 5, 24, 11)
        painter.drawLine(28, 5, 28, 11)
    painter.end()
    return QIcon(canvas)

class RulesModel(QAbstractTableModel):
    def __init__(self, parent):
        super().__init__(parent)
        self.rows = []
        warning = parent.style().standardIcon(QStyle.SP_MessageBoxWarning)
        self.icons = {(action, missing): rule_icon(action, missing, warning)
                      for action in ("Allow", "Block", "Disabled", "") for missing in (False, True)}

    def replace(self, rows):
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def apply_delta(self, rows, scope_key, scope_values, enabled):
        scope = {value.casefold() for value in scope_values}
        incoming = {(r["Id"].casefold(), r["Source"].casefold()): r for r in rows}
        for i in reversed(range(len(self.rows))):
            old = self.rows[i]
            rule_id = old["Id"].casefold()
            key = (rule_id, old["Source"].casefold())
            if key in incoming:
                self.rows[i] = incoming.pop(key)
            elif old[scope_key].casefold() in scope:
                self.beginRemoveRows(QModelIndex(), i, i)
                del self.rows[i]
                self.endRemoveRows()
                continue
            elif old["Editable"] and rule_id in enabled:
                old["Enabled"] = enabled[rule_id]
                update_search_text(old)
            else:
                continue
            self.dataChanged.emit(self.index(i, 0), self.index(i, len(COLUMNS) - 1))
        if incoming:
            first = len(self.rows)
            self.beginInsertRows(QModelIndex(), first, first + len(incoming) - 1)
            self.rows.extend(incoming.values())
            self.endInsertRows()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            return COLUMNS[section][1]
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        row = self.rows[index.row()]
        key = COLUMNS[index.column()][0]
        if role == Qt.DisplayRole:
            return row.get(key, "")
        if role == Qt.DecorationRole and key == "Name":
            action = row["Action"] if row["Action"] in ("Allow", "Block") else ""
            if row["Enabled"] == "False":
                action = "Disabled"
            return self.icons[action, row["PathStatus"] == "Program missing"]
        if role == Qt.ToolTipRole:
            if key == "AddedDate" and row.get(key) == "Log unavailable":
                return "\n".join(self.parent().date_errors)
            if key in ("Name", "Program"):
                return f"{row['Name']}\n{row['Action']} · {row['PathStatus']}\n{row['Program']}"
            return row.get(key, "")
        return None

def rule_identity(row):
    return row["Id"].casefold(), row["Source"].casefold()

def duplicate_scope(row):
    profiles = frozenset(p.strip().casefold() for p in row["Profile"].split(","))
    conditions = tuple(row.get(field, "") for field in (
        "Direction", "Enabled", "Action", "Protocol", "LocalPort", "RemotePort",
        "LocalAddress", "RemoteAddress", "Override", "AuthorizedUsers",
        "AuthorizedComputers", "LocalPrincipals", "Owner", "Package"))
    return conditions, profiles, ntpath.normcase(row["Program"])

def duplicate_candidates(rows):
    groups = {}
    seen = set()
    ambiguous = set()
    for row in rows:
        ident = rule_identity(row)
        if ident in seen:
            ambiguous.add(ident)
        seen.add(ident)
    for row in rows:
        if rule_identity(row) not in ambiguous:
            groups.setdefault(duplicate_scope(row), []).append(row)
    return [group for group in groups.values() if len(group) > 1]

def stored_rule_conditions(record):
    if not isinstance(record, str):
        return None
    version, *tokens = record.split("|")
    if not version.startswith("v") or not tokens:
        return None
    fields = []
    for token in tokens:
        if not token:
            continue
        key, sep, value = token.partition("=")
        if not sep or not key:
            return None
        key = key.lower()
        if key in {"name", "desc", "embedctxt"}:
            continue
        if key == "app":
            value = ntpath.normcase(value)
        elif key in {"svc", "dir", "action", "active", "profile"}:
            value = value.lower()
        fields.append((key, value))
    return tuple(sorted(fields)) if fields else None

class DuplicateWorker(QThread):
    def __init__(self, parent, groups, cache, revision):
        super().__init__(parent)
        self.groups = groups
        self.cache = dict(cache)
        self.revision = revision
        self.matches = {}
        self.error = ""

    def local_records(self, ids):
        import winreg
        path = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as store:
                for ident in ids:
                    if ("record", ident) in self.cache:
                        continue
                    try:
                        record, _ = winreg.QueryValueEx(store, ident[0])
                        self.cache["record", ident] = stored_rule_conditions(record)
                    except OSError:
                        pass
        except OSError:
            pass

    def run(self):
        try:
            local = {rule_identity(r) for group in self.groups for r in group if r["Editable"]}
            self.local_records(local)
            plans, pending = [], {}
            for group in self.groups:
                ids = [rule_identity(r) for r in group]
                use_record = all(r["Editable"] and self.cache.get(("record", ident)) is not None
                                 for r, ident in zip(group, ids))
                kind = "record" if use_record else "provider"
                plans.append((kind, ids))
                if not use_record:
                    plans.append(("record", [ident for ident in ids if ident in local]))
                    for r, ident in zip(group, ids):
                        if (kind, ident) not in self.cache:
                            pending[ident] = "PersistentStore" if r["Editable"] else "ActiveStore"
            if pending:
                provider = PowerShellSession()
                try:
                    query = [{"Id": ident[0], "Source": ident[1], "Store": store}
                             for ident, store in pending.items()]
                    reply = provider.request({"Operation": "Compare", "Rules": query})
                    for item in reply["Signatures"]:
                        ident = (item["Id"].casefold(), item["Source"].casefold())
                        self.cache["provider", ident] = item["Key"]
                    if any(("provider", ident) not in self.cache for ident in pending):
                        self.error = "Incomplete policy details"
                except Exception as exc:
                    self.error = str(exc)
                finally:
                    provider.close()
            group_number = 0
            for kind, ids in plans:
                by_conditions = {}
                for ident in ids:
                    conditions = self.cache.get((kind, ident))
                    if conditions is not None:
                        by_conditions.setdefault(conditions, []).append(ident)
                for members in by_conditions.values():
                    available = [ident for ident in members if ident not in self.matches]
                    if len(available) < 2:
                        continue
                    if kind == "provider":
                        records = {self.cache.get(("record", ident)) for ident in available}
                        records.discard(None)
                        if len(records) > 1:
                            continue
                    group_number += 1
                    self.matches.update(dict.fromkeys(available, group_number))
        except Exception as exc:
            self.error = str(exc)

class RulesFilter(QSortFilterProxyModel):
    terms = ()
    direction = ""
    disabled_only = False
    missing_only = False
    duplicate_ids = None

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Vertical and role == Qt.DisplayRole and self.duplicate_ids:
            source = self.mapToSource(self.index(section, 0))
            if source.isValid():
                ident = rule_identity(self.sourceModel().rows[source.row()])
                return f"Set {self.duplicate_ids.get(ident, '')}"
        return super().headerData(section, orientation, role)

    def lessThan(self, left, right):
        if self.duplicate_ids:
            rows = self.sourceModel().rows
            a = self.duplicate_ids.get(rule_identity(rows[left.row()]), 0)
            b = self.duplicate_ids.get(rule_identity(rows[right.row()]), 0)
            if a != b:
                return a < b
        return super().lessThan(left, right)

    def filterAcceptsRow(self, source_row, parent):
        row = self.sourceModel().rows[source_row]
        if self.duplicate_ids is not None and rule_identity(row) not in self.duplicate_ids:
            return False
        if self.disabled_only and row["Enabled"] != "False":
            return False
        if self.missing_only and row.get("PathStatus") != "Program missing":
            return False
        return (not self.direction or self.direction == row["Direction"]) and all(
            term in row["_search"] for term in self.terms)

def search_box(placeholder):
    field = QLineEdit()
    field.setPlaceholderText(placeholder)
    field.setClearButtonEnabled(True)
    return field

def protocol_controls(value="Any", mixed=False):
    field = QComboBox()
    if mixed:
        field.addItem("Multiple values", "mixed")
    field.addItem("Any", 256)
    field.addItem("Custom", "custom")
    for number, label in PROTOCOLS.items():
        if number != 256:
            field.addItem(label, number)
    number = protocol_number(value)
    if not mixed:
        if number is None:
            field.addItem(value, "original")
            field.setCurrentIndex(field.count() - 1)
        else:
            field.setCurrentIndex(field.findData(number if number in PROTOCOLS else "custom"))
    custom_number = QSpinBox()
    custom_number.setRange(0, 255)
    custom_number.setValue(number if number is not None and number <= 255 else 0)
    custom_number.setVisible(field.currentData() == "custom")
    field.currentIndexChanged.connect(
        lambda _: custom_number.setVisible(field.currentData() == "custom"))
    return field, custom_number

class EditRuleDialog(QDialog):
    def __init__(self, rows, parent):
        super().__init__(parent)
        self.rows = rows
        self.apply_fields = {}
        self.changes = {}
        bulk = len(rows) > 1
        self.setWindowTitle(f"Edit {len(rows)} Firewall Rules" if bulk else "Edit Firewall Rule")
        self.setMinimumWidth(520)
        layout = QVBoxLayout(self)
        if bulk:
            layout.addWidget(QLabel("Check the fields to apply to all selected local rules."))
        pages = QTabWidget()
        layout.addWidget(pages)
        general_page = QWidget()
        network_page = QWidget()
        pages.addTab(general_page, "General")
        pages.addTab(network_page, "Network")
        general = QFormLayout(general_page)
        network = QFormLayout(network_page)
        self.fields = {}
        choices = {
            "Direction": ["Inbound", "Outbound"],
            "Action": ["Allow", "Block"],
            "Enabled": ["True", "False"],
            "Profile": ["Any", "Domain", "Private", "Public", "Domain, Private",
                        "Domain, Public", "Private, Public", "Domain, Private, Public"],
        }
        network_fields = ("Protocol", "LocalAddress", "RemoteAddress", "LocalPort", "RemotePort")
        labels = {key: title for key, title, _ in COLUMNS}
        for key in ("Name", "Description", "Enabled", "Action", "Direction", "Profile", "Program", *network_fields):
            values = {row[key] for row in rows}
            mixed = len(values) > 1
            value = "" if mixed else rows[0][key]
            if key == "Protocol":
                field, self.custom_protocol = protocol_controls(value, mixed)
            elif key in choices:
                field = QComboBox()
                options = choices[key]
                field.addItems(options if value in options else [value, *options])
                field.setCurrentText(value)
                if mixed:
                    field.setItemText(0, "Multiple values")
                    field.setItemData(0, "mixed")
            elif key == "Description":
                field = QPlainTextEdit(value)
                field.setMaximumHeight(80)
            else:
                field = QLineEdit(value)
            if mixed and not isinstance(field, QComboBox):
                field.setPlaceholderText("Multiple values")
            self.fields[key] = field
            form = network if key in network_fields else general
            if bulk:
                checkbox = QCheckBox(labels[key])
                checkbox.toggled.connect(field.setEnabled)
                field.setEnabled(False)
                self.apply_fields[key] = checkbox
                form.addRow(checkbox, field)
            else:
                form.addRow(labels[key], field)
            if key == "Protocol":
                if bulk:
                    checkbox.toggled.connect(self.custom_protocol.setEnabled)
                    self.custom_protocol.setEnabled(False)
                form.addRow(self.custom_protocol)
        network.addRow(QLabel("Separate multiple addresses or ports with commas."))
        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def accept(self):
        self.changes.clear()
        for key, field in self.fields.items():
            if self.apply_fields and not self.apply_fields[key].isChecked():
                continue
            if isinstance(field, QComboBox):
                if field.currentData() == "mixed":
                    QMessageBox.warning(self, "Edit Firewall Rules", f"Choose a value for {key}.")
                    return
                value = field.currentText()
                if key == "Protocol" and field.currentData() != "original":
                    number = self.custom_protocol.value() if field.currentData() == "custom" else field.currentData()
                    if all(protocol_number(row[key]) == number for row in self.rows):
                        continue
                    value = "Any" if number == 256 else str(number)
            elif isinstance(field, QPlainTextEdit):
                value = field.toPlainText()
                if all(value == row[key].replace("\r\n", "\n") for row in self.rows):
                    continue
            else:
                value = field.text()
            if all(value == row[key] for row in self.rows):
                continue
            if key != "Description":
                value = value.strip()
                if not value:
                    QMessageBox.warning(self, "Edit Firewall Rule",
                                        f"{key} cannot be empty." + (" Use Any for all programs." if key == "Program" else ""))
                    return
            self.changes[key] = value
        super().accept()

class RulesBrowser(QWidget):
    def __init__(self, parent):
        super().__init__(parent)
        self.worker = None
        self.loaded = False
        self.session = FirewallSession()
        self.pending_names = set()
        self.duplicate_worker = None
        self.duplicate_revision = 0
        self.duplicate_matches = None
        self.duplicate_cache = {}
        self.duplicate_error = ""
        self.path_worker = None
        self.date_errors = []
        self.date_worker = None
        self.dates = None
        self.date_generation = 0
        self.tag_worker = None
        self.path_cache = {}
        self.tags = None
        self.detail_generation = 0
        self.last_result = ""
        self.settings = QSettings("B0rx", "Firewall Rule Creator")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(15)
        title = QLabel("Windows Firewall Rules")
        title.setFont(QFont("Segoe UI", 22, QFont.Bold))
        layout.addWidget(title)
        bar = QHBoxLayout()
        self.search = search_box("Search rules, programs, ports…")
        self.direction = QComboBox()
        self.direction.addItems(["Both directions", "Inbound", "Outbound"])
        self.refresh = QPushButton("Refresh")
        for widget in (self.search, self.direction, self.refresh):
            widget.setMinimumHeight(35)
            bar.addWidget(widget, 1 if widget is self.search else 0)
        layout.addLayout(bar)
        self.table = QTableView()
        self.model = RulesModel(self)
        self.proxy = RulesFilter(self)
        self.proxy.setSourceModel(self.model)
        self.proxy.setSortCaseSensitivity(Qt.CaseInsensitive)
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(0, Qt.AscendingOrder)
        self.table.setIconSize(QSize(36, 16))
        self.table.verticalHeader().hide()
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(False)
        self.table.setTextElideMode(Qt.ElideMiddle)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.rule_menu)
        header = self.table.horizontalHeader()
        header.setSectionsMovable(True)
        header.setContextMenuPolicy(Qt.CustomContextMenu)
        header.customContextMenuRequested.connect(self.choose_columns)
        self.default_columns()
        legacy_header = not self.settings.contains("rules/header-v2")
        state = self.settings.value("rules/header-v1" if legacy_header else "rules/header-v2")
        saved_dates = self.settings.contains("rules/header-v3")
        if saved_dates:
            state = self.settings.value("rules/header-v3")
        if isinstance(state, QByteArray):
            if not header.restoreState(state) or header.hiddenSectionCount() == header.count():
                self.default_columns()
            elif not saved_dates:
                if legacy_header:
                    self.place_column_after("Protocol", "Profile")
                self.place_column_after("AddedDate", "Program")
        body = QHBoxLayout()
        body.setSpacing(15)
        body.addWidget(self.table, 1)
        controls = QVBoxLayout()
        self.buttons = {}
        for op, label in (("Edit", "Edit"), ("Enable", "Enable"), ("Disable", "Disable"), ("Delete", "Delete…")):
            button = QPushButton(label)
            button.setMinimumSize(120, 35)
            button.clicked.connect(lambda checked=False, operation=op: self.act(operation))
            button.setToolTip("Applies to selected local rules.")
            controls.addWidget(button)
            self.buttons[op] = button
        controls.addSpacing(8)
        self.missing_only = QCheckBox("Show missing only")
        self.missing_only.setToolTip("Show only rules whose program file is missing.")
        controls.addWidget(self.missing_only)
        self.duplicates_only = QCheckBox("Show duplicates only")
        self.duplicates_only.setToolTip("Show every rule in a group with identical actions and conditions.")
        controls.addWidget(self.duplicates_only)
        self.disabled_only = QCheckBox("Show disabled only")
        controls.addWidget(self.disabled_only)
        controls.addStretch()
        body.addLayout(controls)
        layout.addLayout(body, 1)
        self.status = QLabel()
        footer = QHBoxLayout()
        footer.addWidget(self.status)
        footer.addStretch()
        self.last_action = QLabel()
        self.last_action.setTextFormat(Qt.PlainText)
        footer.addWidget(self.last_action)
        layout.addLayout(footer)
        self.search.textChanged.connect(self.filter_rules)
        self.direction.currentIndexChanged.connect(self.filter_rules)
        self.disabled_only.toggled.connect(self.filter_rules)
        self.missing_only.toggled.connect(self.filter_rules)
        self.duplicates_only.toggled.connect(self.filter_rules)
        self.refresh.clicked.connect(self.reload)
        self.table.doubleClicked.connect(lambda index: self.act("Edit"))
        self.table.selectionModel().selectionChanged.connect(self.update_buttons)
        self.update_buttons()

    def default_columns(self):
        header = self.table.horizontalHeader()
        for index, (key, _, width) in enumerate(COLUMNS):
            header.moveSection(header.visualIndex(index), index)
            self.table.setColumnHidden(index, False)
            self.table.setColumnWidth(index, width)
            self.table.setColumnHidden(index, key not in DEFAULT_COLUMNS)

        self.place_column_after("Protocol", "Profile")
        self.place_column_after("AddedDate", "Program")
        if self.loaded:
            self.load_details()

    def place_column_after(self, column, after):
        header = self.table.horizontalHeader()
        keys = [col[0] for col in COLUMNS]
        index = keys.index(column)
        current = header.visualIndex(index)
        preceding = header.visualIndex(keys.index(after))
        header.moveSection(current, preceding + int(current > preceding))
        self.table.setColumnHidden(index, False)

    def choose_columns(self, point):
        header = self.table.horizontalHeader()
        menu = QMenu(self)
        visible = header.count() - header.hiddenSectionCount()
        for index, (_, label, _) in enumerate(COLUMNS):
            action = menu.addAction(label)
            action.setCheckable(True)
            shown = not self.table.isColumnHidden(index)
            action.setChecked(shown)
            action.setEnabled(not shown or visible > 1)
            action.toggled.connect(lambda checked, col=index: self.show_column(col, checked))
        menu.addSeparator()
        menu.addAction("Reset columns").triggered.connect(self.default_columns)
        menu.aboutToHide.connect(menu.deleteLater)
        menu.popup(header.mapToGlobal(point))

    def show_column(self, column, visible):
        self.table.setColumnHidden(column, not visible)
        self.load_details()

    def load_details(self):
        if not self.loaded or self.worker is not None:
            return
        if self.date_worker is None and self.dates is None and not self.table.isColumnHidden(len(COLUMNS) - 1):
            ids = [row["Id"] for row in self.model.rows if row["Editable"]]
            if ids:
                self.date_worker = DateWorker(self, ids, self.date_generation)
                self.date_worker.finished.connect(self.dates_ready)
                self.date_worker.start()
            else:
                self.dates = {}
        if self.path_worker is None:
            paths = {r["Program"] for r in self.model.rows if r["Program"] not in self.path_cache}
            if paths:
                self.path_worker = DetailWorker(self, paths)
                self.path_worker.generation = self.detail_generation
                self.path_worker.finished.connect(self.paths_ready)
                self.path_worker.start()
        tag_column = next(i for i, c in enumerate(COLUMNS) if c[0] == "PolicyAppId")
        need_tags = bool(self.search.text()) or not self.table.isColumnHidden(tag_column)
        if need_tags and self.session.backend == "FirewallAPI" and self.tags is None and self.tag_worker is None:
            self.tag_worker = DetailWorker(self)
            self.tag_worker.generation = self.detail_generation
            self.tag_worker.finished.connect(self.tags_ready)
            self.tag_worker.start()

    def dates_ready(self):
        worker, self.date_worker = self.date_worker, None
        if worker.generation == self.date_generation:
            self.date_errors = worker.errors
            self.dates = worker.values
            self.apply_details()
        worker.deleteLater()
        self.load_details()

    def paths_ready(self):
        worker, self.path_worker = self.path_worker, None
        if worker.generation == self.detail_generation:
            self.path_cache.update(worker.values)
            self.apply_details()
        self.update_buttons()
        worker.deleteLater()
        self.load_details()

    def tags_ready(self):
        worker, self.tag_worker = self.tag_worker, None
        if worker.generation == self.detail_generation:
            self.tags = worker.values
            if worker.error:
                self.last_result = "PolicyAppId unavailable · Refresh to retry"
                self.update_buttons()
            self.apply_details()
        worker.deleteLater()
        self.load_details()

    def apply_details(self):
        first = None
        for index, row in enumerate(self.model.rows):
            path = self.path_cache.get(row["Program"], row["PathStatus"])
            tag = row["PolicyAppId"]
            if self.tags is not None:
                store = "PersistentStore" if row["Editable"] else "ActiveStore"
                tag = self.tags.get((row["Id"].casefold(), store), "")
            date = "Local rules only"
            if row["Editable"]:
                if self.dates is None:
                    date = "Loading…"
                else:
                    missing = "Log unavailable" if self.date_errors else "No recorded date"
                    date = self.dates.get(event_rule_id(row["Id"]), missing)
            changed = date != row.get("AddedDate") or row["PathStatus"] != path or tag != row["PolicyAppId"]
            if changed:
                row.update(PathStatus=path, PolicyAppId=tag, AddedDate=date)
                update_search_text(row)
                if first is None:
                    first = index
            if first is not None and (not changed or index == len(self.model.rows) - 1):
                last = index if changed else index - 1
                self.model.dataChanged.emit(self.model.index(first, 0), self.model.index(last, len(COLUMNS) - 1))
                first = None

    def compare_duplicates(self):
        self.table.verticalHeader().setVisible(self.duplicates_only.isChecked())
        if not self.duplicates_only.isChecked():
            self.proxy.duplicate_ids = None
            return
        self.proxy.duplicate_ids = self.duplicate_matches or {}
        if (self.duplicate_matches is not None or not self.loaded
                or self.worker is not None or self.duplicate_worker is not None):
            return
        groups = duplicate_candidates(self.model.rows)
        if not groups:
            self.duplicate_matches = {}
            return
        self.duplicate_worker = DuplicateWorker(self, groups, self.duplicate_cache, self.duplicate_revision)
        self.duplicate_worker.finished.connect(self.duplicates_ready)
        self.duplicate_worker.start()

    def duplicates_ready(self):
        worker, self.duplicate_worker = self.duplicate_worker, None
        if worker.revision == self.duplicate_revision:
            self.duplicate_cache = worker.cache
            self.duplicate_matches = worker.matches
            self.duplicate_error = worker.error
        worker.deleteLater()
        self.compare_duplicates()
        self.proxy.invalidate()
        self.update_buttons()

    def filter_rules(self):
        self.compare_duplicates()
        self.proxy.disabled_only = self.disabled_only.isChecked()
        self.proxy.missing_only = self.missing_only.isChecked()
        self.proxy.terms = self.search.text().casefold().split()
        self.proxy.direction = self.direction.currentText() if self.direction.currentIndex() else ""
        self.proxy.invalidate()
        self.update_buttons()
        self.load_details()

    def selection(self):
        return [self.model.rows[self.proxy.mapToSource(index).row()]
                for index in self.table.selectionModel().selectedRows()]

    def update_buttons(self):
        if self.worker is not None:
            self.refresh.setEnabled(False)
            for button in self.buttons.values():
                button.setEnabled(False)
            return
        selected = self.selection()
        writable = [row for row in selected if row["Editable"]]
        ready = self.loaded and bool(writable)
        self.refresh.setEnabled(True)
        for op, button in self.buttons.items():
            applicable = (op not in ("Enable", "Disable") or
                          any(row["Enabled"] != ("True" if op == "Enable" else "False") for row in writable))
            button.setEnabled(ready and applicable)
        if self.loaded:
            summary = f"{self.proxy.rowCount()} of {len(self.model.rows)} rules"
            if self.duplicates_only.isChecked():
                if self.duplicate_error:
                    summary += " · Some rules could not be compared. Refresh to retry."
                elif self.duplicate_worker is not None:
                    summary += " · Comparing rule conditions…"
            if selected:
                summary += f" · {len(selected)} selected"
            if len(writable) != len(selected):
                summary += f" ({len(selected) - len(writable)} read-only)"
            self.status.setText("   |   ".join(filter(None, (summary, self.last_result))))

    def rule_menu(self, point):
        index = self.table.indexAt(point)
        if not index.isValid():
            return
        if not self.table.selectionModel().isSelected(index):
            self.table.selectRow(index.row())
        menu = QMenu(self)
        for button in self.buttons.values():
            action = menu.addAction(button.text())
            action.setEnabled(button.isEnabled())
            action.triggered.connect(button.click)
        menu.aboutToHide.connect(menu.deleteLater)
        menu.popup(self.table.viewport().mapToGlobal(point))

    def reload(self):
        if self.worker is None:
            self.start_worker()

    def rules_created(self, names):
        if self.loaded or self.worker is not None:
            self.pending_names.update(names)
            self.sync_created_rules()

    def sync_created_rules(self):
        if self.loaded and self.worker is None and self.pending_names:
            names = sorted(self.pending_names)
            self.pending_names.clear()
            self.start_worker({"Operation": "SyncNames", "Names": names})

    def act(self, operation):
        if not self.buttons[operation].isEnabled():
            return
        rows = [row for row in self.selection() if row["Editable"]]
        changes = {}
        if operation == "Edit":
            dialog = EditRuleDialog(rows, self)
            if dialog.exec() != QDialog.Accepted or not dialog.changes:
                return
            changes = dialog.changes
        elif operation == "Delete":
            confirm = QMessageBox(self)
            confirm.setIcon(QMessageBox.Warning)
            confirm.setWindowTitle("Delete firewall rules")
            confirm.setText(f"Permanently delete {len(rows)} selected local rule(s)?")
            confirm.setDetailedText("\n".join(f"{r['Name']} ({r['Direction']}) — {r['Id']}" for r in rows))
            confirm.setStandardButtons(QMessageBox.Yes | QMessageBox.Cancel)
            confirm.setDefaultButton(QMessageBox.Cancel)
            if confirm.exec() != QMessageBox.Yes:
                return
        else:
            target = "True" if operation == "Enable" else "False"
            rows = [row for row in rows if row["Enabled"] != target]
        entries = []
        for row in rows:
            patch = {key: value for key, value in changes.items() if row[key] != value}
            if operation == "Edit" and not patch:
                continue
            entries.append({"Id": row["Id"], "Label": row["Name"], "Direction": row["Direction"],
                            "Changes": patch, "Original": {key: row[key] for key in patch}})
        if entries:
            self.start_worker({"Operation": operation, "Rules": entries})

    def start_worker(self, request=None):
        if request is None:
            request = {"Operation": "List", "Preview": not self.model.rows}
            self.pending_names.clear()
        operation = request["Operation"]
        self.worker = FirewallWorker(self, request)
        self.worker.preview.connect(self.show_preview)
        self.worker.finished.connect(self.completed)
        self.update_buttons()
        if operation == "List":
            message = "Reading Windows firewall rules…"
        elif operation in ("SyncNames", "SyncIds"):
            message = "Updating affected rules…"
        else:
            message = f"Applying changes to {len(request['Rules'])} rule(s)…"
        self.status.setText(message)
        self.worker.start()

    def show_preview(self, rows):
        self.model.replace(rows)
        self.status.setText(f"{len(rows)} rules · Loading programs, ports and rule details…")

    def completed(self):
        worker = self.worker
        worker.deleteLater()
        request = worker.request
        operation = request["Operation"]
        if worker.error:
            self.worker = None
            self.loaded = False
            self.status.setText("Could not read the current state. Use Refresh to try again.")
            QMessageBox.warning(self, "Windows firewall", worker.error)
            if operation not in ("List", "SyncNames", "SyncIds"):
                self.start_worker({"Operation": "SyncIds", "Ids": [r["Id"] for r in request["Rules"]]})
            else:
                self.update_buttons()
            return
        reply = worker.reply
        if operation in ("List", "SyncNames", "SyncIds"):
            self.date_generation += 1
            self.dates = None
        self.duplicate_revision += 1
        self.duplicate_error = ""
        self.duplicate_matches = None
        if operation == "List":
            self.duplicate_cache.clear()
        else:
            changed = {r["Id"].casefold() for r in reply["Rows"]}
            changed.update(r["Id"].casefold() for r in request.get("Rules", []))
            changed.update(i.casefold() for i in request.get("Ids", []))
            if operation == "SyncNames":
                names = {name.casefold() for name in request["Names"]}
                changed.update(r["Id"].casefold() for r in self.model.rows if r["Name"].casefold() in names)
            self.duplicate_cache = {k: v for k, v in self.duplicate_cache.items() if k[1][0] not in changed}
        if operation == "List":
            self.last_result = ""
            self.detail_generation += 1
            self.path_cache.clear()
            self.tags = None
            selected = {(r["Id"], r["Source"]) for r in self.selection()}
            self.model.replace(reply["Rows"])
            if selected:
                selection = QItemSelection()
                for i, row in enumerate(reply["Rows"]):
                    if (row["Id"], row["Source"]) in selected:
                        index = self.proxy.mapFromSource(self.model.index(i, 0))
                        if index.isValid():
                            selection.select(index, index)
                self.table.selectionModel().select(selection, QItemSelectionModel.Select | QItemSelectionModel.Rows)
        elif operation == "SyncNames":
            self.model.apply_delta(reply["Rows"], "Name", request["Names"], {})
        elif operation == "SyncIds":
            self.model.apply_delta(reply["Rows"], "Id", request["Ids"], {})
            self.last_result = "Operation interrupted. Affected rules synchronized."
        else:
            enabled = {r["Id"].casefold(): r["Enabled"] for r in reply["Results"]
                       if not r["Error"] and r.get("Enabled")}
            self.model.apply_delta(reply["Rows"], "Id", reply["SyncedIds"], enabled)
            self.report_result(operation, reply["Results"])
        self.loaded = True
        self.worker = None
        if self.duplicates_only.isChecked():
            self.compare_duplicates()
            self.proxy.invalidate()
        self.apply_details()
        self.update_buttons()
        self.load_details()
        self.sync_created_rules()

    def report_result(self, operation, results):
        failures = [r for r in results if r["Error"]]
        total = len(results)
        self.last_result = f"{operation}: {total - len(failures)} of {total} succeeded"
        verb = {"Enable": "Enabled", "Disable": "Disabled", "Delete": "Deleted", "Edit": "Edited"}[operation]
        detail = results[0]["Label"] if total == 1 else f"{total - len(failures)} rules"
        message = f"{verb} · {detail}" if total > len(failures) else f"{operation} failed · {detail}"
        if failures and total > 1:
            message += f" · {len(failures)} failed"
        self.last_action.setToolTip(message)
        self.last_action.setText(self.last_action.fontMetrics().elidedText(message, Qt.ElideMiddle, 350))
        if failures:
            box = QMessageBox(self)
            box.setWindowTitle("Firewall rule operation")
            box.setIcon(QMessageBox.Warning)
            box.setText(self.last_result)
            box.setInformativeText(failures[0]["Error"])
            box.setDetailedText("\n".join(f"{r['Label']} ({r['Id']}): {r['Error']}" for r in failures))
            box.exec()
        self.last_result = ""

class FirewallRuleCreator(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Firewall Rule Creator")
        self.resize(1100, 700) 
        self.exe_data: Dict[str, dict] = {}
        
        self.setup_ui()
        self.apply_dark_theme()

    def setup_ui(self):
        self.tabs = QTabWidget()
        self.tabs.setObjectName("mainTabs")
        self.tabs.tabBar().setObjectName("mainTabBar")
        self.tabs.tabBar().setDrawBase(False)
        self.setCentralWidget(self.tabs)
        central_widget = QWidget()
        central_widget.setObjectName("creatorPage")
        self.tabs.addTab(central_widget, "Create Rules")
        self.browser = RulesBrowser(self)
        self.browser.setObjectName("rulesPage")
        self.tabs.addTab(self.browser, "Windows Firewall Rules")
        self.tabs.currentChanged.connect(self.mode_changed)
        self.find_shortcut = QShortcut(QKeySequence.Find, self)
        self.find_shortcut.activated.connect(self.focus_search)
        main_layout = QHBoxLayout(central_widget)
        main_layout.setContentsMargins(20, 20, 20, 20)
        main_layout.setSpacing(20)

        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(15)

        title_label = QLabel("Firewall Rule Creator")
        title_label.setFont(QFont("Segoe UI", 22, QFont.Bold))
        left_layout.addWidget(title_label)

        btn_layout = QHBoxLayout()
        self.btn_add_files = QPushButton("Select Multiple EXEs")
        self.btn_add_folder = QPushButton("Select Folder")
        self.btn_remove_selected = QPushButton("Remove Selected")
        self.btn_clear = QPushButton("Clear List")

        self.btn_add_files.clicked.connect(self.browse_multiple_exes)
        self.btn_add_folder.clicked.connect(self.browse_folder)
        self.btn_remove_selected.clicked.connect(self.remove_selected_exes)
        self.btn_clear.clicked.connect(self.clear_list)

        for btn in [self.btn_add_files, self.btn_add_folder, self.btn_remove_selected, self.btn_clear]:
            btn.setMinimumHeight(35)
            btn_layout.addWidget(btn)
        
        left_layout.addLayout(btn_layout)
        self.exe_search = search_box("Search by rule name or file path…")
        self.exe_search.textChanged.connect(self.filter_exes)
        left_layout.addWidget(self.exe_search)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Select", "Rule Name", "File Path", "Action"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Fixed)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Fixed)
        self.table.setColumnWidth(0, 60)
        self.table.setColumnWidth(1, 220)
        self.table.setColumnWidth(3, 80)
        self.table.setTextElideMode(Qt.ElideMiddle)
        self.table.setWordWrap(False)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)

        left_layout.addWidget(self.table)
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        left_layout.addWidget(self.progress_bar)

        right_panel = QWidget()
        right_panel.setFixedWidth(280)
        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(15)
        settings_label = QLabel("Rule Settings")
        settings_label.setFont(QFont("Segoe UI", 14, QFont.Bold))
        right_layout.addWidget(settings_label)

        action_groupbox = QGroupBox("Action")
        action_layout = QVBoxLayout()
        self.rb_block = QRadioButton("Block Connection")
        self.rb_allow = QRadioButton("Allow Connection")
        self.rb_block.setChecked(True)
        action_layout.addWidget(self.rb_block)
        action_layout.addWidget(self.rb_allow)
        action_groupbox.setLayout(action_layout)
        right_layout.addWidget(action_groupbox)

        dir_groupbox = QGroupBox("Direction")
        dir_layout = QVBoxLayout()
        self.rb_in = QRadioButton("Inbound")
        self.rb_out = QRadioButton("Outbound")
        self.rb_both = QRadioButton("Both (Inbound + Outbound)")
        self.rb_both.setChecked(True)
        dir_layout.addWidget(self.rb_in)
        dir_layout.addWidget(self.rb_out)
        dir_layout.addWidget(self.rb_both)
        dir_groupbox.setLayout(dir_layout)
        right_layout.addWidget(dir_groupbox)

        protocol_box = QGroupBox("Protocol")
        protocol_layout = QHBoxLayout(protocol_box)
        self.create_protocol, self.create_protocol_number = protocol_controls()
        protocol_layout.addWidget(self.create_protocol, 1)
        protocol_layout.addWidget(self.create_protocol_number)
        right_layout.addWidget(protocol_box)

        prof_groupbox = QGroupBox("Network Profiles")
        prof_layout = QVBoxLayout()
        self.cb_domain = QCheckBox("Domain")
        self.cb_private = QCheckBox("Private")
        self.cb_public = QCheckBox("Public")
        self.cb_domain.setChecked(True)
        self.cb_private.setChecked(True)
        self.cb_public.setChecked(True)
        prof_layout.addWidget(self.cb_domain)
        prof_layout.addWidget(self.cb_private)
        prof_layout.addWidget(self.cb_public)
        prof_groupbox.setLayout(prof_layout)
        right_layout.addWidget(prof_groupbox)

        opt_groupbox = QGroupBox("Advanced Options")
        opt_layout = QVBoxLayout()
        self.cb_overwrite = QCheckBox("Overwrite existing rules")
        self.cb_overwrite.setChecked(True)
        opt_layout.addWidget(self.cb_overwrite)
        opt_groupbox.setLayout(opt_layout)
        right_layout.addWidget(opt_groupbox)
        right_layout.addStretch()

        self.btn_create = QPushButton("Create Rules")
        self.btn_create.setMinimumHeight(55)
        self.btn_create.setFont(QFont("Segoe UI", 12, QFont.Bold))
        self.btn_create.setStyleSheet("""
            QPushButton {
                background-color: #52555e; 
                color: white; 
                border-radius: 6px;
            }
            QPushButton:hover {
                background-color: #6a6e7a;
            }
            QPushButton:pressed {
                background-color: #3c3e45;
            }
            QPushButton:disabled {
                background-color: #3b3b3b;
                color: #888888;
            }
        """)
        self.btn_create.clicked.connect(self.create_rules)
        right_layout.addWidget(self.btn_create)

        main_layout.addWidget(left_panel, 1)
        main_layout.addWidget(right_panel, 0)

    def apply_dark_theme(self):
        QApplication.setStyle(QStyleFactory.create("Fusion"))
        dark_palette = QPalette()
        dark_palette.setColor(QPalette.Window, QColor(32, 32, 32))
        dark_palette.setColor(QPalette.WindowText, Qt.white)
        dark_palette.setColor(QPalette.Base, QColor(25, 25, 25))
        dark_palette.setColor(QPalette.AlternateBase, QColor(38, 38, 38))
        dark_palette.setColor(QPalette.ToolTipBase, QColor(50, 50, 50))
        dark_palette.setColor(QPalette.ToolTipText, Qt.white)
        dark_palette.setColor(QPalette.Text, Qt.white)
        dark_palette.setColor(QPalette.Button, QColor(50, 50, 50))
        dark_palette.setColor(QPalette.ButtonText, Qt.white)
        dark_palette.setColor(QPalette.BrightText, Qt.red)
        dark_palette.setColor(QPalette.Highlight, QColor(0, 120, 215))
        dark_palette.setColor(QPalette.HighlightedText, Qt.white)
        QApplication.setPalette(dark_palette)
        self.setStyleSheet("""
            QTabWidget::pane { background: #202020; border: 0; }
            QTabWidget#mainTabs::tab-bar { left: 20px; }
            QTabBar#mainTabBar::tab {
                background: #202020; color: #bcbcbc;
                border: 1px solid transparent; border-radius: 4px;
                margin: 6px 4px 0 0; padding: 5px 12px;
            }
            QTabBar#mainTabBar::tab:!selected:hover {
                background: #272727; color: #eeeeee;
            }
            QTabBar#mainTabBar::tab:selected {
                background: #191919; color: #f2f2f2; border-color: #505050;
            }
            QWidget#creatorPage, QWidget#rulesPage { background-color: #202020; }
            QTableView { gridline-color: #3f3f3f; border: 1px solid #3f3f3f; border-radius: 4px; }
            QGroupBox { border: 1px solid #4f4f4f; border-radius: 5px; margin-top: 1ex; font-weight: bold; }
            QGroupBox::title { subcontrol-origin: margin; subcontrol-position: top left; padding: 0 3px; color: #aaaaaa; }
        """)

    def browse_multiple_exes(self):
        files, _ = QFileDialog.getOpenFileNames(self, "Select EXEs", "", "Executable files (*.exe);;All files (*.*)")
        if files:
            self.update_exe_list(files)

    def browse_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Select Folder")
        if not folder:
            return
        
        self.btn_add_folder.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.progress_bar.setRange(0, 0)

        self.scanner_thread = FolderScannerThread(folder)
        self.scanner_thread.finished_signal.connect(self.on_scan_complete)
        self.scanner_thread.start()

    def on_scan_complete(self, exe_files):
        self.progress_bar.setVisible(False)
        self.btn_add_folder.setEnabled(True)
        if exe_files:
            self.update_exe_list(exe_files)
        else:
            QMessageBox.information(self, "Information", "No EXE files found in the selected folder!")

    def update_exe_list(self, new_exes):
        existing_names = {data["rule_name"] for data in self.exe_data.values()}
        
        for path in new_exes:
            path = str(Path(path).resolve())
            if path not in self.exe_data:
                base_name = Path(path).stem
                rule_name = base_name
                counter = 2
                
                while rule_name in existing_names:
                    rule_name = f"{base_name}_{counter}"
                    counter += 1
                
                self.exe_data[path] = {"selected": True, "rule_name": rule_name, "modified": counter > 2}
                existing_names.add(rule_name)
        
        self.refresh_table()

    def refresh_table(self):
        self.table.setRowCount(0)
        for path, data in self.exe_data.items():
            row = self.table.rowCount()
            self.table.insertRow(row)

            chk_widget = QWidget()
            chk_layout = QHBoxLayout(chk_widget)
            chk_layout.setContentsMargins(0,0,0,0)
            chk_layout.setAlignment(Qt.AlignCenter)
            chk = QCheckBox()
            chk.setChecked(data["selected"])
            chk.toggled.connect(lambda checked, p=path: self.toggle_selection(p, checked))
            chk_layout.addWidget(chk)
            self.table.setCellWidget(row, 0, chk_widget)

            name_input = QLineEdit(data["rule_name"])
            if data["modified"]:
                name_input.setStyleSheet("color: #FFD700; background-color: transparent; border: none;")
            else:
                name_input.setStyleSheet("background-color: transparent; border: none; color: white;")
            name_input.textChanged.connect(lambda text, p=path: self.update_rule_name(p, text))
            name_input.editingFinished.connect(self.filter_exes)
            self.table.setCellWidget(row, 1, name_input)

            path_item = QTableWidgetItem(path)
            path_item.setFlags(path_item.flags() & ~Qt.ItemIsEditable)
            self.table.setItem(row, 2, path_item)

            del_btn = QPushButton("Remove")
            del_btn.setStyleSheet("QPushButton { background-color: #a63f3f; color: white; border-radius: 3px; margin: 2px; } QPushButton:hover { background-color: #a86363; }")
            del_btn.clicked.connect(lambda checked, p=path: self.delete_exe(p))
            self.table.setCellWidget(row, 3, del_btn)

        self.filter_exes()

    def filter_exes(self):
        terms = self.exe_search.text().casefold().split()
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 2)
            if item is None or item.text() not in self.exe_data:
                continue
            path = item.text()
            haystack = (path + " " + self.exe_data[path]["rule_name"]).casefold()
            self.table.setRowHidden(row, not all(term in haystack for term in terms))

    def mode_changed(self, index):
        if index == 1 and not self.browser.loaded:
            self.browser.reload()

    def focus_search(self):
        field = self.exe_search if self.tabs.currentIndex() == 0 else self.browser.search
        field.setFocus()
        field.selectAll()

    def closeEvent(self, event):
        if self.browser.path_worker is not None:
            self.browser.path_worker.requestInterruption()
        threads = [self.browser.worker, self.browser.duplicate_worker, self.browser.path_worker, self.browser.tag_worker, self.browser.date_worker, getattr(self, "scanner_thread", None),
                   getattr(self, "creator_thread", None)]
        if any(thread is not None and thread.isRunning() for thread in threads):
            self.statusBar().showMessage("Please wait for the current operation to finish.", 4000)
            event.ignore()
            return
        self.browser.session.close()
        self.browser.settings.setValue("rules/header-v3", self.browser.table.horizontalHeader().saveState())
        super().closeEvent(event)

    def toggle_selection(self, path, checked):
        self.exe_data[path]["selected"] = checked

    def update_rule_name(self, path, new_name):
        self.exe_data[path]["rule_name"] = new_name

    def delete_exe(self, path):
        if path in self.exe_data:
            del self.exe_data[path]
            self.refresh_table()

    def remove_selected_exes(self):
        selected_rows = set(item.row() for item in self.table.selectedItems())
        
        if not selected_rows:
            return

        paths_to_delete = []
        for row in selected_rows:
            path_item = self.table.item(row, 2)
            if path_item and not self.table.isRowHidden(row):
                paths_to_delete.append(path_item.text())

        for path in paths_to_delete:
            if path in self.exe_data:
                del self.exe_data[path]
        self.refresh_table()

    def clear_list(self):
        self.exe_data.clear()
        self.refresh_table()

    def create_rules(self):
        if not self.exe_data:
            QMessageBox.critical(self, "Error", "Please select at least one EXE file!")
            return

        selected_exes = {p: d for p, d in self.exe_data.items() if d["selected"]}
        if not selected_exes:
            QMessageBox.critical(self, "Error", "No EXEs checked for processing!")
            return

        profiles_list = []
        if self.cb_domain.isChecked(): profiles_list.append("domain")
        if self.cb_private.isChecked(): profiles_list.append("private")
        if self.cb_public.isChecked(): profiles_list.append("public")

        if not profiles_list:
            QMessageBox.critical(self, "Error", "Please select at least one network profile (Domain/Private/Public)!")
            return

        number = self.create_protocol.currentData()
        if number == "custom":
            number = self.create_protocol_number.value()
        protocol = "any" if number == 256 else str(number)
        profiles_str = ",".join(profiles_list)
        action_val = "block" if self.rb_block.isChecked() else "allow"
        
        directions = []
        if self.rb_in.isChecked() or self.rb_both.isChecked(): directions.append("in")
        if self.rb_out.isChecked() or self.rb_both.isChecked(): directions.append("out")

        tasks = []
        for path, data in selected_exes.items():
            name = data["rule_name"].strip()
            if not name:
                continue
            tasks.append({
                "name": name,
                "program": str(Path(path)).replace("/", "\\"),
                "action": action_val,
                "directions": directions,
                "protocol": protocol,
                "profiles": profiles_str
            })

        self.btn_create.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.progress_bar.setRange(0, len(tasks))
        self.progress_bar.setValue(0)

        overwrite = self.cb_overwrite.isChecked()
        self.creator_thread = RuleCreatorThread(tasks, overwrite)
        self.creator_thread.progress_signal.connect(self.update_progress)
        self.creator_thread.log_signal.connect(self.log_error)
        self.creator_thread.finished_signal.connect(self.on_creation_finished)
        self.creator_thread.start()

    def update_progress(self, current, total):
        self.progress_bar.setValue(current)

    def log_error(self, message):
        print(message) 

    def on_creation_finished(self, success_count, total):
        self.progress_bar.setVisible(False)
        self.btn_create.setEnabled(True)
        self.browser.rules_created({task["name"] for task in self.creator_thread.tasks})
        QMessageBox.information(self, "Success", f"Successfully created {success_count} / {total} firewall rules!")

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except:
        return False

def restart_as_admin():
    if is_admin():
        return True
    
    try:
        script = os.path.abspath(sys.argv[0])
        params = ' '.join([f'"{script}"'] + sys.argv[1:])
        
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
        if ret <= 32:
            raise Exception(f"ShellExecute failed with return code {ret}")
    except Exception as e:
        ctypes.windll.user32.MessageBoxW(0, f"Could not request administrator privileges.\n{e}", "Error", 0x10)
        return False
    sys.exit(0)

def main():
    try:
        if not restart_as_admin():
            return
        app = QApplication(sys.argv)
        icon_path = Path(__file__).resolve().with_name("firewall.ico")
        if icon_path.is_file():
            app.setWindowIcon(QIcon(str(icon_path)))
        app.setFont(QFont("Segoe UI", 10))
        window = FirewallRuleCreator()
        window.show()
        sys.exit(app.exec())
    except Exception as e:
        error_msg = traceback.format_exc()
        ctypes.windll.user32.MessageBoxW(0, f"Application crashed:\n{error_msg}", "Critical Error", 0x10)

if __name__ == "__main__":
    main()
