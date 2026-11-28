---
title: "What Windows Opens When You Click"
description: "A mail link opens an app. A double-click opens a file. Follow both decisions through Windows and learn how to inspect an unexpected association without activating it."
date: 2026-11-28
type: "Concept · Windows Internals"
category: "Blue Team"
tags: ["windows", "uri-schemes", "file-associations", "registry"]
---

## The premise

A colleague sends you a support ticket: “Yesterday these files opened in our viewer. Today Windows asks me to pick an app.” You have one of the files, but opening it would change the very evidence you want to examine. Where do you start?

Consider two ways a fictional support app might receive the same case. A link, `casebook:417`, asks Windows for the app that handles the **casebook URI scheme**. A file, `417.casebook`, asks Explorer for the app associated with the **.casebook extension**. The names look related because the developer chose them. Windows resolves them independently. Changing one association can leave the other working perfectly.

## Part One · Where a link goes

In `mailto:help@example.org`, the colon marks the end of the scheme. The familiar email link is a useful example because it works without a double slash. On Windows, a caller can ask the system to pass that URI to the user's default mail app. A browser may first display an external-app prompt, depending on the browser and its settings.

There are two separate decisions here. Windows selects a recipient. The recipient then interprets the URI. For our fictional app, opening case 417 should still require the signed-in user to have access to that case. Anyone who knows the scheme can construct a link. Its name supplies neither an identity nor an authorization decision.

**To inspect a real machine:** open **Settings → Apps → Default apps** and look up the link type. Record the account and the selected app. A browser prompt naming an application is useful evidence of a proposed handoff. To establish that the app actually started, check process telemetry from the same time.

[Watch my video on Windows protocol handlers](https://youtu.be/vwpeJScSdQQ)

## Part Two · What a filename tells Explorer

Suppose you rename a copy of `notes.txt` to `notes.casebook`. Its contents still consist of exactly the same bytes. What changed is the suffix Explorer can use when looking up an action for a double-click. A custom extension lets an application claim a document format of its own.

In the classic Windows Shell model, an extension can refer to a **ProgID**, a named registration that describes actions such as **open**. A file type can also carry a MIME label in the Registry. That label describes the type. It cannot turn text into a program or establish that a file really contains what its name suggests.

Here is a read-only check for a case where you have both the original and a renamed copy. Substitute their actual paths:

```powershell
Get-FileHash -LiteralPath '.\notes.txt', '.\notes.casebook' -Algorithm SHA256 |
    Select-Object Path, Hash
```

Matching hashes give you a concrete finding: the two files contain the same bytes. You can now investigate the association separately. A hash match says nothing about whether those bytes are safe to open.

[Watch my video on custom file extensions](https://youtu.be/OM_6vzGlr3U)

## Part Three · Inspect the affected user's view

Windows exposes class registrations through a merged view called `HKEY_CLASSES_ROOT`. When two accounts on one machine behave differently, start in the affected account. Inspecting the machine-wide registration alone can miss a user-specific entry. Conversely, a registration shows that a handler is available. Check **Default apps** to see what the user has selected.

The following PowerShell example reads the conventional registration for `.txt` from three locations. Change the extension to the one in your ticket. It reports missing keys separately from present keys that have no default value.

```powershell
$extension = '.txt'
$locations = [ordered]@{
    User    = "HKCU:\Software\Classes\$extension"
    Machine = "HKLM:\Software\Classes\$extension"
    Merged  = "Registry::HKEY_CLASSES_ROOT\$extension"
}

foreach ($scope in $locations.Keys) {
    $path = $locations[$scope]
    $present = Test-Path -LiteralPath $path -ErrorAction Stop
    $value = if ($present) {
        (Get-Item -LiteralPath $path -ErrorAction Stop).GetValue('')
    }
    [pscustomobject]@{ Scope = $scope; Present = $present; DefaultValue = $value }
}
```

**How to read the result:** if only the machine and merged rows contain a value, you have evidence of a machine registration visible in this account. If the user row also contains a value, compare all three and record the actual selection in Settings. A blank default value leaves the question open. Modern application registration and user defaults can require more context than this classic lookup provides.

## Part Four · Investigate the unexpected handoff

| What you observe | What to check next |
| --- | --- |
| A link asks to open an unfamiliar app | Record the exact scheme, the displayed app and the user's default for that link type. Check whether a recent installation explains the registration. |
| One employee sees a different app for the same extension | Compare their default with that of a second account on the same Windows build. Record per-user and machine registrations separately. |
| A file has an archive icon but its origin is unclear | Preserve the file, calculate its hash and inspect its format with a trusted static analysis tool. An icon is a property of the presentation. |
| A registry change and an app launch appear close together | Correlate timestamps, account, process path and originating application. Timing alone leaves the causal link unproven. |

## Takeaway

In the support ticket, the most revealing comparison might be the simplest: the same file hash on two accounts, with different apps selected for its extension. That gives you a specific configuration difference to investigate. For a link, start with the scheme instead. In both cases, keep three facts separate in your notes: what the user clicked, which app Windows was configured to open, and what actually ran.

## Technical references

- [Microsoft Learn — Launch the default Windows app for a URI](https://learn.microsoft.com/en-us/windows/apps/develop/launch/launch-default-app)
- [Microsoft Learn — File types and Shell verbs](https://learn.microsoft.com/en-us/windows/win32/shell/fa-file-types)
- [Microsoft Learn — Programmatic identifiers](https://learn.microsoft.com/en-us/windows/win32/shell/fa-progids)
- [Microsoft Learn — Merged view of HKEY_CLASSES_ROOT](https://learn.microsoft.com/en-us/windows/win32/sysinfo/merged-view-of-hkey-classes-root)
