---
title: "Windows Protocol Handlers — Following a Link from the Browser to a Local App"
description: "Trace a URI through the browser, Windows and its receiving application. Then use PowerShell and Process Monitor to distinguish a registered handler, a proposed launch and an action that actually took place."
date: 2026-11-28
type: "Deep Dive · Windows Internals"
category: "Blue Team"
difficulty: "Intermediate"
video: "https://youtu.be/vwpeJScSdQQ"
tags: [windows-internals, uri, protocol-handlers, registry, process-monitor]
---

## The premise

Click an email address on a website and a compose window may appear on your desktop. The page supplied the address. Windows helped choose the application. The mail client decided what to do with the address. Even in this familiar interaction, three components make decisions that matter to an investigation.

Now consider an incident ticket: “A document asked me to open another app. I clicked Cancel. Did anything run?” An inventory of installed protocol handlers cannot answer that question. Neither can a screenshot of the prompt. To answer it, we need to know how far the request travelled and which component can supply evidence at each step.

This article follows a benign mail link and a local Windows Settings link. You can inspect the URI, look up a registration, and capture an activation using software already associated on your machine. The same method lets you reason about an unfamiliar scheme while leaving the original link unopened.

## Part One — Read the URI before reasoning about Windows

In `mailto:analyst@example.invalid?subject=Case%20417`, the first colon ends the scheme name. The scheme is `mailto`. The remainder has meaning under the rules for mail links: it identifies a recipient and supplies a proposed subject. The percent-encoded space is an encoding detail. Opening a compose window and sending a message are separate actions.

Compare that with `ms-settings:display`. Here the receiving application interprets `display` as a destination within Settings. Neither example needs two slashes. Conversely, two slashes in a custom link do not establish that a browser will connect to a web server. You first need to know what component handles the scheme.

Try parsing the examples in PowerShell. This asks .NET to interpret strings locally. It does not ask Windows to activate them.

```powershell
$examples = @(
    'mailto:analyst@example.invalid?subject=Case%20417',
    'ms-settings:display',
    'https://example.invalid/cases/417?view=summary'
)

foreach ($text in $examples) {
    $uri = [uri]$text
    [pscustomobject]@{
        Input  = $uri.OriginalString
        Scheme = $uri.Scheme
        Query  = $uri.Query
    }
}
```

Read the three scheme names from the result. The shape of the string already narrows the questions you need to ask. For HTTPS you might look for browser navigation and a network request. For Settings, a completely successful handoff can be local. For a mail link, the application that owns composition may be a desktop client or a webmail integration. Looking only at DNS logs would leave at least two of those stories incomplete.

When recording an unfamiliar link, preserve its original spelling in restricted evidence and use a redacted display copy in the ticket. URI query strings can contain user identifiers or tokens. Reconstructing a link from a screenshot loses information: the displayed label can differ from the actual destination, and a browser can display a more readable form than the original string.

## Part Two — Follow the handoff one decision at a time

**The caller.** A browser, document reader or desktop application encounters the URI. Its own policy and the user's settings influence whether it offers to hand the URI outside the application. A browser can also handle some schemes internally. A screenshot of a confirmation dialog tells you which interaction the user saw and when. By itself it leaves the outcome open.

**The operating system.** When an application requests Windows URI activation, Windows resolves the scheme in the context of the current user. Some schemes have a system-defined destination. Others have multiple eligible handlers and a user-selected default. A registered application may be available on two machines while the selected mail application differs between the users. Record both the machine and the interactive account when comparing results.

**The receiving application.** The recipient gets activation data and interprets it according to its own rules. One application might open a new window. Another might send the request to an instance that is already running. This matters for process trees: the interaction can succeed even when a second copy of the application never starts. Conversely, seeing the application start does not establish which object the user accessed after launch.

These distinctions explain the security interest in bringing a custom handler onto a machine. A previously uninteresting string gains a local recipient if a suitable handler becomes available. Registration and use can happen at different times. An incident therefore has two timelines: how the association arrived, and what happened when a particular link was activated. Finding an entry today does not date either event.

## Part Three — Read the registration in the right account

For classic desktop software, Windows exposes class information through `HKEY_CLASSES_ROOT` (HKCR). This is a merged view that draws from per-user and machine-wide registrations. Think of it as a way to ask “what class information is visible here?” To investigate where an entry came from, inspect the two backing locations separately. When inspecting someone else's computer, remember that HKCU refers to the account running your shell.

The example below reads the classic `mailto` registration. It reports an absent key separately from a present key with an empty marker value. That distinction is easy to lose by looking only at the value returned for a missing property.

```powershell
$scheme = 'mailto'
$paths = [ordered]@{
    User    = "HKCU:\Software\Classes\$scheme"
    Machine = "HKLM:\Software\Classes\$scheme"
    Merged  = "Registry::HKEY_CLASSES_ROOT\$scheme"
}

foreach ($scope in $paths.Keys) {
    $path = $paths[$scope]
    $present = Test-Path -LiteralPath $path -ErrorAction Stop
    $key = if ($present) { Get-Item -LiteralPath $path -ErrorAction Stop }
    [pscustomobject]@{
        Scope       = $scope
        Present     = $present
        Description = if ($key) { $key.GetValue('') }
        UrlMarker   = if ($key) { $key.GetValueNames() -contains 'URL Protocol' }
    }
}
```

For a classic scheme, `URL Protocol` can be present with an empty string as its data. Its presence is the observation worth recording. A readable description is just a label supplied by the registration. It tells you little about the provenance of the installed program. A missing row also has a narrow meaning: that particular classic location did not contain the key in this account. Packaged applications can declare protocol activation in their manifest. A registry-only inventory built around one legacy pattern can miss part of the picture.

Next, open **Settings → Apps → Default apps** and look up the `MAILTO` link type. Record what Windows displays for the current account. If you encountered the original link in a browser, inspect the browser's own mail-handler preference as well. The classic description, Windows' chosen application, and the browser's choice answer different questions. A disagreement is a lead, particularly if a desktop mail app opens from one caller while webmail opens from another.

## Part Four — Capture a known activation with Process Monitor

Use a Windows test desktop and the built-in `ms-settings:display` URI. It opens the Display page without changing a display setting. This exercise uses an expected, known destination so you can observe activation separately from any unknown link in an incident. Process Monitor may request elevation for capture. Perform the activation from the ordinary interactive session whose behavior you want to study.

1. Open Process Monitor, stop capture and clear the existing display. Note the local time and whether Settings is already open. Keep the initial capture broad. Filtering to a guessed browser parent or a specific Registry path at this stage can hide the event you are trying to explain.
2. Start capture. Press **Win + R**, enter `ms-settings:display`, and press Enter. Once you can identify the visible result, stop capture. Record the page you actually saw.
3. Use **Tools → Process Tree** and the event timestamps to locate processes active around the handoff. Inspect process creation events and image paths. Preserve the original capture before narrowing the display. If you see an intermediary process, record its identity rather than silently collapsing the tree.
4. Repeat the same activation with Settings already open. Compare the visible result, any process start events, and the duration of each capture. A useful observation can be as small as “the page appeared in an existing window, and I saw no additional Settings process start during the second interval.”

A blank process-creation result merits a second look at the filter, capture interval and existing application state. Process Monitor records system activity; it does not promise a unique event for every application-level navigation. Your observation of the displayed page supplies an additional piece of evidence. Since this trial started from Run, it also leaves browser confirmation behavior untested. State the caller explicitly in your notes.

| Evidence from the exercise | Conclusion it supports | Question still open |
| --- | --- | --- |
| The Display page appeared after the known URI was entered | The requested destination became visible in this session | Whether another caller would prompt first |
| A process started in the recorded interval | That image started at that time under the recorded account | Which activation it handled if the evidence has no URI or other correlation |
| A second activation reused the visible window | An existing instance could service this interaction | The internal messaging mechanism used by that app |
| A classic Registry description was present | A registration was visible at capture time | Who created it and whether it was selected for the original link |

## Part Five — What an application receiving a URI must verify

Imagine a support application that accepts `casebook:417` to open a numbered case. It already has a logged-in user. The request arrives from outside the application, carrying a case identifier chosen by the caller. The key design question is whether the recipient treats that identifier as a navigation request or as proof of access.

A sound implementation parses the identifier with the same rules used in its ordinary interface, loads the current user's identity, and asks its normal authorization layer whether that person can read case 417. Someone who lacks access should receive the same result they would get by entering the case number inside the application. Authorization belongs at the service boundary too: a second client might call the service directly.

Here is a compact review matrix for the application's own tests. Each row changes one condition, making failures easier to attribute.

| Fixture | Expected application behavior |
| --- | --- |
| Signed-in employee and a case assigned to that employee | Show the requested case through the normal read path |
| Same employee and a case restricted to another team | Apply the normal access decision and reveal no private case details |
| Valid case identifier with an expired login | Authenticate first, then recheck access before showing the case |
| Unknown action or malformed identifier | Reject it without opening a case or modifying application state |
| Valid request repeated while the app is open | Apply the same validation and access checks to the second activation |

The final row is easy to overlook. Some applications implement initial process startup and subsequent activations through different code paths. A test that launches an app from a cold start exercises only one of them. Good review follows both paths until they meet the same parser and authorization logic.

## Part Six — Write the incident conclusion the evidence supports

Return to the user who clicked Cancel. Suppose the only artifacts are a screenshot of an external-app prompt and an inventory showing that the named application is installed. A useful case note would say: “The document offered a link with this scheme. The user reports cancelling. The named application is installed. We have no observation of activation during the recorded interval.” That makes the unresolved question explicit and gives the next analyst something precise to check.

If application logs later show the requested item opened under that user's session at the matching time, the conclusion changes. If endpoint telemetry also records an installation before the incident, you can investigate who introduced the handler as a separate question. Compare the program path, installer history and expected deployment against a known-good installation. Similar branding or a familiar scheme name cannot establish publisher identity.

## Takeaway

A protocol handler gives a URI a recipient. To explain a particular click, identify the caller, the scheme, the user's selection and evidence from the receiving app. The most informative result in the lab may be the second run: the same page can open again while the process tree barely changes. That is why “we saw a prompt,” “an app started,” and “the app performed an action” belong on separate lines of an incident timeline.

For the related case where Explorer starts with a filename, see [Windows File Associations — What a Custom Extension Really Changes](/research/windows-custom-file-extensions).

## Technical references

- [Microsoft Learn — Launch the default Windows app for a URI](https://learn.microsoft.com/en-us/windows/apps/develop/launch/launch-default-app)
- [Microsoft Learn — Handle URI activation](https://learn.microsoft.com/en-us/windows/apps/develop/launch/handle-uri-activation)
- [Microsoft Learn — Merged view of HKEY_CLASSES_ROOT](https://learn.microsoft.com/en-us/windows/win32/sysinfo/merged-view-of-hkey-classes-root)
- [Sysinternals — Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
