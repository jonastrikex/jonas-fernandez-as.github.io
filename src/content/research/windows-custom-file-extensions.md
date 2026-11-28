---
title: "Windows File Associations — What a Custom Extension Really Changes"
description: "Build a real archive with a made-up suffix and a fake archive with a familiar one. Follow the evidence from file bytes to Explorer, ProgIDs, user defaults and the application that reads the document."
date: 2026-11-28
type: "Deep Dive · Windows Internals"
category: "Blue Team"
difficulty: "Intermediate"
video: "https://youtu.be/OM_6vzGlr3U"
tags: [windows-internals, file-associations, progid, explorer, file-formats, powershell]
---

## The premise

Two files arrive in a support queue. One is called `case.zip` and the other `case.casepack`. The first has a familiar archive icon. Explorer offers to find an app for the second. Which one contains an archive?

Neither the names nor the icons settle the question. The interesting part is that Explorer can be behaving correctly in both cases. Its job when you double-click includes choosing an application for an action. The chosen application's job includes deciding whether it can read the bytes it receives. Those decisions can disagree.

We can make that disagreement observable using three harmless files we create ourselves. By the end of the experiment you will have a filename, a hash, a parser result and an association lookup for each case. Each answers a question that the other three leave open.

## Part One — Separate the filename, the format and the default action

Start with a plain text file containing a single sentence. Rename a copy from `.txt` to `.zip`. The filesystem now exposes a different name. The bytes still encode the same sentence. Explorer may give the copy an archive icon and offer an archive-related action. An archive reader trying to locate its directory of members will encounter plain text and ordinarily reject it.

Now reverse the experiment. Take a valid ZIP archive and give a copy a previously unused suffix. A program that selects a parser solely by suffix might decline to try. Another program, explicitly asked to read it as an archive, can still locate the member directory and list the contents. This is why “Windows couldn't open it” is an incomplete observation. Did Explorer have no handler, did the handler refuse the suffix, or did its parser reject the data? Those are three different failure points.

A fourth concept often enters the discussion: **MIME type**. An application registration can describe a content type, and an HTTP response can carry a content-type header. Each is a claim made by a particular source in a particular context. Neither is a transformation of the bytes on disk. Changing a label on a text file does not build an executable image any more than writing `.zip` after a name builds a central directory.

## Part Two — Build three fixtures with known provenance

Run the following in a single Windows PowerShell session. It creates a fresh folder under your temporary directory, writes one text document and makes three specimens. The GUID keeps repeated runs separate. The exercise leaves system associations alone.

```powershell
$root = Join-Path ([IO.Path]::GetTempPath()) ("casepack-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null

$note = Join-Path $root 'case-note.txt'
$zip = Join-Path $root 'original.zip'
$custom = Join-Path $root 'same-bytes.casepack'
$impostor = Join-Path $root 'plain-text.zip'

Set-Content -LiteralPath $note -Value 'Case 417: sample for file identification.'
Compress-Archive -LiteralPath $note -DestinationPath $zip -ErrorAction Stop
Copy-Item -LiteralPath $zip -Destination $custom -ErrorAction Stop
Copy-Item -LiteralPath $note -Destination $impostor -ErrorAction Stop

Get-ChildItem -LiteralPath $root |
    Select-Object Name, Extension, Length
```

Before running the next block, predict which pair shares a size and which pair shares a hash. There are four directory entries because the source note remains alongside the three specimens. The copy operations establish two pairs of equal content. The compression operation creates a different representation containing the note as an archive member.

```powershell
Get-FileHash -LiteralPath @($note, $zip, $custom, $impostor) -Algorithm SHA256 |
    Select-Object @{Name='File'; Expression={Split-Path $_.Path -Leaf}}, Hash
```

Expect `original.zip` and `same-bytes.casepack` to match. Expect `case-note.txt` and `plain-text.zip` to match. Your actual hash values can differ from another reader's because of file encoding, the archive's metadata and how it was created. The meaningful comparison is between the pairs within *your* run. Equal length alone would have been weak evidence; the matching SHA-256 digests and the known copy operations give a strong basis for treating each pair as byte-identical here.

Imagine receiving only the custom file in a real ticket. A hash gives you a stable identifier to compare with another copy or a trusted publisher's digest. Without such a reference it cannot tell you what application produced the file, whether the user opened it, or whether its contents are benign. Our experiment works because we know how each specimen came into existence.

## Part Three — Ask an archive parser directly

How do we determine which file has archive structure without asking Explorer to open it? Use a parser for the specific format hypothesis. The following code uses the .NET ZIP reader to list the member names of **the fixtures created above**. It does not extract members. The inner `finally` closes each opened archive so the files do not remain locked by the PowerShell process.

```powershell
Add-Type -AssemblyName System.IO.Compression.FileSystem

foreach ($file in @($zip, $custom, $impostor)) {
    try {
        $archive = [IO.Compression.ZipFile]::OpenRead($file)
        try {
            [pscustomobject]@{
                Name    = Split-Path $file -Leaf
                Result  = 'ZIP directory readable'
                Members = $archive.Entries.FullName -join ', '
            }
        } finally {
            $archive.Dispose()
        }
    } catch {
        [pscustomobject]@{
            Name    = Split-Path $file -Leaf
            Result  = 'Open failed'
            Members = $_.Exception.GetBaseException().Message
        }
    }
}
```

| Specimen | Expected observation | Explanation |
| --- | --- | --- |
| `original.zip` | Directory readable; contains `case-note.txt` | The compressor created a ZIP directory and its member |
| `same-bytes.casepack` | Same member as the original | The reader received a path and parsed the copied ZIP bytes |
| `plain-text.zip` | Reader reports an error | A sentence of plain text lacks the archive structure expected by the reader |

Keep the exception text. “Access denied,” “file missing,” and “invalid archive” all enter the catch block, but only the last one directly concerns the format hypothesis. In a report, include the reason returned by the parser. Also be precise about success: listing the central directory does not verify the contents or integrity of every member. It certainly does not determine whether opening a contained document is appropriate.

There is a practical reason to prefer this exercise to memorizing a list of magic bytes. A byte prefix is cheap to examine and useful for triage. A parser tests a more specific structural claim. An archive can also double as an application document format, so a successful ZIP read still leaves the application-level format open. Looking at member names is a sensible next step when you need to distinguish a generic archive from a structured document package.

## Part Four — Follow Explorer from an extension to an action

Explorer starts with a different question: what action is available for this file in this user's session? In the classic Windows Shell model, an extension registration can refer to a **programmatic identifier**, or ProgID. A ProgID describes a class of items and can provide a friendly description, an icon and actions called **verbs**. The common `open` verb describes an action; a different verb, such as `print`, can have a different implementation for the same class.

This separation lets a program advertise support for a document type without becoming every user's default. It also explains why a changed icon and a changed application sometimes arrive together after an installation: both can be presentation or association changes while the documents remain byte-for-byte identical.

Inspect the classic merged registration for the familiar suffix and the custom fixture. The code performs lookups only. It handles an absent extension key separately from an existing key with no default value.

```powershell
foreach ($ext in @('.zip', '.casepack')) {
    $path = "Registry::HKEY_CLASSES_ROOT\$ext"
    $present = Test-Path -LiteralPath $path -ErrorAction Stop
    $key = if ($present) { Get-Item -LiteralPath $path -ErrorAction Stop }
    [pscustomobject]@{
        Extension       = $ext
        Registration    = $present
        ClassicProgID   = if ($key) { $key.GetValue('') }
        DeclaredContent = if ($key) { $key.GetValue('Content Type') }
    }
}
```

If the `.zip` row has a ProgID, use that actual value in the next lookup. The PowerShell below reads it from the previous location again so you do not have to guess a version-specific identifier. It lists classic verbs if that class exposes them.

```powershell
$zipClass = Get-Item -LiteralPath 'Registry::HKEY_CLASSES_ROOT\.zip' -ErrorAction SilentlyContinue
if ($zipClass -and ($id = $zipClass.GetValue(''))) {
    $verbs = "Registry::HKEY_CLASSES_ROOT\$id\shell"
    if (Test-Path -LiteralPath $verbs) {
        Get-ChildItem -LiteralPath $verbs | Select-Object -ExpandProperty PSChildName
    } else {
        "No classic shell verbs at $verbs"
    }
} else {
    'No classic default ProgID in this extension key.'
}
```

Now open **Settings → Apps → Default apps** and search for `.zip`. Record the application displayed for this user. The classic key and the user-facing default can tell different parts of the story. Packaged apps, user-selected defaults and other Shell registration mechanisms make it unsafe to treat a single classic subkey as the universal launch prescription. If your machine has a custom application already associated with `.casepack`, record that result too. It changes the Explorer side of the experiment; it does not change what the ZIP parser read.

## Part Five — The security case behind a custom suffix

Consider the difference between two findings an analyst might report. “An attachment was named like a document” describes a naming choice. “The affected account had a handler that interpreted files of that type as instructions” describes an execution-relevant configuration. To explain an incident, a report needs to establish the second finding independently of the first. A custom suffix can also have entirely ordinary uses, including project bundles, exported reports and application preferences.

Suppose the mail gateway classified a file by extension, a static inspection service recognized an archive, and Explorer offered a third-party viewer. The three observations can all be accurate descriptions of their respective systems. Ask each system what it measured. Did the gateway apply a policy to the supplied filename? Did the inspection service parse a container? Which application was registered at the endpoint at the time? Writing “the attachment changed type in transit” jumps over every one of these questions. Check hashes from the different stages if you need to establish whether the transmitted content changed.

A machine-wide association also tells you little about another user's effective choice. HKCR combines information from `HKLM\Software\Classes` and `HKCU\Software\Classes`. If two employees get different behavior for a byte-identical document, compare those sources and **Default apps** in the affected accounts. Use a known benign fixture when observing behavior. There is no need to double-click a suspicious attachment to establish which defaults are configured.

## Part Six — Work through an ambiguous incident

Picture a team that distributes case exports for an internal viewer. One employee says yesterday's export opened; today's has a blank icon. A second employee can still open their copy. There are at least three plausible explanations: the exports differ, the first user's association changed, or both files reach the same viewer and that viewer rejects one of them. Each explanation suggests a different test.

**First, compare the actual files.** Collect filenames with extensions visible, sizes and SHA-256 values from both machines. If the hashes differ, establish whether you are comparing the same export or two independently generated exports. Different archive metadata can change a digest even when the meaningful document inside is the same. If the hashes match, prioritize differences in selection, application version and access conditions.

**Second, test the format hypothesis.** Have an appropriate analysis environment inspect the known document format. For our generated fixtures the ZIP reader was enough to distinguish plain text from a container. For a real case export you would also need the viewer's format specification or a known-good reference package. A readable archive missing a required manifest is a plausible application-level failure. Reassigning the default viewer would not repair its contents.

**Third, establish what opened.** For a known benign export, record the app identified under Default apps, the version or package identity of the viewer, and whether it was already running. If you have endpoint telemetry, correlate a launch or file-open observation with the user's timestamp. A running viewer process is weak evidence on its own; it may have been started earlier for a different document. If you can only establish configuration, describe the configured action and leave actual execution unresolved.

**Finally, choose the fix that matches the failure.** A damaged export goes back to the producing application. A missing viewer calls for verifying the intended software installation. An unintended user selection can be corrected through Default apps after documenting it. Rewriting class registrations before you know which case you have can destroy useful evidence and still leave the document unreadable.

## Takeaway

You now have a counterexample you can reproduce: the archive with the unfamiliar extension is readable, and the text file with the familiar extension fails the ZIP parser. The hash pairs explain why. The association lookup explains how Explorer can still offer a perfectly plausible action for the misleading name. In an investigation, record the content, the configured action and the observed behavior independently. Each answers a question the others cannot.

For the case where Windows starts with a link instead of a filename, see [Windows Protocol Handlers — Following a Link from the Browser to a Local App](/research/windows-protocol-handlers-file-associations).

## Technical references

- [Microsoft Learn — File types](https://learn.microsoft.com/en-us/windows/win32/shell/fa-file-types)
- [Microsoft Learn — Programmatic identifiers](https://learn.microsoft.com/en-us/windows/win32/shell/fa-progids)
- [Microsoft Learn — Merged view of HKEY_CLASSES_ROOT](https://learn.microsoft.com/en-us/windows/win32/sysinfo/merged-view-of-hkey-classes-root)
- [Microsoft Learn — ZipFile.OpenRead](https://learn.microsoft.com/en-us/dotnet/api/system.io.compression.zipfile.openread)
