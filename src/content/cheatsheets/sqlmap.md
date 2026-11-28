---
title: "sqlmap Cheat Sheet"
description: "Read a sqlmap report, distinguish fresh observations from resumed results, trace a finding to its SQL query, and verify the fix."
category: "Web Security"
tools: [sqlmap, SQLite]
updated: 2026-11-28
tags: [sql-injection, triage, code-review, remediation]
---

## Look up the installed version

Run these locally when reviewing a report. Record the version used to produce the report separately from the version on your workstation.

```bash
sqlmap --version
sqlmap -h
sqlmap -hh
```

From a source checkout, use `python3 sqlmap.py` in place of `sqlmap`. Use the short help for a quick lookup. The extended help describes the full option set. To locate the entries related to saved evidence:

```bash
sqlmap -hh | grep -Ei 'session|traffic|output|HAR'
```

## Decode the result block

| Field | What to record |
| --- | --- |
| Parameter / location | Preserve the input name, HTTP method and location. A cookie and a query-string field can share a name. |
| Type | The evidence family sqlmap reports. Record each reported family separately. |
| Title | The specific test label. Keep it alongside the tool version. |
| Payload | May contain original request values. Keep raw evidence restricted and redact the public excerpt. |
| Back-end DBMS | Record the fingerprint as sqlmap's inference. Check it against the deployed service configuration. |
| Resumed result | Locate the original observation and its timestamp before attributing it to the current release. |

## Interpret the technique label

| Label | Evidence to review |
| --- | --- |
| Boolean-based blind | Paired responses differ in content. Check whether login state, rotating content or pagination explains the difference. |
| Time-based blind | A response delay is the signal. Compare it with normal latency, database wait events and retries from the same interval. |
| Error-based | Inspect the database-derived information sqlmap identified. A generic HTTP 500 alone establishes only a server error. |
| UNION query-based | Look for the reported result in the recorded response and establish which handler generated it. |
| Stacked queries | Check the driver configuration and database audit trail before reporting that any secondary statement ran. |
| Inline queries | Trace the reported expression to the affected query and response. Document only the effect supported by evidence. |

## Read an existing evidence bundle

- **Session database.** sqlmap can reuse saved information across runs. Match the original timestamp, deployment revision, account role and route before treating a result as current.
- **Console log.** Separate heuristic warnings from the final parameter summary. Capture the excerpt around the finding, including any warning about unstable responses.
- **HTTP traffic log or HAR, if captured.** Match request and response by timestamp or request ID. Check status, redirects and response type. Redact cookies, authorization headers and personal data before sharing.
- **Application and database logs.** Follow the same request into the handler and database call. If a login redirect or cached response ended the request early, record the gap in coverage.

## Trace the finding to code

Start at the route and follow the named input through normalization, validation, the query builder and the database driver. Inspect raw SQL fragments inside ORM calls and dynamic SQL inside stored procedures. Record the file, function and revision where input reaches the statement.

**Example.** A report flags a search form's `name` field. The request ID points to a customer lookup. Review how the handler passes that name into the database call. If the handler binds it as a value, inspect other branches reached by the same field before closing the finding.

## Bind values and constrain identifiers

This Python example uses SQLite's `?` placeholder. The two allowed sort columns belong to the application. An unknown sort key is rejected before the database call.

```python
def find_customers(connection, name, sort_key):
    columns = {"name": "display_name", "recent": "created_at"}
    if sort_key not in columns:
        raise ValueError("Unsupported sort order")

    column = columns[sort_key]
    return connection.execute(
        f"SELECT id FROM customers WHERE display_name = ? ORDER BY {column}",
        (name,),
    ).fetchall()
```

Use the placeholder syntax supported by your driver. Bind values throughout every query branch. Keep queries scoped to the caller's authorized records and grant the application account only the database permissions it needs.

## Verify the fix

| Regression case | Expected result |
| --- | --- |
| Known customer named `O'Brien` | The lookup returns the matching fixture and handles the apostrophe as ordinary data. |
| Unknown name | The result is empty. Other customer rows stay out of the response. |
| Allowed sort keys | Both choices select their intended order. Use several matching fixtures with different creation dates to verify ordering. |
| Unexpected sort key | Validation rejects the request before the query executes. |
| Access through another role or tenant | Existing access boundaries still hold for each supported route. |

A passing punctuation test is one piece of evidence. Verify the parameter binding in code and tie the test results to the revision actually deployed.

## Handoff template

```text
Release / commit:
Tool version and observation time:
Route, method, input location and role:
Technique reported and evidence reference:
Fresh or resumed observation:
Handler and database call:
Observed impact:
Unverified assumptions:
Fix commit, regression tests and deployed revision:
```

## References

- [sqlmap usage manual](https://github.com/sqlmapproject/sqlmap/wiki/Usage)
- [sqlmap FAQ](https://github.com/sqlmapproject/sqlmap/wiki/FAQ)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
