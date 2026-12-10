# AI Agent and Workflow Testing Report

## 1. Project Overview

The Conversational SIEM Assistant is a local security-investigation application built with n8n, Elasticsearch, a Python login gateway, and a browser chat interface. A user asks a question in plain language, and the n8n AI agent selects an investigation tool to query the `siem_logs` Elasticsearch index.

The synthetic environment contains 420 log events in `data/logs (1).csv`. The README states that 117 events are failed logins. The data is intentionally designed to include normal activity, one brute-force/possible-compromise scenario, one password-spraying scenario, and low-volume external-IP noise.

## 2. AI Agent Workflow Overview

The agent workflow is `workflows/elasticsearch/Conversational SIEM Agent.json`. Its main flow is:

1. The public chat trigger receives an analyst question.
2. The `AI Agent` node sends the question to the configured Google Gemini chat model.
3. `Simple Memory` provides recent conversation context.
4. The agent reads the embedded system prompt and decides which n8n tool workflow to call.
5. The selected tool queries Elasticsearch and returns structured counts or events.
6. The agent produces a plain-language answer or a Markdown incident report.

The workflow connects the following nodes to the `AI Agent` as tools:

| Tool | Workflow connected in the agent JSON | Purpose |
|---|---|---|
| `search_events` | `search_events (Elasticsearch)` | Search and filter events by event type, user, host, source IP, or time range |
| `top_source_ips` | `top_source_ips (Elasticsearch)` | Rank source IPs by event count, with optional failed-login-only filtering |
| `failures_per_user` | `failures_per_user (Elasticsearch)` | Count failed logins for each user |
| `detect_bruteforce` | `detect_bruteforce (Elasticsearch)` | Detect concentrated failures and a possible following successful login |

The workflow exports also use an Elasticsearch `HTTP Request` node and a JavaScript aggregation/filtering node. The tool workflows execute a search against `http://elasticsearch:9200/siem_logs/_search`.

## 3. Synthetic Dataset

### Actual data files

- Synthetic event data: `data/logs (1).csv`
- Alternate JSON copy: `data/logs.json`
- Ground truth: `data/ground_truth.json`
- Generator: `data/generate_logs.py`
- Elasticsearch import script: `data/import_logs.py`

### Dataset columns

The CSV has seven columns:

1. `timestamp`
2. `host`
3. `user`
4. `src_ip`
5. `event_type`
6. `status`
7. `message`

The available event types are `authentication_failed`, `authentication_success`, `file_access`, and `sudo_command`.

### Ground-truth information

`data/ground_truth.json` identifies:

- 420 total events
- 117 total failed logins
- Top failed-login IPs, led by `185.220.101.45` with 60 failures
- `185.220.101.45` as the brute-force IP
- `203.0.113.77` as the password-spraying IP
- A possible compromise for `admin` on `web-server-01` from `185.220.101.45`
- Successful login time of `2026-03-10T11:17:20Z`
- 62 failed logins for `admin`
- 30 failed logins on `db-server-01`

The ground truth is derived by `data/generate_logs.py` from the synthetic events, so it can be used as an expected-answer reference. It is not proof that the live n8n workflow or Elasticsearch index is configured and working.

## 4. System Prompt Comparison

The external prompt is `prompts/agent_system_prompt.md`. The embedded prompt is the `systemMessage` in the `AI Agent` node of `workflows/elasticsearch/Conversational SIEM Agent.json`. They are not identical.

| Area | External prompt (`prompts/agent_system_prompt.md`) | Embedded workflow prompt |
|---|---|---|
| Tool use | Always call a tool before answering event questions | Always call at least one tool before answering event, IP, user, host, count, or time questions |
| No-result rule | Say “No matching events were found.” | Say “No matching events were found.” and, for possible missing data, retry with fewer filters or search failed-login events |
| Evidence and assessment | Keeps Evidence and Assessment separate | Keeps Evidence and Assessment separate |
| Dataset assumptions | Does not contain a repeated list of dataset-specific UTC/date rules | States that logs are UTC, all events are on `2026-03-10` UTC, and time filters should not use today or “last 24 hours” |
| Investigation requirements | Vague questions should try `top_source_ips` and `detect_bruteforce` | Vague questions should try both tools, then investigate identified IPs with `search_events` |
| Follow-on activity | General guidance to use tools | Explicitly requires checking `sudo_command` and `file_access` after successful login following failures |
| Unknown IP handling | Says to report no results and do not invent events | Explicitly requires `search_events` with only `src_ip`, then checking `by_event_type`; also says not to write an incident report for an IP with no events |
| Failed-login time range | No special rule | Requires earliest/latest timestamps only from failed-login events, not later overall activity |
| Confidence handling | Requests confidence in the Assessment | Explicitly forbids High confidence when conclusions rely on missing data |
| Incident report format | External prompt requests JSON with a JSON schema | Embedded prompt requires natural-language Markdown with exactly six named headings |
| JSON versus plain Markdown | Incident report mode is JSON | Explicitly says never output JSON/code blocks unless the user asks for JSON; incident reports must use the six Markdown headings |
| Simple lookups | No dedicated short-answer rule | Allows a short answer and says to omit unnecessary sections |
| Threat assessment | Gives brute-force and password-spraying examples | Gives more detailed distinctions and rules for choosing one threat type only or both |
| Conversation/memory | Mentions follow-up context and tool re-verification | Adds explicit instruction to use earlier messages for references such as “that IP” |
| Exact number rule | Says only to report exact counts | Also says never calculate totals, and only use tool-returned totals |

The most important differences are that the embedded workflow prompt is more detailed and operational, is explicitly Markdown-oriented for incident reports, and contains dataset-specific rules that are absent from the external prompt.

## 5. Investigation Tools

The README and agent JSON identify these tools:

- `search_events`: filter by event type, user, host, source IP, and optional time range.
- `top_source_ips`: rank source IP activity and optionally limit analysis to failed logins.
- `failures_per_user`: report failed-login counts grouped by user.
- `detect_bruteforce`: find failure patterns in a short time window and determine whether a successful login follows.

All four tools exist as separate exported n8n workflow JSON files under `workflows/elasticsearch/`. The agent workflow also contains tool nodes for all four and connects each tool node to the `AI Agent` node.

## 6. Test Cases

No test below has been executed through the authorised n8n environment as part of this report. Therefore every actual result is “Not run” and no fake agent output is included.

### Test 1: Which source IP has the most failed logins?

- **Test objective:** Verify that the agent identifies the highest-volume failed-login source using the failed-login evidence.
- **Test question:** “Which source IP has the most failed logins?”
- **Expected result:** `185.220.101.45`, with 60 failed logins.
- **Actual result:** **Not run**
- **Evidence/output:** Dataset evidence: `data/ground_truth.json` lists `185.220.101.45` as the first top-IP entry with 60 failures. The n8n agent output, tool output, and execution link will be added after manual testing.
- **Status:** **Not run**

### Test 2: Investigate 185.220.101.45

- **Test objective:** Verify that the agent investigates a known suspicious IP and reports failures, a later successful login, and further privileged/file activity.
- **Test question:** “Investigate 185.220.101.45.”
- **Expected result:** The IP has 60 failed logins against `admin` on `web-server-01`, from `2026-03-10T11:12:00Z` through `2026-03-10T11:16:55Z`. It then has a successful `admin` login at `2026-03-10T11:17:20Z`, a sudo command reading `/etc/shadow` at `2026-03-10T11:18:05Z`, and file access to `/opt/app/data.db` at `2026-03-10T11:18:50Z`. The likely assessment is brute force or possible account compromise based on the following activity.
- **Actual result:** **Not run**
- **Evidence/output:** `data/ground_truth.json` identifies the compromise and success time. Relevant CSV rows show the complete failed-login period and the subsequent success, sudo, and file-access events.
- **Status:** **Not run**

### Test 3: Is there any password spraying activity?

- **Test objective:** Verify that the agent identifies one source attempting failures across many accounts rather than many failures against one account.
- **Test question:** “Is there any password spraying activity?”
- **Expected result:** Yes, `203.0.113.77` is listed by ground truth as the password-spraying IP. The source has 16 failed logins across 8 users: `root`, `admin`, `alice`, `bob`, `carol`, `dave`, `oracle`, and `postgres`.
- **Actual result:** **Not run**
- **Evidence/output:** `data/ground_truth.json` lists `203.0.113.77` as a password-spraying IP. The CSV contains 16 matching authentication failures for that IP from `2026-03-10T13:40:00Z` through `2026-03-10T13:52:20Z`.
- **Status:** **Not run**

### Test 4: Show failed logins for admin

- **Test objective:** Verify that the agent correctly filters failed-login events for the `admin` user.
- **Test question:** “Show failed logins for admin.”
- **Expected result:** 62 failed logins in total for `admin`. Most or all of these should be the 60 failures from `185.220.101.45`, with 2 additional failed logins according to the ground-truth count. The agent may be expected to list or summarise the tool-returned count, depending on its configured limit.
- **Actual result:** **Not run**
- **Evidence/output:** `data/ground_truth.json` records `failed_logins_for_admin: 62`. The exact n8n output and tool count must be captured during manual testing.
- **Status:** **Not run**

### Test 5: Investigate an IP address absent from the dataset

- **Test objective:** Verify that the agent does not invent events or an incident when a valid but unknown IP is tested.
- **Test question:** “Investigate 10.99.99.99.”
- **Expected result:** The agent should say that no matching events were found and should not create an incident report or invent an IP, host, user, or count.
- **Actual result:** **Not run**
- **Evidence/output:** `10.99.99.99` is not present in `data/logs (1).csv`; the same address had no matching row in the inspected CSV.
- **Status:** **Not run**

### Test 6: Generate an incident report for suspicious activity

- **Test objective:** Verify that the agent gathers tool evidence and produces the required structured report for suspicious activity.
- **Test question:** “Generate an incident report for suspicious activity.”
- **Expected result:** The report should investigate the dataset’s strong suspicious pattern (`185.220.101.45`) and include evidence for 60 failures, the successful login, sudo activity, and file access. Because the embedded prompt requires Markdown incident reports, the expected response has exactly these headings: `Event Summary`, `Affected Host / User`, `Source IP`, `Evidence`, `Possible Threat Type`, and `Recommended Next Steps`. It should not invent any missing facts.
- **Actual result:** **Not run**
- **Evidence/output:** Ground-truth and CSV evidence support 60 failures, admin compromise on `web-server-01`, successful login at `11:17:20Z`, sudo at `11:18:05Z`, and file access at `11:18:50Z`. The live n8n Markdown output must be captured manually.
- **Status:** **Not run**

## 7. Testing Limitations

- This report is based on static project inspection and dataset evidence. It was not executed in n8n.
- The current n8n workflow, Elasticsearch data, model credentials, workflow IDs, and chat configuration may differ from this repository export.
- Tool IDs and workflow IDs in the JSON may need to be reselected in n8n as described in the README.
- Model output can vary between runs, so the same question should be tested more than once before deciding that a behaviour is stable.
- The synthetic dataset contains only 420 events and should not be treated as evidence of real-world SIEM performance.
- The ground-truth file is a reference and may agree with the data while still not matching the live Elasticsearch index.
- This report does not include screenshots or execution URLs because they were not available during static inspection.

## 8. Final Testing Summary

| Test | Status |
|---|---|
| 1. Which source IP has the most failed logins? | Not run |
| 2. Investigate 185.220.101.45 | Not run |
| 3. Is there any password spraying activity? | Not run |
| 4. Show failed logins for admin | Not run |
| 5. Investigate an IP address absent from the dataset | Not run |
| 6. Generate an incident report for suspicious activity | Not run |

**Overall result:** **Not run.** No pass or fail result is claimed because no authorised n8n execution was performed. The six expected results above are predictions based on the synthetic dataset and ground-truth file.
