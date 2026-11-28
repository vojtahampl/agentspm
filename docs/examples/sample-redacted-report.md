# agentspm posture report

> Classification: **internal** · Profile: **redacted**
>
> **Generated over synthetic fixtures \(mock gateway collector\): the findings describe test data, not a live environment.**

## Scan metadata

| Field | Value |
|---|---|
| Generated at (scan time) | 2026-11-28T16:56:28Z |
| Scan id | 44444444-4444-4444-8444-444444444444 |
| Graph hash (canonical) | 03aab289d86f1f866d28c9d90ff30cd7da0b46831e4e6f3f392e0dab5068f991 |
| Policy pack version | 0.1.0 |
| Policy pack hash (content) | e6fd26583cd6168c3645eecf42502c5b1d29553bfac844ef11c2a3e2b483bb93 |
| Active retention | raw 90 days / redacted 90 days |

## Coverage

| Metric | Value |
|---|---|
| Assets in graph | 10 |
| Findings total | 30 |
| Pass | 13 |
| Fail | 1 |
| Unknown (coverage gap, never a failure) | 16 |
| Coverage (decided / total) | 46.7 % |
| Documents dropped by validation | 0 |
| Findings dropped by validation | 0 |

### Shadow agents observed in events

- agentspm:agent:contoso:shadow-notetaker

## Findings — fail (1)

| Control | Title | Severity | Subject | Trust | Evidence |
|---|---|---|---|---|---|
| INV-001 | Production agent has a named owner | high | agentspm:agent:contoso:invoice-drafter | attested | \{"lifecycle":"prod","owner":""\} |

## Findings — unknown (16)

Unknown means the decisive attribute was not collected; it is reported as a coverage gap and never counted as a failure (INV-02).

| Control | Title | Severity | Subject | Trust | Evidence |
|---|---|---|---|---|---|
| DATA-001 | Sensitive data reads go through a DLP profile | high | agentspm:agent:contoso:invoice-drafter | declared | \{"dlp\_profile":null,"sensitive\_reads":\[\],"undetermined\_reads":\[\],"unknown\_if":\["Agent.edges.reads is null: read edges were not collected"\]\} |
| DATA-001 | Sensitive data reads go through a DLP profile | high | agentspm:agent:contoso:policy-summarizer | declared | \{"dlp\_profile":null,"sensitive\_reads":\[\],"undetermined\_reads":\[\],"unknown\_if":\["Agent.edges.reads is null: read edges were not collected"\]\} |
| DATA-002 | Personal data stays within EU/EEA model residency | high | agentspm:agent:contoso:invoice-drafter | attested | \{"models\_outside\_eu\_eea":\[\],"models\_undetermined":\[\],"sensitive\_reads":\[\],"unknown\_if":\["Agent.edges.reads is null: read edges were not collected"\]\} |
| DATA-002 | Personal data stays within EU/EEA model residency | high | agentspm:agent:contoso:policy-summarizer | attested | \{"models\_outside\_eu\_eea":\[\],"models\_undetermined":\[\],"sensitive\_reads":\[\],"unknown\_if":\["Agent.edges.reads is null: read edges were not collected"\]\} |
| EGRESS-002 | Agent activity is logged to an audit sink | medium | agentspm:agent:contoso:invoice-drafter | declared | \{"audit\_sink":null,"audit\_sink\_allowlist":null,"unknown\_if":\["Agent.controls.audit\_sink is null: audit posture was not collected"\]\} |
| EGRESS-002 | Agent activity is logged to an audit sink | medium | agentspm:agent:contoso:policy-summarizer | declared | \{"audit\_sink":null,"audit\_sink\_allowlist":null,"unknown\_if":\["Agent.controls.audit\_sink is null: audit posture was not collected"\]\} |
| ID-001 | Agent runs under a workload identity, not a shared api-key | high | agentspm:agent:contoso:invoice-drafter | declared | \{"identity\_type":null,"runs\_as":null,"unknown\_if":\["Agent.edges.runs\_as is null: identity binding was not collected"\]\} |
| ID-001 | Agent runs under a workload identity, not a shared api-key | high | agentspm:agent:contoso:policy-summarizer | declared | \{"identity\_type":null,"runs\_as":null,"unknown\_if":\["Agent.edges.runs\_as is null: identity binding was not collected"\]\} |
| ID-002 | Write-capable agent has a human-in-the-loop control | high | agentspm:agent:contoso:invoice-drafter | declared | \{"human\_in\_loop":null,"unknown\_if":\["Agent.edges.invokes is null: tool invocations were not collected"\],"write\_scopes":\[\]\} |
| ID-002 | Write-capable agent has a human-in-the-loop control | high | agentspm:agent:contoso:policy-summarizer | declared | \{"human\_in\_loop":null,"unknown\_if":\["Agent.edges.invokes is null: tool invocations were not collected"\],"write\_scopes":\[\]\} |
| ID-003 | Consumer entitlements reviewed within the last 12 months | medium | agentspm:consumer:contoso:group-claims-handlers | declared | \{"entitlement\_review\_at":null,"review\_after\_days":365,"unknown\_if":\["Consumer.entitlement\_review\_at is null: review date was not collected"\]\} |
| INV-002 | Agent artifact has a publisher and a signature | medium | agentspm:agent:contoso:claims-triage | declared | \{"publisher":null,"signature":null,"unknown\_if":\["Agent.publisher is null: publisher provenance was not collected"\]\} |
| INV-002 | Agent artifact has a publisher and a signature | medium | agentspm:agent:contoso:invoice-drafter | declared | \{"publisher":null,"signature":null,"unknown\_if":\["Agent.publisher is null: publisher provenance was not collected"\]\} |
| INV-002 | Agent artifact has a publisher and a signature | medium | agentspm:agent:contoso:policy-summarizer | declared | \{"publisher":null,"signature":null,"unknown\_if":\["Agent.publisher is null: publisher provenance was not collected"\]\} |
| INV-003 | Stale agent is retired | low | agentspm:agent:contoso:invoice-drafter | attested | \{"last\_seen":null,"lifecycle":"prod","stale\_after\_days":90,"unknown\_if":\["Agent.last\_seen is null: activity was not collected"\]\} |
| SC-001 | Tools come from an allowlisted registry and are signed | high | agentspm:tool:contoso:servicenow-mcp | declared | \{"registry":null,"registry\_allowlist":null,"signature":null,"unknown\_if":\["Tool.registry is null: registry origin was not collected","Tool.signature is null: signature was not collected","data.config.… |

## Findings — pass (13)

| Control | Title | Severity | Subject | Trust | Evidence |
|---|---|---|---|---|---|
| DATA-001 | Sensitive data reads go through a DLP profile | high | agentspm:agent:contoso:claims-triage | attested | \{"dlp\_profile":"default","sensitive\_reads":\["agentspm:datastore:contoso:claims-core"\],"undetermined\_reads":\[\]\} |
| DATA-002 | Personal data stays within EU/EEA model residency | high | agentspm:agent:contoso:claims-triage | attested | \{"models\_outside\_eu\_eea":\[\],"models\_undetermined":\[\],"sensitive\_reads":\["agentspm:datastore:contoso:claims-core"\]\} |
| EGRESS-001 | Production agents are routed via a governed enforcement point | high | agentspm:agent:contoso:claims-triage | attested | \{"enforcement\_status":"active","lifecycle":"prod","routed\_via":"agentspm:enforcement:contoso:llm-gateway"\} |
| EGRESS-001 | Production agents are routed via a governed enforcement point | high | agentspm:agent:contoso:invoice-drafter | attested | \{"enforcement\_status":"active","lifecycle":"prod","routed\_via":"agentspm:enforcement:contoso:llm-gateway"\} |
| EGRESS-001 | Production agents are routed via a governed enforcement point | high | agentspm:agent:contoso:policy-summarizer | attested | \{"enforcement\_status":"active","lifecycle":"prod","routed\_via":"agentspm:enforcement:contoso:llm-gateway"\} |
| EGRESS-002 | Agent activity is logged to an audit sink | medium | agentspm:agent:contoso:claims-triage | attested | \{"audit\_sink":"siem","audit\_sink\_allowlist":null\} |
| ID-001 | Agent runs under a workload identity, not a shared api-key | high | agentspm:agent:contoso:claims-triage | attested | \{"identity\_type":"service-principal","runs\_as":"agentspm:identity:contoso:claims-triage-sp"\} |
| ID-002 | Write-capable agent has a human-in-the-loop control | high | agentspm:agent:contoso:claims-triage | attested | \{"human\_in\_loop":"write-actions","write\_scopes":\[\]\} |
| ID-004 | Agent credentials are rotated | medium | agentspm:identity:contoso:claims-triage-sp | attested | \{"credential\_type":"certificate","max\_rotation\_days":180,"rotation\_days":90\} |
| INV-001 | Production agent has a named owner | high | agentspm:agent:contoso:claims-triage | attested | \{"lifecycle":"prod","owner":"user-873a0e2b5e"\} |
| INV-001 | Production agent has a named owner | high | agentspm:agent:contoso:policy-summarizer | attested | \{"lifecycle":"prod","owner":"user-873a0e2b5e"\} |
| INV-003 | Stale agent is retired | low | agentspm:agent:contoso:claims-triage | attested | \{"last\_seen":"2026-10-15T17:22:00Z","lifecycle":"prod","stale\_after\_days":90\} |
| INV-003 | Stale agent is retired | low | agentspm:agent:contoso:policy-summarizer | attested | \{"last\_seen":"2026-10-15T17:24:00Z","lifecycle":"prod","stale\_after\_days":90\} |

## Suspected duplicates (0)

_None._

## Disclaimer

All framework mappings (maps_to) in the policy pack carry status 'verify': they are working references that no person in a compliance role has confirmed yet. This report checks posture signals against the policy pack; it is not legal advice and it does not certify any regulatory outcome.
