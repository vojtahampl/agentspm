# agentspm posture report

> Classification: **internal** · Profile: **redacted**

## Scan metadata

| Field | Value |
|---|---|
| Generated at (scan time) | 2026-11-29T15:25:56Z |
| Scan id | 44444444-4444-4444-8444-444444444444 |
| Graph hash (canonical) | fbae707b40b50b477ecf62daf6f61d808e80e3cb19ea3cc4763905d3e2fcd402 |
| Policy pack version | 0.1.0 |
| Policy pack hash (content) | e6fd26583cd6168c3645eecf42502c5b1d29553bfac844ef11c2a3e2b483bb93 |
| Active retention | raw 90 days / redacted 90 days |

## Coverage

| Metric | Value |
|---|---|
| Assets in graph | 5 |
| Findings total | 45 |
| Pass | 0 |
| Fail | 0 |
| Unknown (coverage gap, never a failure) | 45 |
| Coverage (decided / total) | 0.0 % |
| Documents dropped by validation | 0 |
| Findings dropped by validation | 0 |

## Findings — fail (0)

_None._

## Findings — unknown (45)

Unknown means the decisive attribute was not collected; it is reported as a coverage gap and never counted as a failure (INV-02).

| Control | Title | Severity | Subject | Trust | Evidence |
|---|---|---|---|---|---|
| DATA-001 | Sensitive data reads go through a DLP profile | high | agentspm:agent:contoso-lab:aid-agent-e-id | declared | \{"dlp\_profile":null,"sensitive\_reads":\[\],"undetermined\_reads":\[\],"unknown\_if":\["Agent.edges.reads is null: read edges were not collected"\]\} |
| DATA-001 | Sensitive data reads go through a DLP profile | high | agentspm:agent:contoso-lab:aid-agent-f-id | declared | \{"dlp\_profile":null,"sensitive\_reads":\[\],"undetermined\_reads":\[\],"unknown\_if":\["Agent.edges.reads is null: read edges were not collected"\]\} |
| DATA-001 | Sensitive data reads go through a DLP profile | high | agentspm:agent:contoso-lab:pp-lab-env-agent-f | declared | \{"dlp\_profile":null,"sensitive\_reads":\[\],"undetermined\_reads":\[\],"unknown\_if":\["Agent.edges.reads is null: read edges were not collected"\]\} |
| DATA-001 | Sensitive data reads go through a DLP profile | high | agentspm:agent:contoso-lab:pp-lab-env-agent-a | declared | \{"dlp\_profile":null,"sensitive\_reads":\[\],"undetermined\_reads":\[\],"unknown\_if":\["Agent.edges.reads is null: read edges were not collected"\]\} |
| DATA-001 | Sensitive data reads go through a DLP profile | high | agentspm:agent:contoso-lab:pp-lab-env-agent-b | declared | \{"dlp\_profile":null,"sensitive\_reads":\[\],"undetermined\_reads":\[\],"unknown\_if":\["Agent.edges.reads is null: read edges were not collected"\]\} |
| DATA-002 | Personal data stays within EU/EEA model residency | high | agentspm:agent:contoso-lab:aid-agent-e-id | declared | \{"models\_outside\_eu\_eea":\[\],"models\_undetermined":\[\],"sensitive\_reads":\[\],"unknown\_if":\["Agent.edges.reads is null: read edges were not collected"\]\} |
| DATA-002 | Personal data stays within EU/EEA model residency | high | agentspm:agent:contoso-lab:aid-agent-f-id | declared | \{"models\_outside\_eu\_eea":\[\],"models\_undetermined":\[\],"sensitive\_reads":\[\],"unknown\_if":\["Agent.edges.reads is null: read edges were not collected"\]\} |
| DATA-002 | Personal data stays within EU/EEA model residency | high | agentspm:agent:contoso-lab:pp-lab-env-agent-f | declared | \{"models\_outside\_eu\_eea":\[\],"models\_undetermined":\[\],"sensitive\_reads":\[\],"unknown\_if":\["Agent.edges.reads is null: read edges were not collected"\]\} |
| DATA-002 | Personal data stays within EU/EEA model residency | high | agentspm:agent:contoso-lab:pp-lab-env-agent-a | declared | \{"models\_outside\_eu\_eea":\[\],"models\_undetermined":\[\],"sensitive\_reads":\[\],"unknown\_if":\["Agent.edges.reads is null: read edges were not collected"\]\} |
| DATA-002 | Personal data stays within EU/EEA model residency | high | agentspm:agent:contoso-lab:pp-lab-env-agent-b | declared | \{"models\_outside\_eu\_eea":\[\],"models\_undetermined":\[\],"sensitive\_reads":\[\],"unknown\_if":\["Agent.edges.reads is null: read edges were not collected"\]\} |
| EGRESS-001 | Production agents are routed via a governed enforcement point | high | agentspm:agent:contoso-lab:aid-agent-e-id | declared | \{"enforcement\_status":null,"lifecycle":null,"routed\_via":null,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is in production","Agent.edges.routed\_via is null: routing was not… |
| EGRESS-001 | Production agents are routed via a governed enforcement point | high | agentspm:agent:contoso-lab:aid-agent-f-id | declared | \{"enforcement\_status":null,"lifecycle":null,"routed\_via":null,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is in production","Agent.edges.routed\_via is null: routing was not… |
| EGRESS-001 | Production agents are routed via a governed enforcement point | high | agentspm:agent:contoso-lab:pp-lab-env-agent-f | declared | \{"enforcement\_status":null,"lifecycle":null,"routed\_via":null,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is in production","Agent.edges.routed\_via is null: routing was not… |
| EGRESS-001 | Production agents are routed via a governed enforcement point | high | agentspm:agent:contoso-lab:pp-lab-env-agent-a | declared | \{"enforcement\_status":null,"lifecycle":null,"routed\_via":null,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is in production","Agent.edges.routed\_via is null: routing was not… |
| EGRESS-001 | Production agents are routed via a governed enforcement point | high | agentspm:agent:contoso-lab:pp-lab-env-agent-b | declared | \{"enforcement\_status":null,"lifecycle":null,"routed\_via":null,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is in production","Agent.edges.routed\_via is null: routing was not… |
| EGRESS-002 | Agent activity is logged to an audit sink | medium | agentspm:agent:contoso-lab:aid-agent-e-id | declared | \{"audit\_sink":null,"audit\_sink\_allowlist":null,"unknown\_if":\["Agent.controls.audit\_sink is null: audit posture was not collected"\]\} |
| EGRESS-002 | Agent activity is logged to an audit sink | medium | agentspm:agent:contoso-lab:aid-agent-f-id | declared | \{"audit\_sink":null,"audit\_sink\_allowlist":null,"unknown\_if":\["Agent.controls.audit\_sink is null: audit posture was not collected"\]\} |
| EGRESS-002 | Agent activity is logged to an audit sink | medium | agentspm:agent:contoso-lab:pp-lab-env-agent-f | declared | \{"audit\_sink":null,"audit\_sink\_allowlist":null,"unknown\_if":\["Agent.controls.audit\_sink is null: audit posture was not collected"\]\} |
| EGRESS-002 | Agent activity is logged to an audit sink | medium | agentspm:agent:contoso-lab:pp-lab-env-agent-a | declared | \{"audit\_sink":null,"audit\_sink\_allowlist":null,"unknown\_if":\["Agent.controls.audit\_sink is null: audit posture was not collected"\]\} |
| EGRESS-002 | Agent activity is logged to an audit sink | medium | agentspm:agent:contoso-lab:pp-lab-env-agent-b | declared | \{"audit\_sink":null,"audit\_sink\_allowlist":null,"unknown\_if":\["Agent.controls.audit\_sink is null: audit posture was not collected"\]\} |
| ID-001 | Agent runs under a workload identity, not a shared api-key | high | agentspm:agent:contoso-lab:aid-agent-e-id | declared | \{"identity\_type":null,"runs\_as":null,"unknown\_if":\["Agent.edges.runs\_as is null: identity binding was not collected"\]\} |
| ID-001 | Agent runs under a workload identity, not a shared api-key | high | agentspm:agent:contoso-lab:aid-agent-f-id | declared | \{"identity\_type":null,"runs\_as":null,"unknown\_if":\["Agent.edges.runs\_as is null: identity binding was not collected"\]\} |
| ID-001 | Agent runs under a workload identity, not a shared api-key | high | agentspm:agent:contoso-lab:pp-lab-env-agent-f | declared | \{"identity\_type":null,"runs\_as":null,"unknown\_if":\["Agent.edges.runs\_as is null: identity binding was not collected"\]\} |
| ID-001 | Agent runs under a workload identity, not a shared api-key | high | agentspm:agent:contoso-lab:pp-lab-env-agent-a | declared | \{"identity\_type":null,"runs\_as":null,"unknown\_if":\["Agent.edges.runs\_as is null: identity binding was not collected"\]\} |
| ID-001 | Agent runs under a workload identity, not a shared api-key | high | agentspm:agent:contoso-lab:pp-lab-env-agent-b | declared | \{"identity\_type":null,"runs\_as":null,"unknown\_if":\["Agent.edges.runs\_as is null: identity binding was not collected"\]\} |
| ID-002 | Write-capable agent has a human-in-the-loop control | high | agentspm:agent:contoso-lab:aid-agent-e-id | declared | \{"human\_in\_loop":null,"unknown\_if":\["Agent.edges.invokes is null: tool invocations were not collected"\],"write\_scopes":\[\]\} |
| ID-002 | Write-capable agent has a human-in-the-loop control | high | agentspm:agent:contoso-lab:aid-agent-f-id | declared | \{"human\_in\_loop":null,"unknown\_if":\["Agent.edges.invokes is null: tool invocations were not collected"\],"write\_scopes":\[\]\} |
| ID-002 | Write-capable agent has a human-in-the-loop control | high | agentspm:agent:contoso-lab:pp-lab-env-agent-f | declared | \{"human\_in\_loop":null,"unknown\_if":\["Agent.edges.invokes is null: tool invocations were not collected"\],"write\_scopes":\[\]\} |
| ID-002 | Write-capable agent has a human-in-the-loop control | high | agentspm:agent:contoso-lab:pp-lab-env-agent-a | declared | \{"human\_in\_loop":null,"unknown\_if":\["Agent.edges.invokes is null: tool invocations were not collected"\],"write\_scopes":\[\]\} |
| ID-002 | Write-capable agent has a human-in-the-loop control | high | agentspm:agent:contoso-lab:pp-lab-env-agent-b | declared | \{"human\_in\_loop":null,"unknown\_if":\["Agent.edges.invokes is null: tool invocations were not collected"\],"write\_scopes":\[\]\} |
| INV-001 | Production agent has a named owner | high | agentspm:agent:contoso-lab:aid-agent-e-id | declared | \{"lifecycle":null,"owner":null,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is in production"\]\} |
| INV-001 | Production agent has a named owner | high | agentspm:agent:contoso-lab:aid-agent-f-id | declared | \{"lifecycle":null,"owner":null,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is in production"\]\} |
| INV-001 | Production agent has a named owner | high | agentspm:agent:contoso-lab:pp-lab-env-agent-f | declared | \{"lifecycle":null,"owner":null,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is in production"\]\} |
| INV-001 | Production agent has a named owner | high | agentspm:agent:contoso-lab:pp-lab-env-agent-a | declared | \{"lifecycle":null,"owner":null,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is in production"\]\} |
| INV-001 | Production agent has a named owner | high | agentspm:agent:contoso-lab:pp-lab-env-agent-b | declared | \{"lifecycle":null,"owner":null,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is in production"\]\} |
| INV-002 | Agent artifact has a publisher and a signature | medium | agentspm:agent:contoso-lab:aid-agent-e-id | declared | \{"publisher":null,"signature":null,"unknown\_if":\["Agent.publisher is null: publisher provenance was not collected"\]\} |
| INV-002 | Agent artifact has a publisher and a signature | medium | agentspm:agent:contoso-lab:aid-agent-f-id | declared | \{"publisher":null,"signature":null,"unknown\_if":\["Agent.publisher is null: publisher provenance was not collected"\]\} |
| INV-002 | Agent artifact has a publisher and a signature | medium | agentspm:agent:contoso-lab:pp-lab-env-agent-f | declared | \{"publisher":null,"signature":null,"unknown\_if":\["Agent.publisher is null: publisher provenance was not collected"\]\} |
| INV-002 | Agent artifact has a publisher and a signature | medium | agentspm:agent:contoso-lab:pp-lab-env-agent-a | declared | \{"publisher":null,"signature":null,"unknown\_if":\["Agent.publisher is null: publisher provenance was not collected"\]\} |
| INV-002 | Agent artifact has a publisher and a signature | medium | agentspm:agent:contoso-lab:pp-lab-env-agent-b | declared | \{"publisher":null,"signature":null,"unknown\_if":\["Agent.publisher is null: publisher provenance was not collected"\]\} |
| INV-003 | Stale agent is retired | low | agentspm:agent:contoso-lab:aid-agent-e-id | declared | \{"last\_seen":null,"lifecycle":null,"stale\_after\_days":90,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is retired","Agent.last\_seen is null: activity was not collected"\]\} |
| INV-003 | Stale agent is retired | low | agentspm:agent:contoso-lab:aid-agent-f-id | declared | \{"last\_seen":null,"lifecycle":null,"stale\_after\_days":90,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is retired","Agent.last\_seen is null: activity was not collected"\]\} |
| INV-003 | Stale agent is retired | low | agentspm:agent:contoso-lab:pp-lab-env-agent-f | declared | \{"last\_seen":null,"lifecycle":null,"stale\_after\_days":90,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is retired","Agent.last\_seen is null: activity was not collected"\]\} |
| INV-003 | Stale agent is retired | low | agentspm:agent:contoso-lab:pp-lab-env-agent-a | declared | \{"last\_seen":null,"lifecycle":null,"stale\_after\_days":90,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is retired","Agent.last\_seen is null: activity was not collected"\]\} |
| INV-003 | Stale agent is retired | low | agentspm:agent:contoso-lab:pp-lab-env-agent-b | declared | \{"last\_seen":null,"lifecycle":null,"stale\_after\_days":90,"unknown\_if":\["Agent.lifecycle is null: cannot decide whether the agent is retired","Agent.last\_seen is null: activity was not collected"\]\} |

## Findings — pass (0)

_None._

## URN attribute conflicts (0)

_None._

## Suspected duplicates (0)

_None._

## Disclaimer

All framework mappings (maps_to) in the policy pack carry status 'verify': they are working references that no person in a compliance role has confirmed yet. This report checks posture signals against the policy pack; it is not legal advice and it does not certify any regulatory outcome.
