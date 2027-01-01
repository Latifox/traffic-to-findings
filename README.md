# Traffic to Findings

Turns the HTTP traffic from a web pentest into draft findings, and checks that every claim in the report is backed by that traffic.

**[Open it in your browser](https://latifox.github.io/traffic-to-findings/)**

## What it does

- **Drafts findings from a capture.** Twelve passive checks look for broken access control, endpoints that ignore the login, privileged fields, reflected HTML, open redirects, unsafe CORS, account probing, database errors, stack traces, leaked internals, secrets in addresses and weak cookies.
- **Separates proof from suspicion.** Each draft says whether the traffic shows the problem or a test is still needed, and what to test next.
- **Checks the report.** Requests, status codes, parameters, quotes, hosts, CVSS 3.1 scores and severities are compared with the capture as you type.

It sends nothing. The page cannot make network requests, and your files stay in it.

## Use it

Open a HAR file in the page, or raw HTTP requests and responses saved as text. On the command line:

```bash
node cli.mjs capture.har > report.md     # draft a report
node cli.mjs capture.har report.md       # check it, exit code 1 if a claim has no proof
node --test                              # run the tests
```

Node 20 or later is required, with nothing to install.

## How well the checker works

`node bench.mjs` runs it on invented findings that I wrote together with the tool:

| Findings | Should be flagged | Flagged |
| --- | --- | --- |
| False claim about a request, code, quote or score | all | 32 of 32 |
| False claim in ordinary prose | all | 0 of 12 |
| True and tidy | none | 0 of 10 |
| True, with shorthand or fix advice | none | 2 of 10 |

Expect worse results on real reports. The twelve traffic checks have been tested on invented traffic only.

## Limits

- It only sees what was captured. Use at least two accounts to look for broken access control.
- “Needs a test” is a lead, not a finding. The severity assumes that it is confirmed.
- Secrets are hidden by pattern, so read a report before you share it.

Only test systems you have permission to test.

## Licence

MIT
