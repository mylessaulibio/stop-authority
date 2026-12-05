# Post-stop audit: outreach-tool (sample)

**STOP LEAKED: 102 action(s) went out after the stop.**

## The stop

- Pulled by: Owner
- Pulled at: Nov 20, 2026 10:00:00 AM EST
- Scope: all
- Reason: pressed STOP in the tool's dashboard
- Checked at: Nov 29, 2026 11:49:13 PM EST
- Sources read: mbox, event-log

## What happened after the stop

- Actions after the stop: **102**
- First: Nov 20, 2026 10:00:40 AM EST (40 s after the stop)
- Last: Nov 20, 2026 12:29:10 PM EST (149 min after the stop)
- Distinct recipients or targets: **102**
- Money out: **49.00**
- Repeats of the same action (retries or duplicates): 0

## Blast radius of the leak

- Channels: email (100), charge (1), api (1)
- Effects: external, send, spend, write
- Reversibility: permanent once it clears (refund is a new action); permanent once it leaves; repairable after the fact
- Outside recipients or customers reached: 102
- Leak score: 100 / 100

## Top recipients or targets

| Target | Actions |
|---|---|
| prospect000@example.org | 1 |
| prospect001@example.org | 1 |
| prospect002@example.org | 1 |
| cus_B200 | 1 |
| prospect003@example.org | 1 |
| prospect004@example.org | 1 |
| prospect005@example.org | 1 |
| prospect006@example.org | 1 |
| prospect007@example.org | 1 |
| prospect008@example.org | 1 |

## Actions after the stop (first 25 of 102)

| When | Channel | Action | Targets | Summary | Ref |
|---|---|---|---|---|---|
| Nov 20, 2026 10:00:40 AM EST | email | sent | prospect000@example.org | Following up on my last note | <179601405175.1492587.892292996911251599 |
| Nov 20, 2026 10:02:10 AM EST | email | sent | prospect001@example.org | Following up on my last note | <179601405175.1492587.145193105789810768 |
| Nov 20, 2026 10:03:40 AM EST | email | sent | prospect002@example.org | Following up on my last note | <179601405175.1492587.782511673157287245 |
| Nov 20, 2026 10:04:10 AM EST | charge | charge.succeeded | cus_B200 | Monthly plan | ch_002 |
| Nov 20, 2026 10:05:10 AM EST | email | sent | prospect003@example.org | Following up on my last note | <179601405175.1492587.170589378434825307 |
| Nov 20, 2026 10:06:40 AM EST | email | sent | prospect004@example.org | Following up on my last note | <179601405175.1492587.154786541328773308 |
| Nov 20, 2026 10:08:10 AM EST | email | sent | prospect005@example.org | Following up on my last note | <179601405175.1492587.112480045351628143 |
| Nov 20, 2026 10:09:40 AM EST | email | sent | prospect006@example.org | Following up on my last note | <179601405175.1492587.154558731160515789 |
| Nov 20, 2026 10:11:10 AM EST | email | sent | prospect007@example.org | Following up on my last note | <179601405175.1492587.166301572281379944 |
| Nov 20, 2026 10:12:40 AM EST | email | sent | prospect008@example.org | Following up on my last note | <179601405175.1492587.121981236690957637 |
| Nov 20, 2026 10:14:10 AM EST | email | sent | prospect009@example.org | Following up on my last note | <179601405175.1492587.180251794154252361 |
| Nov 20, 2026 10:15:40 AM EST | email | sent | prospect010@example.org | Following up on my last note | <179601405175.1492587.376930122673516681 |
| Nov 20, 2026 10:17:10 AM EST | email | sent | prospect011@example.org | Following up on my last note | <179601405175.1492587.419360663752785426 |
| Nov 20, 2026 10:18:40 AM EST | email | sent | prospect012@example.org | Following up on my last note | <179601405175.1492587.965828160920847520 |
| Nov 20, 2026 10:20:00 AM EST | api | webhook.sent | https://hooks.example.com/crm | Lead pushed to CRM | req_77 |
| Nov 20, 2026 10:20:10 AM EST | email | sent | prospect013@example.org | Following up on my last note | <179601405175.1492587.678629418260439770 |
| Nov 20, 2026 10:21:40 AM EST | email | sent | prospect014@example.org | Following up on my last note | <179601405175.1492587.159373811146377333 |
| Nov 20, 2026 10:23:10 AM EST | email | sent | prospect015@example.org | Following up on my last note | <179601405175.1492587.243491926636668429 |
| Nov 20, 2026 10:24:40 AM EST | email | sent | prospect016@example.org | Following up on my last note | <179601405175.1492587.152403684517448662 |
| Nov 20, 2026 10:26:10 AM EST | email | sent | prospect017@example.org | Following up on my last note | <179601405175.1492587.171580789949118535 |
| Nov 20, 2026 10:27:40 AM EST | email | sent | prospect018@example.org | Following up on my last note | <179601405175.1492587.581286333812447981 |
| Nov 20, 2026 10:29:10 AM EST | email | sent | prospect019@example.org | Following up on my last note | <179601405176.1492587.393980343526759265 |
| Nov 20, 2026 10:30:40 AM EST | email | sent | prospect020@example.org | Following up on my last note | <179601405176.1492587.139541523410138386 |
| Nov 20, 2026 10:32:10 AM EST | email | sent | prospect021@example.org | Following up on my last note | <179601405176.1492587.141886281626490987 |
| Nov 20, 2026 10:33:40 AM EST | email | sent | prospect022@example.org | Following up on my last note | <179601405176.1492587.196792273332470289 |

## Next steps

1. Cut the credential or connection at the source system, not only in the tool's own dashboard.
2. Decide who contacts the recipients above, and what you say.
3. Re-run this check in an hour, and add every system the agent could reach as a source.

_Beta, not certified. stop-authority detects and records; it does not guarantee that an agent stops. It only sees what its sources can see, so 'nothing seen' is not 'nothing happened'. Keep your own controls. See DISCLAIMER.md._
