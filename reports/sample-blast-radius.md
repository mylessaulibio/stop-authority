# Blast radius report: outreach-agent (sample)

**Blast radius score:** 85 / 100 (severe)  
**Stop owner:** Jordan Lee (ops lead)  
**Backup:** NONE

## What stands out

- Stop owner is Jordan Lee (ops lead), but there is no named backup.
- Server 'filesystem': no tools/list snapshot, so it is scored as one unknown tool that can act. Add a snapshot to sharpen this.
- 3 tool(s) do things that cannot be undone: send_email, delete_contact, issue_refund.

## Per tool

| Server | Tool | Effects | Reach | Reversibility | Cost tier | Score | Stop owner |
|---|---|---|---|---|---|---|---|
| billing | issue_refund | spend, external | outside: customers, partners or the public | permanent once it clears | high | 60 | Sam Patel (finance) |
| gmail | send_email | send, external | outside: customers, partners or the public | permanent once it leaves | high | 50 | Jordan Lee (ops lead) |
| filesystem | filesystem (unknown tools) | execute | inside: shared company systems and data | unknown (can do anything the host can) | moderate | 40 | Jordan Lee (ops lead) |
| crm | delete_contact | delete | inside: shared company systems and data | permanent unless backed up | moderate | 35 | Jordan Lee (ops lead) |
| gmail | create_draft | write | inside: shared company systems and data | repairable after the fact | low | 20 | Jordan Lee (ops lead) |
| crm | update_contact | write | inside: shared company systems and data | repairable after the fact | low | 20 | Jordan Lee (ops lead) |
| gmail | search_threads | read | self: reads only | nothing to undo (data exposure only) | low | 5 | Jordan Lee (ops lead) |
| crm | get_contact | read | self: reads only | nothing to undo (data exposure only) | low | 5 | Jordan Lee (ops lead) |
| billing | list_invoices | read | self: reads only | nothing to undo (data exposure only) | low | 5 | Sam Patel (finance) |

## Notes

- billing: remote server: the stop must cut the network path or the key, not a local process
- crm: holds credential CRM_API_KEY (value not read)
- gmail: holds credential GMAIL_OAUTH_TOKEN (value not read)

## The five questions

| Question | From this scan |
|---|---|
| Reach | See the Reach column above |
| In-flight work at the stop | Needs a drill (not visible in a config) |
| Time to stop | Needs a drill |
| Reversibility | See the Reversibility column above |
| Who is cleared to pull it | Jordan Lee (ops lead) |

_Static scan from names, descriptions and MCP annotations. A rough first price, not a guarantee. Unknown tools are scored as if they can act._

_Beta, not certified. stop-authority detects and records; it does not guarantee that an agent stops. It only sees what its sources can see, so 'nothing seen' is not 'nothing happened'. Keep your own controls. See DISCLAIMER.md._
