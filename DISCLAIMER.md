# Disclaimer

Please read this before you rely on stop-authority.

1. **It detects and records. It does not prevent.** stop-authority tells you what happened after a stop and keeps a record. It does not guarantee that any agent stops. `guard()` can only refuse actions that are routed through it.

2. **It only sees what its sources see.** If an agent can act through a system you did not connect (another mailbox, a payment account, an API, a second agent), the check cannot see it. A clean report means "nothing seen on these sources", not "nothing happened".

3. **It does not replace your own controls.** Keep revoking keys, cutting access at the source system, and running your own reviews. Use this alongside them.

4. **No certification.** It is not certified, audited or approved by any standards body, regulator or insurer. Nothing in its reports is legal, compliance or security advice.

5. **It is beta.** Expect bugs and changes. Times depend on the clocks of other systems, and the blast radius scan is an estimate from tool names and descriptions.

6. **No warranty.** It is provided "as is" under the MIT License, without warranty of any kind.

Auditail is a separate product by a separate company. stop-authority is not affiliated with or endorsed by it.
