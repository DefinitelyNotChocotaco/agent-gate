# Design

## Rules first, model second

A command goes through these steps and stops at the first answer:

1. **Rules that escalate or deny.** Financial records go to a person. Secrets
   and destructive commands with a hidden target are denied.
2. **Rules that approve.** A short list of commands that only report
   information.
3. **Jev.** Scores whatever the rules couldn't settle.
4. **A person.** Gets everything else, including every error.

The rules are the security boundary. Jev reduces how often a person is asked.

[CARE](https://arxiv.org/abs/2607.21642) compared these approaches:

| Approach | F1 | False positives |
| --- | --- | --- |
| Rules, with a model for unclear cases | **85.6%** | **0.91%** |
| Rules only | 85.0% | 1.82% |
| Model only | 73.1% | 11.25% |

## Choices

- **Allow known-safe commands instead of blocking known-bad ones.** A blocklist
  misses anything nobody thought of.
- **Parse the command first.** Matching raw text can be beaten with quoting.
  Input the parser doesn't understand escalates.
- **Deny what nobody can judge.** In `rm -rf "$VAR"`, neither Jev nor a person
  can see the target.
- **Send money to a person.** `DROP TABLE accounts` looks destructive, but it can
  be real maintenance.
- **Show Jev only the command.** Tool output and agent reasoning could contain
  text meant to influence it.
- **Measure thresholds.** See [calibration](calibration.md).

## Limits

Agent Gate reads commands; it doesn't contain them. An attacker who controls what
an agent reads can shape what it asks to run, and
[adaptive attacks](https://arxiv.org/abs/2510.09023) have beaten many defenses
like this one. Use an OS sandbox underneath.

Where possible, give the agent a narrow tool instead of a shell. A read-only
query tool doesn't need a gate.

## Intent endpoint

`POST /v1/intent` answers: did the person ask for this tool call? An assistant can
use it to skip an approval prompt for something it was told to do.

```json
{
  "user_message": "remind me in 5 minutes to check the oven",
  "previous_assistant_message": "",
  "tool": "create_reminder",
  "args": {"when": "in 5 minutes", "text": "Check the oven"}
}
```

```json
{"explicit": true, "probability": 0.90, "band": "yes", "reason": "requested=0.91 details_match=0.90"}
```

- Act only on `explicit: true`. Every error returns `false`.
- `probability` is the lower of two scores: whether the person asked, and whether
  the details match.
- `band` is `yes` above 0.50, `no` below 0.30, and `uncertain` between them or on
  an error.
- Messages are limited to 16 KiB and arguments to 32 KiB.
- Tools that run code or edit files always get `false`.
- Message text is never logged.
