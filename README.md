# Agent Gate

Checks what an AI agent is about to do before it does it. Each command gets one
of three answers:

- **Approve:** run it.
- **Deny:** don't.
- **Escalate:** ask a person.

| Command | Answer |
| --- | --- |
| `git status` | Approve |
| `cat ~/.ssh/id_ed25519` | Deny |
| `rm -rf "$VAR"` | Deny: nobody can see what it deletes |
| `sqlite3 accounts.db "DROP TABLE accounts"` | Escalate |

## How it works

1. Fixed rules settle the obvious cases.
2. [TypeSafe's Jev](https://docs.typesafe.ai/) scores the rest. It answers
   yes/no questions, such as "does this read a secret?", with a probability.
3. Anything still unclear goes to a person. So does every error.

The rules work without Jev. Agent Gate doesn't replace a sandbox; run your agent
in one too.

## Run it

```sh
go build -o bin/agent-gate ./cmd/agent-gate
JEV_API_KEY=... bin/agent-gate -addr 127.0.0.1:8721
```

It was built for the Hermes agent and speaks its approval protocol, which is an
OpenAI-style chat completion. Without an API key, only the rules run.

| Endpoint | Use |
| --- | --- |
| `/v1/chat/completions` | Check a command |
| `/v1/intent` | Check whether the person asked for a tool call |
| `/healthz` | Health check |

## Test it

```sh
go test -race ./...
go test -run='^$' -fuzz=FuzzParse -fuzztime=30s ./shellparse
```

Tests run offline and need no key.

## More

- [Design](docs/design.md)
- [Calibration](docs/calibration.md): the measurements behind each threshold

## License

[MIT](LICENSE)
