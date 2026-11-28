# osquery-nats-agent

A simple event-driven C2 framework for querying endpoints using osquery and executing arbitrary commands.

The framework consists of three components:

- Agent
- C2 server
- NATS server

![Architecture](docs/simple-deployment.png)

## Features

## Caveats

- The agent can be run as any user, but some osquery tables require administrative privileges to access.
- The project is experimental, under active development, and subject to change significantly at any time.
- Most of the code was generated using GitHub Copilot, Claude Fable 5.2, and Claude Opus 5.5

## Design

#### Agents

- Reads requests from NATS subjects and/or files
- Writes responses to NATS subjects and/or files
- Can be used to execute SQL queries via `osqueryi`
- Can be used to execute arbitrary files and commands
- Can be used to execute serverless functions in response to messages written to NATS subjects or files (e.g. to [identify the technical capabilities of every PE or ELF file executed on the system](#identify-the-technical-capabilities-of-every-pe-or-elf-file-executed-on-the-system) using [`capa`](https://github.com/mandiant/capa) and a customizable [ruleset](https://github.com/mandiant/capa-rules))

#### C2 servers

- Provides a REST API for executing SQL queries, files, or commands across multiple endpoints

## Example use cases

| Use case | Example components | Description |
|----------|-------------|------------|
| Distributed process monitoring | Agent, NATS server, C2 server, Elastic Filebeat, ElasticSearch, Kibana | Track when processes start and stop across multiple hosts. |
| Distributed file integrity monitoring | Agent, NATS server, C2 server, Elastic Filebeat, ElasticSearch, Kibana | Track changes to files across multiple hosts. |

## Goals

- Allow for the real-time, distributed execution of SQL queries, files, and command across multiple endpoints (e.g. to detect when files and commands are executed by polling the `processes` and `file` tables)
- Simplify the process of development reactive endpoint agents (e.g. agents that continuously scan executed files with `capa` or `yara-x`)

## Usage

### Building the agent

To statically compile the agent for Windows, Linux, and macOS:

```sh
make build
```

Or, equivalently:

```sh
mkdir -p bin/
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/osquery-nats-agent-linux-amd64 ./cmd/agent
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o bin/osquery-nats-agent-darwin-arm64 ./cmd/agent
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o bin/osquery-nats-agent-windows-amd64.exe ./cmd/agent
```

The following statically compiled binaries will be created in the `bin/` directory:

| Path | OS type | OS architecture |
|------|---------|----------------|
| `bin/osquery-nats-agent-windows-amd64.exe` | Windows | amd64 |
| `bin/osquery-nats-agent-linux-amd64` | Linux | amd64 |
| `bin/osquery-nats-agent-darwin-arm64` | macOS | arm64 |

### Running the agent

The agent needs a configuration file, passed with `-config`; `config.json` below stands for yours. See [agent configuration](docs/agent-configuration.md) for the options, and [`examples/config/`](examples/config/) for configurations to start from.

If running from source:

```sh
go run ./cmd/agent -config config.json
```

If using a compiled binary:

```sh
./bin/osquery-nats-agent-linux-amd64 -config config.json
./bin/osquery-nats-agent-darwin-arm64 -config config.json
./bin/osquery-nats-agent-windows-amd64.exe -config config.json
```

To enable debug logging, add the `-debug` flag when running the agent:

```sh
go run ./cmd/agent/main.go -config examples/config/files/processes.yaml -debug
```

```sh
go run ./cmd/agent/main.go -config examples/config/files/processes.yaml -debug
```

## Examples

### Agent examples

### Executing scheduled SQL queries

To list process metadata every second:

```yaml
output_files:
  - data/osquery-results.jsonl.gz
query_timeout: 60s
scheduled_queries:
  - query: |
      SELECT
          p.pid,
          p.parent AS ppid,
          p."name",
          p."path",
          p."cmdline" AS command_line,
          h.md5,
          h.sha1,
          h.sha256
      FROM processes p
      JOIN "file" f ON p.path = f.path
      JOIN "hash" h ON f.path = h.path;
    interval: 1
```

```sh
go run ./cmd/agent/main.go -config examples/config/files/processes.yaml -debug
```

### Automatically identifying the technical capabilities of every PE or ELF file executed on the system

A [serverless function](docs/serverless-functions.md) can be used to automatically scan every PE or ELF file executed on the system using [`capa`](https://github.com/mandiant/capa) and a customizable [ruleset](https://github.com/mandiant/capa-rules).
