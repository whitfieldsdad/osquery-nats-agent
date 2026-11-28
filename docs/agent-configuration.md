# Agent configuration

- The agent can be configured using JSON or YAML files.
- Configuration files are used to define:
  - Input files and/or NATS subjects
  - Output files and/or NATS subjects
  - Scheduled SQL queries to execute via `osqueryi`
  - Commands to execute on agent startup or on a schedule (e.g. to execute a command every second and return changed output<sub>1</sub>)

<sub>1. The agent can be used to execute a command on an interval and produce a message every time the output changes.</sub>

## Examples

### List process metadata every second, write to GZIP compressed JSONL file

The following SQL [query](examples/queries/cross-platform/processes.sql) can be used to list process metadata:

```sql
SELECT
    p.pid,
    p.parent AS ppid,
    p."name",
    p."path",
    CASE 
        WHEN p.on_disk = 1 THEN 'yes'
        WHEN p.on_disk = 0 THEN 'no'
        ELSE 'unknown'
    END AS on_disk,
    p.virtual_process,
    p."cmdline" AS command_line,
    p."cwd",
    p."start_time",
    p."uid",
    p.gid,
    p.euid,
    p.egid,
    p.suid,
    p.sgid,
    h.md5,
    h.sha1,
    h.sha256
FROM processes p
JOIN "hash" h ON p.path = h.path;
```

To append query results to a GZIP compressed JSONL file in ECS format:

[examples/config/output-formats/ecs/process-monitor.yaml](examples/config/output-formats/ecs/process-monitor.yaml):

```yaml
output_format: ecs
scheduled_queries:
  - name: processes
    query_file: examples/queries/cross-platform/processes.sql
    interval: 1
    output_files:
      - data/examples/local-files/ecs/processes.jsonl.gz
```

To run the agent:

```sh
go run ./cmd/agent/main.go -config examples/config/output-formats/ecs/process-monitor.yaml
```

To view information about the most recently executed process:

```sh
zcat data/examples/local-files/ecs/processes.jsonl.gz | grep added | grep osqueryi | tail -n 1 | jq 
```

```json
{
  "@timestamp": "2026-11-28T03:30:40.112Z",
  "agent": {
    "type": "osquery-nats-agent"
  },
  "ecs": {
    "version": "8.17.0"
  },
  "event": {
    "action": "added",
    "dataset": "osquery.result",
    "kind": "state",
    "module": "osquery",
    "type": [
      "info"
    ]
  },
  "host": {
    "hostname": "thinkpad-p14s",
    "id": "05a39784-80af-48f8-bebd-cdb94e8f648c",
    "ip": [
      "127.0.0.1",
      "::1",
      "192.168.86.93",
      "fe80::48c5:8e3b:1c5d:d55e",
      "192.168.122.1",
      "172.17.0.1",
      "192.168.49.1"
    ],
    "mac": [
      "38-F3-AB-E2-83-8D",
      "58-6C-25-B3-3B-7F",
      "52-54-00-CD-E6-1C",
      "02-42-A2-16-8E-8A",
      "02-42-C7-F0-CD-D7"
    ],
    "name": "thinkpad-p14s",
    "os": {
      "platform": "linux",
      "type": "linux"
    }
  },
  "osquery": {
    "result": {
      "action": "added",
      "calendar_time": "Sat Nov 28 03:30:40 2026 UTC",
      "columns": {
        "command_line": "osqueryi --json SELECT\n    p.pid,\n    p.parent AS ppid,\n    --p.upid,\n    --p.uppid,\n    p.\"name\",\n    p.\"path\",\n    CASE \n        WHEN p.on_disk = 1 THEN 'yes'\n        WHEN p.on_disk = 0 THEN 'no'\n        ELSE 'unknown'\n    END AS on_disk,\n    p.virtual_process,\n    p.\"cmdline\" AS command_line,\n    --p.\"state\",\n    p.\"cwd\",\n    p.\"start_time\",\n    p.\"uid\",\n    p.gid,\n    p.euid,\n    p.egid,\n    p.suid,\n    p.sgid,\n    h.md5,\n    h.sha1,\n    h.sha256\nFROM processes p\nJOIN \"hash\" h ON p.path = h.path;",
        "cwd": "/home/tyler/go/src/github.com/whitfieldsdad/osquery-nats-agent",
        "egid": "1000",
        "euid": "1000",
        "gid": "1000",
        "md5": "",
        "name": "osqueryi",
        "on_disk": "yes",
        "path": "/opt/osquery/bin/osqueryd",
        "pid": "197030",
        "ppid": "195886",
        "sgid": "1000",
        "sha1": "",
        "sha256": "",
        "start_time": "1795836631",
        "suid": "1000",
        "uid": "1000",
        "virtual_process": ""
      },
      "host_identifier": "thinkpad-p14s",
      "name": "processes",
      "query": "SELECT\n    p.pid,\n    p.parent AS ppid,\n    --p.upid,\n    --p.uppid,\n    p.\"name\",\n    p.\"path\",\n    CASE \n    WHEN p.on_disk = 1 THEN 'yes'\n        WHEN p.on_disk = 0 THEN 'no'\n        ELSE 'unknown'\n    END AS on_disk,\n    p.virtual_process,\n    p.\"cmdline\" AS command_line,\n    --p.\"state\",\n    p.\"cwd\",\n    p.\"start_time\",\n    p.\"uid\",\n    p.gid,\n    p.euid,\n    p.egid,\n    p.suid,\n    p.sgid,\n    h.md5,\n    h.sha1,\n    h.sha256\nFROM processes p\nJOIN \"hash\" h ON p.path = h.path;",
      "unix_time": 1795836640
    }
  }
}
```
