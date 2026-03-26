# kryptalogs-go

Go SDK for [KryptaLogs](https://kryptalogs.rvier.fr) — end-to-end encrypted log ingestion.

Logs are encrypted client-side using hybrid encryption (ECDH P-256 + HKDF-SHA256 + AES-256-GCM). The server never sees plaintext logs or your private key.

## Installation

```bash
go get github.com/brvier/kryptalogs-go
```

## Quick Start

```go
package main

import "github.com/brvier/kryptalogs-go"

func main() {
    client := kryptalogs.NewClient(
        "http://localhost:8080",
        "kl_your_api_key",
        kryptalogs.WithSource("my-app"),
    )

    // Single log
    client.Send("User logged in", "info", "")

    // Batch
    msgs := []string{"event 1", "event 2", "event 3"}
    client.SendBatch(msgs, "debug", "")
}
```

## slog Handler

Drop-in `slog.Handler` with batching support:

```go
package main

import (
    "log/slog"
    "github.com/brvier/kryptalogs-go"
)

func main() {
    client := kryptalogs.NewClient("https://kryptalogs.rvier.fr", "kl_your_api_key")

    handler := kryptalogs.NewSlogHandler(client,
        kryptalogs.WithSlogSource("my-app"),
        kryptalogs.WithSlogBatchSize(50),
        kryptalogs.WithSlogLevel(slog.LevelWarn),
    )
    defer handler.Close()

    logger := slog.New(handler)
    logger.Error("something broke", "user_id", 42)
}
```

## Client Options

| Option | Default | Description |
|--------|---------|-------------|
| `WithSource(s)` | `"go-sdk"` | Default source label |
| `WithBatchSize(n)` | `500` | Max logs per batch request |
| `WithTimeout(d)` | `30s` | HTTP request timeout |

## slog Handler Options

| Option | Default | Description |
|--------|---------|-------------|
| `WithSlogSource(s)` | client source | Fixed source label |
| `WithSlogBatchSize(n)` | `50` | Buffer size before auto-flush |
| `WithSlogFlushInterval(d)` | `5s` | Periodic flush interval |
| `WithSlogLevel(l)` | `slog.LevelInfo` | Minimum log level |

## Prerequisites

Set up encryption in the KryptaLogs web UI (Settings > Encryption) before sending logs.

## License

MIT
