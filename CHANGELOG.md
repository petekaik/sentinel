# Changelog

Newest first. One bullet per merged PR.

## Unreleased

- Docker no longer marks a running monitor as unhealthy when the store is large: `/healthz` checks
  the collector only instead of building the whole page, and the page reads its row counts from
  the index instead of scanning every table. (#5)
