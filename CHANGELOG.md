# Changelog

Newest first. One bullet per merged PR.

## Unreleased

- Docker no longer marks a running monitor as unhealthy when the store is large: `/healthz` answers
  from the collector's liveness alone instead of building the whole page, and the debug row counts
  in `/api/state.json` come from the rowid span rather than scanning every table (an upper bound
  once rows have been deleted). (#5)
