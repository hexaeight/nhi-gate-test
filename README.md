# nhi-gate-test

Test of a HexaEight NHI guarding a GitHub repository.

- Changes arrive only as **sealed packages** on the `incoming` branch (sealed with DDE to the NHI; nothing readable in them).
- The **gate** (a workflow that always runs `main`'s copy) starts the NHI inside the run. The NHI opens each package, proves who sealed it, and checks it is fresh, used once and for an allowed branch.
- Allowed changes are committed, or opened as a pull request, by the NHI's GitHub App. The commit names who sealed it.
- Branch rules let only the App update the target branch, and let only pull requests carrying the App's own `hexaeight-gate` status be merged.

No secret is stored in this repository: the run reaches the NHI's keys with GitHub's own short-lived run token.
