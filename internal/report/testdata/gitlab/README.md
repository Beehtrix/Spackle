# Pinned GitLab SAST report schema

`sast-report-format.json` is an unmodified copy of the GitLab SAST report schema, version 15.2.5 (the latest 15.x release when it was pinned).

- Source: https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/raw/v15.2.5/dist/sast-report-format.json
- Project: https://gitlab.com/gitlab-org/security-products/security-report-schemas (tag `v15.2.5`)
- SHA-256: `1d2d2717fe7bd7bc5f3428bcfc4c3f2b7d60dbe27482602f99041da57afc33d8`

`TestGitLabSASTValidatesAgainstPinnedSchema` in `gitlab_test.go` validates the `gitlab-sast` report against it. To move to a newer schema, replace the file, update the version and hash here, change `gitlabSchemaVersion` in `gitlab.go`, and run `go test ./internal/report -update`.
