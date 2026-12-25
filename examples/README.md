# The sample app

`notes-app/` is a small notes service written the way a code assistant often writes one
when asked for "a quick notes API with sign-in": it works, and it has the mistakes
Patchwatch looks for. **It is deliberately insecure. Don't deploy it or copy from it.**
Every credential in it is made up.

`stages/` holds two patches the demo applies on top, so the dashboard shows findings being
fixed, reopened and added across three scans:

1. `notes-app/` as written: the first scan.
2. `stages/2-fixes.patch`: a developer fixes most of the findings.
3. `stages/3-search.patch`: the assistant adds a search feature and brings back two problems.
