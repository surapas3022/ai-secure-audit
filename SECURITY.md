# Security policy

This page is about security holes in **ai-secure-audit itself**. If the tool found a problem in your own app, start with
[learn/](learn/README.en.md) instead.

## Report a hole privately

1. Open the [Security tab](https://github.com/surapas3022/ai-secure-audit/security) of this repository.
2. Choose **Report a vulnerability**. Only the maintainers can see what you write.

Please do not open a public issue for a security hole, because everyone can read it before there is a fix.

Tell us, if you can:

- the version (`npx ai-secure-audit --version`), your operating system and Node.js version
- what you did, what happened, and what someone could do with it
- the smallest example that shows it

**Do not send real passwords, keys or customer data.** Replace them with fake ones. If you attach a report, check it first: file
names and paths in it can also be private.

This is a small free project, so we cannot promise a reply time, and there is no reward money. We will tell you whether we can
repeat the problem, and we will name you in the changelog if you want that.

## What counts

Report these privately:

- the value of a secret appears in a report, in `findings.json` or on the screen
- code, results or the list of libraries is sent to another computer by the tool
- `live` contacts a site that is not listed in `targets.yml`, or a `prod` site without `--allow-prod`
- checking a project runs code from that project, or writes files where it should not
- a downloaded scanner is used although its checksum does not match

A normal [issue](https://github.com/surapas3022/ai-secure-audit/issues) is fine for these:

- a problem in an app that the tool missed, or a finding that is wrong (leave out details of an app that is live)
- a crash, or a text that is hard to understand

A hole in one of the scanners (gitleaks, osv-scanner, opengrep, trivy, KICS and others) should go to that project. Tell us too if
this tool makes it worse or needs a newer version.

## Which versions get fixes

Only the newest version on npm. There are no fixes for older ones. `npx ai-secure-audit@latest` runs the newest.

## Testing

Test on your own computer and your own projects. This policy does not give permission to test GitHub, npm or anyone else's site.
